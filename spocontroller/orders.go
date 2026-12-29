package spocontroller

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/k8sstormcenter/sbob-go/conventions"
	sbob "github.com/k8sstormcenter/sbob-go/profile"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

const (
	LSMOrderMetricName      = "sbob.lsm.order"
	LSMClientHeader         = "x-sbob-lsm-client"
	LSMClientHeaderVal      = "pixie-carnot-otel"
	AnnotationRequested     = "sbob.k8sstormcenter.io/requested-by"
	callerCacheTTL          = 30 * time.Second
	callerCacheMinRefreshIv = 5 * time.Second
)

type LSMOrder struct {
	Op                   string
	Namespace            string
	WorkloadKind         string
	WorkloadName         string
	Container            string
	Mode                 string
	LocalhostProfile     string
	ExpectedSpecChecksum string
	ExpectedImageDigest  string
	OverlayYAML          string
	RequestedBy          string
}

type OrderServer struct {
	colmetricspb.UnimplementedMetricsServiceServer
	ctrl          *Controller
	allowLoopback bool
	nowFn         func() time.Time

	cacheMu      sync.Mutex
	cachedPodIPs map[string]bool
	cacheExpires time.Time
	lastRefresh  time.Time
}

func NewOrderGRPCServer(ctrl *Controller) *grpc.Server {
	return newOrderGRPCServer(ctrl, false)
}

func newOrderGRPCServer(ctrl *Controller, allowLoopback bool) *grpc.Server {
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(4 << 20))
	colmetricspb.RegisterMetricsServiceServer(srv, &OrderServer{
		ctrl:          ctrl,
		allowLoopback: allowLoopback,
		nowFn:         time.Now,
	})
	return srv
}

func (s *OrderServer) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *OrderServer) Export(ctx context.Context, req *colmetricspb.ExportMetricsServiceRequest) (*colmetricspb.ExportMetricsServiceResponse, error) {
	if s == nil || s.ctrl == nil {
		return nil, status.Error(codes.Unavailable, "SPO LSM controller is not initialized")
	}
	if err := s.authorizeCaller(ctx); err != nil {
		return nil, err
	}
	orders := extractOrdersFromRequest(req)
	if len(orders) == 0 {
		return nil, status.Error(codes.InvalidArgument, "no sbob.lsm.order data points found in request")
	}
	for _, ord := range orders {
		if err := s.ctrl.ExecuteOrder(ctx, ord); err != nil {
			return nil, err
		}
	}
	return &colmetricspb.ExportMetricsServiceResponse{}, nil
}

func (s *OrderServer) authorizeCaller(ctx context.Context) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.PermissionDenied, "missing gRPC metadata")
	}
	vals := md.Get(LSMClientHeader)
	headerOK := false
	for _, v := range vals {
		if strings.TrimSpace(v) == LSMClientHeaderVal {
			headerOK = true
			break
		}
	}
	if !headerOK {
		return status.Errorf(codes.PermissionDenied, "missing or invalid %s header", LSMClientHeader)
	}

	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return status.Error(codes.PermissionDenied, "missing peer address")
	}
	remoteIP := extractIPString(p.Addr.String())
	if remoteIP == "" {
		return status.Error(codes.PermissionDenied, "invalid peer address")
	}
	if s.allowLoopback {
		if ip := net.ParseIP(remoteIP); ip != nil && ip.IsLoopback() {
			return nil
		}
	}

	if s.ctrl.k8s == nil {
		return status.Error(codes.Unavailable, "kubernetes client unavailable")
	}

	allowed, err := s.isAuthorizedVizierPodIP(ctx, remoteIP)
	if err != nil {
		return err
	}
	if !allowed {
		return status.Errorf(codes.PermissionDenied, "caller IP %s is not an authorized Vizier CNI pod", remoteIP)
	}
	return nil
}

func (s *OrderServer) isAuthorizedVizierPodIP(ctx context.Context, remoteIP string) (bool, error) {
	now := s.now()
	s.cacheMu.Lock()
	if s.cachedPodIPs != nil && now.Before(s.cacheExpires) {
		if s.cachedPodIPs[remoteIP] {
			s.cacheMu.Unlock()
			return true, nil
		}
		if now.Sub(s.lastRefresh) < callerCacheMinRefreshIv {
			s.cacheMu.Unlock()
			return false, nil
		}
	}
	s.cacheMu.Unlock()

	fresh := map[string]bool{}
	for _, ns := range []string{"pl", "px-operator"} {
		pods, err := s.ctrl.k8s.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return false, status.Errorf(codes.Internal, "verifying caller pod identity in %s: %v", ns, err)
		}
		for i := range pods.Items {
			pod := &pods.Items[i]
			if pod.DeletionTimestamp != nil || pod.Spec.HostNetwork || !isVizierCNIQueryPod(pod) {
				continue
			}
			if pod.Status.Phase != "" && pod.Status.Phase != corev1.PodRunning {
				continue
			}
			if pod.Status.PodIP != "" {
				fresh[pod.Status.PodIP] = true
			}
			for _, pip := range pod.Status.PodIPs {
				if pip.IP != "" {
					fresh[pip.IP] = true
				}
			}
		}
	}

	refreshedAt := s.now()
	s.cacheMu.Lock()
	s.cachedPodIPs = fresh
	s.lastRefresh = refreshedAt
	s.cacheExpires = refreshedAt.Add(callerCacheTTL)
	s.cacheMu.Unlock()

	return fresh[remoteIP], nil
}

func extractIPString(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(addr, "[]")
}

func isVizierCNIQueryPod(pod *corev1.Pod) bool {
	switch pod.Namespace {
	case "pl", "px-operator":
	default:
		return false
	}
	name := strings.ToLower(pod.Name)
	for _, prefix := range []string{"kelvin", "vizier-query-broker"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	for _, lbl := range []string{pod.Labels["name"], pod.Labels["app"], pod.Labels["component"]} {
		lv := strings.ToLower(strings.TrimSpace(lbl))
		if lv == "kelvin" || lv == "vizier-query-broker" {
			return true
		}
	}
	return false
}

func extractOrdersFromRequest(req *colmetricspb.ExportMetricsServiceRequest) []LSMOrder {
	if req == nil {
		return nil
	}
	var out []LSMOrder
	for _, rm := range req.GetResourceMetrics() {
		for _, sm := range rm.GetScopeMetrics() {
			for _, m := range sm.GetMetrics() {
				if m.GetName() != LSMOrderMetricName {
					continue
				}
				gauge := m.GetGauge()
				if gauge == nil {
					continue
				}
				for _, dp := range gauge.GetDataPoints() {
					attrs := kvMap(dp.GetAttributes())
					if attrs["op"] == "" {
						continue
					}
					out = append(out, LSMOrder{
						Op:                   strings.TrimSpace(attrs["op"]),
						Namespace:            strings.TrimSpace(attrs["namespace"]),
						WorkloadKind:         strings.TrimSpace(attrs["workload_kind"]),
						WorkloadName:         strings.TrimSpace(attrs["workload_name"]),
						Container:            strings.TrimSpace(attrs["container"]),
						Mode:                 strings.TrimSpace(attrs["mode"]),
						LocalhostProfile:     strings.TrimSpace(attrs["localhost_profile"]),
						ExpectedSpecChecksum: strings.TrimSpace(attrs["expected_spec_checksum"]),
						ExpectedImageDigest:  strings.TrimSpace(attrs["expected_image_digest"]),
						OverlayYAML:          attrs["overlay_yaml"],
						RequestedBy:          strings.TrimSpace(attrs["requested_by"]),
					})
				}
			}
		}
	}
	return out
}

func kvMap(kvs []*commonpb.KeyValue) map[string]string {
	m := make(map[string]string, len(kvs))
	for _, kv := range kvs {
		if kv == nil || kv.GetValue() == nil {
			continue
		}
		switch v := kv.GetValue().GetValue().(type) {
		case *commonpb.AnyValue_StringValue:
			m[kv.GetKey()] = v.StringValue
		case *commonpb.AnyValue_BytesValue:
			m[kv.GetKey()] = string(v.BytesValue)
		}
	}
	return m
}

func (c *Controller) verifyLiveWorkloadDigest(ctx context.Context, ns, canonKind, wlName, ctr string, tpl corev1.PodTemplateSpec, rawExpected string) error {
	if strings.TrimSpace(rawExpected) == "" {
		return nil
	}
	canonDigest := CanonicalImageDigest(rawExpected)
	if canonDigest == "" {
		return status.Errorf(codes.InvalidArgument, "invalid expected_image_digest %q", rawExpected)
	}
	pods, pErr := c.k8s.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	if pErr != nil {
		return status.Errorf(codes.Internal, "listing pods in %s: %v", ns, pErr)
	}
	rsOwners := map[string]string{}
	if rss, rsErr := c.k8s.AppsV1().ReplicaSets(ns).List(ctx, metav1.ListOptions{}); rsErr == nil && rss != nil {
		for i := range rss.Items {
			rs := &rss.Items[i]
			for _, ref := range rs.OwnerReferences {
				if strings.EqualFold(ref.Kind, "Deployment") {
					rsOwners[rs.Namespace+"/"+rs.Name] = ref.Name
					if ref.Controller != nil && *ref.Controller {
						break
					}
				}
			}
		}
	}
	liveDigest, conflict := resolveContainerImageDigest(tpl, ctr, pods.Items, canonKind, wlName, rsOwners)
	if conflict != "" {
		return status.Errorf(codes.FailedPrecondition, "%s", conflict)
	}
	if liveDigest == "" {
		return status.Errorf(codes.FailedPrecondition, "cannot verify expectedImageDigest %q: no running pod imageID or digest-pinned template image found for container %s", canonDigest, ctr)
	}
	if liveDigest != canonDigest {
		return status.Errorf(codes.FailedPrecondition, "expectedImageDigest %q does not match live container image digest %q", canonDigest, liveDigest)
	}
	return nil
}

func (c *Controller) ExecuteOrder(ctx context.Context, ord LSMOrder) error {
	if c == nil || c.k8s == nil || c.dyn == nil {
		return status.Error(codes.Unavailable, "SPO LSM controller is not initialized")
	}
	ns := strings.TrimSpace(ord.Namespace)
	if ns == "" {
		return status.Error(codes.InvalidArgument, "namespace is required")
	}
	excluded := DefaultExcludedNamespaces()
	if excluded[ns] || (c.skipNamespace != nil && c.skipNamespace(ns)) {
		return status.Errorf(codes.InvalidArgument, "namespace %s is excluded from LSM management", ns)
	}

	switch strings.ToLower(strings.TrimSpace(ord.Op)) {
	case "switch_mode":
		return c.executeSwitchModeOrder(ctx, ns, ord)
	case "apply_overlay":
		return c.executeApplyOverlayOrder(ctx, ns, ord)
	default:
		return status.Errorf(codes.InvalidArgument, "unsupported LSM order op %q", ord.Op)
	}
}

func (c *Controller) executeSwitchModeOrder(ctx context.Context, ns string, ord LSMOrder) error {
	canonKind, err := canonicalWorkloadKind(ord.WorkloadKind)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	wlName := strings.TrimSpace(ord.WorkloadName)
	ctr := strings.TrimSpace(ord.Container)
	if wlName == "" || ctr == "" {
		return status.Error(codes.InvalidArgument, "workload_name and container are required")
	}
	var mode, displayKind string
	switch strings.ToLower(strings.TrimSpace(ord.Mode)) {
	case "complain":
		mode = "Complain"
	case "enforce", "block":
		mode = "Enforce"
	case "off":
		mode = "Off"
	default:
		return status.Errorf(codes.InvalidArgument, "unsupported target mode %q", ord.Mode)
	}
	switch canonKind {
	case "deployment":
		displayKind = "Deployment"
	case "statefulset":
		displayKind = "StatefulSet"
	case "daemonset":
		displayKind = "DaemonSet"
	}

	attName := wlName + "-" + ctr
	if mode == "Off" {
		tpl, patchFn, gErr := c.getWorkloadAccessor(ctx, ns, canonKind, wlName)
		if gErr != nil {
			return status.Errorf(codes.NotFound, "%v", gErr)
		}
		if dErr := c.verifyLiveWorkloadDigest(ctx, ns, canonKind, wlName, ctr, tpl, ord.ExpectedImageDigest); dErr != nil {
			return dErr
		}
		foundCtr := false
		hasCtrLSM := false
		for i := range tpl.Spec.Containers {
			if tpl.Spec.Containers[i].Name == ctr {
				foundCtr = true
				sc := tpl.Spec.Containers[i].SecurityContext
				hasCtrLSM = sc != nil && (sc.AppArmorProfile != nil || sc.SELinuxOptions != nil)
				break
			}
		}
		if !foundCtr {
			return status.Errorf(codes.NotFound, "container %s not found in %s/%s/%s", ctr, ns, canonKind, wlName)
		}
		hasPodLSM := tpl.Spec.SecurityContext != nil &&
			(tpl.Spec.SecurityContext.AppArmorProfile != nil || tpl.Spec.SecurityContext.SELinuxOptions != nil)
		if hasCtrLSM || hasPodLSM {
			if pErr := detachContainerLSM(ctx, patchFn, ctr); pErr != nil {
				return status.Errorf(codes.Internal, "detaching LSM from %s/%s/%s: %v", ns, canonKind, wlName, pErr)
			}
		}
		if dErr := c.dyn.Resource(AppArmorAttachmentGVR).Namespace(ns).Delete(ctx, attName, metav1.DeleteOptions{}); dErr != nil && !apierrors.IsNotFound(dErr) {
			return status.Errorf(codes.Internal, "deleting AppArmorAttachment %s/%s: %v", ns, attName, dErr)
		}
		c.NotifyFollowup()
		logger.L().Info("executed LSM detach order",
			helpers.String("namespace", ns),
			helpers.String("workload", canonKind+"/"+wlName),
			helpers.String("container", ctr))
		return nil
	}

	prof := strings.TrimSpace(ord.LocalhostProfile)
	if prof == "" {
		return status.Error(codes.InvalidArgument, "localhost_profile is required for Complain or Enforce mode")
	}
	specMap := map[string]any{
		"workloadRef": map[string]any{
			"kind": displayKind,
			"name": wlName,
		},
		"container":        ctr,
		"mode":             mode,
		"localhostProfile": prof,
	}
	if ord.ExpectedSpecChecksum != "" {
		specMap["expectedSpecChecksum"] = ord.ExpectedSpecChecksum
	}
	if ord.ExpectedImageDigest != "" {
		canonDigest := CanonicalImageDigest(ord.ExpectedImageDigest)
		if canonDigest == "" {
			return status.Errorf(codes.InvalidArgument, "invalid expected_image_digest %q", ord.ExpectedImageDigest)
		}
		specMap["expectedImageDigest"] = canonDigest
	}

	actor := ord.RequestedBy
	if actor == "" {
		actor = "pixie-ui"
	}
	attClient := c.dyn.Resource(AppArmorAttachmentGVR).Namespace(ns)
	for attempt := 0; attempt < 4; attempt++ {
		desiredSpec := make(map[string]any, len(specMap))
		for k, v := range specMap {
			desiredSpec[k] = v
		}
		existing, gErr := attClient.Get(ctx, attName, metav1.GetOptions{})
		if apierrors.IsNotFound(gErr) {
			u := &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": AppArmorAttachmentGVR.Group + "/" + AppArmorAttachmentGVR.Version,
					"kind":       "AppArmorAttachment",
					"metadata": map[string]any{
						"name":      attName,
						"namespace": ns,
						"annotations": map[string]any{
							AnnotationRequested: actor,
						},
					},
					"spec": desiredSpec,
				},
			}
			_, cErr := attClient.Create(ctx, u, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(cErr) && attempt < 3 {
				continue
			}
			if cErr != nil {
				return status.Errorf(codes.Internal, "creating AppArmorAttachment %s/%s: %v", ns, attName, cErr)
			}
			break
		}
		if gErr != nil {
			return status.Errorf(codes.Internal, "getting AppArmorAttachment %s/%s: %v", ns, attName, gErr)
		}
		cp := existing.DeepCopy()
		if _, hasSum := desiredSpec["expectedSpecChecksum"]; !hasSum {
			if prevSum, _, _ := unstructured.NestedString(existing.Object, "spec", "expectedSpecChecksum"); prevSum != "" {
				desiredSpec["expectedSpecChecksum"] = prevSum
			}
		}
		if _, hasImg := desiredSpec["expectedImageDigest"]; !hasImg {
			if prevImg, _, _ := unstructured.NestedString(existing.Object, "spec", "expectedImageDigest"); prevImg != "" {
				desiredSpec["expectedImageDigest"] = prevImg
			}
		}
		ann := cp.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
		}
		ann[AnnotationRequested] = actor
		cp.SetAnnotations(ann)
		cp.Object["spec"] = desiredSpec
		_, uErr := attClient.Update(ctx, cp, metav1.UpdateOptions{})
		if apierrors.IsConflict(uErr) && attempt < 3 {
			continue
		}
		if uErr != nil {
			return status.Errorf(codes.Internal, "updating AppArmorAttachment %s/%s: %v", ns, attName, uErr)
		}
		break
	}

	// Ensure the target workload's SPO profile is staged before reconciling the attachment, without blocking on full-cluster Step().
	if sErr := c.stageSingleWorkload(ctx, ns, canonKind, wlName, ctr); sErr != nil {
		return status.Errorf(codes.Internal, "staging profile for %s/%s/%s: %v", ns, canonKind, wlName, sErr)
	}

	for attempt := 0; attempt < 2; attempt++ {
		out, matched, sErr := c.reconcileSingleAttachment(ctx, ns, attName)
		if sErr != nil {
			return status.Errorf(codes.Internal, "reconciling attachment %s/%s: %v", ns, attName, sErr)
		}
		if !matched {
			break
		}
		if out.Phase == "Error" {
			return status.Errorf(codes.FailedPrecondition, "%s", out.Message)
		}
		if out.Phase == "Blocked" {
			if strings.Contains(out.Message, "is not yet installed on eligible nodes") || strings.Contains(out.Message, "not found") {
				if attempt < 1 {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(250 * time.Millisecond):
					}
					continue
				}
				c.NotifyFollowup()
				// Keep AppArmorAttachment queued so the reconcile loop applies it as soon as spod finishes installing.
				logger.L().Info("queued LSM mode switch waiting for spod profile installation",
					helpers.String("namespace", ns),
					helpers.String("attachment", attName),
					helpers.String("mode", mode))
				return nil
			}
			return status.Errorf(codes.FailedPrecondition, "%s", out.Message)
		}
		logger.L().Info("executed LSM mode switch order",
			helpers.String("namespace", ns),
			helpers.String("attachment", attName),
			helpers.String("mode", mode),
			helpers.String("profile", out.AppliedProfile))
		return nil
	}
	return nil
}

func (c *Controller) executeApplyOverlayOrder(ctx context.Context, ns string, ord LSMOrder) error {
	wlName := strings.TrimSpace(ord.WorkloadName)
	ctr := strings.TrimSpace(ord.Container)
	if wlName == "" || ctr == "" {
		return status.Error(codes.InvalidArgument, "workload_name and container are required")
	}
	if strings.TrimSpace(ord.ExpectedImageDigest) != "" && strings.TrimSpace(ord.WorkloadKind) != "" {
		canonKind, kErr := canonicalWorkloadKind(ord.WorkloadKind)
		if kErr != nil {
			return status.Error(codes.InvalidArgument, kErr.Error())
		}
		tpl, _, gErr := c.getWorkloadAccessor(ctx, ns, canonKind, wlName)
		if gErr != nil {
			return status.Errorf(codes.NotFound, "%v", gErr)
		}
		if dErr := c.verifyLiveWorkloadDigest(ctx, ns, canonKind, wlName, ctr, tpl, ord.ExpectedImageDigest); dErr != nil {
			return dErr
		}
	}
	overlayName := wlName + "-" + ctr + "-lsm-overlay"
	rpClient := c.dyn.Resource(RuntimeProfileGVR).Namespace(ns)

	trimmedYAML := strings.TrimSpace(ord.OverlayYAML)
	if trimmedYAML == "" {
		if dErr := rpClient.Delete(ctx, overlayName, metav1.DeleteOptions{}); dErr != nil && !apierrors.IsNotFound(dErr) {
			return status.Errorf(codes.Internal, "deleting overlay RuntimeProfile %s/%s: %v", ns, overlayName, dErr)
		}
		if sErr := c.stageSingleWorkload(ctx, ns, ord.WorkloadKind, wlName, ctr); sErr != nil {
			return status.Errorf(codes.Internal, "reconciling after overlay delete %s/%s: %v", ns, overlayName, sErr)
		}
		_ = c.rollForwardExistingAttachment(ctx, ns, wlName, ctr, "pixie-ui")
		c.NotifyFollowup()
		return nil
	}

	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(trimmedYAML), &parsed); err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid overlay YAML: %v", err)
	}
	if parsed == nil {
		return status.Error(codes.InvalidArgument, "empty overlay YAML object")
	}
	specObj, ok := parsed["spec"].(map[string]any)
	if !ok {
		return status.Error(codes.InvalidArgument, "overlay YAML requires a spec map")
	}
	actor := ord.RequestedBy
	if actor == "" {
		actor = "pixie-ui"
	}

	for attempt := 0; attempt < 4; attempt++ {
		existing, gErr := rpClient.Get(ctx, overlayName, metav1.GetOptions{})
		if apierrors.IsNotFound(gErr) {
			u := &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": RuntimeProfileGVR.Group + "/" + RuntimeProfileGVR.Version,
					"kind":       "RuntimeProfile",
					"metadata": map[string]any{
						"name":      overlayName,
						"namespace": ns,
						"labels": map[string]any{
							conventions.LabelFragmentClass: conventions.ValueFragmentClassOverlay,
						},
						"annotations": map[string]any{
							conventions.AnnotationManagedBy: conventions.ValueManagedByUser,
							AnnotationRequested:             actor,
						},
					},
					"spec": specObj,
				},
			}
			if _, err := parseRuntimeProfileUnstructured(u); err != nil {
				return status.Errorf(codes.InvalidArgument, "validating overlay RuntimeProfile: %v", err)
			}
			_, cErr := rpClient.Create(ctx, u, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(cErr) && attempt < 3 {
				continue
			}
			if cErr != nil {
				return status.Errorf(codes.Internal, "creating overlay RuntimeProfile %s/%s: %v", ns, overlayName, cErr)
			}
			break
		}
		if gErr != nil {
			return status.Errorf(codes.Internal, "getting overlay RuntimeProfile %s/%s: %v", ns, overlayName, gErr)
		}
		deltaU := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": RuntimeProfileGVR.Group + "/" + RuntimeProfileGVR.Version,
				"kind":       "RuntimeProfile",
				"metadata": map[string]any{
					"name":      overlayName,
					"namespace": ns,
				},
				"spec": specObj,
			},
		}
		deltaRP, dErr := parseRuntimeProfileUnstructured(deltaU)
		if dErr != nil {
			return status.Errorf(codes.InvalidArgument, "validating updated overlay RuntimeProfile: %v", dErr)
		}
		mergedSpecObj := specObj
		if prevRP, pErr := parseRuntimeProfileUnstructured(existing); pErr == nil && prevRP != nil {
			mergedRP := mergeOverlayDelta(prevRP, deltaRP)
			if rawMerged, mErr := json.Marshal(mergedRP.Spec); mErr == nil {
				var asMap map[string]any
				if uErr := json.Unmarshal(rawMerged, &asMap); uErr == nil && asMap != nil {
					mergedSpecObj = asMap
				}
			}
		}
		cp := existing.DeepCopy()
		lbl := cp.GetLabels()
		if lbl == nil {
			lbl = map[string]string{}
		}
		lbl[conventions.LabelFragmentClass] = conventions.ValueFragmentClassOverlay
		cp.SetLabels(lbl)
		ann := cp.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
		}
		ann[conventions.AnnotationManagedBy] = conventions.ValueManagedByUser
		ann[AnnotationRequested] = actor
		cp.SetAnnotations(ann)
		cp.Object["spec"] = mergedSpecObj
		if _, err := parseRuntimeProfileUnstructured(cp); err != nil {
			return status.Errorf(codes.InvalidArgument, "validating updated overlay RuntimeProfile: %v", err)
		}
		_, uErr := rpClient.Update(ctx, cp, metav1.UpdateOptions{})
		if apierrors.IsConflict(uErr) && attempt < 3 {
			continue
		}
		if uErr != nil {
			return status.Errorf(codes.Internal, "updating overlay RuntimeProfile %s/%s: %v", ns, overlayName, uErr)
		}
		break
	}

	if sErr := c.stageSingleWorkload(ctx, ns, ord.WorkloadKind, wlName, ctr); sErr != nil {
		return status.Errorf(codes.Internal, "staging profiles with overlay %s/%s: %v", ns, overlayName, sErr)
	}
	if rErr := c.rollForwardExistingAttachment(ctx, ns, wlName, ctr, actor); rErr != nil {
		logger.L().Ctx(ctx).Warning("rolling forward existing attachment after overlay apply",
			helpers.String("namespace", ns),
			helpers.String("workload", wlName),
			helpers.Error(rErr))
	}
	c.NotifyFollowup()
	logger.L().Info("executed LSM overlay apply order",
		helpers.String("namespace", ns),
		helpers.String("overlay", overlayName))
	return nil
}

func (c *Controller) rollForwardExistingAttachment(ctx context.Context, ns, wlName, ctr, actor string) error {
	attName := wlName + "-" + ctr
	attClient := c.dyn.Resource(AppArmorAttachmentGVR).Namespace(ns)
	attObj, err := attClient.Get(ctx, attName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	spec, err := parseAttachmentSpec(attObj)
	if err != nil || spec.Mode == "" || spec.Mode == "Off" {
		return nil
	}
	tpl, _, err := c.getWorkloadAccessor(ctx, ns, spec.WorkloadKind, wlName)
	if err != nil {
		return err
	}
	podsList, _ := c.k8s.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	var pods []corev1.Pod
	if podsList != nil {
		pods = podsList.Items
	}
	rsOwners := map[string]string{}
	if rsList, rErr := c.k8s.AppsV1().ReplicaSets(ns).List(ctx, metav1.ListOptions{}); rErr == nil && rsList != nil {
		for i := range rsList.Items {
			rs := &rsList.Items[i]
			for _, ref := range rs.OwnerReferences {
				if strings.EqualFold(ref.Kind, "Deployment") {
					rsOwners[ns+"/"+rs.Name] = ref.Name
				}
			}
		}
	}
	rpList, err := c.dyn.Resource(RuntimeProfileGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil || rpList == nil {
		return err
	}
	var profiles []*sbob.RuntimeProfile
	for i := range rpList.Items {
		if rp, pErr := parseRuntimeProfileUnstructured(&rpList.Items[i]); pErr == nil && rp != nil {
			profiles = append(profiles, rp)
		}
	}
	wl := boundWorkload{ns: ns, kind: spec.WorkloadKind, name: wlName, template: tpl}
	bindVal, err := resolveBinding(wl, pods, profiles, rsOwners)
	if err != nil || bindVal == "" {
		return err
	}
	rpCache := map[string]*sbob.RuntimeProfile{}
	rp, subOv, sourceName, err := c.resolveContainerProfile(ctx, wl, ctr, bindVal, profiles, rpCache)
	if err != nil {
		return err
	}
	m := FromProfile(rp, subOv)
	specHex, err := ComputeSpecSHA256(m)
	if err != nil {
		return err
	}
	id, err := BuildProfileIdentity(WorkloadTarget{
		Namespace: ns,
		Kind:      spec.WorkloadKind,
		Workload:  wlName,
		Container: ctr,
	}, specHex, ns+"/"+sourceName, c.cfg.SPOVersion)
	if err != nil {
		return err
	}

	isSel := strings.HasSuffix(spec.LocalhostProfile, ".process")
	newProf := id.ComplainName
	if isSel {
		newProf = id.SELinuxComplainType
		if spec.Mode == "Enforce" {
			newProf = id.SELinuxEnforceType
		}
	} else if spec.Mode == "Enforce" {
		newProf = id.EnforceName
	}

	if spec.LocalhostProfile == newProf && (spec.ExpectedSpecChecksum == "" || spec.ExpectedSpecChecksum == id.SpecSHA256) {
		return nil
	}

	curObj := attObj
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			fresh, gErr := attClient.Get(ctx, attName, metav1.GetOptions{})
			if apierrors.IsNotFound(gErr) {
				return nil
			}
			if gErr != nil {
				return gErr
			}
			curSpec, pErr := parseAttachmentSpec(fresh)
			if pErr != nil || curSpec.Mode == "" || curSpec.Mode == "Off" {
				return nil
			}
			if curSpec.LocalhostProfile == newProf && (curSpec.ExpectedSpecChecksum == "" || curSpec.ExpectedSpecChecksum == id.SpecSHA256) {
				return nil
			}
			curObj = fresh
		}
		cp := curObj.DeepCopy()
		specMap, _ := cp.Object["spec"].(map[string]any)
		if specMap == nil {
			specMap = map[string]any{}
		}
		specMap["localhostProfile"] = newProf
		specMap["expectedSpecChecksum"] = id.SpecSHA256
		cp.Object["spec"] = specMap
		ann := cp.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
		}
		ann[AnnotationRequested] = actor
		cp.SetAnnotations(ann)
		_, uErr := attClient.Update(ctx, cp, metav1.UpdateOptions{})
		if apierrors.IsConflict(uErr) && attempt < 3 {
			continue
		}
		if uErr != nil {
			return uErr
		}
		break
	}

	// Single quick targeted attachment reconcile in case spod already marked the new profile Installed; otherwise followup reconcile applies it.
	out, matched, sErr := c.reconcileSingleAttachment(ctx, ns, attName)
	if sErr != nil {
		c.NotifyFollowup()
		return nil
	}
	if matched && out.Phase == "Applied" {
		return nil
	}
	c.NotifyFollowup()
	return nil
}

func (c *Controller) loadNamespaceInputs(ctx context.Context, ns string) ([]corev1.Pod, []*sbob.RuntimeProfile, map[string]string, error) {
	var pods []corev1.Pod
	if podList, pErr := c.k8s.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{}); pErr == nil && podList != nil {
		for i := range podList.Items {
			if podList.Items[i].DeletionTimestamp == nil {
				pods = append(pods, podList.Items[i])
			}
		}
	}
	rsOwners := map[string]string{}
	if rsList, rErr := c.k8s.AppsV1().ReplicaSets(ns).List(ctx, metav1.ListOptions{}); rErr == nil && rsList != nil {
		for i := range rsList.Items {
			rs := &rsList.Items[i]
			for _, ref := range rs.OwnerReferences {
				if strings.EqualFold(ref.Kind, "Deployment") {
					rsOwners[ns+"/"+rs.Name] = ref.Name
					if ref.Controller != nil && *ref.Controller {
						break
					}
				}
			}
		}
	}
	rpList, err := c.dyn.Resource(RuntimeProfileGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) {
		return nil, nil, nil, fmt.Errorf("listing RuntimeProfiles in %s: %w", ns, err)
	}
	var profiles []*sbob.RuntimeProfile
	if rpList != nil {
		for i := range rpList.Items {
			if rp, pErr := parseRuntimeProfileUnstructured(&rpList.Items[i]); pErr == nil && rp != nil {
				profiles = append(profiles, rp)
			}
		}
	}
	return pods, profiles, rsOwners, nil
}

func (c *Controller) stageSingleWorkload(ctx context.Context, ns, rawKind, wlName, ctr string) error {
	hasAA, aaErr := c.resourceServed(ctx, AppArmorProfileGVR)
	if aaErr != nil {
		return aaErr
	}
	hasSel, selErr := c.resourceServed(ctx, SELinuxProfileGVR)
	if selErr != nil {
		return selErr
	}
	if !hasAA && !hasSel {
		return nil
	}

	var candidateKinds []string
	if strings.TrimSpace(rawKind) != "" {
		ck, err := canonicalWorkloadKind(rawKind)
		if err != nil {
			return err
		}
		candidateKinds = []string{ck}
	} else {
		candidateKinds = []string{"deployment", "statefulset", "daemonset"}
	}

	var foundKind string
	var tpl corev1.PodTemplateSpec
	for _, ck := range candidateKinds {
		t, _, err := c.getWorkloadAccessor(ctx, ns, ck, wlName)
		if err == nil {
			foundKind = ck
			tpl = t
			break
		}
	}
	if foundKind == "" {
		return nil
	}

	pods, profiles, rsOwners, err := c.loadNamespaceInputs(ctx, ns)
	if err != nil {
		return err
	}
	wl := boundWorkload{ns: ns, kind: foundKind, name: wlName, template: tpl}
	bindVal, bErr := resolveBinding(wl, pods, profiles, rsOwners)
	if bErr != nil {
		return bErr
	}
	if bindVal == "" {
		return nil
	}

	var nodeStatuses []unstructured.Unstructured
	if nsList, nErr := c.dyn.Resource(NodeStatusGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); nErr == nil && nsList != nil {
		nodeStatuses = nsList.Items
	}
	readyNodes := c.listReadyNodeLSMs(ctx, nodeStatuses)
	wlAA, wlSel := resolveWorkloadLSMs(wl, pods, readyNodes, rsOwners, hasAA, hasSel)
	if !wlAA && !wlSel {
		return nil
	}

	rpCache := map[string]*sbob.RuntimeProfile{}
	for _, ct := range wl.template.Spec.Containers {
		if ctr != "" && ct.Name != ctr {
			continue
		}
		if _, err := c.stageContainer(ctx, wl, ct, bindVal, profiles, wlAA, wlSel, rpCache); err != nil {
			return fmt.Errorf("%s/%s/%s (%s): %w", wl.ns, wl.kind, wl.name, ct.Name, err)
		}
	}
	return nil
}

func (c *Controller) reconcileSingleAttachment(ctx context.Context, ns, attName string) (AttachmentOutcome, bool, error) {
	hasAA, aaErr := c.resourceServed(ctx, AppArmorProfileGVR)
	if aaErr != nil {
		return AttachmentOutcome{}, false, aaErr
	}
	hasSel, selErr := c.resourceServed(ctx, SELinuxProfileGVR)
	if selErr != nil {
		return AttachmentOutcome{}, false, selErr
	}
	if !hasAA && !hasSel {
		return AttachmentOutcome{}, false, nil
	}

	attObj, err := c.dyn.Resource(AppArmorAttachmentGVR).Namespace(ns).Get(ctx, attName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return AttachmentOutcome{}, false, nil
		}
		return AttachmentOutcome{}, false, err
	}

	excluded := DefaultExcludedNamespaces()
	isExcluded := func(n string) bool {
		return excluded[n] || (c.skipNamespace != nil && c.skipNamespace(n))
	}

	pods, profiles, rsOwners, err := c.loadNamespaceInputs(ctx, ns)
	if err != nil {
		return AttachmentOutcome{}, true, err
	}
	var nodeStatuses []unstructured.Unstructured
	if nsList, nErr := c.dyn.Resource(NodeStatusGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); nErr == nil && nsList != nil {
		nodeStatuses = nsList.Items
	}
	readyNodes := c.listReadyNodeLSMs(ctx, nodeStatuses)
	rpCache := map[string]*sbob.RuntimeProfile{}
	out, recErr := c.reconcileAttachment(
		ctx,
		attObj,
		hasAA,
		hasSel,
		nodeStatuses,
		readyNodes,
		isExcluded,
		map[string][]corev1.Pod{ns: pods},
		map[string][]*sbob.RuntimeProfile{ns: profiles},
		rsOwners,
		rpCache,
	)
	if recErr != nil {
		return out, true, recErr
	}
	return out, true, nil
}
