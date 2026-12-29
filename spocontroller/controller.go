package spocontroller

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/k8sstormcenter/sbob-go/conventions"
	sbob "github.com/k8sstormcenter/sbob-go/profile"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/operator/config"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

const (
	DefaultReconcileInterval   = 15 * time.Second
	DefaultGCGracePeriod       = 10 * time.Minute
	BindingLabel               = conventions.LabelUserDefinedProfile
	AnnotationAppArmorOverride = "sbob.k8sstormcenter.io/apparmor-override"
	AnnotationSELinuxOverride  = "sbob.k8sstormcenter.io/selinux-override"
)

var (
	AppArmorProfileGVR = schema.GroupVersionResource{
		Group:    "security-profiles-operator.x-k8s.io",
		Version:  "v1",
		Resource: "apparmorprofiles",
	}
	SELinuxProfileGVR = schema.GroupVersionResource{
		Group:    "security-profiles-operator.x-k8s.io",
		Version:  "v1",
		Resource: "selinuxprofiles",
	}
	NodeStatusGVR = schema.GroupVersionResource{
		Group:    "security-profiles-operator.x-k8s.io",
		Version:  "v1",
		Resource: "securityprofilenodestatuses",
	}
	AppArmorAttachmentGVR = schema.GroupVersionResource{
		Group:    "sbob.k8sstormcenter.io",
		Version:  "v1alpha1",
		Resource: "apparmorattachments",
	}
	RuntimeProfileGVR = schema.GroupVersionResource{
		Group:    "profiles.sbob",
		Version:  "v1beta1",
		Resource: "runtimeprofiles",
	}
)

func DefaultExcludedNamespaces() map[string]bool {
	out := map[string]bool{
		"bob":                        true,
		"cert-manager":               true,
		"clickhouse":                 true,
		"gmp-public":                 true,
		"gmp-system":                 true,
		"ingress-nginx":              true,
		"kube-flannel":               true,
		"kube-node-lease":            true,
		"kube-public":                true,
		"kube-system":                true,
		"kubescape":                  true,
		"local-path-storage":         true,
		"olm":                        true,
		"pl":                         true,
		"px-operator":                true,
		"security-profiles-operator": true,
	}
	if opNS := strings.TrimSpace(os.Getenv("NAMESPACE")); opNS != "" {
		out[opNS] = true
	}
	return out
}

type AttachmentSpec struct {
	WorkloadKind         string
	WorkloadName         string
	Container            string
	Mode                 string
	LocalhostProfile     string
	ExpectedSpecChecksum string
	ExpectedImageDigest  string
}

type AttachmentOutcome struct {
	Namespace            string `json:"namespace"`
	Name                 string `json:"name"`
	Phase                string `json:"phase"`
	AppliedMode          string `json:"appliedMode,omitempty"`
	AppliedProfile       string `json:"appliedProfile,omitempty"`
	VerifiedImageDigest  string `json:"verifiedImageDigest,omitempty"`
	VerifiedSpecChecksum string `json:"verifiedSpecChecksum,omitempty"`
	Patched              bool   `json:"patched"`
	Message              string `json:"message,omitempty"`
}

type TickResult struct {
	SPOAvailable    bool                `json:"spoAvailable"`
	WorkloadsStaged int                 `json:"workloadsStaged"`
	ProfilesDeleted int                 `json:"profilesDeleted"`
	StageErrors     []string            `json:"stageErrors,omitempty"`
	ReconcileErrors []string            `json:"reconcileErrors,omitempty"`
	Attachments     []AttachmentOutcome `json:"attachments,omitempty"`
}

type Controller struct {
	k8s           kubernetes.Interface
	dyn           dynamic.Interface
	cfg           config.SPOControllerConfig
	skipNamespace func(string) bool
	now           func() time.Time
	stepMu        sync.Mutex
	followupCh    chan struct{}
}

func NewController(
	k8sClient kubernetes.Interface,
	dynClient dynamic.Interface,
	cfg config.SPOControllerConfig,
	skipNamespace func(string) bool,
) *Controller {
	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = DefaultReconcileInterval
	}
	if cfg.GCGracePeriod <= 0 {
		cfg.GCGracePeriod = DefaultGCGracePeriod
	}
	return &Controller{
		k8s:           k8sClient,
		dyn:           dynClient,
		cfg:           cfg,
		skipNamespace: skipNamespace,
		now:           time.Now,
		followupCh:    make(chan struct{}, 1),
	}
}

func (c *Controller) NotifyFollowup() {
	if c == nil || c.followupCh == nil {
		return
	}
	select {
	case c.followupCh <- struct{}{}:
	default:
	}
}

func (c *Controller) Start(ctx context.Context) {
	if c == nil || c.k8s == nil || c.dyn == nil {
		return
	}
	logger.L().Info("starting SPO LSM profile controller",
		helpers.String("interval", c.cfg.ReconcileInterval.String()),
		helpers.String("gcGrace", c.cfg.GCGracePeriod.String()))

	c.runTick(ctx)
	ticker := time.NewTicker(c.cfg.ReconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.followupCh:
			c.runFollowupTicks(ctx)
		case <-ticker.C:
			c.runTick(ctx)
		}
	}
}

func (c *Controller) runFollowupTicks(ctx context.Context) {
	for _, wait := range []time.Duration{1500 * time.Millisecond, 2000 * time.Millisecond, 3000 * time.Millisecond} {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		tickCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		res, err := c.Step(tickCtx)
		cancel()
		if err != nil {
			continue
		}
		allApplied := len(res.Attachments) > 0
		for _, att := range res.Attachments {
			if att.Phase != "Applied" {
				allApplied = false
				break
			}
		}
		if allApplied {
			return
		}
	}
}

func (c *Controller) runTick(ctx context.Context) {
	tickCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := c.Step(tickCtx)
	if err != nil && ctx.Err() == nil {
		logger.L().Ctx(ctx).Warning("SPO LSM controller reconcile tick failed", helpers.Error(err))
		return
	}
	for _, sErr := range res.StageErrors {
		logger.L().Ctx(ctx).Warning("SPO LSM stage warning", helpers.String("detail", sErr))
	}
	for _, rErr := range res.ReconcileErrors {
		logger.L().Ctx(ctx).Warning("SPO LSM attachment reconcile warning", helpers.String("detail", rErr))
	}
}

func (c *Controller) Step(ctx context.Context) (TickResult, error) {
	c.stepMu.Lock()
	defer c.stepMu.Unlock()
	hasAA, aaErr := c.resourceServed(ctx, AppArmorProfileGVR)
	if aaErr != nil {
		return TickResult{}, aaErr
	}
	hasSel, selErr := c.resourceServed(ctx, SELinuxProfileGVR)
	if selErr != nil {
		return TickResult{}, selErr
	}
	if !hasAA && !hasSel {
		return TickResult{SPOAvailable: false}, nil
	}

	excluded := DefaultExcludedNamespaces()
	isExcluded := func(ns string) bool {
		if excluded[ns] {
			return true
		}
		return c.skipNamespace != nil && c.skipNamespace(ns)
	}

	var nodeStatuses []unstructured.Unstructured
	if nsList, nErr := c.dyn.Resource(NodeStatusGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); nErr == nil && nsList != nil {
		nodeStatuses = nsList.Items
	}

	rpCache := map[string]*sbob.RuntimeProfile{}
	keepProfiles := map[string]bool{}
	readyNodes := c.listReadyNodeLSMs(ctx, nodeStatuses)
	staged, stageErrs, podsByNS, profilesByNS, rsOwners, err := c.stageBoundWorkloads(ctx, hasAA, hasSel, readyNodes, isExcluded, keepProfiles, rpCache)
	if err != nil {
		return TickResult{SPOAvailable: true}, err
	}

	out := TickResult{
		SPOAvailable:    true,
		WorkloadsStaged: staged,
		StageErrors:     stageErrs,
	}

	attList, err := c.dyn.Resource(AppArmorAttachmentGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) {
		return out, fmt.Errorf("listing AppArmorAttachments: %w", err)
	}
	if attList != nil && len(attList.Items) > 0 {
		for i := range attList.Items {
			item := &attList.Items[i]
			if sp, _, _ := unstructured.NestedString(item.Object, "spec", "localhostProfile"); sp != "" {
				keepProfiles[sp] = true
			}
			res, recErr := c.reconcileAttachment(ctx, item, hasAA, hasSel, nodeStatuses, readyNodes, isExcluded, podsByNS, profilesByNS, rsOwners, rpCache)
			if recErr != nil {
				out.ReconcileErrors = append(out.ReconcileErrors, fmt.Sprintf("%s/%s: %v", item.GetNamespace(), item.GetName(), recErr))
				out.Attachments = append(out.Attachments, AttachmentOutcome{
					Namespace: item.GetNamespace(),
					Name:      item.GetName(),
					Phase:     "Error",
					Message:   recErr.Error(),
				})
				continue
			}
			out.Attachments = append(out.Attachments, res)
		}
	}

	if len(out.StageErrors) == 0 {
		deleted, gcErr := c.cleanupUnusedProfiles(ctx, hasAA, hasSel, keepProfiles)
		if gcErr != nil {
			return out, gcErr
		}
		out.ProfilesDeleted = deleted
	}
	return out, nil
}

func (c *Controller) resourceServed(ctx context.Context, gvr schema.GroupVersionResource) (bool, error) {
	_, err := c.dyn.Resource(gvr).List(ctx, metav1.ListOptions{Limit: 1})
	if err == nil {
		return true, nil
	}
	if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
		return false, nil
	}
	return false, err
}

type boundWorkload struct {
	ns       string
	kind     string
	name     string
	template corev1.PodTemplateSpec
}

func (c *Controller) stageBoundWorkloads(
	ctx context.Context,
	hasAA, hasSel bool,
	readyNodes map[string]nodeLSMInfo,
	isExcluded func(string) bool,
	keepProfiles map[string]bool,
	rpCache map[string]*sbob.RuntimeProfile,
) (int, []string, map[string][]corev1.Pod, map[string][]*sbob.RuntimeProfile, map[string]string, error) {
	workloads, podsByNS, profilesByNS, rsOwners, err := c.discoverCandidateWorkloads(ctx, isExcluded)
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	staged := 0
	var stageErrs []string
	for _, wl := range workloads {
		bindVal, bErr := resolveBinding(wl, podsByNS[wl.ns], profilesByNS[wl.ns], rsOwners)
		if bErr != nil {
			stageErrs = append(stageErrs, bErr.Error())
			continue
		}
		if bindVal == "" {
			continue
		}
		wlAA, wlSel := resolveWorkloadLSMs(wl, podsByNS[wl.ns], readyNodes, rsOwners, hasAA, hasSel)
		if !wlAA && !wlSel {
			continue
		}
		wlStaged := false
		for _, ct := range wl.template.Spec.Containers {
			id, err := c.stageContainer(ctx, wl, ct, bindVal, profilesByNS[wl.ns], wlAA, wlSel, rpCache)
			if err != nil {
				stageErrs = append(stageErrs, fmt.Sprintf("%s/%s/%s (%s): %v", wl.ns, wl.kind, wl.name, ct.Name, err))
				continue
			}
			wlStaged = true
			if wlAA {
				keepProfiles[id.ComplainName] = true
				keepProfiles[id.EnforceName] = true
			}
			if wlSel {
				keepProfiles[id.SELinuxComplainName] = true
				keepProfiles[id.SELinuxEnforceName] = true
				keepProfiles[id.SELinuxComplainType] = true
				keepProfiles[id.SELinuxEnforceType] = true
			}
		}
		if wlStaged {
			staged++
		}
	}
	return staged, stageErrs, podsByNS, profilesByNS, rsOwners, nil
}

type nodeLSMInfo struct {
	lsm           string
	labels        map[string]string
	unschedulable bool
}

func (c *Controller) listReadyNodeLSMs(ctx context.Context, nodeStatuses []unstructured.Unstructured) map[string]nodeLSMInfo {
	nodes, err := c.k8s.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil || nodes == nil || len(nodes.Items) == 0 {
		return nil
	}
	statusLSM := buildNodeStatusLSMMap(nodeStatuses)
	out := make(map[string]nodeLSMInfo, len(nodes.Items))
	for i := range nodes.Items {
		n := &nodes.Items[i]
		if !isNodeReady(n) {
			continue
		}
		lsm := detectNodeLSM(n, statusLSM)
		if lsm == "" {
			continue
		}
		out[n.Name] = nodeLSMInfo{
			lsm:           lsm,
			labels:        n.Labels,
			unschedulable: n.Spec.Unschedulable,
		}
	}
	return out
}

func buildNodeStatusLSMMap(nodeStatuses []unstructured.Unstructured) map[string]string {
	if len(nodeStatuses) == 0 {
		return nil
	}
	var aaNodes, selNodes map[string]bool
	for i := range nodeStatuses {
		ns := &nodeStatuses[i]
		nodeName, _, _ := unstructured.NestedString(ns.Object, "spec", "nodeName")
		if nodeName == "" {
			continue
		}
		pid := strings.TrimSpace(ns.GetLabels()["spo.x-k8s.io/profile-id"])
		switch {
		case strings.HasPrefix(pid, "SelinuxProfile-"), strings.HasPrefix(pid, "RawSelinuxProfile-"):
			if selNodes == nil {
				selNodes = map[string]bool{}
			}
			selNodes[nodeName] = true
		case strings.HasPrefix(pid, "AppArmorProfile-"):
			if aaNodes == nil {
				aaNodes = map[string]bool{}
			}
			aaNodes[nodeName] = true
		}
	}
	out := map[string]string{}
	for n := range selNodes {
		if !aaNodes[n] {
			out[n] = "selinux"
		}
	}
	for n := range aaNodes {
		if !selNodes[n] {
			out[n] = "apparmor"
		}
	}
	return out
}

func isNodeReady(n *corev1.Node) bool {
	if len(n.Status.Conditions) == 0 {
		return true
	}
	for _, cond := range n.Status.Conditions {
		if cond.Type == corev1.NodeReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return true
}

func detectNodeLSM(n *corev1.Node, statusLSM map[string]string) string {
	for _, k := range []string{"lsm", "security.sbob/lsm"} {
		switch strings.ToLower(strings.TrimSpace(n.Labels[k])) {
		case "apparmor":
			return "apparmor"
		case "selinux":
			return "selinux"
		}
	}
	enableSel := strings.EqualFold(strings.TrimSpace(n.Labels["security.profiles-operator.x-k8s.io/enable-selinux"]), "true")
	enableAA := strings.EqualFold(strings.TrimSpace(n.Labels["security.profiles-operator.x-k8s.io/enable-apparmor"]), "true")
	if enableSel && !enableAA {
		return "selinux"
	}
	if enableAA && !enableSel {
		return "apparmor"
	}
	if observed := statusLSM[n.Name]; observed != "" {
		return observed
	}
	osImg := strings.ToLower(n.Status.NodeInfo.OSImage)
	for _, selSub := range []string{"rocky", "red hat", "rhel", "almalinux", "centos", "fedora", "bottlerocket", "coreos", "oracle linux", "amazon linux"} {
		if strings.Contains(osImg, selSub) {
			return "selinux"
		}
	}
	for _, aaSub := range []string{"ubuntu", "debian", "suse", "sles", "gardenlinux", "container-optimized os"} {
		if strings.Contains(osImg, aaSub) {
			return "apparmor"
		}
	}
	return ""
}

func resolveWorkloadLSMs(wl boundWorkload, nsPods []corev1.Pod, readyNodes map[string]nodeLSMInfo, rsOwners map[string]string, hasAA, hasSel bool) (bool, bool) {
	if len(readyNodes) == 0 {
		return hasAA, hasSel
	}
	var wantAA, wantSel bool
	matchedPod := false
	for i := range nsPods {
		p := &nsPods[i]
		if p.Spec.NodeName == "" || !podOwnedByWorkload(p, wl.kind, wl.name, rsOwners) {
			continue
		}
		if info, ok := readyNodes[p.Spec.NodeName]; ok {
			matchedPod = true
			if info.lsm == "apparmor" {
				wantAA = true
			} else if info.lsm == "selinux" {
				wantSel = true
			}
		}
	}
	if !matchedPod {
		sel := wl.template.Spec.NodeSelector
		for _, info := range readyNodes {
			if info.unschedulable {
				continue
			}
			match := true
			for k, v := range sel {
				if info.labels[k] != v {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			if info.lsm == "apparmor" {
				wantAA = true
			} else if info.lsm == "selinux" {
				wantSel = true
			}
		}
	}
	if !wantAA && !wantSel {
		return hasAA, hasSel
	}
	return hasAA && wantAA, hasSel && wantSel
}

func (c *Controller) discoverCandidateWorkloads(
	ctx context.Context,
	isExcluded func(string) bool,
) ([]boundWorkload, map[string][]corev1.Pod, map[string][]*sbob.RuntimeProfile, map[string]string, error) {
	profilesByNS := map[string][]*sbob.RuntimeProfile{}
	rpList, err := c.dyn.Resource(RuntimeProfileGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) {
		return nil, nil, nil, nil, fmt.Errorf("listing RuntimeProfiles: %w", err)
	}
	if rpList != nil {
		for i := range rpList.Items {
			u := &rpList.Items[i]
			if isExcluded(u.GetNamespace()) {
				continue
			}
			rp, pErr := parseRuntimeProfileUnstructured(u)
			if pErr != nil {
				continue
			}
			profilesByNS[u.GetNamespace()] = append(profilesByNS[u.GetNamespace()], rp)
		}
	}

	podsByNS := map[string][]corev1.Pod{}
	podList, err := c.k8s.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("listing pods: %w", err)
	}
	for i := range podList.Items {
		p := podList.Items[i]
		if !isExcluded(p.Namespace) && p.DeletionTimestamp == nil {
			podsByNS[p.Namespace] = append(podsByNS[p.Namespace], p)
		}
	}

	apps := c.k8s.AppsV1()
	rsOwners := map[string]string{}
	if rss, rsErr := apps.ReplicaSets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); rsErr == nil && rss != nil {
		for i := range rss.Items {
			rs := &rss.Items[i]
			if isExcluded(rs.Namespace) {
				continue
			}
			ownerDep := ""
			for _, ref := range rs.OwnerReferences {
				if strings.EqualFold(ref.Kind, "Deployment") {
					ownerDep = ref.Name
					if ref.Controller != nil && *ref.Controller {
						break
					}
				}
			}
			rsOwners[rs.Namespace+"/"+rs.Name] = ownerDep
		}
	}

	var out []boundWorkload
	deps, err := apps.Deployments(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("listing deployments: %w", err)
	}
	for i := range deps.Items {
		d := &deps.Items[i]
		if !isExcluded(d.Namespace) {
			out = append(out, boundWorkload{ns: d.Namespace, kind: "deployment", name: d.Name, template: d.Spec.Template})
		}
	}
	stss, err := apps.StatefulSets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("listing statefulsets: %w", err)
	}
	for i := range stss.Items {
		s := &stss.Items[i]
		if !isExcluded(s.Namespace) {
			out = append(out, boundWorkload{ns: s.Namespace, kind: "statefulset", name: s.Name, template: s.Spec.Template})
		}
	}
	dss, err := apps.DaemonSets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("listing daemonsets: %w", err)
	}
	for i := range dss.Items {
		d := &dss.Items[i]
		if !isExcluded(d.Namespace) {
			out = append(out, boundWorkload{ns: d.Namespace, kind: "daemonset", name: d.Name, template: d.Spec.Template})
		}
	}
	return out, podsByNS, profilesByNS, rsOwners, nil
}

func resolveBinding(wl boundWorkload, nsPods []corev1.Pod, nsProfiles []*sbob.RuntimeProfile, rsOwners map[string]string) (string, error) {
	if v := strings.TrimSpace(wl.template.Labels[BindingLabel]); v != "" {
		return v, nil
	}
	liveBind := ""
	for i := range nsPods {
		p := &nsPods[i]
		if !podOwnedByWorkload(p, wl.kind, wl.name, rsOwners) {
			continue
		}
		v := strings.TrimSpace(p.Labels[BindingLabel])
		if v == "" {
			continue
		}
		if liveBind != "" && liveBind != v {
			return "", fmt.Errorf("workload %s/%s/%s has conflicting live pod %s values (%q vs %q)", wl.ns, wl.kind, wl.name, BindingLabel, liveBind, v)
		}
		liveBind = v
	}
	if liveBind != "" {
		return liveBind, nil
	}
	found := ""
	for _, rp := range nsProfiles {
		if !isUserAuthored(rp) {
			continue
		}
		l := rp.Metadata.Labels
		if l[conventions.LabelFragmentClass] != conventions.ValueFragmentClassBase {
			continue
		}
		if !strings.EqualFold(l[conventions.LabelWorkloadKind], wl.kind) || l[conventions.LabelWorkloadName] != wl.name {
			continue
		}
		b, wct := l[conventions.LabelBundle], l[conventions.LabelWorkloadContainerName]
		if b == "" || wct == "" {
			continue
		}
		trimmed, ok := strings.CutSuffix(b, "-"+wct)
		if !ok || trimmed == "" {
			continue
		}
		if found != "" && found != trimmed {
			return "", fmt.Errorf("workload %s/%s/%s has conflicting bundle bindings (%q vs %q)", wl.ns, wl.kind, wl.name, found, trimmed)
		}
		found = trimmed
	}
	return found, nil
}

func podOwnedByWorkload(p *corev1.Pod, kind, name string, rsOwners map[string]string) bool {
	for _, ref := range p.OwnerReferences {
		switch strings.ToLower(ref.Kind) {
		case "replicaset":
			if kind == "deployment" {
				if rsOwners != nil {
					if ownerDep, known := rsOwners[p.Namespace+"/"+ref.Name]; known {
						if ownerDep == name {
							return true
						}
						continue
					}
				}
				if idx := strings.LastIndexByte(ref.Name, '-'); idx > 0 && ref.Name[:idx] == name && len(ref.Name)-idx-1 >= 5 {
					return true
				}
			}
		case kind:
			if ref.Name == name {
				return true
			}
		}
	}
	return false
}

func isUserAuthored(rp *sbob.RuntimeProfile) bool {
	if rp == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(rp.Metadata.Annotations[conventions.AnnotationManagedBy]), conventions.ValueManagedByUser)
}

func (c *Controller) hydrateRuntimeProfile(ctx context.Context, ns string, rp *sbob.RuntimeProfile, rpCache map[string]*sbob.RuntimeProfile) (*sbob.RuntimeProfile, error) {
	if rp == nil || c.dyn == nil {
		return rp, nil
	}
	cacheKey := ns + "/" + rp.Metadata.Name
	if rpCache != nil {
		if cached, ok := rpCache[cacheKey]; ok {
			return cached, nil
		}
	}
	fullObj, err := c.dyn.Resource(RuntimeProfileGVR).Namespace(ns).Get(ctx, rp.Metadata.Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("getting RuntimeProfile %s/%s: %w", ns, rp.Metadata.Name, err)
	}
	parsed, err := parseRuntimeProfileUnstructured(fullObj)
	if err != nil {
		return nil, err
	}
	if rpCache != nil {
		rpCache[cacheKey] = parsed
	}
	return parsed, nil
}

func (c *Controller) resolveContainerProfile(ctx context.Context, wl boundWorkload, ctName, bindVal string, nsProfiles []*sbob.RuntimeProfile, rpCache map[string]*sbob.RuntimeProfile) (*sbob.RuntimeProfile, *sbob.RuntimeProfile, string, error) {
	profName := bindVal + "-" + ctName
	byName := make(map[string]*sbob.RuntimeProfile, len(nsProfiles))
	for _, rp := range nsProfiles {
		byName[rp.Metadata.Name] = rp
	}

	var base *sbob.RuntimeProfile
	sourceName := profName
	if direct, ok := byName[profName]; ok {
		if !isUserAuthored(direct) {
			return nil, nil, "", fmt.Errorf("bound RuntimeProfile %s/%s lacks %s=%s", wl.ns, profName, conventions.AnnotationManagedBy, conventions.ValueManagedByUser)
		}
		hydrated, err := c.hydrateRuntimeProfile(ctx, wl.ns, direct, rpCache)
		if err != nil {
			return nil, nil, "", err
		}
		base = hydrated
	} else if bare, ok := byName[bindVal]; ok {
		if !isUserAuthored(bare) {
			return nil, nil, "", fmt.Errorf("bound RuntimeProfile %s/%s lacks %s=%s", wl.ns, bindVal, conventions.AnnotationManagedBy, conventions.ValueManagedByUser)
		}
		hydrated, err := c.hydrateRuntimeProfile(ctx, wl.ns, bare, rpCache)
		if err != nil {
			return nil, nil, "", err
		}
		base = hydrated
		sourceName = bindVal
	} else {
		var frags []*sbob.RuntimeProfile
		hasBase := false
		for _, item := range nsProfiles {
			if item.Metadata.Labels[conventions.LabelBundle] != profName {
				continue
			}
			if !isUserAuthored(item) {
				return nil, nil, "", fmt.Errorf("bound RuntimeProfile fragment %s/%s lacks %s=%s", wl.ns, item.Metadata.Name, conventions.AnnotationManagedBy, conventions.ValueManagedByUser)
			}
			if item.Metadata.Labels[conventions.LabelFragmentClass] == conventions.ValueFragmentClassBase {
				hasBase = true
			}
			hydrated, err := c.hydrateRuntimeProfile(ctx, wl.ns, item, rpCache)
			if err != nil {
				return nil, nil, "", err
			}
			frags = append(frags, hydrated)
		}
		if len(frags) == 0 {
			return nil, nil, "", fmt.Errorf("bound RuntimeProfile %s/%s not found", wl.ns, profName)
		}
		if !hasBase {
			return nil, nil, "", fmt.Errorf("bundle %s/%s has fragments without a base fragment", wl.ns, profName)
		}
		base = mergeRuntimeFragments(frags, profName, wl.ns)
	}

	uiOverlayNames := []string{
		wl.name + "-" + ctName + "-lsm-overlay",
		wl.name + "-" + ctName + "-sbob-overlay",
	}
	var subtractOverlay *sbob.RuntimeProfile
	for _, ovName := range uiOverlayNames {
		ov, ok := byName[ovName]
		if !ok || !isUserAuthored(ov) {
			continue
		}
		hydratedOv, err := c.hydrateRuntimeProfile(ctx, wl.ns, ov, rpCache)
		if err != nil {
			return nil, nil, "", err
		}
		baseClean := stripOverlayAllowedFromSubtract(base, hydratedOv)
		base = mergeRuntimeFragments([]*sbob.RuntimeProfile{baseClean, hydratedOv}, sourceName, wl.ns)
		subtractOverlay = mergeOverlayDelta(subtractOverlay, hydratedOv)
	}
	return base, subtractOverlay, sourceName, nil
}

func stripOverlayAllowedFromSubtract(base, ov *sbob.RuntimeProfile) *sbob.RuntimeProfile {
	if base == nil || base.Spec.Subtract == nil || ov == nil {
		return base
	}
	allowExecs := map[string]bool{}
	for _, e := range ov.Spec.Execs {
		if e.Path != "" {
			allowExecs[e.Path] = true
		}
		if len(e.Args) > 0 && strings.HasPrefix(e.Args[0], "/") {
			allowExecs[e.Args[0]] = true
		}
	}
	allowOpens := map[string]bool{}
	for _, o := range ov.Spec.Opens {
		if o.Path != "" {
			allowOpens[o.Path] = true
		}
	}
	allowCaps := map[string]bool{}
	for _, capStr := range ov.Spec.Capabilities {
		if norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(capStr)), "cap_"); norm != "" {
			allowCaps[norm] = true
		}
	}
	allowListen := map[Port]bool{}
	for _, p := range collectPorts(ov.Spec.Ingress) {
		allowListen[p] = true
	}
	allowConnect := map[Port]bool{}
	for _, p := range collectPorts(ov.Spec.Egress) {
		allowConnect[p] = true
	}
	if len(allowExecs) == 0 && len(allowOpens) == 0 && len(allowCaps) == 0 && len(allowListen) == 0 && len(allowConnect) == 0 {
		return base
	}
	cp := base.Clone()
	sub := cp.Spec.Subtract
	if len(allowExecs) > 0 && len(sub.Execs) > 0 {
		kept := sub.Execs[:0]
		for _, e := range sub.Execs {
			if !allowExecs[e.Path] {
				kept = append(kept, e)
			}
		}
		sub.Execs = kept
	}
	if len(allowOpens) > 0 && len(sub.Opens) > 0 {
		kept := sub.Opens[:0]
		for _, o := range sub.Opens {
			if !allowOpens[o.Path] {
				kept = append(kept, o)
			}
		}
		sub.Opens = kept
	}
	if len(allowCaps) > 0 && len(sub.Capabilities) > 0 {
		kept := sub.Capabilities[:0]
		for _, capStr := range sub.Capabilities {
			norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(capStr)), "cap_")
			if !allowCaps[norm] {
				kept = append(kept, capStr)
			}
		}
		sub.Capabilities = kept
	}
	if len(allowListen) > 0 && len(sub.Ingress) > 0 {
		sub.Ingress = stripPortsFromNeighbors(sub.Ingress, allowListen)
	}
	if len(allowConnect) > 0 && len(sub.Egress) > 0 {
		sub.Egress = stripPortsFromNeighbors(sub.Egress, allowConnect)
	}
	return cp
}

func stripSubtractedFromAllows(prev, delta *sbob.RuntimeProfile) *sbob.RuntimeProfile {
	if prev == nil || delta == nil || delta.Spec.Subtract == nil {
		return prev
	}
	sub := delta.Spec.Subtract
	denyExecs := map[string]bool{}
	for _, e := range sub.Execs {
		if e.Path != "" {
			denyExecs[e.Path] = true
		}
	}
	denyOpens := map[string]bool{}
	for _, o := range sub.Opens {
		if o.Path != "" {
			denyOpens[o.Path] = true
		}
	}
	denyCaps := map[string]bool{}
	for _, capStr := range sub.Capabilities {
		if norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(capStr)), "cap_"); norm != "" {
			denyCaps[norm] = true
		}
	}
	denyListen := map[Port]bool{}
	for _, p := range collectPorts(sub.Ingress) {
		denyListen[p] = true
	}
	denyConnect := map[Port]bool{}
	for _, p := range collectPorts(sub.Egress) {
		denyConnect[p] = true
	}
	if len(denyExecs) == 0 && len(denyOpens) == 0 && len(denyCaps) == 0 && len(denyListen) == 0 && len(denyConnect) == 0 {
		return prev
	}
	cp := prev.Clone()
	if len(denyExecs) > 0 && len(cp.Spec.Execs) > 0 {
		kept := cp.Spec.Execs[:0]
		for _, e := range cp.Spec.Execs {
			if !denyExecs[e.Path] {
				kept = append(kept, e)
			}
		}
		cp.Spec.Execs = kept
	}
	if len(denyOpens) > 0 && len(cp.Spec.Opens) > 0 {
		kept := cp.Spec.Opens[:0]
		for _, o := range cp.Spec.Opens {
			if !denyOpens[o.Path] {
				kept = append(kept, o)
			}
		}
		cp.Spec.Opens = kept
	}
	if len(denyCaps) > 0 && len(cp.Spec.Capabilities) > 0 {
		kept := cp.Spec.Capabilities[:0]
		for _, capStr := range cp.Spec.Capabilities {
			norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(capStr)), "cap_")
			if !denyCaps[norm] {
				kept = append(kept, capStr)
			}
		}
		cp.Spec.Capabilities = kept
	}
	if len(denyListen) > 0 && len(cp.Spec.Ingress) > 0 {
		cp.Spec.Ingress = stripPortsFromNeighbors(cp.Spec.Ingress, denyListen)
	}
	if len(denyConnect) > 0 && len(cp.Spec.Egress) > 0 {
		cp.Spec.Egress = stripPortsFromNeighbors(cp.Spec.Egress, denyConnect)
	}
	return cp
}

func stripPortsFromNeighbors(neighbors []sbob.NetworkNeighbor, drop map[Port]bool) []sbob.NetworkNeighbor {
	var out []sbob.NetworkNeighbor
	for _, n := range neighbors {
		if len(n.Ports) == 0 {
			out = append(out, n)
			continue
		}
		var keptPorts []sbob.NetworkPort
		for _, np := range n.Ports {
			if np.Port == nil {
				keptPorts = append(keptPorts, np)
				continue
			}
			proto := strings.ToLower(np.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			if !drop[Port{Protocol: proto, Number: *np.Port}] {
				keptPorts = append(keptPorts, np)
			}
		}
		if len(keptPorts) > 0 {
			nc := n.Clone()
			nc.Ports = keptPorts
			out = append(out, nc)
		}
	}
	return out
}

func mergeOverlayDelta(prev, delta *sbob.RuntimeProfile) *sbob.RuntimeProfile {
	if prev == nil {
		return delta
	}
	if delta == nil {
		return prev
	}
	cleaned := stripSubtractedFromAllows(stripOverlayAllowedFromSubtract(prev, delta), delta)
	return mergeRuntimeFragments([]*sbob.RuntimeProfile{cleaned, delta}, prev.Metadata.Name, prev.Metadata.Namespace)
}

func mergeRuntimeFragments(frags []*sbob.RuntimeProfile, name, ns string) *sbob.RuntimeProfile {
	sort.Slice(frags, func(i, j int) bool {
		ri := fragmentRank(frags[i].Metadata.Labels[conventions.LabelFragmentClass])
		rj := fragmentRank(frags[j].Metadata.Labels[conventions.LabelFragmentClass])
		if ri != rj {
			return ri < rj
		}
		return frags[i].Metadata.Name < frags[j].Metadata.Name
	})
	out := &sbob.RuntimeProfile{
		Metadata: sbob.Metadata{
			Name:      name,
			Namespace: ns,
			Annotations: map[string]string{
				conventions.AnnotationManagedBy: conventions.ValueManagedByUser,
			},
		},
	}
	var sub sbob.Subtract
	hasSub := false
	for _, f := range frags {
		if f == nil {
			continue
		}
		out.Spec.Execs = append(out.Spec.Execs, f.Spec.Execs...)
		out.Spec.Opens = append(out.Spec.Opens, f.Spec.Opens...)
		out.Spec.Capabilities = append(out.Spec.Capabilities, f.Spec.Capabilities...)
		out.Spec.Ingress = append(out.Spec.Ingress, f.Spec.Ingress...)
		out.Spec.Egress = append(out.Spec.Egress, f.Spec.Egress...)
		out.Spec.Syscalls = append(out.Spec.Syscalls, f.Spec.Syscalls...)
		if f.Spec.Subtract != nil {
			hasSub = true
			sub.Execs = append(sub.Execs, f.Spec.Subtract.Execs...)
			sub.Opens = append(sub.Opens, f.Spec.Subtract.Opens...)
			sub.Capabilities = append(sub.Capabilities, f.Spec.Subtract.Capabilities...)
			sub.Ingress = append(sub.Ingress, f.Spec.Subtract.Ingress...)
			sub.Egress = append(sub.Egress, f.Spec.Subtract.Egress...)
		}
	}
	if hasSub {
		out.Spec.Subtract = &sub
	}
	deduplicateRuntimeProfileSpec(out)
	return out
}

func deduplicateRuntimeProfileSpec(rp *sbob.RuntimeProfile) {
	if rp == nil {
		return
	}
	if len(rp.Spec.Execs) > 1 {
		seenExec := map[string]bool{}
		kept := rp.Spec.Execs[:0]
		for _, e := range rp.Spec.Execs {
			if len(e.Args) == 0 && e.ArgsRegex == "" {
				if seenExec[e.Path] {
					continue
				}
				seenExec[e.Path] = true
			}
			kept = append(kept, e)
		}
		rp.Spec.Execs = kept
	}
	if len(rp.Spec.Opens) > 1 {
		type openAcc struct {
			idx   int
			read  bool
			write bool
			mmap  bool
			dir   bool
		}
		byPath := map[string]*openAcc{}
		var kept []sbob.OpenCall
		for _, o := range rp.Spec.Opens {
			if len(o.Processes) > 0 {
				kept = append(kept, o)
				continue
			}
			acc := byPath[o.Path]
			if acc == nil {
				acc = &openAcc{idx: len(kept)}
				byPath[o.Path] = acc
				kept = append(kept, sbob.OpenCall{Path: o.Path})
			}
			for _, fl := range o.Flags {
				switch {
				case writeFlags[fl]:
					acc.write = true
				case fl == "MAPPED":
					acc.mmap = true
				case fl == "O_DIRECTORY":
					acc.dir = true
				}
				if fl == "O_RDONLY" || fl == "O_RDWR" || fl == "read" {
					acc.read = true
				}
			}
			if !acc.write && !acc.mmap && !acc.dir {
				acc.read = true
			}
		}
		for p, acc := range byPath {
			var flags []string
			if acc.read && acc.write {
				flags = append(flags, "O_RDWR")
			} else if acc.write {
				flags = append(flags, "O_WRONLY")
			} else if acc.read {
				flags = append(flags, "O_RDONLY")
			}
			if acc.mmap {
				flags = append(flags, "MAPPED")
			}
			if acc.dir {
				flags = append(flags, "O_DIRECTORY")
			}
			kept[acc.idx] = sbob.OpenCall{Path: p, Flags: flags}
		}
		rp.Spec.Opens = kept
	}
	if len(rp.Spec.Capabilities) > 1 {
		seenCap := map[string]bool{}
		kept := rp.Spec.Capabilities[:0]
		for _, c := range rp.Spec.Capabilities {
			n := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c)), "cap_")
			if n == "" || seenCap[n] {
				continue
			}
			seenCap[n] = true
			kept = append(kept, c)
		}
		rp.Spec.Capabilities = kept
	}
	if rp.Spec.Subtract != nil {
		sub := rp.Spec.Subtract
		if len(sub.Execs) > 1 {
			seen := map[string]bool{}
			kept := sub.Execs[:0]
			for _, e := range sub.Execs {
				if len(e.Args) == 0 && e.ArgsRegex == "" {
					if seen[e.Path] {
						continue
					}
					seen[e.Path] = true
				}
				kept = append(kept, e)
			}
			sub.Execs = kept
		}
		if len(sub.Opens) > 1 {
			seen := map[string]bool{}
			kept := sub.Opens[:0]
			for _, o := range sub.Opens {
				if len(o.Processes) == 0 {
					if seen[o.Path] {
						continue
					}
					seen[o.Path] = true
				}
				kept = append(kept, o)
			}
			sub.Opens = kept
		}
		if len(sub.Capabilities) > 1 {
			seen := map[string]bool{}
			kept := sub.Capabilities[:0]
			for _, c := range sub.Capabilities {
				n := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c)), "cap_")
				if n == "" || seen[n] {
					continue
				}
				seen[n] = true
				kept = append(kept, c)
			}
			sub.Capabilities = kept
		}
	}
}

func fragmentRank(cls string) int {
	switch cls {
	case conventions.ValueFragmentClassBase:
		return 0
	case conventions.ValueFragmentClassOverlay:
		return 1
	case conventions.ValueFragmentClassAdmission:
		return 2
	default:
		return 3
	}
}

func parseRuntimeProfileUnstructured(u *unstructured.Unstructured) (*sbob.RuntimeProfile, error) {
	normalized := normalizeOverlaySpecShapes(u.Object)
	raw, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	var rp sbob.RuntimeProfile
	if err := json.Unmarshal(raw, &rp); err != nil {
		return nil, err
	}
	var uiOverlay struct {
		Spec struct {
			Files []struct {
				Path         string   `json:"path"`
				Capabilities []string `json:"capabilities"`
			} `json:"files"`
			Ports    []string `json:"ports"`
			Subtract *struct {
				Files []struct {
					Path string `json:"path"`
				} `json:"files"`
				Ports []string `json:"ports"`
			} `json:"subtract"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &uiOverlay); err == nil {
		for _, f := range uiOverlay.Spec.Files {
			if f.Path == "" {
				continue
			}
			var flags []string
			for _, capStr := range f.Capabilities {
				switch strings.ToLower(strings.TrimSpace(capStr)) {
				case "write", "w":
					flags = append(flags, "O_WRONLY")
				case "read", "r":
					flags = append(flags, "O_RDONLY")
				case "rw":
					flags = append(flags, "O_RDWR")
				case "map", "mr":
					flags = append(flags, "MAPPED")
				}
			}
			if len(flags) == 0 {
				flags = []string{"O_RDONLY"}
			}
			rp.Spec.Opens = append(rp.Spec.Opens, sbob.OpenCall{Path: f.Path, Flags: flags})
		}
		for _, pStr := range uiOverlay.Spec.Ports {
			if p, dir, ok := parseOverlayPortSpec(pStr); ok {
				portNum := p.Number
				proto := strings.ToUpper(p.Protocol)
				nn := sbob.NetworkNeighbor{
					Ports: []sbob.NetworkPort{{Protocol: proto, Port: &portNum}},
				}
				if dir == "connect" {
					rp.Spec.Egress = append(rp.Spec.Egress, nn)
				} else {
					rp.Spec.Ingress = append(rp.Spec.Ingress, nn)
				}
			}
		}
		if uiOverlay.Spec.Subtract != nil {
			if len(uiOverlay.Spec.Subtract.Files) > 0 {
				if rp.Spec.Subtract == nil {
					rp.Spec.Subtract = &sbob.Subtract{}
				}
				for _, sf := range uiOverlay.Spec.Subtract.Files {
					if sf.Path != "" {
						rp.Spec.Subtract.Opens = append(rp.Spec.Subtract.Opens, sbob.OpenCall{Path: sf.Path})
					}
				}
			}
			if len(uiOverlay.Spec.Subtract.Ports) > 0 {
				if rp.Spec.Subtract == nil {
					rp.Spec.Subtract = &sbob.Subtract{}
				}
				for _, pStr := range uiOverlay.Spec.Subtract.Ports {
					if p, dir, ok := parseOverlayPortSpec(pStr); ok {
						portNum := p.Number
						proto := strings.ToUpper(p.Protocol)
						nn := sbob.NetworkNeighbor{
							Ports: []sbob.NetworkPort{{Protocol: proto, Port: &portNum}},
						}
						switch dir {
						case "connect":
							rp.Spec.Subtract.Egress = append(rp.Spec.Subtract.Egress, nn)
						case "listen":
							rp.Spec.Subtract.Ingress = append(rp.Spec.Subtract.Ingress, nn)
						default:
							rp.Spec.Subtract.Ingress = append(rp.Spec.Subtract.Ingress, nn)
							rp.Spec.Subtract.Egress = append(rp.Spec.Subtract.Egress, nn)
						}
					}
				}
			}
		}
	}
	return &rp, nil
}

func normalizeOverlaySpecShapes(obj map[string]any) map[string]any {
	spec, ok := obj["spec"].(map[string]any)
	if !ok {
		return obj
	}
	specCopy := coerceExecSliceInMap(spec)
	if sub, sOk := specCopy["subtract"].(map[string]any); sOk {
		subCopy := coerceExecSliceInMap(sub)
		if !reflect.DeepEqual(subCopy, sub) {
			if reflect.DeepEqual(specCopy, spec) {
				specCopy = shallowCopyAnyMap(spec)
			}
			specCopy["subtract"] = subCopy
		}
	}
	if reflect.DeepEqual(specCopy, spec) {
		return obj
	}
	root := shallowCopyAnyMap(obj)
	root["spec"] = specCopy
	return root
}

func coerceExecSliceInMap(m map[string]any) map[string]any {
	rawExecs, ok := m["execs"].([]any)
	if !ok || len(rawExecs) == 0 {
		return m
	}
	hasString := false
	for _, item := range rawExecs {
		if _, isStr := item.(string); isStr {
			hasString = true
			break
		}
	}
	if !hasString {
		return m
	}
	converted := make([]any, 0, len(rawExecs))
	for _, item := range rawExecs {
		if s, isStr := item.(string); isStr {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				converted = append(converted, map[string]any{"path": trimmed})
			}
			continue
		}
		converted = append(converted, item)
	}
	cp := shallowCopyAnyMap(m)
	cp["execs"] = converted
	return cp
}

func shallowCopyAnyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func parsePortSpec(raw string) (Port, bool) {
	p, _, ok := parseOverlayPortSpec(raw)
	return p, ok
}

func parseOverlayPortSpec(raw string) (Port, string, bool) {
	s := strings.TrimSpace(raw)
	if proto, numStr, ok := strings.Cut(s, "/"); ok {
		n, err := strconv.Atoi(strings.TrimSpace(numStr))
		if err != nil || n <= 0 || n > 65535 {
			return Port{}, "", false
		}
		p := strings.ToLower(strings.TrimSpace(proto))
		if p != "tcp" && p != "udp" {
			return Port{}, "", false
		}
		return Port{Protocol: p, Number: int32(n)}, "", true
	}
	fields := strings.Fields(s)
	if len(fields) == 3 {
		p := strings.ToLower(fields[0])
		dir := strings.ToLower(fields[1])
		numStr := strings.TrimPrefix(fields[2], ":")
		n, err := strconv.Atoi(numStr)
		if err == nil && n > 0 && n <= 65535 && (p == "tcp" || p == "udp") && (dir == "listen" || dir == "connect") {
			return Port{Protocol: p, Number: int32(n)}, dir, true
		}
	}
	return Port{}, "", false
}

func parseAttachmentLSMOverrides(attObj *unstructured.Unstructured) (*LSMOverrideSpec, *LSMOverrideSpec) {
	if attObj == nil {
		return nil, nil
	}
	ann := attObj.GetAnnotations()
	if len(ann) == 0 {
		return nil, nil
	}
	var aaOv, selOv *LSMOverrideSpec
	if raw := strings.TrimSpace(ann[AnnotationAppArmorOverride]); raw != "" {
		var parsed LSMOverrideSpec
		if json.Unmarshal([]byte(raw), &parsed) == nil && !IsEmptyLSMOverride(&parsed) {
			aaOv = &parsed
		}
	}
	if raw := strings.TrimSpace(ann[AnnotationSELinuxOverride]); raw != "" {
		var parsed LSMOverrideSpec
		if json.Unmarshal([]byte(raw), &parsed) == nil && !IsEmptyLSMOverride(&parsed) {
			selOv = &parsed
		}
	}
	return aaOv, selOv
}

func (c *Controller) getAttachmentLSMOverrides(ctx context.Context, ns, wlName, ctName string) (*LSMOverrideSpec, *LSMOverrideSpec) {
	if c == nil || c.dyn == nil {
		return nil, nil
	}
	attObj, err := c.dyn.Resource(AppArmorAttachmentGVR).Namespace(ns).Get(ctx, wlName+"-"+ctName, metav1.GetOptions{})
	if err != nil || attObj == nil {
		return nil, nil
	}
	return parseAttachmentLSMOverrides(attObj)
}

func (c *Controller) stageContainer(
	ctx context.Context,
	wl boundWorkload,
	ct corev1.Container,
	bindVal string,
	nsProfiles []*sbob.RuntimeProfile,
	hasAA, hasSel bool,
	rpCache map[string]*sbob.RuntimeProfile,
) (ProfileIdentity, error) {
	rp, subOverlay, sourceName, err := c.resolveContainerProfile(ctx, wl, ct.Name, bindVal, nsProfiles, rpCache)
	if err != nil {
		return ProfileIdentity{}, err
	}
	mBase := FromProfile(rp, subOverlay)
	aaOv, selOv := c.getAttachmentLSMOverrides(ctx, wl.ns, wl.name, ct.Name)
	mAA := ApplyLSMOverride(mBase, aaOv)
	mSel := ApplyLSMOverride(mBase, selOv)

	target := WorkloadTarget{
		Namespace: wl.ns,
		Kind:      wl.kind,
		Workload:  wl.name,
		Container: ct.Name,
	}
	specHexAA, err := ComputeSpecSHA256(mAA)
	if err != nil {
		return ProfileIdentity{}, err
	}
	idAA, err := BuildProfileIdentity(target, specHexAA, wl.ns+"/"+sourceName, c.cfg.SPOVersion)
	if err != nil {
		return ProfileIdentity{}, err
	}
	specHexSel, err := ComputeSpecSHA256(mSel)
	if err != nil {
		return ProfileIdentity{}, err
	}
	idSel, err := BuildProfileIdentity(target, specHexSel, wl.ns+"/"+sourceName, c.cfg.SPOVersion)
	if err != nil {
		return ProfileIdentity{}, err
	}

	if hasAA {
		if err := c.ensureAppArmorCR(ctx, mAA, idAA, idAA.ComplainName, true); err != nil {
			return ProfileIdentity{}, err
		}
		if err := c.ensureAppArmorCR(ctx, mAA, idAA, idAA.EnforceName, false); err != nil {
			return ProfileIdentity{}, err
		}
	}
	if hasSel {
		if err := c.ensureSELinuxCR(ctx, mSel, idSel, idSel.SELinuxComplainName, true); err != nil {
			return ProfileIdentity{}, err
		}
		if err := c.ensureSELinuxCR(ctx, mSel, idSel, idSel.SELinuxEnforceName, false); err != nil {
			return ProfileIdentity{}, err
		}
	}
	outID := idAA
	outID.SELinuxComplainName = idSel.SELinuxComplainName
	outID.SELinuxEnforceName = idSel.SELinuxEnforceName
	outID.SELinuxComplainBlock = idSel.SELinuxComplainBlock
	outID.SELinuxEnforceBlock = idSel.SELinuxEnforceBlock
	outID.SELinuxComplainType = idSel.SELinuxComplainType
	outID.SELinuxEnforceType = idSel.SELinuxEnforceType
	return outID, nil
}

func (c *Controller) ensureAppArmorCR(ctx context.Context, m *Model, id ProfileIdentity, name string, complain bool) error {
	desired, err := BuildAppArmorUnstructured(m, id, name, complain)
	if err != nil {
		return err
	}
	return c.ensureSPOProfileCR(ctx, AppArmorProfileGVR, "AppArmorProfile", id.Target, name, desired, []string{"mode", "abstract"})
}

func (c *Controller) ensureSELinuxCR(ctx context.Context, m *Model, id ProfileIdentity, crName string, complain bool) error {
	desired, err := BuildSELinuxUnstructured(m, id, crName, complain)
	if err != nil {
		return err
	}
	return c.ensureSPOProfileCR(ctx, SELinuxProfileGVR, "SelinuxProfile", id.Target, crName, desired, []string{"mode", "inherit", "allow"})
}

func (c *Controller) ensureSPOProfileCR(
	ctx context.Context,
	gvr schema.GroupVersionResource,
	kindLabel string,
	target WorkloadTarget,
	crName string,
	desired *unstructured.Unstructured,
	managedSpecKeys []string,
) error {
	for attempt := 0; attempt < 4; attempt++ {
		existing, err := c.dyn.Resource(gvr).Get(ctx, crName, metav1.GetOptions{})
		if err == nil {
			if cErr := CheckProfileCollision(target, crName, existing.GetAnnotations()); cErr != nil {
				return cErr
			}
			existingSpec, _ := existing.Object["spec"].(map[string]any)
			desiredSpec, _ := desired.Object["spec"].(map[string]any)
			mergedSpec, specDiff := mergeManagedSpecFields(existingSpec, desiredSpec, managedSpecKeys)
			mergedAnn, annChanged := mergeDesiredStringMap(existing.GetAnnotations(), desired.GetAnnotations())
			mergedLbl, lblChanged := mergeDesiredStringMap(existing.GetLabels(), desired.GetLabels())
			if !specDiff && !annChanged && !lblChanged {
				return nil
			}
			cp := existing.DeepCopy()
			cp.Object["spec"] = mergedSpec
			cp.SetAnnotations(mergedAnn)
			cp.SetLabels(mergedLbl)
			_, uErr := c.dyn.Resource(gvr).Update(ctx, cp, metav1.UpdateOptions{})
			if apierrors.IsConflict(uErr) && attempt < 3 {
				continue
			}
			if uErr != nil {
				return fmt.Errorf("updating %s %s: %w", kindLabel, crName, uErr)
			}
			return nil
		}
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("getting %s %s: %w", kindLabel, crName, err)
		}
		_, err = c.dyn.Resource(gvr).Create(ctx, desired, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			if attempt < 3 {
				continue
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("creating %s %s: %w", kindLabel, crName, err)
		}
		return nil
	}
	return nil
}

func mergeManagedSpecFields(existing, desired map[string]any, managedKeys []string) (map[string]any, bool) {
	if existing == nil {
		return shallowCopyAnyMap(desired), true
	}
	changed := false
	for _, k := range managedKeys {
		dv, dHas := desired[k]
		ev, eHas := existing[k]
		if dHas != eHas || (dHas && !reflect.DeepEqual(ev, dv)) {
			changed = true
			break
		}
	}
	if !changed {
		return existing, false
	}
	out := shallowCopyAnyMap(existing)
	for _, k := range managedKeys {
		if dv, dHas := desired[k]; dHas {
			out[k] = dv
		} else {
			delete(out, k)
		}
	}
	return out, true
}

func mergeDesiredStringMap(existing, desired map[string]string) (map[string]string, bool) {
	if len(desired) == 0 {
		return existing, false
	}
	changed := false
	for k, v := range desired {
		if cur, ok := existing[k]; !ok || cur != v {
			changed = true
			break
		}
	}
	if !changed {
		return existing, false
	}
	out := make(map[string]string, len(existing)+len(desired))
	for k, v := range existing {
		out[k] = v
	}
	for k, v := range desired {
		out[k] = v
	}
	return out, true
}

func (c *Controller) reconcileAttachment(
	ctx context.Context,
	obj *unstructured.Unstructured,
	hasAA, hasSel bool,
	nodeStatuses []unstructured.Unstructured,
	readyNodes map[string]nodeLSMInfo,
	isExcluded func(string) bool,
	podsByNS map[string][]corev1.Pod,
	profilesByNS map[string][]*sbob.RuntimeProfile,
	rsOwners map[string]string,
	rpCache map[string]*sbob.RuntimeProfile,
) (AttachmentOutcome, error) {
	ns := obj.GetNamespace()
	name := obj.GetName()
	if isExcluded(ns) {
		out := blockedOutcome(ns, name, fmt.Sprintf("namespace %s is excluded from LSM attachment reconciliation", ns))
		return out, c.writeAttachmentStatus(ctx, obj, out)
	}
	spec, vErr := parseAttachmentSpec(obj)
	if vErr != nil {
		out := blockedOutcome(ns, name, vErr.Error())
		return out, c.writeAttachmentStatus(ctx, obj, out)
	}
	out, err := c.applyValidatedAttachment(ctx, obj, ns, name, spec, hasAA, hasSel, nodeStatuses, readyNodes, podsByNS[ns], profilesByNS[ns], rsOwners, rpCache)
	if err != nil {
		return out, err
	}
	return out, c.writeAttachmentStatus(ctx, obj, out)
}

func parseAttachmentSpec(obj *unstructured.Unstructured) (AttachmentSpec, error) {
	kind, _, _ := unstructured.NestedString(obj.Object, "spec", "workloadRef", "kind")
	wlName, _, _ := unstructured.NestedString(obj.Object, "spec", "workloadRef", "name")
	ct, _, _ := unstructured.NestedString(obj.Object, "spec", "container")
	rawMode, _, _ := unstructured.NestedString(obj.Object, "spec", "mode")
	prof, _, _ := unstructured.NestedString(obj.Object, "spec", "localhostProfile")
	sum, _, _ := unstructured.NestedString(obj.Object, "spec", "expectedSpecChecksum")
	rawDigest, _, _ := unstructured.NestedString(obj.Object, "spec", "expectedImageDigest")
	canonKind, err := canonicalWorkloadKind(kind)
	if err != nil {
		return AttachmentSpec{}, err
	}
	var mode string
	switch strings.ToLower(strings.TrimSpace(rawMode)) {
	case "complain":
		mode = "Complain"
	case "enforce":
		mode = "Enforce"
	case "off":
		mode = "Off"
	default:
		return AttachmentSpec{}, fmt.Errorf("unsupported attachment mode %q: want Complain, Enforce, or Off", rawMode)
	}
	if strings.TrimSpace(wlName) == "" || strings.TrimSpace(ct) == "" || (mode != "Off" && strings.TrimSpace(prof) == "") {
		return AttachmentSpec{}, fmt.Errorf("spec requires workloadRef.name, container, and localhostProfile")
	}
	var canonDigest string
	if strings.TrimSpace(rawDigest) != "" {
		canonDigest = CanonicalImageDigest(rawDigest)
		if canonDigest == "" {
			return AttachmentSpec{}, fmt.Errorf("invalid expectedImageDigest %q: want sha256:<64-hex>", rawDigest)
		}
	}
	return AttachmentSpec{
		WorkloadKind:         canonKind,
		WorkloadName:         strings.TrimSpace(wlName),
		Container:            strings.TrimSpace(ct),
		Mode:                 mode,
		LocalhostProfile:     strings.TrimSpace(prof),
		ExpectedSpecChecksum: strings.TrimSpace(sum),
		ExpectedImageDigest:  canonDigest,
	}, nil
}

func CanonicalImageDigest(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	idx := strings.LastIndex(s, "sha256:")
	if idx < 0 {
		return ""
	}
	cand := s[idx:]
	if len(cand) != len("sha256:")+spoSHA256HexLen {
		return ""
	}
	for i := len("sha256:"); i < len(cand); i++ {
		c := cand[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return cand
}

func resolveContainerImageDigest(
	tpl corev1.PodTemplateSpec,
	ctrName string,
	pods []corev1.Pod,
	kind, wlName string,
	rsOwners map[string]string,
) (string, string) {
	var targetImg string
	for i := range tpl.Spec.Containers {
		if tpl.Spec.Containers[i].Name == ctrName {
			targetImg = tpl.Spec.Containers[i].Image
			break
		}
	}
	collectFromPods := func(matchTemplateImage bool) []string {
		seen := map[string]bool{}
		for i := range pods {
			p := &pods[i]
			if p.DeletionTimestamp != nil || !podOwnedByWorkload(p, kind, wlName, rsOwners) {
				continue
			}
			if matchTemplateImage && podContainerSpecImage(p, ctrName) != targetImg {
				continue
			}
			for j := range p.Status.ContainerStatuses {
				cs := &p.Status.ContainerStatuses[j]
				if cs.Name != ctrName {
					continue
				}
				d := CanonicalImageDigest(cs.ImageID)
				if d == "" {
					d = CanonicalImageDigest(cs.Image)
				}
				if d != "" {
					seen[d] = true
				}
			}
		}
		return sortedKeys(seen)
	}
	digests := collectFromPods(true)
	if len(digests) == 0 {
		digests = collectFromPods(false)
	}
	if len(digests) > 1 {
		return "", fmt.Sprintf("live pods for %s/%s container %s report conflicting image digests (%s)", kind, wlName, ctrName, strings.Join(digests, ", "))
	}
	if len(digests) == 1 {
		return digests[0], ""
	}
	return CanonicalImageDigest(targetImg), ""
}

func podContainerSpecImage(p *corev1.Pod, ctrName string) string {
	for i := range p.Spec.Containers {
		if p.Spec.Containers[i].Name == ctrName {
			return p.Spec.Containers[i].Image
		}
	}
	return ""
}

func currentContainerAttachment(ct corev1.Container) (string, string) {
	if ct.SecurityContext == nil {
		return "", ""
	}
	if ct.SecurityContext.AppArmorProfile != nil &&
		ct.SecurityContext.AppArmorProfile.Type == corev1.AppArmorProfileTypeLocalhost &&
		ct.SecurityContext.AppArmorProfile.LocalhostProfile != nil {
		prof := strings.TrimSpace(*ct.SecurityContext.AppArmorProfile.LocalhostProfile)
		if prof != "" {
			return inferModeFromProfileName(prof), prof
		}
	}
	if ct.SecurityContext.SELinuxOptions != nil && strings.TrimSpace(ct.SecurityContext.SELinuxOptions.Type) != "" {
		sel := strings.TrimSpace(ct.SecurityContext.SELinuxOptions.Type)
		return inferModeFromProfileName(sel), sel
	}
	return "", ""
}

func inferModeFromProfileName(prof string) string {
	base := strings.TrimSuffix(prof, ".process")
	switch {
	case strings.HasSuffix(base, "-e"), strings.HasSuffix(base, "_e"):
		return "Enforce"
	case strings.HasSuffix(base, "-c"), strings.HasSuffix(base, "_c"):
		return "Complain"
	default:
		return ""
	}
}

func blockedWithCurrent(ct corev1.Container, obj *unstructured.Unstructured, ns, name, msg string) AttachmentOutcome {
	curMode, curProf := currentContainerAttachment(ct)
	var verImg, verSum string
	if curProf != "" && obj != nil {
		verImg, _, _ = unstructured.NestedString(obj.Object, "status", "verifiedImageDigest")
		verSum, _, _ = unstructured.NestedString(obj.Object, "status", "verifiedSpecChecksum")
	}
	return AttachmentOutcome{
		Namespace:            ns,
		Name:                 name,
		Phase:                "Blocked",
		AppliedMode:          curMode,
		AppliedProfile:       curProf,
		VerifiedImageDigest:  verImg,
		VerifiedSpecChecksum: verSum,
		Patched:              false,
		Message:              msg,
	}
}

func canonicalWorkloadKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "deployment", "deployments", "deploy":
		return "deployment", nil
	case "statefulset", "statefulsets", "sts":
		return "statefulset", nil
	case "daemonset", "daemonsets", "ds":
		return "daemonset", nil
	}
	return "", fmt.Errorf("unsupported workload kind %q", raw)
}

func (c *Controller) applyValidatedAttachment(
	ctx context.Context,
	obj *unstructured.Unstructured,
	ns, attName string,
	spec AttachmentSpec,
	hasAA, hasSel bool,
	nodeStatuses []unstructured.Unstructured,
	readyNodes map[string]nodeLSMInfo,
	pods []corev1.Pod,
	profiles []*sbob.RuntimeProfile,
	rsOwners map[string]string,
	rpCache map[string]*sbob.RuntimeProfile,
) (AttachmentOutcome, error) {
	tpl, patchFn, err := c.getWorkloadAccessor(ctx, ns, spec.WorkloadKind, spec.WorkloadName)
	if err != nil {
		return blockedOutcome(ns, attName, err.Error()), nil
	}
	var targetCtr *corev1.Container
	for i := range tpl.Spec.Containers {
		if tpl.Spec.Containers[i].Name == spec.Container {
			targetCtr = &tpl.Spec.Containers[i]
			break
		}
	}
	if targetCtr == nil {
		return blockedOutcome(ns, attName, fmt.Sprintf("container %s not found in %s/%s/%s", spec.Container, ns, spec.WorkloadKind, spec.WorkloadName)), nil
	}

	if spec.Mode == "Off" {
		hasPodLSM := tpl.Spec.SecurityContext != nil &&
			(tpl.Spec.SecurityContext.AppArmorProfile != nil || tpl.Spec.SecurityContext.SELinuxOptions != nil)
		hasCtrLSM := targetCtr.SecurityContext != nil &&
			(targetCtr.SecurityContext.AppArmorProfile != nil || targetCtr.SecurityContext.SELinuxOptions != nil)
		if !hasPodLSM && !hasCtrLSM {
			return AttachmentOutcome{
				Namespace:   ns,
				Name:        attName,
				Phase:       "Applied",
				AppliedMode: "Off",
				Patched:     false,
				Message:     "container already has LSM detached",
			}, nil
		}
		if err := detachContainerLSM(ctx, patchFn, spec.Container); err != nil {
			return AttachmentOutcome{}, fmt.Errorf("detaching LSM on %s/%s/%s container %s: %w", ns, spec.WorkloadKind, spec.WorkloadName, spec.Container, err)
		}
		return AttachmentOutcome{
			Namespace:   ns,
			Name:        attName,
			Phase:       "Applied",
			AppliedMode: "Off",
			Patched:     true,
			Message:     fmt.Sprintf("detached LSM profile from container %s", spec.Container),
		}, nil
	}

	wl := boundWorkload{ns: ns, kind: spec.WorkloadKind, name: spec.WorkloadName, template: tpl}
	bindVal, bErr := resolveBinding(wl, pods, profiles, rsOwners)
	if bErr != nil {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, bErr.Error()), nil
	}
	if bindVal == "" {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, fmt.Sprintf("workload %s/%s/%s has no bound SBoB label %s", ns, spec.WorkloadKind, spec.WorkloadName, BindingLabel)), nil
	}

	rp, subOverlay, sourceName, err := c.resolveContainerProfile(ctx, wl, spec.Container, bindVal, profiles, rpCache)
	if err != nil {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, err.Error()), nil
	}
	mBase := FromProfile(rp, subOverlay)
	aaOv, selOv := parseAttachmentLSMOverrides(obj)
	isSELinuxTarget := strings.HasSuffix(spec.LocalhostProfile, ".process")
	m := mBase
	if isSELinuxTarget {
		m = ApplyLSMOverride(mBase, selOv)
	} else {
		m = ApplyLSMOverride(mBase, aaOv)
	}
	specHex, err := ComputeSpecSHA256(m)
	if err != nil {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, err.Error()), nil
	}
	id, err := BuildProfileIdentity(WorkloadTarget{
		Namespace: ns,
		Kind:      spec.WorkloadKind,
		Workload:  spec.WorkloadName,
		Container: spec.Container,
	}, specHex, ns+"/"+sourceName, c.cfg.SPOVersion)
	if err != nil {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, err.Error()), nil
	}
	if spec.ExpectedSpecChecksum != "" && spec.ExpectedSpecChecksum != id.SpecSHA256 && spec.ExpectedSpecChecksum != id.SpecHash8 {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, fmt.Sprintf("expectedSpecChecksum %q does not match current bound SBoB checksum %q", spec.ExpectedSpecChecksum, id.SpecSHA256)), nil
	}
	liveDigest, digestConflict := resolveContainerImageDigest(tpl, spec.Container, pods, spec.WorkloadKind, spec.WorkloadName, rsOwners)
	if spec.ExpectedImageDigest != "" {
		if digestConflict != "" {
			return blockedWithCurrent(*targetCtr, obj, ns, attName, digestConflict), nil
		}
		if liveDigest == "" {
			return blockedWithCurrent(*targetCtr, obj, ns, attName, fmt.Sprintf("cannot verify expectedImageDigest %q: no running pod imageID or digest-pinned template image found for container %s", spec.ExpectedImageDigest, spec.Container)), nil
		}
		if liveDigest != spec.ExpectedImageDigest {
			return blockedWithCurrent(*targetCtr, obj, ns, attName, fmt.Sprintf("expectedImageDigest %q does not match live container image digest %q", spec.ExpectedImageDigest, liveDigest)), nil
		}
	}

	if isSELinuxTarget {
		if !hasSel {
			return blockedWithCurrent(*targetCtr, obj, ns, attName, "SelinuxProfile CRD is not available on this cluster"), nil
		}
		wantType := id.SELinuxComplainType
		crName := id.SELinuxComplainName
		if spec.Mode == "Enforce" {
			wantType = id.SELinuxEnforceType
			crName = id.SELinuxEnforceName
		}
		if spec.LocalhostProfile != wantType {
			return blockedWithCurrent(*targetCtr, obj, ns, attName, fmt.Sprintf("SELinux profile %q does not match staged %s profile %q", spec.LocalhostProfile, spec.Mode, wantType)), nil
		}
		if msg := c.verifySPOObjectInstalled(ctx, SELinuxProfileGVR, id, crName, "SelinuxProfile-"+crName, nodeStatuses, readyNodes); msg != "" {
			return blockedWithCurrent(*targetCtr, obj, ns, attName, msg), nil
		}
		if containerHasSELinuxType(*targetCtr, spec.LocalhostProfile) && tpl.Labels[BindingLabel] == bindVal {
			return AttachmentOutcome{
				Namespace: ns, Name: attName, Phase: "Applied", AppliedMode: spec.Mode,
				AppliedProfile:       spec.LocalhostProfile,
				VerifiedImageDigest:  liveDigest,
				VerifiedSpecChecksum: id.SpecSHA256,
				Patched:              false,
				Message:              "container already attached to requested SELinux profile",
			}, nil
		}
		if err := patchContainerSELinux(ctx, patchFn, spec.Container, spec.LocalhostProfile, tpl.Labels[BindingLabel], bindVal); err != nil {
			return AttachmentOutcome{}, fmt.Errorf("patching %s/%s/%s container %s: %w", ns, spec.WorkloadKind, spec.WorkloadName, spec.Container, err)
		}
		return AttachmentOutcome{
			Namespace: ns, Name: attName, Phase: "Applied", AppliedMode: spec.Mode,
			AppliedProfile:       spec.LocalhostProfile,
			VerifiedImageDigest:  liveDigest,
			VerifiedSpecChecksum: id.SpecSHA256,
			Patched:              true,
			Message:              fmt.Sprintf("switched container %s to SELinux %s (%s)", spec.Container, spec.LocalhostProfile, spec.Mode),
		}, nil
	}

	if !hasAA {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, "AppArmorProfile CRD is not available on this cluster"), nil
	}
	wantProf := id.ComplainName
	if spec.Mode == "Enforce" {
		wantProf = id.EnforceName
	}
	if spec.LocalhostProfile != wantProf {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, fmt.Sprintf("localhostProfile %q does not match staged %s profile %q for current bound SBoB", spec.LocalhostProfile, spec.Mode, wantProf)), nil
	}
	if msg := c.verifySPOObjectInstalled(ctx, AppArmorProfileGVR, id, spec.LocalhostProfile, "AppArmorProfile-"+spec.LocalhostProfile, nodeStatuses, readyNodes); msg != "" {
		return blockedWithCurrent(*targetCtr, obj, ns, attName, msg), nil
	}
	if containerHasAppArmorProfile(*targetCtr, spec.LocalhostProfile) && tpl.Labels[BindingLabel] == bindVal {
		return AttachmentOutcome{
			Namespace: ns, Name: attName, Phase: "Applied", AppliedMode: spec.Mode,
			AppliedProfile:       spec.LocalhostProfile,
			VerifiedImageDigest:  liveDigest,
			VerifiedSpecChecksum: id.SpecSHA256,
			Patched:              false,
			Message:              "container already attached to requested profile",
		}, nil
	}
	if err := patchContainerAppArmor(ctx, patchFn, spec.Container, spec.LocalhostProfile, tpl.Labels[BindingLabel], bindVal); err != nil {
		return AttachmentOutcome{}, fmt.Errorf("patching %s/%s/%s container %s: %w", ns, spec.WorkloadKind, spec.WorkloadName, spec.Container, err)
	}
	return AttachmentOutcome{
		Namespace: ns, Name: attName, Phase: "Applied", AppliedMode: spec.Mode,
		AppliedProfile:       spec.LocalhostProfile,
		VerifiedImageDigest:  liveDigest,
		VerifiedSpecChecksum: id.SpecSHA256,
		Patched:              true,
		Message:              fmt.Sprintf("switched container %s to %s (%s)", spec.Container, spec.LocalhostProfile, spec.Mode),
	}, nil
}

func (c *Controller) verifySPOObjectInstalled(
	ctx context.Context,
	gvr schema.GroupVersionResource,
	id ProfileIdentity,
	crName, profileIDLabel string,
	nodeStatuses []unstructured.Unstructured,
	readyNodes map[string]nodeLSMInfo,
) string {
	spoObj, err := c.dyn.Resource(gvr).Get(ctx, crName, metav1.GetOptions{})
	if err != nil {
		return fmt.Sprintf("SPO profile %s not found: %v", crName, err)
	}
	if cErr := CheckProfileCollision(id.Target, crName, spoObj.GetAnnotations()); cErr != nil {
		return cErr.Error()
	}
	statusStr, _, _ := unstructured.NestedString(spoObj.Object, "status", "status")
	ready, reason := extractSPOReadyCondition(spoObj)
	if statusStr == "Installed" && ready && reason == "Available" {
		return ""
	}
	wantLSM := "apparmor"
	if gvr == SELinuxProfileGVR {
		wantLSM = "selinux"
	}
	installedNodes := 0
	pendingOrError := 0
	for i := range nodeStatuses {
		ns := &nodeStatuses[i]
		pName, _, _ := unstructured.NestedString(ns.Object, "spec", "profileName")
		lbl := strings.TrimSpace(ns.GetLabels()["spo.x-k8s.io/profile-id"])
		if pName != crName && lbl != profileIDLabel {
			continue
		}
		nodeName, _, _ := unstructured.NestedString(ns.Object, "spec", "nodeName")
		if nodeName != "" && len(readyNodes) > 0 {
			ni, ok := readyNodes[nodeName]
			if !ok || ni.lsm != wantLSM {
				continue
			}
		}
		st, _, _ := unstructured.NestedString(ns.Object, "status", "status")
		if strings.EqualFold(st, "Installed") {
			installedNodes++
		} else {
			pendingOrError++
		}
	}
	if installedNodes > 0 && pendingOrError == 0 {
		return ""
	}
	return fmt.Sprintf("SPO profile %s is not yet installed on eligible nodes (status=%s ready=%v reason=%s installedNodes=%d pendingNodes=%d)", crName, statusStr, ready, reason, installedNodes, pendingOrError)
}

func extractSPOReadyCondition(obj *unstructured.Unstructured) (bool, string) {
	conds, _, _ := unstructured.NestedSlice(obj.Object, "status", "conditions")
	for _, raw := range conds {
		cm, ok := raw.(map[string]any)
		if !ok || cm["type"] != "Ready" {
			continue
		}
		st, _ := cm["status"].(string)
		reason, _ := cm["reason"].(string)
		return st == "True", reason
	}
	return false, ""
}

func containerHasAppArmorProfile(ct corev1.Container, want string) bool {
	return ct.SecurityContext != nil &&
		ct.SecurityContext.AppArmorProfile != nil &&
		ct.SecurityContext.AppArmorProfile.Type == corev1.AppArmorProfileTypeLocalhost &&
		ct.SecurityContext.AppArmorProfile.LocalhostProfile != nil &&
		*ct.SecurityContext.AppArmorProfile.LocalhostProfile == want
}

func containerHasSELinuxType(ct corev1.Container, want string) bool {
	return ct.SecurityContext != nil &&
		ct.SecurityContext.SELinuxOptions != nil &&
		ct.SecurityContext.SELinuxOptions.Type == want
}

type workloadPatcher func(ctx context.Context, pt types.PatchType, data []byte) error

func (c *Controller) getWorkloadAccessor(ctx context.Context, ns, kind, name string) (corev1.PodTemplateSpec, workloadPatcher, error) {
	apps := c.k8s.AppsV1()
	switch kind {
	case "deployment":
		d, err := apps.Deployments(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return corev1.PodTemplateSpec{}, nil, fmt.Errorf("getting deployment %s/%s: %w", ns, name, err)
		}
		return d.Spec.Template, func(pctx context.Context, pt types.PatchType, data []byte) error {
			_, pErr := apps.Deployments(ns).Patch(pctx, name, pt, data, metav1.PatchOptions{})
			return pErr
		}, nil
	case "statefulset":
		s, err := apps.StatefulSets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return corev1.PodTemplateSpec{}, nil, fmt.Errorf("getting statefulset %s/%s: %w", ns, name, err)
		}
		return s.Spec.Template, func(pctx context.Context, pt types.PatchType, data []byte) error {
			_, pErr := apps.StatefulSets(ns).Patch(pctx, name, pt, data, metav1.PatchOptions{})
			return pErr
		}, nil
	case "daemonset":
		d, err := apps.DaemonSets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return corev1.PodTemplateSpec{}, nil, fmt.Errorf("getting daemonset %s/%s: %w", ns, name, err)
		}
		return d.Spec.Template, func(pctx context.Context, pt types.PatchType, data []byte) error {
			_, pErr := apps.DaemonSets(ns).Patch(pctx, name, pt, data, metav1.PatchOptions{})
			return pErr
		}, nil
	}
	return corev1.PodTemplateSpec{}, nil, fmt.Errorf("unsupported workload kind %q", kind)
}

func patchContainerAppArmor(ctx context.Context, patchFn workloadPatcher, ctrName, profName, curBind, bindVal string) error {
	tplMap := map[string]any{
		"spec": map[string]any{
			"containers": []map[string]any{{
				"name": ctrName,
				"securityContext": map[string]any{
					"appArmorProfile": map[string]any{
						"type":             "Localhost",
						"localhostProfile": profName,
					},
				},
			}},
		},
	}
	if curBind == "" && bindVal != "" {
		tplMap["metadata"] = map[string]any{"labels": map[string]string{BindingLabel: bindVal}}
	}
	raw, err := json.Marshal(map[string]any{"spec": map[string]any{"template": tplMap}})
	if err != nil {
		return err
	}
	return patchFn(ctx, types.StrategicMergePatchType, raw)
}

func patchContainerSELinux(ctx context.Context, patchFn workloadPatcher, ctrName, selType, curBind, bindVal string) error {
	tplMap := map[string]any{
		"spec": map[string]any{
			"containers": []map[string]any{{
				"name": ctrName,
				"securityContext": map[string]any{
					"seLinuxOptions": map[string]any{
						"type": selType,
					},
				},
			}},
		},
	}
	if curBind == "" && bindVal != "" {
		tplMap["metadata"] = map[string]any{"labels": map[string]string{BindingLabel: bindVal}}
	}
	raw, err := json.Marshal(map[string]any{"spec": map[string]any{"template": tplMap}})
	if err != nil {
		return err
	}
	return patchFn(ctx, types.StrategicMergePatchType, raw)
}

func detachContainerLSM(ctx context.Context, patchFn workloadPatcher, ctrName string) error {
	tplMap := map[string]any{
		"spec": map[string]any{
			"securityContext": map[string]any{
				"appArmorProfile": nil,
				"seLinuxOptions":  nil,
			},
			"containers": []map[string]any{{
				"name": ctrName,
				"securityContext": map[string]any{
					"appArmorProfile": nil,
					"seLinuxOptions":  nil,
				},
			}},
		},
	}
	raw, err := json.Marshal(map[string]any{"spec": map[string]any{"template": tplMap}})
	if err != nil {
		return err
	}
	return patchFn(ctx, types.StrategicMergePatchType, raw)
}

func blockedOutcome(ns, name, msg string) AttachmentOutcome {
	return AttachmentOutcome{
		Namespace: ns,
		Name:      name,
		Phase:     "Blocked",
		Patched:   false,
		Message:   msg,
	}
}

func (c *Controller) writeAttachmentStatus(ctx context.Context, obj *unstructured.Unstructured, out AttachmentOutcome) error {
	cur := obj
	ns := obj.GetNamespace()
	name := obj.GetName()
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			fresh, gErr := c.dyn.Resource(AppArmorAttachmentGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
			if apierrors.IsNotFound(gErr) {
				return nil
			}
			if gErr != nil {
				return gErr
			}
			cur = fresh
		}
		curPhase, _, _ := unstructured.NestedString(cur.Object, "status", "phase")
		curProf, _, _ := unstructured.NestedString(cur.Object, "status", "appliedProfile")
		curMode, _, _ := unstructured.NestedString(cur.Object, "status", "appliedMode")
		curDigest, _, _ := unstructured.NestedString(cur.Object, "status", "verifiedImageDigest")
		curSpecSum, _, _ := unstructured.NestedString(cur.Object, "status", "verifiedSpecChecksum")
		curMsg, _, _ := unstructured.NestedString(cur.Object, "status", "message")
		curGen, _, _ := unstructured.NestedInt64(cur.Object, "status", "observedGeneration")
		gen := cur.GetGeneration()
		if curPhase == out.Phase &&
			curProf == out.AppliedProfile &&
			curMode == out.AppliedMode &&
			curDigest == out.VerifiedImageDigest &&
			curSpecSum == out.VerifiedSpecChecksum &&
			curMsg == out.Message &&
			curGen == gen {
			return nil
		}
		cp := cur.DeepCopy()
		statusMap := map[string]any{
			"observedGeneration":   gen,
			"phase":                out.Phase,
			"appliedMode":          out.AppliedMode,
			"appliedProfile":       out.AppliedProfile,
			"verifiedImageDigest":  out.VerifiedImageDigest,
			"verifiedSpecChecksum": out.VerifiedSpecChecksum,
			"message":              out.Message,
			"lastTransitionTime":   c.now().UTC().Format(time.RFC3339),
		}
		if err := unstructured.SetNestedMap(cp.Object, statusMap, "status"); err != nil {
			return err
		}
		_, err := c.dyn.Resource(AppArmorAttachmentGVR).Namespace(cp.GetNamespace()).UpdateStatus(ctx, cp, metav1.UpdateOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if apierrors.IsConflict(err) && attempt < 3 {
			continue
		}
		return err
	}
	return nil
}

func (c *Controller) cleanupUnusedProfiles(ctx context.Context, hasAA, hasSel bool, keep map[string]bool) (int, error) {
	refs, err := c.collectClusterReferencedProfiles(ctx)
	if err != nil {
		return 0, err
	}
	now := c.now().UTC()
	deleted := 0
	if hasAA {
		n, err := c.cleanupGVR(ctx, AppArmorProfileGVR, refs, keep, now)
		if err != nil {
			return deleted, err
		}
		deleted += n
	}
	if hasSel {
		n, err := c.cleanupGVR(ctx, SELinuxProfileGVR, refs, keep, now)
		if err != nil {
			return deleted, err
		}
		deleted += n
	}
	return deleted, nil
}

func (c *Controller) cleanupGVR(ctx context.Context, gvr schema.GroupVersionResource, refs, keep map[string]bool, now time.Time) (int, error) {
	list, err := c.dyn.Resource(gvr).List(ctx, metav1.ListOptions{
		LabelSelector: conventions.LabelGenerator + "=" + spoGeneratorValue,
	})
	if err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
			return 0, nil
		}
		return 0, err
	}
	deleted := 0
	for i := range list.Items {
		item := &list.Items[i]
		if item.GetDeletionTimestamp() != nil {
			continue
		}
		name := item.GetName()
		selType := name + ".process"
		legacySelType := strings.ReplaceAll(name, "-", "_") + ".process"
		if refs[name] || keep[name] || refs[selType] || keep[selType] || refs[legacySelType] || keep[legacySelType] {
			continue
		}
		if item.GetAnnotations()[conventions.AnnotationInstanceID] == "" {
			continue
		}
		aw, _, _ := unstructured.NestedSlice(item.Object, "status", "activeWorkloads")
		if len(aw) > 0 {
			continue
		}
		created := item.GetCreationTimestamp().Time
		if created.IsZero() || now.Sub(created) < c.cfg.GCGracePeriod {
			continue
		}
		if err := c.dyn.Resource(gvr).Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

func (c *Controller) collectClusterReferencedProfiles(ctx context.Context) (map[string]bool, error) {
	refs := map[string]bool{}
	apps := c.k8s.AppsV1()
	if deps, err := apps.Deployments(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		for i := range deps.Items {
			recordPodSpecProfiles(refs, deps.Items[i].Spec.Template.Spec)
		}
	}
	if stss, err := apps.StatefulSets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		for i := range stss.Items {
			recordPodSpecProfiles(refs, stss.Items[i].Spec.Template.Spec)
		}
	}
	if dss, err := apps.DaemonSets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		for i := range dss.Items {
			recordPodSpecProfiles(refs, dss.Items[i].Spec.Template.Spec)
		}
	}
	if rss, err := apps.ReplicaSets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		for i := range rss.Items {
			recordPodSpecProfiles(refs, rss.Items[i].Spec.Template.Spec)
		}
	}
	if revs, err := apps.ControllerRevisions(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		recordRevisionProfiles(refs, revs.Items)
	}
	pods, err := c.k8s.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for i := range pods.Items {
		recordPodSpecProfiles(refs, pods.Items[i].Spec)
	}
	return refs, nil
}

func recordRevisionProfiles(refs map[string]bool, revs []appsv1.ControllerRevision) {
	for i := range revs {
		if len(revs[i].Data.Raw) == 0 {
			continue
		}
		var wrapper struct {
			Spec struct {
				Template corev1.PodTemplateSpec `json:"template"`
			} `json:"spec"`
		}
		if json.Unmarshal(revs[i].Data.Raw, &wrapper) == nil {
			recordPodSpecProfiles(refs, wrapper.Spec.Template.Spec)
		}
	}
}

func recordPodSpecProfiles(refs map[string]bool, spec corev1.PodSpec) {
	if spec.SecurityContext != nil {
		if spec.SecurityContext.AppArmorProfile != nil && spec.SecurityContext.AppArmorProfile.LocalhostProfile != nil {
			refs[*spec.SecurityContext.AppArmorProfile.LocalhostProfile] = true
		}
		if spec.SecurityContext.SELinuxOptions != nil && spec.SecurityContext.SELinuxOptions.Type != "" {
			refs[spec.SecurityContext.SELinuxOptions.Type] = true
		}
	}
	for _, list := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
		for i := range list {
			sc := list[i].SecurityContext
			if sc == nil {
				continue
			}
			if sc.AppArmorProfile != nil && sc.AppArmorProfile.LocalhostProfile != nil {
				refs[*sc.AppArmorProfile.LocalhostProfile] = true
			}
			if sc.SELinuxOptions != nil && sc.SELinuxOptions.Type != "" {
				refs[sc.SELinuxOptions.Type] = true
			}
		}
	}
}
