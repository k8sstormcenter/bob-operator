package spocontroller

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/k8sstormcenter/sbob-go/conventions"
	"github.com/kubescape/operator/config"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func buildOrderExportReq(attrs map[string]string) *colmetricspb.ExportMetricsServiceRequest {
	var kvs []*commonpb.KeyValue
	for k, v := range attrs {
		kvs = append(kvs, &commonpb.KeyValue{
			Key:   k,
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}},
		})
	}
	return &colmetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricspb.ResourceMetrics{{
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Metrics: []*metricspb.Metric{{
					Name: LSMOrderMetricName,
					Data: &metricspb.Metric_Gauge{
						Gauge: &metricspb.Gauge{
							DataPoints: []*metricspb.NumberDataPoint{{
								TimeUnixNano: uint64(time.Now().UnixNano()),
								Value:        &metricspb.NumberDataPoint_AsInt{AsInt: 1},
								Attributes:   kvs,
							}},
						},
					},
				}},
			}},
		}},
	}
}

func TestOrderGRPCServer_H2CMultiplexSwitchOverlayAndDetach(t *testing.T) {
	ctx := context.Background()
	imgDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "redis", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						"app":        "redis",
						BindingLabel: "redis-sbob",
					},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "redis",
						Image: "redis:7.2@" + imgDigest,
					}},
				},
			},
		},
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	kelvinPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kelvin-abc123",
			Namespace: "pl",
			Labels:    map[string]string{"name": "kelvin"},
		},
		Status: corev1.PodStatus{PodIP: "10.42.0.55"},
	}

	rpObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "profiles.sbob/v1beta1",
			"kind":       "RuntimeProfile",
			"metadata": map[string]any{
				"name":      "redis-sbob-redis",
				"namespace": "demo",
				"annotations": map[string]any{
					conventions.AnnotationManagedBy: conventions.ValueManagedByUser,
				},
			},
			"spec": map[string]any{
				"execs": []any{map[string]any{"path": "/usr/local/bin/redis-server"}},
			},
		},
	}

	k8sClient := fake.NewSimpleClientset(dep, node, kelvinPod)
	dynClient := newFakeDynamic(rpObj)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{
		Enabled:           true,
		ReconcileInterval: time.Minute,
		GCGracePeriod:     10 * time.Minute,
		SPOVersion:        "v1.1.3",
	}, nil)

	if _, err := ctrl.Step(ctx); err != nil {
		t.Fatalf("initial Step: %v", err)
	}

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	if err != nil || len(aaList.Items) != 2 {
		t.Fatalf("staged AppArmorProfiles = %d, err=%v; want 2", len(aaList.Items), err)
	}
	var complainProf, enforceProf string
	for i := range aaList.Items {
		item := &aaList.Items[i]
		name := item.GetName()
		if strings.HasSuffix(name, "-c") {
			complainProf = name
		} else if strings.HasSuffix(name, "-e") {
			enforceProf = name
		}
		item.Object["status"] = map[string]any{
			"status": "Installed",
			"conditions": []any{map[string]any{
				"type":   "Ready",
				"status": "True",
				"reason": "Available",
			}},
		}
		if _, uErr := dynClient.Resource(AppArmorProfileGVR).Update(ctx, item, metav1.UpdateOptions{}); uErr != nil {
			t.Fatalf("marking %s Installed: %v", name, uErr)
		}
	}

	grpcSrv := newOrderGRPCServer(ctrl, true)
	restMux := http.NewServeMux()
	restMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mixed := h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcSrv.ServeHTTP(w, r)
			return
		}
		restMux.ServeHTTP(w, r)
	}), &http2.Server{})
	ts := httptest.NewServer(mixed)
	defer ts.Close()
	defer grpcSrv.Stop()

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("REST /healthz over h2c server failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	addr := strings.TrimPrefix(ts.URL, "http://")
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	client := colmetricspb.NewMetricsServiceClient(conn)

	// 1. Missing header must be denied.
	_, err = client.Export(ctx, buildOrderExportReq(map[string]string{
		"op": "switch_mode",
	}))
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("missing header code = %v, want PermissionDenied (err=%v)", status.Code(err), err)
	}

	authCtx := metadata.AppendToOutgoingContext(ctx, LSMClientHeader, LSMClientHeaderVal)

	// 2. Switch to Complain over gzip-compressed gRPC (matching Carnot OTelExportSinkNode).
	_, err = client.Export(authCtx, buildOrderExportReq(map[string]string{
		"op":                    "switch_mode",
		"namespace":             "demo",
		"workload_kind":         "Deployment",
		"workload_name":         "redis",
		"container":             "redis",
		"mode":                  "Complain",
		"localhost_profile":     complainProf,
		"expected_image_digest": imgDigest,
	}), grpc.UseCompressor(gzip.Name))
	if err != nil {
		t.Fatalf("switch_mode Complain failed: %v", err)
	}

	updatedDep, err := k8sClient.AppsV1().Deployments("demo").Get(ctx, "redis", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting deployment: %v", err)
	}
	if !containerHasAppArmorProfile(updatedDep.Spec.Template.Spec.Containers[0], complainProf) {
		t.Fatalf("deployment container securityContext = %+v, want Localhost/%s", updatedDep.Spec.Template.Spec.Containers[0].SecurityContext, complainProf)
	}

	// 3.Digest mismatch must return FailedPrecondition immediately to the UI.
	badDigest := "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	_, err = client.Export(authCtx, buildOrderExportReq(map[string]string{
		"op":                    "switch_mode",
		"namespace":             "demo",
		"workload_kind":         "Deployment",
		"workload_name":         "redis",
		"container":             "redis",
		"mode":                  "Enforce",
		"localhost_profile":     enforceProf,
		"expected_image_digest": badDigest,
	}), grpc.UseCompressor(gzip.Name))
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "expectedImageDigest") {
		t.Fatalf("bad digest err = %v (code=%v), want FailedPrecondition mentioning expectedImageDigest", err, status.Code(err))
	}

	// 4. Apply SBoB overlay (+allow /bin/id) via 1-click gRPC order.
	overlayYAML := strings.Join([]string{
		"apiVersion: profiles.sbob/v1beta1",
		"kind: RuntimeProfile",
		"metadata:",
		"  name: redis-redis-lsm-overlay",
		"  namespace: demo",
		"  annotations:",
		"    sbob/managed-by: user",
		"spec:",
		"  execs:",
		"    - path: /usr/bin/id",
	}, "\n")
	_, err = client.Export(authCtx, buildOrderExportReq(map[string]string{
		"op":            "apply_overlay",
		"namespace":     "demo",
		"workload_name": "redis",
		"container":     "redis",
		"overlay_yaml":  overlayYAML,
	}), grpc.UseCompressor(gzip.Name))
	if err != nil {
		t.Fatalf("apply_overlay failed: %v", err)
	}
	ovObj, err := dynClient.Resource(RuntimeProfileGVR).Namespace("demo").Get(ctx, "redis-redis-lsm-overlay", metav1.GetOptions{})
	if err != nil || ovObj == nil {
		t.Fatalf("overlay RuntimeProfile not created: %v", err)
	}

	// 5. Turn LSM Off via 1-click gRPC order -> detaches securityContext AND deletes AppArmorAttachment.
	_, err = client.Export(authCtx, buildOrderExportReq(map[string]string{
		"op":            "switch_mode",
		"namespace":     "demo",
		"workload_kind": "Deployment",
		"workload_name": "redis",
		"container":     "redis",
		"mode":          "Off",
	}), grpc.UseCompressor(gzip.Name))
	if err != nil {
		t.Fatalf("switch_mode Off failed: %v", err)
	}
	detachedDep, err := k8sClient.AppsV1().Deployments("demo").Get(ctx, "redis", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting detached deployment: %v", err)
	}
	sc := detachedDep.Spec.Template.Spec.Containers[0].SecurityContext
	if sc != nil && (sc.AppArmorProfile != nil || sc.SELinuxOptions != nil) {
		t.Fatalf("expected detached securityContext, got %+v", sc)
	}
	_, err = dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo").Get(ctx, "redis-redis", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected AppArmorAttachment deleted on Off, got err=%v", err)
	}
}

func TestAuthorizeCaller_AllowsCachedVizierCNIPodIPAndDeniesHostNetworkOrNodeIPs(t *testing.T) {
	now := time.Date(2026, 12, 28, 14, 30, 0, 0, time.UTC)
	kelvinPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kelvin-abc123",
			Namespace: "pl",
			Labels:    map[string]string{"name": "kelvin"},
		},
		Status: corev1.PodStatus{
			Phase:  corev1.PodRunning,
			PodIP:  "10.42.0.55",
			HostIP: "192.0.2.10",
		},
	}
	hostNetPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kelvin-hostnet",
			Namespace: "pl",
			Labels:    map[string]string{"name": "kelvin"},
		},
		Spec: corev1.PodSpec{HostNetwork: true},
		Status: corev1.PodStatus{
			Phase:  corev1.PodRunning,
			PodIP:  "192.0.2.10",
			HostIP: "192.0.2.10",
		},
	}
	tenantPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "attacker-pod",
			Namespace: "demo",
		},
		Status: corev1.PodStatus{
			Phase:  corev1.PodRunning,
			PodIP:  "10.42.1.88",
			HostIP: "192.0.2.99",
		},
	}
	k8sClient := fake.NewSimpleClientset(kelvinPod, hostNetPod, tenantPod)
	ctrl := NewController(k8sClient, newFakeDynamic(), config.SPOControllerConfig{Enabled: true}, nil)
	srv := &OrderServer{
		ctrl:          ctrl,
		allowLoopback: false,
		nowFn:         func() time.Time { return now },
	}

	makeCtx := func(ip string) context.Context {
		mdCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(LSMClientHeader, LSMClientHeaderVal))
		return peer.NewContext(mdCtx, &peer.Peer{
			Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 54321},
		})
	}

	if err := srv.authorizeCaller(makeCtx("127.0.0.1")); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("loopback must be denied when allowLoopback=false, got: %v", err)
	}
	if err := srv.authorizeCaller(makeCtx("10.42.0.55")); err != nil {
		t.Fatalf("Vizier CNI PodIP should be allowed, got: %v", err)
	}
	if err := srv.authorizeCaller(makeCtx("192.0.2.10")); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("Node/HostIP must be denied (no hostNetwork/node fallback), got: %v", err)
	}
	if err := srv.authorizeCaller(makeCtx("10.42.1.88")); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tenant PodIP must be denied, got: %v", err)
	}
	actionsBefore := len(k8sClient.Actions())
	if err := srv.authorizeCaller(makeCtx("10.42.1.89")); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unauthenticated probe must be denied from cache without apiserver list, got: %v", err)
	}
	if got := len(k8sClient.Actions()); got != actionsBefore {
		t.Fatalf("rate-limited cache miss performed %d extra K8s API actions, want 0", got-actionsBefore)
	}
}

func TestOrderGRPCServer_SELinuxOverlaySubtractOverrideAndIncrementalRollForward(t *testing.T) {
	ctx := context.Background()
	imgDigest := "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "redis-api", Namespace: "demo-app"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						"app":        "redis-api",
						BindingLabel: "redis-api-redis",
					},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "redis",
						Image: "redis:7.2@" + imgDigest,
					}},
				},
			},
		},
	}
	selNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "rocky9-selinux-1",
			Labels: map[string]string{"kubernetes.io/hostname": "rocky9-selinux-1"},
		},
		Status: corev1.NodeStatus{
			NodeInfo:   corev1.NodeSystemInfo{OSImage: "Rocky Linux 9.9 (Blue Onyx)"},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	kelvinPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kelvin-abc123",
			Namespace: "pl",
			Labels:    map[string]string{"name": "kelvin"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.42.0.55"},
	}

	// Base SBoB has ingress 6379/TCP AND subtract.egress 6379/TCP (exact Rocky 9 scenario).
	rpObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "profiles.sbob/v1beta1",
			"kind":       "RuntimeProfile",
			"metadata": map[string]any{
				"name":      "redis-api-redis",
				"namespace": "demo-app",
				"annotations": map[string]any{
					conventions.AnnotationManagedBy: conventions.ValueManagedByUser,
				},
			},
			"spec": map[string]any{
				"capabilities": []any{"net_admin"},
				"ingress": []any{
					map[string]any{
						"ports": []any{map[string]any{"protocol": "TCP", "port": int64(6379)}},
					},
				},
				"subtract": map[string]any{
					"egress": []any{
						map[string]any{
							"ports": []any{map[string]any{"protocol": "TCP", "port": int64(6379)}},
						},
					},
				},
			},
		},
	}

	k8sClient := fake.NewSimpleClientset(dep, selNode, kelvinPod)
	dynClient := newFakeDynamic(rpObj)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{
		Enabled:    true,
		SPOVersion: "v1.1.3",
	}, nil)

	if _, err := ctrl.Step(ctx); err != nil {
		t.Fatalf("initial Step: %v", err)
	}

	markAllSELinuxInstalled := func() string {
		selList, err := dynClient.Resource(SELinuxProfileGVR).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("listing SelinuxProfiles: %v", err)
		}
		var latestComplain string
		for i := range selList.Items {
			name := selList.Items[i].GetName()
			if strings.HasSuffix(name, "-c") {
				latestComplain = name
			}
			nsName := "ns-" + name
			nsObj := &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "security-profiles-operator.x-k8s.io/v1",
					"kind":       "SecurityProfileNodeStatus",
					"metadata": map[string]any{
						"name":      nsName,
						"namespace": "security-profiles-operator",
						"labels": map[string]any{
							"spo.x-k8s.io/profile-id": "SelinuxProfile-" + name,
						},
					},
					"spec": map[string]any{
						"nodeName":    "rocky9-selinux-1",
						"profileName": name,
					},
					"status": map[string]any{
						"status": "Installed",
					},
				},
			}
			_, _ = dynClient.Resource(NodeStatusGVR).Namespace("security-profiles-operator").Create(ctx, nsObj, metav1.CreateOptions{})
		}
		return latestComplain
	}

	initComplainCR := markAllSELinuxInstalled()
	if initComplainCR == "" {
		t.Fatal("expected initial complain SelinuxProfile")
	}

	grpcSrv := newOrderGRPCServer(ctrl, true)
	ts := httptest.NewServer(h2c.NewHandler(grpcSrv, &http2.Server{}))
	defer ts.Close()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(strings.TrimPrefix(ts.URL, "http://"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	client := colmetricspb.NewMetricsServiceClient(conn)
	authCtx := metadata.AppendToOutgoingContext(ctx, LSMClientHeader, LSMClientHeaderVal)

	// 1. Attach initial SELinux Complain profile.
	_, err = client.Export(authCtx, buildOrderExportReq(map[string]string{
		"op":                    "switch_mode",
		"namespace":             "demo-app",
		"workload_kind":         "Deployment",
		"workload_name":         "redis-api",
		"container":             "redis",
		"mode":                  "Complain",
		"localhost_profile":     initComplainCR + ".process",
		"expected_image_digest": imgDigest,
	}), grpc.UseCompressor(gzip.Name))
	if err != nil {
		t.Fatalf("switch_mode SELinux Complain failed: %v", err)
	}
	updatedDep, _ := k8sClient.AppsV1().Deployments("demo-app").Get(ctx, "redis-api", metav1.GetOptions{})
	if !containerHasSELinuxType(updatedDep.Spec.Template.Spec.Containers[0], initComplainCR+".process") {
		t.Fatalf("expected initial SELinux type %s.process, got %+v", initComplainCR, updatedDep.Spec.Template.Spec.Containers[0].SecurityContext)
	}

	// 2. Click 1: Allow previously-subtracted egress 6379/TCP via apply_overlay.
	overlayClick1 := strings.Join([]string{
		"apiVersion: profiles.sbob/v1beta1",
		"kind: RuntimeProfile",
		"metadata:",
		"  name: redis-api-redis-lsm-overlay",
		"  namespace: demo-app",
		"  labels:",
		"    sbob/fragment-class: overlay",
		"  annotations:",
		"    sbob/managed-by: User",
		"spec:",
		"  egress:",
		"    - ports:",
		"        - protocol: TCP",
		"          port: 6379",
	}, "\n")
	_, err = client.Export(authCtx, buildOrderExportReq(map[string]string{
		"op":                    "apply_overlay",
		"namespace":             "demo-app",
		"workload_kind":         "Deployment",
		"workload_name":         "redis-api",
		"container":             "redis",
		"expected_image_digest": imgDigest,
		"overlay_yaml":          overlayClick1,
	}), grpc.UseCompressor(gzip.Name))
	if err != nil {
		t.Fatalf("apply_overlay Click 1 failed: %v", err)
	}

	attAfter1, err := dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo-app").Get(ctx, "redis-api-redis", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting AppArmorAttachment: %v", err)
	}
	newProfType, _, _ := unstructured.NestedString(attAfter1.Object, "spec", "localhostProfile")
	if newProfType == initComplainCR+".process" || !strings.HasSuffix(newProfType, "-c.process") {
		t.Fatalf("expected new SELinux profile hash after allowing subtracted egress 6379/TCP, got %q (initial=%q)", newProfType, initComplainCR+".process")
	}
	newCRName := strings.TrimSuffix(newProfType, ".process")
	newSelObj, err := dynClient.Resource(SELinuxProfileGVR).Get(ctx, newCRName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting staged SelinuxProfile %s: %v", newCRName, err)
	}
	tcpPerms, _, _ := unstructured.NestedStringSlice(newSelObj.Object, "spec", "allow", "unreserved_port_t", "tcp_socket")
	if len(tcpPerms) != 2 || tcpPerms[0] != "name_bind" || tcpPerms[1] != "name_connect" {
		t.Fatalf("SelinuxProfile unreserved_port_t tcp_socket = %v, want [name_bind name_connect]", tcpPerms)
	}

	// Simulate spod installing the new CIL and reconcile -> Deployment rolls to new SELinux type.
	markAllSELinuxInstalled()
	if _, err := ctrl.Step(ctx); err != nil {
		t.Fatalf("Step after spod install: %v", err)
	}
	updatedDep, _ = k8sClient.AppsV1().Deployments("demo-app").Get(ctx, "redis-api", metav1.GetOptions{})
	if !containerHasSELinuxType(updatedDep.Spec.Template.Spec.Containers[0], newProfType) {
		t.Fatalf("Deployment SELinux type = %+v, want %s", updatedDep.Spec.Template.Spec.Containers[0].SecurityContext, newProfType)
	}

	// 3. Click 2: Incremental delta adding capability bpf preserves Click 1's egress 6379/TCP.
	overlayClick2 := strings.Join([]string{
		"apiVersion: profiles.sbob/v1beta1",
		"kind: RuntimeProfile",
		"spec:",
		"  capabilities: [bpf]",
	}, "\n")
	_, err = client.Export(authCtx, buildOrderExportReq(map[string]string{
		"op":            "apply_overlay",
		"namespace":     "demo-app",
		"workload_kind": "Deployment",
		"workload_name": "redis-api",
		"container":     "redis",
		"overlay_yaml":  overlayClick2,
	}), grpc.UseCompressor(gzip.Name))
	if err != nil {
		t.Fatalf("apply_overlay Click 2 failed: %v", err)
	}
	attAfter2, _ := dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo-app").Get(ctx, "redis-api-redis", metav1.GetOptions{})
	profType2, _, _ := unstructured.NestedString(attAfter2.Object, "spec", "localhostProfile")
	selObj2, err := dynClient.Resource(SELinuxProfileGVR).Get(ctx, strings.TrimSuffix(profType2, ".process"), metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting staged SelinuxProfile 2: %v", err)
	}
	tcpPerms2, _, _ := unstructured.NestedStringSlice(selObj2.Object, "spec", "allow", "unreserved_port_t", "tcp_socket")
	cap2Perms, _, _ := unstructured.NestedStringSlice(selObj2.Object, "spec", "allow", "@self", "capability2")
	if len(tcpPerms2) != 2 || len(cap2Perms) != 1 || cap2Perms[0] != "bpf" {
		t.Fatalf("expected both [name_bind name_connect] and capability2=[bpf], got ports=%v cap2=%v", tcpPerms2, cap2Perms)
	}
}

func TestExecuteOrderRetriesOnOptimisticConcurrencyConflict(t *testing.T) {
	ctx := context.Background()
	imgDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						"app":        "app",
						BindingLabel: "app-sbob",
					},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "app",
						Image: "busybox:1.36.1@" + imgDigest,
					}},
				},
			},
		},
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	rpObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "profiles.sbob/v1beta1",
			"kind":       "RuntimeProfile",
			"metadata": map[string]any{
				"name":      "app-sbob-app",
				"namespace": "demo",
				"annotations": map[string]any{
					conventions.AnnotationManagedBy: conventions.ValueManagedByUser,
				},
			},
			"spec": map[string]any{
				"execs": []any{map[string]any{"path": "/bin/sh"}},
			},
		},
	}

	k8sClient := fake.NewSimpleClientset(dep, node)
	dynClient := newFakeDynamic(rpObj)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{
		Enabled:           true,
		SPOVersion:        "v1.1.3",
		ReconcileInterval: time.Minute,
	}, nil)

	if _, err := ctrl.Step(ctx); err != nil {
		t.Fatalf("initial Step: %v", err)
	}
	aapList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	if err != nil || len(aapList.Items) == 0 {
		t.Fatalf("expected staged AppArmorProfiles, err=%v count=%d", err, len(aapList.Items))
	}
	var complainName string
	for i := range aapList.Items {
		name := aapList.Items[i].GetName()
		if strings.HasSuffix(name, "-c") {
			complainName = name
		}
		nsObj := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "security-profiles-operator.x-k8s.io/v1",
				"kind":       "SecurityProfileNodeStatus",
				"metadata": map[string]any{
					"name":      "ns-" + name,
					"namespace": "security-profiles-operator",
					"labels": map[string]any{
						"spo.x-k8s.io/profile-id": "AppArmorProfile-" + name,
					},
				},
				"spec": map[string]any{
					"nodeName":    "node-a",
					"profileName": name,
				},
				"status": map[string]any{
					"status": "Installed",
				},
			},
		}
		_, _ = dynClient.Resource(NodeStatusGVR).Namespace("security-profiles-operator").Create(ctx, nsObj, metav1.CreateOptions{})
	}
	if complainName == "" {
		t.Fatal("expected staged complain AppArmorProfile")
	}

	statusConflicts := 0
	updateConflicts := 0
	dynClient.PrependReactor("update", "apparmorattachments", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() == "status" {
			if statusConflicts == 0 {
				statusConflicts++
				return true, nil, apierrors.NewConflict(AppArmorAttachmentGVR.GroupResource(), "app-app", apierrors.NewResourceExpired("stale status"))
			}
			return false, nil, nil
		}
		if updateConflicts == 0 {
			updateConflicts++
			return true, nil, apierrors.NewConflict(AppArmorAttachmentGVR.GroupResource(), "app-app", apierrors.NewResourceExpired("stale spec"))
		}
		return false, nil, nil
	})

	if err := ctrl.ExecuteOrder(ctx, LSMOrder{
		Op:               "switch_mode",
		Namespace:        "demo",
		WorkloadKind:     "Deployment",
		WorkloadName:     "app",
		Container:        "app",
		Mode:             "Complain",
		LocalhostProfile: complainName,
	}); err != nil {
		t.Fatalf("switch_mode failed despite conflict retry: %v", err)
	}
	if statusConflicts != 1 {
		t.Fatalf("expected 1 injected status conflict, got %d", statusConflicts)
	}

	if err := ctrl.ExecuteOrder(ctx, LSMOrder{
		Op:           "apply_overlay",
		Namespace:    "demo",
		WorkloadKind: "Deployment",
		WorkloadName: "app",
		Container:    "app",
		OverlayYAML:  "spec:\n  execs:\n    - path: /bin/cat\n",
	}); err != nil {
		t.Fatalf("apply_overlay failed despite conflict retry: %v", err)
	}
	if updateConflicts != 1 {
		t.Fatalf("expected 1 injected attachment update conflict, got %d", updateConflicts)
	}
}

func TestApplyOverlayRoundtrip_WildcardSubtractReallowAndEntrypointScript(t *testing.T) {
	ctx := context.Background()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "redis-api", Namespace: "demo-app"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "dep-redis-api"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "redis", Image: "redis:7.2-bookworm"}},
				},
			},
		},
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "ubuntu-vm"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			NodeInfo:   corev1.NodeSystemInfo{OSImage: "Ubuntu 24.04.4 LTS"},
		},
	}
	rp := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "profiles.sbob/v1beta1",
			"kind":       "RuntimeProfile",
			"metadata": map[string]any{
				"name":      "dep-redis-api-redis",
				"namespace": "demo-app",
				"annotations": map[string]any{
					conventions.AnnotationManagedBy: conventions.ValueManagedByUser,
				},
			},
			"spec": map[string]any{
				"execs": []any{
					map[string]any{
						"path":      "/usr/bin/dash",
						"argsRegex": `/usr/local/bin/docker-entrypoint\.sh( [^ ]*)*`,
					},
					map[string]any{
						"path": "/usr/bin/setpriv",
						"args": []any{"/usr/bin/setpriv", "--reuid", "redis", "/usr/local/bin/docker-entrypoint.sh", "redis-server"},
					},
					map[string]any{"path": "/usr/local/bin/redis-server"},
				},
				"opens": []any{
					map[string]any{"path": "/usr/local/bin/docker-entrypoint.sh", "flags": []any{"O_RDONLY"}},
					map[string]any{"path": "/proc/⋯/stat", "flags": []any{"O_RDONLY"}},
					map[string]any{"path": "/data/dump.rdb", "flags": []any{"O_RDONLY"}},
				},
			},
		},
	}

	k8sClient := fake.NewSimpleClientset(dep, node)
	dynClient := newFakeDynamic(rp)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{
		Enabled:    true,
		SPOVersion: "v1.1.3",
	}, nil)

	markAllInstalled := func() string {
		t.Helper()
		aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("listing AppArmorProfiles: %v", err)
		}
		var complainName string
		for i := range aaList.Items {
			item := &aaList.Items[i]
			item.Object["status"] = map[string]any{"status": "Installed"}
			if _, err := dynClient.Resource(AppArmorProfileGVR).Update(ctx, item, metav1.UpdateOptions{}); err != nil {
				t.Fatalf("marking %s installed: %v", item.GetName(), err)
			}
			nsObj := &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "security-profiles-operator.x-k8s.io/v1",
					"kind":       "SecurityProfileNodeStatus",
					"metadata": map[string]any{
						"name":      "ubuntu-vm-" + item.GetName(),
						"namespace": "security-profiles-operator",
						"labels":    map[string]any{"spo.x-k8s.io/profile-id": "AppArmorProfile-" + item.GetName()},
					},
					"spec":   map[string]any{"nodeName": "ubuntu-vm", "profileName": item.GetName()},
					"status": map[string]any{"status": "Installed"},
				},
			}
			_, _ = dynClient.Resource(NodeStatusGVR).Namespace("security-profiles-operator").Create(ctx, nsObj, metav1.CreateOptions{})
			if strings.HasSuffix(item.GetName(), "-c") {
				complainName = item.GetName()
			}
		}
		return complainName
	}

	getLatestComplain := func(expectedProf string) (*unstructured.Unstructured, []string, []string, string) {
		t.Helper()
		var obj *unstructured.Unstructured
		var err error
		if expectedProf != "" {
			obj, err = dynClient.Resource(AppArmorProfileGVR).Get(ctx, expectedProf, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("getting AppArmorProfile %s: %v", expectedProf, err)
			}
		} else {
			aaList, lErr := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
			if lErr != nil {
				t.Fatalf("listing AppArmorProfiles: %v", lErr)
			}
			for i := range aaList.Items {
				if strings.HasSuffix(aaList.Items[i].GetName(), "-c") {
					cp := aaList.Items[i]
					obj = &cp
					break
				}
			}
		}
		if obj == nil {
			t.Fatal("missing complain AppArmorProfile")
		}
		execs, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "abstract", "executable", "allowedExecutables")
		roPaths, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "abstract", "filesystem", "readOnlyPaths")
		rwPaths, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "abstract", "filesystem", "readWritePaths")
		sum := obj.GetAnnotations()[conventions.AnnotationSpecChecksum]
		_ = rwPaths
		return obj, execs, roPaths, sum
	}

	hasLine := func(raw string, wantInSBOB bool, wantSubstr string) bool {
		return strings.Contains(raw, `"in_sbob":`+map[bool]string{true: "true", false: "false"}[wantInSBOB]) && strings.Contains(raw, wantSubstr)
	}

	if _, err := ctrl.Step(ctx); err != nil {
		t.Fatalf("initial Step: %v", err)
	}
	initComplain := markAllInstalled()
	if initComplain == "" {
		t.Fatal("expected initial complain profile")
	}
	initObj, initExecs, initRO, initSum := getLatestComplain(initComplain)
	if !containsStr(initExecs, "/usr/local/bin/docker-entrypoint.sh") {
		t.Fatalf("expected /usr/local/bin/docker-entrypoint.sh in allowedExecutables, got %v", initExecs)
	}
	if !containsStr(initRO, "/usr/local/bin/docker-entrypoint.sh") {
		t.Fatalf("expected /usr/local/bin/docker-entrypoint.sh in readOnlyPaths, got %v", initRO)
	}
	if !containsStr(initRO, "/proc/?*/stat") {
		t.Fatalf("expected /proc/?*/stat in initial readOnlyPaths, got %v", initRO)
	}
	_ = initObj

	if err := ctrl.ExecuteOrder(ctx, LSMOrder{
		Op:               "switch_mode",
		Namespace:        "demo-app",
		WorkloadKind:     "Deployment",
		WorkloadName:     "redis-api",
		Container:        "redis",
		Mode:             "Complain",
		LocalhostProfile: initComplain,
	}); err != nil {
		t.Fatalf("switch_mode Complain: %v", err)
	}

	// Subtract /proc/?*/stat when base uses /proc/⋯/stat -> must actually remove from readOnlyPaths and roll checksum.
	if err := ctrl.ExecuteOrder(ctx, LSMOrder{
		Op:           "apply_overlay",
		Namespace:    "demo-app",
		WorkloadKind: "Deployment",
		WorkloadName: "redis-api",
		Container:    "redis",
		OverlayYAML:  "spec:\n  subtract:\n    opens:\n      - path: \"/proc/?*/stat\"\n",
	}); err != nil {
		t.Fatalf("apply_overlay subtract /proc/?*/stat: %v", err)
	}
	att1, err := dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo-app").Get(ctx, "redis-api-redis", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting attachment after subtract: %v", err)
	}
	subProf, _, _ := unstructured.NestedString(att1.Object, "spec", "localhostProfile")
	subSum, _, _ := unstructured.NestedString(att1.Object, "spec", "expectedSpecChecksum")
	if subSum == initSum {
		t.Fatalf("expected expectedSpecChecksum to change after subtracting /proc/?*/stat (still %s)", subSum)
	}
	subObj, _, subRO, _ := getLatestComplain(subProf)
	if containsStr(subRO, "/proc/?*/stat") {
		t.Fatalf("/proc/?*/stat must be removed from readOnlyPaths after subtract, got %v", subRO)
	}
	rawLinesSub := subObj.GetAnnotations()[annEnforceOverlapWarnings]
	if strings.Contains(rawLinesSub, `"in_sbob":true,"sbob_syntax":"file: /proc/?*/stat [r]"`) || strings.Contains(rawLinesSub, `"in_sbob":true,"sbob_syntax":"file: /proc/⋯/stat [r]"`) {
		t.Fatalf("subtracted /proc/?*/stat must not appear as in_sbob:true line: %s", rawLinesSub)
	}
	if !hasLine(rawLinesSub, false, "/proc/⋯/stat [r]") {
		t.Fatalf("expected subtracted /proc/⋯/stat line in enforce-overlap-warnings: %s", rawLinesSub)
	}

	// Re-allow /proc/⋯/stat -> must strip /proc/?*/stat from overlay subtract and restore readOnlyPaths.
	if err := ctrl.ExecuteOrder(ctx, LSMOrder{
		Op:           "apply_overlay",
		Namespace:    "demo-app",
		WorkloadKind: "Deployment",
		WorkloadName: "redis-api",
		Container:    "redis",
		OverlayYAML:  "spec:\n  opens:\n    - path: \"/proc/⋯/stat\"\n      flags: [O_RDONLY]\n",
	}); err != nil {
		t.Fatalf("apply_overlay re-allow /proc/⋯/stat: %v", err)
	}
	ovAfterReallow, err := dynClient.Resource(RuntimeProfileGVR).Namespace("demo-app").Get(ctx, "redis-api-redis-lsm-overlay", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting overlay after re-allow: %v", err)
	}
	subOpensRaw, _, _ := unstructured.NestedSlice(ovAfterReallow.Object, "spec", "subtract", "opens")
	if len(subOpensRaw) != 0 {
		t.Fatalf("expected /proc/?*/stat stripped from overlay subtract.opens, got %v", subOpensRaw)
	}
	att2, _ := dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo-app").Get(ctx, "redis-api-redis", metav1.GetOptions{})
	reallowProf, _, _ := unstructured.NestedString(att2.Object, "spec", "localhostProfile")
	reallowSum, _, _ := unstructured.NestedString(att2.Object, "spec", "expectedSpecChecksum")
	if reallowSum == subSum {
		t.Fatalf("expected checksum to roll after re-allowing /proc/⋯/stat")
	}
	reallowObj, _, reallowRO, _ := getLatestComplain(reallowProf)
	if !containsStr(reallowRO, "/proc/?*/stat") {
		t.Fatalf("expected /proc/?*/stat restored to readOnlyPaths, got %v", reallowRO)
	}
	if strings.Contains(reallowObj.GetAnnotations()[annEnforceOverlapWarnings], `"in_sbob":false,"sbob_syntax":"file: /proc/⋯/stat [r]"`) {
		t.Fatalf("re-allowed /proc/⋯/stat must not also appear as subtracted line")
	}

	// Allow /data/temp-⋯.rdb [rw], then subtract /data/temp-?*.rdb.
	if err := ctrl.ExecuteOrder(ctx, LSMOrder{
		Op:           "apply_overlay",
		Namespace:    "demo-app",
		WorkloadKind: "Deployment",
		WorkloadName: "redis-api",
		Container:    "redis",
		OverlayYAML:  "spec:\n  opens:\n    - path: \"/data/temp-⋯.rdb\"\n      flags: [O_RDWR]\n",
	}); err != nil {
		t.Fatalf("apply_overlay allow /data/temp-⋯.rdb: %v", err)
	}
	att3, _ := dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo-app").Get(ctx, "redis-api-redis", metav1.GetOptions{})
	tempProf, _, _ := unstructured.NestedString(att3.Object, "spec", "localhostProfile")
	tempObj, _ := dynClient.Resource(AppArmorProfileGVR).Get(ctx, tempProf, metav1.GetOptions{})
	tempRW, _, _ := unstructured.NestedStringSlice(tempObj.Object, "spec", "abstract", "filesystem", "readWritePaths")
	if !containsStr(tempRW, "/data/temp-?*.rdb") {
		t.Fatalf("expected /data/temp-?*.rdb in readWritePaths, got %v", tempRW)
	}

	if err := ctrl.ExecuteOrder(ctx, LSMOrder{
		Op:           "apply_overlay",
		Namespace:    "demo-app",
		WorkloadKind: "Deployment",
		WorkloadName: "redis-api",
		Container:    "redis",
		OverlayYAML:  "spec:\n  subtract:\n    opens:\n      - path: \"/data/temp-?*.rdb\"\n",
	}); err != nil {
		t.Fatalf("apply_overlay subtract /data/temp-?*.rdb: %v", err)
	}
	att4, _ := dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo-app").Get(ctx, "redis-api-redis", metav1.GetOptions{})
	tempSubProf, _, _ := unstructured.NestedString(att4.Object, "spec", "localhostProfile")
	tempSubObj, _ := dynClient.Resource(AppArmorProfileGVR).Get(ctx, tempSubProf, metav1.GetOptions{})
	tempSubRW, _, _ := unstructured.NestedStringSlice(tempSubObj.Object, "spec", "abstract", "filesystem", "readWritePaths")
	if containsStr(tempSubRW, "/data/temp-?*.rdb") {
		t.Fatalf("expected /data/temp-?*.rdb removed from readWritePaths after subtract, got %v", tempSubRW)
	}
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
