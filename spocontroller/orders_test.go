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
	"k8s.io/client-go/kubernetes/fake"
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
