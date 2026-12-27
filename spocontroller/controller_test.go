package spocontroller

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/k8sstormcenter/sbob-go/conventions"
	"github.com/kubescape/operator/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func newFakeDynamic(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	listKinds := map[schema.GroupVersionResource]string{
		AppArmorProfileGVR:    "AppArmorProfileList",
		SELinuxProfileGVR:     "SelinuxProfileList",
		NodeStatusGVR:         "SecurityProfileNodeStatusList",
		AppArmorAttachmentGVR: "AppArmorAttachmentList",
		RuntimeProfileGVR:     "RuntimeProfileList",
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, objs...)
}

func makeAuthoredRuntimeProfile(ns, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "profiles.sbob/v1beta1",
			"kind":       "RuntimeProfile",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
				"annotations": map[string]any{
					conventions.AnnotationManagedBy: conventions.ValueManagedByUser,
				},
			},
			"spec": map[string]any{
				"execs": []any{
					map[string]any{"path": "/usr/local/bin/redis-server"},
					map[string]any{"path": "/bin/sh"},
				},
				"opens": []any{
					map[string]any{"path": "/data/dump.rdb", "flags": []any{"O_RDWR", "O_CREAT"}},
					map[string]any{"path": "/usr/lib/libc.so.6", "flags": []any{"O_RDONLY"}},
				},
				"capabilities": []any{"setgid", "setuid"},
				"ingress": []any{
					map[string]any{
						"ports": []any{
							map[string]any{"protocol": "TCP", "port": int64(6379)},
						},
					},
				},
			},
		},
	}
}

func TestController_StagesAppArmorAndSELinuxAndAppliesAttachmentsWithoutManualBobctl(t *testing.T) {
	ctx := context.Background()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "redis", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{BindingLabel: "redis-sbob"},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "redis", Image: "redis:7.4"}},
				},
			},
		},
	}
	k8sClient := k8sfake.NewSimpleClientset(dep)
	rp := makeAuthoredRuntimeProfile("demo", "redis-sbob-redis")
	dynClient := newFakeDynamic(rp)

	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{
		Enabled:           true,
		ReconcileInterval: 5 * time.Second,
		GCGracePeriod:     10 * time.Minute,
		SPOVersion:        "v1.1.3",
	}, nil)

	tick1, err := ctrl.Step(ctx)
	require.NoError(t, err)
	assert.True(t, tick1.SPOAvailable)
	assert.Equal(t, 1, tick1.WorkloadsStaged)
	assert.Empty(t, tick1.StageErrors)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, aaList.Items, 2)

	selList, err := dynClient.Resource(SELinuxProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, selList.Items, 2)

	var complainName, enforceName string
	for _, item := range aaList.Items {
		mode, _, _ := unstructured.NestedString(item.Object, "spec", "mode")
		rawOverlap := item.GetAnnotations()[annEnforceOverlapWarnings]
		require.NotEmpty(t, rawOverlap)
		var parsed struct {
			Lines []lsmProfileLine `json:"lines"`
		}
		require.NoError(t, json.Unmarshal([]byte(rawOverlap), &parsed))
		assert.NotEmpty(t, parsed.Lines)
		if mode == "Complain" {
			complainName = item.GetName()
		} else if mode == "Enforce" {
			enforceName = item.GetName()
		}
	}
	require.NotEmpty(t, complainName)
	require.NotEmpty(t, enforceName)

	var selComplainName, selEnforceName string
	for _, item := range selList.Items {
		mode, _, _ := unstructured.NestedString(item.Object, "spec", "mode")
		caps, _, _ := unstructured.NestedStringSlice(item.Object, "spec", "allow", "@self", "capability")
		assert.Equal(t, []string{"setgid", "setuid"}, caps)
		tcpPerms, _, _ := unstructured.NestedStringSlice(item.Object, "spec", "allow", "unreserved_port_t", "tcp_socket")
		assert.Equal(t, []string{"name_bind"}, tcpPerms)
		if mode == "Permissive" {
			selComplainName = item.GetName()
		} else if mode == "Enforcing" {
			selEnforceName = item.GetName()
		}
	}
	require.NotEmpty(t, selComplainName)
	require.NotEmpty(t, selEnforceName)

	att := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "sbob.k8sstormcenter.io/v1alpha1",
			"kind":       "AppArmorAttachment",
			"metadata": map[string]any{
				"name":       "redis-redis",
				"namespace":  "demo",
				"generation": int64(1),
			},
			"spec": map[string]any{
				"workloadRef": map[string]any{
					"kind": "Deployment",
					"name": "redis",
				},
				"container":        "redis",
				"mode":             "Enforce",
				"localhostProfile": enforceName,
			},
		},
	}
	_, err = dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo").Create(ctx, att, metav1.CreateOptions{})
	require.NoError(t, err)

	tickPending, err := ctrl.Step(ctx)
	require.NoError(t, err)
	require.Len(t, tickPending.Attachments, 1)
	assert.Equal(t, "Blocked", tickPending.Attachments[0].Phase, "must refuse patching before SPO node installation")

	nodeStatus := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "security-profiles-operator.x-k8s.io/v1",
			"kind":       "SecurityProfileNodeStatus",
			"metadata": map[string]any{
				"name":      "ubuntu-node-" + enforceName,
				"namespace": "demo",
				"labels": map[string]any{
					"spo.x-k8s.io/profile-id": "AppArmorProfile-" + enforceName,
				},
			},
			"spec": map[string]any{
				"nodeName":    "ubuntu-node-1",
				"profileName": enforceName,
			},
			"status": map[string]any{
				"status": "Installed",
			},
		},
	}
	_, err = dynClient.Resource(NodeStatusGVR).Namespace("demo").Create(ctx, nodeStatus, metav1.CreateOptions{})
	require.NoError(t, err)

	tickApplied, err := ctrl.Step(ctx)
	require.NoError(t, err)
	require.Len(t, tickApplied.Attachments, 1)
	assert.Equal(t, "Applied", tickApplied.Attachments[0].Phase)
	assert.True(t, tickApplied.Attachments[0].Patched)

	updatedDep, err := k8sClient.AppsV1().Deployments("demo").Get(ctx, "redis", metav1.GetOptions{})
	require.NoError(t, err)
	sc := updatedDep.Spec.Template.Spec.Containers[0].SecurityContext
	require.NotNil(t, sc)
	require.NotNil(t, sc.AppArmorProfile)
	assert.Equal(t, corev1.AppArmorProfileTypeLocalhost, sc.AppArmorProfile.Type)
	require.NotNil(t, sc.AppArmorProfile.LocalhostProfile)
	assert.Equal(t, enforceName, *sc.AppArmorProfile.LocalhostProfile)
}

func TestController_UISBoBOverlaySubtractRestagesCleanProfiles(t *testing.T) {
	ctx := context.Background()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{BindingLabel: "web-sbob"},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "nginx", Image: "nginx:1.28"}},
				},
			},
		},
	}
	rp := makeAuthoredRuntimeProfile("demo", "web-sbob-nginx")
	overlay := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "profiles.sbob/v1beta1",
			"kind":       "RuntimeProfile",
			"metadata": map[string]any{
				"name":      "web-nginx-lsm-overlay",
				"namespace": "demo",
				"annotations": map[string]any{
					conventions.AnnotationManagedBy: "user",
				},
			},
			"spec": map[string]any{
				"files": []any{
					map[string]any{"path": "/etc/nginx/conf.d/app.conf", "capabilities": []any{"read"}},
				},
				"subtract": map[string]any{
					"execs": []any{
						map[string]any{"path": "/bin/sh"},
					},
				},
			},
		},
	}

	k8sClient := k8sfake.NewSimpleClientset(dep)
	dynClient := newFakeDynamic(rp, overlay)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{Enabled: true}, nil)

	tick, err := ctrl.Step(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, tick.WorkloadsStaged)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, aaList.Items, 2)

	execs, _, _ := unstructured.NestedStringSlice(aaList.Items[0].Object, "spec", "abstract", "executable", "allowedExecutables")
	assert.Contains(t, execs, "/usr/local/bin/redis-server")
	assert.NotContains(t, execs, "/bin/sh", "subtracted /bin/sh must be omitted from SPO allowedExecutables")

	roPaths, _, _ := unstructured.NestedStringSlice(aaList.Items[0].Object, "spec", "abstract", "filesystem", "readOnlyPaths")
	assert.Contains(t, roPaths, "/etc/nginx/conf.d/app.conf")
}

func TestController_NodeLSMTargetingStagesMatchingLSMOnly(t *testing.T) {
	ctx := context.Background()
	aaNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "ubuntu-node", Labels: map[string]string{"kubernetes.io/hostname": "ubuntu-node"}},
		Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OSImage: "Ubuntu 24.04.4 LTS"}},
	}
	selNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "rocky-node", Labels: map[string]string{"kubernetes.io/hostname": "rocky-node"}},
		Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OSImage: "Rocky Linux 9.9 (Blue Onyx)"}},
	}
	aaDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "aa-app", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "aa-sbob"}},
				Spec: corev1.PodSpec{
					NodeSelector: map[string]string{"kubernetes.io/hostname": "ubuntu-node"},
					Containers:   []corev1.Container{{Name: "app", Image: "nginx:1.28"}},
				},
			},
		},
	}
	selDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "sel-app", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "sel-sbob"}},
				Spec: corev1.PodSpec{
					NodeSelector: map[string]string{"kubernetes.io/hostname": "rocky-node"},
					Containers:   []corev1.Container{{Name: "app", Image: "nginx:1.28"}},
				},
			},
		},
	}
	k8sClient := k8sfake.NewSimpleClientset(aaNode, selNode, aaDep, selDep)
	dynClient := newFakeDynamic(
		makeAuthoredRuntimeProfile("demo", "aa-sbob-app"),
		makeAuthoredRuntimeProfile("demo", "sel-sbob-app"),
	)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{Enabled: true}, nil)

	tick, err := ctrl.Step(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, tick.WorkloadsStaged)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	assert.Len(t, aaList.Items, 2, "only AppArmor node workload should get AppArmorProfile pair")

	selList, err := dynClient.Resource(SELinuxProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	assert.Len(t, selList.Items, 2, "only SELinux node workload should get SelinuxProfile pair")
}
