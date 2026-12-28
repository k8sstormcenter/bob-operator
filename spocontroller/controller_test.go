package spocontroller

import (
	"context"
	"encoding/json"
	"strings"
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
	k8stesting "k8s.io/client-go/testing"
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

func TestController_VerifiesImageDigestAndEnforcesAttackerProofInvariant(t *testing.T) {
	ctx := context.Background()
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "api-sbob"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "api", Image: "registry.example/api:v1"}},
				},
			},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-7d4b8c9f5-x2k9p",
			Namespace: "demo",
			Labels:    map[string]string{BindingLabel: "api-sbob"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "api-7d4b8c9f5",
			}},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "api", Image: "registry.example/api:v1"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:    "api",
				Image:   "registry.example/api:v1",
				ImageID: "docker.io/library/api@" + digestA,
				Ready:   true,
			}},
		},
	}

	rp := makeAuthoredRuntimeProfile("demo", "api-sbob-api")
	k8sClient := k8sfake.NewSimpleClientset(dep, pod)
	dynClient := newFakeDynamic(rp)
	now := time.Date(2026, 12, 27, 21, 0, 0, 0, time.UTC)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{
		Enabled:       true,
		GCGracePeriod: 10 * time.Minute,
		SPOVersion:    "v1.1.3",
	}, nil)
	ctrl.now = func() time.Time { return now }

	_, err := ctrl.Step(ctx)
	require.NoError(t, err)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, aaList.Items, 2)

	var enforceName, specChecksum string
	for _, item := range aaList.Items {
		mode, _, _ := unstructured.NestedString(item.Object, "spec", "mode")
		if mode == "Enforce" {
			enforceName = item.GetName()
			specChecksum = item.GetAnnotations()[conventions.AnnotationSpecChecksum]
		}
	}
	require.NotEmpty(t, enforceName)
	require.Len(t, specChecksum, 64)

	nodeStatus := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "security-profiles-operator.x-k8s.io/v1",
			"kind":       "SecurityProfileNodeStatus",
			"metadata": map[string]any{
				"name":      "node-1-" + enforceName,
				"namespace": "security-profiles-operator",
				"labels": map[string]any{
					"spo.x-k8s.io/profile-id": "AppArmorProfile-" + enforceName,
				},
			},
			"spec": map[string]any{
				"nodeName":    "node-1",
				"profileName": enforceName,
			},
			"status": map[string]any{"status": "Installed"},
		},
	}
	_, err = dynClient.Resource(NodeStatusGVR).Namespace("security-profiles-operator").Create(ctx, nodeStatus, metav1.CreateOptions{})
	require.NoError(t, err)

	att := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "sbob.k8sstormcenter.io/v1alpha1",
			"kind":       "AppArmorAttachment",
			"metadata": map[string]any{
				"name":       "api-api",
				"namespace":  "demo",
				"generation": int64(1),
			},
			"spec": map[string]any{
				"workloadRef": map[string]any{
					"kind": "Deployment",
					"name": "api",
				},
				"container":            "api",
				"mode":                 "Enforce",
				"localhostProfile":     enforceName,
				"expectedSpecChecksum": specChecksum,
				"expectedImageDigest":  digestA,
			},
		},
	}
	_, err = dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo").Create(ctx, att, metav1.CreateOptions{})
	require.NoError(t, err)

	tickApplied, err := ctrl.Step(ctx)
	require.NoError(t, err)
	require.Len(t, tickApplied.Attachments, 1)
	assert.Equal(t, "Applied", tickApplied.Attachments[0].Phase)
	assert.Equal(t, "Enforce", tickApplied.Attachments[0].AppliedMode)
	assert.Equal(t, digestA, tickApplied.Attachments[0].VerifiedImageDigest)
	assert.Equal(t, specChecksum, tickApplied.Attachments[0].VerifiedSpecChecksum)

	savedAtt, err := dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo").Get(ctx, "api-api", metav1.GetOptions{})
	require.NoError(t, err)
	gotVerDigest, _, _ := unstructured.NestedString(savedAtt.Object, "status", "verifiedImageDigest")
	gotVerSum, _, _ := unstructured.NestedString(savedAtt.Object, "status", "verifiedSpecChecksum")
	assert.Equal(t, digestA, gotVerDigest)
	assert.Equal(t, specChecksum, gotVerSum)

	crashingPod, err := k8sClient.CoreV1().Pods("demo").Get(ctx, pod.Name, metav1.GetOptions{})
	require.NoError(t, err)
	crashingPod.Annotations = map[string]string{
		"sbob/denied-events":     "9999",
		"sbob/fail-on-profile":   "true",
		"sbob/last-kernel-event": "DENIED exec /bin/sh",
	}
	crashingPod.Status.ContainerStatuses[0].Ready = false
	crashingPod.Status.ContainerStatuses[0].RestartCount = 57
	crashingPod.Status.ContainerStatuses[0].State = corev1.ContainerState{
		Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: "back-off 5m0s restarting failed container"},
	}
	crashingPod.Status.ContainerStatuses[0].LastTerminationState = corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{ExitCode: 137, Reason: "OOMKilled"},
	}
	_, err = k8sClient.CoreV1().Pods("demo").Update(ctx, crashingPod, metav1.UpdateOptions{})
	require.NoError(t, err)

	tickUnderAttack, err := ctrl.Step(ctx)
	require.NoError(t, err)
	require.Len(t, tickUnderAttack.Attachments, 1)
	assert.Equal(t, "Applied", tickUnderAttack.Attachments[0].Phase)
	assert.Equal(t, "Enforce", tickUnderAttack.Attachments[0].AppliedMode)
	assert.False(t, tickUnderAttack.Attachments[0].Patched)

	depAfterAttack, err := k8sClient.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, depAfterAttack.Spec.Template.Spec.Containers[0].SecurityContext)
	require.NotNil(t, depAfterAttack.Spec.Template.Spec.Containers[0].SecurityContext.AppArmorProfile)
	assert.Equal(t, enforceName, *depAfterAttack.Spec.Template.Spec.Containers[0].SecurityContext.AppArmorProfile.LocalhostProfile)

	depAfterAttack.Spec.Template.Spec.Containers[0].Image = "registry.example/api:v2"
	_, err = k8sClient.AppsV1().Deployments("demo").Update(ctx, depAfterAttack, metav1.UpdateOptions{})
	require.NoError(t, err)
	crashingPod.Spec.Containers[0].Image = "registry.example/api:v2"
	crashingPod.Status.ContainerStatuses[0].Image = "registry.example/api:v2"
	crashingPod.Status.ContainerStatuses[0].ImageID = "containerd://registry.example/api@" + digestB
	_, err = k8sClient.CoreV1().Pods("demo").Update(ctx, crashingPod, metav1.UpdateOptions{})
	require.NoError(t, err)

	now = now.Add(30 * time.Minute)
	tickRolloutMismatch, err := ctrl.Step(ctx)
	require.NoError(t, err)
	require.Len(t, tickRolloutMismatch.Attachments, 1)
	assert.Equal(t, "Blocked", tickRolloutMismatch.Attachments[0].Phase)
	assert.Equal(t, "Enforce", tickRolloutMismatch.Attachments[0].AppliedMode)
	assert.Equal(t, enforceName, tickRolloutMismatch.Attachments[0].AppliedProfile)
	assert.Equal(t, digestA, tickRolloutMismatch.Attachments[0].VerifiedImageDigest)
	assert.Equal(t, specChecksum, tickRolloutMismatch.Attachments[0].VerifiedSpecChecksum)
	assert.Contains(t, tickRolloutMismatch.Attachments[0].Message, "expectedImageDigest")

	depStillEnforced, err := k8sClient.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, enforceName, *depStillEnforced.Spec.Template.Spec.Containers[0].SecurityContext.AppArmorProfile.LocalhostProfile)
}

func TestController_NodeLSMRefinements_UbuntuSELinuxAndCordonedPod(t *testing.T) {
	ctx := context.Background()
	ubuntuSelNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ubuntu-sel-node",
			Labels: map[string]string{
				"kubernetes.io/hostname":                             "ubuntu-sel-node",
				"security.profiles-operator.x-k8s.io/enable-selinux": "true",
			},
		},
		Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OSImage: "Ubuntu 24.04.5 LTS"}},
	}
	cordonedRocky := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "cordoned-rocky",
			Labels: map[string]string{"kubernetes.io/hostname": "cordoned-rocky"},
		},
		Spec:   corev1.NodeSpec{Unschedulable: true},
		Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OSImage: "Rocky Linux 9.9"}},
	}
	ubuntuAANode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "ubuntu-aa-node",
			Labels: map[string]string{"kubernetes.io/hostname": "ubuntu-aa-node", "pool": "aa"},
		},
		Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OSImage: "Ubuntu 24.04.4 LTS"}},
	}

	depUbuntuSel := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "usel-app", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "usel-sbob"}},
				Spec: corev1.PodSpec{
					NodeSelector: map[string]string{"kubernetes.io/hostname": "ubuntu-sel-node"},
					Containers:   []corev1.Container{{Name: "app", Image: "nginx:1.28"}},
				},
			},
		},
	}
	depCordoned := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "cordoned-app", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "cordoned-sbob"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.28"}},
				},
			},
		},
	}
	podOnCordoned := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cordoned-app-5c8b9d-abcde",
			Namespace: "demo",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "cordoned-app-5c8b9d",
			}},
		},
		Spec: corev1.PodSpec{
			NodeName:   "cordoned-rocky",
			Containers: []corev1.Container{{Name: "app", Image: "nginx:1.28"}},
		},
	}

	k8sClient := k8sfake.NewSimpleClientset(ubuntuSelNode, cordonedRocky, ubuntuAANode, depUbuntuSel, depCordoned, podOnCordoned)
	dynClient := newFakeDynamic(
		makeAuthoredRuntimeProfile("demo", "usel-sbob-app"),
		makeAuthoredRuntimeProfile("demo", "cordoned-sbob-app"),
	)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{Enabled: true}, nil)

	tick, err := ctrl.Step(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, tick.WorkloadsStaged)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	assert.Empty(t, aaList.Items, "neither Ubuntu-SELinux nor cordoned Rocky pod should stage AppArmorProfile")

	selList, err := dynClient.Resource(SELinuxProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	assert.Len(t, selList.Items, 4, "both SELinux workloads should stage Complain + Enforce SelinuxProfile pairs")
}

func TestController_UISBoBOverlayPortsRestageSELinuxProfile(t *testing.T) {
	ctx := context.Background()
	selNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "rocky-node"},
		Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OSImage: "Rocky Linux 9.9"}},
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "sshd", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "sshd-sbob"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "sshd", Image: "alpine:3.20"}},
				},
			},
		},
	}
	rp := makeAuthoredRuntimeProfile("demo", "sshd-sbob-sshd")
	overlay := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "profiles.sbob/v1beta1",
			"kind":       "RuntimeProfile",
			"metadata": map[string]any{
				"name":      "sshd-sshd-lsm-overlay",
				"namespace": "demo",
				"annotations": map[string]any{
					conventions.AnnotationManagedBy: "user",
				},
			},
			"spec": map[string]any{
				"ports": []any{"tcp listen :22"},
				"subtract": map[string]any{
					"ports": []any{"tcp/6379"},
				},
			},
		},
	}

	k8sClient := k8sfake.NewSimpleClientset(selNode, dep)
	dynClient := newFakeDynamic(rp, overlay)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{Enabled: true}, nil)

	tick, err := ctrl.Step(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, tick.WorkloadsStaged)

	selList, err := dynClient.Resource(SELinuxProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, selList.Items, 2)

	resPerms, _, _ := unstructured.NestedStringSlice(selList.Items[0].Object, "spec", "allow", "reserved_port_t", "tcp_socket")
	assert.Equal(t, []string{"name_bind"}, resPerms)
	_, hasUnreserved, _ := unstructured.NestedMap(selList.Items[0].Object, "spec", "allow", "unreserved_port_t")
	assert.False(t, hasUnreserved, "subtracted port 6379 must be removed from SelinuxProfile allow map")
}

func TestController_HydratesStrippedListSpecsViaGetFromAggregatedStorage(t *testing.T) {
	ctx := context.Background()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "cache"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "memcached", Image: "memcached:1.6"}},
				},
			},
		},
	}
	baseFrag := makeAuthoredRuntimeProfile("demo", "cache-memcached-base")
	baseFrag.SetLabels(map[string]string{
		conventions.LabelBundle:                "cache-memcached",
		conventions.LabelFragmentClass:         conventions.ValueFragmentClassBase,
		conventions.LabelWorkloadKind:          "Deployment",
		conventions.LabelWorkloadName:          "cache",
		conventions.LabelWorkloadContainerName: "memcached",
	})
	dynClient := newFakeDynamic(baseFrag)
	dynClient.PrependReactor("list", "runtimeprofiles", func(action k8stesting.Action) (bool, runtime.Object, error) {
		summary := baseFrag.DeepCopy()
		summary.Object["spec"] = map[string]any{}
		list := &unstructured.UnstructuredList{
			Object: map[string]any{
				"apiVersion": "profiles.sbob/v1beta1",
				"kind":       "RuntimeProfileList",
			},
			Items: []unstructured.Unstructured{*summary},
		}
		return true, list, nil
	})

	k8sClient := k8sfake.NewSimpleClientset(dep)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{Enabled: true}, nil)

	tick, err := ctrl.Step(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, tick.WorkloadsStaged)
	assert.Empty(t, tick.StageErrors)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, aaList.Items, 2)
	execs, _, _ := unstructured.NestedStringSlice(aaList.Items[0].Object, "spec", "abstract", "executable", "allowedExecutables")
	assert.Contains(t, execs, "/usr/local/bin/redis-server", "must hydrate full spec via Get when aggregated storage strips spec on List")
}

func TestController_EnforceOverlapWarningsAndFourDimensionOverlay(t *testing.T) {
	ctx := context.Background()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "redis", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "redis-sbob"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "redis", Image: "redis:7.4"}},
				},
			},
		},
	}
	rp := &unstructured.Unstructured{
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
				"execs": []any{
					map[string]any{"path": "/bin/*"},
					map[string]any{"path": "/usr/local/bin/redis-server"},
				},
				"opens": []any{
					map[string]any{"path": "/etc/*", "flags": []any{"O_RDONLY"}},
					map[string]any{"path": "/etc/redis/redis.conf", "flags": []any{"O_RDWR"}},
				},
				"capabilities": []any{"setgid", "setuid", "sys_rawio"},
				"ingress": []any{
					map[string]any{
						"ports": []any{
							map[string]any{"protocol": "TCP", "port": int64(6379)},
							map[string]any{"protocol": "TCP", "port": int64(8080)},
						},
					},
				},
				"egress": []any{
					map[string]any{
						"ports": []any{
							map[string]any{"protocol": "UDP", "port": int64(53)},
							map[string]any{"protocol": "TCP", "port": int64(443)},
						},
					},
				},
			},
		},
	}
	overlay := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "profiles.sbob/v1beta1",
			"kind":       "RuntimeProfile",
			"metadata": map[string]any{
				"name":      "redis-redis-lsm-overlay",
				"namespace": "demo",
				"annotations": map[string]any{
					conventions.AnnotationManagedBy: "user",
				},
			},
			"spec": map[string]any{
				"execs":        []any{"/usr/bin/uname"},
				"files":        []any{map[string]any{"path": "/usr/lib/libz.so.1", "capabilities": []any{"mr"}}},
				"capabilities": []any{"net_bind_service"},
				"ports":        []any{"tcp connect :6380"},
				"subtract": map[string]any{
					"execs":        []any{map[string]any{"path": "/bin/sh"}},
					"files":        []any{map[string]any{"path": "/etc/shadow"}},
					"capabilities": []any{"setuid"},
					"ports":        []any{"tcp listen :8080", "tcp connect :443"},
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
	assert.Empty(t, tick.StageErrors)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, aaList.Items, 2)

	aa := aaList.Items[0]
	execs, _, _ := unstructured.NestedStringSlice(aa.Object, "spec", "abstract", "executable", "allowedExecutables")
	assert.Contains(t, execs, "/usr/bin/uname")
	libs, _, _ := unstructured.NestedStringSlice(aa.Object, "spec", "abstract", "executable", "allowedLibraries")
	assert.Contains(t, libs, "/usr/lib/libz.so.1")
	caps, _, _ := unstructured.NestedStringSlice(aa.Object, "spec", "abstract", "capability", "allowedCapabilities")
	assert.Contains(t, caps, "net_bind_service")
	assert.NotContains(t, caps, "setuid")

	var aaPayload struct {
		Warnings []string         `json:"warnings"`
		Lines    []lsmProfileLine `json:"lines"`
	}
	require.NoError(t, json.Unmarshal([]byte(aa.GetAnnotations()[annEnforceOverlapWarnings]), &aaPayload))
	assert.Contains(t, aaPayload.Warnings, "subtract exec /bin/sh overlaps allowedExecutables (/bin/**)")
	assert.Contains(t, aaPayload.Warnings, "subtract file /etc/shadow overlaps readOnlyPaths /etc/**")
	assert.Contains(t, aaPayload.Warnings, "subtract port tcp listen :8080 remains permitted by coarse AppArmor tcp rule")

	var aaDiffs []string
	require.NoError(t, json.Unmarshal([]byte(aa.GetAnnotations()[annEnforceDifferencesSummary]), &aaDiffs))
	assert.Contains(t, aaDiffs, "readOnlyPaths /etc/** denies readWritePaths /etc/redis/redis.conf in Block mode")
	assert.Contains(t, aaDiffs, "capability sys_rawio grants mount, remount, umount, /sbin/fsck, and /sbin/fsck.ext4")
	for _, msg := range append(aaPayload.Warnings, aaDiffs...) {
		lower := strings.ToLower(msg)
		assert.NotContains(t, lower, "spo")
		assert.NotContains(t, lower, "telemetry")
		assert.NotContains(t, lower, "safe")
		assert.NotContains(t, lower, "ready")
	}

	hasDirectionalListen := false
	hasSubListen := false
	hasSubConnect := false
	hasUDPConnect := false
	for _, l := range aaPayload.Lines {
		switch l.SBOBSyntax {
		case "port: tcp listen :6379":
			hasDirectionalListen = l.InSBOB
		case "port: tcp listen :8080":
			hasSubListen = !l.InSBOB && l.SELinuxMapNote == "≠ Subtracted"
		case "port: tcp connect :443":
			hasSubConnect = !l.InSBOB && l.SELinuxMapNote == "≠ Subtracted"
		case "port: udp connect :53":
			hasUDPConnect = l.InSBOB && !l.SELinuxConvert
		}
	}
	assert.True(t, hasDirectionalListen, "expected directional tcp listen :6379 line")
	assert.True(t, hasSubListen, "expected subtracted tcp listen :8080 line")
	assert.True(t, hasSubConnect, "expected subtracted tcp connect :443 line")
	assert.True(t, hasUDPConnect, "expected read-only udp connect :53 line")

	selList, err := dynClient.Resource(SELinuxProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, selList.Items, 2)
	var selPayload struct {
		Warnings []string `json:"warnings"`
	}
	require.NoError(t, json.Unmarshal([]byte(selList.Items[0].GetAnnotations()[annEnforceOverlapWarnings]), &selPayload))
	assert.Contains(t, selPayload.Warnings, "subtract port tcp listen :8080 shares SELinux type unreserved_port_t with allowed port :6379")
}

func TestController_BackfillsDriftedAppArmorAnnotationsIdempotently(t *testing.T) {
	ctx := context.Background()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "redis", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "redis-sbob"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "redis", Image: "redis:7.4"}},
				},
			},
		},
	}
	rp := makeAuthoredRuntimeProfile("demo", "redis-sbob-redis")
	k8sClient := k8sfake.NewSimpleClientset(dep)
	dynClient := newFakeDynamic(rp)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{Enabled: true, SPOVersion: "v1.1.3"}, nil)

	_, err := ctrl.Step(ctx)
	require.NoError(t, err)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, aaList.Items, 2)

	stale := aaList.Items[0].DeepCopy()
	_ = unstructured.SetNestedField(stale.Object, "Enabled", "spec", "state")
	anns := stale.GetAnnotations()
	delete(anns, annEnforceDifferencesSummary)
	anns["spo.x-k8s.io/controller-note"] = "preserve-third-party"
	stale.SetAnnotations(anns)
	_, err = dynClient.Resource(AppArmorProfileGVR).Update(ctx, stale, metav1.UpdateOptions{})
	require.NoError(t, err)

	selList, err := dynClient.Resource(SELinuxProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, selList.Items, 2)
	for i := range selList.Items {
		selCopy := selList.Items[i].DeepCopy()
		_ = unstructured.SetNestedField(selCopy.Object, "Enabled", "spec", "state")
		_, err = dynClient.Resource(SELinuxProfileGVR).Update(ctx, selCopy, metav1.UpdateOptions{})
		require.NoError(t, err)
	}

	dynClient.ClearActions()
	_, err = ctrl.Step(ctx)
	require.NoError(t, err)

	refreshed, err := dynClient.Resource(AppArmorProfileGVR).Get(ctx, stale.GetName(), metav1.GetOptions{})
	require.NoError(t, err)
	assert.NotEmpty(t, refreshed.GetAnnotations()[annEnforceDifferencesSummary])
	assert.Equal(t, "preserve-third-party", refreshed.GetAnnotations()["spo.x-k8s.io/controller-note"])
	stateVal, _, _ := unstructured.NestedString(refreshed.Object, "spec", "state")
	assert.Equal(t, "Enabled", stateVal, "must preserve SPO CRD OpenAPI defaulted spec.state field")

	dynClient.ClearActions()
	_, err = ctrl.Step(ctx)
	require.NoError(t, err)
	for _, act := range dynClient.Actions() {
		if act.GetResource() == AppArmorProfileGVR || act.GetResource() == SELinuxProfileGVR {
			assert.NotEqual(t, "update", act.GetVerb(), "steady-state tick must not churn SPO profile updates when spec.state=Enabled is defaulted")
		}
	}
}

func TestController_VerifiesReplicaSetOwnerReferenceAndReusesTickLists(t *testing.T) {
	ctx := context.Background()
	digestGood := "sha256:" + strings.Repeat("1", 64)
	digestRogue := "sha256:" + strings.Repeat("9", 64)

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{BindingLabel: "web-sbob"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "web", Image: "nginx:1.28"}},
				},
			},
		},
	}
	ownedRS := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-6b7f8c9d4",
			Namespace: "demo",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       "web",
			}},
		},
	}
	standaloneRS := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-standalone",
			Namespace: "demo",
		},
	}
	goodPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-6b7f8c9d4-aaaaa",
			Namespace: "demo",
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: "apps/v1",
					Kind:       "ReplicaSet",
					Name:       "web-standalone",
				},
				{
					APIVersion: "apps/v1",
					Kind:       "ReplicaSet",
					Name:       "web-6b7f8c9d4",
				},
			},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.28"}}},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:    "web",
				Image:   "nginx:1.28",
				ImageID: "containerd://nginx@" + digestGood,
			}},
		},
	}
	roguePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-standalone-bbbbb",
			Namespace: "demo",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "web-standalone",
			}},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.28"}}},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:    "web",
				Image:   "nginx:1.28",
				ImageID: "containerd://nginx@" + digestRogue,
			}},
		},
	}

	rp := makeAuthoredRuntimeProfile("demo", "web-sbob-web")
	k8sClient := k8sfake.NewSimpleClientset(dep, ownedRS, standaloneRS, goodPod, roguePod)
	dynClient := newFakeDynamic(rp)
	ctrl := NewController(k8sClient, dynClient, config.SPOControllerConfig{Enabled: true}, nil)

	_, err := ctrl.Step(ctx)
	require.NoError(t, err)

	aaList, err := dynClient.Resource(AppArmorProfileGVR).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	var complainName string
	for _, item := range aaList.Items {
		if m, _, _ := unstructured.NestedString(item.Object, "spec", "mode"); m == "Complain" {
			complainName = item.GetName()
		}
	}
	require.NotEmpty(t, complainName)

	nodeStatus := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "security-profiles-operator.x-k8s.io/v1",
			"kind":       "SecurityProfileNodeStatus",
			"metadata": map[string]any{
				"name":      "node-1-" + complainName,
				"namespace": "security-profiles-operator",
				"labels":    map[string]any{"spo.x-k8s.io/profile-id": "AppArmorProfile-" + complainName},
			},
			"spec":   map[string]any{"nodeName": "node-1", "profileName": complainName},
			"status": map[string]any{"status": "Installed"},
		},
	}
	_, err = dynClient.Resource(NodeStatusGVR).Namespace("security-profiles-operator").Create(ctx, nodeStatus, metav1.CreateOptions{})
	require.NoError(t, err)

	att := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "sbob.k8sstormcenter.io/v1alpha1",
			"kind":       "AppArmorAttachment",
			"metadata":   map[string]any{"name": "web-web", "namespace": "demo", "generation": int64(1)},
			"spec": map[string]any{
				"workloadRef":         map[string]any{"kind": "Deployment", "name": "web"},
				"container":           "web",
				"mode":                "Complain",
				"localhostProfile":    complainName,
				"expectedImageDigest": digestGood,
			},
		},
	}
	_, err = dynClient.Resource(AppArmorAttachmentGVR).Namespace("demo").Create(ctx, att, metav1.CreateOptions{})
	require.NoError(t, err)

	k8sClient.ClearActions()
	dynClient.ClearActions()

	res, err := ctrl.Step(ctx)
	require.NoError(t, err)
	require.Len(t, res.Attachments, 1)
	assert.Equal(t, "Applied", res.Attachments[0].Phase, "standalone ReplicaSet pod with web- prefix must not poison image digest check")
	assert.Equal(t, digestGood, res.Attachments[0].VerifiedImageDigest)

	rpListCalls := 0
	for _, act := range dynClient.Actions() {
		if act.GetVerb() == "list" && act.GetResource() == RuntimeProfileGVR {
			rpListCalls++
		}
	}
	assert.Equal(t, 1, rpListCalls, "RuntimeProfiles must be listed once per Step tick, not re-listed per attachment")
}
