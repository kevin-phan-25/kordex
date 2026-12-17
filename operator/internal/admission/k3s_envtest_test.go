package admission

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1beta1 "k8s.io/api/policy/v1beta1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	controlleradmission "sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"kordex.local/api/lifecycle"
	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
	"kordex.local/operator/internal/execution"
)

func TestK3sBoundaryIsInvokedByKubernetesAPIServerAndFailsClosed(t *testing.T) {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		t.Skip("KUBEBUILDER_ASSETS is required for the Kubernetes API-server admission test")
	}
	temp := t.TempDir()
	writeSUCPlanCRD(t, temp)
	env := &envtest.Environment{
		BinaryAssetsDirectory: assets,
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd"),
			temp,
		},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})

	wh := envtest.WebhookInstallOptions{
		ValidatingWebhooks: []*admissionregistrationv1.ValidatingWebhookConfiguration{testK3sWebhookConfiguration()},
	}
	if err := wh.PrepWithoutInstalling(); err != nil {
		t.Fatal(err)
	}
	defer wh.Cleanup()
	server := webhook.NewServer(webhook.Options{
		Host: wh.LocalServingHost, Port: wh.LocalServingPort,
		CertDir: wh.LocalServingCertDir, CertName: "tls.crt", KeyName: "tls.key",
	})
	boundaryClient, err := newAdmissionTestClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	adminKube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	adminDynamic, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	boundary := &K3sBoundary{Reader: boundaryClient, Kube: adminKube, Dynamic: adminDynamic, OperationNamespace: "kordex-system", SUCNamespace: "system-upgrade", OperatorServiceAccount: "kordex-operator", JobControllerPrincipal: "system:serviceaccount:kube-system:job-controller"}
	server.Register("/validate-k3s-execution", &controlleradmission.Webhook{Handler: boundary})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Start(ctx) }()
	waitForAdmissionListener(t, wh.LocalServingHost, wh.LocalServingPort, serverErr)

	if err := wh.Install(cfg); err != nil {
		t.Fatal(err)
	}
	dynamicClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	api, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, namespace := range []string{"system-upgrade", "kordex-system"} {
		if _, err := api.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	plan := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "upgrade.cattle.io/v1", "kind": "Plan",
		"metadata": map[string]any{
			"name": "unauthorized-k3s-plan", "namespace": "system-upgrade",
			"annotations": map[string]any{K3sOperationAnnotation: "123e4567-e89b-42d3-a456-426614174000"},
		},
		"spec": map[string]any{"version": "v1.37.1+k3s1"},
	}}
	_, err = dynamicClient.Resource(sucPlanGVR).Namespace("system-upgrade").Create(ctx, plan, metav1.CreateOptions{})
	if err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server did not reject unauthorized SUC Plan through admission: %v", err)
	}

	operatorDynamic, sucDynamic, sucKube, expectedPlan := setupValidK3sAdmissionOperation(t, ctx, cfg, boundaryClient, adminKube, boundary)
	// The no-drain installation grants SUC Node update so it can record its
	// completed Plan hash, but deliberately omits Pod eviction rights.
	if err := sucKube.CoreV1().Pods("default").Evict(ctx, &policyv1beta1.Eviction{ObjectMeta: metav1.ObjectMeta{Name: "unrelated-pod", Namespace: "default"}}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC service account unexpectedly has authority to evict an unrelated Pod: %v", err)
	}
	// The SUC namespace is dedicated to Kordex because any Plan can cause SUC
	// to create a privileged host-mutating Job. Even a Plan that currently
	// selects another Node is rejected unless it is bound to a live operation.
	unrelatedPlan := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "upgrade.cattle.io/v1", "kind": "Plan",
		"metadata": map[string]any{"name": "other-suc-plan", "namespace": "system-upgrade"},
		"spec":     map[string]any{"version": "v1.36.8+k3s1", "nodeSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/hostname": "another-node"}}},
	}}
	if _, err := adminDynamic.Resource(sucPlanGVR).Namespace("system-upgrade").Create(ctx, unrelatedPlan, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an unowned SUC Plan that does not select the currently reserved Node: %v", err)
	}
	if _, err := sucDynamic.Resource(sucPlanGVR).Namespace("system-upgrade").Create(ctx, unrelatedPlan.DeepCopy(), metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC service account created an unauthorized Plan: %v", err)
	}
	conflictingPlan := unrelatedPlan.DeepCopy()
	conflictingPlan.SetName("conflicting-suc-plan")
	if err := unstructured.SetNestedStringMap(conflictingPlan.Object, map[string]string{lifecycle.K3sUpgradeOperationLabel: "123e4567-e89b-42d3-a456-426614174000"}, "spec", "nodeSelector", "matchLabels"); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDynamic.Resource(sucPlanGVR).Namespace("system-upgrade").Create(ctx, conflictingPlan, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an unowned SUC Plan that selects a Kordex-reserved Node: %v", err)
	}
	unrelatedJob := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "unrelated-job"}, Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyNever, Containers: []corev1.Container{{Name: "plain", Image: "busybox:1.36"}}}}}}
	if _, err := api.BatchV1().Jobs("system-upgrade").Create(ctx, unrelatedJob, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an unowned Job in the SUC namespace: %v", err)
	}
	privileged := true
	unauthorizedPrivilegedJob := unrelatedJob.DeepCopy()
	unauthorizedPrivilegedJob.Name = "unowned-privileged-job"
	unauthorizedPrivilegedJob.Spec.Template.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: &privileged}
	unauthorizedPrivilegedJob.Spec.Template.Spec.Volumes = []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}}
	unauthorizedPrivilegedJob.Spec.Template.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "host", MountPath: "/host"}}
	if _, err := api.BatchV1().Jobs("system-upgrade").Create(ctx, unauthorizedPrivilegedJob, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an unowned privileged Job in the SUC namespace: %v", err)
	}
	if _, err := sucKube.BatchV1().Jobs("system-upgrade").Create(ctx, unauthorizedPrivilegedJob, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC service account created an unowned privileged Job: %v", err)
	}
	if _, err := sucKube.BatchV1().Jobs("system-upgrade").Create(ctx, unrelatedJob.DeepCopy(), metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC service account created an unowned non-privileged Job: %v", err)
	}
	unrelatedPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "unrelated-pod"}, Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyNever, Containers: []corev1.Container{{Name: "plain", Image: "busybox:1.36"}}}}
	if _, err := api.CoreV1().Pods("system-upgrade").Create(ctx, unrelatedPod, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an unowned Pod in the SUC namespace: %v", err)
	}
	unauthorizedPrivilegedPod := unrelatedPod.DeepCopy()
	unauthorizedPrivilegedPod.Name = "unowned-privileged-pod"
	unauthorizedPrivilegedPod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: &privileged}
	unauthorizedPrivilegedPod.Spec.Volumes = []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}}
	unauthorizedPrivilegedPod.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "host", MountPath: "/host"}}
	if _, err := api.CoreV1().Pods("system-upgrade").Create(ctx, unauthorizedPrivilegedPod, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an unowned privileged Pod in the SUC namespace: %v", err)
	}
	planObject, err := planToUnstructured(expectedPlan)
	if err != nil {
		t.Fatal(err)
	}
	wrongNodePlan := planObject.DeepCopy()
	wrongNodeAnnotations := wrongNodePlan.GetAnnotations()
	wrongNodeAnnotations["kordex.io/target-node-uid"] = "123e4567-e89b-42d3-a456-426614174099"
	wrongNodePlan.SetAnnotations(wrongNodeAnnotations)
	if _, err := operatorDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Create(ctx, wrongNodePlan, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a SUC Plan for a different Node UID: %v", err)
	}
	boundary.Now = func() time.Time { return time.Now().UTC().Add(20 * time.Minute) }
	if _, err := operatorDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Create(ctx, planObject.DeepCopy(), metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a SUC Plan after signed authorization expiry: %v", err)
	}
	boundary.Now = nil
	duplicateNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "duplicate-worker", Labels: map[string]string{lifecycle.K3sUpgradeOperationLabel: "123e4567-e89b-42d3-a456-426614174000"}}}
	if _, err := adminKube.CoreV1().Nodes().Create(ctx, duplicateNode, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := operatorDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Create(ctx, planObject.DeepCopy(), metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a SUC Plan with a duplicated target reservation: %v", err)
	}
	if err := adminKube.CoreV1().Nodes().Delete(ctx, duplicateNode.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	// SUC's upstream manifest may source controller settings through envFrom.
	// Those external values are not part of the signed policy, so the live
	// controller must be rejected until its required safety settings are inline.
	var controllerDeployment appsv1.Deployment
	if err := boundaryClient.Get(ctx, types.NamespacedName{Namespace: expectedPlan.Metadata.Namespace, Name: expectedPlan.Metadata.Annotations["kordex.io/suc-controller-name"]}, &controllerDeployment); err != nil {
		t.Fatal(err)
	}
	controllerTemplate := controllerDeployment.Spec.Template.DeepCopy()
	controllerDeployment.Spec.Template.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "unverified-suc-settings"}}}}
	if err := boundaryClient.Update(ctx, &controllerDeployment); err != nil {
		t.Fatal(err)
	}
	controllerDeployment.Status.ObservedGeneration = controllerDeployment.Generation
	controllerDeployment.Status.AvailableReplicas = 1
	if err := boundaryClient.Status().Update(ctx, &controllerDeployment); err != nil {
		t.Fatal(err)
	}
	if len(controllerDeployment.Spec.Template.Spec.Containers[0].EnvFrom) != 1 || safeSUCControllerTemplate(&controllerDeployment.Spec.Template) {
		t.Fatal("test fixture did not preserve the unverified SUC envFrom configuration")
	}
	var testPolicy operations.MaintenancePolicy
	if err := boundaryClient.Get(ctx, types.NamespacedName{Namespace: "kordex-system", Name: "k3s-policy"}, &testPolicy); err != nil {
		t.Fatal(err)
	}
	if err := boundary.verifyController(ctx, testPolicy.Spec.K3sUpgrade); err == nil {
		t.Fatal("SUC controller verification accepted unverified envFrom configuration")
	}
	if _, err := operatorDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Create(ctx, planObject.DeepCopy(), metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a SUC Plan while controller safety settings were sourced from an unverified ConfigMap: %v", err)
	}
	if err := boundaryClient.Get(ctx, types.NamespacedName{Namespace: expectedPlan.Metadata.Namespace, Name: expectedPlan.Metadata.Annotations["kordex.io/suc-controller-name"]}, &controllerDeployment); err != nil {
		t.Fatal(err)
	}
	controllerDeployment.Spec.Template = *controllerTemplate
	if err := boundaryClient.Update(ctx, &controllerDeployment); err != nil {
		t.Fatal(err)
	}
	controllerDeployment.Status.ObservedGeneration = controllerDeployment.Generation
	controllerDeployment.Status.AvailableReplicas = 1
	if err := boundaryClient.Status().Update(ctx, &controllerDeployment); err != nil {
		t.Fatal(err)
	}
	createdPlan, err := operatorDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Create(ctx, planObject, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("valid signed SUC Plan was rejected by API-server admission: %v", err)
	}
	markerRemovedPlan := createdPlan.DeepCopy()
	markerRemovedPlan.SetLabels(nil)
	markerRemovedPlan.SetAnnotations(nil)
	if _, err := operatorDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Update(ctx, markerRemovedPlan, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server allowed an operation-bound Plan to remove its Kordex markers: %v", err)
	}
	mutatedPlan, err := adminDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Get(ctx, expectedPlan.Metadata.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(mutatedPlan.Object, "v1.36.8+k3s1", "spec", "version"); err != nil {
		t.Fatal(err)
	}
	if _, err := operatorDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Update(ctx, mutatedPlan, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a modified operation-bound SUC Plan: %v", err)
	}
	latestHash := strings.Repeat("a", 48)
	createdPlan.Object["status"] = map[string]any{"latestHash": latestHash, "latestVersion": expectedPlan.Spec.Version}
	if _, err := sucDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).UpdateStatus(ctx, createdPlan.DeepCopy(), metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC status with the non-normalized K3s target was admitted: %v", err)
	}
	if err := unstructured.SetNestedField(createdPlan.Object, lifecycle.SUCStatusVersion(expectedPlan.Spec.Version), "status", "latestVersion"); err != nil {
		t.Fatal(err)
	}
	createdPlan, err = sucDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).UpdateStatus(ctx, createdPlan, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// A valid service-account principal cannot update Plan status while the
	// live controller template violates its pinned security profile.
	var pinnedController appsv1.Deployment
	controllerName := expectedPlan.Metadata.Annotations["kordex.io/suc-controller-name"]
	if err := boundaryClient.Get(ctx, types.NamespacedName{Namespace: expectedPlan.Metadata.Namespace, Name: controllerName}, &pinnedController); err != nil {
		t.Fatal(err)
	}
	pinnedTemplate := pinnedController.Spec.Template.DeepCopy()
	pinnedController.Spec.Template.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "late-unverified-config"}}}}
	if err := boundaryClient.Update(ctx, &pinnedController); err != nil {
		t.Fatal(err)
	}
	pinnedController.Status.ObservedGeneration = pinnedController.Generation
	pinnedController.Status.AvailableReplicas = 1
	if err := boundaryClient.Status().Update(ctx, &pinnedController); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(createdPlan.Object, "v1.36.8+k3s1", "status", "latestVersion"); err != nil {
		t.Fatal(err)
	}
	if _, err := sucDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).UpdateStatus(ctx, createdPlan, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC status update bypassed live controller verification: %v", err)
	}
	if err := boundaryClient.Get(ctx, types.NamespacedName{Namespace: expectedPlan.Metadata.Namespace, Name: controllerName}, &pinnedController); err != nil {
		t.Fatal(err)
	}
	pinnedController.Spec.Template = *pinnedTemplate
	if err := boundaryClient.Update(ctx, &pinnedController); err != nil {
		t.Fatal(err)
	}
	pinnedController.Status.ObservedGeneration = pinnedController.Generation
	pinnedController.Status.AvailableReplicas = 1
	if err := boundaryClient.Status().Update(ctx, &pinnedController); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(createdPlan.Object, lifecycle.SUCStatusVersion(expectedPlan.Spec.Version), "status", "latestVersion"); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedStringSlice(createdPlan.Object, []string{"worker-1-host"}, "status", "applying"); err != nil {
		t.Fatal(err)
	}
	createdPlan, err = sucDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).UpdateStatus(ctx, createdPlan, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var maintenance operations.NodeMaintenance
	if err := boundaryClient.Get(ctx, types.NamespacedName{Namespace: "kordex-system", Name: "op-123e4567-e89b-42d3-a456-426614174000"}, &maintenance); err != nil {
		t.Fatal(err)
	}
	checkpoint := *maintenance.Status.K3sUpgradeCheckpoint
	checkpoint.Phase = protocol.K3sCheckpointPlanSubmitted
	checkpoint.Sequence++
	checkpoint.UpdatedAt = metav1.NewTime(checkpoint.UpdatedAt.Add(time.Second))
	checkpoint.PlanUID = string(createdPlan.GetUID())
	maintenance.Status.K3sUpgradeCheckpoint = &checkpoint
	if err := boundaryClient.Status().Update(ctx, &maintenance); err != nil {
		t.Fatal(err)
	}
	livePlanForTest, err := adminDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Get(ctx, expectedPlan.Metadata.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := comparePlanObject(livePlanForTest, expectedPlan); err != nil {
		wantSpec, _ := json.Marshal(expectedPlan.Spec)
		t.Fatalf("live Plan changed after checkpoint persistence: %v\nexpectedSpec=%s\nactualSpec=%#v", err, wantSpec, livePlanForTest.Object["spec"])
	}
	job := validJobFromPinnedSUCFixture(t, expectedPlan, latestHash)
	unauthorizedJob := job.DeepCopy()
	unauthorizedJob.SetName("unauthorized-suc-job")
	if _, err := adminDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Create(ctx, unauthorizedJob, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server allowed an unauthorized identity to create the privileged SUC Job: %v", err)
	}
	modifiedImageJob := job.DeepCopy()
	modifiedImageJob.SetName("modified-image-suc-job")
	modifiedContainers := mustNestedSlice(t, modifiedImageJob.Object, "spec", "template", "spec", "containers")
	modifiedContainer := modifiedContainers[0].(map[string]any)
	modifiedContainer["image"] = "registry.invalid/attacker/k3s-upgrade:latest"
	modifiedContainers[0] = modifiedContainer
	if err := unstructured.SetNestedSlice(modifiedImageJob.Object, modifiedContainers, "spec", "template", "spec", "containers"); err != nil {
		t.Fatal(err)
	}
	if _, err := sucDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Create(ctx, modifiedImageJob, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server allowed a SUC controller to change the operation-bound image: %v", err)
	}
	additionalPrivilegedJob := job.DeepCopy()
	additionalPrivilegedJob.SetName("additional-container-suc-job")
	additional := map[string]any{"name": "unexpected", "image": "registry.invalid/attacker:latest", "securityContext": map[string]any{"privileged": true}}
	if err := unstructured.SetNestedSlice(additionalPrivilegedJob.Object, append(mustNestedSlice(t, additionalPrivilegedJob.Object, "spec", "template", "spec", "containers"), additional), "spec", "template", "spec", "containers"); err != nil {
		t.Fatal(err)
	}
	if _, err := sucDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Create(ctx, additionalPrivilegedJob, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server allowed an additional privileged SUC container: %v", err)
	}
	vanillaSUCJob := job.DeepCopy()
	vanillaLabels, found, err := unstructured.NestedStringMap(vanillaSUCJob.Object, "metadata", "labels")
	if err != nil || !found {
		t.Fatal("pinned SUC fixture labels are unavailable")
	}
	vanillaLabels[lifecycle.SUCLabelVersion] = expectedPlan.Spec.Version
	if err := unstructured.SetNestedStringMap(vanillaSUCJob.Object, vanillaLabels, "metadata", "labels"); err != nil {
		t.Fatal(err)
	}
	vanillaTemplateLabels, found, err := unstructured.NestedStringMap(vanillaSUCJob.Object, "spec", "template", "metadata", "labels")
	if err != nil || !found {
		t.Fatal("pinned SUC fixture Pod labels are unavailable")
	}
	vanillaTemplateLabels[lifecycle.SUCLabelVersion] = expectedPlan.Spec.Version
	if err := unstructured.SetNestedStringMap(vanillaSUCJob.Object, vanillaTemplateLabels, "spec", "template", "metadata", "labels"); err != nil {
		t.Fatal(err)
	}
	vanillaSUCJob.SetName("vanilla-suc-version-label")
	if _, err := sucDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Create(ctx, vanillaSUCJob, metav1.CreateOptions{}); err == nil || !apierrors.IsInvalid(err) {
		t.Fatalf("API server did not reject vanilla SUC's invalid K3s version label: %v", err)
	}
	createdJob, err := sucDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Create(ctx, job, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("valid paused SUC Job was rejected by API-server admission: %v", err)
	}
	if err := sucKube.BatchV1().Jobs("system-upgrade").Delete(ctx, createdJob.GetName(), metav1.DeleteOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC deleted its operation Job before Kordex recovery verification: %v", err)
	}
	badJob := createdJob.DeepCopy()
	badJobLabels := badJob.GetLabels()
	badJobLabels[lifecycle.SUCLabelVersion] = lifecycle.SUCVersionLabelValue("v1.36.8+k3s1")
	badJob.SetLabels(badJobLabels)
	if _, err := sucDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Update(ctx, badJob, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a modified operation-bound SUC Job: %v", err)
	}
	var liveJob batchv1.Job
	if err := boundaryClient.Get(ctx, types.NamespacedName{Namespace: "system-upgrade", Name: createdJob.GetName()}, &liveJob); err != nil {
		t.Fatal(err)
	}
	checkpoint = *maintenance.Status.K3sUpgradeCheckpoint
	checkpoint.Phase = protocol.K3sCheckpointJobAdmitted
	checkpoint.Sequence++
	checkpoint.UpdatedAt = metav1.NewTime(checkpoint.UpdatedAt.Add(time.Second))
	checkpoint.JobName = liveJob.Name
	checkpoint.JobUID = string(liveJob.UID)
	maintenance.Status.K3sUpgradeCheckpoint = &checkpoint
	if err := boundaryClient.Status().Update(ctx, &maintenance); err != nil {
		t.Fatal(err)
	}
	started := int32(1)
	liveUnstructured, err := adminDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Get(ctx, liveJob.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(liveUnstructured.Object, int64(started), "spec", "parallelism"); err != nil {
		t.Fatal(err)
	}
	if _, err := sucDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Update(ctx, liveUnstructured.DeepCopy(), metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC started the privileged Job before Kordex persisted execution intent: %v", err)
	}
	checkpoint.Phase = protocol.K3sCheckpointExecuting
	checkpoint.Sequence++
	checkpoint.UpdatedAt = metav1.NewTime(checkpoint.UpdatedAt.Add(time.Second))
	maintenance.Status.K3sUpgradeCheckpoint = &checkpoint
	if err := boundaryClient.Status().Update(ctx, &maintenance); err != nil {
		t.Fatal(err)
	}
	if _, err := operatorDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Update(ctx, liveUnstructured.DeepCopy(), metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("Kordex operator bypassed SUC ownership and started the native Job: %v", err)
	}
	if _, err := sucDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Update(ctx, liveUnstructured, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("SUC could not start the checkpointed native Job after Kordex intent: %v", err)
	}
	// Model SUC's successful native Job reconciliation. Upstream SUC writes
	// only the Plan hash label to the node after completion. Its broad Node
	// update permission is fenced by the Kordex webhook to this exact write.
	var completedJob *batchv1.Job
	completedJob, err = adminKube.BatchV1().Jobs("system-upgrade").Get(ctx, liveJob.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	completedJob.Status.Succeeded = 1
	jobFinishedAt := metav1.Now()
	completedJob.Status.StartTime = &jobFinishedAt
	completedJob.Status.CompletionTime = &jobFinishedAt
	completedJob.Status.Conditions = []batchv1.JobCondition{
		{Type: batchv1.JobSuccessCriteriaMet, Status: corev1.ConditionTrue, LastTransitionTime: jobFinishedAt},
		{Type: batchv1.JobComplete, Status: corev1.ConditionTrue, LastTransitionTime: jobFinishedAt},
	}
	if _, err := adminKube.BatchV1().Jobs("system-upgrade").UpdateStatus(ctx, completedJob, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := sucKube.BatchV1().Jobs("system-upgrade").Delete(ctx, liveJob.Name, metav1.DeleteOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC TTL cleanup removed the completed Job before durable workload recovery: %v", err)
	}
	var fencedNode *corev1.Node
	fencedNode, err = adminKube.CoreV1().Nodes().Get(ctx, "worker-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fencedNode.Spec.Unschedulable = true
	fencedNode.Annotations = map[string]string{execution.OwnerAnnotation: string(maintenance.UID)}
	if _, err := adminKube.CoreV1().Nodes().Update(ctx, fencedNode, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	otherNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "unrelated-worker", Labels: map[string]string{corev1.LabelHostname: "unrelated-worker-host"}}}
	if _, err := adminKube.CoreV1().Nodes().Create(ctx, otherNode, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	otherNode, err = sucKube.CoreV1().Nodes().Get(ctx, otherNode.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	otherNode.Labels["test.invalid/unrelated-change"] = "denied"
	if _, err := sucKube.CoreV1().Nodes().Update(ctx, otherNode, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC changed an unrelated Node: %v", err)
	}
	fencedNode, err = sucKube.CoreV1().Nodes().Get(ctx, "worker-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fencedNode.Labels["test.invalid/unrelated-change"] = "denied"
	fencedNode.Labels[lifecycle.SUCPlanLabelPrefix+expectedPlan.Metadata.Name] = latestHash
	if _, err := sucKube.CoreV1().Nodes().Update(ctx, fencedNode, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC changed additional target Node metadata while recording Plan completion: %v", err)
	}
	fencedNode, err = sucKube.CoreV1().Nodes().Get(ctx, "worker-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fencedNode.Spec.Unschedulable = false
	fencedNode.Labels[lifecycle.SUCPlanLabelPrefix+expectedPlan.Metadata.Name] = latestHash
	if _, err := sucKube.CoreV1().Nodes().Update(ctx, fencedNode, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("SUC uncordoned the target before Kordex recovery: %v", err)
	}
	fencedNode, err = sucKube.CoreV1().Nodes().Get(ctx, "worker-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*corev1.Node)
	}{
		{name: "Kordex reservation label", mutate: func(n *corev1.Node) {
			n.Labels[lifecycle.K3sUpgradeOperationLabel] = "123e4567-e89b-42d3-a456-426614174099"
		}},
		{name: "annotation", mutate: func(n *corev1.Node) { n.Annotations["test.invalid/metadata"] = "denied" }},
		{name: "taint", mutate: func(n *corev1.Node) {
			n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{Key: "test.invalid/maintenance", Value: "denied", Effect: corev1.TaintEffectNoSchedule})
		}},
		{name: "pod CIDR", mutate: func(n *corev1.Node) { n.Spec.PodCIDR = "192.0.2.0/24" }},
	} {
		t.Run("SUC node update cannot change "+tc.name, func(t *testing.T) {
			candidate, err := sucKube.CoreV1().Nodes().Get(ctx, "worker-1", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			candidate.Labels[lifecycle.SUCPlanLabelPrefix+expectedPlan.Metadata.Name] = latestHash
			tc.mutate(candidate)
			if _, err := sucKube.CoreV1().Nodes().Update(ctx, candidate, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
				t.Fatalf("SUC changed protected Node %s: %v", tc.name, err)
			}
		})
	}
	fencedNode.Labels[lifecycle.SUCPlanLabelPrefix+expectedPlan.Metadata.Name] = latestHash
	if _, err := sucKube.CoreV1().Nodes().Update(ctx, fencedNode, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("SUC could not record the completed authorized Plan hash on its fenced target: %v", err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "authorized-suc-pod", Labels: liveJob.Spec.Template.Labels, Annotations: liveJob.Spec.Template.Annotations, OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: liveJob.Name, UID: liveJob.UID, Controller: ptr.To(true)}}}, Spec: liveJob.Spec.Template.Spec}
	if _, err := adminKube.CoreV1().Pods("system-upgrade").Create(ctx, pod, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a matching Pod submitted by an unauthorized principal: %v", err)
	}
	jobControllerConfig, err := admissionTestServiceAccountConfig(ctx, cfg, adminKube, boundaryClient, "kube-system", "job-controller", "system-upgrade", "kordex-suc-job-controller", "create")
	if err != nil {
		t.Fatal(err)
	}
	jobControllerKube, err := kubernetes.NewForConfig(jobControllerConfig)
	if err != nil {
		t.Fatal(err)
	}
	cleanupRole := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "kordex-suc-job-controller-cleanup"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"delete"}}}}
	if err := boundaryClient.Create(ctx, cleanupRole); err != nil {
		t.Fatal(err)
	}
	if err := boundaryClient.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: cleanupRole.Namespace, Name: cleanupRole.Name}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: cleanupRole.Name}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "job-controller", Namespace: "kube-system"}}}); err != nil {
		t.Fatal(err)
	}
	if err := jobControllerKube.BatchV1().Jobs("system-upgrade").Delete(ctx, liveJob.Name, metav1.DeleteOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("Kubernetes Job controller deleted a terminal SUC Job before durable workload recovery: %v", err)
	}
	if _, err := jobControllerKube.CoreV1().Pods("system-upgrade").Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatalf("valid authorized SUC Pod was rejected by API-server admission: %v", err)
	}
	mutatedPod := pod.DeepCopy()
	mutatedPod.Name = "mutated-suc-pod"
	mutatedPod.Spec.Containers = append(mutatedPod.Spec.Containers, corev1.Container{Name: "unexpected", Image: "attacker.invalid/image:latest"})
	if _, err := jobControllerKube.CoreV1().Pods("system-upgrade").Create(ctx, mutatedPod, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a modified privileged SUC Pod: %v", err)
	}
	if err := boundaryClient.Get(ctx, types.NamespacedName{Namespace: "kordex-system", Name: "op-123e4567-e89b-42d3-a456-426614174000"}, &maintenance); err != nil {
		t.Fatal(err)
	}
	checkpoint = *maintenance.Status.K3sUpgradeCheckpoint
	checkpoint.Phase = protocol.K3sCheckpointWorkloadRecovery
	checkpoint.Sequence++
	checkpoint.UpdatedAt = metav1.NewTime(checkpoint.UpdatedAt.Add(time.Second))
	checkpoint.RunningVersion = "v1.36.7+k3s1"
	checkpoint.NodeReady = true
	checkpoint.ControlPlaneHealthy = true
	checkpoint.WorkloadsRecovered = true
	maintenance.Status.K3sUpgradeCheckpoint = &checkpoint
	if err := boundaryClient.Status().Update(ctx, &maintenance); err != nil {
		t.Fatal(err)
	}
	// Kubernetes TTL cleanup must remain safe after the authorization expires:
	// recovery is durable, the exact Job is terminal, and admission still binds
	// deletion to its persisted UID.
	boundary.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	if err := jobControllerKube.BatchV1().Jobs("system-upgrade").Delete(ctx, liveJob.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("configured Kubernetes Job controller could not perform native TTL cleanup after durable workload recovery: %v", err)
	}
	if err := adminDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Delete(ctx, expectedPlan.Metadata.Name, metav1.DeleteOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server allowed an unauthorized identity to delete the operation-bound Plan: %v", err)
	}
	if err := operatorDynamic.Resource(sucPlanGVR).Namespace(expectedPlan.Metadata.Namespace).Delete(ctx, expectedPlan.Metadata.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("API server rejected cleanup by the operation-owning Kordex operator after durable workload recovery: %v", err)
	}
	// A recreated Node with the same name cannot inherit a signed authorization
	// for the original UID, even after the Plan, Job, and checkpoint exist.
	if err := adminKube.CoreV1().Nodes().Delete(ctx, "worker-1", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	replacementNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Labels: map[string]string{corev1.LabelHostname: "worker-1-host", lifecycle.K3sUpgradeOperationLabel: "123e4567-e89b-42d3-a456-426614174000"}}}
	if _, err := adminKube.CoreV1().Nodes().Create(ctx, replacementNode, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := jobControllerKube.CoreV1().Pods("system-upgrade").Create(ctx, pod.DeepCopy(), metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted a privileged Pod after the target Node UID was replaced: %v", err)
	}
	newCA, newCert, newKey, err := newAdmissionServingCertificate(wh.LocalServingHostExternalName, wh.LocalServingHost)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := adminKube.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(ctx, "kordex-k3s-envtest", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range configuration.Webhooks {
		configuration.Webhooks[i].ClientConfig.CABundle = newCA
	}
	if _, err := adminKube.AdmissionregistrationV1().ValidatingWebhookConfigurations().Update(ctx, configuration, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := writeRotatedAdmissionCertificate(wh.LocalServingCertDir, newCert, newKey); err != nil {
		t.Fatal(err)
	}
	rotatedPlan := plan.DeepCopy()
	rotatedPlan.SetName("webhook-certificate-rotation-plan")
	if err := waitForAdmissionDecision(ctx, dynamicClient, rotatedPlan); err != nil {
		t.Fatalf("API server did not resume fail-closed admission after certificate rotation: %v", err)
	}

	// The API server must reject the same operation if the admission endpoint is
	// unavailable; no privileged SUC object may fail open during restart.
	cancel()
	select {
	case <-serverErr:
	case <-time.After(5 * time.Second):
		t.Fatal("webhook server did not stop")
	}
	plan.SetName("webhook-unavailable-plan")
	_, err = dynamicClient.Resource(sucPlanGVR).Namespace("system-upgrade").Create(context.Background(), plan, metav1.CreateOptions{})
	if err == nil || (!apierrors.IsInternalError(err) && !apierrors.IsServiceUnavailable(err)) {
		t.Fatalf("API server did not fail closed while K3s admission was unavailable: %v", err)
	}
	pausedJobWithoutWebhook := job.DeepCopy()
	pausedJobWithoutWebhook.SetName("webhook-unavailable-suc-job")
	_, err = sucDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace("system-upgrade").Create(context.Background(), pausedJobWithoutWebhook, metav1.CreateOptions{})
	if err == nil || (!apierrors.IsInternalError(err) && !apierrors.IsServiceUnavailable(err)) {
		t.Fatalf("API server did not fail closed for privileged SUC Jobs while admission was unavailable: %v", err)
	}
	restartedServer := webhook.NewServer(webhook.Options{Host: wh.LocalServingHost, Port: wh.LocalServingPort, CertDir: wh.LocalServingCertDir, CertName: "tls.crt", KeyName: "tls.key"})
	restartedServer.Register("/validate-k3s-execution", &controlleradmission.Webhook{Handler: boundary})
	restartedCtx, stopRestarted := context.WithCancel(context.Background())
	t.Cleanup(stopRestarted)
	restartedErr := make(chan error, 1)
	go func() { restartedErr <- restartedServer.Start(restartedCtx) }()
	waitForAdmissionListener(t, wh.LocalServingHost, wh.LocalServingPort, restartedErr)
	if err := waitForAdmissionDecision(restartedCtx, dynamicClient, rotatedPlan); err != nil {
		stopRestarted()
		t.Fatalf("API server did not resume admission after a rotated-certificate webhook restart: %v", err)
	}
	stopRestarted()
	select {
	case <-restartedErr:
	case <-time.After(5 * time.Second):
		t.Fatal("rotated webhook server did not stop after restart test")
	}
}

func mustNestedSlice(t *testing.T, object map[string]any, fields ...string) []any {
	t.Helper()
	value, found, err := unstructured.NestedSlice(object, fields...)
	if err != nil || !found {
		t.Fatalf("expected nested slice %v: found=%t err=%v", fields, found, err)
	}
	return value
}

func waitForAdmissionDecision(ctx context.Context, dynamicClient dynamic.Interface, plan *unstructured.Unstructured) error {
	deadline, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for attempt := 0; attempt < 80; attempt++ {
		candidate := plan.DeepCopy()
		candidate.SetName(fmt.Sprintf("%s-%d", plan.GetName(), attempt))
		_, err := dynamicClient.Resource(sucPlanGVR).Namespace("system-upgrade").Create(deadline, candidate, metav1.CreateOptions{})
		if apierrors.IsForbidden(err) {
			return nil
		}
		if err != nil && !apierrors.IsInternalError(err) && !apierrors.IsServiceUnavailable(err) && !apierrors.IsTimeout(err) {
			return err
		}
		select {
		case <-deadline.Done():
			return fmt.Errorf("admission endpoint did not become available: %w", deadline.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
	return errors.New("admission endpoint did not resume an authorization decision")
}

func newAdmissionServingCertificate(externalHost, host string) ([]byte, []byte, []byte, error) {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "kordex-envtest-rotated-ca"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, err
	}
	servingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, err
	}
	servingTemplate := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano() + 1), Subject: pkix.Name{CommonName: "kordex-envtest-rotated-serving"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	servingHost := externalHost
	if servingHost == "" {
		servingHost = host
	}
	if ip := net.ParseIP(servingHost); ip != nil {
		servingTemplate.IPAddresses = []net.IP{ip}
	} else {
		servingTemplate.DNSNames = append(servingTemplate.DNSNames, servingHost)
	}
	servingTemplate.DNSNames = append(servingTemplate.DNSNames, "localhost")
	servingDER, err := x509.CreateCertificate(rand.Reader, servingTemplate, caCertificate, &servingKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: servingDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(servingKey)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return caPEM, certPEM, keyPEM, nil
}

func writeRotatedAdmissionCertificate(directory string, certificate, privateKey []byte) error {
	certTemp := filepath.Join(directory, "tls.crt.rotating")
	keyTemp := filepath.Join(directory, "tls.key.rotating")
	if err := os.WriteFile(certTemp, certificate, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(keyTemp, privateKey, 0o600); err != nil {
		return err
	}
	if err := os.Rename(certTemp, filepath.Join(directory, "tls.crt")); err != nil {
		return err
	}
	return os.Rename(keyTemp, filepath.Join(directory, "tls.key"))
}

func testK3sWebhookConfiguration() *admissionregistrationv1.ValidatingWebhookConfiguration {
	scope := admissionregistrationv1.NamespacedScope
	failure := admissionregistrationv1.Fail
	match := admissionregistrationv1.Exact
	sideEffects := admissionregistrationv1.SideEffectClassNone
	path := "/validate-k3s-execution"
	operationsList := []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update}
	makeWebhook := func(name string, apiGroup string, resources []string) admissionregistrationv1.ValidatingWebhook {
		return admissionregistrationv1.ValidatingWebhook{
			Name: name, AdmissionReviewVersions: []string{"v1"}, FailurePolicy: &failure,
			MatchPolicy: &match, SideEffects: &sideEffects, TimeoutSeconds: testPtr(int32(5)),
			ClientConfig:      admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{Name: "ignored", Namespace: "default", Path: &path}},
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "system-upgrade"}},
			Rules:             []admissionregistrationv1.RuleWithOperations{{Operations: operationsList, Rule: admissionregistrationv1.Rule{APIGroups: []string{apiGroup}, APIVersions: []string{"v1"}, Resources: resources, Scope: &scope}}},
		}
	}
	planWebhook := makeWebhook("plans.k3s-admission.kordex.io", "upgrade.cattle.io", []string{"plans", "plans/status"})
	planWebhook.Rules[0].Operations = append(planWebhook.Rules[0].Operations, admissionregistrationv1.Delete)
	jobWebhook := makeWebhook("jobs.k3s-admission.kordex.io", "batch", []string{"jobs"})
	jobWebhook.Rules[0].Operations = append(jobWebhook.Rules[0].Operations, admissionregistrationv1.Delete)
	nodeWebhook := admissionregistrationv1.ValidatingWebhook{
		Name: "nodes.k3s-admission.kordex.io", AdmissionReviewVersions: []string{"v1"}, FailurePolicy: &failure,
		MatchPolicy: &match, SideEffects: &sideEffects, TimeoutSeconds: testPtr(int32(5)),
		ClientConfig:    admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{Name: "ignored", Namespace: "default", Path: &path}},
		MatchConditions: []admissionregistrationv1.MatchCondition{{Name: "pinned-suc-controller-only", Expression: `request.userInfo.username == "system:serviceaccount:system-upgrade:system-upgrade"`}},
		Rules:           []admissionregistrationv1.RuleWithOperations{{Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update, admissionregistrationv1.Delete}, Rule: admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"nodes", "nodes/status"}, Scope: testPtr(admissionregistrationv1.ClusterScope)}}},
	}
	return &admissionregistrationv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "kordex-k3s-envtest"},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{
			planWebhook,
			jobWebhook,
			makeWebhook("pods.k3s-admission.kordex.io", "", []string{"pods", "pods/ephemeralcontainers"}),
			nodeWebhook,
		},
	}
}

func writeSUCPlanCRD(t *testing.T, directory string) {
	t.Helper()
	crd := `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: plans.upgrade.cattle.io
spec:
  group: upgrade.cattle.io
  scope: Namespaced
  names:
    plural: plans
    singular: plan
    kind: Plan
    shortNames: [plan]
  versions:
    - name: v1
      served: true
      storage: true
      subresources:
        status: {}
      schema:
        openAPIV3Schema:
          type: object
          x-kubernetes-preserve-unknown-fields: true
`
	if err := os.WriteFile(filepath.Join(directory, "suc-plan-crd.yaml"), []byte(crd), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newAdmissionTestClient(cfg *rest.Config) (client.Client, error) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return nil, err
	}
	if err := operations.AddToScheme(scheme); err != nil {
		return nil, err
	}
	return client.New(cfg, client.Options{Scheme: scheme})
}

func admissionTestServiceAccountConfig(ctx context.Context, cfg *rest.Config, kube kubernetes.Interface, c client.Client, saNamespace, saName, targetNamespace, roleName, verb string) (*rest.Config, error) {
	if err := c.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: saNamespace, Name: saName}}); err != nil {
		return nil, err
	}
	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: targetNamespace, Name: roleName}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{verb}}}}
	if err := c.Create(ctx, role); err != nil {
		return nil, err
	}
	if err := c.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: targetNamespace, Name: roleName}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: role.Name}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: saName, Namespace: saNamespace}}}); err != nil {
		return nil, err
	}
	token, err := kube.CoreV1().ServiceAccounts(saNamespace).CreateToken(ctx, saName, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: ptr.To[int64](600)}}, metav1.CreateOptions{})
	if err != nil {
		return nil, err
	}
	review, err := kube.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token.Status.Token}}, metav1.CreateOptions{})
	if err != nil {
		return nil, err
	}
	wantUser := "system:serviceaccount:" + saNamespace + ":" + saName
	if !review.Status.Authenticated || review.Status.User.Username != wantUser {
		return nil, fmt.Errorf("test ServiceAccount token resolved to %q, want %q", review.Status.User.Username, wantUser)
	}
	userConfig := rest.CopyConfig(cfg)
	userConfig.BearerToken = token.Status.Token
	userConfig.BearerTokenFile = ""
	userConfig.CertData = nil
	userConfig.KeyData = nil
	userConfig.CertFile = ""
	userConfig.KeyFile = ""
	userConfig.AuthProvider = nil
	return userConfig, nil
}

func testPtr[T any](value T) *T { return &value }

func setupValidK3sAdmissionOperation(t *testing.T, ctx context.Context, cfg *rest.Config, c client.Client, kube kubernetes.Interface, boundary *K3sBoundary) (dynamic.Interface, dynamic.Interface, kubernetes.Interface, lifecycle.K3sSUCPlan) {
	t.Helper()
	for _, name := range []string{protocol.SlotNamespace} {
		if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	cluster, err := kube.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	operationID := "123e4567-e89b-42d3-a456-426614174000"
	serverVersion := "v1.36.7+k3s1"
	sourceVersion := "v1.36.6+k3s1"
	controllerDigest := "sha256:" + strings.Repeat("b", 64)
	controllerConfigDigest := "sha256:" + strings.Repeat("c", 64)
	imageDigest := strings.Repeat("a", 64)
	controllerImage := "rancher/system-upgrade-controller:v0.20.2@" + controllerDigest
	controllerLabels := map[string]string{"app.kubernetes.io/name": "system-upgrade-controller", "upgrade.cattle.io/controller": "system-upgrade-controller"}
	if err := c.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "system-upgrade"}}); err != nil {
		t.Fatal(err)
	}
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "system-upgrade-controller"},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To[int32](1), Selector: &metav1.LabelSelector{MatchLabels: controllerLabels}, Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: controllerLabels},
			Spec:       corev1.PodSpec{ServiceAccountName: "system-upgrade", Containers: []corev1.Container{{Name: "system-upgrade-controller", Image: controllerImage, Env: []corev1.EnvVar{{Name: "SYSTEM_UPGRADE_JOB_BACKOFF_LIMIT", Value: "0"}, {Name: "SYSTEM_UPGRADE_JOB_PRIVILEGED", Value: "true"}}, SecurityContext: &corev1.SecurityContext{RunAsNonRoot: ptr.To(true), AllowPrivilegeEscalation: ptr.To(false), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}, SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}}, VolumeMounts: []corev1.VolumeMount{{Name: "etc-ssl", MountPath: "/etc/ssl", ReadOnly: true}}}}, Volumes: []corev1.Volume{{Name: "etc-ssl", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/ssl", Type: ptr.To(corev1.HostPathDirectoryOrCreate)}}}}},
		}},
	}
	if err := c.Create(ctx, deployment); err != nil {
		t.Fatal(err)
	}
	deployment.Status.ObservedGeneration = deployment.Generation
	deployment.Status.Replicas = 1
	deployment.Status.ReadyReplicas = 1
	deployment.Status.AvailableReplicas = 1
	if err := c.Status().Update(ctx, deployment); err != nil {
		t.Fatal(err)
	}
	replicas := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: deployment.Namespace, Name: "system-upgrade-controller-1", Labels: controllerLabels, OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: deployment.Name, UID: deployment.UID, Controller: ptr.To(true)}}}, Spec: appsv1.ReplicaSetSpec{Replicas: ptr.To[int32](1), Selector: &metav1.LabelSelector{MatchLabels: controllerLabels}, Template: deployment.Spec.Template}}
	if err := c.Create(ctx, replicas); err != nil {
		t.Fatal(err)
	}
	controllerPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: deployment.Namespace, Name: "system-upgrade-controller-pod", Labels: controllerLabels, OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: replicas.Name, UID: replicas.UID, Controller: ptr.To(true)}}}, Spec: deployment.Spec.Template.Spec}
	if err := c.Create(ctx, controllerPod); err != nil {
		t.Fatalf("API server blocked the exact SUC controller Pod with read-only host CA mounts: %v", err)
	}
	tamperedControllerPod := controllerPod.DeepCopy()
	tamperedControllerPod.Name = "tampered-suc-controller-pod"
	tamperedControllerPod.Spec.Volumes[0].HostPath.Path = "/"
	if _, err := kube.CoreV1().Pods("system-upgrade").Create(ctx, tamperedControllerPod, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an SUC controller Pod with a modified host mount: %v", err)
	}
	projectedSecretPod := controllerPod.DeepCopy()
	projectedSecretPod.Name = "suc-controller-projected-secret-pod"
	projectedSecretPod.Spec.Volumes = append(projectedSecretPod.Spec.Volumes, corev1.Volume{Name: "kube-api-access-attacker", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{Secret: &corev1.SecretProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "unrelated-secret"}}}}}}})
	projectedSecretPod.Spec.Containers[0].VolumeMounts = append(projectedSecretPod.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "kube-api-access-attacker", MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true})
	if _, err := kube.CoreV1().Pods("system-upgrade").Create(ctx, projectedSecretPod, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an SUC controller Pod with an attacker-controlled projected volume: %v", err)
	}
	controllerPod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	// containerd reports the image config digest in ImageID. Exercise that
	// actual runtime form through the API-server webhook rather than only
	// testing the digest matcher in isolation.
	controllerPod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "system-upgrade-controller", Ready: true, ImageID: "containerd://" + controllerConfigDigest}}
	if err := c.Status().Update(ctx, controllerPod); err != nil {
		t.Fatal(err)
	}
	disabled := false
	if err := c.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: lifecycle.K3sExecutionServiceAccount}, AutomountServiceAccountToken: &disabled}); err != nil {
		t.Fatal(err)
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Labels: map[string]string{corev1.LabelHostname: "worker-1-host", lifecycle.K3sUpgradeOperationLabel: operationID}}}
	if _, err := kube.CoreV1().Nodes().Create(ctx, node, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	node, err = kube.CoreV1().Nodes().Get(ctx, node.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	node.Status.NodeInfo.KubeletVersion = sourceVersion
	if _, err := kube.CoreV1().Nodes().UpdateStatus(ctx, node, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	node, err = kube.CoreV1().Nodes().Get(ctx, node.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	policy := &operations.MaintenancePolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kordex-system", Name: "k3s-policy"},
		Spec: operations.MaintenancePolicySpec{NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{lifecycle.K3sUpgradeOperationLabel: operationID}}, AllowedActions: []string{protocol.UpgradeK3s}, K3sUpgrade: &protocol.K3sUpgradePolicy{
			SchemaVersion: 3, TargetVersion: serverVersion,
			UpstreamImage: "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + imageDigest,
			UpgradeImage:  "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + imageDigest,
			SUCNamespace:  "system-upgrade", SUCControllerName: deployment.Name, SUCControllerUID: string(deployment.UID),
			SUCControllerImageDigest: controllerDigest, SUCControllerConfigDigest: controllerConfigDigest, Timeout: 30 * time.Minute,
		}},
	}
	if err := c.Create(ctx, policy); err != nil {
		t.Fatal(err)
	}
	policyDigest, err := policy.Spec.K3sUpgrade.Digest()
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicID := protocol.KeyID(public)
	boundary.Keys = map[string]ed25519.PublicKey{publicID: public}
	boundary.ClusterID = "123e4567-e89b-42d3-a456-426614174001"
	transition := &lifecycle.K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: sourceVersion, TargetVersion: serverVersion, ControlPlaneVersions: []string{serverVersion}}
	now := time.Now().UTC().Truncate(time.Second)
	permit := protocol.MaintenancePermit{OrganizationID: "123e4567-e89b-42d3-a456-426614174002", ClusterID: boundary.ClusterID, ClusterUID: string(cluster.UID), MaintenanceRequest: protocol.MaintenanceRequest{OperationID: operationID, NodeName: node.Name, NodeUID: string(node.UID), Policy: protocol.PolicyReference{Name: policy.Name, UID: string(policy.UID), Generation: policy.Generation}, Action: protocol.UpgradeK3s, PlanDigest: policyDigest, K3sTransition: transition}, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(10 * time.Minute)}
	command, err := protocol.SignMaintenance(permit, private)
	if err != nil {
		t.Fatal(err)
	}
	maintenance := &operations.NodeMaintenance{ObjectMeta: metav1.ObjectMeta{Namespace: "kordex-system", Name: "op-" + operationID}, Spec: operations.NodeMaintenanceSpec{Authorization: command.Authorization, Signature: command.Signature}}
	if err := c.Create(ctx, maintenance); err != nil {
		t.Fatal(err)
	}
	plan, err := lifecycle.BuildK3sSUCPlan(lifecycle.K3sSUCPlanRequest{OperationID: operationID, ClusterUID: string(cluster.UID), Namespace: policy.Spec.K3sUpgrade.SUCNamespace, NodeName: node.Name, NodeUID: string(node.UID), Transition: *transition, UpstreamUpgradeImage: policy.Spec.K3sUpgrade.UpstreamImage, UpgradeImage: policy.Spec.K3sUpgrade.UpgradeImage, SUCControllerName: policy.Spec.K3sUpgrade.SUCControllerName, SUCControllerUID: policy.Spec.K3sUpgrade.SUCControllerUID, SUCControllerImageDigest: policy.Spec.K3sUpgrade.SUCControllerImageDigest, RancherManaged: ptr.To(false)})
	if err != nil {
		t.Fatal(err)
	}
	maintenance.Status.OperationID = operationID
	maintenance.Status.TargetNodeName = node.Name
	maintenance.Status.TargetNodeUID = string(node.UID)
	maintenance.Status.Phase = "Executing"
	maintenance.Status.K3sUpgradeCheckpoint = &protocol.K3sUpgradeCheckpoint{PlanDigest: policyDigest, NodeUID: string(node.UID), Phase: protocol.K3sCheckpointPlanSubmission, Sequence: 2, UpdatedAt: metav1.NewTime(now.Add(time.Second)), PlanName: plan.Metadata.Name, TargetVersion: serverVersion, ArtifactDigest: imageDigest, SUCControllerUID: string(deployment.UID), MutationMayHaveStarted: true}
	if err := c.Status().Update(ctx, maintenance); err != nil {
		t.Fatal(err)
	}
	holder := string(maintenance.UID)
	if _, err := kube.CoordinationV1().Leases(protocol.SlotNamespace).Create(ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	serviceAccount := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "kordex-system", Name: "kordex-operator"}}
	if err := c.Create(ctx, serviceAccount); err != nil {
		t.Fatal(err)
	}
	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "kordex-plan-submitter"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"upgrade.cattle.io"}, Resources: []string{"plans"}, Verbs: []string{"get", "list", "watch", "create", "delete"}}, {APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"get", "update", "delete"}}}}
	if err := c.Create(ctx, role); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "kordex-plan-submitter"}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: role.Name}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: serviceAccount.Name, Namespace: serviceAccount.Namespace}}}); err != nil {
		t.Fatal(err)
	}
	token, err := kube.CoreV1().ServiceAccounts(serviceAccount.Namespace).CreateToken(ctx, serviceAccount.Name, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: ptr.To[int64](600)}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	review, err := kube.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token.Status.Token}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !review.Status.Authenticated || review.Status.User.Username != "system:serviceaccount:kordex-system:kordex-operator" {
		t.Fatalf("service-account token identity is incorrect: %+v", review.Status)
	}
	operatorConfig := rest.CopyConfig(cfg)
	operatorConfig.BearerToken = token.Status.Token
	operatorConfig.BearerTokenFile = ""
	operatorConfig.CertData = nil
	operatorConfig.KeyData = nil
	operatorConfig.CertFile = ""
	operatorConfig.KeyFile = ""
	operatorConfig.AuthProvider = nil
	operatorDynamic, err := dynamic.NewForConfig(operatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	sucRole := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "system-upgrade-controller"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}}, {APIGroups: []string{"upgrade.cattle.io"}, Resources: []string{"plans"}, Verbs: []string{"get", "list", "watch"}}, {APIGroups: []string{"upgrade.cattle.io"}, Resources: []string{"plans/status"}, Verbs: []string{"get", "update", "patch"}}, {APIGroups: []string{""}, Resources: []string{"events", "secrets"}, Verbs: []string{"get", "list", "watch", "create", "patch"}}}}
	if err := c.Create(ctx, sucRole); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: "system-upgrade-controller"}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: sucRole.Name}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "system-upgrade", Namespace: "system-upgrade"}}}); err != nil {
		t.Fatal(err)
	}
	sucClusterRole := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "system-upgrade-controller-node-update"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"get", "list", "watch", "update"}}, {APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"kube-system"}, Verbs: []string{"get"}}}}
	if err := c.Create(ctx, sucClusterRole); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: sucClusterRole.Name}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: sucClusterRole.Name}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "system-upgrade", Namespace: "system-upgrade"}}}); err != nil {
		t.Fatal(err)
	}
	sucToken, err := kube.CoreV1().ServiceAccounts("system-upgrade").CreateToken(ctx, "system-upgrade", &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: ptr.To[int64](600)}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sucConfig := rest.CopyConfig(cfg)
	sucConfig.BearerToken = sucToken.Status.Token
	sucConfig.BearerTokenFile = ""
	sucConfig.CertData = nil
	sucConfig.KeyData = nil
	sucConfig.CertFile = ""
	sucConfig.KeyFile = ""
	sucConfig.AuthProvider = nil
	sucDynamic, err := dynamic.NewForConfig(sucConfig)
	if err != nil {
		t.Fatal(err)
	}
	sucKube, err := kubernetes.NewForConfig(sucConfig)
	if err != nil {
		t.Fatal(err)
	}
	return operatorDynamic, sucDynamic, sucKube, plan
}

func planToUnstructured(plan lifecycle.K3sSUCPlan) (*unstructured.Unstructured, error) {
	data, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, err
	}
	return &unstructured.Unstructured{Object: object}, nil
}

func validJobFromPinnedSUCFixture(t *testing.T, plan lifecycle.K3sSUCPlan, latestHash string) *unstructured.Unstructured {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "lifecycle", "testdata", "suc-v0.20.2-k3s-upgrade-job.json"))
	if err != nil {
		t.Fatal(err)
	}
	var job batchv1.Job
	if err := json.Unmarshal(fixture, &job); err != nil {
		t.Fatal(err)
	}
	job.Namespace = plan.Metadata.Namespace
	job.Labels = map[string]string{
		"app.kubernetes.io/managed-by":                  "kordex",
		lifecycle.K3sUpgradeManagedLabel:                "true",
		lifecycle.SUCLabelController:                    plan.Metadata.Annotations["kordex.io/suc-controller-name"],
		lifecycle.SUCLabelNode:                          plan.Metadata.Annotations["kordex.io/target-node"],
		lifecycle.SUCLabelPlan:                          plan.Metadata.Name,
		lifecycle.SUCLabelVersion:                       lifecycle.SUCVersionLabelValue(plan.Spec.Version),
		lifecycle.SUCLabelPlanHash + plan.Metadata.Name: latestHash,
		"upgrade.cattle.io/exclusive":                   "true",
	}
	job.Annotations = map[string]string{}
	for key, value := range plan.Metadata.Annotations {
		job.Annotations[key] = value
	}
	job.Annotations[lifecycle.SUCJobTTLAnnotation] = "900"
	job.Spec.Template.Labels = map[string]string{}
	job.Spec.Template.Annotations = map[string]string{}
	for key, value := range job.Labels {
		job.Spec.Template.Labels[key] = value
	}
	for key, value := range plan.Metadata.Annotations {
		job.Spec.Template.Annotations[key] = value
	}
	job.Spec.Parallelism = ptr.To[int32](0)
	job.Spec.BackoffLimit = ptr.To[int32](0)
	job.Spec.Completions = ptr.To[int32](1)
	job.Spec.ActiveDeadlineSeconds = ptr.To[int64](3600)
	job.Spec.TTLSecondsAfterFinished = ptr.To[int32](900)
	job.Spec.Template.Spec.ServiceAccountName = lifecycle.K3sExecutionServiceAccount
	if len(job.Spec.Template.Spec.Containers) != 1 {
		t.Fatal("pinned SUC Job fixture container shape changed")
	}
	container := &job.Spec.Template.Spec.Containers[0]
	container.Image = plan.Spec.Upgrade.Image
	container.Env[3].Value = plan.Metadata.Name
	container.Env[4].Value = latestHash
	container.Env[5].Value = plan.Spec.Version
	data, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	return &unstructured.Unstructured{Object: object}
}
