package execution

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"kordex.local/api/protocol"
)

func TestRestrictedHostAuthorizationBindsCampaignClusterNodeAndPlan(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	policy := protocol.UpgradePolicy{
		SchemaVersion: 2, ID: "debian13-dbus", OSFamily: "debian", OSID: "debian", OSMajor: "13", OSPointRelease: "13.8",
		ArtifactMode: "OfflineArtifacts", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: protocol.DebianRestrictedCatalogID, ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "dbus-session-bus-common", Version: "1.16.6-0+deb13u1", ArtifactSHA256: strings.Repeat("d", 64)}},
		Channel:  "stable", Reboot: protocol.RebootNever, ExecutionTimeout: time.Minute, RebootTimeout: time.Minute,
		VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	planDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	permit := protocol.MaintenancePermit{
		OrganizationID: "11111111-1111-4111-8111-111111111111", ClusterID: "22222222-2222-4222-8222-222222222222", ClusterUID: "cluster-uid",
		FencingGeneration: 7,
		MaintenanceRequest: protocol.MaintenanceRequest{
			OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", NodeName: "worker-01", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781",
			Policy: protocol.PolicyReference{Name: "debian13", UID: "policy-uid", Generation: 3}, Action: protocol.UpgradePackages, PlanDigest: planDigest,
		},
		CampaignID: "33333333-3333-4333-8333-333333333333", CampaignStage: 1, CampaignPlanGeneration: 2,
		SnapshotDigest: strings.Repeat("e", 64), Attempt: 1, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(10 * time.Minute),
	}
	command, err := protocol.SignMaintenance(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: permit.OperationID, OwnerName: "op-" + permit.OperationID, OwnerUID: types.UID("owner-uid"),
		ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID, NodeName: permit.NodeName, NodeUID: permit.NodeUID,
		Address: "10.0.0.8", PlanDigest: planDigest, Phase: EEPhasePreflight, Policy: policy, Command: command,
	}
	executor := &AnsibleJobExecutor{
		Client: newExecutionFakeClient(), Namespace: "kordex-system", ServiceAccount: "kordex-upgrade-runner", SSHUser: "kordex-maintenance",
		SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts",
		AllowedExecutionEnvironments: []string{policy.ExecutionEnvironment},
		AuthorizationKeys:            map[string]ed25519.PublicKey{protocol.KeyID(publicKey): publicKey}, RequireSignedAuthorization: true,
	}
	if err := executor.validateRequest(request); err != nil {
		t.Fatalf("valid signed campaign request rejected: %v", err)
	}
	encoded, err := json.Marshal(eeRequestFile{OperationID: request.OperationID, ClusterID: request.ClusterID, ClusterUID: request.ClusterUID, Command: request.Command, Policy: request.Policy})
	if err != nil {
		t.Fatal(err)
	}
	var transported eeRequestFile
	if err := json.Unmarshal(encoded, &transported); err != nil || transported.Command != command || transported.ClusterID != permit.ClusterID || transported.ClusterUID != permit.ClusterUID {
		t.Fatal("original signed command and cluster identity were not preserved in the EE request")
	}
	job := executor.job(request, eeJobNameForRequest(request))
	if job.Annotations[eeAuthorizationAnnotation] != command.Digest() {
		t.Fatal("Ansible Job is not bound to the signed authorization digest")
	}
	for name, mutate := range map[string]func(*AnsibleJobRequest){
		"cluster":   func(r *AnsibleJobRequest) { r.ClusterID = "44444444-4444-4444-8444-444444444444" },
		"node":      func(r *AnsibleJobRequest) { r.NodeUID = "another-node" },
		"operation": func(r *AnsibleJobRequest) { r.OperationID = "44444444-4444-4444-8444-444444444444" },
		"plan":      func(r *AnsibleJobRequest) { r.PlanDigest = strings.Repeat("f", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := request
			mutate(&changed)
			if err := executor.validateRequest(changed); err == nil {
				t.Fatal("authorization reused for a different target or operation")
			}
		})
	}
	wrongCluster := permit
	wrongCluster.ClusterID = "44444444-4444-4444-8444-444444444444"
	wrongCommand, err := protocol.SignMaintenance(wrongCluster, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	changed := request
	changed.Command = wrongCommand
	if err := executor.validateRequest(changed); err == nil {
		t.Fatal("signed authorization for another cluster was accepted")
	}
}

func TestExpiredAuthorizationAllowsObservationButCannotStartNewExecution(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	policy := protocol.UpgradePolicy{
		SchemaVersion: 2, ID: "debian13-dbus", OSFamily: "debian", OSID: "debian", OSMajor: "13", OSPointRelease: "13.8",
		ArtifactMode: "OfflineArtifacts", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: protocol.DebianRestrictedCatalogID, ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "dbus-session-bus-common", Version: "1.16.6-0+deb13u1", ArtifactSHA256: strings.Repeat("d", 64)}},
		Channel:  "stable", Reboot: protocol.RebootNever, ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	planDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	permit := protocol.MaintenancePermit{
		OrganizationID: "11111111-1111-4111-8111-111111111111", ClusterID: "22222222-2222-4222-8222-222222222222", ClusterUID: "cluster-uid",
		FencingGeneration:  7,
		MaintenanceRequest: protocol.MaintenanceRequest{OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", NodeName: "worker-01", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Policy: protocol.PolicyReference{Name: "debian13", UID: "policy-uid", Generation: 3}, Action: protocol.UpgradePackages, PlanDigest: planDigest},
		CampaignID:         "33333333-3333-4333-8333-333333333333", CampaignStage: 1, CampaignPlanGeneration: 2, SnapshotDigest: strings.Repeat("e", 64), Attempt: 1,
		IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute),
	}
	command, err := protocol.SignMaintenance(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: permit.OperationID, OwnerName: "op-" + permit.OperationID, OwnerUID: types.UID("owner-uid"),
		ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID, NodeName: permit.NodeName, NodeUID: permit.NodeUID,
		Address: "10.0.0.8", PlanDigest: planDigest, Phase: EEPhasePreflight, Policy: policy, Command: command,
	}
	client := newExecutionFakeClient()
	executor := &AnsibleJobExecutor{
		Client: client, Namespace: "kordex-system", ServiceAccount: "kordex-upgrade-runner", SSHUser: "kordex-maintenance",
		SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts", AllowedExecutionEnvironments: []string{policy.ExecutionEnvironment},
		AuthorizationKeys: map[string]ed25519.PublicKey{protocol.KeyID(publicKey): publicKey}, RequireSignedAuthorization: true,
		Now: func() time.Time { return now },
	}
	name, err := executor.Ensure(context.Background(), request)
	if err != nil {
		t.Fatalf("create the authorized suspended job: %v", err)
	}
	if err := executor.Start(context.Background(), request, name); err != nil {
		t.Fatalf("start while signed authorization is current: %v", err)
	}
	now = permit.ExpiresAt.Add(time.Second)
	if err := executor.Start(context.Background(), request, name); err != nil {
		t.Fatalf("observe already-started execution after expiry: %v", err)
	}
	if _, err := executor.Observe(context.Background(), request, name); err != nil {
		t.Fatalf("reconcile existing job after authorization expiry: %v", err)
	}

	newPermit := permit
	newPermit.OperationID = "44444444-4444-4444-8444-444444444444"
	newPermit.IssuedAt, newPermit.NotBefore, newPermit.ExpiresAt = now.Add(-2*time.Minute), now.Add(-2*time.Minute), now.Add(-time.Minute)
	expiredCommand, err := protocol.SignMaintenance(newPermit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	expiredRequest := request
	expiredRequest.OperationID = newPermit.OperationID
	expiredRequest.OwnerName = "op-" + newPermit.OperationID
	expiredRequest.Command = expiredCommand
	expiredClient := newExecutionFakeClient()
	expiredExecutor := *executor
	expiredExecutor.Client = expiredClient
	if _, err := expiredExecutor.Ensure(context.Background(), expiredRequest); err == nil {
		t.Fatal("expired authorization created a new execution Job")
	}
	if _, err := expiredClient.BatchV1().Jobs("kordex-system").Get(context.Background(), eeJobNameForRequest(expiredRequest), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expired authorization left a runnable Job: %v", err)
	}
}

func TestExpiredPermitAllowsOnlyCheckpointAuthorizedRebootContinuation(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	policy := protocol.UpgradePolicy{
		SchemaVersion: 2, ID: "debian13-kernel", OSFamily: "debian", OSID: "debian", OSMajor: "13", OSPointRelease: "13.8",
		ArtifactMode: "OfflineArtifacts", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages:              []protocol.PackagePin{{Name: "linux-image-generic", Version: "6.1.0-1", ArtifactSHA256: strings.Repeat("d", 64)}},
		ExpectedKernelVersion: "6.1.0-1-generic", Channel: "stable", Reboot: protocol.RebootRequired,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	planDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	permit := protocol.MaintenancePermit{
		OrganizationID: "11111111-1111-4111-8111-111111111111", ClusterID: "22222222-2222-4222-8222-222222222222", ClusterUID: "cluster-uid",
		FencingGeneration:  7,
		MaintenanceRequest: protocol.MaintenanceRequest{OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", NodeName: "worker-01", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Policy: protocol.PolicyReference{Name: "kernel", UID: "policy-kernel", Generation: 3}, Action: protocol.UpgradePackages, PlanDigest: planDigest},
		CampaignID:         "33333333-3333-4333-8333-333333333333", CampaignStage: 1, CampaignPlanGeneration: 2, SnapshotDigest: strings.Repeat("e", 64), Attempt: 1,
		IssuedAt: now.Add(-2 * time.Minute), NotBefore: now.Add(-2 * time.Minute), ExpiresAt: now.Add(-time.Minute),
	}
	command, err := protocol.SignMaintenance(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: permit.OperationID, ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID,
		NodeName: permit.NodeName, NodeUID: permit.NodeUID, MachineID: strings.Repeat("f", 32),
		BootID: "44444444-4444-4444-8444-444444444444", PlanDigest: planDigest, Phase: EEPhaseReboot,
		Policy: policy, Command: command, RebootAuthorized: true,
	}
	executor := &AnsibleJobExecutor{
		AuthorizationKeys:          map[string]ed25519.PublicKey{protocol.KeyID(publicKey): publicKey},
		RequireSignedAuthorization: true, Now: func() time.Time { return now },
	}
	if err = executor.requireFreshAuthorization(request); err != nil {
		t.Fatalf("verified reboot continuation was denied after its permit expired: %v", err)
	}
	for name, mutate := range map[string]func(*AnsibleJobRequest){
		"missing explicit reboot authorization": func(r *AnsibleJobRequest) { r.RebootAuthorized = false },
		"wrong operation":                       func(r *AnsibleJobRequest) { r.OperationID = "44444444-4444-4444-8444-444444444444" },
		"wrong cluster":                         func(r *AnsibleJobRequest) { r.ClusterID = "55555555-5555-4555-8555-555555555555" },
		"wrong node":                            func(r *AnsibleJobRequest) { r.NodeUID = "other-node" },
		"wrong plan":                            func(r *AnsibleJobRequest) { r.PlanDigest = strings.Repeat("f", 64) },
		"new package phase":                     func(r *AnsibleJobRequest) { r.Phase = EEPhaseApply; r.RebootAuthorized = false },
		"policy prohibits reboot":               func(r *AnsibleJobRequest) { r.Policy.Reboot = protocol.RebootNever },
	} {
		t.Run(name, func(t *testing.T) {
			changed := request
			mutate(&changed)
			if err := executor.requireFreshAuthorization(changed); err == nil {
				t.Fatal("expired permit authorized a request outside the checkpointed reboot continuation")
			}
		})
	}
	tooEarly := permit
	tooEarly.IssuedAt = now
	tooEarly.NotBefore = now.Add(time.Minute)
	tooEarly.ExpiresAt = now.Add(2 * time.Minute)
	tooEarlyCommand, err := protocol.SignMaintenance(tooEarly, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	request.Command = tooEarlyCommand
	if err = executor.requireFreshAuthorization(request); err == nil {
		t.Fatal("reboot continuation bypassed permit not-before time")
	}
}

// newExecutionFakeClient models only the Job fields defaulted by the
// kube-apiserver. TestEnvtestJobDefaultsAndGeneratedLabels verifies this test
// double against a real API server before the verifier relies on those fields.
func newExecutionFakeClient(objects ...runtime.Object) *fake.Clientset {
	clientset := fake.NewSimpleClientset(objects...)
	clientset.PrependReactor("create", "jobs", func(action clienttesting.Action) (bool, runtime.Object, error) {
		createAction := action.(clienttesting.CreateAction)
		job := createAction.GetObject().(*batchv1.Job).DeepCopy()
		sum := sha256.Sum256([]byte(job.Name))
		job.UID = types.UID("fake-" + hex.EncodeToString(sum[:16]))
		job.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"batch.kubernetes.io/controller-uid": string(job.UID)}}
		manualSelector := false
		job.Spec.ManualSelector = &manualSelector
		completionMode := batchv1.NonIndexedCompletion
		job.Spec.CompletionMode = &completionMode
		podReplacement := batchv1.TerminatingOrFailed
		job.Spec.PodReplacementPolicy = &podReplacement
		for key, value := range map[string]string{
			"batch.kubernetes.io/controller-uid": string(job.UID),
			"batch.kubernetes.io/job-name":       job.Name,
			"controller-uid":                     string(job.UID),
			"job-name":                           job.Name,
		} {
			job.Spec.Template.Labels[key] = value
		}
		pod := &job.Spec.Template.Spec
		pod.SchedulerName = corev1.DefaultSchedulerName
		pod.DeprecatedServiceAccount = pod.ServiceAccountName
		for i := range pod.Containers {
			if pod.Containers[i].TerminationMessagePath == "" {
				pod.Containers[i].TerminationMessagePath = corev1.TerminationMessagePathDefault
			}
		}
		resource := schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
		if err := clientset.Tracker().Create(resource, job, action.GetNamespace()); err != nil {
			return true, nil, err
		}
		return true, job, nil
	})
	return clientset
}

func TestEnvtestJobDefaultsAndGeneratedLabels(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS to run the kube-apiserver Job defaulting test")
	}
	environment := &envtest.Environment{}
	config, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	})
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	namespace := "kordex-ee-defaulting-test"
	if _, err := clientset.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	image := "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64)
	executor := &AnsibleJobExecutor{
		Client: clientset, Namespace: namespace, ServiceAccount: "kordex-upgrade-runner", SSHUser: "kordex",
		SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts", AllowedExecutionEnvironments: []string{image},
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01",
		NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Address: "10.0.0.10", PlanDigest: strings.Repeat("b", 64),
		Phase: EEPhasePreflight, Policy: protocol.UpgradePolicy{ExecutionEnvironment: image, ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute},
	}
	name := eeJobNameForRequest(request)
	created, err := clientset.BatchV1().Jobs(namespace).Create(ctx, executor.job(request, name), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	actual, err := clientset.BatchV1().Jobs(namespace).Get(ctx, created.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := executor.verifyEEJobIdentity(actual, request); err != nil {
		data, _ := json.MarshalIndent(actual, "", "  ")
		t.Fatalf("API-server-defaulted Job was rejected: %v\n%s", err, data)
	}
	if actual.Spec.TTLSecondsAfterFinished == nil || *actual.Spec.TTLSecondsAfterFinished != eeDiagnosticTTL {
		t.Fatalf("failed Job retention TTL = %v, want %d seconds", actual.Spec.TTLSecondsAfterFinished, eeDiagnosticTTL)
	}
	if actual.Spec.Selector == nil || len(actual.Spec.Selector.MatchLabels) != 1 || actual.Spec.Selector.MatchLabels["batch.kubernetes.io/controller-uid"] != string(actual.UID) || len(actual.Spec.Selector.MatchExpressions) != 0 {
		t.Fatalf("unexpected generated selector: %#v", actual.Spec.Selector)
	}
	affinity := actual.Spec.Template.Spec.Affinity
	if affinity == nil || affinity.NodeAffinity == nil || affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution == nil {
		t.Fatal("executor pod must be required to schedule away from its maintenance target")
	}
	terms := affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) != 1 || len(terms[0].MatchFields) != 1 {
		t.Fatalf("unexpected executor node affinity: %#v", affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution)
	}
	requirement := terms[0].MatchFields[0]
	if requirement.Key != "metadata.name" || requirement.Operator != corev1.NodeSelectorOpNotIn || len(requirement.Values) != 1 || requirement.Values[0] != request.NodeName {
		t.Fatalf("executor pod is not excluded from target node %q: %#v", request.NodeName, requirement)
	}
	for key, value := range map[string]string{
		"batch.kubernetes.io/controller-uid": string(actual.UID),
		"batch.kubernetes.io/job-name":       name,
	} {
		if actual.Spec.Template.Labels[key] != value {
			t.Fatalf("generated pod template label %s=%q, want %q (assets=%s)", key, actual.Spec.Template.Labels[key], value, filepath.Base(os.Getenv("KUBEBUILDER_ASSETS")))
		}
	}
	mutations := map[string]func(*batchv1.Job){
		"selector UID": func(job *batchv1.Job) {
			job.Spec.Selector.MatchLabels["batch.kubernetes.io/controller-uid"] = "another-job"
		},
		"generated label":      func(job *batchv1.Job) { job.Spec.Template.Labels["job-name"] = "another-job" },
		"scheduler":            func(job *batchv1.Job) { job.Spec.Template.Spec.SchedulerName = "unapproved-scheduler" },
		"target-node affinity": func(job *batchv1.Job) { job.Spec.Template.Spec.Affinity = nil },
		"termination path":     func(job *batchv1.Job) { job.Spec.Template.Spec.Containers[0].TerminationMessagePath = "/tmp/result" },
		"privileged network":   func(job *batchv1.Job) { job.Spec.Template.Spec.HostNetwork = true },
		"diagnostic TTL": func(job *batchv1.Job) {
			changed := *job.Spec.TTLSecondsAfterFinished + 60
			job.Spec.TTLSecondsAfterFinished = &changed
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := actual.DeepCopy()
			mutate(changed)
			if err := executor.verifyEEJobIdentity(changed, request); err == nil {
				t.Fatal("modified Job identity was accepted")
			}
		})
	}
}

func TestExecutorJobCannotScheduleOnMaintenanceTarget(t *testing.T) {
	image := "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64)
	executor := &AnsibleJobExecutor{
		Client:    newExecutionFakeClient(),
		Namespace: "kordex-system", ServiceAccount: "kordex-upgrade-runner", SSHUser: "kordex",
		SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts", AllowedExecutionEnvironments: []string{image},
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01",
		NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Address: "10.0.0.10", PlanDigest: strings.Repeat("b", 64),
		Phase: EEPhasePreflight, Policy: protocol.UpgradePolicy{ExecutionEnvironment: image, ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute},
	}
	job, err := executor.Client.BatchV1().Jobs(executor.Namespace).Create(context.Background(), executor.job(request, eeJobNameForRequest(request)), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := executor.verifyEEJobIdentity(job, request); err != nil {
		t.Fatalf("generated target-excluding Job failed identity validation: %v", err)
	}
	terms := job.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) != 1 || len(terms[0].MatchFields) != 1 {
		t.Fatalf("unexpected node selector terms: %#v", terms)
	}
	requirement := terms[0].MatchFields[0]
	if requirement.Key != "metadata.name" || requirement.Operator != corev1.NodeSelectorOpNotIn || len(requirement.Values) != 1 || requirement.Values[0] != request.NodeName {
		t.Fatalf("executor job may run on target node %q: %#v", request.NodeName, requirement)
	}

	tampered := job.DeepCopy()
	tampered.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchFields[0].Values[0] = "some-other-node"
	if err := executor.verifyEEJobIdentity(tampered, request); !errors.Is(err, ErrExecutionIdentity) {
		t.Fatalf("tampered target exclusion was not rejected as an identity failure: %v", err)
	}
}

func TestValidSSHUserRejectsRootAccount(t *testing.T) {
	for _, user := range []string{"", "root", "ROOT", "Root", "kordex", "kordex-host"} {
		got := validSSHUser(user)
		want := user != "" && !strings.EqualFold(user, "root")
		if got != want {
			t.Errorf("validSSHUser(%q) = %t, want %t", user, got, want)
		}
	}
}

func TestPreflightBaselineVersionsAreValidatedAndRetained(t *testing.T) {
	request := AnsibleJobRequest{OperationID: "operation", NodeUID: "node", PlanDigest: strings.Repeat("a", 64), Phase: EEPhasePreflight,
		Policy: protocol.UpgradePolicy{OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", Packages: []protocol.PackagePin{{Name: "curl", Version: "8.5.0-1"}}}}
	receipt := AnsibleReceipt{OperationID: request.OperationID, NodeUID: request.NodeUID, PlanDigest: request.PlanDigest,
		MachineID: strings.Repeat("b", 32), BootIDBefore: "44444444-4444-4444-8444-444444444444",
		BootIDAfter: "44444444-4444-4444-8444-444444444444", OSFamily: "debian", KernelVersion: "6.8.0", CompletedAt: time.Now().UTC()}
	for _, baseline := range []map[string]string{nil, {"curl": "8.4.0-1"}, {"curl": ""}} {
		receipt.BaselinePackages = baseline
		if err := validateReceipt(request, &receipt, time.Time{}, time.Time{}); err != nil {
			t.Fatalf("valid baseline rejected: %v", err)
		}
	}
	for _, baseline := range []map[string]string{{}, {"other": "1"}, {"curl": "1\n2"}, {"curl": "1", "other": "1"}} {
		receipt.BaselinePackages = baseline
		if err := validateReceipt(request, &receipt, time.Time{}, time.Time{}); err == nil {
			t.Fatalf("invalid baseline accepted: %v", baseline)
		}
	}
	receipt.BaselinePackages = map[string]string{"curl": "8.4.0-1"}
	executor := AnsibleJobExecutor{Client: newExecutionFakeClient(), LedgerNamespace: "ledger"}
	if _, err := executor.persistReceipt(context.Background(), request, "preflight-job", &receipt); err != nil {
		t.Fatal(err)
	}
	cm, err := executor.Client.CoreV1().ConfigMaps("ledger").Get(context.Background(), upgradeReceiptNameForRequest(request), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var restored AnsibleReceipt
	if err := json.Unmarshal([]byte(cm.Data["receipt.json"]), &restored); err != nil || restored.BaselinePackages["curl"] != "8.4.0-1" {
		t.Fatalf("immutable receipt lost the installed baseline: %v", err)
	}
}

func TestRecoveryInspectionRetriesUseImmutableTrustSnapshots(t *testing.T) {
	ctx := context.Background()
	knownHosts := "worker-01 ssh-ed25519 AAAAinitial"
	privateKey := []byte("initial-private-key")
	client := newExecutionFakeClient(
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kordex-system", Name: "kordex-known-hosts"}, Data: map[string]string{"known_hosts": knownHosts}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "kordex-system", Name: "kordex-ssh"}, Data: map[string][]byte{"id_ed25519": privateKey}},
	)
	executor := &AnsibleJobExecutor{Client: client, Namespace: "kordex-system", ServiceAccount: "kordex-upgrade-runner", SSHUser: "kordex", SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts", AllowedExecutionEnvironments: []string{"registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64)}}
	policy := protocol.UpgradePolicy{SchemaVersion: 1, ID: "debian-test", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1, PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: executor.AllowedExecutionEnvironments[0], PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64), Packages: []protocol.PackagePin{{Name: "openssh-server", Version: "1.2.3-1"}}, Channel: "stable", Reboot: protocol.RebootNever, ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1}
	planDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	trustDigest := func(hosts string, key []byte) string { return recoveryInputDigest(hosts, key) }
	request := AnsibleJobRequest{OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Address: "10.0.0.10", MachineID: strings.Repeat("d", 32), BootID: "9c89fa16-3838-4b38-9c4f-415a5de14904", PlanDigest: planDigest, Phase: EEPhaseInspect, RecoveryAttempt: 1, RecoveryTrustDigest: trustDigest(knownHosts, privateKey), Policy: policy}
	firstReference, err := executor.Ensure(ctx, request)
	if err != nil {
		t.Fatalf("ensure initial recovery inspection: %v", err)
	}
	if firstReference != AnsibleInspectionReference(request.OperationID, request.RecoveryTrustDigest) {
		t.Fatalf("initial inspection reference = %q", firstReference)
	}
	firstJob, err := client.BatchV1().Jobs(executor.Namespace).Get(ctx, firstReference, metav1.GetOptions{})
	if err != nil || executor.verifyEEJobIdentity(firstJob, request) != nil {
		t.Fatalf("initial inspection Job identity was not pinned: job=%v err=%v", firstJob, err)
	}
	firstSnapshotName := recoveryKnownHostsSnapshotName(firstReference)
	firstSnapshot, err := client.CoreV1().ConfigMaps(executor.Namespace).Get(ctx, firstSnapshotName, metav1.GetOptions{})
	if err != nil || firstSnapshot.Immutable == nil || !*firstSnapshot.Immutable || firstSnapshot.Data["known_hosts"] != knownHosts {
		t.Fatalf("initial known-hosts snapshot is not immutable and exact: snapshot=%v err=%v", firstSnapshot, err)
	}
	updatedKnownHosts := "worker-01 ssh-ed25519 AAAArotated"
	source, err := client.CoreV1().ConfigMaps(executor.Namespace).Get(ctx, executor.KnownHostsConfigMap, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	source.Data["known_hosts"] = updatedKnownHosts
	if _, err := client.CoreV1().ConfigMaps(executor.Namespace).Update(ctx, source, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	privateKey = []byte("rotated-private-key")
	ssh, err := client.CoreV1().Secrets(executor.Namespace).Get(ctx, executor.SSHCredentialSecret, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ssh.Data["id_ed25519"] = privateKey
	if _, err := client.CoreV1().Secrets(executor.Namespace).Update(ctx, ssh, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if observedReference, err := executor.Ensure(ctx, request); err != nil || observedReference != firstReference {
		t.Fatalf("trust rotation mutated or replaced the persisted attempt: reference=%q err=%v", observedReference, err)
	}
	request.RecoveryAttempt = 2
	request.RecoveryTrustDigest = trustDigest(updatedKnownHosts, privateKey)
	secondReference, err := executor.Ensure(ctx, request)
	if err != nil {
		t.Fatalf("ensure corrected-trust recovery inspection: %v", err)
	}
	if secondReference == firstReference {
		t.Fatal("corrected trust reused the failed inspection identity")
	}
	secondJob, err := client.BatchV1().Jobs(executor.Namespace).Get(ctx, secondReference, metav1.GetOptions{})
	if err != nil || secondJob.Annotations[eeTrustAnnotation] != request.RecoveryTrustDigest || secondJob.Spec.Template.Spec.Volumes[1].Secret.SecretName != executor.SSHCredentialSecret {
		t.Fatalf("retry identity did not bind updated SSH inputs: job=%v err=%v", secondJob, err)
	}
	secondSnapshot, err := client.CoreV1().ConfigMaps(executor.Namespace).Get(ctx, recoveryKnownHostsSnapshotName(secondReference), metav1.GetOptions{})
	if err != nil || secondSnapshot.Data["known_hosts"] != updatedKnownHosts || secondSnapshot.Immutable == nil || !*secondSnapshot.Immutable {
		t.Fatalf("retry did not use a new immutable trust snapshot: snapshot=%v err=%v", secondSnapshot, err)
	}
	firstSnapshotAfter, err := client.CoreV1().ConfigMaps(executor.Namespace).Get(ctx, firstSnapshotName, metav1.GetOptions{})
	if err != nil || firstSnapshotAfter.Data["known_hosts"] != knownHosts {
		t.Fatalf("retry rewrote the prior trust snapshot: snapshot=%v err=%v", firstSnapshotAfter, err)
	}
	if _, err := client.BatchV1().Jobs(executor.Namespace).Get(ctx, firstReference, metav1.GetOptions{}); err != nil {
		t.Fatalf("retry removed the prior inspection Job: %v", err)
	}
}

func TestCancelledAnsibleJobCannotBeRecreated(t *testing.T) {
	ctx := context.Background()
	client := newExecutionFakeClient()
	executor := &AnsibleJobExecutor{
		Client:                       client,
		Namespace:                    "kordex-system",
		ServiceAccount:               "kordex-upgrade-runner",
		SSHUser:                      "kordex",
		SSHCredentialSecret:          "kordex-ssh",
		KnownHostsConfigMap:          "kordex-known-hosts",
		AllowedExecutionEnvironments: []string{"registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64)},
	}
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1,
		ID:            "debian-test",
		OSFamily:      "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04",
		ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID:    "kordex.os-upgrade.debian.v2",
		ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest:       strings.Repeat("b", 64),
		CollectionsDigest:    strings.Repeat("c", 64),
		Packages:             []protocol.PackagePin{{Name: "openssh-server", Version: "1.2.3-1"}},
		Channel:              "stable",
		Reboot:               protocol.RebootNever,
		ExecutionTimeout:     time.Minute,
		RebootTimeout:        time.Minute,
		VerificationTimeout:  time.Minute,
		MaxAttempts:          1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatalf("digest policy: %v", err)
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerName:   "op-2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerUID:    types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"),
		NodeName:    "worker-01",
		NodeUID:     "00c85ae4-f827-42c8-b43b-b1b0085b1781",
		Address:     "10.0.0.10",
		PlanDigest:  digest,
		Phase:       EEPhasePreflight,
		Policy:      policy,
	}
	jobName, err := executor.Ensure(ctx, request)
	if err != nil {
		t.Fatalf("ensure job: %v", err)
	}
	if err := executor.Cancel(ctx, request, jobName); err != nil {
		t.Fatalf("cancel job: %v", err)
	}
	if _, err := executor.Ensure(ctx, request); !errors.Is(err, ErrExecutionCancelled) {
		t.Fatalf("Ensure after cancellation error = %v, want ErrExecutionCancelled", err)
	}
	observation, err := executor.Observe(ctx, request, jobName)
	if err != nil {
		t.Fatalf("observe cancelled operation: %v", err)
	}
	if observation.Phase != "RecoveryRequired" || observation.Outcome != "Ambiguous" {
		t.Fatalf("cancelled observation = phase %q outcome %q, want RecoveryRequired/Ambiguous", observation.Phase, observation.Outcome)
	}
	if _, err := client.BatchV1().Jobs(executor.Namespace).Get(ctx, jobName, metav1.GetOptions{}); err == nil {
		t.Fatal("cancelled Job still exists")
	}
	if _, err := client.CoreV1().ConfigMaps(executor.Namespace).Get(ctx, jobName+"-cancelled", metav1.GetOptions{}); err != nil {
		t.Fatalf("read durable cancellation tombstone: %v", err)
	}
}

func TestEEFailureReasonUsesOnlyKnownStructuredCodes(t *testing.T) {
	if got := eeFailureReason("other log\nKORDEX_EE_ERROR=SSHHostKeyVerificationFailed\n"); got != "SSHHostKeyVerificationFailed" {
		t.Fatalf("host key failure reason = %q", got)
	}
	if got := eeFailureReason("KORDEX_EE_ERROR=ExecutionInterruptedAmbiguous"); got != "ExecutionInterruptedAmbiguous" {
		t.Fatalf("termination interruption reason = %q", got)
	}
	if got := eeFailureReason("KORDEX_EE_ERROR=arbitrary user supplied text"); got != "ExecutionJobFailed" {
		t.Fatalf("unrecognized failure text was exposed as reason %q", got)
	}
}

func TestParseEEFailureDiagnosticIsStrictAndSanitized(t *testing.T) {
	valid := `KORDEX_EE_DIAGNOSTIC={"schemaVersion":1,"phase":"preflight","taskName":"Read machine identity","failureCode":"PlaybookFailedAmbiguous","exitCode":2,"sanitizedError":"Ansible task failed; raw output redacted","timestamp":"2026-12-01T12:30:00Z"}`
	parsed := parseEEFailureDiagnostic(valid)
	if parsed == nil || parsed.TaskName != "Read machine identity" || parsed.ExitCode != 2 || parsed.EEGeneratedAt == nil || parsed.EEGeneratedAt.Format(time.RFC3339) != "2026-12-01T12:30:00Z" {
		t.Fatalf("valid bounded EE diagnostic was rejected or changed: %+v", parsed)
	}
	for name, message := range map[string]string{
		"unknown field": strings.Replace(valid, `"exitCode":2`, `"exitCode":2,"raw":"credential"`, 1),
		"trailing data": valid + ` {"credential":"secret"}`,
		"unsafe task":   strings.Replace(valid, "Read machine identity", "task token=secret", 1),
		"wrong error":   strings.Replace(valid, "raw output redacted", "password=secret", 1),
		"bad time":      strings.Replace(valid, "2026-12-01T12:30:00Z", "yesterday", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if got := parseEEFailureDiagnostic(message); got != nil {
				t.Fatalf("untrusted diagnostic was accepted: %+v", got)
			}
		})
	}
	commaTask := "Require systemd, amd64, and usable CPU, memory, and PID cgroups"
	commaDiagnostic := strings.Replace(valid, "Read machine identity", commaTask, 1)
	if parsed := parseEEFailureDiagnostic(commaDiagnostic); parsed == nil || parsed.TaskName != commaTask {
		t.Fatalf("trusted diagnostic task name containing commas was rejected: %+v", parsed)
	}
}

func TestFailedJobDiagnosticIsPersistedAndJobRetained(t *testing.T) {
	ctx := context.Background()
	client := newExecutionFakeClient()
	image := "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64)
	executor := &AnsibleJobExecutor{Client: client, Namespace: "kordex-system", ServiceAccount: "kordex-upgrade-runner", SSHUser: "kordex", SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts", AllowedExecutionEnvironments: []string{image}}
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "debian-test", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: image, PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "curl", Version: "8.5.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Address: "10.0.0.10", PlanDigest: digest, Phase: EEPhasePreflight, Policy: policy}
	name, err := executor.Ensure(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := executor.Start(ctx, request, name); err != nil {
		t.Fatal(err)
	}
	job, err := client.BatchV1().Jobs(executor.Namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	job.Status.Failed = 1
	job, err = client.BatchV1().Jobs(executor.Namespace).Update(ctx, job, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	generated := time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)
	wire, err := json.Marshal(map[string]any{"schemaVersion": 1, "phase": EEPhasePreflight, "taskName": "Read machine identity", "failureCode": "PlaybookFailedAmbiguous", "exitCode": 2, "sanitizedError": sanitizedFailureMessage("PlaybookFailedAmbiguous"), "timestamp": generated.Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	controller, blockOwnerDeletion := false, false
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: executor.Namespace, Name: name + "-pod", Labels: map[string]string{eeJobLabel: name, eeOperationLabel: request.OperationID, eePhaseLabel: request.Phase}, OwnerReferences: []metav1.OwnerReference{{APIVersion: batchv1.SchemeGroupVersion.String(), Kind: "Job", Name: name, UID: job.UID, Controller: &controller, BlockOwnerDeletion: &blockOwnerDeletion}}}, Status: corev1.PodStatus{Phase: corev1.PodFailed, ContainerStatuses: []corev1.ContainerStatus{{Name: "ansible-ee", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1, Reason: "Error", Message: eeDiagnosticPrefix + string(wire) + "\nsecret-from-raw-output"}}}}}}
	if _, err = client.CoreV1().Pods(executor.Namespace).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	observation, err := executor.Observe(ctx, request, name)
	if err != nil {
		t.Fatal(err)
	}
	if observation.Phase != "RecoveryRequired" || !observation.JobTerminal || observation.Diagnostic == nil || observation.Diagnostic.TaskName != "Read machine identity" || observation.Diagnostic.FailureCode != "PlaybookFailedAmbiguous" {
		t.Fatalf("failed Job diagnostic was not reported: %+v", observation)
	}
	if observation.Diagnostic.ExitCode != 1 || observation.Diagnostic.AnsibleExitCode != 2 {
		t.Fatalf("container and Ansible exit codes were not kept distinct: %+v", observation.Diagnostic)
	}
	if _, err := client.BatchV1().Jobs(executor.Namespace).Get(ctx, name, metav1.GetOptions{}); err != nil {
		t.Fatalf("terminal failed Job was deleted before TTL: %v", err)
	}
	config, err := client.CoreV1().ConfigMaps(executor.Namespace).Get(ctx, eeFailureDiagnosticName(name), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if config.Immutable == nil || !*config.Immutable || !hasOwnerUID(config.OwnerReferences, request.OwnerUID) || strings.Contains(config.Data["diagnostic.json"], "secret-from-raw-output") {
		t.Fatalf("diagnostic is mutable, incorrectly owned, or contains raw output: %+v", config)
	}
	if err := client.BatchV1().Jobs(executor.Namespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if recreated, err := executor.Ensure(ctx, request); err != nil || recreated != name {
		t.Fatalf("Ensure did not preserve the terminal failure after TTL deletion: name=%q err=%v", recreated, err)
	}
	if _, err := client.BatchV1().Jobs(executor.Namespace).Get(ctx, name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("Ensure recreated a failed operation after its Job TTL: err=%v", err)
	}
	recovered, err := executor.Observe(ctx, request, name)
	if err != nil || recovered.Diagnostic == nil || recovered.Diagnostic.TaskName != "Read machine identity" {
		t.Fatalf("diagnostic did not survive TTL-style Job deletion: observation=%+v err=%v", recovered, err)
	}
}

func newFailedDiagnosticFixture() (*AnsibleJobExecutor, AnsibleJobRequest, *batchv1.Job, *fake.Clientset) {
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerName:   "op-2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerUID:    types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"),
		NodeName:    "worker-01",
		NodeUID:     "00c85ae4-f827-42c8-b43b-b1b0085b1781",
		PlanDigest:  strings.Repeat("a", 64),
		Phase:       EEPhasePreflight,
	}
	jobName := eeJobNameForRequest(request)
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "kordex-system", Name: jobName, UID: types.UID("failed-job-uid")}, Status: batchv1.JobStatus{Failed: 1}}
	client := newExecutionFakeClient(job)
	executor := &AnsibleJobExecutor{Client: client, Namespace: "kordex-system"}
	return executor, request, job, client
}

func TestFailedJobWithoutPodPersistsCanonicalFallbackDiagnostic(t *testing.T) {
	ctx := context.Background()
	executor, request, job, client := newFailedDiagnosticFixture()
	diagnostic, err := executor.failedJobDiagnostic(ctx, request, job)
	if err != nil {
		t.Fatal(err)
	}
	if diagnostic.FailureCode != "ExecutionJobFailed" || diagnostic.SanitizedError != sanitizedFailureMessage("ExecutionJobFailed") {
		t.Fatalf("fallback diagnostic did not use canonical sanitized message: %+v", diagnostic)
	}
	stored, err := client.CoreV1().ConfigMaps(executor.Namespace).Get(ctx, eeFailureDiagnosticName(job.Name), metav1.GetOptions{})
	if err != nil || parseStoredFailureDiagnostic(stored.Data["diagnostic.json"]) == nil {
		t.Fatalf("fallback diagnostic was not durably parseable: config=%v err=%v", stored, err)
	}
}

func TestFailedJobWithoutTerminatedContainerPersistsFallbackDiagnostic(t *testing.T) {
	ctx := context.Background()
	executor, request, job, client := newFailedDiagnosticFixture()
	controller, blockOwnerDeletion := false, false
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: executor.Namespace, Name: job.Name + "-pod",
		Labels:          map[string]string{eeJobLabel: job.Name, eeOperationLabel: request.OperationID, eePhaseLabel: request.Phase},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: batchv1.SchemeGroupVersion.String(), Kind: "Job", Name: job.Name, UID: job.UID, Controller: &controller, BlockOwnerDeletion: &blockOwnerDeletion}},
	}, Status: corev1.PodStatus{Phase: corev1.PodFailed, ContainerStatuses: []corev1.ContainerStatus{{Name: "ansible-ee", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCannotRun"}}}}}}
	if _, err := client.CoreV1().Pods(executor.Namespace).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	diagnostic, err := executor.failedJobDiagnostic(ctx, request, job)
	if err != nil {
		t.Fatal(err)
	}
	if diagnostic.FailureCode != "ExecutionJobFailed" || diagnostic.SanitizedError != sanitizedFailureMessage("ExecutionJobFailed") || diagnostic.PodUID != "" {
		t.Fatalf("missing termination status did not use canonical sanitized fallback: %+v", diagnostic)
	}
}

func TestPersistedDiagnosticSurvivesOperatorRestartAndPodGarbageCollection(t *testing.T) {
	ctx := context.Background()
	executor, request, job, client := newFailedDiagnosticFixture()
	want := &ExecutionFailureDiagnostic{
		SchemaVersion: 1, OperationID: request.OperationID, PlanDigest: request.PlanDigest,
		NodeUID: request.NodeUID, NodeName: request.NodeName, Phase: request.Phase,
		TaskName: "Read machine identity", FailureCode: "PlaybookFailedAmbiguous",
		SanitizedError: sanitizedFailureMessage("PlaybookFailedAmbiguous"), ExitCode: 1,
		ContainerReason: "Error", ObservedAt: time.Now().UTC(), JobName: job.Name, JobUID: string(job.UID), PodUID: "collected-pod-uid",
	}
	if err := executor.persistFailureDiagnostic(ctx, request, job, want); err != nil {
		t.Fatal(err)
	}
	client.PrependReactor("list", "pods", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("Pod list must not be needed after diagnostic persistence")
	})
	restarted := &AnsibleJobExecutor{Client: client, Namespace: executor.Namespace}
	got, err := restarted.failedJobDiagnostic(ctx, request, job)
	if err != nil {
		t.Fatal(err)
	}
	if got.TaskName != want.TaskName || got.PodUID != want.PodUID || got.FailureCode != want.FailureCode {
		t.Fatalf("restart/Pod GC lost the immutable diagnostic: got=%+v want=%+v", got, want)
	}
}

func TestRecoveryInspectionAttemptResourceNamesAreBounded(t *testing.T) {
	operationID := "2e15e264-6bc4-4574-8e13-11a135b90e58"
	digest := strings.Repeat("a", 64)
	seen := map[string]struct{}{}
	for attempt := int32(1); attempt <= 100; attempt++ {
		jobName := AnsibleInspectionAttemptReference(operationID, digest, attempt)
		if !validKubernetesResourceName(jobName) {
			t.Fatalf("attempt %d Job name is invalid or too long: %q", attempt, jobName)
		}
		if _, duplicate := seen[jobName]; duplicate {
			t.Fatalf("attempt %d reused a prior Job name: %q", attempt, jobName)
		}
		seen[jobName] = struct{}{}
		for _, name := range []string{eeRequestName(jobName), eeReceiptName(jobName), eeFailureDiagnosticName(jobName), eeCancellationName(jobName), eeNetworkPolicyName(jobName)} {
			if !validKubernetesResourceName(name) {
				t.Fatalf("attempt %d generated invalid Kubernetes resource name %q", attempt, name)
			}
		}
	}
}

func TestMarkedApplyReceiptRequiresHostMarkerBoundToPlan(t *testing.T) {
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "debian-test", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "curl", Version: "8.1.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781",
		MachineID: strings.Repeat("d", 32), BootID: "33333333-3333-4333-8333-333333333333", PlanDigest: digest,
		Phase: EEPhaseApply, Policy: policy,
	}
	receipt := &AnsibleReceipt{
		OperationID: request.OperationID, PlanDigest: digest, NodeUID: request.NodeUID, MachineID: request.MachineID,
		BootIDBefore: request.BootID, BootIDAfter: request.BootID, OSFamily: "debian", KernelVersion: "6.1.0-1-generic",
		Packages: map[string]string{"curl": "8.1.0-1"}, CompletedAt: time.Now().UTC(),
		ActionMarker: &protocol.ActionMarkerEvidence{
			Version: 1, OperationID: request.OperationID, ActionDigest: digest, NodeUID: request.NodeUID,
			MachineID: request.MachineID, BootID: request.BootID, Phase: "packages-verified", Sequence: 2, SHA256: strings.Repeat("e", 64),
		},
	}
	if err := validateReceipt(request, receipt, time.Time{}, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("valid marked apply receipt rejected: %v", err)
	}
	receipt.ActionMarker.ActionDigest = strings.Repeat("f", 64)
	if err := validateReceipt(request, receipt, time.Time{}, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("receipt marker for another plan was accepted")
	}
}

func TestAnsibleJobRequestsRequirePreflightIdentityForMutatingPhases(t *testing.T) {
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "debian-test", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "linux-image-generic", Version: "6.1.0-1"}}, ExpectedKernelVersion: "6.1.0-1-generic", Channel: "stable", Reboot: protocol.RebootRequired,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01",
		NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Address: "10.0.0.10", PlanDigest: digest, Policy: policy,
	}
	request.Phase = EEPhasePreflight
	if err := validateEERequest(request); err != nil {
		t.Fatalf("valid preflight request rejected: %v", err)
	}
	for _, address := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1", "::", "::ffff:127.0.0.1", "::ffff:169.254.169.254"} {
		request.Address = address
		if err := validateEERequest(request); err == nil {
			t.Errorf("unsafe target address %q was accepted", address)
		}
	}
	request.Address = "fd12:3456:789a::10"
	if err := validateEERequest(request); err != nil {
		t.Fatalf("valid IPv6 ULA node address rejected: %v", err)
	}
	request.Address = "10.0.0.10"
	request.NodeName = "worker-01\nansible_host=192.0.2.1"
	if err := validateEERequest(request); err == nil {
		t.Fatal("node name with inventory syntax was accepted")
	}
	request.NodeName = "worker-01"
	request.Phase = EEPhaseApply
	request.MachineID = strings.Repeat("d", 32)
	request.BootID = "33333333-3333-4333-8333-333333333333"
	if err := validateEERequest(request); err != nil {
		t.Fatalf("valid package apply request rejected: %v", err)
	}
	request.Phase = EEPhaseReboot
	request.RebootAuthorized = true
	if err := validateEERequest(request); err != nil {
		t.Fatalf("valid separately authorized reboot request rejected: %v", err)
	}
	policy.Reboot = protocol.RebootNever
	policy.Packages = []protocol.PackagePin{{Name: "openssh-server", Version: "1.2.3-1"}}
	policy.ExpectedKernelVersion = ""
	request.Policy = policy
	request.PlanDigest, err = policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEERequest(request); err == nil {
		t.Fatal("reboot phase accepted when policy prohibits reboot")
	}
	request.Phase = EEPhaseInspect
	request.RebootAuthorized = false
	if err := validateEERequest(request); err != nil {
		t.Fatalf("read-only recovery inspection request rejected: %v", err)
	}
	request.RebootAuthorized = true
	if err := validateEERequest(request); err == nil {
		t.Fatal("read-only recovery inspection accepted reboot authorization")
	}
}

func TestValidateEERequestAcceptsRHELFixedCatalog(t *testing.T) {
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "rhel-stable", OSFamily: "rhel", OSID: "rhel", OSMajor: "9", OSMinor: "8", OSPointRelease: "9.8", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.rhel.v1", ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages:              []protocol.PackagePin{{Name: "kernel-core", Version: "5.14.0-427.13.1.el9_4"}},
		ExpectedKernelVersion: "5.14.0-427.13.1.el9_4.x86_64", Channel: "stable", Reboot: protocol.RebootIfNeeded,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01",
		NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Address: "10.0.0.10", PlanDigest: digest, Policy: policy, Phase: EEPhasePreflight,
	}
	if err := validateEERequest(request); err != nil {
		t.Fatalf("valid RHEL preflight rejected: %v", err)
	}
	request.Policy.PlaybookCatalogID = "kordex.os-upgrade.debian.v2"
	if err := validateEERequest(request); err == nil {
		t.Fatal("RHEL plan with Debian catalog was accepted")
	}
}

func TestQualificationReceiptRequiresAndBindsSelectedOSPointRelease(t *testing.T) {
	debian := protocol.UpgradePolicy{OSFamily: "debian", OSID: "debian", OSMajor: "13", OSPointRelease: "13.8"}
	receipt := &AnsibleReceipt{OSFamily: "debian"}
	if validReceiptPlatform(debian, receipt) {
		t.Fatal("Debian 13 receipt without platform identity was accepted")
	}
	receipt = &AnsibleReceipt{
		OSFamily: "debian", OSID: "debian", OSVersion: "13", OSPointRelease: "13.7", Architecture: "amd64",
		ServiceManager: "systemd", CgroupMode: "v2", SELinuxMode: "NotApplicable", FirewallState: "not-applicable",
	}
	if validReceiptPlatform(debian, receipt) {
		t.Fatal("Debian receipt for a different point release was accepted")
	}
	receipt.OSPointRelease = "13.8"
	if !validReceiptPlatform(debian, receipt) {
		t.Fatal("receipt matching the approved Debian 13 point release was rejected")
	}

	rhel := protocol.UpgradePolicy{OSFamily: "rhel", OSID: "rhel", OSMajor: "9", OSMinor: "9", OSPointRelease: "9.9"}
	if validReceiptPlatform(rhel, &AnsibleReceipt{OSFamily: "rhel"}) {
		t.Fatal("RHEL 9 receipt without platform identity was accepted")
	}
	rhelReceipt := &AnsibleReceipt{
		OSFamily: "rhel", OSID: "rhel", OSVersion: "9.9", OSPointRelease: "9.9", Architecture: "amd64",
		ServiceManager: "systemd", CgroupMode: "v2", SELinuxMode: "Enforcing", FirewallState: "active",
	}
	if !validReceiptPlatform(rhel, rhelReceipt) {
		t.Fatal("receipt matching the approved RHEL 9.9 baseline was rejected")
	}
	rhel.OSPointRelease = "9.8"
	if validReceiptPlatform(rhel, rhelReceipt) {
		t.Fatal("RHEL receipt differing from the approved exact point release was accepted")
	}
}

func TestReadOnlyInspectionReceiptMayObserveChangedBootID(t *testing.T) {
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "debian-test", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "linux-image-generic", Version: "6.1.0-1"}}, ExpectedKernelVersion: "6.1.0-1-generic", Channel: "stable", Reboot: protocol.RebootRequired,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781",
		PlanDigest: digest, Phase: EEPhaseInspect, Policy: policy,
		MachineID: strings.Repeat("d", 32), BootID: "33333333-3333-4333-8333-333333333333",
	}
	receipt := &AnsibleReceipt{
		OperationID: request.OperationID, PlanDigest: digest, NodeUID: request.NodeUID, MachineID: request.MachineID,
		BootIDBefore: "44444444-4444-4444-8444-444444444444", BootIDAfter: "44444444-4444-4444-8444-444444444444",
		OSFamily: "debian", KernelVersion: "6.1.0-1-generic", ExpectedKernelVersion: "6.1.0-1-generic", RebootRequired: true, Packages: map[string]string{"linux-image-generic": "6.1.0-1"}, CompletedAt: time.Now().UTC(),
	}
	if err := validateReceipt(request, receipt, time.Time{}, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("read-only inspection could not report a rebooted host: %v", err)
	}
}

func TestRebootReceiptMustReportExpectedRunningKernel(t *testing.T) {
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "kernel-plan", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "linux-image-generic", Version: "6.1.0-1"}}, ExpectedKernelVersion: "6.1.0-1-generic",
		Channel: "stable", Reboot: protocol.RebootRequired, ExecutionTimeout: time.Minute, RebootTimeout: time.Minute,
		VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781",
		PlanDigest: digest, Phase: EEPhaseReboot, Policy: policy, MachineID: strings.Repeat("d", 32),
		BootID: "33333333-3333-4333-8333-333333333333",
	}
	receipt := &AnsibleReceipt{
		OperationID: request.OperationID, PlanDigest: digest, NodeUID: request.NodeUID, MachineID: request.MachineID,
		BootIDBefore: request.BootID, BootIDAfter: "44444444-4444-4444-8444-444444444444", OSFamily: "debian",
		KernelVersion: policy.ExpectedKernelVersion, ExpectedKernelVersion: policy.ExpectedKernelVersion, Rebooted: true,
		RebootRequired: true, Packages: map[string]string{"linux-image-generic": "6.1.0-1"}, CompletedAt: time.Now().UTC(),
		ActionMarker: &protocol.ActionMarkerEvidence{Version: 1, OperationID: request.OperationID, ActionDigest: digest, NodeUID: request.NodeUID,
			MachineID: request.MachineID, BootID: "44444444-4444-4444-8444-444444444444", Phase: "reboot-verified", Sequence: 4, SHA256: strings.Repeat("f", 64)},
	}
	if err := validateReceipt(request, receipt, time.Time{}, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("receipt with expected running kernel rejected: %v", err)
	}
	receipt.KernelVersion = "6.0.0-old-generic"
	if err := validateReceipt(request, receipt, time.Time{}, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("reboot receipt accepted a kernel different from the signed expected version")
	}
}

func TestAnsibleJobIsPreparedBeforeItCanRun(t *testing.T) {
	ctx := context.Background()
	client := newExecutionFakeClient()
	executor := &AnsibleJobExecutor{Client: client, Namespace: "kordex-system", ServiceAccount: "kordex-upgrade-runner", SSHUser: "kordex", SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts", AllowedExecutionEnvironments: []string{"registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64)}, ImagePullSecrets: []string{"registry-auth"}}
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "debian-test", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "openssh-server", Version: "1.2.3-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Address: "10.0.0.10", PlanDigest: digest, Phase: EEPhasePreflight, Policy: policy}
	unapproved := request
	unapproved.Policy.ExecutionEnvironment = "registry.example/untrusted/ee@sha256:" + strings.Repeat("d", 64)
	unapproved.PlanDigest, err = unapproved.Policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executor.Ensure(ctx, unapproved); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("unapproved digest-pinned image was accepted: %v", err)
	}
	if _, err := client.CoreV1().ConfigMaps(executor.Namespace).Get(ctx, eeJobName(unapproved.OperationID, unapproved.Phase)+"-request", metav1.GetOptions{}); err == nil {
		t.Fatal("unapproved image created an immutable execution request")
	}
	broadPolicy := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: executor.Namespace, Name: "namespace-egress"}, Spec: networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{}, Egress: []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{{}}}},
	}}
	if _, err := client.NetworkingV1().NetworkPolicies(executor.Namespace).Create(ctx, broadPolicy, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create broad overlapping policy fixture: %v", err)
	}
	if _, err := executor.Ensure(ctx, request); err == nil || !strings.Contains(err.Error(), "also allows egress") {
		t.Fatalf("EE job was accepted alongside a broad egress policy: %v", err)
	}
	if _, err := client.NetworkingV1().NetworkPolicies(executor.Namespace).Get(ctx, eeNetworkPolicyName(eeJobName(request.OperationID, request.Phase)), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("created target policy despite overlapping allow policy: %v", err)
	}
	if err := client.NetworkingV1().NetworkPolicies(executor.Namespace).Delete(ctx, broadPolicy.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("remove broad policy fixture: %v", err)
	}
	unrelatedPolicy := broadPolicy.DeepCopy()
	unrelatedPolicy.Name = "other-pods-egress"
	unrelatedPolicy.Spec.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}}
	if _, err := client.NetworkingV1().NetworkPolicies(executor.Namespace).Create(ctx, unrelatedPolicy, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create unrelated egress policy fixture: %v", err)
	}
	name, err := executor.Ensure(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	job, err := client.BatchV1().Jobs(executor.Namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil || job.Spec.Suspend == nil || !*job.Spec.Suspend {
		t.Fatal("Ansible EE job was not durably prepared in suspended state")
	}
	networkPolicy, err := client.NetworkingV1().NetworkPolicies(executor.Namespace).Get(ctx, eeNetworkPolicyName(name), metav1.GetOptions{})
	if err != nil {
		t.Fatalf("read prepared Ansible EE network policy: %v", err)
	}
	if networkPolicy.Spec.PodSelector.MatchLabels[eeJobLabel] != name || len(networkPolicy.Spec.PolicyTypes) != 2 || networkPolicy.Spec.PolicyTypes[0] != "Ingress" || networkPolicy.Spec.PolicyTypes[1] != "Egress" || len(networkPolicy.Spec.Ingress) != 0 || len(networkPolicy.Spec.Egress) != 1 {
		t.Fatalf("Ansible EE policy is not isolated to the execution pod: %+v", networkPolicy.Spec)
	}
	egress := networkPolicy.Spec.Egress[0]
	if len(egress.To) != 1 || egress.To[0].IPBlock == nil || egress.To[0].IPBlock.CIDR != "10.0.0.10/32" || len(egress.Ports) != 1 || egress.Ports[0].Port == nil || egress.Ports[0].Port.IntValue() != 22 || egress.Ports[0].Protocol == nil || *egress.Ports[0].Protocol != corev1.ProtocolTCP {
		t.Fatalf("Ansible EE egress is not limited to target SSH: %+v", egress)
	}
	activePod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: executor.Namespace, Name: name + "-pod", Labels: map[string]string{eeJobLabel: name}}, Status: corev1.PodStatus{Phase: corev1.PodRunning}}
	if _, err := client.CoreV1().Pods(executor.Namespace).Create(ctx, activePod, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create active EE pod fixture: %v", err)
	}
	executor.removeEgressNetworkPolicyWhenIdle(ctx, request, name)
	if _, err := client.NetworkingV1().NetworkPolicies(executor.Namespace).Get(ctx, eeNetworkPolicyName(name), metav1.GetOptions{}); err != nil {
		t.Fatalf("active EE pod lost its egress policy: %v", err)
	}
	if err := client.CoreV1().Pods(executor.Namespace).Delete(ctx, activePod.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete active EE pod fixture: %v", err)
	}
	if len(job.Spec.Template.Spec.ImagePullSecrets) != 1 || job.Spec.Template.Spec.ImagePullSecrets[0].Name != "registry-auth" {
		t.Fatalf("private registry pull secret not configured on Job: %+v", job.Spec.Template.Spec.ImagePullSecrets)
	}
	jobPod := job.Spec.Template.Spec
	if jobPod.HostNetwork || jobPod.HostPID || jobPod.HostIPC || jobPod.ShareProcessNamespace == nil || *jobPod.ShareProcessNamespace || jobPod.EnableServiceLinks == nil || *jobPod.EnableServiceLinks || jobPod.DNSPolicy != corev1.DNSClusterFirst {
		t.Fatalf("Ansible EE Job has unexpected host/network namespace settings: %+v", jobPod)
	}
	if jobPod.AutomountServiceAccountToken == nil || *jobPod.AutomountServiceAccountToken {
		t.Fatal("Ansible EE Job can receive a Kubernetes service account token")
	}
	container := jobPod.Containers[0]
	mountPath := make(map[string]string, len(container.VolumeMounts))
	for _, mount := range container.VolumeMounts {
		mountPath[mount.Name] = mount.MountPath
	}
	if mountPath["ssh-credentials"] != "/run/kordex-ssh" || mountPath["known-hosts"] != "/run/kordex-known-hosts" || mountPath["work"] != "/var/run/kordex" {
		t.Fatalf("EE credential mounts must not be shadowed by the /var/run/kordex work volume: %v", mountPath)
	}
	for _, name := range []string{"ssh-credentials", "known-hosts"} {
		path := mountPath[name]
		if strings.HasPrefix(path, "/run/kordex/") || strings.HasPrefix(path, "/var/run/kordex/") || path == "/run/kordex" || path == "/var/run/kordex" {
			t.Fatalf("EE %s mount is nested under the workspace's /run alias: %q", name, path)
		}
	}
	if job.Spec.Template.Spec.Containers[0].TerminationMessagePolicy != corev1.TerminationMessageFallbackToLogsOnError {
		t.Fatal("failed EE container is not configured to expose its structured error code")
	}
	originalSecret := job.Spec.Template.Spec.Volumes[1].Secret.SecretName
	job.Spec.Template.Spec.Volumes[1].Secret.SecretName = "attacker-controlled-ssh"
	job, err = client.BatchV1().Jobs(executor.Namespace).Update(ctx, job, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("mutate test Job SSH secret: %v", err)
	}
	if err = executor.Start(ctx, request, name); !errors.Is(err, ErrExecutionIdentity) {
		t.Fatalf("activated Job after SSH credential volume changed: %v", err)
	}
	if _, err = executor.Ensure(ctx, request); !errors.Is(err, ErrExecutionIdentity) {
		t.Fatalf("adopted Job with changed SSH credential volume: %v", err)
	}
	networkPolicy.Spec.Egress[0].To = []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}}}
	if _, err = client.NetworkingV1().NetworkPolicies(executor.Namespace).Update(ctx, networkPolicy, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("mutate test egress policy: %v", err)
	}
	if err = executor.Start(ctx, request, name); !errors.Is(err, ErrExecutionIdentity) {
		t.Fatalf("activated Job after egress policy widened: %v", err)
	}
	networkPolicy.Spec.Egress[0] = egress
	if _, err = client.NetworkingV1().NetworkPolicies(executor.Namespace).Update(ctx, networkPolicy, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("restore test egress policy: %v", err)
	}
	job.Spec.Template.Spec.Volumes[1].Secret.SecretName = originalSecret
	job, err = client.BatchV1().Jobs(executor.Namespace).Update(ctx, job, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("restore test Job SSH secret: %v", err)
	}
	if err := executor.Start(ctx, request, name); err != nil {
		t.Fatal(err)
	}
	if err := executor.Start(ctx, request, name); err != nil {
		t.Fatalf("idempotent start failed: %v", err)
	}
	job, err = client.BatchV1().Jobs(executor.Namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil || job.Spec.Suspend == nil || *job.Spec.Suspend {
		t.Fatal("prepared Ansible EE job did not start")
	}
	if _, err := executor.Ensure(ctx, request); err != nil {
		t.Fatalf("reconciling existing execution attempted a duplicate: %v", err)
	}
	if err := client.BatchV1().Jobs(executor.Namespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.Ensure(ctx, request); !errors.Is(err, ErrExecutionNotFound) {
		t.Fatalf("missing previously requested job error = %v, want ErrExecutionNotFound", err)
	}
}

func TestAnsibleExecutorRequiresExactDigestAllowlist(t *testing.T) {
	base := &AnsibleJobExecutor{
		Client: newExecutionFakeClient(), Namespace: "kordex-system", ServiceAccount: "kordex-upgrade-runner",
		SSHUser: "kordex", SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts",
	}
	if err := base.Validate(); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("executor without image allowlist validated: %v", err)
	}
	base.AllowedExecutionEnvironments = []string{"registry.example/kordex/ee:latest"}
	if err := base.Validate(); err == nil {
		t.Fatal("tag-only image allowlist validated")
	}
	for _, invalid := range []string{
		"registry.example/kordex/ee:1.0@sha256:" + strings.Repeat("a", 64),
		"registry.example//ee@sha256:" + strings.Repeat("a", 64),
		"Registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		"registry.example/kordex/ee@sha256:" + strings.Repeat("A", 64),
		"registry.example/kordex/ee@sha256:" + strings.Repeat("a", 63),
	} {
		base.AllowedExecutionEnvironments = []string{invalid}
		if err := base.Validate(); err == nil {
			t.Fatalf("noncanonical execution environment %q validated", invalid)
		}
	}
	base.AllowedExecutionEnvironments = []string{"registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64)}
	base.ImagePullSecrets = []string{"not valid"}
	if err := base.Validate(); err == nil {
		t.Fatal("invalid image pull secret name validated")
	}
	base.ImagePullSecrets = nil
	if err := base.Validate(); err != nil {
		t.Fatalf("valid exact image digest allowlist rejected: %v", err)
	}
}

func TestEEFailureDiagnosticsRequireExplicitOptIn(t *testing.T) {
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01",
		NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781", Address: "10.0.0.10", PlanDigest: strings.Repeat("b", 64),
		Phase: EEPhasePreflight,
		Policy: protocol.UpgradePolicy{
			ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
			ExecutionTimeout:     time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute,
		},
	}
	for _, enabled := range []bool{false, true} {
		executor := &AnsibleJobExecutor{SSHUser: "kordex", DiagnosticOutput: enabled}
		job := executor.job(request, eeJobName(request.OperationID, request.Phase))
		found := false
		for _, env := range job.Spec.Template.Spec.Containers[0].Env {
			if env.Name == "KORDEX_EE_DIAGNOSTIC_OUTPUT" {
				found = true
				if env.Value != "true" {
					t.Fatalf("diagnostic opt-in value = %q, want true", env.Value)
				}
			}
		}
		if found != enabled {
			t.Fatalf("diagnostic env present=%t with feature enabled=%t", found, enabled)
		}
	}
}

func TestReceiptSurvivesJobRemovalAndOperatorRestart(t *testing.T) {
	ctx := context.Background()
	client := newExecutionFakeClient()
	executor := &AnsibleJobExecutor{Client: client, Namespace: "kordex-system", ServiceAccount: "kordex-upgrade-runner", SSHUser: "kordex", SSHCredentialSecret: "kordex-ssh", KnownHostsConfigMap: "kordex-known-hosts", AllowedExecutionEnvironments: []string{"registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64)}}
	policy := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "debian-test", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: "registry.example/kordex/ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "curl", Version: "8.1.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request := AnsibleJobRequest{
		OperationID: "2e15e264-6bc4-4574-8e13-11a135b90e58", OwnerName: "op-2e15e264-6bc4-4574-8e13-11a135b90e58",
		OwnerUID: types.UID("b9fdd230-06be-4a45-8b7e-88e5fa25669e"), NodeName: "worker-01", NodeUID: "00c85ae4-f827-42c8-b43b-b1b0085b1781",
		Address: "10.0.0.10", PlanDigest: digest, Phase: EEPhasePreflight, Policy: policy,
	}
	receipt := &AnsibleReceipt{
		OperationID: request.OperationID, PlanDigest: request.PlanDigest, NodeUID: request.NodeUID,
		MachineID: strings.Repeat("d", 32), BootIDBefore: "33333333-3333-4333-8333-333333333333",
		BootIDAfter: "33333333-3333-4333-8333-333333333333", OSFamily: "debian", KernelVersion: "6.1.0-1-generic", CompletedAt: time.Now().UTC(),
	}
	name, err := executor.Ensure(ctx, request)
	if err != nil {
		t.Fatalf("prepare EE request: %v", err)
	}
	if err := client.BatchV1().Jobs(executor.Namespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("remove completed Job: %v", err)
	}
	if _, err := executor.persistReceipt(ctx, request, name, receipt); err != nil {
		t.Fatalf("persist receipt: %v", err)
	}
	if recoveredName, err := executor.Ensure(ctx, request); err != nil || recoveredName != name {
		t.Fatalf("Ensure did not recover the durable receipt: name=%q err=%v", recoveredName, err)
	}
	observation, err := executor.Observe(ctx, request, name)
	if err != nil {
		t.Fatalf("observe after Job removal: %v", err)
	}
	if observation.Phase != "Succeeded" || observation.Receipt == nil || observation.Receipt.MachineID != receipt.MachineID {
		t.Fatalf("durable receipt was not recovered after Job removal: %+v", observation)
	}
	if _, err := client.NetworkingV1().NetworkPolicies(executor.Namespace).Get(ctx, eeNetworkPolicyName(name), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("idle completed execution retained egress policy: %v", err)
	}
}
