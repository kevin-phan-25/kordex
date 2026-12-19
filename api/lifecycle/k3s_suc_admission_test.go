package lifecycle

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func validK3sSUCJobForAdmission(t *testing.T) (K3sSUCPlan, *corev1.Node, *batchv1.Job) {
	t.Helper()
	operation := validObservedK3sOperation(t)
	plan := operation.ExpectedPlan
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		Name: "worker-1", UID: types.UID(operation.TargetNodeUID),
		Labels: map[string]string{corev1.LabelHostname: "worker-1-host", K3sUpgradeOperationLabel: operation.ExpectedPlan.Metadata.Annotations["kordex.io/operation-id"]},
	}}
	latestHash := "approved-suc-plan-hash"
	labels := make(map[string]string, len(plan.Metadata.Labels)+6)
	for key, value := range plan.Metadata.Labels {
		labels[key] = value
	}
	for key, value := range map[string]string{
		SUCLabelController:                    "system-upgrade-controller",
		SUCLabelNode:                          node.Name,
		SUCLabelPlan:                          plan.Metadata.Name,
		SUCLabelVersion:                       SUCVersionLabelValue(plan.Spec.Version),
		SUCLabelPlanHash + plan.Metadata.Name: latestHash,
		"upgrade.cattle.io/exclusive":         "true",
	} {
		labels[key] = value
	}
	annotations := map[string]string{}
	for key, value := range plan.Metadata.Annotations {
		annotations[key] = value
	}
	annotations[SUCJobTTLAnnotation] = "900"
	privileged := true
	backoff, completions, parallelism, ttl := int32(0), int32(1), int32(0), int32(900)
	deadline := int64(3600)
	replacementPolicy := batchv1.TerminatingOrFailed
	hostPathType := corev1.HostPathDirectory
	mode := int32(420)
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "apply-kordex-on-worker-1-with-hash", Namespace: plan.Metadata.Namespace, Labels: labels, Annotations: annotations},
		Spec: batchv1.JobSpec{
			BackoffLimit: &backoff, Completions: &completions, Parallelism: &parallelism, ActiveDeadlineSeconds: &deadline,
			TTLSecondsAfterFinished: &ttl, PodReplacementPolicy: &replacementPolicy,
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: annotations}, Spec: corev1.PodSpec{
				RestartPolicy: corev1.RestartPolicyNever, ServiceAccountName: plan.Spec.ServiceAccountName,
				HostNetwork: true, HostPID: true, HostIPC: true, DNSPolicy: corev1.DNSClusterFirstWithHostNet,
				Affinity: &corev1.Affinity{
					NodeAffinity:    &corev1.NodeAffinity{RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"worker-1-host"}}}}}}},
					PodAntiAffinity: &corev1.PodAntiAffinity{RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{LabelSelector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "upgrade.cattle.io/exclusive", Operator: metav1.LabelSelectorOpIn, Values: []string{"true"}}}}, TopologyKey: corev1.LabelHostname}}},
				},
				Tolerations: []corev1.Toleration{{Key: corev1.TaintNodeUnschedulable, Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule}},
				Volumes: []corev1.Volume{
					{Name: "host-root", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/", Type: &hostPathType}}},
					{Name: "pod-info", VolumeSource: corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{DefaultMode: &mode, Items: []corev1.DownwardAPIVolumeFile{
						{Path: "labels", FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.labels"}},
						{Path: "annotations", FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.annotations"}},
					}}}},
				},
				Containers: []corev1.Container{{Name: "upgrade", Image: plan.Spec.Upgrade.Image, ImagePullPolicy: corev1.PullIfNotPresent,
					Env:             expectedK3sSUCEnvironment(plan, latestHash),
					VolumeMounts:    []corev1.VolumeMount{{Name: "host-root", MountPath: "/host"}, {Name: "pod-info", MountPath: "/run/system-upgrade/pod", ReadOnly: true}},
					SecurityContext: &corev1.SecurityContext{Privileged: &privileged, Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_SYS_BOOT"}}},
				}},
			}},
		},
	}
	return plan, node, job
}

func TestSUCVersionLabelValueIsKubernetesSafeAndStable(t *testing.T) {
	version := "v1.36.7+k3s1"
	label := SUCVersionLabelValue(version)
	if len(label) != 60 || label != SUCVersionLabelValue(version) || label != SUCVersionLabelValue("v1.36.7-k3s1") || label == SUCVersionLabelValue("v1.36.7+k3s2") {
		t.Fatalf("unexpected SUC version label encoding %q", label)
	}
	for _, char := range label {
		if !((char >= 'a' && char <= 'f') || (char >= '0' && char <= '9')) {
			t.Fatalf("SUC version label contains invalid character %q", char)
		}
	}
	if got := SUCStatusVersion(version); got != "v1.36.7-k3s1" {
		t.Fatalf("SUC status version normalization = %q, want v1.36.7-k3s1", got)
	}
}

func TestValidateK3sSUCJobEnforcesNativeExecutionBoundary(t *testing.T) {
	plan, node, job := validK3sSUCJobForAdmission(t)
	latestHash := "approved-suc-plan-hash"
	if err := ValidateK3sSUCJob(plan, latestHash, "system-upgrade-controller", node, job, false, ""); err != nil {
		t.Fatalf("valid paused SUC Job rejected: %v", err)
	}
	job.Spec.Template.Spec.Containers[0].Env[0].ValueFrom.FieldRef.APIVersion = "v1"
	if err := ValidateK3sSUCJob(plan, latestHash, "system-upgrade-controller", node, job, false, ""); err != nil {
		t.Fatalf("API-defaulted SUC field reference rejected: %v", err)
	}
	job.Spec.Template.Spec.Containers[0].Env[0].ValueFrom.FieldRef.APIVersion = ""
	started := int32(1)
	job.Spec.Parallelism = &started
	if err := ValidateK3sSUCJob(plan, latestHash, "system-upgrade-controller", node, job, false, ""); err == nil {
		t.Fatal("SUC Job started before the durable Job UID checkpoint")
	}
	job.UID = types.UID("job-uid")
	if err := ValidateK3sSUCJob(plan, latestHash, "system-upgrade-controller", node, job, true, "job-uid"); err != nil {
		t.Fatalf("valid SUC Job failed after its start checkpoint: %v", err)
	}
	if err := ValidateK3sSUCJob(plan, latestHash, "system-upgrade-controller", node, job, true, ""); err == nil {
		t.Fatal("SUC Job started without a durable Job UID checkpoint")
	}
}

func TestValidateK3sSUCJobRejectsPrivilegedTemplateMutation(t *testing.T) {
	tests := map[string]func(*batchv1.Job){
		"wrong target":                 func(job *batchv1.Job) { job.Labels[SUCLabelNode] = "replacement-node" },
		"unexpected job label":         func(job *batchv1.Job) { job.Labels["attacker.invalid/launch"] = "true" },
		"wrong operation binding":      func(job *batchv1.Job) { job.Annotations["kordex.io/operation-id"] = "other-operation" },
		"unexpected job annotation":    func(job *batchv1.Job) { job.Annotations["attacker.invalid/launch"] = "true" },
		"mutable or substituted image": func(job *batchv1.Job) { job.Spec.Template.Spec.Containers[0].Image = "registry.invalid/upgrade:latest" },
		"changed completed-job TTL":    func(job *batchv1.Job) { *job.Spec.TTLSecondsAfterFinished = 0 },
		"suspended job":                func(job *batchv1.Job) { suspended := true; job.Spec.Suspend = &suspended },
		"nonexclusive replacement": func(job *batchv1.Job) {
			policy := batchv1.TerminatingOrFailed
			job.Spec.PodReplacementPolicy = &policy
			job.Spec.Template.Spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution = nil
		},
		"wrong target toleration": func(job *batchv1.Job) {
			job.Spec.Template.Spec.Tolerations = append(job.Spec.Template.Spec.Tolerations, corev1.Toleration{Key: "node-role.kubernetes.io/control-plane", Operator: corev1.TolerationOpExists})
		},
		"extra executable container": func(job *batchv1.Job) {
			job.Spec.Template.Spec.Containers = append(job.Spec.Template.Spec.Containers, corev1.Container{Name: "sidecar", Image: "attacker"})
		},
		"added init container": func(job *batchv1.Job) {
			job.Spec.Template.Spec.InitContainers = []corev1.Container{{Name: "prepare", Image: "attacker"}}
		},
		"extra capability": func(job *batchv1.Job) {
			job.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add = append(job.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add, "SYS_ADMIN")
		},
		"extra host mount": func(job *batchv1.Job) {
			job.Spec.Template.Spec.Volumes = append(job.Spec.Template.Spec.Volumes, corev1.Volume{Name: "etc", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc"}}})
		},
		"wrong node affinity": func(job *batchv1.Job) {
			job.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchExpressions[0].Values[0] = "other-host"
		},
		"service account token allowed": func(job *batchv1.Job) {
			enabled := true
			job.Spec.Template.Spec.AutomountServiceAccountToken = &enabled
		},
		"job retries mutation":   func(job *batchv1.Job) { retries := int32(1); job.Spec.BackoffLimit = &retries },
		"job target UID changed": func(job *batchv1.Job) { job.Annotations["kordex.io/target-node-uid"] = strings.Repeat("0", 36) },
		"unexpected field reference version": func(job *batchv1.Job) {
			job.Spec.Template.Spec.Containers[0].Env[0].ValueFrom.FieldRef.APIVersion = "v2"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			plan, node, job := validK3sSUCJobForAdmission(t)
			mutate(job)
			if err := ValidateK3sSUCJob(plan, "approved-suc-plan-hash", "system-upgrade-controller", node, job, false, ""); err == nil {
				t.Fatal("unsafe privileged SUC Job mutation was accepted")
			}
		})
	}
}

func TestValidateK3sSUCJobReportsOnlyMismatchedLabelKeys(t *testing.T) {
	plan, node, job := validK3sSUCJobForAdmission(t)
	job.Labels["attacker.invalid/launch"] = "synthetic-sensitive-value"
	err := ValidateK3sSUCJob(plan, "approved-suc-plan-hash", "system-upgrade-controller", node, job, false, "")
	if err == nil || !strings.Contains(err.Error(), "attacker.invalid/launch") {
		t.Fatalf("expected actionable label-key diagnostic, got %v", err)
	}
	if strings.Contains(err.Error(), "synthetic-sensitive-value") {
		t.Fatalf("diagnostic disclosed a user-controlled label value: %v", err)
	}
}

func TestValidateK3sSUCJobRequiresLiveOperationReservation(t *testing.T) {
	plan, node, job := validK3sSUCJobForAdmission(t)
	node.Labels[K3sUpgradeOperationLabel] = "different-operation"
	if err := ValidateK3sSUCJob(plan, "approved-suc-plan-hash", "system-upgrade-controller", node, job, false, ""); err == nil {
		t.Fatal("SUC Job was accepted after the live target reservation changed")
	}
}

func TestPinnedSUCv0202GeneratedJobMatchesK3sAdmissionProfile(t *testing.T) {
	// This fixture uses the v0.20.2 Job shape at upstream source
	// 96eced818739186f46a0ce1e343fe0aed6d499c7 with the narrow Kordex version
	// label compatibility patch and SYSTEM_UPGRADE_JOB_BACKOFF_LIMIT=0. It
	// guards the native resource shape without adding SUC as an API dependency.
	data, err := os.ReadFile("testdata/suc-v0.20.2-k3s-upgrade-job.json")
	if err != nil {
		t.Fatal(err)
	}
	var job batchv1.Job
	if err := json.Unmarshal(data, &job); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	rancherManaged := false
	expected, err := BuildK3sSUCPlan(K3sSUCPlanRequest{
		OperationID: "123e4567-e89b-42d3-a456-426614174000", ClusterUID: "123e4567-e89b-42d3-a456-426614174001",
		Namespace: "system-upgrade", NodeName: "worker-1", NodeUID: "123e4567-e89b-42d3-a456-426614174002",
		Transition:           K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.7+k3s1"}},
		UpstreamUpgradeImage: "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + digest,
		UpgradeImage:         "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + digest,
		SUCControllerName:    "system-upgrade-controller", SUCControllerUID: "123e4567-e89b-42d3-a456-426614174003",
		SUCControllerImageDigest: "sha256:" + digest, RancherManaged: &rancherManaged,
	})
	if err != nil {
		t.Fatal(err)
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		Name: "worker-1", UID: types.UID("123e4567-e89b-42d3-a456-426614174002"),
		Labels: map[string]string{corev1.LabelHostname: "worker-1-host", K3sUpgradeOperationLabel: "123e4567-e89b-42d3-a456-426614174000"},
	}}
	if err := ValidateK3sSUCJob(expected, strings.Repeat("a", 48), "system-upgrade-controller", node, &job, false, ""); err != nil {
		t.Fatalf("pinned SUC Job fixture rejected: %v", err)
	}
}

func TestValidateK3sSUCPodIsBoundToAdmittedJob(t *testing.T) {
	plan, node, job := validK3sSUCJobForAdmission(t)
	jobUID := types.UID("job-uid")
	job.UID = jobUID
	controller := true
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "apply-pod", Namespace: job.Namespace,
		Labels: job.Spec.Template.Labels, Annotations: job.Spec.Template.Annotations,
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", UID: jobUID, Controller: &controller}},
	}, Spec: *job.Spec.Template.Spec.DeepCopy()}
	if err := ValidateK3sSUCPod(job, pod); err != nil {
		t.Fatalf("matching SUC Pod rejected: %v", err)
	}
	mutated := pod.DeepCopy()
	mutated.Spec.Containers = append(mutated.Spec.Containers, corev1.Container{Name: "sidecar", Image: "attacker"})
	if err := ValidateK3sSUCPod(job, mutated); err == nil {
		t.Fatal("Pod with additional executable container was accepted")
	}
	replaced := pod.DeepCopy()
	replaced.OwnerReferences[0].UID = types.UID("different-job")
	if err := ValidateK3sSUCPod(job, replaced); err == nil {
		t.Fatal("Pod owned by a different Job was accepted")
	}
	if node.Name != "worker-1" || plan.Metadata.Name == "" {
		t.Fatal("fixture identity is invalid")
	}
}

func TestValidateK3sSUCServiceAccountDisablesAPIIdentity(t *testing.T) {
	disabled := false
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "system-upgrade", Name: K3sExecutionServiceAccount}, AutomountServiceAccountToken: &disabled}
	if err := ValidateK3sSUCServiceAccount(sa, sa.Namespace, sa.Name); err != nil {
		t.Fatalf("tokenless SUC runner ServiceAccount rejected: %v", err)
	}
	mutations := map[string]func(*corev1.ServiceAccount){
		"missing explicit token policy": func(sa *corev1.ServiceAccount) { sa.AutomountServiceAccountToken = nil },
		"token automount enabled":       func(sa *corev1.ServiceAccount) { enabled := true; sa.AutomountServiceAccountToken = &enabled },
		"implicit image credentials":    func(sa *corev1.ServiceAccount) { sa.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "secret"}} },
		"replaced namespace":            func(sa *corev1.ServiceAccount) { sa.Namespace = "other" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := sa.DeepCopy()
			mutate(candidate)
			if err := ValidateK3sSUCServiceAccount(candidate, "system-upgrade", K3sExecutionServiceAccount); err == nil {
				t.Fatal("unsafe SUC execution ServiceAccount was accepted")
			}
		})
	}
}
