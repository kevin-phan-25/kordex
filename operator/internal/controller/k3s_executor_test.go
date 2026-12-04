package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"kordex.local/api/lifecycle"
	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
	"kordex.local/operator/internal/execution"
)

func TestK3sNativeJobObservationAndRecoveryAcrossReconcilerRestart(t *testing.T) {
	t.Run("failed native job remains fenced and never reports success", func(t *testing.T) {
		f, permit, policy, node := k3sObservedFixture(t, false, true)
		m := f.get()
		if err := f.r.observeK3s(f.ctx, &m, permit, &policy, &node, true); err != nil {
			t.Fatal(err)
		}
		m = f.get()
		if m.Status.K3sUpgradeCheckpoint.Phase != protocol.K3sCheckpointRecoveryRequired || m.Status.Outcome == "Succeeded" {
			t.Fatalf("failed native SUC Job produced success or lost its recovery state: phase=%s outcome=%q", m.Status.K3sUpgradeCheckpoint.Phase, m.Status.Outcome)
		}
		var live corev1.Node
		if err := f.client.Get(f.ctx, types.NamespacedName{Name: permit.NodeName}, &live); err != nil {
			t.Fatal(err)
		}
		if !live.Spec.Unschedulable || live.Annotations[execution.OwnerAnnotation] != string(m.UID) || live.Labels[lifecycle.K3sUpgradeOperationLabel] != permit.OperationID {
			t.Fatalf("failed native Job released K3s maintenance fencing: %+v", live.ObjectMeta)
		}
	})

	t.Run("success requires native completion live target version health and workload recovery", func(t *testing.T) {
		f, permit, policy, node := k3sObservedFixture(t, true, false)
		m := f.get()
		restarted := *f.r
		// A fresh reconciler instance reads the same durable NodeMaintenance,
		// Plan, and Job identities and completes observation without resubmitting.
		for range 4 {
			if err := restarted.observeK3s(f.ctx, &m, permit, &policy, &node, true); err != nil {
				t.Fatal(err)
			}
			m = f.get()
			if m.Status.K3sUpgradeCheckpoint.Phase == protocol.K3sCheckpointCompleted {
				break
			}
		}
		if m.Status.K3sUpgradeCheckpoint.Phase != protocol.K3sCheckpointCompleted || m.Status.Outcome != "Succeeded" || m.Status.Phase != "Succeeded" {
			t.Fatalf("verified SUC operation did not reach completed state: phase=%s checkpoint=%+v outcome=%q", m.Status.Phase, m.Status.K3sUpgradeCheckpoint, m.Status.Outcome)
		}
		if _, err := f.r.K3sDynamic.Resource(k3sSUCPlans).Namespace(policy.Spec.K3sUpgrade.SUCNamespace).Get(f.ctx, m.Status.K3sUpgradeCheckpoint.PlanName, metav1.GetOptions{}); err == nil {
			t.Fatal("completed operation left its Kordex-owned temporary SUC Plan")
		}
		var live corev1.Node
		if err := f.client.Get(f.ctx, types.NamespacedName{Name: permit.NodeName}, &live); err != nil {
			t.Fatal(err)
		}
		if live.Spec.Unschedulable || live.Annotations[execution.OwnerAnnotation] != "" || live.Labels[lifecycle.K3sUpgradeOperationLabel] != "" {
			t.Fatalf("successful verified recovery did not release the owned node fence: %+v", live.ObjectMeta)
		}
	})

	t.Run("missing native job after execution intent becomes recovery required", func(t *testing.T) {
		f, permit, policy, node := k3sObservedFixture(t, false, false)
		jobs := &batchv1.JobList{}
		if err := f.client.List(f.ctx, jobs); err != nil {
			t.Fatal(err)
		}
		for i := range jobs.Items {
			if err := f.client.Delete(f.ctx, &jobs.Items[i]); err != nil {
				t.Fatal(err)
			}
		}
		m := f.get()
		restarted := *f.r
		if err := restarted.observeK3s(f.ctx, &m, permit, &policy, &node, true); err != nil {
			t.Fatal(err)
		}
		m = f.get()
		if m.Status.K3sUpgradeCheckpoint.Phase != protocol.K3sCheckpointRecoveryRequired || m.Status.Outcome == "Succeeded" {
			t.Fatalf("missing Job after mutation intent was not fenced for recovery: %+v", m.Status)
		}
	})
}

func k3sObservedFixture(t *testing.T, successful, failed bool) (*fixture, protocol.MaintenancePermit, operations.MaintenancePolicy, corev1.Node) {
	t.Helper()
	f := newFixture(t, protocol.UpgradeK3s)
	planGVR := k3sSUCPlans
	jobGVR := schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
	dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{planGVR: "PlanList", jobGVR: "JobList"})
	f.r.K3sDynamic = dynamicClient
	var m operations.NodeMaintenance
	if err := f.client.Get(f.ctx, f.name, &m); err != nil {
		t.Fatal(err)
	}
	permit, err := protocol.DecodeMaintenance(m.Spec.Command(), f.r.Keys)
	if err != nil {
		t.Fatal(err)
	}
	var policy operations.MaintenancePolicy
	if err := f.client.Get(f.ctx, types.NamespacedName{Namespace: testNamespace, Name: permit.Policy.Name}, &policy); err != nil {
		t.Fatal(err)
	}
	var node corev1.Node
	if err := f.client.Get(f.ctx, types.NamespacedName{Name: permit.NodeName}, &node); err != nil {
		t.Fatal(err)
	}
	node.Spec.Unschedulable = true
	if node.Annotations == nil {
		node.Annotations = map[string]string{}
	}
	node.Annotations[execution.OwnerAnnotation] = string(m.UID)
	node.Labels[lifecycle.K3sUpgradeOperationLabel] = permit.OperationID
	if err := f.client.Update(f.ctx, &node); err != nil {
		t.Fatal(err)
	}
	if successful {
		if err := f.client.Get(f.ctx, types.NamespacedName{Name: node.Name}, &node); err != nil {
			t.Fatal(err)
		}
		node.Status.NodeInfo.KubeletVersion = permit.K3sTransition.TargetVersion
		if err := f.client.Status().Update(f.ctx, &node); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := f.r.expectedK3sPlan(f.ctx, permit, *policy.Spec.K3sUpgrade, &node)
	if err != nil {
		t.Fatal(err)
	}
	const planHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	node.Labels[lifecycle.SUCPlanLabelPrefix+plan.Metadata.Name] = planHash
	if err := f.client.Update(f.ctx, &node); err != nil {
		t.Fatal(err)
	}
	planData, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&plan)
	if err != nil {
		t.Fatal(err)
	}
	livePlan := &unstructured.Unstructured{Object: planData}
	livePlan.SetUID("77777777-7777-4777-8777-777777777777")
	livePlan.SetResourceVersion("1")
	conditions := []any{map[string]any{"type": "Complete", "status": "False"}}
	if successful {
		conditions = []any{map[string]any{"type": "Complete", "status": "True"}}
	}
	if err := unstructured.SetNestedField(livePlan.Object, permit.K3sTransition.TargetVersion, "status", "latestVersion"); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(livePlan.Object, planHash, "status", "latestHash"); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedSlice(livePlan.Object, conditions, "status", "conditions"); err != nil {
		t.Fatal(err)
	}
	jobData, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "lifecycle", "testdata", "suc-v0.20.2-k3s-upgrade-job.json"))
	if err != nil {
		t.Fatal(err)
	}
	var job batchv1.Job
	if err := json.Unmarshal(jobData, &job); err != nil {
		t.Fatal(err)
	}
	job.Namespace = policy.Spec.K3sUpgrade.SUCNamespace
	job.UID = "88888888-8888-4888-8888-888888888888"
	job.Labels = map[string]string{
		"app.kubernetes.io/managed-by": "kordex", lifecycle.K3sUpgradeManagedLabel: "true",
		lifecycle.SUCJobControllerLabel: policy.Spec.K3sUpgrade.SUCControllerName,
		lifecycle.SUCJobPlanLabel:       plan.Metadata.Name, lifecycle.SUCJobNodeLabel: node.Name,
		lifecycle.SUCJobVersionLabel:                    lifecycle.SUCVersionLabelValue(permit.K3sTransition.TargetVersion),
		lifecycle.SUCLabelPlanHash + plan.Metadata.Name: planHash, "upgrade.cattle.io/exclusive": "true",
	}
	job.Annotations = make(map[string]string, len(plan.Metadata.Annotations)+1)
	for key, value := range plan.Metadata.Annotations {
		job.Annotations[key] = value
	}
	job.Annotations[lifecycle.SUCJobTTLAnnotation] = "900"
	job.Spec.Parallelism = int32Pointer(1)
	job.Spec.Template.Labels = map[string]string{}
	for key, value := range job.Labels {
		job.Spec.Template.Labels[key] = value
	}
	job.Spec.Template.Annotations = make(map[string]string, len(plan.Metadata.Annotations))
	for key, value := range plan.Metadata.Annotations {
		job.Spec.Template.Annotations[key] = value
	}
	job.Spec.Template.Spec.ServiceAccountName = lifecycle.K3sExecutionServiceAccount
	job.Spec.Template.Spec.Containers[0].Image = policy.Spec.K3sUpgrade.UpgradeImage
	for i := range job.Spec.Template.Spec.Containers[0].Env {
		switch job.Spec.Template.Spec.Containers[0].Env[i].Name {
		case "SYSTEM_UPGRADE_PLAN_NAME":
			job.Spec.Template.Spec.Containers[0].Env[i].Value = plan.Metadata.Name
		case "SYSTEM_UPGRADE_PLAN_LATEST_HASH":
			job.Spec.Template.Spec.Containers[0].Env[i].Value = planHash
		case "SYSTEM_UPGRADE_PLAN_LATEST_VERSION":
			job.Spec.Template.Spec.Containers[0].Env[i].Value = permit.K3sTransition.TargetVersion
		}
	}
	for i := range job.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms {
		for j := range job.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[i].MatchExpressions {
			expression := &job.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[i].MatchExpressions[j]
			if expression.Key == corev1.LabelHostname {
				expression.Values = []string{node.Name}
			}
		}
	}
	if successful {
		job.Status.Succeeded = 1
		job.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(f.now)}}
	} else if failed {
		job.Status.Failed = 1
		job.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(f.now)}}
	}
	if err := f.client.Create(f.ctx, &job); err != nil {
		t.Fatal(err)
	}
	if err := dynamicClient.Tracker().Create(planGVR, livePlan, policy.Spec.K3sUpgrade.SUCNamespace); err != nil {
		t.Fatal(err)
	}
	f.r.K3sDynamic = dynamicClient
	m.Status.OperationID = permit.OperationID
	m.Status.TargetNodeName, m.Status.TargetNodeUID = permit.NodeName, permit.NodeUID
	m.Status.Phase, m.Status.Reason = "Executing", "K3sNativeExecutionIntentPersisted"
	m.Status.OriginalUnschedulable = boolPointer(false)
	m.Status.RecoverySeconds = 10
	m.Status.K3sUpgradeCheckpoint = &protocol.K3sUpgradeCheckpoint{
		PlanDigest: permit.PlanDigest, NodeUID: permit.NodeUID, Phase: protocol.K3sCheckpointExecuting,
		Sequence: 7, UpdatedAt: metav1.NewTime(f.now), PlanName: plan.Metadata.Name,
		PlanUID: string(livePlan.GetUID()), JobName: job.Name, JobUID: string(job.UID),
		TargetVersion:    permit.K3sTransition.TargetVersion,
		ArtifactDigest:   strings.TrimPrefix(policy.Spec.K3sUpgrade.UpgradeImage[strings.LastIndex(policy.Spec.K3sUpgrade.UpgradeImage, "@")+1:], "sha256:"),
		SUCControllerUID: policy.Spec.K3sUpgrade.SUCControllerUID, MutationMayHaveStarted: true,
	}
	if err := f.client.Status().Update(f.ctx, &m); err != nil {
		t.Fatal(err)
	}
	return f, permit, policy, node
}

func int32Pointer(value int32) *int32 { return &value }
