package lifecycle

import (
	"encoding/json"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

func validObservedK3sOperation(t *testing.T) K3sSUCObservedOperation {
	t.Helper()
	notRancherManaged := false
	plan, err := BuildK3sSUCPlan(K3sSUCPlanRequest{
		OperationID: "8e831f24-4567-46c8-8995-1e8b17ed473e",
		ClusterUID:  "107a6fe2-9a93-4c1b-9b68-f21e6a807d10", Namespace: "system-upgrade",
		NodeName: "worker-1", NodeUID: "c0e51398-4d7f-4e3e-8fcf-a3847eb5c2cb",
		Transition:           K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.7+k3s1"}},
		UpstreamUpgradeImage: "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64),
		UpgradeImage:         "registry.internal:5000/approved/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64),
		SUCControllerName:    "system-upgrade-controller", SUCControllerUID: "51e36c72-061d-4f75-8191-1a12bcbd5d51",
		SUCControllerImageDigest: "sha256:" + strings.Repeat("b", 64), RancherManaged: &notRancherManaged,
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatal(err)
	}
	metadata := raw["metadata"].(map[string]any)
	metadata["uid"] = "c0ffee00-0000-4000-8000-000000000001"
	raw["status"] = map[string]any{
		"latestVersion": "v1.36.7+k3s1", "latestHash": "approved-suc-plan-hash",
		"conditions": []any{map[string]any{"type": "Complete", "status": "True"}},
	}
	annotations := plan.Metadata.Annotations
	return K3sSUCObservedOperation{
		ExpectedPlan: plan, Plan: raw, ExpectedPlanUID: "c0ffee00-0000-4000-8000-000000000001",
		TargetNodeName: "worker-1", TargetNodeUID: "c0e51398-4d7f-4e3e-8fcf-a3847eb5c2cb",
		TargetNodeReady: true, TargetK3sVersion: "v1.36.7+k3s1", TargetPlanHash: "approved-suc-plan-hash",
		ExpectedJobUID: "c0ffee00-0000-4000-8000-000000000002", JobUID: "c0ffee00-0000-4000-8000-000000000002",
		JobSucceeded: true, JobOperationID: annotations["kordex.io/operation-id"],
		JobPlanName: plan.Metadata.Name, JobNodeName: "worker-1", JobVersion: SUCVersionLabelValue("v1.36.7+k3s1"),
		JobController: "system-upgrade-controller", JobClusterUID: annotations["kordex.io/cluster-uid"],
		JobTargetNodeUID: annotations["kordex.io/target-node-uid"], JobControllerUID: annotations["kordex.io/suc-controller-uid"],
		JobControllerImageDigest: annotations["kordex.io/suc-controller-image-digest"],
		JobUpgradeImage:          annotations["kordex.io/upgrade-image"], JobUpstreamUpgradeImage: annotations["kordex.io/upstream-upgrade-image"],
	}
}

func TestEvaluateK3sSUCObservedOperationRequiresJobPlanAndLiveNodeProof(t *testing.T) {
	operation := validObservedK3sOperation(t)
	outcome, err := EvaluateK3sSUCObservedOperation(operation)
	if err != nil || outcome != K3sSUCOutcomeSucceeded {
		t.Fatalf("fully verified K3s operation rejected: outcome=%q err=%v", outcome, err)
	}

	tests := map[string]func(*K3sSUCObservedOperation){
		"SUC Plan complete is not Job proof": func(o *K3sSUCObservedOperation) { o.JobSucceeded = false },
		"Job success is not Plan proof": func(o *K3sSUCObservedOperation) {
			status := o.Plan["status"].(map[string]any)
			status["conditions"] = []any{map[string]any{"type": "Complete", "status": "False"}}
		},
		"Plan completion is not live version proof":   func(o *K3sSUCObservedOperation) { o.TargetK3sVersion = "v1.36.6+k3s1" },
		"Plan completion is not node readiness proof": func(o *K3sSUCObservedOperation) { o.TargetNodeReady = false },
		"Plan completion is not target hash proof":    func(o *K3sSUCObservedOperation) { o.TargetPlanHash = "different-hash" },
		"Job failure remains failure":                 func(o *K3sSUCObservedOperation) { o.JobFailed = true },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			candidate := validObservedK3sOperation(t)
			mutate(&candidate)
			got, err := EvaluateK3sSUCObservedOperation(candidate)
			if err != nil {
				t.Fatal(err)
			}
			want := K3sSUCOutcomeRunning
			if name == "Job failure remains failure" {
				want = K3sSUCOutcomeFailed
			}
			if got != want {
				t.Fatalf("outcome=%q, want %q", got, want)
			}
		})
	}
}

func TestObserveK3sSUCObjectsReadsLivePlanJobAndNode(t *testing.T) {
	operation := validObservedK3sOperation(t)
	plan := &unstructured.Unstructured{Object: operation.Plan}
	planMeta := plan.Object["metadata"].(map[string]any)
	planAnnotations := planMeta["annotations"].(map[string]any)
	planStatus := plan.Object["status"].(map[string]any)
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			UID: types.UID(operation.JobUID),
			Labels: map[string]string{
				SUCJobPlanLabel: operation.JobPlanName, SUCJobNodeLabel: operation.JobNodeName,
				SUCJobVersionLabel: operation.JobVersion, SUCJobControllerLabel: operation.JobController,
			},
			Annotations: map[string]string{},
		},
		Status: batchv1.JobStatus{Conditions: []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}}},
	}
	for key, value := range planAnnotations {
		if strings.Contains(key, "cattle.io/") || strings.Contains(key, "kubectl.kubernetes.io/") {
			continue
		}
		job.Annotations[key] = value.(string)
	}
	latestHash := planStatus["latestHash"].(string)
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: operation.TargetNodeName, UID: types.UID(operation.TargetNodeUID),
			Labels: map[string]string{SUCPlanLabelPrefix + operation.JobPlanName: latestHash},
		},
		Status: corev1.NodeStatus{
			NodeInfo:   corev1.NodeSystemInfo{KubeletVersion: operation.TargetK3sVersion},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	outcome, err := ObserveK3sSUCObjects(operation.ExpectedPlan, operation.ExpectedPlanUID, operation.ExpectedJobUID, plan, job, node)
	if err != nil || outcome != K3sSUCOutcomeSucceeded {
		t.Fatalf("live API object observations did not verify success: outcome=%q err=%v", outcome, err)
	}

	job.Labels[SUCJobNodeLabel] = "replacement-node"
	if outcome, err = ObserveK3sSUCObjects(operation.ExpectedPlan, operation.ExpectedPlanUID, operation.ExpectedJobUID, plan, job, node); err == nil || outcome == K3sSUCOutcomeSucceeded {
		t.Fatalf("Job for a different node was accepted: outcome=%q err=%v", outcome, err)
	}
}

func TestEvaluateK3sSUCObservedOperationRejectsChangedIdentitiesOrPlan(t *testing.T) {
	tests := map[string]func(*K3sSUCObservedOperation){
		"wrong Plan apiVersion":          func(o *K3sSUCObservedOperation) { o.Plan["apiVersion"] = "upgrade.cattle.io/v2" },
		"missing expected Plan contract": func(o *K3sSUCObservedOperation) { o.ExpectedPlan = K3sSUCPlan{} },
		"Plan UID was not checkpointed":  func(o *K3sSUCObservedOperation) { o.ExpectedPlanUID = "" },
		"Plan UID changed": func(o *K3sSUCObservedOperation) {
			o.Plan["metadata"].(map[string]any)["uid"] = "c0ffee00-0000-4000-8000-000000000003"
		},
		"target node recreated":         func(o *K3sSUCObservedOperation) { o.TargetNodeUID = "different-node-uid" },
		"Job UID was not checkpointed":  func(o *K3sSUCObservedOperation) { o.ExpectedJobUID = "" },
		"Job UID changed":               func(o *K3sSUCObservedOperation) { o.JobUID = "c0ffee00-0000-4000-8000-000000000003" },
		"Job changed operation":         func(o *K3sSUCObservedOperation) { o.JobOperationID = "other-operation" },
		"Job changed controller digest": func(o *K3sSUCObservedOperation) { o.JobControllerImageDigest = "sha256:" + strings.Repeat("c", 64) },
		"Plan spec changed":             func(o *K3sSUCObservedOperation) { o.Plan["spec"].(map[string]any)["version"] = "v1.36.8+k3s1" },
		"Plan annotations changed": func(o *K3sSUCObservedOperation) {
			o.Plan["metadata"].(map[string]any)["annotations"].(map[string]any)[KordexOperationAnnotation] = "other-operation"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			candidate := validObservedK3sOperation(t)
			mutate(&candidate)
			if outcome, err := EvaluateK3sSUCObservedOperation(candidate); err == nil || outcome == K3sSUCOutcomeSucceeded {
				t.Fatalf("changed identity/spec was accepted: outcome=%q err=%v", outcome, err)
			}
		})
	}
}
