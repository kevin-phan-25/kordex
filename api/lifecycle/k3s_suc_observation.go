package lifecycle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	SUCPlanLabelPrefix        = "plan.upgrade.cattle.io/"
	SUCJobPlanLabel           = "upgrade.cattle.io/plan"
	SUCJobNodeLabel           = "upgrade.cattle.io/node"
	SUCJobVersionLabel        = "upgrade.cattle.io/version"
	SUCJobControllerLabel     = "upgrade.cattle.io/controller"
	KordexOperationAnnotation = "kordex.io/operation-id"
)

type K3sSUCObservedOutcome string

const (
	K3sSUCOutcomeRunning   K3sSUCObservedOutcome = "Running"
	K3sSUCOutcomeFailed    K3sSUCObservedOutcome = "Failed"
	K3sSUCOutcomeSucceeded K3sSUCObservedOutcome = "Succeeded"
)

// K3sSUCObservedOperation is assembled from live objects. It is deliberately
// more demanding than SUC's Plan condition or Job condition: a Job may succeed
// without the plan being complete, and a plan may be complete without proving
// that the authorized node identity is the one now running the target binary.
type K3sSUCObservedOperation struct {
	ExpectedPlan             K3sSUCPlan
	Plan                     map[string]any
	ExpectedPlanUID          string
	TargetNodeName           string
	TargetNodeUID            string
	TargetNodeReady          bool
	TargetK3sVersion         string
	TargetPlanHash           string
	ExpectedJobUID           string
	JobUID                   string
	JobSucceeded             bool
	JobFailed                bool
	JobOperationID           string
	JobPlanName              string
	JobNodeName              string
	JobVersion               string
	JobController            string
	JobClusterUID            string
	JobTargetNodeUID         string
	JobControllerUID         string
	JobControllerImageDigest string
	JobUpgradeImage          string
	JobUpstreamUpgradeImage  string
}

// EvaluateK3sSUCObservedOperation reports success only after verifying the
// operation-owned Plan and Job identities, SUC completion and the live Node's
// version/readiness. It never interprets missing or contradictory observations
// as success. The caller must persist the first observed Plan and Job UIDs in
// the operation checkpoint and pass them back on every reconciliation.
func EvaluateK3sSUCObservedOperation(o K3sSUCObservedOperation) (K3sSUCObservedOutcome, error) {
	if getString(o.Plan, "apiVersion") != "upgrade.cattle.io/v1" || getString(o.Plan, "kind") != "Plan" {
		return "", errors.New("observed resource is not an upgrade.cattle.io/v1 Plan")
	}
	planMeta, ok := o.Plan["metadata"].(map[string]any)
	if !ok {
		return "", errors.New("SUC Plan metadata is missing")
	}
	planSpec, ok := o.Plan["spec"].(map[string]any)
	if !ok {
		return "", errors.New("SUC Plan spec is missing")
	}
	expectedMetadata, err := objectMetadataAndSpec(o.ExpectedPlan)
	if err != nil {
		return "", fmt.Errorf("encode expected SUC Plan: %w", err)
	}
	expectedAnnotations, ok := expectedMetadata.Metadata["annotations"].(map[string]any)
	if !ok || len(expectedAnnotations) == 0 {
		return "", errors.New("expected SUC Plan has no operation-binding annotations")
	}
	if getString(planMeta, "name") != getString(expectedMetadata.Metadata, "name") || getString(planMeta, "namespace") != getString(expectedMetadata.Metadata, "namespace") {
		return "", errors.New("SUC Plan name or namespace changed")
	}
	planUID := getString(planMeta, "uid")
	if o.ExpectedPlanUID == "" || planUID == "" || planUID != o.ExpectedPlanUID {
		return "", errors.New("SUC Plan UID is missing or changed")
	}
	if !equalJSONMaps(planMeta["labels"], expectedMetadata.Metadata["labels"]) || !equalJSONMaps(planMeta["annotations"], expectedMetadata.Metadata["annotations"]) {
		return "", errors.New("SUC Plan operation labels or authorization annotations changed")
	}
	if !equalJSONMaps(planSpec, expectedMetadata.Spec) {
		return "", errors.New("SUC Plan spec differs from the signed operation")
	}
	if o.TargetNodeName == "" || o.TargetNodeUID == "" || o.TargetK3sVersion == "" {
		return "", errors.New("live K3s target identity or version is missing")
	}
	if getString(expectedAnnotations, "kordex.io/target-node") != o.TargetNodeName ||
		getString(expectedAnnotations, "kordex.io/target-node-uid") != strings.ToLower(o.TargetNodeUID) {
		return "", errors.New("live K3s node identity differs from the signed Plan target")
	}

	if o.ExpectedJobUID == "" || o.JobUID == "" || o.JobUID != o.ExpectedJobUID {
		return "", errors.New("SUC Job UID is missing or changed")
	}
	if o.JobOperationID != getString(expectedAnnotations, "kordex.io/operation-id") ||
		o.JobPlanName != getString(expectedMetadata.Metadata, "name") || o.JobNodeName != o.TargetNodeName ||
		o.JobVersion != SUCVersionLabelValue(getString(expectedMetadata.Spec, "version")) ||
		o.JobController != getString(expectedAnnotations, "kordex.io/suc-controller-name") ||
		o.JobClusterUID != getString(expectedAnnotations, "kordex.io/cluster-uid") ||
		o.JobTargetNodeUID != getString(expectedAnnotations, "kordex.io/target-node-uid") ||
		o.JobControllerUID != getString(expectedAnnotations, "kordex.io/suc-controller-uid") ||
		o.JobControllerImageDigest != getString(expectedAnnotations, "kordex.io/suc-controller-image-digest") ||
		o.JobUpgradeImage != getString(expectedAnnotations, "kordex.io/upgrade-image") ||
		o.JobUpstreamUpgradeImage != getString(expectedAnnotations, "kordex.io/upstream-upgrade-image") {
		return "", errors.New("SUC Job labels or annotations do not match the operation-bound Plan")
	}
	if o.JobFailed {
		return K3sSUCOutcomeFailed, nil
	}
	if !o.JobSucceeded {
		return K3sSUCOutcomeRunning, nil
	}

	status, ok := o.Plan["status"].(map[string]any)
	if !ok {
		return K3sSUCOutcomeRunning, nil
	}
	if getString(status, "latestVersion") != getString(expectedMetadata.Spec, "version") || getString(status, "latestHash") == "" {
		return K3sSUCOutcomeRunning, nil
	}
	complete, found := sucCondition(status["conditions"], "Complete")
	if !found || complete != "True" {
		return K3sSUCOutcomeRunning, nil
	}
	expectedHash := getString(status, "latestHash")
	if o.TargetPlanHash != expectedHash || o.TargetK3sVersion != getString(expectedMetadata.Spec, "version") || !o.TargetNodeReady {
		return K3sSUCOutcomeRunning, nil
	}
	return K3sSUCOutcomeSucceeded, nil
}

type k3sExpectedPlan struct {
	Metadata map[string]any `json:"metadata"`
	Spec     map[string]any `json:"spec"`
}

// ObserveK3sSUCObjects extracts evidence from live Kubernetes API objects and
// applies the strict result checks. Callers should pass objects fetched through
// the API reader, not informer objects that may lag across a reboot boundary.
func ObserveK3sSUCObjects(expected K3sSUCPlan, expectedPlanUID, expectedJobUID string, plan *unstructured.Unstructured, job *batchv1.Job, node *corev1.Node) (K3sSUCObservedOutcome, error) {
	if plan == nil || job == nil || node == nil {
		return "", errors.New("live SUC Plan, Job, and target Node observations are required")
	}
	planName := expected.Metadata.Name
	jobSucceeded, jobFailed := false, false
	for _, condition := range job.Status.Conditions {
		if condition.Type == batchv1.JobComplete && condition.Status == corev1.ConditionTrue {
			jobSucceeded = true
		}
		if condition.Type == batchv1.JobFailed && condition.Status == corev1.ConditionTrue {
			jobFailed = true
		}
	}
	ready := false
	for _, condition := range node.Status.Conditions {
		if condition.Type == corev1.NodeReady && condition.Status == corev1.ConditionTrue {
			ready = true
		}
	}
	return EvaluateK3sSUCObservedOperation(K3sSUCObservedOperation{
		ExpectedPlan: expected, Plan: plan.Object, ExpectedPlanUID: expectedPlanUID,
		TargetNodeName: node.Name, TargetNodeUID: string(node.UID), TargetNodeReady: ready,
		TargetK3sVersion: node.Status.NodeInfo.KubeletVersion,
		TargetPlanHash:   node.Labels[SUCPlanLabelPrefix+planName],
		ExpectedJobUID:   expectedJobUID, JobUID: string(job.UID), JobSucceeded: jobSucceeded, JobFailed: jobFailed,
		JobOperationID: job.Annotations[KordexOperationAnnotation],
		JobPlanName:    job.Labels[SUCJobPlanLabel], JobNodeName: job.Labels[SUCJobNodeLabel],
		JobVersion: job.Labels[SUCJobVersionLabel], JobController: job.Labels[SUCJobControllerLabel],
		JobClusterUID:            job.Annotations["kordex.io/cluster-uid"],
		JobTargetNodeUID:         job.Annotations["kordex.io/target-node-uid"],
		JobControllerUID:         job.Annotations["kordex.io/suc-controller-uid"],
		JobControllerImageDigest: job.Annotations["kordex.io/suc-controller-image-digest"],
		JobUpgradeImage:          job.Annotations["kordex.io/upgrade-image"],
		JobUpstreamUpgradeImage:  job.Annotations["kordex.io/upstream-upgrade-image"],
	})
}

func objectMetadataAndSpec(plan K3sSUCPlan) (k3sExpectedPlan, error) {
	data, err := json.Marshal(plan)
	if err != nil {
		return k3sExpectedPlan{}, err
	}
	var expected k3sExpectedPlan
	if err = json.Unmarshal(data, &expected); err != nil {
		return k3sExpectedPlan{}, err
	}
	return expected, nil
}

func getString(value map[string]any, key string) string {
	result, _ := value[key].(string)
	return result
}

func equalJSONMaps(left, right any) bool {
	leftBytes, leftErr := json.Marshal(left)
	rightBytes, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBytes, rightBytes)
}

func sucCondition(raw any, wantType string) (string, bool) {
	conditions, ok := raw.([]any)
	if !ok {
		return "", false
	}
	for _, rawCondition := range conditions {
		condition, ok := rawCondition.(map[string]any)
		if ok && getString(condition, "type") == wantType {
			status := getString(condition, "status")
			return status, status == "True" || status == "False" || status == "Unknown"
		}
	}
	return "", false
}
