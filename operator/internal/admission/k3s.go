package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"kordex.local/api/lifecycle"
	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
	"kordex.local/operator/internal/execution"
)

const (
	K3sOperationAnnotation            = "kordex.io/operation-id"
	K3sJobControllerUser              = "system:kube-controller-manager"
	K3sTTLAfterFinishedControllerUser = "system:serviceaccount:kube-system:ttl-after-finished-controller"
)

var sucPlanGVR = schema.GroupVersionResource{Group: "upgrade.cattle.io", Version: "v1", Resource: "plans"}

// K3sBoundary is the live API-server admission boundary for the dedicated SUC
// namespace. It deliberately consults uncached local state on every request.
// The execution capability remains unavailable unless a separately configured
// Kordex controller advances the durable checkpoint before unpausing a Job.
type K3sBoundary struct {
	Reader                              client.Reader
	Kube                                kubernetes.Interface
	Dynamic                             dynamic.Interface
	Keys                                map[string]ed25519.PublicKey
	ClusterID                           string
	OperationNamespace                  string
	SUCNamespace                        string
	OperatorServiceAccount              string
	JobControllerPrincipal              string
	TTLAfterFinishedControllerPrincipal string
	Now                                 func() time.Time
}

func (b *K3sBoundary) Handle(ctx context.Context, req admission.Request) admission.Response {
	// SUC's upstream controller updates a target Node after its native Job
	// completes, recording the Plan hash. It also receives broad Node update
	// permission from upstream RBAC. Fence that write here to the exact signed
	// operation and the one label SUC is expected to add.
	if req.Kind.Group == "" && req.Kind.Kind == "Node" {
		return b.handleSUCNode(ctx, req)
	}
	if req.Namespace != b.SUCNamespace || b.SUCNamespace == "" {
		return admission.Allowed("outside the dedicated K3s SUC namespace")
	}
	switch {
	case req.Kind.Group == "upgrade.cattle.io" && req.Kind.Version == "v1" && req.Kind.Kind == "Plan":
		return b.handlePlan(ctx, req)
	case req.Kind.Group == "batch" && req.Kind.Kind == "Job":
		return b.handleJob(ctx, req)
	case req.Kind.Group == "" && req.Kind.Kind == "Pod":
		return b.handlePod(ctx, req)
	default:
		return admission.Allowed("resource is outside the K3s execution boundary")
	}
}

func (b *K3sBoundary) handleSUCNode(ctx context.Context, req admission.Request) admission.Response {
	if b.SUCNamespace == "" || req.UserInfo.Username != "system:serviceaccount:"+b.SUCNamespace+":system-upgrade" {
		return admission.Allowed("Node request is outside the SUC service-account boundary")
	}
	if req.Operation != admissionv1.Update || req.SubResource != "" {
		return admission.Denied("SUC may only record the completed operation's Plan hash on its target Node")
	}
	var before, after corev1.Node
	if err := json.Unmarshal(req.OldObject.Raw, &before); err != nil {
		return admission.Denied("malformed previous Node")
	}
	if err := json.Unmarshal(req.Object.Raw, &after); err != nil {
		return admission.Denied("malformed updated Node")
	}
	operationID := before.Labels[lifecycle.K3sUpgradeOperationLabel]
	if operationID == "" || after.Labels[lifecycle.K3sUpgradeOperationLabel] != operationID || after.Name != before.Name || after.UID != before.UID {
		return admission.Denied("SUC Node update is not bound to the reserved Node identity")
	}
	state, err := b.loadOperation(ctx, operationID)
	if err != nil {
		return denyOrError(err)
	}
	checkpoint := state.checkpoint
	if state.permit.NodeName != before.Name || checkpoint.PlanName == "" || checkpoint.JobName == "" || checkpoint.JobUID == "" {
		return admission.Denied("SUC Node update has no matching durable operation checkpoint")
	}
	if checkpoint.Phase != protocol.K3sCheckpointExecuting && checkpoint.Phase != protocol.K3sCheckpointNodeReconnecting && checkpoint.Phase != protocol.K3sCheckpointVerifying && checkpoint.Phase != protocol.K3sCheckpointWorkloadRecovery && checkpoint.Phase != protocol.K3sCheckpointOutcomeUnknown && checkpoint.Phase != protocol.K3sCheckpointRecoveryRequired {
		return admission.Denied("SUC Node update is outside a checkpointed native execution")
	}
	state, planSpec, plan, latestHash, target, err := b.operationForPlan(ctx, b.SUCNamespace, checkpoint.PlanName, operationID)
	if err != nil {
		return denyOrError(err)
	}
	if target.Name != before.Name || target.UID != before.UID || before.Annotations[execution.OwnerAnnotation] != string(state.maintenance.UID) || !before.Spec.Unschedulable {
		return admission.Denied("SUC Node update target is not held by the operation's local safety fence")
	}
	latestVersion, found, err := unstructured.NestedString(plan.Object, "status", "latestVersion")
	if err != nil || !found || latestVersion != lifecycle.SUCStatusVersion(state.permit.K3sTransition.TargetVersion) {
		return admission.Denied("SUC Plan has not resolved the operation's exact target version")
	}
	job, err := b.Kube.BatchV1().Jobs(b.SUCNamespace).Get(ctx, checkpoint.JobName, metav1.GetOptions{})
	if err != nil {
		return denyOrError(fmt.Errorf("read completed SUC Job for Node update: %w", err))
	}
	if string(job.UID) != checkpoint.JobUID || job.Labels[lifecycle.SUCLabelPlan] != planSpec.Metadata.Name || job.Labels[lifecycle.SUCLabelNode] != before.Name || job.Annotations[K3sOperationAnnotation] != operationID {
		return admission.Denied("SUC Job identity differs from the durable operation checkpoint")
	}
	if err := lifecycle.ValidateK3sSUCJob(planSpec, latestHash, state.policy.Spec.K3sUpgrade.SUCControllerName, target, job, true, checkpoint.JobUID); err != nil {
		return admission.Denied("SUC Job no longer matches its authorized execution profile")
	}
	completed := false
	for _, condition := range job.Status.Conditions {
		if condition.Type == batchv1.JobComplete && condition.Status == corev1.ConditionTrue {
			completed = true
			break
		}
	}
	if job.Status.Succeeded < 1 || !completed {
		return admission.Denied("SUC may record a Plan hash only after its exact operation Job completes")
	}
	if err := b.verifyController(ctx, state.policy.Spec.K3sUpgrade); err != nil {
		return denyOrError(err)
	}
	planHashLabel := lifecycle.SUCPlanLabelPrefix + planSpec.Metadata.Name
	if value := after.Labels[planHashLabel]; value != latestHash {
		return admission.Denied("SUC Node update does not record the live Plan hash")
	}
	beforeCopy, afterCopy := before.DeepCopy(), after.DeepCopy()
	delete(beforeCopy.Labels, planHashLabel)
	delete(afterCopy.Labels, planHashLabel)
	if len(beforeCopy.Labels) == 0 {
		beforeCopy.Labels = nil
	}
	if len(afterCopy.Labels) == 0 {
		afterCopy.Labels = nil
	}
	beforeCopy.ResourceVersion, afterCopy.ResourceVersion = "", ""
	beforeCopy.ManagedFields, afterCopy.ManagedFields = nil, nil
	if !reflect.DeepEqual(beforeCopy, afterCopy) {
		return admission.Denied("SUC Node update may change only the authorized Plan-hash label")
	}
	return admission.Allowed("SUC recorded the completed operation's Plan hash on its fenced target Node")
}

func (b *K3sBoundary) handlePlan(ctx context.Context, req admission.Request) admission.Response {
	var raw map[string]any
	object := req.Object.Raw
	if req.Operation == admissionv1.Delete {
		object = req.OldObject.Raw
	}
	if err := json.Unmarshal(object, &raw); err != nil {
		return admission.Denied("malformed SUC Plan")
	}
	plan := &unstructured.Unstructured{Object: raw}
	controlled := k3sPlanControlled(plan)
	if req.Operation == admissionv1.Update {
		var oldPlan unstructured.Unstructured
		if err := json.Unmarshal(req.OldObject.Raw, &oldPlan.Object); err != nil {
			return admission.Denied("malformed old SUC Plan")
		}
		controlled = controlled || k3sPlanControlled(&oldPlan)
	}
	if !controlled {
		// This is a dedicated Kordex execution namespace. SUC Plans can create
		// privileged host-mutating Jobs, so a Plan that does not carry Kordex
		// ownership metadata is not safe to classify by its current node
		// selector: a later node or selector change could escape that check.
		// Unrelated SUC installations must use a separate namespace.
		return admission.Denied("every SUC Plan in the dedicated execution namespace must be bound to an authorized Kordex operation")
	}
	operationID := plan.GetAnnotations()[K3sOperationAnnotation]
	state, err := b.loadOperation(ctx, operationID)
	if err != nil {
		return denyOrError(err)
	}
	expected, err := b.expectedPlan(ctx, state)
	if err != nil {
		return denyOrError(err)
	}
	if err := comparePlanObject(plan, expected); err != nil {
		return admission.Denied(err.Error())
	}
	if req.Operation == admissionv1.Create {
		if !state.permit.Fresh(b.now()) {
			return admission.Denied("K3s Plan submission is outside the signed authorization window")
		}
		if req.UserInfo.Username != "system:serviceaccount:"+b.OperationNamespace+":"+b.OperatorServiceAccount {
			return admission.Denied("only the Kordex operator may submit an authorized SUC Plan")
		}
		// kube-apiserver allocates the object UID before admission, so UID being
		// present here is expected. ResourceVersion and status must remain empty.
		if plan.GetResourceVersion() != "" || plan.Object["status"] != nil || state.checkpoint.Phase != protocol.K3sCheckpointPlanSubmission || !state.checkpoint.MutationMayHaveStarted || state.checkpoint.PlanUID != "" {
			return admission.Denied("SUC Plan creation is outside the durable Kordex submission intent")
		}
		if state.checkpoint.UpdatedAt.Time.Before(state.permit.NotBefore) || !state.checkpoint.UpdatedAt.Time.Before(state.permit.ExpiresAt) {
			return admission.Denied("K3s Plan submission intent was not persisted within the signed authorization window")
		}
		if err := b.verifyController(ctx, state.policy.Spec.K3sUpgrade); err != nil {
			return denyOrError(err)
		}
		if err := b.verifyReservation(ctx, state); err != nil {
			return denyOrError(err)
		}
		return admission.Allowed("signed Kordex Plan matches the live operation and SUC controller")
	}
	if req.Operation == admissionv1.Delete {
		if req.UserInfo.Username != "system:serviceaccount:"+b.OperationNamespace+":"+b.OperatorServiceAccount || state.checkpoint.Phase != protocol.K3sCheckpointWorkloadRecovery || !state.checkpoint.WorkloadsRecovered || string(plan.GetUID()) != state.checkpoint.PlanUID {
			return admission.Denied("SUC Plan deletion requires the owning Kordex operator and verified workload recovery")
		}
		if err := comparePlanObject(plan, expected); err != nil {
			return admission.Denied(err.Error())
		}
		return admission.Allowed("Kordex is cleaning up the verified operation-owned SUC Plan")
	}
	if req.Operation == admissionv1.Update {
		if req.SubResource == "status" {
			var oldPlan unstructured.Unstructured
			if json.Unmarshal(req.OldObject.Raw, &oldPlan.Object) != nil || comparePlanObject(&oldPlan, expected) != nil || req.UserInfo.Username != b.sucControllerPrincipal(ctx, state) {
				return admission.Denied("only the pinned SUC controller may update status on the exact operation-bound Plan")
			}
			if err := comparePlanObject(plan, expected); err != nil {
				return admission.Denied(err.Error())
			}
			latestVersion, found, err := unstructured.NestedString(plan.Object, "status", "latestVersion")
			if err != nil || !found || latestVersion != lifecycle.SUCStatusVersion(state.permit.K3sTransition.TargetVersion) {
				return admission.Denied("SUC Plan status must report the exact normalized target version bound to the operation")
			}
			if err := b.verifyController(ctx, state.policy.Spec.K3sUpgrade); err != nil {
				return denyOrError(err)
			}
			return admission.Allowed("SUC status update preserves the immutable operation-bound Plan")
		}
		return admission.Denied("SUC Plan execution resources are immutable; SUC status updates use the status subresource")
	}
	return admission.Denied("unsupported SUC Plan admission operation")
}

func (b *K3sBoundary) sucControllerPrincipal(ctx context.Context, state *operationState) string {
	var deployment appsv1.Deployment
	if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: state.policy.Spec.K3sUpgrade.SUCNamespace, Name: state.policy.Spec.K3sUpgrade.SUCControllerName}, &deployment); err != nil {
		return ""
	}
	return "system:serviceaccount:" + deployment.Namespace + ":" + deployment.Spec.Template.Spec.ServiceAccountName
}

func (b *K3sBoundary) handleJob(ctx context.Context, req admission.Request) admission.Response {
	var job batchv1.Job
	jobRaw := req.Object.Raw
	if req.Operation == admissionv1.Delete {
		jobRaw = req.OldObject.Raw
	}
	if err := json.Unmarshal(jobRaw, &job); err != nil {
		return admission.Denied("malformed Job")
	}
	controlled, err := b.k3sJobControlled(ctx, &job)
	if req.Operation == admissionv1.Update {
		var oldJob batchv1.Job
		if err := json.Unmarshal(req.OldObject.Raw, &oldJob); err != nil {
			return admission.Denied("malformed old Job")
		}
		oldControlled, classifyErr := b.k3sJobControlled(ctx, &oldJob)
		if classifyErr != nil {
			return denyOrError(classifyErr)
		}
		controlled = controlled || oldControlled
	}
	if err != nil {
		return denyOrError(err)
	}
	if !controlled {
		return admission.Denied("every Job in the dedicated SUC namespace must be bound to a live Kordex operation")
	}
	state, expected, plan, latestHash, node, err := b.operationForPlan(ctx, job.Namespace, job.Labels[lifecycle.SUCLabelPlan], job.Annotations[K3sOperationAnnotation])
	if err != nil {
		return denyOrError(err)
	}
	allowStart := req.Operation == admissionv1.Update && job.Spec.Parallelism != nil && *job.Spec.Parallelism == 1
	checkpointUID := ""
	if allowStart {
		checkpointUID = state.checkpoint.JobUID
		var deployment appsv1.Deployment
		if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: state.policy.Spec.K3sUpgrade.SUCNamespace, Name: state.policy.Spec.K3sUpgrade.SUCControllerName}, &deployment); err != nil {
			return denyOrError(fmt.Errorf("read SUC controller identity for Job start: %w", err))
		}
		sucPrincipal := "system:serviceaccount:" + deployment.Namespace + ":" + deployment.Spec.Template.Spec.ServiceAccountName
		if state.checkpoint.Phase != protocol.K3sCheckpointExecuting || checkpointUID == "" || string(job.UID) != checkpointUID || req.UserInfo.Username != sucPrincipal || !state.permit.Fresh(b.now()) {
			return admission.Denied("SUC may start only the exact durably admitted Job after Kordex records execution intent")
		}
		applying, found, err := unstructured.NestedStringSlice(plan.Object, "status", "applying")
		if err != nil || !found {
			return admission.Denied("live SUC Plan does not record an applying target")
		}
		nodeTarget := node.Labels[corev1.LabelHostname]
		if nodeTarget == "" {
			nodeTarget = node.Name
		}
		if !slices.Contains(applying, nodeTarget) {
			return admission.Denied("SUC Plan has not selected the reserved node for native execution")
		}
		var previous batchv1.Job
		if err := json.Unmarshal(req.OldObject.Raw, &previous); err != nil || previous.Spec.Parallelism == nil || *previous.Spec.Parallelism != 0 {
			return admission.Denied("SUC Job start must be a single paused-to-running transition")
		}
		copy := *job.DeepCopy()
		copy.Spec.Parallelism = previous.Spec.Parallelism
		if !reflect.DeepEqual(copy.Spec, previous.Spec) || !reflect.DeepEqual(job.Labels, previous.Labels) || !reflect.DeepEqual(job.Annotations, previous.Annotations) {
			return admission.Denied("SUC Job start may change only parallelism from zero to one")
		}
	} else if req.Operation == admissionv1.Create {
		if !state.permit.Fresh(b.now()) {
			return admission.Denied("SUC Job creation is outside the signed authorization window")
		}
		if state.checkpoint.Phase != protocol.K3sCheckpointPlanSubmitted || state.checkpoint.PlanUID == "" || string(plan.GetUID()) != state.checkpoint.PlanUID || state.checkpoint.JobUID != "" {
			return admission.Denied("SUC Job creation requires the exact durably observed Plan and no previous Job")
		}
	} else if req.Operation == admissionv1.Update {
		var previous batchv1.Job
		if err := json.Unmarshal(req.OldObject.Raw, &previous); err != nil {
			return admission.Denied("malformed previous controlled SUC Job")
		}
		if string(job.UID) == "" || string(job.UID) != state.checkpoint.JobUID {
			return admission.Denied("SUC Job update is not bound to the durable Job identity")
		}
		controller := b.sucControllerPrincipal(ctx, state)
		operator := "system:serviceaccount:" + b.OperationNamespace + ":" + b.OperatorServiceAccount
		if req.UserInfo.Username == operator && job.Spec.Suspend != nil && *job.Spec.Suspend && (state.checkpoint.Phase == protocol.K3sCheckpointOutcomeUnknown || state.checkpoint.Phase == protocol.K3sCheckpointRecoveryRequired || state.checkpoint.Phase == protocol.K3sCheckpointManualIntervention) {
			// A still-running native Job may be suspended after its normal signed
			// start window closes, but only by the local Operator after durable
			// uncertainty/recovery state is recorded. This is a containment action,
			// not permission to start or mutate the approved execution.
			previousSpec := previous.Spec.DeepCopy()
			requestedSpec := job.Spec.DeepCopy()
			previousSpec.Suspend, requestedSpec.Suspend = nil, nil
			if previous.Spec.Suspend != nil && *previous.Spec.Suspend || !reflect.DeepEqual(previousSpec, requestedSpec) || !reflect.DeepEqual(previous.Labels, job.Labels) || !reflect.DeepEqual(previous.Annotations, job.Annotations) {
				return admission.Denied("post-expiry containment may only suspend the exact operation Job")
			}
			if err := lifecycle.ValidateK3sSUCJob(expected, latestHash, state.policy.Spec.K3sUpgrade.SUCControllerName, node, &previous, previous.Spec.Parallelism != nil && *previous.Spec.Parallelism == 1, state.checkpoint.JobUID); err != nil {
				return admission.Denied("cannot suspend a Job outside its authorized execution profile")
			}
			if err := b.verifyReservation(ctx, state); err != nil {
				return denyOrError(err)
			}
			return admission.Allowed("local Operator suspended the exact operation Job during recovery containment")
		}
		if req.UserInfo.Username != controller {
			return admission.Denied("only the pinned SUC controller may update an operation-bound Job")
		}
		if !allowStart {
			if previous.Spec.Parallelism == nil || *previous.Spec.Parallelism != 0 || job.Spec.Parallelism == nil || *job.Spec.Parallelism != 0 || !reflect.DeepEqual(previous.Spec, job.Spec) || !reflect.DeepEqual(previous.Labels, job.Labels) || !reflect.DeepEqual(previous.Annotations, job.Annotations) {
				return admission.Denied("paused SUC Job updates may not change execution parameters")
			}
			if state.checkpoint.Phase != protocol.K3sCheckpointJobAdmitted && state.checkpoint.Phase != protocol.K3sCheckpointExecuting && state.checkpoint.Phase != protocol.K3sCheckpointOutcomeUnknown && state.checkpoint.Phase != protocol.K3sCheckpointRecoveryRequired {
				return admission.Denied("paused SUC Job update is outside its durable operation lifecycle")
			}
		}
	} else if req.Operation == admissionv1.Delete {
		operator := "system:serviceaccount:" + b.OperationNamespace + ":" + b.OperatorServiceAccount
		controller := b.sucControllerPrincipal(ctx, state)
		terminal := false
		for _, condition := range job.Status.Conditions {
			if condition.Status == corev1.ConditionTrue && (condition.Type == batchv1.JobComplete || condition.Type == batchv1.JobFailed) {
				terminal = true
				break
			}
		}
		recovered := state.checkpoint.WorkloadsRecovered && (state.checkpoint.Phase == protocol.K3sCheckpointWorkloadRecovery || state.checkpoint.Phase == protocol.K3sCheckpointCompleted)
		jobController := b.JobControllerPrincipal
		principalAllowed := isSUCJobCleanupPrincipalAllowed(req.UserInfo.Username, operator, controller, jobController, b.TTLAfterFinishedControllerPrincipal)
		if state.checkpoint.JobUID == "" || string(job.UID) != state.checkpoint.JobUID || !terminal || job.Status.Active != 0 {
			return admission.Denied("Job cleanup requires a terminal exact-UID operation Job and durable workload recovery")
		}
		if !recovered {
			if !operatorMayDeleteFencedK3sJob(req.UserInfo.Username, operator, state.checkpoint, &job, node, state.permit.OperationID, state.maintenance.UID) {
				return admission.Denied("Job cleanup before workload recovery is limited to the local Operator while the exact node remains fenced")
			}
		} else if !principalAllowed {
			return admission.Denied("Job cleanup after recovery requires the owning Operator or configured SUC cleanup controller")
		}
		if err := lifecycle.ValidateK3sSUCJob(expected, latestHash, state.policy.Spec.K3sUpgrade.SUCControllerName, node, &job, job.Spec.Parallelism != nil && *job.Spec.Parallelism == 1, state.checkpoint.JobUID); err != nil {
			return admission.Denied("cleanup target no longer matches the operation-bound Job")
		}
		return admission.Allowed("local Operator is cleaning up a verified operation Job")
	} else {
		return admission.Denied("unsupported SUC Job admission operation")
	}
	if req.Operation == admissionv1.Create && (job.Spec.Parallelism == nil || *job.Spec.Parallelism != 0 || job.Spec.BackoffLimit == nil || *job.Spec.BackoffLimit != 0) {
		return admission.Denied("SUC must create the native upgrade Job paused and with retries disabled")
	}
	if req.Operation == admissionv1.Create {
		var deployment appsv1.Deployment
		if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: state.policy.Spec.K3sUpgrade.SUCNamespace, Name: state.policy.Spec.K3sUpgrade.SUCControllerName}, &deployment); err != nil {
			return denyOrError(fmt.Errorf("read SUC controller identity for Job creator: %w", err))
		}
		controllerPrincipal := "system:serviceaccount:" + state.policy.Spec.K3sUpgrade.SUCNamespace + ":" + deployment.Spec.Template.Spec.ServiceAccountName
		if req.UserInfo.Username != controllerPrincipal {
			return admission.Denied("only the pinned SUC controller service account may create the paused native Job")
		}
	}
	if err := b.verifyReservation(ctx, state); err != nil {
		return denyOrError(err)
	}
	if err := lifecycle.ValidateK3sSUCJob(expected, latestHash, state.policy.Spec.K3sUpgrade.SUCControllerName, node, &job, allowStart, checkpointUID); err != nil {
		return admission.Denied(err.Error())
	}
	if err := b.verifyExecutionServiceAccount(ctx, state.policy.Spec.K3sUpgrade.SUCNamespace, expected.Spec.ServiceAccountName); err != nil {
		return denyOrError(err)
	}
	if err := b.verifyController(ctx, state.policy.Spec.K3sUpgrade); err != nil {
		return denyOrError(err)
	}
	return admission.Allowed("SUC Job matches the operation-bound execution profile")
}

func isSUCJobCleanupPrincipalAllowed(principal, operator, sucController, jobController, ttlAfterFinishedController string) bool {
	return principal == operator || principal == sucController ||
		(jobController != "" && principal == jobController) ||
		(ttlAfterFinishedController != "" && principal == ttlAfterFinishedController)
}

func operatorMayDeleteFencedK3sJob(principal, operator string, checkpoint protocol.K3sUpgradeCheckpoint, job *batchv1.Job, node *corev1.Node, operationID string, maintenanceUID types.UID) bool {
	if principal != operator || job == nil || node == nil || !checkpoint.MutationMayHaveStarted || checkpoint.JobUID == "" || string(job.UID) != checkpoint.JobUID || job.Status.Active != 0 ||
		(checkpoint.Phase != protocol.K3sCheckpointRecoveryRequired && checkpoint.Phase != protocol.K3sCheckpointManualIntervention) ||
		!node.Spec.Unschedulable || node.Annotations[execution.OwnerAnnotation] != string(maintenanceUID) || node.Labels[lifecycle.K3sUpgradeOperationLabel] != operationID {
		return false
	}
	for _, condition := range job.Status.Conditions {
		if condition.Status == corev1.ConditionTrue && (condition.Type == batchv1.JobComplete || condition.Type == batchv1.JobFailed) {
			return true
		}
	}
	return false
}

func (b *K3sBoundary) handlePod(ctx context.Context, req admission.Request) admission.Response {
	var pod corev1.Pod
	if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
		return admission.Denied("malformed Pod")
	}
	jobName, jobUID := controllingJob(pod.OwnerReferences)
	if jobName == "" || jobUID == "" {
		if pod.Labels[lifecycle.K3sUpgradeManagedLabel] == "true" || pod.Annotations[K3sOperationAnnotation] != "" || strings.HasPrefix(pod.Labels[lifecycle.SUCLabelPlan], "kordex-") {
			return admission.Denied("Kordex-controlled SUC Pod must be owned by a live admitted Job")
		}
		// The pinned SUC controller itself runs in the same namespace as its
		// generated upgrade Jobs and mounts read-only host CA directories. It is
		// not an upgrade workload, so admit only its exact ReplicaSet/Deployment
		// template after verifying the owner chain and its restricted execution
		// profile. All other host-mounted Pods remain inside the deny boundary.
		controller, err := b.isSUCControllerPod(ctx, &pod)
		if err != nil {
			return denyOrError(err)
		}
		if controller {
			return admission.Allowed("Pod matches the pinned SUC controller Deployment template")
		}
		return admission.Denied("every Pod in the dedicated SUC namespace must belong to the verified controller or a live Kordex Job")
	}
	var job batchv1.Job
	if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: pod.Namespace, Name: jobName}, &job); err != nil {
		return denyOrError(fmt.Errorf("read SUC parent Job: %w", err))
	}
	if string(job.UID) != jobUID {
		return admission.Denied("SUC Pod owner Job UID changed")
	}
	controlled, err := b.k3sJobControlled(ctx, &job)
	if err != nil {
		return denyOrError(err)
	}
	if !controlled {
		return admission.Denied("SUC execution Pod must belong to a live Kordex operation Job")
	}
	if b.JobControllerPrincipal == "" || req.UserInfo.Username != b.JobControllerPrincipal {
		return admission.Denied("only the configured Kubernetes Job controller identity may create an SUC execution Pod")
	}
	state, expected, plan, latestHash, node, err := b.operationForPlan(ctx, job.Namespace, job.Labels[lifecycle.SUCLabelPlan], job.Annotations[K3sOperationAnnotation])
	if err != nil {
		return denyOrError(err)
	}
	if state.checkpoint.JobUID != string(job.UID) || state.checkpoint.Phase != protocol.K3sCheckpointExecuting {
		return admission.Denied("SUC Pod cannot start before Kordex durably records execution intent for the exact Job UID")
	}
	if err := lifecycle.ValidateK3sSUCJob(expected, latestHash, state.policy.Spec.K3sUpgrade.SUCControllerName, node, &job, true, state.checkpoint.JobUID); err != nil {
		return admission.Denied(err.Error())
	}
	if err := lifecycle.ValidateK3sSUCPod(&job, &pod); err != nil {
		return admission.Denied(err.Error())
	}
	if err := b.verifyController(ctx, state.policy.Spec.K3sUpgrade); err != nil {
		return denyOrError(err)
	}
	_ = plan // operationForPlan already verifies the live Plan and its UID.
	return admission.Allowed("privileged SUC Pod matches its admitted operation Job")
}

func (b *K3sBoundary) isSUCControllerPod(ctx context.Context, pod *corev1.Pod) (bool, error) {
	if pod == nil || pod.Namespace != b.SUCNamespace || pod.Labels["app.kubernetes.io/name"] != "system-upgrade-controller" {
		return false, nil
	}
	var replicaSet *metav1.OwnerReference
	for i := range pod.OwnerReferences {
		owner := &pod.OwnerReferences[i]
		if owner.APIVersion == "apps/v1" && owner.Kind == "ReplicaSet" && owner.Controller != nil && *owner.Controller {
			replicaSet = owner
			break
		}
	}
	if replicaSet == nil {
		return false, nil
	}
	var rs appsv1.ReplicaSet
	if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: pod.Namespace, Name: replicaSet.Name}, &rs); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("read SUC controller ReplicaSet: %w", err)
	}
	if string(rs.UID) != string(replicaSet.UID) {
		return false, nil
	}
	var deploymentRef *metav1.OwnerReference
	for i := range rs.OwnerReferences {
		owner := &rs.OwnerReferences[i]
		if owner.APIVersion == "apps/v1" && owner.Kind == "Deployment" && owner.Controller != nil && *owner.Controller {
			deploymentRef = owner
			break
		}
	}
	if deploymentRef == nil {
		return false, nil
	}
	var deployment appsv1.Deployment
	if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: pod.Namespace, Name: deploymentRef.Name}, &deployment); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("read SUC controller Deployment: %w", err)
	}
	if string(deployment.UID) != string(deploymentRef.UID) || deployment.Name == "" || pod.Labels["upgrade.cattle.io/controller"] != deployment.Name {
		return false, nil
	}
	if deployment.Spec.Selector == nil {
		return false, nil
	}
	selector, err := metav1.LabelSelectorAsSelector(deployment.Spec.Selector)
	if err != nil || !selector.Matches(labels.Set(rs.Labels)) || !selector.Matches(labels.Set(pod.Labels)) {
		return false, nil
	}
	if !reflect.DeepEqual(rs.Spec.Template.Spec, deployment.Spec.Template.Spec) || !sucControllerPodSpecMatches(rs.Spec.Template.Spec, pod.Spec) {
		return false, nil
	}
	if !safeSUCControllerTemplate(&deployment.Spec.Template) {
		return false, nil
	}
	return true, nil
}

func sucControllerPodSpecMatches(template, pod corev1.PodSpec) bool {
	if pod.ServiceAccountName != template.ServiceAccountName || pod.HostNetwork != template.HostNetwork || pod.HostPID != template.HostPID || pod.HostIPC != template.HostIPC || pod.ShareProcessNamespace != template.ShareProcessNamespace || !reflect.DeepEqual(pod.SecurityContext, template.SecurityContext) || len(pod.Containers) != len(template.Containers) || len(pod.InitContainers) != len(template.InitContainers) || len(pod.EphemeralContainers) != 0 {
		return false
	}
	serviceAccountVolume := ""
	volumes := make([]corev1.Volume, 0, len(pod.Volumes))
	for _, volume := range pod.Volumes {
		if strings.HasPrefix(volume.Name, "kube-api-access-") {
			if serviceAccountVolume != "" || !isDefaultServiceAccountProjection(volume) {
				return false
			}
			serviceAccountVolume = volume.Name
			continue
		}
		volumes = append(volumes, volume)
	}
	if !reflect.DeepEqual(template.Volumes, volumes) {
		return false
	}
	for i := range template.Containers {
		actual := pod.Containers[i].DeepCopy()
		mounts := actual.VolumeMounts[:0]
		serviceAccountMounts := 0
		for _, mount := range actual.VolumeMounts {
			if strings.HasPrefix(mount.Name, "kube-api-access-") {
				if mount.Name != serviceAccountVolume || mount.MountPath != "/var/run/secrets/kubernetes.io/serviceaccount" || !mount.ReadOnly || mount.SubPath != "" || mount.SubPathExpr != "" || mount.MountPropagation != nil {
					return false
				}
				serviceAccountMounts++
				continue
			}
			mounts = append(mounts, mount)
		}
		actual.VolumeMounts = mounts
		if (serviceAccountVolume == "" && serviceAccountMounts != 0) || (serviceAccountVolume != "" && serviceAccountMounts != 1) || !reflect.DeepEqual(template.Containers[i], *actual) {
			return false
		}
	}
	return true
}

func isDefaultServiceAccountProjection(volume corev1.Volume) bool {
	if volume.Projected == nil || len(volume.Projected.Sources) != 3 {
		return false
	}
	token, rootCA, namespace := false, false, false
	for _, source := range volume.Projected.Sources {
		switch {
		case source.ServiceAccountToken != nil:
			token = source.ServiceAccountToken.Path == "token" && source.ServiceAccountToken.ExpirationSeconds != nil && *source.ServiceAccountToken.ExpirationSeconds > 0
		case source.ConfigMap != nil:
			rootCA = source.ConfigMap.Name == "kube-root-ca.crt"
		case source.DownwardAPI != nil:
			namespace = len(source.DownwardAPI.Items) == 1 && source.DownwardAPI.Items[0].Path == "namespace" && source.DownwardAPI.Items[0].FieldRef != nil && source.DownwardAPI.Items[0].FieldRef.FieldPath == "metadata.namespace"
		default:
			return false
		}
	}
	return token && rootCA && namespace
}

func safeSUCControllerTemplate(template *corev1.PodTemplateSpec) bool {
	if template == nil || template.Spec.ServiceAccountName != "system-upgrade" || template.Spec.HostNetwork || template.Spec.HostPID || template.Spec.HostIPC || len(template.Spec.Containers) != 1 || len(template.Spec.InitContainers) != 0 || len(template.Spec.EphemeralContainers) != 0 {
		return false
	}
	container := template.Spec.Containers[0]
	// SUC controller policy is verified from the Pod template below. Reject
	// envFrom because values loaded from a ConfigMap or Secret can override the
	// inline safety settings without being represented in the pinned policy.
	if container.Name != "system-upgrade-controller" || len(container.EnvFrom) != 0 || !strings.Contains(container.Image, "@sha256:") {
		return false
	}
	for _, env := range container.Env {
		if strings.HasPrefix(env.Name, "SYSTEM_UPGRADE_JOB_") || strings.HasPrefix(env.Name, "ALLOW_") {
			if env.ValueFrom != nil {
				return false
			}
		}
		if env.Name == "ALLOW_USER_DEFINED_SECURITY_CONTEXT" && (env.ValueFrom != nil || env.Value != "false") {
			return false
		}
		if env.Name == "SYSTEM_UPGRADE_CONTROLLER_LEADER_ELECT" && (env.ValueFrom != nil || env.Value != "false") {
			return false
		}
	}
	imageDigest := container.Image[strings.LastIndex(container.Image, "@sha256:")+len("@sha256:"):]
	if len(imageDigest) != 64 {
		return false
	}
	for _, r := range imageDigest {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	sc := container.SecurityContext
	if sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.Privileged != nil && *sc.Privileged || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.Capabilities == nil || !slices.Contains(sc.Capabilities.Drop, corev1.Capability("ALL")) || sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return false
	}
	allowedHostPaths := map[string]struct{}{"/etc/ssl": {}, "/etc/pki": {}, "/etc/ca-certificates": {}}
	for _, volume := range template.Spec.Volumes {
		if volume.HostPath == nil {
			continue
		}
		if _, ok := allowedHostPaths[volume.HostPath.Path]; !ok {
			return false
		}
		mountedReadOnly := false
		for _, mount := range container.VolumeMounts {
			if mount.Name == volume.Name && mount.ReadOnly {
				mountedReadOnly = true
				break
			}
		}
		if !mountedReadOnly {
			return false
		}
	}
	return true
}

func k3sPlanControlled(plan *unstructured.Unstructured) bool {
	return plan != nil && (plan.GetLabels()[lifecycle.K3sUpgradeManagedLabel] == "true" || plan.GetAnnotations()[K3sOperationAnnotation] != "" || strings.HasPrefix(plan.GetName(), "kordex-"))
}

func (b *K3sBoundary) k3sJobControlled(ctx context.Context, job *batchv1.Job) (bool, error) {
	if job == nil {
		return false, errors.New("K3s Job classification requires an object")
	}
	if job.Labels[lifecycle.K3sUpgradeManagedLabel] == "true" || job.Annotations[K3sOperationAnnotation] != "" || strings.HasPrefix(job.Labels[lifecycle.SUCLabelPlan], "kordex-") {
		return true, nil
	}
	planName := job.Labels[lifecycle.SUCLabelPlan]
	if planName == "" {
		return false, nil
	}
	plan, err := b.Dynamic.Resource(sucPlanGVR).Namespace(job.Namespace).Get(ctx, planName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("classify SUC Job against live Plan: %w", err)
	}
	return k3sPlanControlled(plan), nil
}

type operationState struct {
	maintenance operations.NodeMaintenance
	permit      protocol.MaintenancePermit
	policy      operations.MaintenancePolicy
	checkpoint  protocol.K3sUpgradeCheckpoint
}

func (b *K3sBoundary) loadOperation(ctx context.Context, operationID string) (*operationState, error) {
	if !protocol.ValidUUID(operationID) || operationID != strings.ToLower(operationID) {
		return nil, errors.New("SUC resource has no valid Kordex operation identity")
	}
	var m operations.NodeMaintenance
	if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: b.OperationNamespace, Name: "op-" + operationID}, &m); err != nil {
		return nil, fmt.Errorf("read Kordex NodeMaintenance: %w", err)
	}
	permit, err := protocol.DecodeMaintenance(m.Spec.Command(), b.Keys)
	if err != nil {
		return nil, fmt.Errorf("verify signed Kordex authorization: %w", err)
	}
	if permit.Action != protocol.UpgradeK3s || permit.K3sTransition == nil || permit.OperationID != operationID || permit.ClusterID != b.ClusterID || permit.ClusterUID == "" || permit.NodeName == "" || m.Status.OperationID != operationID || m.Status.TargetNodeUID != permit.NodeUID || m.Status.TargetNodeName != permit.NodeName || m.Status.K3sUpgradeCheckpoint == nil {
		return nil, errors.New("SUC resource is not bound to the signed K3s operation")
	}
	cp := *m.Status.K3sUpgradeCheckpoint
	if err := cp.Validate(); err != nil || cp.NodeUID != permit.NodeUID || cp.PlanDigest != permit.PlanDigest {
		return nil, errors.New("K3s durable checkpoint is invalid or mismatched")
	}
	var policy operations.MaintenancePolicy
	if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: permit.Policy.Name}, &policy); err != nil {
		return nil, fmt.Errorf("read K3s maintenance policy: %w", err)
	}
	if policy.UID == "" || string(policy.UID) != permit.Policy.UID || policy.Generation != permit.Policy.Generation || policy.Spec.Suspended || policy.Spec.K3sUpgrade == nil {
		return nil, errors.New("K3s policy identity or generation changed")
	}
	decision := protocol.EvaluateMaintenanceAction(policy.Generation, policy.Spec.AllowedActions, protocol.UpgradeK3s)
	if !decision.Allowed {
		return nil, errors.New("K3s action is not allowed by the current local policy")
	}
	digest, err := policy.Spec.K3sUpgrade.Digest()
	if err != nil || digest != permit.PlanDigest || policy.Spec.K3sUpgrade.TargetVersion != permit.K3sTransition.TargetVersion || policy.Spec.K3sUpgrade.SUCNamespace != b.SUCNamespace {
		return nil, errors.New("K3s policy artifact or SUC namespace differs from the signed operation")
	}
	if err := lifecycle.ValidateK3sUpgradeTransition(*permit.K3sTransition); err != nil {
		return nil, fmt.Errorf("K3s transition is invalid: %w", err)
	}
	if cp.TargetVersion != permit.K3sTransition.TargetVersion || cp.ArtifactDigest != strings.TrimPrefix(policy.Spec.K3sUpgrade.UpgradeImage[strings.LastIndex(policy.Spec.K3sUpgrade.UpgradeImage, "@")+1:], "sha256:") || cp.SUCControllerUID != policy.Spec.K3sUpgrade.SUCControllerUID {
		return nil, errors.New("K3s checkpoint target or artifact differs from current policy")
	}
	return &operationState{maintenance: m, permit: permit, policy: policy, checkpoint: cp}, nil
}

func (b *K3sBoundary) expectedPlan(ctx context.Context, state *operationState) (lifecycle.K3sSUCPlan, error) {
	p := state.policy.Spec.K3sUpgrade
	cluster, err := b.Kube.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return lifecycle.K3sSUCPlan{}, fmt.Errorf("read cluster identity namespace: %w", err)
	}
	if string(cluster.UID) != state.permit.ClusterUID {
		return lifecycle.K3sSUCPlan{}, errors.New("Kubernetes cluster UID differs from signed authorization")
	}
	var node corev1.Node
	if err := b.Reader.Get(ctx, types.NamespacedName{Name: state.permit.NodeName}, &node); err != nil {
		return lifecycle.K3sSUCPlan{}, fmt.Errorf("read target node: %w", err)
	}
	if string(node.UID) != state.permit.NodeUID || node.Labels[lifecycle.K3sUpgradeOperationLabel] != state.permit.OperationID {
		return lifecycle.K3sSUCPlan{}, errors.New("target Node UID or operation reservation changed")
	}
	var reservedNodes corev1.NodeList
	if err := b.Reader.List(ctx, &reservedNodes, client.MatchingLabels{lifecycle.K3sUpgradeOperationLabel: state.permit.OperationID}); err != nil {
		return lifecycle.K3sSUCPlan{}, fmt.Errorf("verify unique K3s target reservation: %w", err)
	}
	if len(reservedNodes.Items) != 1 || reservedNodes.Items[0].Name != node.Name || string(reservedNodes.Items[0].UID) != state.permit.NodeUID {
		return lifecycle.K3sSUCPlan{}, errors.New("K3s operation label is not uniquely reserved on the signed Node UID")
	}
	if state.checkpoint.Phase == protocol.K3sCheckpointPlanSubmission && node.Status.NodeInfo.KubeletVersion != state.permit.K3sTransition.CurrentNodeVersion {
		return lifecycle.K3sSUCPlan{}, errors.New("live target K3s source version changed before Plan submission")
	}
	rancherManaged := false
	plan, err := lifecycle.BuildK3sSUCPlan(lifecycle.K3sSUCPlanRequest{
		OperationID: state.permit.OperationID, ClusterUID: state.permit.ClusterUID,
		Namespace: p.SUCNamespace, NodeName: node.Name, NodeUID: string(node.UID),
		Transition: *state.permit.K3sTransition, UpstreamUpgradeImage: p.UpstreamImage,
		UpgradeImage: p.UpgradeImage, SUCControllerName: p.SUCControllerName,
		SUCControllerUID: p.SUCControllerUID, SUCControllerImageDigest: p.SUCControllerImageDigest,
		RancherManaged: &rancherManaged,
	})
	if err != nil {
		return lifecycle.K3sSUCPlan{}, fmt.Errorf("reconstruct operation-bound SUC Plan: %w", err)
	}
	if state.checkpoint.PlanName != plan.Metadata.Name {
		return lifecycle.K3sSUCPlan{}, errors.New("SUC Plan name differs from durable operation checkpoint")
	}
	plans, err := b.Dynamic.Resource(sucPlanGVR).Namespace(p.SUCNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return lifecycle.K3sSUCPlan{}, fmt.Errorf("list native SUC Plans before K3s execution: %w", err)
	}
	for i := range plans.Items {
		candidate := &plans.Items[i]
		if candidate.GetName() == plan.Metadata.Name {
			continue
		}
		matches, err := lifecycle.K3sSUCPlanSelectsNode(candidate, &node)
		if err != nil {
			return lifecycle.K3sSUCPlan{}, fmt.Errorf("cannot safely evaluate existing SUC Plan %s: %w", candidate.GetName(), err)
		}
		if matches {
			return lifecycle.K3sSUCPlan{}, fmt.Errorf("existing SUC Plan %s may select the reserved K3s target", candidate.GetName())
		}
	}
	return plan, nil
}

func comparePlanObject(actual *unstructured.Unstructured, expected lifecycle.K3sSUCPlan) error {
	if actual.GetAPIVersion() != expected.APIVersion || actual.GetKind() != expected.Kind || actual.GetName() != expected.Metadata.Name || actual.GetNamespace() != expected.Metadata.Namespace {
		return errors.New("SUC Plan identity differs from the operation-bound Plan")
	}
	metadata := map[string]any{"labels": expected.Metadata.Labels, "annotations": expected.Metadata.Annotations}
	specData, err := json.Marshal(expected.Spec)
	if err != nil {
		return fmt.Errorf("encode authorized SUC Plan spec: %w", err)
	}
	var expectedSpec any
	if err := json.Unmarshal(specData, &expectedSpec); err != nil {
		return fmt.Errorf("normalize authorized SUC Plan spec: %w", err)
	}
	specData, err = json.Marshal(expectedSpec)
	if err != nil {
		return fmt.Errorf("canonicalize authorized SUC Plan spec: %w", err)
	}
	actualMeta := map[string]any{"labels": actual.GetLabels(), "annotations": actual.GetAnnotations()}
	if !reflect.DeepEqual(metadata, actualMeta) {
		return errors.New("SUC Plan labels or annotations differ from signed authorization")
	}
	actualSpec, err := json.Marshal(actual.Object["spec"])
	if err != nil {
		return fmt.Errorf("encode live SUC Plan spec: %w", err)
	}
	if !bytes.Equal(specData, actualSpec) {
		return errors.New("SUC Plan spec differs from signed authorization")
	}
	return nil
}

func (b *K3sBoundary) operationForPlan(ctx context.Context, namespace, planName, operationID string) (*operationState, lifecycle.K3sSUCPlan, *unstructured.Unstructured, string, *corev1.Node, error) {
	state, err := b.loadOperation(ctx, operationID)
	if err != nil {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, err
	}
	expected, err := b.expectedPlan(ctx, state)
	if err != nil {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, err
	}
	if namespace != expected.Metadata.Namespace || planName != expected.Metadata.Name {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, errors.New("Job does not reference the operation's SUC Plan")
	}
	plan, err := b.Dynamic.Resource(sucPlanGVR).Namespace(namespace).Get(ctx, planName, metav1.GetOptions{})
	if err != nil {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, fmt.Errorf("read live SUC Plan: %w", err)
	}
	if err := comparePlanObject(plan, expected); err != nil {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, err
	}
	if state.checkpoint.PlanUID == "" || string(plan.GetUID()) != state.checkpoint.PlanUID {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, errors.New("live SUC Plan UID is not checkpointed")
	}
	if err := b.verifyReservation(ctx, state); err != nil {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, err
	}
	latestHash, found, err := unstructured.NestedString(plan.Object, "status", "latestHash")
	if err != nil || !found || latestHash == "" {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, errors.New("live SUC Plan has no current latestHash")
	}
	var node corev1.Node
	if err := b.Reader.Get(ctx, types.NamespacedName{Name: state.permit.NodeName}, &node); err != nil {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, fmt.Errorf("read live K3s target: %w", err)
	}
	if string(node.UID) != state.permit.NodeUID || node.Labels[lifecycle.K3sUpgradeOperationLabel] != operationID {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, errors.New("live Node identity or K3s reservation changed")
	}
	if version := node.Status.NodeInfo.KubeletVersion; version != state.permit.K3sTransition.CurrentNodeVersion && version != state.permit.K3sTransition.TargetVersion {
		return nil, lifecycle.K3sSUCPlan{}, nil, "", nil, errors.New("live K3s node version is neither the signed source nor target")
	}
	return state, expected, plan, latestHash, &node, nil
}

func (b *K3sBoundary) verifyReservation(ctx context.Context, state *operationState) error {
	lease, err := b.Kube.CoordinationV1().Leases(protocol.SlotNamespace).Get(ctx, protocol.SlotLease, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read durable cluster maintenance reservation: %w", err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != string(state.maintenance.UID) {
		return errors.New("K3s operation does not own the durable maintenance reservation")
	}
	return nil
}

func (b *K3sBoundary) verifyController(ctx context.Context, policy *protocol.K3sUpgradePolicy) error {
	if policy == nil {
		return errors.New("K3s policy missing")
	}
	var deployment appsv1.Deployment
	if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: policy.SUCNamespace, Name: policy.SUCControllerName}, &deployment); err != nil {
		return fmt.Errorf("read pinned SUC controller Deployment: %w", err)
	}
	var deployments appsv1.DeploymentList
	if err := b.Reader.List(ctx, &deployments, client.InNamespace(policy.SUCNamespace)); err != nil {
		return fmt.Errorf("list SUC controller Deployments: %w", err)
	}
	controllers := 0
	for i := range deployments.Items {
		candidate := &deployments.Items[i]
		if candidate.Name == policy.SUCControllerName || candidate.Labels["app.kubernetes.io/name"] == "system-upgrade-controller" {
			controllers++
			if candidate.Name != policy.SUCControllerName || candidate.UID != deployment.UID {
				return errors.New("conflicting System Upgrade Controller identity is installed in the managed namespace")
			}
		}
	}
	if controllers != 1 {
		return errors.New("exactly one System Upgrade Controller Deployment is permitted in the K3s execution namespace")
	}
	if string(deployment.UID) != policy.SUCControllerUID || deployment.Spec.Replicas == nil || *deployment.Spec.Replicas != 1 || deployment.Status.ObservedGeneration < deployment.Generation || deployment.Status.AvailableReplicas != 1 || len(deployment.Spec.Template.Spec.Containers) != 1 {
		return errors.New("live SUC controller identity, topology, or readiness is not the pinned single controller")
	}
	if !safeSUCControllerTemplate(&deployment.Spec.Template) {
		return errors.New("live SUC controller template violates the approved execution profile")
	}
	controller := deployment.Spec.Template.Spec.Containers[0]
	if !strings.HasSuffix(controller.Image, "@"+policy.SUCControllerImageDigest) {
		return errors.New("live SUC controller image digest differs from the approved policy")
	}
	backoff := ""
	privileged := ""
	for _, env := range controller.Env {
		switch env.Name {
		case "SYSTEM_UPGRADE_JOB_BACKOFF_LIMIT":
			backoff = env.Value
		case "SYSTEM_UPGRADE_JOB_PRIVILEGED":
			privileged = env.Value
		case "ALLOW_USER_DEFINED_SECURITY_CONTEXT":
			if env.ValueFrom != nil || env.Value != "false" {
				return errors.New("SUC controller must omit or explicitly disable user-defined security contexts")
			}
		}
	}
	if backoff != "0" || privileged != "true" {
		return errors.New("SUC controller must set zero retry and the verified privileged execution profile")
	}
	if deployment.Spec.Template.Spec.ServiceAccountName == "" || deployment.Spec.Selector == nil || len(deployment.Spec.Selector.MatchLabels) == 0 {
		return errors.New("SUC controller identity is incomplete")
	}
	var replicaSets appsv1.ReplicaSetList
	if err := b.Reader.List(ctx, &replicaSets, client.InNamespace(policy.SUCNamespace), client.MatchingLabels(deployment.Spec.Selector.MatchLabels)); err != nil {
		return fmt.Errorf("read SUC controller ReplicaSets: %w", err)
	}
	ownedReplicaSets := map[types.UID]struct{}{}
	for i := range replicaSets.Items {
		for _, owner := range replicaSets.Items[i].OwnerReferences {
			if owner.UID == deployment.UID && owner.Kind == "Deployment" && owner.Controller != nil && *owner.Controller {
				ownedReplicaSets[replicaSets.Items[i].UID] = struct{}{}
			}
		}
	}
	var pods corev1.PodList
	if err := b.Reader.List(ctx, &pods, client.InNamespace(policy.SUCNamespace), client.MatchingLabels(deployment.Spec.Selector.MatchLabels)); err != nil {
		return fmt.Errorf("read live SUC controller Pods: %w", err)
	}
	readyPods := 0
	verifiedContainers := 0
	for i := range pods.Items {
		pod := &pods.Items[i]
		owned := false
		for _, owner := range pod.OwnerReferences {
			if owner.Kind == "ReplicaSet" && owner.Controller != nil && *owner.Controller {
				_, owned = ownedReplicaSets[owner.UID]
			}
		}
		if !owned {
			continue
		}
		for _, condition := range pod.Status.Conditions {
			if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
				readyPods++
			}
		}
		if len(pod.Status.ContainerStatuses) != 1 {
			return errors.New("running SUC controller Pod container status is incomplete")
		}
		status := pod.Status.ContainerStatuses[0]
		if status.Name != controller.Name || !status.Ready || !k3sControllerImageIDMatches(status.ImageID, policy.SUCControllerImageDigest, policy.SUCControllerConfigDigest) {
			return errors.New("running SUC controller image identity differs from the approved digest")
		}
		verifiedContainers++
	}
	if readyPods != 1 || verifiedContainers != 1 {
		return errors.New("exactly one ready SUC controller Pod is required")
	}
	return nil
}

// k3sControllerImageIDMatches accepts only the exact pinned OCI manifest
// digest or, for runtimes such as containerd that report the config object in
// Pod status, the config digest that schema version 3 binds into the signed
// local K3s policy. A config digest without its policy-bound manifest digest
// is not accepted as a replacement identity.
func k3sControllerImageIDMatches(imageID, manifestDigest, configDigest string) bool {
	if imageID == "" || !validControllerDigest(manifestDigest) {
		return false
	}
	observed := ""
	if at := strings.LastIndex(imageID, "@"); at >= 0 {
		observed = imageID[at+1:]
	} else if marker := strings.LastIndex(imageID, "://"); marker >= 0 {
		observed = imageID[marker+3:]
	}
	if observed == manifestDigest {
		return true
	}
	return validControllerDigest(configDigest) && observed == configDigest
}

func validControllerDigest(digest string) bool {
	return strings.HasPrefix(digest, "sha256:") && protocol.ValidSHA256Digest(strings.TrimPrefix(digest, "sha256:"))
}

func (b *K3sBoundary) verifyExecutionServiceAccount(ctx context.Context, namespace, name string) error {
	var sa corev1.ServiceAccount
	if err := b.Reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &sa); err != nil {
		return fmt.Errorf("read SUC execution ServiceAccount: %w", err)
	}
	if err := lifecycle.ValidateK3sSUCServiceAccount(&sa, namespace, name); err != nil {
		return err
	}
	return nil
}

func k3sPrivilegedPod(spec corev1.PodSpec) bool {
	if spec.HostNetwork || spec.HostPID || spec.HostIPC {
		return true
	}
	for _, volume := range spec.Volumes {
		if volume.HostPath != nil {
			return true
		}
	}
	if spec.SecurityContext == nil || spec.SecurityContext.RunAsNonRoot == nil || !*spec.SecurityContext.RunAsNonRoot || spec.SecurityContext.RunAsUser != nil && *spec.SecurityContext.RunAsUser == 0 {
		return true
	}
	for _, containers := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
		for _, container := range containers {
			if k3sPrivilegedContainer(container.SecurityContext) {
				return true
			}
		}
	}
	for _, container := range spec.EphemeralContainers {
		if k3sPrivilegedContainer(container.SecurityContext) {
			return true
		}
	}
	return false
}

func k3sPrivilegedContainer(sc *corev1.SecurityContext) bool {
	if sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.RunAsUser != nil && *sc.RunAsUser == 0 || sc.Privileged != nil && *sc.Privileged || sc.Capabilities != nil && len(sc.Capabilities.Add) != 0 || sc.ProcMount != nil && *sc.ProcMount != corev1.DefaultProcMount {
		return true
	}
	return false
}

func controllingJob(owners []metav1.OwnerReference) (string, string) {
	for _, owner := range owners {
		if owner.APIVersion == "batch/v1" && owner.Kind == "Job" && owner.Controller != nil && *owner.Controller {
			return owner.Name, string(owner.UID)
		}
	}
	return "", ""
}

func denyOrError(err error) admission.Response {
	if err == nil {
		return admission.Allowed("validated")
	}
	// Denial is fail closed for authorization mismatches and for unavailable
	// live state. API-server webhook connection failures are also fail closed
	// because the deployment registers these rules with failurePolicy=Fail.
	return admission.Denied(err.Error())
}

func (b *K3sBoundary) now() time.Time {
	if b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}
