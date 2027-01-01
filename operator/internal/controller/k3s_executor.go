package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"kordex.local/api/lifecycle"
	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
	"kordex.local/operator/internal/execution"
	"kordex.local/operator/internal/safety"
)

var k3sSUCPlans = schema.GroupVersionResource{Group: "upgrade.cattle.io", Version: "v1", Resource: "plans"}

// reconcileK3s is the operator-side native K3s execution path. Every
// mutating boundary is preceded by a persisted checkpoint; SUC only receives
// a single-node Plan and its privileged Job remains paused until Kordex has
// recorded the exact Job UID and execution intent.
func (r *Reconciler) reconcileK3s(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit) (ctrl.Result, error) {
	retry := ctrl.Result{RequeueAfter: 2 * time.Second}
	if permit.Action != protocol.UpgradeK3s || permit.K3sTransition == nil || permit.ClusterID != r.ClusterID || m.Name != "op-"+permit.OperationID {
		return retry, r.abort(ctx, m, "IdentityMismatch", false)
	}
	// Expiration is an authorization result, independent of whether this
	// binary has the optional executor configured. Never hide stale signed work
	// behind a capability-disabled result.
	if !permit.Fresh(r.now()) && (m.Status.K3sUpgradeCheckpoint == nil || !m.Status.K3sUpgradeCheckpoint.MutationMayHaveStarted) {
		return retry, r.abort(ctx, m, "AuthorizationExpired", false)
	}
	if !r.K3sExecutorEnabled || !r.K3sAdmissionEnabled || r.K3sDynamic == nil || r.Checker == nil || r.Evictor == nil {
		return retry, r.abort(ctx, m, "K3sExecutorUnavailable", false)
	}
	var kubeSystem corev1.Namespace
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSystem); err != nil {
		return retry, err
	}
	if string(kubeSystem.UID) != permit.ClusterUID {
		return retry, r.abort(ctx, m, "ClusterIdentityChanged", false)
	}
	if m.Status.OperationID == "" {
		m.Status.OperationID, m.Status.TargetNodeName, m.Status.TargetNodeUID = permit.OperationID, permit.NodeName, permit.NodeUID
		return retry, r.transition(ctx, m, "Pending", "RequestAccepted")
	}
	if m.Status.OperationID != permit.OperationID || m.Status.TargetNodeName != permit.NodeName || m.Status.TargetNodeUID != permit.NodeUID {
		return retry, r.abort(ctx, m, "PersistedIdentityMismatch", false)
	}
	cp := m.Status.K3sUpgradeCheckpoint
	recovering := (m.Status.Phase == "RecoveryRequired" || m.Status.Phase == "Uncordoning") &&
		cp != nil && !cp.MutationMayHaveStarted && (cp.Phase == protocol.K3sCheckpointReserved || cp.Phase == protocol.K3sCheckpointFailed)
	if raw := m.Annotations[protocol.CancellationAnnotation]; raw != "" {
		var control protocol.OperationControl
		if json.Unmarshal([]byte(raw), &control) != nil || control.Verify(r.Keys, permit.OperationID, r.ClusterID, m.Spec.Command().Digest(), r.now()) != nil {
			return retry, r.abort(ctx, m, "InvalidCancellation", false)
		}
		if m.Status.K3sUpgradeCheckpoint == nil {
			m.Status.Outcome, m.Status.FailureReason = "Cancelled", "CancelledBeforeK3sMutation"
			return retry, r.transition(ctx, m, "Cancelled", "CancelledBeforeK3sMutation")
		}
		if !recovering {
			return retry, r.k3sRecoveryRequired(ctx, m, "CancellationAfterK3sOperationIntent")
		}
	}
	var node corev1.Node
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: permit.NodeName}, &node); err != nil {
		if m.Status.K3sUpgradeCheckpoint != nil && m.Status.K3sUpgradeCheckpoint.MutationMayHaveStarted {
			return retry, r.k3sRecoveryRequired(ctx, m, "TargetNodeMissingAfterMutationIntent")
		}
		if apierrors.IsNotFound(err) {
			return retry, r.abort(ctx, m, "NodeMissing", false)
		}
		return retry, err
	}
	if string(node.UID) != permit.NodeUID {
		return retry, r.k3sRecoveryRequired(ctx, m, "TargetNodeIdentityChanged")
	}
	if recovering {
		return retry, r.recoverK3sBeforeNativeMutation(ctx, m, permit, &node)
	}
	if !m.DeletionTimestamp.IsZero() && m.Status.K3sUpgradeCheckpoint != nil && m.Status.K3sUpgradeCheckpoint.MutationMayHaveStarted {
		var policy operations.MaintenancePolicy
		if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: permit.Policy.Name}, &policy); err != nil {
			return retry, err
		}
		return retry, r.observeK3s(ctx, m, permit, &policy, &node, false)
	}
	if !permit.Fresh(r.now()) && (m.Status.K3sUpgradeCheckpoint == nil || !m.Status.K3sUpgradeCheckpoint.MutationMayHaveStarted) {
		return retry, r.abort(ctx, m, "AuthorizationExpired", false)
	}
	var policy operations.MaintenancePolicy
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: permit.Policy.Name}, &policy); err != nil {
		return retry, err
	}
	if string(policy.UID) != permit.Policy.UID || policy.Generation != permit.Policy.Generation || policy.Spec.Suspended || policy.Spec.K3sUpgrade == nil {
		return retry, r.k3sRecoveryRequired(ctx, m, "K3sPolicyIdentityChanged")
	}
	if decision := protocol.EvaluateMaintenanceAction(policy.Generation, policy.Spec.AllowedActions, protocol.UpgradeK3s); !decision.Allowed {
		return retry, r.k3sRecoveryRequired(ctx, m, decision.ReasonCode)
	}
	digest, err := policy.Spec.K3sUpgrade.Digest()
	if err != nil || digest != permit.PlanDigest || policy.Spec.K3sUpgrade.TargetVersion != permit.K3sTransition.TargetVersion {
		return retry, r.k3sRecoveryRequired(ctx, m, "K3sPolicyDigestChanged")
	}
	if m.Status.K3sUpgradeCheckpoint != nil {
		if err := m.Status.K3sUpgradeCheckpoint.Validate(); err != nil || m.Status.K3sUpgradeCheckpoint.NodeUID != permit.NodeUID || m.Status.K3sUpgradeCheckpoint.PlanDigest != permit.PlanDigest {
			return retry, r.k3sRecoveryRequired(ctx, m, "K3sCheckpointInvalid")
		}
	}
	if m.Status.Phase == "Pending" || m.Status.Phase == "Blocked" && m.Status.ResumePhase == "Pending" {
		return retry, r.transition(ctx, m, "Validating", "K3sAuthorizationValidated")
	}
	if !r.connectedForPermit(ctx, m.Namespace, permit) {
		if m.Status.K3sUpgradeCheckpoint != nil && m.Status.K3sUpgradeCheckpoint.MutationMayHaveStarted {
			// Local SUC observation and safe host recovery continue without hub
			// connectivity. No new native action is issued while disconnected.
			return retry, r.observeK3s(ctx, m, permit, &policy, &node, false)
		}
		return retry, r.block(ctx, m, m.Status.Phase, "ManagementDisconnected")
	}
	if _, err := r.slot(ctx, m.UID, true); err != nil {
		return retry, err
	} else {
		held, err := r.slot(ctx, m.UID, false)
		if err != nil {
			return retry, err
		}
		if !held {
			return retry, r.block(ctx, m, m.Status.Phase, "MaintenanceSlotUnavailable")
		}
	}
	if m.Status.Phase == "Validating" || m.Status.Phase == "Blocked" && m.Status.ResumePhase == "Validating" {
		if err := r.validateK3sSnapshot(ctx, permit, &node); err != nil {
			return retry, r.abort(ctx, m, "K3sCompatibilityOrInventoryChanged", false)
		}
		if _, safe, err := r.Checker.Preflight(ctx, &node, &policy, m.Status.Evictions); err != nil {
			return retry, err
		} else if !safe.Allowed {
			return retry, r.block(ctx, m, m.Status.Phase, safe.Reason)
		}
		if _, safe, err := r.Checker.Cluster(ctx, node.Name, m.Status.Evictions); err != nil {
			return retry, err
		} else if !safe.Allowed {
			return retry, r.block(ctx, m, m.Status.Phase, safe.Reason)
		}
		original := node.Spec.Unschedulable
		if original || node.Annotations[execution.OwnerAnnotation] != "" {
			return retry, r.abort(ctx, m, "NodeAlreadyCordoned", false)
		}
		return retry, r.transition(ctx, m, "SafetyChecking", "K3sClusterAndWorkloadSafetyPassed")
	}
	if m.Status.Phase == "SafetyChecking" || m.Status.Phase == "Blocked" && m.Status.ResumePhase == "SafetyChecking" {
		candidates, safe, err := r.Checker.Preflight(ctx, &node, &policy, m.Status.Evictions)
		if err != nil {
			return retry, err
		}
		if !safe.Allowed {
			return retry, r.block(ctx, m, m.Status.Phase, safe.Reason)
		}
		for i := range candidates {
			pdb, err := r.Checker.PDBBeforeCordon(ctx, &candidates[i])
			if err != nil {
				return retry, err
			}
			if !pdb.Allowed {
				return retry, r.block(ctx, m, m.Status.Phase, pdb.Reason)
			}
		}
		if m.Status.OriginalUnschedulable == nil {
			original := node.Spec.Unschedulable
			m.Status.OriginalUnschedulable = &original
			m.Status.OriginalBootID = node.Status.NodeInfo.BootID
			m.Status.RecoverySeconds = max(10, policy.Spec.RecoverySeconds)
		}
		if m.Status.K3sUpgradeCheckpoint == nil {
			if err := r.initializeK3sCheckpoint(m, permit, *policy.Spec.K3sUpgrade); err != nil {
				return retry, r.abort(ctx, m, "K3sCheckpointInitializationFailed", false)
			}
			if err := r.checkpoint(ctx, m, "K3sOperationReserved", string(node.UID)); err != nil {
				return retry, err
			}
			// The second status write records the original scheduling state with
			// the initial checkpoint before any node mutation.
			return retry, r.transition(ctx, m, "Preflighting", "K3sReservationDurable")
		}
		return retry, r.transition(ctx, m, "Preflighting", "K3sSafetyRevalidated")
	}
	if m.Status.Phase == "Preflighting" || m.Status.Phase == "Blocked" && m.Status.ResumePhase == "Preflighting" {
		if err := r.validateK3sSnapshot(ctx, permit, &node); err != nil {
			return retry, r.k3sRecoveryRequired(ctx, m, "K3sCompatibilityOrInventoryChanged")
		}
		candidates, safe, err := r.Checker.Preflight(ctx, &node, &policy, m.Status.Evictions)
		if err != nil {
			return retry, err
		}
		if !safe.Allowed {
			return retry, r.block(ctx, m, m.Status.Phase, safe.Reason)
		}
		for i := range candidates {
			pdb, err := r.Checker.PDBBeforeCordon(ctx, &candidates[i])
			if err != nil {
				return retry, err
			}
			if !pdb.Allowed {
				return retry, r.block(ctx, m, m.Status.Phase, pdb.Reason)
			}
		}
		return retry, r.transition(ctx, m, "Cordoning", "K3sPreflightPassed")
	}
	if m.Status.Phase == "Cordoning" || m.Status.Phase == "Blocked" && m.Status.ResumePhase == "Cordoning" {
		// Either Node write may have succeeded before the Draining status was saved.
		// Use the observed state to select the next step, then verify ownership live.
		if node.Labels[lifecycle.K3sUpgradeOperationLabel] != permit.OperationID {
			live, err := r.authorizeK3sMutationBoundary(ctx, m, permit, &policy, false, false)
			if err != nil {
				return retry, err
			}
			if err := reserveK3sNode(ctx, r.Client, live, permit.OperationID); err != nil {
				return retry, err
			}
		}
		cordoned := node.Spec.Unschedulable && node.Annotations[execution.OwnerAnnotation] == string(m.UID)
		fresh, err := r.authorizeK3sMutationBoundary(ctx, m, permit, &policy, true, cordoned)
		if err != nil {
			return retry, err
		}
		if !cordoned {
			if err := execution.Cordon(ctx, r.Client, fresh, string(m.UID), true); err != nil {
				return retry, err
			}
		}
		return retry, r.transition(ctx, m, "Draining", "K3sTargetCordonOwned")
	}
	if m.Status.K3sUpgradeCheckpoint != nil && m.Status.K3sUpgradeCheckpoint.MutationMayHaveStarted {
		return retry, r.observeK3s(ctx, m, permit, &policy, &node, true)
	}
	if m.Status.Phase == "Draining" || m.Status.Phase == "Blocked" && m.Status.ResumePhase == "Draining" {
		return retry, r.drainAndSubmitK3s(ctx, m, permit, &policy, &node)
	}
	return retry, r.abort(ctx, m, "UnsupportedK3sOperationPhase", false)
}

func (r *Reconciler) validateK3sSnapshot(ctx context.Context, permit protocol.MaintenancePermit, target *corev1.Node) error {
	if permit.K3sTransition == nil || target.Status.NodeInfo.KubeletVersion != permit.K3sTransition.CurrentNodeVersion || !nodeReady(target) {
		return errors.New("K3s target source version or readiness differs from the signed operation")
	}
	nodes := &corev1.NodeList{}
	if err := r.Reader.List(ctx, nodes); err != nil {
		return err
	}
	if len(nodes.Items) == 0 || len(nodes.Items) > protocol.MaxNodes {
		return errors.New("K3s node inventory is empty or exceeds protocol bounds")
	}
	converted := make([]protocol.Node, 0, len(nodes.Items))
	for i := range nodes.Items {
		n := &nodes.Items[i]
		converted = append(converted, protocol.Node{Name: n.Name, UID: string(n.UID), Ready: nodeReady(n), KubeletVersion: n.Status.NodeInfo.KubeletVersion, ControlPlane: safety.ControlPlane(n), Labels: n.Labels})
	}
	var found *protocol.Node
	for i := range converted {
		if converted[i].Name == target.Name && converted[i].UID == string(target.UID) {
			found = &converted[i]
			break
		}
	}
	if found == nil {
		return errors.New("signed K3s target is absent from the current node inventory")
	}
	return protocol.ValidateK3sUpgradeTransitionInventory(*permit.K3sTransition, *found, converted)
}

func (r *Reconciler) verifyK3sLiveIdentity(ctx context.Context, permit protocol.MaintenancePermit, node *corev1.Node, policy *operations.MaintenancePolicy, beforeSubmission bool) error {
	if string(node.UID) != permit.NodeUID {
		return errors.New("target Node UID changed")
	}
	var cluster corev1.Namespace
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: "kube-system"}, &cluster); err != nil || string(cluster.UID) != permit.ClusterUID {
		return errors.New("Kubernetes cluster UID changed")
	}
	if beforeSubmission && (node.Status.NodeInfo.KubeletVersion != permit.K3sTransition.CurrentNodeVersion || !nodeReady(node)) {
		return errors.New("live target Node is not at the authorized source version")
	}
	if policy.Spec.K3sUpgrade == nil || policy.Spec.K3sUpgrade.SUCNamespace == "" {
		return errors.New("K3s SUC policy is missing")
	}
	var controller appsv1.Deployment
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: policy.Spec.K3sUpgrade.SUCNamespace, Name: policy.Spec.K3sUpgrade.SUCControllerName}, &controller); err != nil {
		return fmt.Errorf("read configured SUC controller: %w", err)
	}
	if string(controller.UID) != policy.Spec.K3sUpgrade.SUCControllerUID || !deploymentImageDigest(&controller, policy.Spec.K3sUpgrade.SUCControllerImageDigest) || controller.Status.ObservedGeneration < controller.Generation || controller.Status.ReadyReplicas != 1 || controller.Spec.Replicas == nil || *controller.Spec.Replicas != 1 {
		return errors.New("SUC controller identity, digest, or readiness differs from the approved policy")
	}
	var deployments appsv1.DeploymentList
	if err := r.Reader.List(ctx, &deployments, client.InNamespace(policy.Spec.K3sUpgrade.SUCNamespace)); err != nil {
		return err
	}
	for i := range deployments.Items {
		candidate := &deployments.Items[i]
		if candidate.Name != controller.Name && candidate.Status.ReadyReplicas > 0 && labelsContainUpgradeController(candidate) {
			return errors.New("a conflicting K3s upgrade controller is active")
		}
	}
	return nil
}

// authorizeK3sMutationBoundary re-reads current authorization, policy,
// registration fencing, target identity, and the durable local reservation
// before a K3s mutation or resuming from an existing cordon.
func (r *Reconciler) authorizeK3sMutationBoundary(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, previousPolicy *operations.MaintenancePolicy, requireReservation, requireCordon bool) (*corev1.Node, error) {
	var current operations.NodeMaintenance
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: m.Name}, &current); err != nil {
		return nil, err
	}
	if current.UID != m.UID || current.Status.Sequence != m.Status.Sequence || !current.DeletionTimestamp.IsZero() ||
		current.Spec.Authorization != m.Spec.Authorization || current.Spec.Signature != m.Spec.Signature || current.Annotations[protocol.CancellationAnnotation] != "" {
		return nil, errors.New("K3s operation or authorization changed before mutation")
	}
	verifiedPermit, err := protocol.DecodeMaintenance(current.Spec.Command(), r.Keys)
	if err != nil || verifiedPermit.OperationID != permit.OperationID || verifiedPermit.FencingGeneration != permit.FencingGeneration || !verifiedPermit.Fresh(r.now()) {
		return nil, errors.New("K3s signed authorization is invalid or expired at the mutation boundary")
	}
	var policy operations.MaintenancePolicy
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: permit.Policy.Name}, &policy); err != nil {
		return nil, err
	}
	if previousPolicy == nil || policy.Spec.K3sUpgrade == nil || policy.UID != previousPolicy.UID || policy.Generation != permit.Policy.Generation || policy.Generation != previousPolicy.Generation ||
		policy.Spec.Suspended || !protocol.EvaluateMaintenanceAction(policy.Generation, policy.Spec.AllowedActions, protocol.UpgradeK3s).Allowed {
		return nil, errors.New("K3s policy or action authorization changed before mutation")
	}
	digest, err := policy.Spec.K3sUpgrade.Digest()
	if err != nil || digest != permit.PlanDigest {
		return nil, errors.New("K3s plan digest changed before mutation")
	}
	if !r.connectedForPermit(ctx, m.Namespace, permit) {
		return nil, errors.New("K3s registration Lease or fencing generation is not current at the mutation boundary")
	}
	held, err := r.slot(ctx, m.UID, false)
	if err != nil || !held {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("K3s durable maintenance reservation is not held at the mutation boundary")
	}
	var node corev1.Node
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: permit.NodeName}, &node); err != nil {
		return nil, err
	}
	if string(node.UID) != permit.NodeUID {
		return nil, errors.New("K3s target Node identity changed before mutation")
	}
	if requireReservation {
		if node.Labels[lifecycle.K3sUpgradeOperationLabel] != permit.OperationID {
			return nil, errors.New("K3s target reservation changed before mutation")
		}
	} else if node.Labels[lifecycle.K3sUpgradeOperationLabel] != "" {
		return nil, errors.New("K3s target was reserved before this operation")
	}
	if requireCordon {
		if !node.Spec.Unschedulable || node.Annotations[execution.OwnerAnnotation] != string(m.UID) {
			return nil, errors.New("K3s target is not cordoned by this operation")
		}
	} else if node.Spec.Unschedulable || node.Annotations[execution.OwnerAnnotation] != "" {
		return nil, errors.New("K3s target scheduling state changed before mutation")
	}
	if err := r.verifyK3sLiveIdentity(ctx, permit, &node, &policy, true); err != nil {
		return nil, err
	}
	if err := r.checkLeaseProtection(ctx); err != nil {
		return nil, err
	}
	return &node, nil
}

func (r *Reconciler) drainAndSubmitK3s(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, policy *operations.MaintenancePolicy, node *corev1.Node) error {
	if err := r.verifyK3sLiveIdentity(ctx, permit, node, policy, true); err != nil {
		return r.k3sRecoveryRequired(ctx, m, "K3sPreExecutionIdentityChanged")
	}
	candidates, safetyResult, err := r.Checker.Preflight(ctx, node, policy, m.Status.Evictions)
	if err != nil {
		return err
	}
	if !safetyResult.Allowed {
		return r.block(ctx, m, m.Status.Phase, safetyResult.Reason)
	}
	recovered, err := r.Checker.AllRecovered(ctx, m.Status.Evictions)
	if err != nil {
		return err
	}
	if !recovered.Allowed {
		return r.block(ctx, m, m.Status.Phase, recovered.Reason)
	}
	if len(candidates) != 0 {
		pod := &candidates[0]
		if pdb, err := r.Checker.PDB(ctx, pod); err != nil {
			return err
		} else if !pdb.Allowed {
			return r.block(ctx, m, m.Status.Phase, pdb.Reason)
		}
		workload, allowed, err := r.Checker.Workload(ctx, pod)
		if err != nil {
			return err
		}
		if !allowed.Allowed {
			return r.block(ctx, m, m.Status.Phase, allowed.Reason)
		}
		recorded := false
		for _, existing := range m.Status.Evictions {
			if existing.UID == string(pod.UID) {
				recorded = true
				break
			}
		}
		if !recorded {
			m.Status.Evictions = append(m.Status.Evictions, operations.EvictionRecord{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID), Workload: workload})
			return r.checkpoint(ctx, m, "K3sWorkloadEvictionIntent", string(pod.UID))
		}
		if pod.DeletionTimestamp != nil {
			return nil // wait for the already accepted eviction to finish
		}
		var freshPod corev1.Pod
		if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: pod.Namespace, Name: pod.Name}, &freshPod); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		if freshPod.UID != pod.UID || freshPod.Spec.NodeName != permit.NodeName {
			return errors.New("K3s workload identity or placement changed before eviction")
		}
		if freshPod.DeletionTimestamp != nil {
			return nil
		}
		if pdb, err := r.Checker.PDB(ctx, &freshPod); err != nil {
			return err
		} else if !pdb.Allowed {
			return r.block(ctx, m, m.Status.Phase, pdb.Reason)
		}
		if _, allowed, err := r.Checker.Workload(ctx, &freshPod); err != nil {
			return err
		} else if !allowed.Allowed {
			return r.block(ctx, m, m.Status.Phase, allowed.Reason)
		}
		if _, err := r.authorizeK3sEvictionBoundary(ctx, m, permit, policy, node); err != nil {
			return err
		}
		if err := r.Evictor.Evict(ctx, &freshPod, max(1, policy.Spec.GracePeriodSeconds)); err != nil {
			if apierrors.IsTooManyRequests(err) {
				return r.block(ctx, m, m.Status.Phase, "EvictionPDBBlocked")
			}
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		return r.checkpoint(ctx, m, "K3sWorkloadEvictionAccepted", string(pod.UID))
	}
	// Persist mutation intent before the Plan API request. The Plan is
	// deterministic and single-node; admission keeps its native Job paused
	// until a second durable checkpoint records the exact Job UID.
	cp := m.Status.K3sUpgradeCheckpoint.DeepCopy()
	if cp.Phase == protocol.K3sCheckpointReserved {
		cp.Phase = protocol.K3sCheckpointPlanSubmission
		cp.MutationMayHaveStarted = true
		if err := r.storeK3sCheckpoint(ctx, m, cp, "K3sPlanSubmissionIntent"); err != nil {
			return err
		}
		return r.transition(ctx, m, "Executing", "K3sPlanSubmissionIntent")
	}
	if cp.Phase != protocol.K3sCheckpointPlanSubmission {
		return fmt.Errorf("K3s Plan submission is not safe from checkpoint phase %s", cp.Phase)
	}
	plan, err := r.expectedK3sPlan(ctx, permit, *policy.Spec.K3sUpgrade, node)
	if err != nil {
		return r.k3sRecoveryRequired(ctx, m, "K3sPlanReconstructionFailed")
	}
	if err := r.createOrRecoverK3sPlan(ctx, m, permit, policy, plan); err != nil {
		return err
	}
	gotPlan, err := r.K3sDynamic.Resource(k3sSUCPlans).Namespace(plan.Metadata.Namespace).Get(ctx, plan.Metadata.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	live := *gotPlan
	if err := compareK3sPlan(&live, plan); err != nil {
		return r.k3sRecoveryRequired(ctx, m, "K3sPlanAdmissionMismatch")
	}
	cp = m.Status.K3sUpgradeCheckpoint.DeepCopy()
	cp.Phase = protocol.K3sCheckpointPlanSubmitted
	cp.PlanUID = string(live.GetUID())
	return r.storeK3sCheckpoint(ctx, m, cp, "K3sNativePlanAdmitted")
}

// authorizeK3sEvictionBoundary repeats live identity, reservation, policy,
// workload, and PDB checks immediately before the only workload mutation.
func (r *Reconciler) authorizeK3sEvictionBoundary(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, policy *operations.MaintenancePolicy, node *corev1.Node) (*corev1.Node, error) {
	var current operations.NodeMaintenance
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: m.Name}, &current); err != nil {
		return nil, err
	}
	if current.UID != m.UID || current.Status.Sequence != m.Status.Sequence || current.Annotations[protocol.CancellationAnnotation] != "" || !current.DeletionTimestamp.IsZero() ||
		current.Spec.Authorization != m.Spec.Authorization || current.Spec.Signature != m.Spec.Signature {
		return nil, errors.New("K3s eviction intent changed before the disruption boundary")
	}
	currentPermit, err := protocol.DecodeMaintenance(current.Spec.Command(), r.Keys)
	if err != nil || currentPermit.OperationID != permit.OperationID || currentPermit.FencingGeneration != permit.FencingGeneration || !currentPermit.Fresh(r.now()) {
		return nil, errors.New("K3s eviction authorization is invalid or expired at the disruption boundary")
	}
	var currentPolicy operations.MaintenancePolicy
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: permit.Policy.Name}, &currentPolicy); err != nil {
		return nil, err
	}
	if currentPolicy.UID != policy.UID || currentPolicy.Generation != policy.Generation || currentPolicy.Spec.Suspended || currentPolicy.Spec.K3sUpgrade == nil || !protocol.EvaluateMaintenanceAction(currentPolicy.Generation, currentPolicy.Spec.AllowedActions, protocol.UpgradeK3s).Allowed {
		return nil, errors.New("K3s eviction policy changed before the disruption boundary")
	}
	currentPlanDigest, err := currentPolicy.Spec.K3sUpgrade.Digest()
	if err != nil || currentPlanDigest != permit.PlanDigest {
		return nil, errors.New("K3s eviction plan changed before the disruption boundary")
	}
	var live corev1.Node
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: permit.NodeName}, &live); err != nil {
		return nil, err
	}
	if string(live.UID) != permit.NodeUID || string(node.UID) != permit.NodeUID || live.Annotations[execution.OwnerAnnotation] != string(m.UID) || !live.Spec.Unschedulable || live.Labels[lifecycle.K3sUpgradeOperationLabel] != permit.OperationID {
		return nil, errors.New("K3s eviction target identity or reservation changed")
	}
	held, err := r.slot(ctx, m.UID, false)
	if err != nil || !held {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("K3s eviction lost its durable maintenance slot")
	}
	if candidates, safe, err := r.Checker.Preflight(ctx, &live, &currentPolicy, m.Status.Evictions); err != nil {
		return nil, err
	} else if !safe.Allowed {
		return nil, fmt.Errorf("K3s workload safety changed before eviction: %s", safe.Reason)
	} else {
		for i := range candidates {
			pdb, err := r.Checker.PDB(ctx, &candidates[i])
			if err != nil {
				return nil, err
			}
			if !pdb.Allowed {
				return nil, fmt.Errorf("K3s workload PDB blocks eviction: %s", pdb.Reason)
			}
		}
	}
	if ready, err := r.Checker.NodeReady(ctx, &live); err != nil {
		return nil, err
	} else if !ready.Allowed {
		return nil, fmt.Errorf("K3s eviction target is not healthy: %s", ready.Reason)
	}
	if !r.connectedForPermit(ctx, m.Namespace, currentPermit) {
		return nil, errors.New("K3s eviction requires a connected hub and fresh authorization")
	}
	if err := r.checkLeaseProtection(ctx); err != nil {
		return nil, err
	}
	return &live, nil
}

func (r *Reconciler) observeK3s(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, policy *operations.MaintenancePolicy, node *corev1.Node, connected bool) error {
	cp := m.Status.K3sUpgradeCheckpoint
	if cp == nil || !cp.MutationMayHaveStarted {
		return fmt.Errorf("K3s execution observation has no durable mutation intent")
	}
	if r.now().After(permit.IssuedAt.Add(policy.Spec.K3sUpgrade.Timeout)) && cp.Phase != protocol.K3sCheckpointCompleted && cp.Phase != protocol.K3sCheckpointWorkloadRecovery {
		return r.k3sRecoveryRequired(ctx, m, "K3sExecutionTimedOutOutcomeUnknown")
	}
	if cp.Phase == protocol.K3sCheckpointWorkloadRecovery {
		if m.Status.Phase == "VerifyingWorkloads" {
			return r.transition(ctx, m, "Uncordoning", "K3sRecoveryVerified")
		}
		if node.Status.NodeInfo.KubeletVersion != permit.K3sTransition.TargetVersion {
			return r.k3sRecoveryRequired(ctx, m, "K3sRecoveryVersionChanged")
		}
		ready, err := r.Checker.NodeReady(ctx, node)
		if err != nil {
			return err
		}
		if !ready.Allowed {
			return r.k3sRecoveryRequired(ctx, m, ready.Reason)
		}
		if err := r.verifyK3sControlPlaneHealth(ctx, permit, node); err != nil {
			return r.k3sRecoveryRequired(ctx, m, "K3sControlPlaneRecoveryUnverified")
		}
		recovered, err := r.Checker.AllRecovered(ctx, m.Status.Evictions)
		if err != nil {
			return err
		}
		if !recovered.Allowed {
			return r.k3sRecoveryRequired(ctx, m, recovered.Reason)
		}
		var livePlan *unstructured.Unstructured
		gotPlan, getErr := r.K3sDynamic.Resource(k3sSUCPlans).Namespace(policy.Spec.K3sUpgrade.SUCNamespace).Get(ctx, cp.PlanName, metav1.GetOptions{})
		if getErr == nil {
			livePlan = gotPlan
		} else if !apierrors.IsNotFound(getErr) {
			return getErr
		}
		if err := r.cleanupK3s(ctx, m, permit, policy, node, livePlan); err != nil {
			return err
		}
		next := m.Status.K3sUpgradeCheckpoint.DeepCopy()
		next.Phase, next.CleanupCompleted = protocol.K3sCheckpointCompleted, true
		if err := r.storeK3sCheckpoint(ctx, m, next, "K3sCleanupAndRecoveryVerified"); err != nil {
			return err
		}
		m.Status.Outcome = "Succeeded"
		return r.transition(ctx, m, "Succeeded", "K3sUpgradeVerified")
	}
	if cp.Phase == protocol.K3sCheckpointPlanSubmission {
		if !connected {
			if permit.Fresh(r.now()) {
				return nil
			}
			return r.k3sRecoveryRequired(ctx, m, "K3sPlanSubmissionAuthorizationExpiredWhileDisconnected")
		}
		if !permit.Fresh(r.now()) {
			return r.k3sRecoveryRequired(ctx, m, "K3sPlanSubmissionAuthorizationExpired")
		}
		// A prior create may have received a lost acknowledgement. A GET is
		// always performed before retrying; deterministic Plan naming plus API
		// create uniqueness prevents a second native operation.
		plan, err := r.expectedK3sPlan(ctx, permit, *policy.Spec.K3sUpgrade, node)
		if err != nil {
			return r.k3sRecoveryRequired(ctx, m, "K3sPlanReconstructionFailed")
		}
		if err := r.verifyK3sLiveIdentity(ctx, permit, node, policy, true); err != nil {
			return err // controller rollout/readiness is transient; do not convert it to an upgrade failure.
		}
		if err := r.createOrRecoverK3sPlan(ctx, m, permit, policy, plan); err != nil {
			return err
		}
		gotPlan, err := r.K3sDynamic.Resource(k3sSUCPlans).Namespace(plan.Metadata.Namespace).Get(ctx, plan.Metadata.Name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		live := *gotPlan
		if err := compareK3sPlan(&live, plan); err != nil {
			return r.k3sRecoveryRequired(ctx, m, "K3sPlanAdmissionMismatch")
		}
		next := cp.DeepCopy()
		next.Phase, next.PlanUID = protocol.K3sCheckpointPlanSubmitted, string(live.GetUID())
		return r.storeK3sCheckpoint(ctx, m, next, "K3sNativePlanAdmitted")
	}
	plan, err := r.expectedK3sPlan(ctx, permit, *policy.Spec.K3sUpgrade, node)
	if err != nil {
		return r.k3sRecoveryRequired(ctx, m, "K3sPlanReconstructionFailed")
	}
	gotPlan, err := r.K3sDynamic.Resource(k3sSUCPlans).Namespace(plan.Metadata.Namespace).Get(ctx, plan.Metadata.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return r.k3sRecoveryRequired(ctx, m, "K3sPlanDisappearedAfterMutationIntent")
		}
		return err
	}
	livePlan := *gotPlan
	if err := compareK3sPlan(&livePlan, plan); err != nil || cp.PlanUID == "" || cp.PlanUID != string(livePlan.GetUID()) {
		return r.k3sRecoveryRequired(ctx, m, "K3sPlanIdentityChanged")
	}
	var jobs batchv1.JobList
	if err := r.Reader.List(ctx, &jobs, client.InNamespace(policy.Spec.K3sUpgrade.SUCNamespace), client.MatchingLabels{lifecycle.SUCJobPlanLabel: plan.Metadata.Name}); err != nil {
		return err
	}
	if len(jobs.Items) > 1 {
		return r.k3sRecoveryRequired(ctx, m, "MultipleNativeK3sJobsObserved")
	}
	if cp.Phase == protocol.K3sCheckpointPlanSubmitted {
		if len(jobs.Items) == 0 {
			return nil
		}
		job := &jobs.Items[0]
		if err := r.verifyK3sPausedJob(ctx, permit, policy, node, &livePlan, job); err != nil {
			return r.k3sRecoveryRequired(ctx, m, "NativeK3sJobAdmissionMismatch")
		}
		next := cp.DeepCopy()
		next.Phase, next.JobName, next.JobUID = protocol.K3sCheckpointJobAdmitted, job.Name, string(job.UID)
		return r.storeK3sCheckpoint(ctx, m, next, "K3sNativeJobIdentityCheckpointed")
	}
	if cp.Phase == protocol.K3sCheckpointJobAdmitted {
		if len(jobs.Items) != 1 || jobs.Items[0].Name != cp.JobName || string(jobs.Items[0].UID) != cp.JobUID {
			return r.k3sRecoveryRequired(ctx, m, "AdmittedK3sJobIdentityChanged")
		}
		// The signed action and exact native Job UID are already durable. SUC's
		// own admission check still bounds its start by permit expiry; once
		// admitted, continuing this authorized operation does not require a new
		// hub command and may safely proceed during a transient hub outage.
		next := cp.DeepCopy()
		next.Phase = protocol.K3sCheckpointExecuting
		return r.storeK3sCheckpoint(ctx, m, next, "K3sNativeExecutionIntentPersisted")
	}
	if cp.Phase == protocol.K3sCheckpointExecuting || cp.Phase == protocol.K3sCheckpointNodeReconnecting || cp.Phase == protocol.K3sCheckpointOutcomeUnknown || cp.Phase == protocol.K3sCheckpointRecoveryRequired {
		if len(jobs.Items) != 1 || jobs.Items[0].Name != cp.JobName || string(jobs.Items[0].UID) != cp.JobUID {
			return r.k3sRecoveryRequired(ctx, m, "NativeK3sJobMissingOrReplaced")
		}
		job := &jobs.Items[0]
		if jobFailed(job) {
			return r.k3sRecoveryRequired(ctx, m, "NativeK3sJobFailed")
		}
		if !jobComplete(job) {
			if cp.Phase == protocol.K3sCheckpointExecuting {
				next := cp.DeepCopy()
				next.Phase = protocol.K3sCheckpointNodeReconnecting
				return r.storeK3sCheckpoint(ctx, m, next, "K3sNativeExecutionObserved")
			}
			return nil
		}
		ready, err := r.Checker.NodeReady(ctx, node)
		if err != nil {
			return err
		}
		nodeReadyNow := ready.Allowed
		version := node.Status.NodeInfo.KubeletVersion
		if !nodeReadyNow || version == permit.K3sTransition.CurrentNodeVersion {
			return nil
		}
		if version != permit.K3sTransition.TargetVersion {
			return r.k3sRecoveryRequired(ctx, m, "K3sJobCompleteButNodeVersionOrReadinessUnverified")
		}
		if err := r.verifyK3sControlPlaneHealth(ctx, permit, node); err != nil {
			return r.k3sRecoveryRequired(ctx, m, "K3sControlPlaneRecoveryUnverified")
		}
		outcome, err := lifecycle.ObserveK3sSUCObjects(plan, cp.PlanUID, cp.JobUID, &livePlan, job, node)
		if err != nil || outcome != lifecycle.K3sSUCOutcomeSucceeded {
			return r.k3sRecoveryRequired(ctx, m, "K3sNativeCompletionEvidenceInvalid")
		}
		next := cp.DeepCopy()
		next.Phase, next.RunningVersion, next.NodeReady, next.ControlPlaneHealthy = protocol.K3sCheckpointVerifying, version, true, true
		if err := r.storeK3sCheckpoint(ctx, m, next, "K3sRunningVersionAndControlPlaneVerified"); err != nil {
			return err
		}
		return r.transition(ctx, m, "VerifyingNode", "K3sRunningVersionAndControlPlaneVerified")
	}
	if cp.Phase == protocol.K3sCheckpointVerifying {
		if node.Status.NodeInfo.KubeletVersion != permit.K3sTransition.TargetVersion || !nodeReady(node) {
			return r.k3sRecoveryRequired(ctx, m, "K3sPostUpgradeNodeUnhealthy")
		}
		if err := r.verifyK3sControlPlaneHealth(ctx, permit, node); err != nil {
			return r.k3sRecoveryRequired(ctx, m, "K3sControlPlaneRecoveryUnverified")
		}
		recovered, err := r.Checker.AllRecovered(ctx, m.Status.Evictions)
		if err != nil {
			return err
		}
		if !recovered.Allowed {
			return r.k3sRecoveryRequired(ctx, m, recovered.Reason)
		}
		next := cp.DeepCopy()
		next.Phase, next.WorkloadsRecovered = protocol.K3sCheckpointWorkloadRecovery, true
		next.NodeReady, next.ControlPlaneHealthy, next.RunningVersion = true, true, permit.K3sTransition.TargetVersion
		if err := r.storeK3sCheckpoint(ctx, m, next, "K3sWorkloadsRecovered"); err != nil {
			return err
		}
		return r.transition(ctx, m, "VerifyingWorkloads", "K3sWorkloadsRecovered")
	}
	if cp.Phase == protocol.K3sCheckpointCompleted {
		m.Status.Outcome = "Succeeded"
		return r.transition(ctx, m, "Succeeded", "K3sUpgradeVerified")
	}
	return fmt.Errorf("K3s execution checkpoint %s requires manual recovery; native upgrade will not be resubmitted", cp.Phase)
}

func (r *Reconciler) initializeK3sCheckpoint(m *operations.NodeMaintenance, permit protocol.MaintenancePermit, policy protocol.K3sUpgradePolicy) error {
	if m.Status.K3sUpgradeCheckpoint != nil || permit.K3sTransition == nil {
		return errors.New("K3s checkpoint is already initialized or transition missing")
	}
	digest, err := policy.Digest()
	if err != nil || digest != permit.PlanDigest {
		return errors.New("K3s policy digest does not match signed command")
	}
	plan, err := lifecycle.BuildK3sSUCPlan(lifecycle.K3sSUCPlanRequest{
		OperationID: permit.OperationID, ClusterUID: permit.ClusterUID, Namespace: policy.SUCNamespace,
		NodeName: permit.NodeName, NodeUID: permit.NodeUID, Transition: *permit.K3sTransition,
		UpstreamUpgradeImage: policy.UpstreamImage, UpgradeImage: policy.UpgradeImage,
		SUCControllerName: policy.SUCControllerName, SUCControllerUID: policy.SUCControllerUID,
		SUCControllerImageDigest: policy.SUCControllerImageDigest, RancherManaged: boolPointer(false),
	})
	if err != nil {
		return err
	}
	imageDigest := strings.TrimPrefix(policy.UpgradeImage[strings.LastIndex(policy.UpgradeImage, "@")+1:], "sha256:")
	m.Status.K3sUpgradeCheckpoint = &protocol.K3sUpgradeCheckpoint{
		PlanDigest: digest, NodeUID: permit.NodeUID, Phase: protocol.K3sCheckpointReserved,
		Sequence: 1, UpdatedAt: metav1.NewTime(k3sCheckpointTimestamp(r.now(), time.Time{})),
		PlanName: plan.Metadata.Name, TargetVersion: permit.K3sTransition.TargetVersion,
		ArtifactDigest: imageDigest, SUCControllerUID: policy.SUCControllerUID,
	}
	if err := m.Status.K3sUpgradeCheckpoint.Validate(); err != nil {
		m.Status.K3sUpgradeCheckpoint = nil
		return err
	}
	return nil
}

func (r *Reconciler) storeK3sCheckpoint(ctx context.Context, m *operations.NodeMaintenance, next *protocol.K3sUpgradeCheckpoint, reason string) error {
	previous := m.Status.K3sUpgradeCheckpoint
	if previous == nil {
		return errors.New("K3s checkpoint update has no persisted predecessor")
	}
	next.Sequence = previous.Sequence + 1
	next.UpdatedAt = metav1.NewTime(k3sCheckpointTimestamp(r.now(), previous.UpdatedAt.Time))
	if err := protocol.ValidateK3sUpgradeCheckpointAdvance(*previous, *next); err != nil {
		return err
	}
	m.Status.K3sUpgradeCheckpoint = next
	if err := r.checkpoint(ctx, m, reason, next.JobUID); err != nil {
		m.Status.K3sUpgradeCheckpoint = previous
		return err
	}
	return nil
}

func (r *Reconciler) k3sRecoveryRequired(ctx context.Context, m *operations.NodeMaintenance, reason string) error {
	if m.Status.K3sUpgradeCheckpoint != nil {
		cp := m.Status.K3sUpgradeCheckpoint.DeepCopy()
		if cp.Phase != protocol.K3sCheckpointRecoveryRequired && cp.Phase != protocol.K3sCheckpointManualIntervention && cp.Phase != protocol.K3sCheckpointCompleted && cp.Phase != protocol.K3sCheckpointFailed {
			if cp.Phase == protocol.K3sCheckpointReserved && !cp.MutationMayHaveStarted {
				// Original scheduling state is already durable before cordon intent.
				// Even an untouched target must pass verified restoration.
				m.Status.Outcome, m.Status.FailureReason = "Failed", reason
				return r.transition(ctx, m, "RecoveryRequired", reason)
			}
			cp.Phase = protocol.K3sCheckpointRecoveryRequired
			cp.MutationMayHaveStarted = true
			if err := r.storeK3sCheckpoint(ctx, m, cp, reason); err != nil {
				return err
			}
		}
	}
	m.Status.Outcome, m.Status.FailureReason = "Failed", reason
	if m.Status.OriginalUnschedulable != nil {
		if m.Status.Phase != "RecoveryRequired" {
			return r.transition(ctx, m, "RecoveryRequired", reason)
		}
		return nil
	}
	return r.transition(ctx, m, "Failed", reason)
}

// Reconstruct the reserved identity from the signed permit and pinned policy.
// Recheck it after a restart and before signing, including the gap between
// persisting Failed on the checkpoint and terminating the operation.
func (r *Reconciler) verifyK3sPreNative(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, node *corev1.Node) error {
	cp := m.Status.K3sUpgradeCheckpoint
	if cp == nil || cp.Validate() != nil || m.Status.OriginalUnschedulable == nil || *m.Status.OriginalUnschedulable ||
		r.K3sDynamic == nil || permit.K3sTransition == nil || node.Name != permit.NodeName {
		return errors.New("pre-native K3s recovery is not proven safe")
	}
	if held, err := r.slot(ctx, m.UID, false); err != nil || !held {
		return errors.New("pre-native K3s recovery requires the local slot")
	}
	var policy operations.MaintenancePolicy
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: permit.Policy.Name}, &policy); err != nil {
		return err
	}
	if string(policy.UID) != permit.Policy.UID || policy.Generation != permit.Policy.Generation || policy.Spec.Suspended ||
		policy.Spec.K3sUpgrade == nil || policy.Spec.K3sUpgrade.TargetVersion != permit.K3sTransition.TargetVersion ||
		!protocol.EvaluateMaintenanceAction(policy.Generation, policy.Spec.AllowedActions, protocol.UpgradeK3s).Allowed {
		return errors.New("pre-native K3s recovery policy changed")
	}
	var initial operations.NodeMaintenance
	if err := r.initializeK3sCheckpoint(&initial, permit, *policy.Spec.K3sUpgrade); err != nil {
		return err
	}
	expected := initial.Status.K3sUpgradeCheckpoint
	expected.UpdatedAt = cp.UpdatedAt
	if cp.Phase == protocol.K3sCheckpointFailed {
		expected.Phase, expected.Sequence = protocol.K3sCheckpointFailed, 2
	}
	if *cp != *expected || (protocol.TerminalPhase(m.Status.Phase) && cp.Phase != protocol.K3sCheckpointFailed) {
		return errors.New("unexpected K3s pre-native checkpoint")
	}
	if err := r.verifyK3sLiveIdentity(ctx, permit, node, &policy, true); err != nil {
		return err
	}
	_, reserved := node.Labels[lifecycle.K3sUpgradeOperationLabel]
	if _, found := node.Labels[lifecycle.SUCPlanLabelPrefix+cp.PlanName]; found || (cp.Phase == protocol.K3sCheckpointFailed && reserved) {
		return errors.New("unexpected K3s execution or reservation label")
	}
	namespace := policy.Spec.K3sUpgrade.SUCNamespace
	_, err := r.K3sDynamic.Resource(k3sSUCPlans).Namespace(namespace).Get(ctx, cp.PlanName, metav1.GetOptions{})
	if err == nil {
		return errors.New("uncheckpointed SUC Plan exists")
	}
	if !apierrors.IsNotFound(err) {
		return err
	}
	var jobs batchv1.JobList
	if err := r.Reader.List(ctx, &jobs, client.InNamespace(namespace), client.MatchingLabels{lifecycle.SUCJobPlanLabel: cp.PlanName}); err != nil {
		return err
	}
	if len(jobs.Items) != 0 {
		return errors.New("uncheckpointed SUC Job exists")
	}
	return r.verifyNoConflictingSUCPlan(ctx, namespace, node, "")
}

func (r *Reconciler) recoverK3sBeforeNativeMutation(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, node *corev1.Node) error {
	if err := r.verifyK3sPreNative(ctx, m, permit, node); err != nil {
		return err
	}
	cp := m.Status.K3sUpgradeCheckpoint
	if cp.Phase == protocol.K3sCheckpointFailed {
		if m.Status.Phase != "Uncordoning" || m.Status.Reason != "K3sPreNativeRecoveryVerified" {
			return errors.New("missing durable K3s recovery proof")
		}
		if err := r.verifyLocalSafetyRestoration(ctx, m); err != nil {
			return err
		}
		m.Status.Outcome, m.Status.FailureReason = "Failed", "K3sNativeMutationNotStarted"
		return r.transition(ctx, m, "Failed", "K3sPreNativeRecoveryVerified")
	}
	if m.Status.Phase != "Uncordoning" {
		return r.transition(ctx, m, "Uncordoning", "K3sPreNativeRecoveryIntent")
	}
	// Preflighting never grants authority to change the Node. Cleanup is
	// limited to operations with a durable cordon intent.
	cordonIntent := false
	for _, event := range m.Status.Events {
		if event.Phase == "Cordoning" {
			cordonIntent = true
			break
		}
	}
	if cordonIntent {
		if err := r.restoreK3sOwnedNode(ctx, m, permit); err != nil {
			return err
		}
	} else if _, reserved := node.Labels[lifecycle.K3sUpgradeOperationLabel]; reserved || len(m.Status.Evictions) != 0 {
		return errors.New("unexpected reservation or eviction before K3s cordon intent")
	}
	if err := r.verifyLocalSafetyRestoration(ctx, m); err != nil {
		return err
	}
	next := cp.DeepCopy()
	next.Phase = protocol.K3sCheckpointFailed
	return r.storeK3sCheckpoint(ctx, m, next, "K3sPreNativeRecoveryVerified")
}

func (r *Reconciler) restoreK3sOwnedNode(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit) error {
	var current corev1.Node
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: permit.NodeName}, &current); err != nil {
		return err
	}
	if string(current.UID) != permit.NodeUID {
		return errors.New("pre-native K3s recovery target UID changed")
	}
	if ready, err := r.Checker.NodeReady(ctx, &current); err != nil {
		return err
	} else if !ready.Allowed {
		return fmt.Errorf("pre-native K3s recovery waits for node health: %s", ready.Reason)
	}
	if recovered, err := r.Checker.AllRecovered(ctx, m.Status.Evictions); err != nil {
		return err
	} else if !recovered.Allowed {
		return fmt.Errorf("pre-native K3s recovery waits for workload recovery: %s", recovered.Reason)
	}
	if reservation := current.Labels[lifecycle.K3sUpgradeOperationLabel]; reservation != "" && reservation != permit.OperationID {
		return errors.New("pre-native K3s recovery found a foreign node reservation")
	}
	owner := current.Annotations[execution.OwnerAnnotation]
	if current.Spec.Unschedulable && owner != string(m.UID) || !current.Spec.Unschedulable && owner != "" {
		return errors.New("pre-native K3s recovery cannot prove cordon ownership")
	}
	if !permit.Fresh(r.now()) {
		return errors.New("K3s authorization expired before reservation cleanup")
	}
	if current.Labels[lifecycle.K3sUpgradeOperationLabel] == permit.OperationID {
		labels := make(map[string]string, len(current.Labels))
		for key, value := range current.Labels {
			labels[key] = value
		}
		delete(labels, lifecycle.K3sUpgradeOperationLabel)
		if err := patchK3sNodeLabels(ctx, r.Client, &current, labels); err != nil {
			return err
		}
	}
	var after corev1.Node
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: permit.NodeName}, &after); err != nil {
		return err
	}
	if string(after.UID) != permit.NodeUID || after.Labels[lifecycle.K3sUpgradeOperationLabel] != "" {
		return errors.New("pre-native K3s node reservation removal is unverified")
	}
	if after.Spec.Unschedulable {
		if after.Annotations[execution.OwnerAnnotation] != string(m.UID) || !permit.Fresh(r.now()) {
			return errors.New("pre-native K3s recovery will not clear a foreign cordon")
		}
		if err := execution.Cordon(ctx, r.Client, &after, string(m.UID), false); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) expectedK3sPlan(ctx context.Context, permit protocol.MaintenancePermit, policy protocol.K3sUpgradePolicy, node *corev1.Node) (lifecycle.K3sSUCPlan, error) {
	var cluster corev1.Namespace
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: "kube-system"}, &cluster); err != nil || string(cluster.UID) != permit.ClusterUID {
		return lifecycle.K3sSUCPlan{}, errors.New("Kubernetes cluster UID changed")
	}
	if string(node.UID) != permit.NodeUID {
		return lifecycle.K3sSUCPlan{}, errors.New("K3s target Node UID changed")
	}
	var reserved corev1.NodeList
	if err := r.Reader.List(ctx, &reserved, client.MatchingLabels{lifecycle.K3sUpgradeOperationLabel: permit.OperationID}); err != nil {
		return lifecycle.K3sSUCPlan{}, err
	}
	if len(reserved.Items) != 1 || reserved.Items[0].Name != node.Name || string(reserved.Items[0].UID) != permit.NodeUID {
		return lifecycle.K3sSUCPlan{}, errors.New("K3s operation label is not uniquely reserved on the signed Node UID")
	}
	plan, err := lifecycle.BuildK3sSUCPlan(lifecycle.K3sSUCPlanRequest{
		OperationID: permit.OperationID, ClusterUID: permit.ClusterUID, Namespace: policy.SUCNamespace,
		NodeName: node.Name, NodeUID: string(node.UID), Transition: *permit.K3sTransition,
		UpstreamUpgradeImage: policy.UpstreamImage, UpgradeImage: policy.UpgradeImage,
		SUCControllerName: policy.SUCControllerName, SUCControllerUID: policy.SUCControllerUID,
		SUCControllerImageDigest: policy.SUCControllerImageDigest, RancherManaged: boolPointer(false),
	})
	if err != nil {
		return lifecycle.K3sSUCPlan{}, err
	}
	if err := r.verifyNoConflictingSUCPlan(ctx, policy.SUCNamespace, node, plan.Metadata.Name); err != nil {
		return lifecycle.K3sSUCPlan{}, err
	}
	return plan, nil
}

func (r *Reconciler) verifyNoConflictingSUCPlan(ctx context.Context, namespace string, node *corev1.Node, ownPlanName string) error {
	plans, err := r.K3sDynamic.Resource(k3sSUCPlans).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list native SUC Plans before K3s execution: %w", err)
	}
	for i := range plans.Items {
		plan := &plans.Items[i]
		if plan.GetName() == ownPlanName {
			continue
		}
		matches, err := lifecycle.K3sSUCPlanSelectsNode(plan, node)
		if err != nil {
			return fmt.Errorf("cannot safely evaluate existing SUC Plan %s: %w", plan.GetName(), err)
		}
		if matches {
			return fmt.Errorf("existing SUC Plan %s may select the reserved K3s target", plan.GetName())
		}
	}
	return nil
}

func (r *Reconciler) createOrRecoverK3sPlan(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, policy *operations.MaintenancePolicy, plan lifecycle.K3sSUCPlan) error {
	resource := r.K3sDynamic.Resource(k3sSUCPlans).Namespace(plan.Metadata.Namespace)
	gotExisting, err := resource.Get(ctx, plan.Metadata.Name, metav1.GetOptions{})
	if err == nil {
		return compareK3sPlan(gotExisting, plan)
	}
	if !apierrors.IsNotFound(err) {
		return err
	}
	// Plan creation starts the native upgrade side effect. Keep this check at
	// the API mutation boundary; deterministic Plan identity and the existing
	// paused-Job checkpoint checks remain separate requirements.
	if _, err := r.authorizeK3sMutationBoundary(ctx, m, permit, policy, true, true); err != nil {
		return err
	}
	data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&plan)
	if err != nil {
		return err
	}
	_, err = resource.Create(ctx, &unstructured.Unstructured{Object: data}, metav1.CreateOptions{})
	if err == nil || apierrors.IsAlreadyExists(err) {
		// The API response can be lost after persistence. Always re-read and
		// compare the immutable operation-bound object before advancing.
		live, getErr := resource.Get(ctx, plan.Metadata.Name, metav1.GetOptions{})
		if getErr != nil {
			return getErr
		}
		return compareK3sPlan(live, plan)
	}
	return err
}

func compareK3sPlan(actual *unstructured.Unstructured, expected lifecycle.K3sSUCPlan) error {
	data, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	want := &unstructured.Unstructured{}
	if err := json.Unmarshal(data, &want.Object); err != nil {
		return err
	}
	if actual.GetAPIVersion() != want.GetAPIVersion() || actual.GetKind() != want.GetKind() || actual.GetName() != want.GetName() || actual.GetNamespace() != want.GetNamespace() || strings.TrimSpace(string(mustJSON(actual.Object["spec"]))) != strings.TrimSpace(string(mustJSON(want.Object["spec"]))) {
		return errors.New("live SUC Plan differs from the exact operation-bound plan")
	}
	if !equalStringMaps(actual.GetLabels(), want.GetLabels()) || !equalStringMaps(actual.GetAnnotations(), want.GetAnnotations()) {
		return errors.New("live SUC Plan labels or annotations differ from the signed operation")
	}
	return nil
}

func (r *Reconciler) verifyK3sPausedJob(ctx context.Context, permit protocol.MaintenancePermit, policy *operations.MaintenancePolicy, node *corev1.Node, plan *unstructured.Unstructured, job *batchv1.Job) error {
	if job.Spec.Parallelism == nil || *job.Spec.Parallelism != 0 || job.Spec.BackoffLimit == nil || *job.Spec.BackoffLimit != 0 {
		return errors.New("native SUC Job is not paused with retries disabled")
	}
	if err := r.verifyK3sLiveIdentity(ctx, permit, node, policy, false); err != nil {
		return err
	}
	if job.Labels[lifecycle.SUCJobPlanLabel] != plan.GetName() || job.Annotations[lifecycle.KordexOperationAnnotation] != permit.OperationID {
		return errors.New("native SUC Job operation or Plan identity changed")
	}
	expected, err := r.expectedK3sPlan(ctx, permit, *policy.Spec.K3sUpgrade, node)
	if err != nil {
		return err
	}
	latestHash, found, err := unstructured.NestedString(plan.Object, "status", "latestHash")
	if err != nil || !found || latestHash == "" {
		return errors.New("native SUC Plan has no observed latestHash for its Job")
	}
	if err := lifecycle.ValidateK3sSUCJob(expected, latestHash, policy.Spec.K3sUpgrade.SUCControllerName, node, job, false, ""); err != nil {
		return fmt.Errorf("native paused Job differs from the verified SUC execution profile: %w", err)
	}
	return nil
}

func (r *Reconciler) verifyK3sControlPlaneHealth(ctx context.Context, permit protocol.MaintenancePermit, target *corev1.Node) error {
	if r.Checker.API == nil || r.Checker.API.Ready(ctx) != nil {
		return errors.New("Kubernetes API health is unavailable")
	}
	var nodes corev1.NodeList
	if err := r.Reader.List(ctx, &nodes); err != nil {
		return err
	}
	servers := 0
	versions := make([]string, 0, len(permit.K3sTransition.ControlPlaneVersions))
	for i := range nodes.Items {
		node := &nodes.Items[i]
		if !safety.ControlPlane(node) {
			continue
		}
		servers++
		ready, err := r.Checker.NodeReady(ctx, node)
		if err != nil || !ready.Allowed {
			return fmt.Errorf("K3s control-plane node %s is not ready", node.Name)
		}
		versions = append(versions, node.Status.NodeInfo.KubeletVersion)
	}
	if servers == 0 || servers != len(permit.K3sTransition.ControlPlaneVersions) {
		return errors.New("K3s control-plane inventory is incomplete")
	}
	// The signed transition contains the pre-upgrade control-plane version
	// multiset. For a server target, replace exactly one source version with the
	// authorized target before comparing it to live Kubernetes inventory.
	wantVersions := append([]string(nil), permit.K3sTransition.ControlPlaneVersions...)
	if safety.ControlPlane(target) {
		replaced := false
		for i := range wantVersions {
			if !replaced && wantVersions[i] == permit.K3sTransition.CurrentNodeVersion {
				wantVersions[i] = permit.K3sTransition.TargetVersion
				replaced = true
			}
		}
		if !replaced {
			return errors.New("signed control-plane version inventory does not contain the target server source version")
		}
	}
	slices.Sort(wantVersions)
	slices.Sort(versions)
	if !slices.Equal(wantVersions, versions) {
		return errors.New("live K3s control-plane versions differ from the signed post-upgrade version inventory")
	}
	if safety.ControlPlane(target) {
		if r.Checker.Quorum == nil {
			return errors.New("K3s control-plane quorum verifier is unavailable")
		}
		if result, err := r.Checker.Quorum.Check(ctx, target); err != nil || !result.Allowed {
			return fmt.Errorf("K3s control-plane quorum was not verified: %s", result.Reason)
		}
	}
	return nil
}

func (r *Reconciler) cleanupK3s(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, policy *operations.MaintenancePolicy, node *corev1.Node, plan *unstructured.Unstructured) error {
	if !m.Status.K3sUpgradeCheckpoint.WorkloadsRecovered || !m.Status.K3sUpgradeCheckpoint.ControlPlaneHealthy || !m.Status.K3sUpgradeCheckpoint.NodeReady {
		return errors.New("K3s resource cleanup is blocked until recovery evidence is durable")
	}
	checkpoint := m.Status.K3sUpgradeCheckpoint
	if checkpoint.JobName != "" && checkpoint.JobUID != "" {
		jobUID := types.UID(checkpoint.JobUID)
		jobs := r.K3sDynamic.Resource(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}).Namespace(policy.Spec.K3sUpgrade.SUCNamespace)
		if err := jobs.Delete(ctx, checkpoint.JobName, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &jobUID}}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete verified operation SUC Job before its Plan: %w", err)
		}
	}
	if plan != nil && plan.GetUID() != "" {
		if string(plan.GetUID()) != m.Status.K3sUpgradeCheckpoint.PlanUID || plan.GetAnnotations()[lifecycle.KordexOperationAnnotation] != permit.OperationID {
			return errors.New("refusing to delete a SUC Plan not owned by this Kordex operation")
		}
		uid := plan.GetUID()
		if err := r.K3sDynamic.Resource(k3sSUCPlans).Namespace(policy.Spec.K3sUpgrade.SUCNamespace).Delete(ctx, plan.GetName(), metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	var current corev1.Node
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: permit.NodeName}, &current); err != nil {
		return err
	}
	if string(current.UID) != permit.NodeUID {
		return errors.New("refusing K3s cleanup because target Node UID changed")
	}
	ready, err := r.Checker.NodeReady(ctx, &current)
	if err != nil {
		return err
	}
	if !ready.Allowed {
		return fmt.Errorf("refusing K3s uncordon because target node is unhealthy: %s", ready.Reason)
	}
	if owner := current.Annotations[execution.OwnerAnnotation]; current.Spec.Unschedulable && owner != string(m.UID) || !current.Spec.Unschedulable && owner != "" {
		return errors.New("refusing K3s uncordon because operation does not own the node cordon")
	}
	if reservation := current.Labels[lifecycle.K3sUpgradeOperationLabel]; reservation != "" && reservation != permit.OperationID {
		return errors.New("refusing K3s cleanup because another operation owns the node reservation")
	}
	if current.Labels[lifecycle.K3sUpgradeOperationLabel] == permit.OperationID {
		labels := make(map[string]string, len(current.Labels))
		for key, value := range current.Labels {
			labels[key] = value
		}
		delete(labels, lifecycle.K3sUpgradeOperationLabel)
		if err := patchK3sNodeLabels(ctx, r.Client, &current, labels); err != nil {
			return err
		}
	}
	var after corev1.Node
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: permit.NodeName}, &after); err != nil {
		return err
	}
	if string(after.UID) != permit.NodeUID || after.Labels[lifecycle.K3sUpgradeOperationLabel] != "" {
		return errors.New("K3s target reservation removal was not observed")
	}
	if after.Spec.Unschedulable {
		if after.Annotations[execution.OwnerAnnotation] != string(m.UID) {
			return errors.New("K3s node remains cordoned by an unknown owner")
		}
		if err := execution.Cordon(ctx, r.Client, &after, string(m.UID), false); err != nil {
			return err
		}
	} else if after.Annotations[execution.OwnerAnnotation] != "" {
		return errors.New("K3s node is schedulable but still has an operation cordon owner")
	}
	if policy.Spec.RecoverySeconds < 0 {
		return fmt.Errorf("invalid K3s recovery policy")
	}
	return nil
}

func reserveK3sNode(ctx context.Context, c client.Client, node *corev1.Node, operationID string) error {
	if existing := node.Labels[lifecycle.K3sUpgradeOperationLabel]; existing == operationID {
		return nil
	} else if existing != "" || node.Spec.Unschedulable || node.Annotations[execution.OwnerAnnotation] != "" {
		return errors.New("K3s target node is already reserved or cordoned")
	}
	labels := make(map[string]string, len(node.Labels)+1)
	for key, value := range node.Labels {
		labels[key] = value
	}
	labels[lifecycle.K3sUpgradeOperationLabel] = operationID
	return patchK3sNodeLabels(ctx, c, node, labels)
}

func patchK3sNodeLabels(ctx context.Context, c client.Client, node *corev1.Node, labels map[string]string) error {
	if node == nil || node.UID == "" || node.ResourceVersion == "" {
		return errors.New("K3s node label patch requires a live Node UID and resource version")
	}
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(node.UID)},
		{"op": "test", "path": "/metadata/resourceVersion", "value": node.ResourceVersion},
		{"op": "add", "path": "/metadata/labels", "value": labels},
	})
	if err != nil {
		return err
	}
	return c.Patch(ctx, node, client.RawPatch(types.JSONPatchType, patch))
}

func deploymentImageDigest(deployment *appsv1.Deployment, digest string) bool {
	if deployment == nil || len(deployment.Spec.Template.Spec.Containers) == 0 || !strings.HasPrefix(digest, "sha256:") {
		return false
	}
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if strings.Contains(container.Image, "@"+digest) {
			return true
		}
	}
	return false
}

func labelsContainUpgradeController(deployment *appsv1.Deployment) bool {
	labels := deployment.Spec.Template.Labels
	for key := range labels {
		if strings.Contains(strings.ToLower(key), "upgrade") && strings.Contains(strings.ToLower(key), "controller") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(deployment.Name), "upgrade") && strings.Contains(strings.ToLower(deployment.Name), "controller")
}

func nodeReady(node *corev1.Node) bool {
	if node == nil {
		return false
	}
	for _, condition := range node.Status.Conditions {
		if condition.Type == corev1.NodeReady {
			return condition.Status == corev1.ConditionTrue
		}
	}
	return false
}

func jobComplete(job *batchv1.Job) bool {
	for _, condition := range job.Status.Conditions {
		if condition.Type == batchv1.JobComplete && condition.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func jobFailed(job *batchv1.Job) bool {
	for _, condition := range job.Status.Conditions {
		if condition.Type == batchv1.JobFailed && condition.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if b[key] != value {
			return false
		}
	}
	return true
}

func boolPointer(value bool) *bool { return &value }

func mustJSON(value any) []byte {
	encoded, _ := json.Marshal(value)
	return encoded
}

func k3sCheckpointTimestamp(now, previous time.Time) time.Time {
	now = now.UTC().Truncate(time.Second)
	if !now.After(previous.UTC().Truncate(time.Second)) {
		return previous.UTC().Truncate(time.Second).Add(time.Second)
	}
	return now
}
