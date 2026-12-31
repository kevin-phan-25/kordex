package controller

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
	"kordex.local/operator/internal/execution"
	"kordex.local/operator/internal/observability"
	"kordex.local/operator/internal/safety"
)

var ErrDuplicateOperation = errors.New("operation ID previously accepted by a different resource")

const Finalizer = protocol.OperationFinalizer

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now().UTC()
}
func (r *Reconciler) transition(ctx context.Context, m *operations.NodeMaintenance, phase, reason string) error {
	return r.persist(ctx, m, phase, reason, "", false)
}
func (r *Reconciler) checkpoint(ctx context.Context, m *operations.NodeMaintenance, reason, resourceUID string) error {
	return r.persist(ctx, m, m.Status.Phase, reason, resourceUID, true)
}
func (r *Reconciler) persist(ctx context.Context, m *operations.NodeMaintenance, phase, reason, resourceUID string, force bool) error {
	previousPhase := m.Status.Phase
	previousReason := m.Status.Reason
	if len(m.Status.Events) >= 240 && phase != "RecoveryRequired" && !protocol.TerminalPhase(phase) && phase != "Uncordoning" {
		m.Status.Outcome = "Failed"
		m.Status.FailureReason = "AuditCapacityReached"
		phase = "RecoveryRequired"
		reason = "AuditCapacityReached"
		if m.Status.OriginalUnschedulable == nil {
			phase = "Failed"
		}
	}
	// Once the audit journal reaches its recovery threshold, preserve one
	// explicit capacity blocker instead of appending a new event for every
	// changing recovery diagnostic. Otherwise a long-lived RecoveryRequired
	// operation can exceed OperationReport's 256-event contract and become
	// impossible for the hub to acknowledge. Forced checkpoints still need to
	// persist their structured checkpoint even when the phase journal is frozen.
	if len(m.Status.Events) >= 240 && phase == "RecoveryRequired" {
		reason = "AuditCapacityReached"
	}
	if len(m.Status.Events) > 0 {
		last := m.Status.Events[len(m.Status.Events)-1]
		if last.Sequence != m.Status.Sequence || last.Phase != previousPhase || last.Reason != previousReason {
			return fmt.Errorf("operation status does not match its last durable phase event")
		}
	}
	if !protocol.CanAdvanceMaintenancePhase(previousPhase, phase, m.Status.ResumePhase) {
		return fmt.Errorf("invalid maintenance phase transition %q -> %q", previousPhase, phase)
	}
	if protocol.TerminalPhase(previousPhase) && phase == "RecoveryRequired" && reason != "TerminalRecoveryIncomplete" {
		return fmt.Errorf("terminal operation can re-enter recovery only for an owned cordon")
	}
	if previousPhase == phase && previousReason == reason {
		if !force {
			return nil
		}
		if len(m.Status.Events) >= 240 {
			return r.Client.Status().Update(ctx, m)
		}
	}
	if len(m.Status.Events) >= 256 {
		return fmt.Errorf("operation phase journal is full; refusing unrecorded transition")
	}
	if phase != "Blocked" {
		m.Status.ResumePhase = ""
	}
	// Safety evidence and the Operator signature bind to one exact report
	// sequence. Never carry a terminal receipt into a later phase (notably the
	// permitted Succeeded -> RecoveryRequired transition); the new report must
	// be independently validated and, if terminal, receive a fresh receipt.
	m.Status.SafetyEvidence = nil
	m.Status.OperatorAttestation = nil
	transitionAt := r.now()
	if count := len(m.Status.Events); count > 0 {
		previousEventTime := m.Status.Events[count-1].Time.Time
		if transitionAt.Before(previousEventTime) {
			// Keep the durable audit chronology consistent when the host clock
			// steps backwards. Sequence remains authoritative; equal event times
			// are permitted by the shared report contract.
			transitionAt = previousEventTime
		}
	}
	m.Status.Sequence++
	m.Status.Phase = phase
	m.Status.Reason = reason
	m.Status.ObservedGeneration = m.Generation
	m.Status.Events = append(m.Status.Events, protocol.PhaseEvent{Sequence: m.Status.Sequence, Phase: phase, Reason: reason, ResourceUID: resourceUID, Time: metav1.NewTime(transitionAt)})

	condition := metav1.Condition{Type: "Progressing", Status: metav1.ConditionTrue, Reason: reason, ObservedGeneration: m.Generation, Message: phase, LastTransitionTime: metav1.NewTime(r.now())}
	if phase == "Blocked" || phase == "RecoveryRequired" || phase == "Failed" {
		condition.Status = metav1.ConditionFalse
	}
	if protocol.TerminalPhase(phase) {
		condition.Status = metav1.ConditionFalse
	}
	meta.SetStatusCondition(&m.Status.Conditions, condition)
	ready := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: reason, Message: phase, ObservedGeneration: m.Generation, LastTransitionTime: metav1.NewTime(r.now())}
	if phase == "Succeeded" {
		ready.Status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&m.Status.Conditions, ready)
	if err := r.Client.Status().Update(ctx, m); err != nil {
		return err
	}
	stateChanged := previousPhase != phase || previousReason != reason
	action := observability.ActionFromAuthorization(m.Spec.Authorization)
	if stateChanged {
		observability.RecordMaintenanceTransition(phase, reason)
		if phase == "Blocked" || phase == "RecoveryRequired" {
			observability.RecordMaintenanceBlocked(phase, reason)
		}
	}
	if previousPhase != phase {
		if phase == "RecoveryRequired" {
			observability.RecordMaintenanceRecoveryRequired(action)
		} else if protocol.TerminalPhase(phase) {
			seconds := transitionAt.Sub(m.Status.Events[0].Time.Time).Seconds()
			observability.RecordMaintenanceOutcome(action, phase, seconds)
		}
		if previousPhase == "Draining" && (phase == "Executing" || phase == "VerifyingNode" || phase == "VerifyingWorkloads") {
			if started, ok := latestPhaseTime(m.Status.Events[:len(m.Status.Events)-1], "Draining"); ok {
				observability.ObserveMaintenanceDrain(action, transitionAt.Sub(started).Seconds())
			}
		}
		if previousPhase == "Rebooting" && phase == "VerifyingNode" {
			if started, ok := latestPhaseTime(m.Status.Events[:len(m.Status.Events)-1], "Rebooting"); ok {
				observability.ObserveMaintenanceReboot(action, transitionAt.Sub(started).Seconds())
			}
		}
	}
	if previousPhase != phase && len(m.Status.Events) > 1 {
		previousEvent := m.Status.Events[len(m.Status.Events)-2]
		observability.ObserveMaintenancePhase(previousPhase, phase, transitionAt.Sub(previousEvent.Time.Time).Seconds())
	}
	if (previousPhase == "RecoveryRequired" || previousPhase == "VerifyingNode" || previousPhase == "VerifyingWorkloads" || previousPhase == "Uncordoning") && protocol.TerminalPhase(phase) {
		for _, event := range m.Status.Events {
			if event.Phase == "RecoveryRequired" {
				observability.ObserveRecoveryDuration(r.now().Sub(event.Time.Time).Seconds())
				break
			}
		}
	}
	if r.Logger != nil {
		r.Logger.InfoContext(ctx, "maintenance transition", "operation_id", m.Status.OperationID, "namespace", m.Namespace, "name", m.Name, "phase", phase, "reason", reason, "sequence", m.Status.Sequence)
	}
	return nil
}

func latestPhaseTime(events []protocol.PhaseEvent, phase string) (time.Time, bool) {
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Phase == phase {
			return events[i].Time.Time, true
		}
	}
	return time.Time{}, false
}

func (r *Reconciler) receipt(ctx context.Context, m *operations.NodeMaintenance, p protocol.MaintenancePermit) error {
	name := "maintenance-op-" + p.OperationID
	var receipt corev1.ConfigMap
	err := r.Reader.Get(ctx, types.NamespacedName{Namespace: protocol.SlotNamespace, Name: name}, &receipt)
	if apierrors.IsNotFound(err) {
		immutable := true
		receipt = corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: protocol.SlotNamespace, Name: name}, Immutable: &immutable, Data: map[string]string{"maintenanceUID": string(m.UID), "digest": m.Spec.Command().Digest()}}
		if err = r.Client.Create(ctx, &receipt); err != nil {
			return err
		}
		return nil
	}
	if err != nil {
		return err
	}
	if receipt.Data["maintenanceUID"] != string(m.UID) || receipt.Data["digest"] != m.Spec.Command().Digest() {
		return ErrDuplicateOperation
	}
	return nil
}
func (r *Reconciler) slot(ctx context.Context, uid types.UID, acquire bool) (bool, error) {
	var lease coordinationv1.Lease
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, &lease); err != nil {
		return false, err
	}
	holder := ""
	if lease.Spec.HolderIdentity != nil {
		holder = *lease.Spec.HolderIdentity
	}
	if holder == string(uid) {
		return true, nil
	}
	if !acquire || holder != "" {
		return false, nil
	}
	value := string(uid)
	lease.Spec.HolderIdentity = &value
	now := metav1.NewMicroTime(r.now())
	lease.Spec.RenewTime = &now
	if err := r.Client.Update(ctx, &lease); err != nil {
		return false, err
	}
	return true, nil
}

// slotBlockReason distinguishes normal contention from a Lease whose operation
// record has disappeared. It is diagnostic only: stale reservations are never
// reclaimed automatically because the previous operation's outcome may be
// ambiguous.
func (r *Reconciler) slotBlockReason(ctx context.Context, namespace string) (string, error) {
	if namespace == "" {
		return "", fmt.Errorf("maintenance namespace is required to inspect cluster reservation ownership")
	}
	var lease coordinationv1.Lease
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, &lease); err != nil {
		return "", err
	}
	holder := ""
	if lease.Spec.HolderIdentity != nil {
		holder = *lease.Spec.HolderIdentity
	}
	if holder == "" {
		// A concurrent release may have occurred after slot() observed the
		// Lease. Keep this attempt blocked; reconciliation will retry admission.
		return "ClusterConcurrencyLimit", nil
	}
	var operationsList operations.NodeMaintenanceList
	if err := r.Reader.List(ctx, &operationsList, client.InNamespace(namespace)); err != nil {
		return "", err
	}
	for i := range operationsList.Items {
		if string(operationsList.Items[i].UID) == holder {
			return "ClusterConcurrencyLimit", nil
		}
	}
	return "OrphanedClusterReservation", nil
}

func (r *Reconciler) release(ctx context.Context, m *operations.NodeMaintenance) error {
	// A deleted kured DaemonSet cannot retain our external lock. Terminal
	// cleanup must still release the independently owned local reservation.
	if err := r.releaseKuredLock(ctx, m); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	var lease coordinationv1.Lease
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, &lease); err != nil {
		if apierrors.IsNotFound(err) {
			return nil // Absence confirms this operation has no local reservation.
		}
		return err
	}
	if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity == string(m.UID) {
		empty := ""
		lease.Spec.HolderIdentity = &empty
		if err := r.Client.Update(ctx, &lease); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) attestTerminalSafety(ctx context.Context, m *operations.NodeMaintenance) error {
	if len(r.OperatorSigner) != ed25519.PrivateKeySize {
		return errors.New("local Operator report signer is unavailable; terminal reservation remains held")
	}
	command := m.Spec.Command()
	permit, err := protocol.DecodeMaintenance(command, r.Keys)
	if err != nil || permit.ClusterID != r.ClusterID {
		return errors.New("terminal report permit identity is invalid; reservation remains held")
	}
	if permit.OperationID != m.Status.OperationID {
		if m.Status.Phase != "Failed" || !noMutationObserved(m) || m.Status.OperationID != "" {
			return errors.New("terminal report operation identity is invalid; reservation remains held")
		}
		m.Status.OperationID = permit.OperationID
	}
	if permit.NodeName != m.Status.TargetNodeName || permit.NodeUID != m.Status.TargetNodeUID {
		// A pre-mutation failure can happen before the executor copies the
		// signed target into status. Bind that safe failure to the signed permit;
		// restoration evidence still requires the observed target identity.
		if m.Status.Phase != "Failed" || !noMutationObserved(m) ||
			(m.Status.TargetNodeName != "" && m.Status.TargetNodeName != permit.NodeName) ||
			(m.Status.TargetNodeUID != "" && m.Status.TargetNodeUID != permit.NodeUID) {
			return errors.New("terminal report target identity is invalid; reservation remains held")
		}
		m.Status.TargetNodeName = permit.NodeName
		m.Status.TargetNodeUID = permit.NodeUID
	}
	report := reportFromMaintenance(m)
	// A receipt older than the journal could never pass Hub ValidateAt.
	// Reverify it even with a valid signature, including during key rotation.
	previous := m.Status.SafetyEvidence
	if previous != nil && (len(report.Events) == 0 || previous.VerifiedAt.Before(&report.Events[len(report.Events)-1].Time)) {
		previous = nil
	}
	if previous != nil && m.Status.OperatorAttestation != nil {
		if protocol.VerifyOperatorOperationReportAttestation(report, command.Digest(), r.OperatorSigner.Public().(ed25519.PublicKey)) &&
			protocol.ValidateOperationSafetyEvidence(*m.Status.SafetyEvidence, report, permit, command.Digest()) == nil {
			return nil
		}
	}
	evidence, err := r.terminalSafetyEvidence(ctx, m, permit, report)
	if err != nil {
		return err
	}
	if previous != nil && sameSafetyEvidenceClaim(*previous, evidence) {
		// Re-sign the identical durable report after approved Operator-key
		// rotation. Keep the original verification time so the report content
		// remains byte-for-byte idempotent at its existing sequence.
		evidence.VerifiedAt = previous.VerifiedAt
	}
	report.SafetyEvidence = &evidence
	report.OperatorAttestation = nil
	if err = protocol.ValidateOperationSafetyEvidence(evidence, report, permit, command.Digest()); err != nil {
		return err
	}
	signed, err := protocol.SignOperatorOperationReport(report, command.Digest(), r.OperatorSigner)
	if err != nil {
		return err
	}
	m.Status.SafetyEvidence = signed.SafetyEvidence
	m.Status.OperatorAttestation = signed.OperatorAttestation
	return r.Client.Status().Update(ctx, m)
}

func sameSafetyEvidenceClaim(a, b protocol.OperationSafetyEvidence) bool {
	a.VerifiedAt = metav1.Time{}
	b.VerifiedAt = metav1.Time{}
	return reflect.DeepEqual(a, b)
}

func reportFromMaintenance(m *operations.NodeMaintenance) protocol.OperationReport {
	return protocol.OperationReport{
		OperationID: m.Status.OperationID, Sequence: m.Status.Sequence, Phase: m.Status.Phase, Reason: m.Status.Reason,
		Events: m.Status.Events, UpgradeCheckpoint: m.Status.UpgradeCheckpoint, K3sUpgradeCheckpoint: m.Status.K3sUpgradeCheckpoint,
		ProviderUpgradeCheckpoint: m.Status.ProviderUpgradeCheckpoint, SafetyEvidence: m.Status.SafetyEvidence,
		OperatorAttestation: m.Status.OperatorAttestation,
	}
}

func (r *Reconciler) terminalSafetyEvidence(ctx context.Context, m *operations.NodeMaintenance, permit protocol.MaintenancePermit, report protocol.OperationReport) (protocol.OperationSafetyEvidence, error) {
	evidence := protocol.OperationSafetyEvidence{
		OperationID: permit.OperationID, ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID,
		TargetNodeName: permit.NodeName, TargetNodeUID: permit.NodeUID, Action: permit.Action,
		FencingGeneration: permit.FencingGeneration, Attempt: permit.Attempt, PermitDigest: m.Spec.Command().Digest(),
		ReportSequence: report.Sequence, VerifiedAt: metav1.NewTime(r.now()),
	}
	if n := len(report.Events); n > 0 && evidence.VerifiedAt.Before(&report.Events[n-1].Time) {
		evidence.VerifiedAt = report.Events[n-1].Time
	}
	if evidence.Attempt < 1 {
		evidence.Attempt = 1
	}
	if (permit.Action == protocol.ValidateOnly || report.Phase == "Cancelled" || report.Phase == "Failed") && noMutationObserved(m) {
		evidence.Kind = protocol.OperationSafetyNoMutation
		evidence.Conditions = []string{"NoMutationObserved"}
		return evidence, nil
	}
	if permit.Action == protocol.UpgradeNodePool {
		if !report.ProviderSafetyVerified() {
			return evidence, errors.New("provider operation lacks a verified terminal checkpoint; reservation remains held")
		}
		evidence.Kind = protocol.OperationSafetyProviderVerified
		evidence.Conditions = []string{"ProviderOperationTerminal", "ProviderVersionVerified", "WorkloadsRecovered"}
		return evidence, nil
	}
	if cp := m.Status.K3sUpgradeCheckpoint; permit.Action == protocol.UpgradeK3s && cp != nil && !cp.MutationMayHaveStarted {
		var node corev1.Node
		if err := r.Reader.Get(ctx, types.NamespacedName{Name: permit.NodeName}, &node); err != nil {
			return evidence, err
		}
		if err := r.verifyK3sPreNative(ctx, m, permit, &node); err != nil {
			return evidence, err
		}
	}
	if err := r.verifyLocalSafetyRestoration(ctx, m); err != nil {
		return evidence, err
	}
	evidence.Kind = protocol.OperationSafetyLocalRestored
	evidence.Conditions = []string{"CordonRestored", "NodeReady", "WorkloadsRecovered", "StorageHealthy", "QuorumHealthy"}
	return evidence, nil
}

func noMutationObserved(m *operations.NodeMaintenance) bool {
	if m.Status.OriginalUnschedulable != nil || len(m.Status.Evictions) != 0 {
		return false
	}
	for _, event := range m.Status.Events {
		switch event.Phase {
		case "Cordoning", "Draining", "Executing", "Rebooting", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "RecoveryRequired":
			return false
		}
	}
	return true
}

func (r *Reconciler) verifyLocalSafetyRestoration(ctx context.Context, m *operations.NodeMaintenance) error {
	if r.Checker == nil || m.Status.OriginalUnschedulable == nil || *m.Status.OriginalUnschedulable {
		return errors.New("local restoration checkpoint is incomplete; reservation remains held")
	}
	var node corev1.Node
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: m.Status.TargetNodeName}, &node); err != nil {
		return errors.New("target node is unavailable for local restoration verification; reservation remains held")
	}
	if string(node.UID) != m.Status.TargetNodeUID || node.Spec.Unschedulable || node.Annotations[execution.OwnerAnnotation] != "" {
		return errors.New("target node cordon or identity is not restored; reservation remains held")
	}
	if result, err := r.Checker.NodeReady(ctx, &node); err != nil || !result.Allowed {
		return errors.New("target node is not demonstrably ready; reservation remains held")
	}
	pods, result, err := r.Checker.Cluster(ctx, node.Name, m.Status.Evictions)
	if err != nil || !result.Allowed {
		return errors.New("cluster workloads are not demonstrably healthy; reservation remains held")
	}
	if r.Checker.Storage == nil || r.Checker.Quorum == nil {
		return errors.New("storage or quorum recovery evidence is unavailable; reservation remains held")
	}
	storagePods, result, err := r.Checker.RecoveryStoragePods(ctx, &node, pods)
	if err != nil || !result.Allowed {
		return errors.New("storage workload identity is not demonstrably safe; reservation remains held")
	}
	if result, err = r.Checker.Storage.Check(ctx, &node, storagePods); err != nil || !result.Allowed {
		return errors.New("storage recovery is not demonstrably healthy; reservation remains held")
	}
	if result, err = r.Checker.Quorum.Check(ctx, &node); err != nil || !result.Allowed {
		return errors.New("cluster quorum is not demonstrably healthy; reservation remains held")
	}
	var recovered safety.Result
	if m.Status.Phase == "Cancelled" {
		recovered, err = r.Checker.AllRecoveredAfterCancellation(ctx, m.Status.Evictions)
	} else {
		recovered, err = r.Checker.AllRecovered(ctx, m.Status.Evictions)
	}
	if err != nil || !recovered.Allowed {
		return errors.New("evicted workloads are not demonstrably recovered; reservation remains held")
	}
	return nil
}
func (r *Reconciler) connected(ctx context.Context, namespace string) bool {
	var lease coordinationv1.Lease
	if r.Reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: protocol.ConnectionLease}, &lease) != nil {
		return false
	}
	return lease.Spec.HolderIdentity != nil && protocol.ValidUUID(*lease.Spec.HolderIdentity) && lease.Spec.RenewTime != nil && r.now().Sub(lease.Spec.RenewTime.Time) < protocol.ConnectionTTL && !lease.Spec.RenewTime.After(r.now().Add(5*time.Second))
}
func (r *Reconciler) connectedForPermit(ctx context.Context, namespace string, permit protocol.MaintenancePermit) bool {
	var lease coordinationv1.Lease
	if r.Reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: protocol.ConnectionLease}, &lease) != nil ||
		lease.Spec.HolderIdentity == nil || !protocol.ValidUUID(*lease.Spec.HolderIdentity) || lease.Spec.RenewTime == nil ||
		r.now().Sub(lease.Spec.RenewTime.Time) >= protocol.ConnectionTTL || lease.Spec.RenewTime.After(r.now().Add(5*time.Second)) {
		return false
	}
	generation := int64(0)
	if raw := lease.Annotations[protocol.RegistrationFencingGenerationAnnotation]; raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			return false
		}
		generation = parsed
	}
	leaseUID := lease.Annotations[protocol.RegistrationClusterUIDAnnotation]
	return generation == permit.FencingGeneration && (leaseUID == "" || leaseUID == permit.ClusterUID) && (generation == 0 || leaseUID == permit.ClusterUID)
}
func removeFinalizer(m *operations.NodeMaintenance) {
	finalizers := m.Finalizers[:0]
	for _, v := range m.Finalizers {
		if v != Finalizer {
			finalizers = append(finalizers, v)
		}
	}
	m.Finalizers = finalizers
}
func hasFinalizer(m *operations.NodeMaintenance) bool {
	for _, v := range m.Finalizers {
		if v == Finalizer {
			return true
		}
	}
	return false
}
