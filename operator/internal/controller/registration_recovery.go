package controller

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
)

type RegistrationRecoveryReconciler struct {
	Client           client.Client
	Reader           client.Reader
	Keys             map[string]ed25519.PublicKey
	Signer           ed25519.PrivateKey
	ManagedClusterID string
	Namespace        string
	Now              func() time.Time
}

func (r *RegistrationRecoveryReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&operations.RegistrationRecovery{}).Complete(r)
}

func (r *RegistrationRecoveryReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	var recovery operations.RegistrationRecovery
	if err := r.Reader.Get(ctx, request.NamespacedName, &recovery); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if recovery.Status.Phase == "Applied" || recovery.Status.Phase == "Rejected" && recovery.Status.Reason != "AuthorizationExpiredBeforeTransfer" {
		return ctrl.Result{}, nil
	}
	now := r.now()
	if recovery.Status.Phase == "CancellationReady" {
		var receipt protocol.SignedRegistrationRecoveryCancellationReceipt
		if json.Unmarshal([]byte(recovery.Status.CancellationReceipt), &receipt) == nil && now.Sub(receipt.Receipt.ObservedAt) <= 5*time.Minute {
			return ctrl.Result{RequeueAfter: time.Minute}, nil
		}
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if json.Unmarshal([]byte(recovery.Spec.Evidence), &evidence) != nil {
		return r.reject(ctx, &recovery, "InvalidEvidence")
	}
	command := protocol.SignedRegistrationRecoveryAuthorization{Authorization: recovery.Spec.Authorization, Signature: recovery.Spec.Signature}
	authorization, err := protocol.VerifyRegistrationRecovery(command, r.Keys, now)
	expiredAuthorization := false
	if err != nil {
		var signedAt protocol.RegistrationRecoveryAuthorization
		if json.Unmarshal([]byte(command.Authorization), &signedAt) == nil && !signedAt.ExpiresAt.After(now) {
			authorization, err = protocol.VerifyRegistrationRecovery(command, r.Keys, signedAt.IssuedAt)
			expiredAuthorization = err == nil
		}
	}
	if err != nil || authorization.RecoveryID != stringIDFromName(recovery.Name) || authorization.ManagedClusterID != r.ManagedClusterID || !protocol.ValidUUID(authorization.NewClusterID) || recovery.Namespace != r.Namespace {
		return r.reject(ctx, &recovery, "InvalidAuthorization")
	}
	if len(r.Signer) != ed25519.PrivateKeySize {
		return r.block(ctx, &recovery, "RecoveryReceiptSignerUnavailable")
	}
	var namespace corev1.Namespace
	if err = r.Reader.Get(ctx, types.NamespacedName{Name: "kube-system"}, &namespace); err != nil || string(namespace.UID) != authorization.ClusterUID {
		return r.block(ctx, &recovery, "ClusterIdentityMismatch")
	}
	var lease coordinationv1.Lease
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: protocol.ConnectionLease}, &lease); err != nil {
		return r.block(ctx, &recovery, "ConnectionLeaseUnavailable")
	}
	if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity == authorization.NewClusterID &&
		lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] == authorization.RecoveryID &&
		lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] == strconv.FormatInt(authorization.NewFencingGeneration, 10) &&
		lease.Annotations[protocol.RegistrationClusterUIDAnnotation] == authorization.ClusterUID {
		transferredAt := now
		if lease.Spec.RenewTime == nil {
			return r.block(ctx, &recovery, "TransferredLeaseMissingRenewTime")
		}
		transferredAt = lease.Spec.RenewTime.Time.UTC()
		if transferredAt.Before(authorization.IssuedAt.Add(-protocol.ClockSkew)) || transferredAt.After(authorization.ExpiresAt) {
			return r.block(ctx, &recovery, "LeaseTransferTimeOutsideAuthorization")
		}
		return r.markApplied(ctx, &recovery, &lease, authorization, transferredAt)
	}
	if expiredAuthorization {
		if err = protocol.ValidateRegistrationRecoveryDecision(evidence, authorization, authorization.IssuedAt); err != nil {
			return r.block(ctx, &recovery, "ExpiredAuthorizationEvidenceMismatch")
		}
		if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != authorization.OldClusterID || lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != authorization.ClusterUID {
			return r.block(ctx, &recovery, "ExpiredAuthorizationLeaseOwnershipUncertain")
		}
		generation := int64(0)
		if raw := lease.Annotations[protocol.RegistrationFencingGenerationAnnotation]; raw != "" {
			generation, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || generation < 0 {
				return r.block(ctx, &recovery, "ExpiredAuthorizationFencingUncertain")
			}
		}
		if generation != authorization.ExpectedFencingGeneration {
			return r.block(ctx, &recovery, "ExpiredAuthorizationFencingUncertain")
		}
		if err = r.verifyLocalQuiescence(ctx, &evidence); err != nil {
			return r.block(ctx, &recovery, "ExpiredAuthorizationOperationsUnresolved")
		}
		var slot coordinationv1.Lease
		err = r.Reader.Get(ctx, types.NamespacedName{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, &slot)
		if err == nil && slot.Spec.HolderIdentity != nil && *slot.Spec.HolderIdentity != "" {
			return r.block(ctx, &recovery, "ExpiredAuthorizationReservationRetained")
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return r.block(ctx, &recovery, "ExpiredAuthorizationReservationUnavailable")
		}
		return r.markCancellationReady(ctx, &recovery, &lease, authorization, now)
	}
	if err = protocol.ValidateRegistrationRecoveryDecision(evidence, authorization, now); err != nil {
		return r.block(ctx, &recovery, "EvidenceMismatch")
	}
	if lease.ResourceVersion != authorization.ExpectedLeaseVersion || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != authorization.OldClusterID {
		return r.reject(ctx, &recovery, "ConnectionLeaseChanged")
	}
	currentGeneration := int64(0)
	if raw := lease.Annotations[protocol.RegistrationFencingGenerationAnnotation]; raw != "" {
		currentGeneration, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || currentGeneration < 0 {
			return r.reject(ctx, &recovery, "InvalidFencingGeneration")
		}
	}
	if currentGeneration != authorization.ExpectedFencingGeneration {
		return r.reject(ctx, &recovery, "FencingGenerationChanged")
	}
	if authorization.Mode == protocol.RecoveryModeIndependent && !leaseExpired(&lease, now) {
		return r.block(ctx, &recovery, "ForeignLeaseNotExpired")
	}
	if err = r.verifyLocalQuiescence(ctx, &evidence); err != nil {
		return r.block(ctx, &recovery, "LocalOperationsUnresolved")
	}
	var slot coordinationv1.Lease
	err = r.Reader.Get(ctx, types.NamespacedName{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, &slot)
	if err == nil && slot.Spec.HolderIdentity != nil && *slot.Spec.HolderIdentity != "" {
		return r.block(ctx, &recovery, "MaintenanceReservationRetained")
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return r.block(ctx, &recovery, "MaintenanceReservationUnavailable")
	}
	annotations := lease.Annotations
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[protocol.RegistrationFencingGenerationAnnotation] = strconv.FormatInt(authorization.NewFencingGeneration, 10)
	annotations[protocol.RegistrationClusterUIDAnnotation] = authorization.ClusterUID
	annotations[protocol.RegistrationRecoveryIDAnnotation] = authorization.RecoveryID
	lease.Annotations = annotations
	holder := authorization.NewClusterID
	lease.Spec.HolderIdentity = &holder
	lease.Spec.LeaseDurationSeconds = recoveryInt32Pointer(int32(protocol.ConnectionTTL.Seconds()))
	lease.Spec.RenewTime = &metav1.MicroTime{Time: now}
	if err = r.Client.Update(ctx, &lease); err != nil {
		if apierrors.IsConflict(err) {
			return r.reject(ctx, &recovery, "ConnectionLeaseChanged")
		}
		return ctrl.Result{RequeueAfter: 2 * time.Second}, err
	}
	if lease.ResourceVersion == authorization.ExpectedLeaseVersion {
		return ctrl.Result{RequeueAfter: 2 * time.Second}, fmt.Errorf("Kubernetes did not return the committed Lease resourceVersion")
	}
	return r.markApplied(ctx, &recovery, &lease, authorization, now)
}

func (r *RegistrationRecoveryReconciler) markCancellationReady(ctx context.Context, recovery *operations.RegistrationRecovery, lease *coordinationv1.Lease, authorization protocol.RegistrationRecoveryAuthorization, now time.Time) (ctrl.Result, error) {
	if !now.After(authorization.ExpiresAt) || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != authorization.OldClusterID {
		return r.block(ctx, recovery, "ExpiredAuthorizationLeaseOwnershipUncertain")
	}
	receipt, err := protocol.SignRegistrationRecoveryCancellation(protocol.RegistrationRecoveryCancellationReceipt{
		RecoveryID: authorization.RecoveryID, OrganizationID: authorization.OrganizationID,
		ManagedClusterID: authorization.ManagedClusterID, OldRegistrationID: authorization.OldClusterID,
		NewRegistrationID: authorization.NewClusterID, NewIdentityKeyID: authorization.NewIdentityKeyID,
		ClusterUID: authorization.ClusterUID, ObservedHolderID: *lease.Spec.HolderIdentity,
		ExpectedLeaseResourceVersion: authorization.ExpectedLeaseVersion, ObservedLeaseResourceVersion: lease.ResourceVersion,
		ExpectedFencingGeneration: authorization.ExpectedFencingGeneration, FencingGeneration: authorization.ExpectedFencingGeneration,
		OperationDigest: authorization.OperationDigest, ObservedAt: now,
	}, r.Signer)
	if err != nil {
		return ctrl.Result{}, err
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return ctrl.Result{}, err
	}
	recovery.Status.ObservedGeneration = recovery.Generation
	recovery.Status.Phase = "CancellationReady"
	recovery.Status.Reason = "AuthorizationExpiredLeaseUnchanged"
	recovery.Status.CancellationReceipt = string(encoded)
	return ctrl.Result{RequeueAfter: time.Minute}, r.Client.Status().Update(ctx, recovery)
}

func (r *RegistrationRecoveryReconciler) markApplied(ctx context.Context, recovery *operations.RegistrationRecovery, lease *coordinationv1.Lease, authorization protocol.RegistrationRecoveryAuthorization, now time.Time) (ctrl.Result, error) {
	receipt, err := protocol.SignRegistrationRecoveryTransfer(protocol.RegistrationRecoveryTransferReceipt{
		RecoveryID: authorization.RecoveryID, OrganizationID: authorization.OrganizationID,
		ManagedClusterID: authorization.ManagedClusterID, OldRegistrationID: authorization.OldClusterID,
		NewRegistrationID: authorization.NewClusterID, NewIdentityKeyID: authorization.NewIdentityKeyID,
		ClusterUID: authorization.ClusterUID, ExpectedLeaseResourceVersion: authorization.ExpectedLeaseVersion,
		LeaseResourceVersion: lease.ResourceVersion, ExpectedFencingGeneration: authorization.ExpectedFencingGeneration,
		FencingGeneration: authorization.NewFencingGeneration, OperationDigest: authorization.OperationDigest,
		TransferredAt: now.UTC(),
	}, r.Signer)
	if err != nil {
		return ctrl.Result{}, err
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return ctrl.Result{}, err
	}
	recovery.Status.ObservedGeneration = recovery.Generation
	recovery.Status.Phase = "Applied"
	recovery.Status.Reason = "AuthorizedLeaseTransfer"
	recovery.Status.LeaseResourceVersion = lease.ResourceVersion
	recovery.Status.FencingGeneration = authorization.NewFencingGeneration
	recovery.Status.TransferReceipt = string(encoded)
	completed := metav1.NewTime(now)
	recovery.Status.CompletedAt = &completed
	return ctrl.Result{}, r.Client.Status().Update(ctx, recovery)
}

func (r *RegistrationRecoveryReconciler) verifyLocalQuiescence(ctx context.Context, evidence *protocol.RegistrationRecoveryEvidence) error {
	var list operations.NodeMaintenanceList
	if err := r.Reader.List(ctx, &list, client.InNamespace(r.Namespace)); err != nil {
		return err
	}
	snapshots := make([]protocol.RegistrationRecoveryOperation, 0, len(list.Items))
	active, pendingAck := 0, 0
	for i := range list.Items {
		item := &list.Items[i]
		acknowledged := int64(0)
		if raw := item.Annotations[protocol.AckAnnotation]; raw != "" {
			value, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || value < 0 {
				return fmt.Errorf("invalid operation acknowledgement")
			}
			acknowledged = value
		}
		if !protocol.TerminalPhase(item.Status.Phase) {
			active++
		}
		if acknowledged < item.Status.Sequence {
			pendingAck++
		}
		hasFinalizer := false
		for _, finalizer := range item.Finalizers {
			if finalizer == protocol.OperationFinalizer {
				hasFinalizer = true
				break
			}
		}
		if !protocol.TerminalPhase(item.Status.Phase) || acknowledged < item.Status.Sequence || hasFinalizer {
			return fmt.Errorf("operation is active, unacknowledged, or retained for recovery")
		}
		snapshots = append(snapshots, protocol.RegistrationRecoveryOperation{Name: item.Name, UID: string(item.UID), Phase: item.Status.Phase, Sequence: item.Status.Sequence, Acknowledged: acknowledged, HasSafetyFinalizer: hasFinalizer})
	}
	digest, err := protocol.RegistrationRecoveryOperationDigest(snapshots)
	if err != nil {
		return err
	}
	if len(list.Items) != evidence.NodeMaintenanceCount || active != evidence.ActiveOperationCount || pendingAck != evidence.PendingAcknowledgement || digest != evidence.OperationDigest || evidence.ActiveReservationCount != 0 {
		return fmt.Errorf("live local state differs from signed evidence")
	}
	return nil
}

func (r *RegistrationRecoveryReconciler) reject(ctx context.Context, recovery *operations.RegistrationRecovery, reason string) (ctrl.Result, error) {
	recovery.Status.ObservedGeneration = recovery.Generation
	recovery.Status.Phase = "Rejected"
	recovery.Status.Reason = reason
	return ctrl.Result{}, r.Client.Status().Update(ctx, recovery)
}

func (r *RegistrationRecoveryReconciler) block(ctx context.Context, recovery *operations.RegistrationRecovery, reason string) (ctrl.Result, error) {
	recovery.Status.ObservedGeneration = recovery.Generation
	recovery.Status.Phase = "Blocked"
	recovery.Status.Reason = reason
	if err := r.Client.Status().Update(ctx, recovery); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

func (r *RegistrationRecoveryReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func stringIDFromName(name string) string {
	return strings.TrimPrefix(name, "recovery-")
}

func leaseExpired(lease *coordinationv1.Lease, now time.Time) bool {
	if lease.Spec.RenewTime == nil || lease.Spec.LeaseDurationSeconds == nil || *lease.Spec.LeaseDurationSeconds <= 0 || lease.Spec.RenewTime.After(now.Add(5*time.Second)) {
		return false
	}
	return !now.Before(lease.Spec.RenewTime.Add(time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second))
}

func recoveryInt32Pointer(value int32) *int32 { return &value }
