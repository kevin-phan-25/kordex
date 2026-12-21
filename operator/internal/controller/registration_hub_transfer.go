package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strconv"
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

// RegistrationHubTransferReconciler is the only component allowed to apply a
// cross-Hub authority handoff to the cluster-local connection Lease.
type RegistrationHubTransferReconciler struct {
	Client           client.Client
	Reader           client.Reader
	Keys             map[string]ed25519.PublicKey
	Signer           ed25519.PrivateKey
	ManagedClusterID string
	Namespace        string
	Now              func() time.Time
}

func (r *RegistrationHubTransferReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&operations.RegistrationHubTransfer{}).Complete(r)
}

func (r *RegistrationHubTransferReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	transfer := &operations.RegistrationHubTransfer{}
	if err := r.Reader.Get(ctx, request.NamespacedName, transfer); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if transfer.Status.Phase == "Applied" || transfer.Status.Phase == "Rejected" {
		return ctrl.Result{}, nil
	}
	if transfer.Namespace != r.Namespace || !protocol.ValidUUID(r.ManagedClusterID) {
		return r.rejectTransfer(ctx, transfer, "OperatorConfigurationMismatch")
	}
	var release protocol.SignedRegistrationTransferRelease
	if json.Unmarshal([]byte(transfer.Spec.SourceRelease), &release) != nil {
		return r.rejectTransfer(ctx, transfer, "InvalidSourceRelease")
	}
	sourcePublic, err := protocol.DecodeKey(transfer.Spec.SourceHubPublicKey)
	trustedSource, trusted := r.Keys[release.Release.SourceHubKeyID]
	if err != nil || !trusted || !bytes.Equal(sourcePublic, trustedSource) {
		return r.rejectTransfer(ctx, transfer, "SourceHubIdentityUntrusted")
	}
	if protocol.VerifyRegistrationTransferRelease(release, sourcePublic, transfer.Spec.DestinationHubKeyID, r.now()) != nil || release.Release.ManagedClusterID != r.ManagedClusterID {
		return r.rejectTransfer(ctx, transfer, "SourceReleaseRejected")
	}
	destinationPublic, destinationErr := protocol.DecodeKey(transfer.Spec.DestinationHubPublicKey)
	if destinationErr != nil || protocol.KeyID(destinationPublic) != transfer.Spec.DestinationHubKeyID {
		return r.rejectTransfer(ctx, transfer, "DestinationHubIdentityMismatch")
	}
	if pinned, known := r.Keys[transfer.Spec.DestinationHubKeyID]; known && !bytes.Equal(pinned, destinationPublic) {
		return r.rejectTransfer(ctx, transfer, "DestinationHubIdentityConflict")
	}
	if len(r.Signer) != ed25519.PrivateKeySize || protocol.KeyID(r.Signer.Public().(ed25519.PublicKey)) != release.Release.RecoveryOperatorKeyID {
		return r.blockTransfer(ctx, transfer, "LocalOperatorSignerUnavailable")
	}
	var namespace corev1.Namespace
	if err = r.Reader.Get(ctx, types.NamespacedName{Name: "kube-system"}, &namespace); err != nil || string(namespace.UID) != release.Release.ClusterUID {
		return r.blockTransfer(ctx, transfer, "ClusterIdentityMismatch")
	}
	var lease coordinationv1.Lease
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: protocol.ConnectionLease}, &lease); err != nil {
		return r.blockTransfer(ctx, transfer, "ConnectionLeaseUnavailable")
	}
	now := r.now()
	if transfer.Spec.Authorization == "" {
		if transfer.Status.OperatorConsent != "" {
			return ctrl.Result{RequeueAfter: time.Minute}, nil
		}
		if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != release.Release.OldRegistrationID || lease.ResourceVersion == "" ||
			lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != release.Release.ClusterUID || transferIDAnnotation(&lease) != "" {
			return r.blockTransfer(ctx, transfer, "SourceLeaseOwnershipChanged")
		}
		generation, parseErr := parseFencing(&lease)
		if parseErr != nil || generation != release.Release.FencingGeneration {
			return r.blockTransfer(ctx, transfer, "SourceFencingChanged")
		}
		if err = r.verifyTransferLocalQuiescence(ctx, release.Release.OperationDigest); err != nil {
			return r.blockTransfer(ctx, transfer, "LocalOperationsUnresolved")
		}
		if err = r.verifyTransferSlotLease(ctx); err != nil {
			return r.blockTransfer(ctx, transfer, "MaintenanceReservationRetained")
		}
		consent, signErr := protocol.SignRegistrationTransferOperatorConsent(release, protocol.RegistrationTransferOperatorConsent{
			TransferID: release.Release.TransferID, ManagedClusterID: release.Release.ManagedClusterID, ClusterUID: release.Release.ClusterUID,
			ObservedHolderID: *lease.Spec.HolderIdentity, LeaseResourceVersion: lease.ResourceVersion,
			FencingGeneration: generation, OperationDigest: release.Release.OperationDigest, ObservedAt: now,
		}, r.Signer, sourcePublic, transfer.Spec.DestinationHubKeyID, now)
		if signErr != nil {
			return r.rejectTransfer(ctx, transfer, "OperatorConsentRejected")
		}
		encoded, marshalErr := json.Marshal(consent)
		if marshalErr != nil {
			return ctrl.Result{}, marshalErr
		}
		transfer.Status.ObservedGeneration = transfer.Generation
		transfer.Status.Phase = "ConsentReady"
		transfer.Status.Reason = "LocalLeaseVerified"
		transfer.Status.OperatorConsent = string(encoded)
		return ctrl.Result{}, r.Client.Status().Update(ctx, transfer)
	}
	var consent protocol.SignedRegistrationTransferOperatorConsent
	var signedAuthorization protocol.SignedRegistrationTransferAuthorization
	if json.Unmarshal([]byte(transfer.Spec.OperatorConsent), &consent) != nil || json.Unmarshal([]byte(transfer.Spec.Authorization), &signedAuthorization) != nil {
		return r.rejectTransfer(ctx, transfer, "InvalidTransferAuthorization")
	}
	if !signedAuthorization.Authorization.ExpiresAt.IsZero() && !now.Before(signedAuthorization.Authorization.ExpiresAt) {
		return r.blockTransfer(ctx, transfer, "DestinationAuthorizationExpired")
	}
	if protocol.VerifyRegistrationTransferAuthorization(signedAuthorization, release, consent, destinationPublic, sourcePublic, now) != nil {
		return r.rejectTransfer(ctx, transfer, "DestinationAuthorizationRejected")
	}
	auth := signedAuthorization.Authorization
	if auth.ManagedClusterID != r.ManagedClusterID || auth.ClusterUID != string(namespace.UID) {
		return r.rejectTransfer(ctx, transfer, "ClusterIdentityMismatch")
	}
	if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity == auth.NewRegistrationID &&
		lease.Annotations[protocol.RegistrationTransferIDAnnotation] == auth.TransferID && lease.Annotations[protocol.RegistrationClusterUIDAnnotation] == auth.ClusterUID &&
		lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] == strconv.FormatInt(auth.NewFencing, 10) {
		if lease.Spec.RenewTime == nil || lease.Spec.RenewTime.Time.Before(auth.IssuedAt.Add(-protocol.ClockSkew)) || !lease.Spec.RenewTime.Time.Before(auth.ExpiresAt) {
			return r.blockTransfer(ctx, transfer, "TransferredLeaseTimeOutsideAuthorization")
		}
		return r.markTransferApplied(ctx, transfer, signedAuthorization, lease.Spec.RenewTime.Time.UTC())
	}
	if lease.ResourceVersion != auth.LeaseResourceVersion || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != auth.OldRegistrationID ||
		lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != auth.ClusterUID || lease.Annotations[protocol.RegistrationTransferIDAnnotation] != "" ||
		lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] != "" {
		return r.blockTransfer(ctx, transfer, "SourceLeaseOwnershipChanged")
	}
	generation, parseErr := parseFencing(&lease)
	if parseErr != nil || generation != auth.ExpectedFencing {
		return r.blockTransfer(ctx, transfer, "SourceFencingChanged")
	}
	if err = r.verifyTransferLocalQuiescence(ctx, auth.OperationDigest); err != nil {
		return r.blockTransfer(ctx, transfer, "LocalOperationsUnresolved")
	}
	if err = r.verifyTransferSlotLease(ctx); err != nil {
		return r.blockTransfer(ctx, transfer, "MaintenanceReservationRetained")
	}
	annotations := lease.Annotations
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[protocol.RegistrationTransferIDAnnotation] = auth.TransferID
	annotations[protocol.RegistrationClusterUIDAnnotation] = auth.ClusterUID
	annotations[protocol.RegistrationFencingGenerationAnnotation] = strconv.FormatInt(auth.NewFencing, 10)
	holder := auth.NewRegistrationID
	lease.Spec.HolderIdentity = &holder
	lease.Spec.RenewTime = &metav1.MicroTime{Time: now}
	lease.Annotations = annotations
	if err = r.Client.Update(ctx, &lease); err != nil {
		if apierrors.IsConflict(err) {
			return r.blockTransfer(ctx, transfer, "ConnectionLeaseChanged")
		}
		return ctrl.Result{}, err
	}
	return r.markTransferApplied(ctx, transfer, signedAuthorization, now)
}

func (r *RegistrationHubTransferReconciler) markTransferApplied(ctx context.Context, transfer *operations.RegistrationHubTransfer, authorization protocol.SignedRegistrationTransferAuthorization, transferredAt time.Time) (ctrl.Result, error) {
	digest, err := protocol.RegistrationTransferAuthorizationDigest(authorization)
	if err != nil {
		return ctrl.Result{}, err
	}
	a := authorization.Authorization
	var lease coordinationv1.Lease
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: protocol.ConnectionLease}, &lease); err != nil {
		return ctrl.Result{}, err
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != a.NewRegistrationID || lease.Annotations[protocol.RegistrationTransferIDAnnotation] != a.TransferID ||
		lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != a.ClusterUID || lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] != strconv.FormatInt(a.NewFencing, 10) {
		return r.blockTransfer(ctx, transfer, "TransferredLeaseChangedBeforeReceipt")
	}
	receipt, err := protocol.SignRegistrationTransferOperatorReceipt(protocol.RegistrationTransferOperatorReceipt{
		TransferID: a.TransferID, AuthorizationDigest: digest, ManagedClusterID: a.ManagedClusterID, ClusterUID: a.ClusterUID,
		OldRegistrationID: a.OldRegistrationID, NewRegistrationID: a.NewRegistrationID,
		ExpectedLeaseResourceVersion: a.LeaseResourceVersion, LeaseResourceVersion: lease.ResourceVersion,
		ExpectedFencingGeneration: a.ExpectedFencing, FencingGeneration: a.NewFencing,
		OperationDigest: a.OperationDigest, TransferredAt: transferredAt,
	}, r.Signer)
	if err != nil {
		return ctrl.Result{}, err
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return ctrl.Result{}, err
	}
	transfer.Status.ObservedGeneration = transfer.Generation
	transfer.Status.Phase = "Applied"
	transfer.Status.Reason = "AuthorizedLeaseTransfer"
	transfer.Status.OperatorReceipt = string(encoded)
	return ctrl.Result{}, r.Client.Status().Update(ctx, transfer)
}

func (r *RegistrationHubTransferReconciler) verifyTransferLocalQuiescence(ctx context.Context, expectedDigest string) error {
	var list operations.NodeMaintenanceList
	if err := r.Reader.List(ctx, &list, client.InNamespace(r.Namespace)); err != nil {
		return err
	}
	snapshots := make([]protocol.RegistrationRecoveryOperation, 0, len(list.Items))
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
		finalizer := false
		for _, value := range item.Finalizers {
			if value == protocol.OperationFinalizer {
				finalizer = true
				break
			}
		}
		if !protocol.TerminalPhase(item.Status.Phase) || acknowledged < item.Status.Sequence || finalizer {
			return fmt.Errorf("local operation remains active, unacknowledged, or recoverable")
		}
		snapshots = append(snapshots, protocol.RegistrationRecoveryOperation{Name: item.Name, UID: string(item.UID), Phase: item.Status.Phase, Sequence: item.Status.Sequence, Acknowledged: acknowledged, HasSafetyFinalizer: finalizer})
	}
	digest, err := protocol.RegistrationRecoveryOperationDigest(snapshots)
	if err != nil || digest != expectedDigest {
		return fmt.Errorf("local operation snapshot differs from signed transfer")
	}
	return nil
}

func (r *RegistrationHubTransferReconciler) verifyTransferSlotLease(ctx context.Context) error {
	var slot coordinationv1.Lease
	err := r.Reader.Get(ctx, types.NamespacedName{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, &slot)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if slot.Spec.HolderIdentity != nil && *slot.Spec.HolderIdentity != "" {
		return fmt.Errorf("maintenance reservation is held")
	}
	return nil
}

func (r *RegistrationHubTransferReconciler) rejectTransfer(ctx context.Context, transfer *operations.RegistrationHubTransfer, reason string) (ctrl.Result, error) {
	transfer.Status.ObservedGeneration = transfer.Generation
	transfer.Status.Phase = "Rejected"
	transfer.Status.Reason = reason
	return ctrl.Result{}, r.Client.Status().Update(ctx, transfer)
}

func (r *RegistrationHubTransferReconciler) blockTransfer(ctx context.Context, transfer *operations.RegistrationHubTransfer, reason string) (ctrl.Result, error) {
	transfer.Status.ObservedGeneration = transfer.Generation
	transfer.Status.Phase = "Blocked"
	transfer.Status.Reason = reason
	if err := r.Client.Status().Update(ctx, transfer); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

func (r *RegistrationHubTransferReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func transferIDAnnotation(lease *coordinationv1.Lease) string {
	return lease.Annotations[protocol.RegistrationTransferIDAnnotation]
}

func parseFencing(lease *coordinationv1.Lease) (int64, error) {
	value := lease.Annotations[protocol.RegistrationFencingGenerationAnnotation]
	if value == "" {
		return 0, nil
	}
	generation, err := strconv.ParseInt(value, 10, 64)
	if err != nil || generation < 0 {
		return 0, fmt.Errorf("invalid Lease fencing generation")
	}
	return generation, nil
}
