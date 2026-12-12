package admission

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
)

const helmKeepAnnotation = "helm.sh/resource-policy"
const helmHookAnnotation = "helm.sh/hook"
const helmHookWeightAnnotation = "helm.sh/hook-weight"
const kubectlLastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"
const helmManagedByLabel = "app.kubernetes.io/managed-by"
const helmReleaseNameAnnotation = "meta.helm.sh/release-name"
const helmReleaseNamespaceAnnotation = "meta.helm.sh/release-namespace"
const argocdPruneAnnotation = "argocd.argoproj.io/sync-options"
const fluxPruneAnnotation = "kustomize.toolkit.fluxcd.io/prune"

// RegistrationLeaseBoundary validates every API-server write to the one
// KORDEX connection Lease. Service-account UserInfo comes from Kubernetes
// authentication; object annotations are never used to identify the writer.
type RegistrationLeaseBoundary struct {
	Reader                 client.Reader
	Keys                   map[string]ed25519.PublicKey
	ManagedClusterID       string
	RegistrationID         string
	Namespace              string
	AgentServiceAccount    string
	OperatorServiceAccount string
	Now                    func() time.Time
}

func (h *RegistrationLeaseBoundary) Handle(ctx context.Context, request admission.Request) admission.Response {
	if request.Resource.Group != "coordination.k8s.io" || request.Resource.Version != "v1" || request.Resource.Resource != "leases" || request.Name != protocol.ConnectionLease || request.Namespace != h.Namespace {
		return admission.Allowed("outside the protected connection Lease scope")
	}
	if h.Reader == nil || !protocol.ValidUUID(h.ManagedClusterID) || !protocol.ValidUUID(h.RegistrationID) || h.Namespace == "" || h.AgentServiceAccount == "" || h.OperatorServiceAccount == "" {
		return leaseDenied("registration Lease admission is not configured")
	}
	if request.SubResource != "" {
		return leaseDenied("connection Lease subresources are denied")
	}
	agentUser := "system:serviceaccount:" + h.Namespace + ":" + h.AgentServiceAccount
	operatorUser := "system:serviceaccount:" + h.Namespace + ":" + h.OperatorServiceAccount
	switch request.Operation {
	case admissionv1.Create:
		var next coordinationv1.Lease
		if err := json.Unmarshal(request.Object.Raw, &next); err != nil {
			return leaseDenied("invalid connection Lease object")
		}
		// The API server assigns UID, creationTimestamp, and managedFields before
		// admission on create, so those server-owned metadata fields are expected.
		if next.Name != protocol.ConnectionLease || next.Namespace != h.Namespace || !emptyHolder(&next) || hasRecoveryIdentity(&next) || !validInitialLeaseMetadata(next.Labels, next.Annotations, h.Namespace, true) || len(next.OwnerReferences) != 0 || len(next.Finalizers) != 0 || next.ResourceVersion != "" || next.Spec.RenewTime != nil || next.Spec.LeaseDurationSeconds != nil || next.Spec.LeaseTransitions != nil || next.Spec.AcquireTime != nil {
			return leaseDenied("only an unowned connection Lease may be created")
		}
		return admission.Allowed("unowned initial Lease")
	case admissionv1.Delete:
		return leaseDenied("the protected connection Lease cannot be deleted")
	case admissionv1.Update:
		var previous, next coordinationv1.Lease
		if err := json.Unmarshal(request.OldObject.Raw, &previous); err != nil {
			return leaseDenied("invalid old connection Lease")
		}
		if err := json.Unmarshal(request.Object.Raw, &next); err != nil {
			return leaseDenied("invalid new connection Lease")
		}
		if previous.Name != protocol.ConnectionLease || previous.Namespace != h.Namespace || next.Name != previous.Name || next.Namespace != previous.Namespace {
			return leaseDenied("connection Lease identity changed")
		}
		switch request.UserInfo.Username {
		case agentUser:
			if !h.agentRenewal(&previous, &next) {
				return leaseDenied("agent may renew only its existing connection Lease holder")
			}
			return admission.Allowed("same-holder renewal")
		case operatorUser:
			if h.initialOwnership(ctx, &previous, &next) {
				return admission.Allowed("initialize an unowned connection Lease")
			}
			if err := h.authorizedTransfer(ctx, &previous, &next); err != nil {
				return leaseDenied(err.Error())
			}
			return admission.Allowed("verified registration recovery transfer")
		default:
			return leaseDenied("only the authenticated agent may renew or the operator may initialize/recover the connection Lease")
		}
	default:
		return leaseDenied("unsupported connection Lease admission operation")
	}
}

func validInitialLeaseMetadata(labels, annotations map[string]string, namespace string, allowLastApplied bool) bool {
	// Helm pre-install hooks bootstrap a missing unowned Lease without placing it
	// in the release's normal manifest. This keeps upgrades, rollbacks and
	// uninstall from replaying installer state over the runtime-owned Lease.
	// Accept only this exact retained hook shape; deletion policies and unknown
	// hook metadata remain denied.
	if hook, isHook := annotations[helmHookAnnotation]; isHook {
		return len(labels) == 0 && len(annotations) == 3 && hook == "pre-install" &&
			annotations[helmHookWeightAnnotation] == "-10" && annotations[helmKeepAnnotation] == "keep"
	}
	if _, hasHookWeight := annotations[helmHookWeightAnnotation]; hasHookWeight {
		return false
	}
	for key, value := range labels {
		if key != helmManagedByLabel || value != "Helm" {
			return false
		}
	}
	_, hasHelmReleaseName := annotations[helmReleaseNameAnnotation]
	_, hasHelmReleaseNamespace := annotations[helmReleaseNamespaceAnnotation]
	if len(labels) > 0 && (!hasHelmReleaseName || !hasHelmReleaseNamespace) {
		return false
	}
	if hasHelmReleaseName != hasHelmReleaseNamespace {
		return false
	}
	if len(annotations) == 0 {
		return len(labels) == 0
	}
	// These exact Helm and GitOps fields affect only resource ownership and
	// pruning. They carry no writer identity or transfer authority. Unknown
	// metadata remains denied, and kubectl's recorded source must itself be an
	// unowned bootstrap Lease with only these packaging fields.
	for key, value := range annotations {
		switch key {
		case helmKeepAnnotation:
			if value != "keep" {
				return false
			}
		case helmReleaseNameAnnotation:
			if !validHelmReleaseName(value) {
				return false
			}
		case helmReleaseNamespaceAnnotation:
			if value != namespace {
				return false
			}
		case argocdPruneAnnotation:
			if value != "Prune=false" {
				return false
			}
		case fluxPruneAnnotation:
			if value != "disabled" {
				return false
			}
		case kubectlLastAppliedAnnotation:
			if !allowLastApplied {
				return false
			}
			var applied coordinationv1.Lease
			if json.Unmarshal([]byte(value), &applied) != nil || applied.Name != protocol.ConnectionLease || applied.Namespace != namespace || !emptyHolder(&applied) || hasRecoveryIdentity(&applied) || len(applied.OwnerReferences) != 0 || len(applied.Finalizers) != 0 || applied.Spec.RenewTime != nil || applied.Spec.LeaseDurationSeconds != nil || applied.Spec.LeaseTransitions != nil || applied.Spec.AcquireTime != nil {
				return false
			}
			if !validInitialLeaseMetadata(applied.Labels, applied.Annotations, namespace, false) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validHelmReleaseName(name string) bool {
	if len(name) == 0 || len(name) > 53 {
		return false
	}
	for index, character := range name {
		valid := character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || index > 0 && index < len(name)-1 && character == '-'
		if !valid {
			return false
		}
	}
	first := name[0] >= 'a' && name[0] <= 'z' || name[0] >= '0' && name[0] <= '9'
	last := name[len(name)-1] >= 'a' && name[len(name)-1] <= 'z' || name[len(name)-1] >= '0' && name[len(name)-1] <= '9'
	return first && last
}

func (h *RegistrationLeaseBoundary) agentRenewal(previous, next *coordinationv1.Lease) bool {
	if emptyHolder(previous) || previous.Spec.HolderIdentity == nil || next.Spec.HolderIdentity == nil || *previous.Spec.HolderIdentity != *next.Spec.HolderIdentity {
		return false
	}
	activeRegistration := *previous.Spec.HolderIdentity
	if !validLeaseIdentity(previous, activeRegistration) || !validLeaseIdentity(next, activeRegistration) || next.Spec.RenewTime == nil || !validRenewalTime(next.Spec.RenewTime.Time, h.now()) || next.Spec.LeaseDurationSeconds == nil || *next.Spec.LeaseDurationSeconds != int32(protocol.ConnectionTTL.Seconds()) {
		return false
	}
	return sameLeaseExcept(previous, next, func(left, right *coordinationv1.Lease) {
		left.Spec.RenewTime = right.Spec.RenewTime
		left.Spec.LeaseDurationSeconds = right.Spec.LeaseDurationSeconds
	})
}

func (h *RegistrationLeaseBoundary) initialOwnership(ctx context.Context, previous, next *coordinationv1.Lease) bool {
	if next.Spec.HolderIdentity == nil || *next.Spec.HolderIdentity != h.RegistrationID {
		return false
	}
	oldHolder := ""
	if previous.Spec.HolderIdentity != nil {
		oldHolder = *previous.Spec.HolderIdentity
	}
	if oldHolder != "" && oldHolder != h.RegistrationID {
		return false
	}
	uid, err := h.clusterUID(ctx)
	if err != nil || uid == "" || next.Annotations[protocol.RegistrationClusterUIDAnnotation] != uid || leaseGeneration(previous) != 0 || leaseGeneration(next) != 0 || next.Annotations[protocol.RegistrationRecoveryIDAnnotation] != "" || previous.Annotations[protocol.RegistrationRecoveryIDAnnotation] != "" || previous.Annotations[protocol.RegistrationClusterUIDAnnotation] != "" && previous.Annotations[protocol.RegistrationClusterUIDAnnotation] != uid {
		return false
	}
	if next.Spec.RenewTime == nil || !validRenewalTime(next.Spec.RenewTime.Time, h.now()) || next.Spec.LeaseDurationSeconds == nil || *next.Spec.LeaseDurationSeconds != int32(protocol.ConnectionTTL.Seconds()) || next.Annotations[protocol.RegistrationFencingGenerationAnnotation] != "0" {
		return false
	}
	return sameLeaseExcept(previous, next, func(left, right *coordinationv1.Lease) {
		left.Spec.HolderIdentity = right.Spec.HolderIdentity
		left.Spec.RenewTime = right.Spec.RenewTime
		left.Spec.LeaseDurationSeconds = right.Spec.LeaseDurationSeconds
		copyAnnotation(left, right, protocol.RegistrationClusterUIDAnnotation)
		copyAnnotation(left, right, protocol.RegistrationFencingGenerationAnnotation)
	}) && noRecoveryID(next)
}

func (h *RegistrationLeaseBoundary) authorizedTransfer(ctx context.Context, previous, next *coordinationv1.Lease) error {
	if previous.Spec.HolderIdentity == nil || !protocol.ValidUUID(*previous.Spec.HolderIdentity) || next.Spec.HolderIdentity == nil || !protocol.ValidUUID(*next.Spec.HolderIdentity) {
		return fmt.Errorf("recovery transfer has invalid holder identities")
	}
	if next.Spec.RenewTime == nil || !validRenewalTime(next.Spec.RenewTime.Time, h.now()) || next.Spec.LeaseDurationSeconds == nil || *next.Spec.LeaseDurationSeconds != int32(protocol.ConnectionTTL.Seconds()) {
		return fmt.Errorf("recovery transfer has invalid renewal fields")
	}
	recoveryID := next.Annotations[protocol.RegistrationRecoveryIDAnnotation]
	if !protocol.ValidUUID(recoveryID) {
		return fmt.Errorf("recovery transfer identifier is missing")
	}
	var recovery operations.RegistrationRecovery
	if err := h.Reader.Get(ctx, types.NamespacedName{Namespace: h.Namespace, Name: "recovery-" + recoveryID}, &recovery); err != nil {
		return fmt.Errorf("signed recovery record is unavailable: %w", err)
	}
	if recovery.Namespace != h.Namespace || recovery.Status.Phase == "Rejected" || recovery.Status.Phase == "Applied" {
		return fmt.Errorf("signed recovery record is not eligible")
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if json.Unmarshal([]byte(recovery.Spec.Evidence), &evidence) != nil {
		return fmt.Errorf("signed recovery evidence is invalid")
	}
	signed := protocol.SignedRegistrationRecoveryAuthorization{Authorization: recovery.Spec.Authorization, Signature: recovery.Spec.Signature}
	now := h.now()
	authorization, err := protocol.VerifyRegistrationRecovery(signed, h.Keys, now)
	if err != nil {
		return fmt.Errorf("signed recovery authorization is invalid or expired: %w", err)
	}
	if err = protocol.ValidateRegistrationRecoveryDecision(evidence, authorization, now); err != nil {
		return fmt.Errorf("recovery evidence does not authorize transfer: %w", err)
	}
	uid, err := h.clusterUID(ctx)
	if err != nil || uid == "" || authorization.RecoveryID != recoveryID || authorization.OldClusterID != *previous.Spec.HolderIdentity || authorization.NewClusterID != *next.Spec.HolderIdentity || authorization.NewClusterID == authorization.OldClusterID || authorization.ManagedClusterID != h.ManagedClusterID || evidence.ManagedClusterID != h.ManagedClusterID || authorization.ClusterUID != uid || authorization.ExpectedLeaseVersion != previous.ResourceVersion || authorization.OperationDigest != evidence.OperationDigest {
		return fmt.Errorf("recovery authorization does not bind this Lease")
	}
	oldGeneration, err := parseLeaseGeneration(previous)
	if err != nil || oldGeneration != authorization.ExpectedFencingGeneration || authorization.NewFencingGeneration != oldGeneration+1 || leaseGeneration(next) != authorization.NewFencingGeneration {
		return fmt.Errorf("recovery fencing generation is stale or invalid")
	}
	if next.Annotations[protocol.RegistrationClusterUIDAnnotation] != uid || next.Annotations[protocol.RegistrationRecoveryIDAnnotation] != recoveryID {
		return fmt.Errorf("recovery Lease identity annotations do not match authorization")
	}
	if evidence.NodeMaintenanceCount < 0 || evidence.ActiveReservationCount != 0 {
		return fmt.Errorf("recovery evidence reports unresolved local reservations")
	}
	if err = h.verifyLocalQuiescence(ctx, &evidence); err != nil {
		return fmt.Errorf("live local operations are not reconciled: %w", err)
	}
	if authorization.Mode == protocol.RecoveryModeIndependent && !connectionLeaseExpired(previous, now) {
		return fmt.Errorf("foreign connection Lease has not expired")
	}
	if !sameLeaseExcept(previous, next, func(left, right *coordinationv1.Lease) {
		left.Spec.HolderIdentity = right.Spec.HolderIdentity
		left.Spec.RenewTime = right.Spec.RenewTime
		left.Spec.LeaseDurationSeconds = right.Spec.LeaseDurationSeconds
		for _, key := range []string{protocol.RegistrationClusterUIDAnnotation, protocol.RegistrationRecoveryIDAnnotation, protocol.RegistrationFencingGenerationAnnotation} {
			copyAnnotation(left, right, key)
		}
	}) {
		return fmt.Errorf("recovery transfer changed unauthorized Lease fields")
	}
	return nil
}

func (h *RegistrationLeaseBoundary) verifyLocalQuiescence(ctx context.Context, evidence *protocol.RegistrationRecoveryEvidence) error {
	var list operations.NodeMaintenanceList
	if err := h.Reader.List(ctx, &list, client.InNamespace(h.Namespace)); err != nil {
		return err
	}
	snapshots := make([]protocol.RegistrationRecoveryOperation, 0, len(list.Items))
	active, pendingAck := 0, 0
	for i := range list.Items {
		item := &list.Items[i]
		ack := int64(0)
		if raw := item.Annotations[protocol.AckAnnotation]; raw != "" {
			value, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || value < 0 {
				return fmt.Errorf("invalid operation acknowledgement")
			}
			ack = value
		}
		terminal := protocol.TerminalPhase(item.Status.Phase)
		if !terminal {
			active++
		}
		if ack < item.Status.Sequence {
			pendingAck++
		}
		hasFinalizer := false
		for _, finalizer := range item.Finalizers {
			if finalizer == protocol.OperationFinalizer {
				hasFinalizer = true
			}
		}
		if !terminal || ack < item.Status.Sequence || hasFinalizer {
			return fmt.Errorf("operation %s remains active, unacknowledged, or finalizer-protected", item.Name)
		}
		snapshots = append(snapshots, protocol.RegistrationRecoveryOperation{Name: item.Name, UID: string(item.UID), Phase: item.Status.Phase, Sequence: item.Status.Sequence, Acknowledged: ack, HasSafetyFinalizer: hasFinalizer})
	}
	digest, err := protocol.RegistrationRecoveryOperationDigest(snapshots)
	if err != nil {
		return err
	}
	if len(list.Items) != evidence.NodeMaintenanceCount || active != evidence.ActiveOperationCount || pendingAck != evidence.PendingAcknowledgement || digest != evidence.OperationDigest {
		return fmt.Errorf("live operation inventory differs from signed evidence")
	}
	var slot coordinationv1.Lease
	err = h.Reader.Get(ctx, types.NamespacedName{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, &slot)
	if err == nil && slot.Spec.HolderIdentity != nil && *slot.Spec.HolderIdentity != "" {
		return fmt.Errorf("maintenance reservation remains held")
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func (h *RegistrationLeaseBoundary) clusterUID(ctx context.Context) (string, error) {
	var namespace corev1.Namespace
	if err := h.Reader.Get(ctx, types.NamespacedName{Name: "kube-system"}, &namespace); err != nil {
		return "", err
	}
	return string(namespace.UID), nil
}

func (h *RegistrationLeaseBoundary) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func leaseDenied(message string) admission.Response {
	return admission.Denied(fmt.Sprintf("connection Lease admission: %s (HTTP %d)", message, http.StatusForbidden))
}

func emptyHolder(lease *coordinationv1.Lease) bool {
	return lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == ""
}

func noRecoveryID(lease *coordinationv1.Lease) bool {
	return lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] == ""
}

func hasRecoveryIdentity(lease *coordinationv1.Lease) bool {
	return !noRecoveryID(lease) || lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != "" || lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] != ""
}

func leaseGeneration(lease *coordinationv1.Lease) int64 {
	value, err := parseLeaseGeneration(lease)
	if err != nil {
		return -1
	}
	return value
}

func parseLeaseGeneration(lease *coordinationv1.Lease) (int64, error) {
	raw := lease.Annotations[protocol.RegistrationFencingGenerationAnnotation]
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < 0 {
		return 0, fmt.Errorf("invalid fencing generation")
	}
	return value, nil
}

func connectionLeaseExpired(lease *coordinationv1.Lease, now time.Time) bool {
	if lease.Spec.RenewTime == nil || lease.Spec.LeaseDurationSeconds == nil || *lease.Spec.LeaseDurationSeconds <= 0 || lease.Spec.RenewTime.After(now.Add(5*time.Second)) {
		return false
	}
	return !now.Before(lease.Spec.RenewTime.Add(time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second))
}

func validRenewalTime(renewal, now time.Time) bool {
	return !renewal.After(now.Add(5*time.Second)) && !renewal.Before(now.Add(-protocol.ConnectionTTL))
}

func validLeaseIdentity(lease *coordinationv1.Lease, clusterID string) bool {
	return lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity == clusterID && protocol.ValidUUID(clusterID) && leaseGeneration(lease) >= 0 && lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != "" && noRecoveryID(lease) == (leaseGeneration(lease) == 0)
}

func sameLeaseExcept(previous, next *coordinationv1.Lease, normalize func(*coordinationv1.Lease, *coordinationv1.Lease)) bool {
	left, right := previous.DeepCopy(), next.DeepCopy()
	left.ResourceVersion, right.ResourceVersion = "", ""
	left.ManagedFields, right.ManagedFields = nil, nil
	normalize(left, right)
	return equality.Semantic.DeepEqual(left, right)
}

func copyAnnotation(left *coordinationv1.Lease, right *coordinationv1.Lease, key string) {
	if left.Annotations == nil && right.Annotations == nil {
		return
	}
	if left.Annotations == nil {
		left.Annotations = map[string]string{}
	}
	if value, ok := right.Annotations[key]; ok {
		left.Annotations[key] = value
	} else {
		delete(left.Annotations, key)
	}
}
