// Package operations delivers hub-authorized work into a durable Kubernetes CRD inbox.
package operations

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"kordex.local/agent/internal/client"
	"kordex.local/agent/internal/state"
	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
)

var Resource = schema.GroupVersionResource{Group: protocol.OperationGroup, Version: protocol.OperationVersion, Resource: protocol.OperationResource}
var RecoveryResource = schema.GroupVersionResource{Group: protocol.OperationGroup, Version: protocol.OperationVersion, Resource: "registrationrecoveries"}
var HubTransferResource = schema.GroupVersionResource{Group: protocol.OperationGroup, Version: protocol.OperationVersion, Resource: "registrationhubtransfers"}

var ErrRegistrationRecoveryPending = errors.New("registration recovery awaits independent authorization and local reconciliation")
var ErrConnectionLeaseNotInitialized = errors.New("connection Lease awaits operator initialization")
var ErrConnectionLeaseIdentityMismatch = errors.New("connection Lease Kubernetes identity or fencing metadata is inconsistent")

type Bridge struct {
	Remote           *client.Client
	TransferRemote   *client.Client
	Dynamic          dynamic.Interface
	Kubernetes       kubernetes.Interface
	StateStore       state.Store
	Namespace        string
	ManagedClusterID string
}

// RecoverRegistration is called after the normal identity endpoint rejects a
// replacement registration. It exposes only the recovery protocol and never
// grants ordinary API or maintenance authority to a pending identity.
func (b *Bridge) RecoverRegistration(ctx context.Context, key ed25519.PrivateKey) (bool, error) {
	lease, err := b.Kubernetes.CoordinationV1().Leases(b.Namespace).Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		// First enrollment precedes operator initialization of this Lease. There
		// is no existing local registration to recover, so normal one-time
		// enrollment may continue. Other API errors remain fail-closed because
		// they do not prove that the Lease is absent.
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, kubeRequestError("GET", "/apis/coordination.k8s.io/v1/namespaces/"+b.Namespace+"/leases/"+protocol.ConnectionLease, err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "" {
		return false, nil
	}
	if *lease.Spec.HolderIdentity != b.Remote.ClusterID {
		return true, b.recoverForeignRegistration(ctx, key, lease)
	}
	if lease.Annotations[protocol.RegistrationTransferIDAnnotation] != "" {
		return true, b.completeHubRegistrationTransfer(ctx, key, lease)
	}
	if lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] != "" {
		return true, b.completeRegistrationRecovery(ctx, key, lease)
	}
	return false, nil
}

func (b *Bridge) Sync(ctx context.Context, key ed25519.PrivateKey) error {
	lease, err := b.connectionLease(ctx)
	if err != nil {
		if lease != nil && lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity != "" && *lease.Spec.HolderIdentity != b.Remote.ClusterID {
			return b.recoverForeignRegistration(ctx, key, lease)
		}
		return err
	}
	if lease.Annotations[protocol.RegistrationTransferIDAnnotation] != "" {
		if err = b.completeHubRegistrationTransfer(ctx, key, lease); err != nil {
			return err
		}
		lease, err = b.connectionLease(ctx)
		if err != nil {
			return err
		}
	}
	if lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] != "" {
		if err = b.completeRegistrationRecovery(ctx, key, lease); err != nil {
			return err
		}
	}
	managedClusterID, err := b.managedClusterIdentity(ctx, lease)
	if err != nil {
		return err
	}
	inbox := b.Dynamic.Resource(Resource).Namespace(b.Namespace)
	input := protocol.OperationSync{Reports: []protocol.OperationReport{}}
	reported := map[string]int64{}
	continuation := ""
	for {
		list, err := inbox.List(ctx, metav1.ListOptions{Limit: 100, Continue: continuation, LabelSelector: protocol.OperationGroup + "/cluster-id=" + managedClusterID})
		if err != nil {
			return kubeRequestError("LIST", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/nodemaintenances", err)
		}
		for i := range list.Items {
			var m operations.NodeMaintenance
			if err = runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, &m); err != nil {
				return err
			}
			var permit protocol.MaintenancePermit
			if err = json.Unmarshal([]byte(m.Spec.Authorization), &permit); err != nil || permit.MaintenanceRequest.Validate() != nil || permit.ClusterID != managedClusterID {
				return fmt.Errorf("invalid durable operation envelope")
			}
			sequence := m.Status.Sequence
			acked := int64(0)
			if value := m.Annotations[protocol.AckAnnotation]; value != "" {
				parsed, err := strconv.ParseInt(value, 10, 64)
				if err != nil || parsed < 0 {
					return fmt.Errorf("invalid durable acknowledgement")
				}
				acked = parsed
			}
			if sequence < 1 || sequence <= acked {
				continue
			}
			// The Operator persists the terminal phase before signing it on a
			// later reconcile. Leave this sequence unacknowledged until then.
			if protocol.TerminalPhase(m.Status.Phase) && (m.Status.SafetyEvidence == nil || m.Status.OperatorAttestation == nil) {
				continue
			}
			report := protocol.OperationReport{OperationID: permit.OperationID, Sequence: sequence, Phase: m.Status.Phase, Reason: m.Status.Reason, Events: m.Status.Events, UpgradeCheckpoint: m.Status.UpgradeCheckpoint, K3sUpgradeCheckpoint: m.Status.K3sUpgradeCheckpoint, ProviderUpgradeCheckpoint: m.Status.ProviderUpgradeCheckpoint, SafetyEvidence: m.Status.SafetyEvidence, OperatorAttestation: m.Status.OperatorAttestation}
			permitCommand := protocol.MaintenanceCommand{Authorization: m.Spec.Authorization, Signature: m.Spec.Signature}
			report, err = protocol.SignOperationReport(report, permitCommand.Digest(), key)
			if err != nil {
				return fmt.Errorf("sign durable operation report: %w", err)
			}
			if !report.Validate() {
				return fmt.Errorf("invalid operator status checkpoint")
			}
			input.Reports = append(input.Reports, report)
			reported[permit.OperationID] = sequence
			if len(input.Reports) == 10 {
				break
			}
		}
		if len(input.Reports) == 10 || list.GetContinue() == "" {
			break
		}
		continuation = list.GetContinue()
	}
	started := time.Now()
	var response protocol.OperationSyncResult
	if err := b.Remote.Call(ctx, "POST", "/v1/agent/operations/sync", input, &response, key); err != nil {
		return fmt.Errorf("POST /v1/agent/operations/sync: %w", err)
	}
	if response.ServerTime.IsZero() || response.ServerTime.Before(started.Add(-5*time.Second)) || response.ServerTime.After(time.Now().Add(5*time.Second)) || len(response.Commands) > 1 || len(response.Controls) > 1 {
		return fmt.Errorf("invalid maintenance synchronization response")
	}
	// Recheck after the network round trip. The connection identity may have
	// changed while the hub was responding; reject the response before creating
	// or acknowledging any local operation state.
	lease, err = b.connectionLease(ctx)
	if err != nil {
		return err
	}
	for _, command := range response.Commands {
		var p protocol.MaintenancePermit
		if json.Unmarshal([]byte(command.Authorization), &p) != nil || p.MaintenanceRequest.Validate() != nil || p.ClusterID != managedClusterID || len(command.Signature) != 86 {
			return fmt.Errorf("invalid maintenance command")
		}
		// The operator independently verifies the hub signature, cluster UID, policy and freshness.
		m := operations.NodeMaintenance{TypeMeta: metav1.TypeMeta{APIVersion: operations.GroupVersion.String(), Kind: "NodeMaintenance"}, ObjectMeta: metav1.ObjectMeta{Name: "op-" + p.OperationID, Namespace: b.Namespace, Finalizers: []string{protocol.OperationFinalizer}, Labels: map[string]string{protocol.OperationGroup + "/cluster-id": managedClusterID}}, Spec: operations.NodeMaintenanceSpec{Authorization: command.Authorization, Signature: command.Signature}}
		data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&m)
		if err != nil {
			return err
		}
		_, err = inbox.Create(ctx, &unstructured.Unstructured{Object: data}, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			existing, err := inbox.Get(ctx, m.Name, metav1.GetOptions{})
			if err != nil {
				return kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/nodemaintenances/"+m.Name, err)
			}
			authorization, _, _ := unstructured.NestedString(existing.Object, "spec", "authorization")
			signature, _, _ := unstructured.NestedString(existing.Object, "spec", "signature")
			if authorization != command.Authorization || signature != command.Signature {
				return fmt.Errorf("operation ID payload conflict")
			}
		} else if err != nil {
			return kubeRequestError("POST", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/nodemaintenances", err)
		}
	}
	for _, control := range response.Controls {
		if control.ClusterID != managedClusterID || !protocol.ValidUUID(control.OperationID) {
			return fmt.Errorf("invalid cancellation delivery")
		}
		object, err := inbox.Get(ctx, "op-"+control.OperationID, metav1.GetOptions{})
		if err != nil {
			return kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/nodemaintenances/op-"+control.OperationID, err)
		}
		encoded, err := json.Marshal(control)
		if err != nil {
			return err
		}
		patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": object.GetResourceVersion(), "annotations": map[string]string{protocol.CancellationAnnotation: string(encoded)}}})
		if err != nil {
			return err
		}
		if _, err = inbox.Patch(ctx, object.GetName(), types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			return kubeRequestError("PATCH", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/nodemaintenances/"+object.GetName(), err)
		}
	}
	for id, sequence := range response.Acknowledged {
		sent, ok := reported[id]
		if !ok || sequence < sent {
			continue
		}
		object, err := inbox.Get(ctx, "op-"+id, metav1.GetOptions{})
		if err != nil {
			return kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/nodemaintenances/op-"+id, err)
		}
		patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": object.GetResourceVersion(), "annotations": map[string]string{protocol.AckAnnotation: strconv.FormatInt(sent, 10)}}})
		if err != nil {
			return err
		}
		if _, err = inbox.Patch(ctx, object.GetName(), types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			return kubeRequestError("PATCH", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/nodemaintenances/"+object.GetName(), err)
		}
	}
	holder := b.Remote.ClusterID
	renewed := metav1.NewMicroTime(response.ServerTime)
	duration := int32(protocol.ConnectionTTL.Seconds())
	lease.Spec.HolderIdentity = &holder
	lease.Spec.RenewTime = &renewed
	lease.Spec.LeaseDurationSeconds = &duration
	_, err = b.Kubernetes.CoordinationV1().Leases(b.Namespace).Update(ctx, lease, metav1.UpdateOptions{})
	if err != nil {
		return kubeRequestError("PUT", "/apis/coordination.k8s.io/v1/namespaces/"+b.Namespace+"/leases/"+protocol.ConnectionLease, err)
	}
	return nil
}

func (b *Bridge) completeRegistrationRecovery(ctx context.Context, key ed25519.PrivateKey, lease *coordinationv1.Lease) error {
	recoveryID := lease.Annotations[protocol.RegistrationRecoveryIDAnnotation]
	generation, err := strconv.ParseInt(lease.Annotations[protocol.RegistrationFencingGenerationAnnotation], 10, 64)
	if err != nil || generation <= 0 || !protocol.ValidUUID(recoveryID) || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != b.Remote.ClusterID {
		return fmt.Errorf("invalid recovered connection Lease")
	}
	clusterNamespace, err := b.Kubernetes.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return kubeRequestError("GET", "/api/v1/namespaces/kube-system", err)
	}
	clusterUID := string(clusterNamespace.UID)
	if clusterUID == "" || lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != clusterUID {
		return fmt.Errorf("recovered connection Lease cluster identity mismatch")
	}
	recoveryObject, err := b.Dynamic.Resource(RecoveryResource).Namespace(b.Namespace).Get(ctx, "recovery-"+recoveryID, metav1.GetOptions{})
	if err != nil {
		return kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationrecoveries/recovery-"+recoveryID, err)
	}
	var recovery operations.RegistrationRecovery
	if err = runtime.DefaultUnstructuredConverter.FromUnstructured(recoveryObject.Object, &recovery); err != nil {
		return err
	}
	if recovery.Status.Phase != "Applied" || recovery.Status.TransferReceipt == "" {
		return fmt.Errorf("local operator has not recorded an authenticated Lease transfer")
	}
	var transferReceipt protocol.SignedRegistrationRecoveryTransferReceipt
	if err = json.Unmarshal([]byte(recovery.Status.TransferReceipt), &transferReceipt); err != nil {
		return fmt.Errorf("invalid local operator transfer receipt: %w", err)
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if err = json.Unmarshal([]byte(recovery.Spec.Evidence), &evidence); err != nil || evidence.NewClusterID != b.Remote.ClusterID || evidence.ClusterUID != clusterUID ||
		(evidence.ManagedClusterID != "" && evidence.ManagedClusterID != b.ManagedClusterID) || !protocol.ValidUUID(b.ManagedClusterID) ||
		transferReceipt.Receipt.RecoveryID != recoveryID || transferReceipt.Receipt.ManagedClusterID != b.ManagedClusterID || transferReceipt.Receipt.OldRegistrationID != evidence.OldClusterID ||
		transferReceipt.Receipt.NewRegistrationID != b.Remote.ClusterID || transferReceipt.Receipt.NewIdentityKeyID != evidence.NewIdentityKeyID || transferReceipt.Receipt.ClusterUID != clusterUID ||
		transferReceipt.Receipt.ExpectedLeaseResourceVersion != evidence.LeaseResourceVersion || transferReceipt.Receipt.LeaseResourceVersion == "" ||
		transferReceipt.Receipt.LeaseResourceVersion == evidence.LeaseResourceVersion || transferReceipt.Receipt.ExpectedFencingGeneration != evidence.FencingGeneration ||
		transferReceipt.Receipt.FencingGeneration != generation || transferReceipt.Receipt.OperationDigest != evidence.OperationDigest {
		return fmt.Errorf("recovered registration identity does not match the authorized local evidence")
	}
	// The receipt binds the resourceVersion returned by the successful operator
	// CAS. A later legitimate same-holder renewal advances the live Lease
	// resourceVersion; it must not invalidate an already-applied transfer. The
	// control plane verifies the signed receipt and current active identity.
	// The completion identifies the key authorized by the recovery evidence.
	// The HTTP request itself is signed using the current Agent identity. The
	// Hub accepts this idempotent retry after key renewal only when that current
	// identity is active for this registration and the exact transfer receipt
	// has already been recorded.
	completion := protocol.RegistrationRecoveryCompletion{RecoveryID: recoveryID, NewClusterID: b.Remote.ClusterID, ManagedClusterID: b.ManagedClusterID, NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: clusterUID, LeaseResourceVersion: transferReceipt.Receipt.LeaseResourceVersion, FencingGeneration: generation, TransferReceipt: transferReceipt}
	if err = b.Remote.Call(ctx, "POST", "/v1/agent/registration-recovery/complete", completion, nil, key); err != nil {
		return fmt.Errorf("record local registration recovery: %w", err)
	}
	return nil
}

// managedClusterIdentity resolves the stable KORDEX identity after an
// authorized registration replacement. Generation zero is the original
// enrollment, where both identities are equal. Later generations require the
// locally retained signed recovery record to bind this registration and the
// Kubernetes UID to the permanent identity.
func (b *Bridge) managedClusterIdentity(ctx context.Context, lease *coordinationv1.Lease) (string, error) {
	generation, err := strconv.ParseInt(lease.Annotations[protocol.RegistrationFencingGenerationAnnotation], 10, 64)
	if err != nil || generation < 0 || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != b.Remote.ClusterID {
		return "", ErrConnectionLeaseIdentityMismatch
	}
	if generation == 0 {
		if lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] != "" {
			return "", ErrConnectionLeaseIdentityMismatch
		}
		if b.ManagedClusterID != "" && b.ManagedClusterID != b.Remote.ClusterID {
			return "", ErrConnectionLeaseIdentityMismatch
		}
		return b.Remote.ClusterID, nil
	}
	recoveryID := lease.Annotations[protocol.RegistrationRecoveryIDAnnotation]
	transferID := lease.Annotations[protocol.RegistrationTransferIDAnnotation]
	if recoveryID == "" && protocol.ValidUUID(transferID) {
		object, getErr := b.Dynamic.Resource(HubTransferResource).Namespace(b.Namespace).Get(ctx, "transfer-"+transferID, metav1.GetOptions{})
		if getErr != nil {
			return "", kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationhubtransfers/transfer-"+transferID, getErr)
		}
		var transfer operations.RegistrationHubTransfer
		if getErr = runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, &transfer); getErr != nil {
			return "", getErr
		}
		if err = b.validateLocalHubTransfer(&transfer, lease); err != nil {
			return "", ErrConnectionLeaseIdentityMismatch
		}
		return b.ManagedClusterID, nil
	}
	if !protocol.ValidUUID(recoveryID) {
		return "", ErrConnectionLeaseIdentityMismatch
	}
	object, err := b.Dynamic.Resource(RecoveryResource).Namespace(b.Namespace).Get(ctx, "recovery-"+recoveryID, metav1.GetOptions{})
	if err != nil {
		return "", kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationrecoveries/recovery-"+recoveryID, err)
	}
	var recovery operations.RegistrationRecovery
	if err = runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, &recovery); err != nil {
		return "", err
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if err = json.Unmarshal([]byte(recovery.Spec.Evidence), &evidence); err != nil || evidence.NewClusterID != b.Remote.ClusterID || evidence.ClusterUID != lease.Annotations[protocol.RegistrationClusterUIDAnnotation] || evidence.FencingGeneration+1 != generation ||
		(evidence.ManagedClusterID != "" && evidence.ManagedClusterID != b.ManagedClusterID) || !protocol.ValidUUID(b.ManagedClusterID) {
		return "", ErrConnectionLeaseIdentityMismatch
	}
	return b.ManagedClusterID, nil
}

func (b *Bridge) recoverHubTransfer(ctx context.Context, key ed25519.PrivateKey, lease *coordinationv1.Lease) (bool, error) {
	var bundle struct {
		ID                      string                                              `json:"transferId"`
		SourceHubPublicKey      string                                              `json:"sourceHubPublicKey"`
		DestinationHubPublicKey string                                              `json:"destinationHubPublicKey,omitempty"`
		DestinationHubKeyID     string                                              `json:"destinationHubKeyId"`
		Release                 *protocol.SignedRegistrationTransferRelease         `json:"sourceRelease,omitempty"`
		Consent                 *protocol.SignedRegistrationTransferOperatorConsent `json:"operatorConsent,omitempty"`
		Authorization           *protocol.SignedRegistrationTransferAuthorization   `json:"destinationAuthorization,omitempty"`
	}
	err := b.Remote.Call(ctx, "GET", "/v1/agent/hub-registration-transfer/release", nil, &bundle, key)
	if apiErr, ok := err.(*client.APIError); ok && apiErr.Status == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("%w: %v", ErrRegistrationRecoveryPending, err)
	}
	if bundle.Release == nil || !protocol.ValidUUID(bundle.ID) || bundle.Release.Release.TransferID != bundle.ID || bundle.Release.Release.ManagedClusterID != b.ManagedClusterID ||
		bundle.Release.Release.OldRegistrationID != *lease.Spec.HolderIdentity || bundle.Release.Release.NewRegistrationID != b.Remote.ClusterID || bundle.Release.Release.NewIdentityKeyID != protocol.KeyID(key.Public().(ed25519.PublicKey)) ||
		bundle.DestinationHubKeyID != bundle.Release.Release.DestinationHubKeyID || bundle.SourceHubPublicKey == "" {
		return true, fmt.Errorf("%w: transfer does not match this Agent or cluster", ErrRegistrationRecoveryPending)
	}
	if lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != bundle.Release.Release.ClusterUID {
		return true, fmt.Errorf("%w: Kubernetes UID differs from source release", ErrRegistrationRecoveryPending)
	}
	releaseJSON, err := json.Marshal(bundle.Release)
	if err != nil {
		return true, err
	}
	sourcePublic, err := protocol.DecodeKey(bundle.SourceHubPublicKey)
	if err != nil || protocol.VerifyRegistrationTransferRelease(*bundle.Release, sourcePublic, bundle.DestinationHubKeyID, time.Now().UTC()) != nil {
		return true, fmt.Errorf("%w: source release signature is invalid", ErrRegistrationRecoveryPending)
	}
	if b.TransferRemote == nil {
		return true, fmt.Errorf("%w: destination Hub mTLS transport is not configured", ErrRegistrationRecoveryPending)
	}
	b.TransferRemote.ClusterID = b.Remote.ClusterID
	var destinationKey map[string]string
	if err = b.TransferRemote.Call(ctx, "GET", "/v1/hub/registration-transfer-key", nil, &destinationKey, key); err != nil {
		return true, fmt.Errorf("%w: destination Hub verification failed: %v", ErrRegistrationRecoveryPending, err)
	}
	destinationPublic, keyErr := protocol.DecodeKey(destinationKey["publicKey"])
	if keyErr != nil || destinationKey["keyId"] != bundle.DestinationHubKeyID || protocol.KeyID(destinationPublic) != bundle.DestinationHubKeyID {
		return true, fmt.Errorf("%w: configured destination Hub identity does not match the source release", ErrRegistrationRecoveryPending)
	}
	resource := b.Dynamic.Resource(HubTransferResource).Namespace(b.Namespace)
	name := "transfer-" + bundle.ID
	var current *unstructured.Unstructured
	current, err = resource.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		cr := operations.RegistrationHubTransfer{TypeMeta: metav1.TypeMeta{APIVersion: operations.GroupVersion.String(), Kind: "RegistrationHubTransfer"}, ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: b.Namespace}, Spec: operations.RegistrationHubTransferSpec{SourceRelease: string(releaseJSON), SourceHubPublicKey: bundle.SourceHubPublicKey, DestinationHubPublicKey: destinationKey["publicKey"], DestinationHubKeyID: bundle.DestinationHubKeyID}}
		data, convErr := runtime.DefaultUnstructuredConverter.ToUnstructured(&cr)
		if convErr != nil {
			return true, convErr
		}
		_, err = resource.Create(ctx, &unstructured.Unstructured{Object: data}, metav1.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			return true, kubeRequestError("POST", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationhubtransfers", err)
		}
		current, err = resource.Get(ctx, name, metav1.GetOptions{})
	}
	if err != nil {
		return true, kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationhubtransfers/"+name, err)
	}
	var local operations.RegistrationHubTransfer
	if err = runtime.DefaultUnstructuredConverter.FromUnstructured(current.Object, &local); err != nil {
		return true, err
	}
	if local.Spec.SourceRelease != string(releaseJSON) || local.Spec.SourceHubPublicKey != bundle.SourceHubPublicKey || local.Spec.DestinationHubKeyID != bundle.DestinationHubKeyID ||
		(local.Spec.DestinationHubPublicKey != "" && local.Spec.DestinationHubPublicKey != destinationKey["publicKey"]) {
		return true, fmt.Errorf("%w: transfer ID payload conflict", ErrRegistrationRecoveryPending)
	}
	if local.Spec.DestinationHubPublicKey == "" {
		if err = unstructured.SetNestedField(current.Object, destinationKey["publicKey"], "spec", "destinationHubPublicKey"); err != nil {
			return true, err
		}
		current, err = resource.Update(ctx, current, metav1.UpdateOptions{})
		if err != nil {
			return true, kubeRequestError("PUT", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationhubtransfers/"+name, err)
		}
		local.Spec.DestinationHubPublicKey = destinationKey["publicKey"]
	}
	if bundle.Consent != nil {
		consentJSON, _ := json.Marshal(bundle.Consent)
		if local.Spec.OperatorConsent != "" && local.Spec.OperatorConsent != string(consentJSON) {
			return true, fmt.Errorf("%w: operator consent changed", ErrRegistrationRecoveryPending)
		}
		if local.Spec.OperatorConsent == "" {
			_ = unstructured.SetNestedField(current.Object, string(consentJSON), "spec", "operatorConsent")
			current, err = resource.Update(ctx, current, metav1.UpdateOptions{})
			if err != nil {
				return true, kubeRequestError("PUT", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationhubtransfers/"+name, err)
			}
		}
	}
	if bundle.Consent != nil {
		var destinationBundle struct {
			ID                      string                                              `json:"transferId"`
			DestinationHubPublicKey string                                              `json:"destinationHubPublicKey,omitempty"`
			DestinationHubKeyID     string                                              `json:"destinationHubKeyId"`
			Release                 *protocol.SignedRegistrationTransferRelease         `json:"sourceRelease,omitempty"`
			Consent                 *protocol.SignedRegistrationTransferOperatorConsent `json:"operatorConsent,omitempty"`
			Authorization           *protocol.SignedRegistrationTransferAuthorization   `json:"destinationAuthorization,omitempty"`
		}
		if err = b.TransferRemote.Call(ctx, "GET", "/v1/agent/hub-registration-transfer/authorization", nil, &destinationBundle, key); err != nil {
			if apiErr, ok := err.(*client.APIError); ok && apiErr.Status == http.StatusNotFound {
				return true, ErrRegistrationRecoveryPending
			}
			return true, fmt.Errorf("%w: destination authorization retrieval failed: %v", ErrRegistrationRecoveryPending, err)
		}
		if destinationBundle.ID != bundle.ID || destinationBundle.Release == nil || destinationBundle.Consent == nil || destinationBundle.Authorization == nil ||
			destinationBundle.Release.Signature != bundle.Release.Signature || destinationBundle.Consent.Signature != bundle.Consent.Signature ||
			destinationBundle.DestinationHubKeyID != bundle.DestinationHubKeyID || destinationBundle.DestinationHubPublicKey != destinationKey["publicKey"] ||
			protocol.VerifyRegistrationTransferAuthorization(*destinationBundle.Authorization, *bundle.Release, *bundle.Consent, destinationPublic, sourcePublic, time.Now().UTC()) != nil {
			return true, fmt.Errorf("%w: destination authorization signature or binding is invalid", ErrRegistrationRecoveryPending)
		}
		consentJSON, _ := json.Marshal(destinationBundle.Consent)
		authJSON, _ := json.Marshal(destinationBundle.Authorization)
		if local.Spec.Authorization != "" && local.Spec.Authorization != string(authJSON) {
			var previous protocol.SignedRegistrationTransferAuthorization
			if json.Unmarshal([]byte(local.Spec.Authorization), &previous) != nil ||
				time.Now().UTC().Before(previous.Authorization.ExpiresAt) ||
				destinationBundle.Authorization.Authorization.IssuedAt.Before(previous.Authorization.ExpiresAt) {
				return true, fmt.Errorf("%w: destination authorization changed before the prior signed authorization expired", ErrRegistrationRecoveryPending)
			}
		}
		if local.Spec.Authorization != string(authJSON) {
			_ = unstructured.SetNestedField(current.Object, string(consentJSON), "spec", "operatorConsent")
			_ = unstructured.SetNestedField(current.Object, string(authJSON), "spec", "authorization")
			if _, err = resource.Update(ctx, current, metav1.UpdateOptions{}); err != nil {
				return true, kubeRequestError("PUT", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationhubtransfers/"+name, err)
			}
		}
	}
	if local.Status.Phase == "Applied" {
		lease, err = b.Kubernetes.CoordinationV1().Leases(b.Namespace).Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
		if err != nil {
			return true, err
		}
		if err = b.completeHubRegistrationTransfer(ctx, key, lease); err != nil {
			return true, err
		}
		return true, nil
	}
	if bundle.Consent != nil && b.TransferRemote == nil {
		return true, fmt.Errorf("%w: destination Hub mTLS transport is not configured", ErrRegistrationRecoveryPending)
	}
	if local.Status.OperatorConsent != "" && bundle.Release != nil && bundle.Consent == nil {
		var consent protocol.SignedRegistrationTransferOperatorConsent
		if json.Unmarshal([]byte(local.Status.OperatorConsent), &consent) == nil {
			input := struct {
				TransferID string                                             `json:"transferId"`
				Consent    protocol.SignedRegistrationTransferOperatorConsent `json:"operatorConsent"`
			}{bundle.ID, consent}
			if err = b.Remote.Call(ctx, "POST", "/v1/agent/hub-registration-transfer/consent", input, nil, key); err != nil {
				if apiErr, ok := err.(*client.APIError); !ok || apiErr.Status != http.StatusNotFound {
					return true, err
				}
			}
		}
	}
	return true, ErrRegistrationRecoveryPending
}

func (b *Bridge) completeHubRegistrationTransfer(ctx context.Context, key ed25519.PrivateKey, lease *coordinationv1.Lease) error {
	transferID := lease.Annotations[protocol.RegistrationTransferIDAnnotation]
	if !protocol.ValidUUID(transferID) || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != b.Remote.ClusterID {
		return ErrConnectionLeaseIdentityMismatch
	}
	object, err := b.Dynamic.Resource(HubTransferResource).Namespace(b.Namespace).Get(ctx, "transfer-"+transferID, metav1.GetOptions{})
	if err != nil {
		return kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationhubtransfers/transfer-"+transferID, err)
	}
	var transfer operations.RegistrationHubTransfer
	if err = runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, &transfer); err != nil {
		return err
	}
	if err = b.validateLocalHubTransfer(&transfer, lease); err != nil {
		return err
	}
	var receipt protocol.SignedRegistrationTransferOperatorReceipt
	if err = json.Unmarshal([]byte(transfer.Status.OperatorReceipt), &receipt); err != nil {
		return fmt.Errorf("local Operator transfer receipt is invalid")
	}
	var release protocol.SignedRegistrationTransferRelease
	var consent protocol.SignedRegistrationTransferOperatorConsent
	var auth protocol.SignedRegistrationTransferAuthorization
	if json.Unmarshal([]byte(transfer.Spec.SourceRelease), &release) != nil || json.Unmarshal([]byte(transfer.Spec.OperatorConsent), &consent) != nil || json.Unmarshal([]byte(transfer.Spec.Authorization), &auth) != nil {
		return ErrConnectionLeaseIdentityMismatch
	}
	operatorPublic, err := protocol.DecodeKey(release.Release.RecoveryOperatorPublicKey)
	if err != nil || protocol.VerifyRegistrationTransferOperatorReceipt(receipt, operatorPublic) != nil {
		return fmt.Errorf("local Operator receipt signature is invalid")
	}
	if protocol.VerifyRegistrationTransferOperatorConsent(release, consent, mustTransferSourceKey(transfer.Spec.SourceHubPublicKey), transfer.Spec.DestinationHubKeyID, receipt.Receipt.TransferredAt) != nil || auth.Authorization.ValidateAgainst(release, consent, receipt.Receipt.TransferredAt) != nil {
		return ErrConnectionLeaseIdentityMismatch
	}
	digest, err := protocol.RegistrationTransferAuthorizationDigest(auth)
	if err != nil || receipt.Receipt.AuthorizationDigest != digest {
		return ErrConnectionLeaseIdentityMismatch
	}
	if b.TransferRemote == nil {
		return fmt.Errorf("destination Hub mTLS transport is not configured")
	}
	return b.completeAtDestination(ctx, key, receipt)
}

func (b *Bridge) completeAtDestination(ctx context.Context, key ed25519.PrivateKey, receipt protocol.SignedRegistrationTransferOperatorReceipt) error {
	if b.Remote == nil || b.TransferRemote == nil {
		return fmt.Errorf("destination Hub mTLS transport is not configured")
	}
	b.TransferRemote.ClusterID = b.Remote.ClusterID
	// The local Operator has already applied the signed transfer and advanced
	// the Lease. Persist the destination choice before the remote completion
	// request: if its response is lost or the Agent restarts, startup must not
	// fall back to the relinquished source Hub.
	if err := persistHubTransferTransport(ctx, b.StateStore, b.Remote.ClusterID, b.ManagedClusterID); err != nil {
		return fmt.Errorf("persist authorized destination Hub transport: %w", err)
	}
	if err := b.TransferRemote.Call(ctx, "POST", "/v1/agent/hub-registration-transfer/complete", receipt, nil, key); err != nil {
		return err
	}
	return b.Remote.AdoptTransport(b.TransferRemote)
}

func persistHubTransferTransport(ctx context.Context, store state.Store, registrationID, managedClusterID string) error {
	if store == nil || !protocol.ValidUUID(registrationID) || !protocol.ValidUUID(managedClusterID) {
		return ErrConnectionLeaseIdentityMismatch
	}
	saved, err := store.Load(ctx)
	if err != nil {
		return err
	}
	if saved.ClusterID != registrationID || saved.ManagedClusterID != managedClusterID {
		return ErrConnectionLeaseIdentityMismatch
	}
	if saved.HubTransferTransport {
		return nil
	}
	saved.HubTransferTransport = true
	// Renewal trust is Hub-scoped and cannot cross an authority transfer. The
	// destination provisions a fresh renewal-only key after its first accepted
	// communication identity response.
	saved.RenewalPrivateKey = nil
	saved.PendingRenewalPrivateKey = nil
	saved.RenewalTrustExpiresAt = nil
	saved.RenewalRequestID = ""
	return store.Save(ctx, &saved)
}

func (b *Bridge) validateLocalHubTransfer(transfer *operations.RegistrationHubTransfer, lease *coordinationv1.Lease) error {
	if transfer.Status.Phase != "Applied" || transfer.Status.OperatorReceipt == "" || transfer.Spec.Authorization == "" || transfer.Spec.OperatorConsent == "" {
		return ErrConnectionLeaseIdentityMismatch
	}
	var release protocol.SignedRegistrationTransferRelease
	var auth protocol.SignedRegistrationTransferAuthorization
	var receipt protocol.SignedRegistrationTransferOperatorReceipt
	if json.Unmarshal([]byte(transfer.Spec.SourceRelease), &release) != nil || json.Unmarshal([]byte(transfer.Spec.Authorization), &auth) != nil || json.Unmarshal([]byte(transfer.Status.OperatorReceipt), &receipt) != nil {
		return ErrConnectionLeaseIdentityMismatch
	}
	if release.Release.ManagedClusterID != b.ManagedClusterID || auth.Authorization.ManagedClusterID != b.ManagedClusterID || receipt.Receipt.ManagedClusterID != b.ManagedClusterID ||
		release.Release.TransferID != receipt.Receipt.TransferID || auth.Authorization.TransferID != receipt.Receipt.TransferID || lease.Annotations[protocol.RegistrationTransferIDAnnotation] != receipt.Receipt.TransferID ||
		receipt.Receipt.NewRegistrationID != b.Remote.ClusterID || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != b.Remote.ClusterID ||
		lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] != strconv.FormatInt(receipt.Receipt.FencingGeneration, 10) || lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != receipt.Receipt.ClusterUID {
		return ErrConnectionLeaseIdentityMismatch
	}
	return nil
}

func mustTransferSourceKey(encoded string) ed25519.PublicKey {
	key, _ := protocol.DecodeKey(encoded)
	return key
}

func (b *Bridge) connectionLease(ctx context.Context) (*coordinationv1.Lease, error) {
	lease, err := b.Kubernetes.CoordinationV1().Leases(b.Namespace).Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		return nil, kubeRequestError("GET", "/apis/coordination.k8s.io/v1/namespaces/"+b.Namespace+"/leases/"+protocol.ConnectionLease, err)
	}
	if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity != "" && *lease.Spec.HolderIdentity != b.Remote.ClusterID {
		return lease, fmt.Errorf("connection lease belongs to another cluster")
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "" {
		return lease, ErrConnectionLeaseNotInitialized
	}
	namespace, err := b.Kubernetes.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return lease, kubeRequestError("GET", "/api/v1/namespaces/kube-system", err)
	}
	if namespace.UID == "" || lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != string(namespace.UID) {
		return lease, ErrConnectionLeaseIdentityMismatch
	}
	generation := int64(0)
	if raw := lease.Annotations[protocol.RegistrationFencingGenerationAnnotation]; raw == "" {
		return lease, ErrConnectionLeaseNotInitialized
	} else if generation, err = strconv.ParseInt(raw, 10, 64); err != nil || generation < 0 {
		return lease, ErrConnectionLeaseIdentityMismatch
	}
	recoveryID := lease.Annotations[protocol.RegistrationRecoveryIDAnnotation]
	transferID := lease.Annotations[protocol.RegistrationTransferIDAnnotation]
	if recoveryID != "" && !protocol.ValidUUID(recoveryID) || transferID != "" && !protocol.ValidUUID(transferID) ||
		generation == 0 && (recoveryID != "" || transferID != "") || generation > 0 && (protocol.ValidUUID(recoveryID) == protocol.ValidUUID(transferID)) {
		return lease, ErrConnectionLeaseIdentityMismatch
	}
	return lease, nil
}

func (b *Bridge) recoverForeignRegistration(ctx context.Context, key ed25519.PrivateKey, lease *coordinationv1.Lease) error {
	if lease == nil || lease.Spec.HolderIdentity == nil || !protocol.ValidUUID(*lease.Spec.HolderIdentity) || len(key) != ed25519.PrivateKeySize {
		return ErrRegistrationRecoveryPending
	}
	clusterNamespace, err := b.Kubernetes.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return kubeRequestError("GET", "/api/v1/namespaces/kube-system", err)
	}
	generation := int64(0)
	if raw := lease.Annotations[protocol.RegistrationFencingGenerationAnnotation]; raw != "" {
		generation, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || generation < 0 {
			return fmt.Errorf("invalid connection Lease fencing generation")
		}
	}
	if clusterNamespace.UID == "" || !protocol.ValidUUID(b.ManagedClusterID) {
		return fmt.Errorf("Kubernetes or permanent managed-cluster identity is unavailable")
	}
	existing, err := b.Dynamic.Resource(RecoveryResource).Namespace(b.Namespace).List(ctx, metav1.ListOptions{Limit: 100})
	if err != nil {
		return kubeRequestError("LIST", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationrecoveries", err)
	}
	for i := range existing.Items {
		var recovery operations.RegistrationRecovery
		if err = runtime.DefaultUnstructuredConverter.FromUnstructured(existing.Items[i].Object, &recovery); err != nil {
			return err
		}
		if recovery.Status.Phase == "Rejected" || recovery.Status.Phase == "Applied" {
			continue
		}
		var prior protocol.RegistrationRecoveryEvidence
		if json.Unmarshal([]byte(recovery.Spec.Evidence), &prior) == nil && prior.OldClusterID == *lease.Spec.HolderIdentity && prior.NewClusterID == b.Remote.ClusterID && prior.ManagedClusterID == b.ManagedClusterID && prior.ClusterUID == string(clusterNamespace.UID) && prior.LeaseResourceVersion == lease.ResourceVersion && prior.FencingGeneration == generation && recovery.Spec.Authorization != "" {
			return ErrRegistrationRecoveryPending
		}
	}
	now := time.Now().UTC()
	evidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: *lease.Spec.HolderIdentity, NewClusterID: b.Remote.ClusterID, ManagedClusterID: b.ManagedClusterID,
		ClusterUID: string(clusterNamespace.UID), LeaseResourceVersion: lease.ResourceVersion,
		FencingGeneration: generation, ObservedAt: now,
	}
	if evidence.ClusterUID == "" || !protocol.ValidUUID(evidence.ManagedClusterID) {
		return fmt.Errorf("Kubernetes or permanent managed-cluster identity is unavailable")
	}
	items, err := b.Dynamic.Resource(Resource).Namespace(b.Namespace).List(ctx, metav1.ListOptions{Limit: 10000})
	if err != nil {
		return kubeRequestError("LIST", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/nodemaintenances", err)
	}
	if len(items.Items) > protocol.MaxRegistrationRecoveryOperations {
		return fmt.Errorf("too many durable maintenance records to recover safely")
	}
	if items.GetContinue() != "" {
		return fmt.Errorf("maintenance history exceeds registration recovery snapshot bounds")
	}
	snapshots := make([]protocol.RegistrationRecoveryOperation, 0, len(items.Items))
	for i := range items.Items {
		var maintenance operations.NodeMaintenance
		if err = runtime.DefaultUnstructuredConverter.FromUnstructured(items.Items[i].Object, &maintenance); err != nil {
			return err
		}
		acknowledged := int64(0)
		if raw := maintenance.Annotations[protocol.AckAnnotation]; raw != "" {
			acknowledged, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || acknowledged < 0 {
				return fmt.Errorf("invalid durable operation acknowledgement")
			}
		}
		evidence.NodeMaintenanceCount++
		if !protocol.TerminalPhase(maintenance.Status.Phase) {
			evidence.ActiveOperationCount++
		}
		if acknowledged < maintenance.Status.Sequence {
			evidence.PendingAcknowledgement++
		}
		hasFinalizer := false
		for _, finalizer := range maintenance.Finalizers {
			if finalizer == protocol.OperationFinalizer {
				hasFinalizer = true
				break
			}
		}
		snapshots = append(snapshots, protocol.RegistrationRecoveryOperation{Name: maintenance.Name, UID: string(maintenance.UID), Phase: maintenance.Status.Phase, Sequence: maintenance.Status.Sequence, Acknowledged: acknowledged, HasSafetyFinalizer: hasFinalizer})
	}
	slot, slotErr := b.Kubernetes.CoordinationV1().Leases(protocol.SlotNamespace).Get(ctx, protocol.SlotLease, metav1.GetOptions{})
	if slotErr == nil && slot.Spec.HolderIdentity != nil && *slot.Spec.HolderIdentity != "" {
		evidence.ActiveReservationCount = 1
	} else if slotErr != nil && !apierrors.IsNotFound(slotErr) {
		return kubeRequestError("GET", "/apis/coordination.k8s.io/v1/namespaces/"+protocol.SlotNamespace+"/leases/"+protocol.SlotLease, slotErr)
	}
	evidence.Operations = snapshots
	evidence.OperationDigest, err = protocol.RegistrationRecoveryOperationDigest(snapshots)
	if err != nil {
		return err
	}
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, key)
	if err != nil {
		return err
	}
	if err = evidence.ValidateAt(now); err != nil {
		return err
	}
	// Do not contact either Hub until local cluster identity and the bounded
	// operation/reservation snapshot have been read and validated. Transfer
	// discovery is an authorization path, so local safety evidence must be
	// available before it is attempted.
	if handled, transferErr := b.recoverHubTransfer(ctx, key, lease); handled {
		return transferErr
	}
	var bundle struct {
		Authorization protocol.SignedRegistrationRecoveryAuthorization `json:"authorization"`
		Evidence      protocol.RegistrationRecoveryEvidence            `json:"evidence"`
	}
	err = b.Remote.Call(ctx, "GET", "/v1/agent/registration-recovery/authorization", nil, &bundle, key)
	if apiErr, ok := err.(*client.APIError); ok && apiErr.Status == 404 {
		if err = b.Remote.Call(ctx, "POST", "/v1/agent/registration-recovery/evidence", evidence, nil, key); err != nil {
			if apiErr, ok := err.(*client.APIError); ok && apiErr.Status == 409 && apiErr.Code == client.ErrorRecoveryCandidateConsumed {
				// Preserve this exact machine-readable response so Runner can rotate
				// only the consumed candidate, including older state written before
				// RecoveryPending was persisted. The old ID came from the live Lease.
				return fmt.Errorf("submit consumed registration recovery candidate: %w", &client.RecoveryCandidateConsumedError{
					OldRegistrationID: *lease.Spec.HolderIdentity,
					Cause:             err,
				})
			}
			return fmt.Errorf("submit registration recovery evidence: %w", err)
		}
		err = b.Remote.Call(ctx, "GET", "/v1/agent/registration-recovery/authorization", nil, &bundle, key)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRegistrationRecoveryPending, err)
	}
	var authorization protocol.RegistrationRecoveryAuthorization
	currentEvidence := evidence
	currentEvidence.ObservedAt = bundle.Evidence.ObservedAt
	currentEvidence.ManagedClusterID = bundle.Evidence.ManagedClusterID
	// The agent reconstructs evidence on every sync. Re-sign the normalized
	// local snapshot so a new observation timestamp does not make an otherwise
	// identical authorized proof compare unequal; the signature still binds all
	// snapshot fields and the proof returned by the hub is independently checked.
	if !protocol.VerifyRegistrationRecoveryNewIdentity(bundle.Evidence) {
		return fmt.Errorf("management API returned invalid replacement evidence signature")
	}
	currentEvidence, err = protocol.SignRegistrationRecoveryNewIdentity(currentEvidence, key)
	if err != nil {
		return fmt.Errorf("resign current registration recovery evidence: %w", err)
	}
	if json.Unmarshal([]byte(bundle.Authorization.Authorization), &authorization) != nil || !reflect.DeepEqual(bundle.Evidence, currentEvidence) || protocol.ValidateRegistrationRecoveryDecision(bundle.Evidence, authorization, now) != nil {
		return fmt.Errorf("registration recovery authorization does not match current local evidence")
	}
	resource := b.Dynamic.Resource(RecoveryResource).Namespace(b.Namespace)
	cr := operations.RegistrationRecovery{
		TypeMeta:   metav1.TypeMeta{APIVersion: operations.GroupVersion.String(), Kind: "RegistrationRecovery"},
		ObjectMeta: metav1.ObjectMeta{Name: "recovery-" + authorization.RecoveryID, Namespace: b.Namespace},
		Spec:       operations.RegistrationRecoverySpec{Authorization: bundle.Authorization.Authorization, Signature: bundle.Authorization.Signature, Evidence: mustRecoveryEvidence(bundle.Evidence)},
	}
	data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&cr)
	if err != nil {
		return err
	}
	_, err = resource.Create(ctx, &unstructured.Unstructured{Object: data}, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		current, getErr := resource.Get(ctx, cr.Name, metav1.GetOptions{})
		if getErr != nil {
			return kubeRequestError("GET", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationrecoveries/"+cr.Name, getErr)
		}
		authorizationValue, _, _ := unstructured.NestedString(current.Object, "spec", "authorization")
		signatureValue, _, _ := unstructured.NestedString(current.Object, "spec", "signature")
		if authorizationValue != cr.Spec.Authorization || signatureValue != cr.Spec.Signature {
			return fmt.Errorf("registration recovery ID payload conflict")
		}
		err = nil
	}
	if err != nil {
		return kubeRequestError("POST", "/apis/operations.kordex.local/v1alpha1/namespaces/"+b.Namespace+"/registrationrecoveries", err)
	}
	return ErrRegistrationRecoveryPending
}

func mustRecoveryEvidence(evidence protocol.RegistrationRecoveryEvidence) string {
	data, _ := json.Marshal(evidence)
	return string(data)
}

func (b *Bridge) readPodLog(parent context.Context, request protocol.PodLogRequest) protocol.PodLogResult {
	result := protocol.PodLogResult{RequestID: request.RequestID, State: "Failed", CompletedAt: time.Now().UTC()}
	now := time.Now()
	if !request.ValidateAt(now) {
		result.State = "TimedOut"
		return result
	}
	remaining := time.Until(request.ExpiresAt)
	if remaining > 8*time.Second {
		remaining = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, remaining)
	defer cancel()
	pods := b.Kubernetes.CoreV1().Pods(request.Namespace)
	current, err := pods.Get(ctx, request.PodName, metav1.GetOptions{})
	if err != nil {
		result.State = logErrorState(ctx, err)
		return result
	}
	if string(current.UID) != request.PodUID {
		result.State = "StalePod"
		return result
	}
	containerExists := false
	for _, container := range current.Spec.Containers {
		if container.Name == request.Container {
			containerExists = true
		}
	}
	for _, container := range current.Spec.InitContainers {
		if container.Name == request.Container {
			containerExists = true
		}
	}
	for _, container := range current.Spec.EphemeralContainers {
		if container.Name == request.Container {
			containerExists = true
		}
	}
	if !containerExists {
		result.State = "InvalidContainer"
		return result
	}
	tail := request.TailLines
	limit := request.MaxBytes
	options := &corev1.PodLogOptions{Container: request.Container, Previous: request.Previous, TailLines: &tail, LimitBytes: &limit}
	stream, err := b.Kubernetes.CoreV1().Pods(request.Namespace).GetLogs(request.PodName, options).Stream(ctx)
	if err != nil {
		result.State = logErrorState(ctx, err)
		return result
	}
	data, readErr := io.ReadAll(io.LimitReader(stream, request.MaxBytes+1))
	closeErr := stream.Close()
	if readErr != nil {
		result.State = logErrorState(ctx, readErr)
		return result
	}
	if closeErr != nil {
		result.State = logErrorState(ctx, closeErr)
		return result
	}
	truncated := int64(len(data)) > request.MaxBytes
	if truncated {
		data = data[:request.MaxBytes]
	}
	// The API transports text. Replace invalid UTF-8 while keeping the same hard
	// byte ceiling; do not copy log contents into diagnostics.
	text := strings.ToValidUTF8(string(data), "�")
	text = strings.ReplaceAll(text, "\x00", "�")
	data = []byte(text)
	if int64(len(data)) > request.MaxBytes {
		data = trimUTF8(data, int(request.MaxBytes))
		truncated = true
	}
	confirmed, confirmErr := pods.Get(ctx, request.PodName, metav1.GetOptions{})
	if confirmErr != nil || string(confirmed.UID) != request.PodUID {
		result.State = "StalePod"
		return result
	}
	if time.Now().After(request.ExpiresAt) {
		result.State = "TimedOut"
		return result
	}
	result.State = "Succeeded"
	result.Content = string(data)
	result.Truncated = truncated
	result.CompletedAt = time.Now().UTC()
	return result
}

func trimUTF8(data []byte, limit int) []byte {
	if len(data) <= limit {
		return data
	}
	data = data[:limit]
	for len(data) > 0 && !utf8.Valid(data) {
		data = data[:len(data)-1]
	}
	return bytes.Clone(data)
}

func logErrorState(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "TimedOut"
	}
	if apierrors.IsForbidden(err) {
		return "Denied"
	}
	if apierrors.IsNotFound(err) {
		return "Unavailable"
	}
	return "Failed"
}

// kubeRequestError adds the concrete Kubernetes API operation while keeping
// request and response bodies out of logs. Only the HTTP status and bounded
// API reason are retained when client-go exposes them.
func kubeRequestError(method, path string, err error) error {
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		apiStatus := status.Status()
		return fmt.Errorf("%s %s: Kubernetes API status=%d reason=%s", method, path, apiStatus.Code, apiStatus.Reason)
	}
	return fmt.Errorf("%s %s: %w", method, path, err)
}
