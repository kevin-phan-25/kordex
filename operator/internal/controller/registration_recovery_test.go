package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
)

// fakeClient does not advance resourceVersion on update. Model the API server's
// Lease CAS version change so receipt tests cannot pass with an unchanged RV.
type recoveryVersionClient struct{ client.Client }

func (c recoveryVersionClient) Get(ctx context.Context, key client.ObjectKey, object client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, object, opts...); err != nil {
		return err
	}
	if lease, ok := object.(*coordinationv1.Lease); ok && lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] != "" {
		version, err := strconv.ParseInt(lease.ResourceVersion, 10, 64)
		if err != nil {
			return err
		}
		lease.ResourceVersion = strconv.FormatInt(version+1, 10)
	}
	return nil
}

func (c recoveryVersionClient) Update(ctx context.Context, object client.Object, opts ...client.UpdateOption) error {
	if lease, ok := object.(*coordinationv1.Lease); ok {
		version, err := strconv.ParseInt(lease.ResourceVersion, 10, 64)
		if err != nil {
			return err
		}
		if err = c.Client.Update(ctx, object, opts...); err != nil {
			return err
		}
		lease.ResourceVersion = strconv.FormatInt(version+1, 10)
		return nil
	}
	return c.Client.Update(ctx, object, opts...)
}

const (
	recoveryOldID     = "11111111-1111-4111-8111-111111111111"
	recoveryNewID     = "22222222-2222-4222-8222-222222222222"
	recoveryManagedID = "44444444-4444-4444-8444-444444444444"
	recoveryID        = "33333333-3333-4333-8333-333333333333"
	recoveryOrgID     = "55555555-5555-4555-8555-555555555555"
)

func recoveryFixture(t *testing.T, now time.Time, mutate func(*coordinationv1.Lease, *operations.NodeMaintenance)) (*RegistrationRecoveryReconciler, *operations.RegistrationRecovery, *coordinationv1.Lease, *operations.NodeMaintenance, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, recoverySigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaseHolder := recoveryOldID
	duration := int32(protocol.ConnectionTTL.Seconds())
	renewed := metav1.NewMicroTime(now.Add(-time.Hour))
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "kordex-system", ResourceVersion: "7", Annotations: map[string]string{protocol.RegistrationFencingGenerationAnnotation: "0"}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &leaseHolder, LeaseDurationSeconds: &duration, RenewTime: &renewed}}
	slotHolder := ""
	slot := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.SlotLease, Namespace: protocol.SlotNamespace}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &slotHolder}}
	var maintenance *operations.NodeMaintenance
	activeOperations, pendingAcknowledgements := 0, 0
	if mutate != nil {
		maintenance = &operations.NodeMaintenance{ObjectMeta: metav1.ObjectMeta{Name: "op-44444444-4444-4444-8444-444444444444", Namespace: "kordex-system", UID: types.UID("nm-uid")}, Status: operations.NodeMaintenanceStatus{Phase: "Succeeded", Sequence: 2}}
		maintenance.Annotations = map[string]string{protocol.AckAnnotation: "2"}
		mutate(lease, maintenance)
	}
	snapshots := []protocol.RegistrationRecoveryOperation{}
	if maintenance != nil {
		ack := int64(0)
		if raw := maintenance.Annotations[protocol.AckAnnotation]; raw != "" {
			parsed, parseErr := strconv.ParseInt(raw, 10, 64)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			ack = parsed
		}
		if !protocol.TerminalPhase(maintenance.Status.Phase) {
			activeOperations++
		}
		if ack < maintenance.Status.Sequence {
			pendingAcknowledgements++
		}
		hasFinalizer := len(maintenance.Finalizers) > 0
		snapshots = append(snapshots, protocol.RegistrationRecoveryOperation{Name: maintenance.Name, UID: string(maintenance.UID), Phase: maintenance.Status.Phase, Sequence: maintenance.Status.Sequence, Acknowledged: ack, HasSafetyFinalizer: hasFinalizer})
	}
	digest, err := protocol.RegistrationRecoveryOperationDigest(snapshots)
	if err != nil {
		t.Fatal(err)
	}
	_, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{OldClusterID: recoveryOldID, NewClusterID: recoveryNewID, ManagedClusterID: recoveryManagedID, ClusterUID: "cluster-uid", LeaseResourceVersion: lease.ResourceVersion, FencingGeneration: 0, NodeMaintenanceCount: len(snapshots), ActiveOperationCount: activeOperations, PendingAcknowledgement: pendingAcknowledgements, Operations: snapshots, OperationDigest: digest, ObservedAt: now}
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	encodedEvidence, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	authorization := protocol.RegistrationRecoveryAuthorization{RecoveryID: recoveryID, OrganizationID: recoveryOrgID, OldClusterID: recoveryOldID, NewClusterID: recoveryNewID, ManagedClusterID: recoveryManagedID, NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: "cluster-uid", ExpectedLeaseVersion: lease.ResourceVersion, ExpectedFencingGeneration: 0, NewFencingGeneration: 1, OperationDigest: digest, Initiator: "oidc:first", Approver: "oidc:second", Mode: protocol.RecoveryModeIndependent, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	signed, err := protocol.SignRegistrationRecovery(authorization, private)
	if err != nil {
		t.Fatal(err)
	}
	cr := &operations.RegistrationRecovery{ObjectMeta: metav1.ObjectMeta{Name: "recovery-" + recoveryID, Namespace: "kordex-system", Generation: 1}, Spec: operations.RegistrationRecoverySpec{Authorization: signed.Authorization, Signature: signed.Signature, Evidence: string(encodedEvidence)}}
	scheme := runtime.NewScheme()
	if err = corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err = coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	objects := []client.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}}, lease, slot, cr}
	if maintenance != nil {
		objects = append(objects, maintenance)
	}
	baseClient := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(cr).WithObjects(objects...).Build()
	apiClient := recoveryVersionClient{Client: baseClient}
	r := &RegistrationRecoveryReconciler{Client: apiClient, Reader: apiClient, Keys: map[string]ed25519.PublicKey{protocol.KeyID(public): public}, Signer: recoverySigner, ManagedClusterID: recoveryManagedID, Namespace: "kordex-system", Now: func() time.Time { return now }}
	return r, cr, lease, maintenance, private
}

func TestRegistrationRecoveryTransfersOnlyAfterIndependentLocalReconciliation(t *testing.T) {
	now := time.Now().UTC()
	r, recovery, _, _, _ := recoveryFixture(t, now, nil)
	if _, err := r.Reconcile(context.Background(), ctrlRequest(recovery)); err != nil {
		t.Fatal(err)
	}
	var lease coordinationv1.Lease
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != recoveryNewID || lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] != "1" || lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != "cluster-uid" || lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] != recoveryID {
		t.Fatalf("authorized fenced transfer did not apply: holder=%v annotations=%v", lease.Spec.HolderIdentity, lease.Annotations)
	}
	var actual operations.RegistrationRecovery
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: recovery.Namespace, Name: recovery.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "Applied" || actual.Status.FencingGeneration != 1 {
		t.Fatalf("recovery status = %+v", actual.Status)
	}
	var receipt protocol.SignedRegistrationRecoveryTransferReceipt
	if err := json.Unmarshal([]byte(actual.Status.TransferReceipt), &receipt); err != nil || protocol.VerifyRegistrationRecoveryTransfer(receipt, r.Signer.Public().(ed25519.PublicKey)) != nil {
		t.Fatalf("status omitted valid operator transfer receipt: receipt=%+v err=%v", receipt, err)
	}
}

func TestRegistrationRecoveryFailsClosedWithoutPreprovisionedOperatorSigner(t *testing.T) {
	now := time.Now().UTC()
	r, recovery, _, _, _ := recoveryFixture(t, now, nil)
	r.Signer = nil
	if _, err := r.Reconcile(context.Background(), ctrlRequest(recovery)); err != nil {
		t.Fatal(err)
	}
	var lease coordinationv1.Lease
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != recoveryOldID {
		t.Fatal("Lease transferred without a configured operator receipt signer")
	}
	var actual operations.RegistrationRecovery
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: recovery.Namespace, Name: recovery.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "Blocked" || actual.Status.Reason != "RecoveryReceiptSignerUnavailable" {
		t.Fatalf("recovery did not fail closed: status=%+v", actual.Status)
	}
}

func TestExpiredRecoveryProducesOperatorSignedCancellationOnlyWhileOldLeaseRemains(t *testing.T) {
	issuedAt := time.Now().UTC()
	r, recovery, _, _, _ := recoveryFixture(t, issuedAt, nil)
	now := issuedAt.Add(2 * time.Minute)
	r.Now = func() time.Time { return now }
	var lease coordinationv1.Lease
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
		t.Fatal(err)
	}
	lease.Annotations[protocol.RegistrationClusterUIDAnnotation] = "cluster-uid"
	if err := r.Client.Update(context.Background(), &lease); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrlRequest(recovery)); err != nil {
		t.Fatal(err)
	}
	var actual operations.RegistrationRecovery
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: recovery.Namespace, Name: recovery.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "CancellationReady" || actual.Status.CancellationReceipt == "" {
		t.Fatalf("expired but untransferred recovery did not produce local cancellation proof: %+v", actual.Status)
	}
	var signed protocol.SignedRegistrationRecoveryCancellationReceipt
	if err := json.Unmarshal([]byte(actual.Status.CancellationReceipt), &signed); err != nil {
		t.Fatal(err)
	}
	if err := protocol.VerifyRegistrationRecoveryCancellation(signed, r.Signer.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("invalid local cancellation proof: %v", err)
	}
	if signed.Receipt.ObservedHolderID != recoveryOldID || signed.Receipt.FencingGeneration != 0 || !signed.Receipt.ObservedAt.After(issuedAt.Add(time.Minute)) {
		t.Fatalf("cancellation proof is not bound to expired, unchanged ownership: %+v", signed.Receipt)
	}
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != recoveryOldID || lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] != "0" {
		t.Fatal("cancellation reconciliation changed Lease ownership or fencing")
	}
}

func TestExpiredRecoveryDoesNotIssueCancellationForChangedLease(t *testing.T) {
	issuedAt := time.Now().UTC()
	r, recovery, _, _, _ := recoveryFixture(t, issuedAt, nil)
	r.Now = func() time.Time { return issuedAt.Add(2 * time.Minute) }
	var lease coordinationv1.Lease
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
		t.Fatal(err)
	}
	other := "66666666-6666-4666-8666-666666666666"
	lease.Spec.HolderIdentity = &other
	lease.Annotations[protocol.RegistrationClusterUIDAnnotation] = "cluster-uid"
	if err := r.Client.Update(context.Background(), &lease); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrlRequest(recovery)); err != nil {
		t.Fatal(err)
	}
	var actual operations.RegistrationRecovery
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: recovery.Namespace, Name: recovery.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.CancellationReceipt != "" || actual.Status.Phase != "Blocked" {
		t.Fatalf("changed Lease was treated as safe cancellation: %+v", actual.Status)
	}
}

func TestMaintenanceConnectionUsesRecoveredRegistrationAtSignedFence(t *testing.T) {
	now := time.Now().UTC()
	holder := recoveryNewID
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "kordex-system", Annotations: map[string]string{
		protocol.RegistrationClusterUIDAnnotation: "cluster-uid", protocol.RegistrationFencingGenerationAnnotation: "1", protocol.RegistrationRecoveryIDAnnotation: recoveryID,
	}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, RenewTime: &metav1.MicroTime{Time: now.Add(-time.Second)}}}
	scheme := runtime.NewScheme()
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(lease).Build()
	reconciler := &Reconciler{Reader: reader, ClusterID: recoveryManagedID, Now: func() time.Time { return now }}
	permit := protocol.MaintenancePermit{ClusterID: recoveryManagedID, ClusterUID: "cluster-uid", FencingGeneration: 1}
	if !reconciler.connectedForPermit(context.Background(), "kordex-system", permit) {
		t.Fatal("maintenance permit for the permanent cluster rejected its authorized replacement holder")
	}
	permit.FencingGeneration = 0
	if reconciler.connectedForPermit(context.Background(), "kordex-system", permit) {
		t.Fatal("old fencing generation remained connected after registration recovery")
	}
}

func TestRegistrationRecoveryReceiptUsesRealAPIServerLeaseResourceVersion(t *testing.T) {
	c := startEnvtestClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, name := range []string{"kube-system", "kordex-system", protocol.SlotNamespace} {
		if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	var kubeSystem corev1.Namespace
	if err := c.Get(ctx, types.NamespacedName{Name: "kube-system"}, &kubeSystem); err != nil {
		t.Fatal(err)
	}
	hubPublic, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operatorPublic, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, replacementPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holder := recoveryOldID
	duration := int32(protocol.ConnectionTTL.Seconds())
	renewed := metav1.NewMicroTime(time.Now().UTC().Add(-time.Hour))
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "kordex-system", Annotations: map[string]string{protocol.RegistrationFencingGenerationAnnotation: "0"}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &duration, RenewTime: &renewed}}
	if err = c.Create(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if lease.ResourceVersion == "" {
		t.Fatal("real API server did not assign a Lease resourceVersion")
	}
	empty := ""
	if err = c.Create(ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.SlotLease, Namespace: protocol.SlotNamespace}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &empty}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	digest, err := protocol.RegistrationRecoveryOperationDigest([]protocol.RegistrationRecoveryOperation{})
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{OldClusterID: recoveryOldID, NewClusterID: recoveryNewID, ManagedClusterID: recoveryManagedID,
		ClusterUID: string(kubeSystem.UID), LeaseResourceVersion: lease.ResourceVersion, FencingGeneration: 0, Operations: []protocol.RegistrationRecoveryOperation{},
		OperationDigest: digest, ObservedAt: now}
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	authorization := protocol.RegistrationRecoveryAuthorization{RecoveryID: recoveryID, OrganizationID: recoveryOrgID, OldClusterID: recoveryOldID, NewClusterID: recoveryNewID,
		ManagedClusterID: recoveryManagedID, NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: evidence.ClusterUID, ExpectedLeaseVersion: lease.ResourceVersion,
		ExpectedFencingGeneration: 0, NewFencingGeneration: 1, OperationDigest: digest, Initiator: "oidc:first", Approver: "oidc:second",
		Mode: protocol.RecoveryModeIndependent, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	signed, err := protocol.SignRegistrationRecovery(authorization, hubPrivate)
	if err != nil {
		t.Fatal(err)
	}
	evidenceJSON, _ := json.Marshal(evidence)
	recovery := &operations.RegistrationRecovery{ObjectMeta: metav1.ObjectMeta{Name: "recovery-" + recoveryID, Namespace: "kordex-system"}, Spec: operations.RegistrationRecoverySpec{Authorization: signed.Authorization, Signature: signed.Signature, Evidence: string(evidenceJSON)}}
	if err = c.Create(ctx, recovery); err != nil {
		t.Fatal(err)
	}
	r := &RegistrationRecoveryReconciler{Client: c, Reader: c, Keys: map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic}, Signer: operatorPrivate, ManagedClusterID: recoveryManagedID, Namespace: "kordex-system"}
	if _, err = r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: recovery.Namespace, Name: recovery.Name}}); err != nil {
		t.Fatal(err)
	}
	var actualLease coordinationv1.Lease
	if err = c.Get(ctx, types.NamespacedName{Namespace: lease.Namespace, Name: lease.Name}, &actualLease); err != nil {
		t.Fatal(err)
	}
	if actualLease.Spec.HolderIdentity == nil || *actualLease.Spec.HolderIdentity != recoveryNewID || actualLease.ResourceVersion == authorization.ExpectedLeaseVersion {
		t.Fatalf("real Lease CAS was not applied with a new resourceVersion: holder=%v rv=%s", actualLease.Spec.HolderIdentity, actualLease.ResourceVersion)
	}
	var actualRecovery operations.RegistrationRecovery
	if err = c.Get(ctx, types.NamespacedName{Namespace: recovery.Namespace, Name: recovery.Name}, &actualRecovery); err != nil {
		t.Fatal(err)
	}
	var receipt protocol.SignedRegistrationRecoveryTransferReceipt
	if err = json.Unmarshal([]byte(actualRecovery.Status.TransferReceipt), &receipt); err != nil || protocol.VerifyRegistrationRecoveryTransfer(receipt, operatorPublic) != nil || receipt.Receipt.LeaseResourceVersion != actualLease.ResourceVersion {
		t.Fatalf("real API transfer receipt did not bind committed Lease resourceVersion %s: receipt=%+v err=%v", actualLease.ResourceVersion, receipt, err)
	}
}

func TestRegistrationRecoveryLostAcknowledgementIsIdempotent(t *testing.T) {
	now := time.Now().UTC()
	r, recovery, lease, _, _ := recoveryFixture(t, now, nil)
	lease.Spec.HolderIdentity = stringPointer(recoveryNewID)
	lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] = recoveryID
	lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "1"
	lease.Annotations[protocol.RegistrationClusterUIDAnnotation] = "cluster-uid"
	transferred := metav1.NewMicroTime(now)
	lease.Spec.RenewTime = &transferred
	if err := r.Client.Update(context.Background(), lease); err != nil {
		t.Fatal(err)
	}
	// Model a lost status acknowledgement after the Lease CAS committed.
	// The signed authorization has expired by the retry, so only the exact
	// already-applied Lease identity can be acknowledged idempotently.
	r.Now = func() time.Time { return now.Add(3 * time.Minute) }
	if _, err := r.Reconcile(context.Background(), ctrlRequest(recovery)); err != nil {
		t.Fatal(err)
	}
	var actual operations.RegistrationRecovery
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: recovery.Namespace, Name: recovery.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "Applied" || actual.Status.FencingGeneration != 1 {
		t.Fatalf("lost acknowledgement did not reconcile to Applied: %+v", actual.Status)
	}
}

func TestRegistrationRecoveryBlocksUnresolvedLocalState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*coordinationv1.Lease, *operations.NodeMaintenance)
	}{
		{name: "active operation", mutate: func(_ *coordinationv1.Lease, m *operations.NodeMaintenance) { m.Status.Phase = "Draining" }},
		{name: "lost acknowledgement", mutate: func(_ *coordinationv1.Lease, m *operations.NodeMaintenance) {
			m.Annotations[protocol.AckAnnotation] = "1"
		}},
		{name: "retained finalizer", mutate: func(_ *coordinationv1.Lease, m *operations.NodeMaintenance) {
			m.Finalizers = []string{protocol.OperationFinalizer}
		}},
		{name: "fresh foreign Lease", mutate: func(l *coordinationv1.Lease, _ *operations.NodeMaintenance) {
			renewed := metav1.NewMicroTime(time.Now().UTC())
			l.Spec.RenewTime = &renewed
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			r, recovery, _, _, _ := recoveryFixture(t, now, tc.mutate)
			if _, err := r.Reconcile(context.Background(), ctrlRequest(recovery)); err != nil {
				t.Fatal(err)
			}
			var lease coordinationv1.Lease
			if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
				t.Fatal(err)
			}
			if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != recoveryOldID {
				t.Fatalf("unsafe transfer occurred: holder=%v", lease.Spec.HolderIdentity)
			}
		})
	}
}

func TestRegistrationRecoveryRetainsAnyActiveReservation(t *testing.T) {
	now := time.Now().UTC()
	r, recovery, _, _, _ := recoveryFixture(t, now, nil)
	var slot coordinationv1.Lease
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: protocol.SlotNamespace, Name: protocol.SlotLease}, &slot); err != nil {
		t.Fatal(err)
	}
	holder := "maintenance-uid"
	slot.Spec.HolderIdentity = &holder
	if err := r.Client.Update(context.Background(), &slot); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrlRequest(recovery)); err != nil {
		t.Fatal(err)
	}
	var lease coordinationv1.Lease
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != recoveryOldID {
		t.Fatal("recovery transferred the connection Lease while a local reservation remained")
	}
}

func TestRegistrationRecoveryRejectsIdentityGenerationAndLeaseRaces(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *RegistrationRecoveryReconciler, *operations.RegistrationRecovery, ed25519.PrivateKey)
	}{
		{name: "wrong identity", change: func(t *testing.T, _ *RegistrationRecoveryReconciler, r *operations.RegistrationRecovery, private ed25519.PrivateKey) {
			var a protocol.RegistrationRecoveryAuthorization
			if err := json.Unmarshal([]byte(r.Spec.Authorization), &a); err != nil {
				t.Fatal(err)
			}
			a.NewClusterID = "55555555-5555-4555-8555-555555555555"
			signed, err := protocol.SignRegistrationRecovery(a, private)
			if err != nil {
				t.Fatal(err)
			}
			r.Spec.Authorization, r.Spec.Signature = signed.Authorization, signed.Signature
		}},
		{name: "stale generation", change: func(t *testing.T, r *RegistrationRecoveryReconciler, cr *operations.RegistrationRecovery, private ed25519.PrivateKey) {
			var lease coordinationv1.Lease
			if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
				t.Fatal(err)
			}
			lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "1"
			if err := r.Client.Update(context.Background(), &lease); err != nil {
				t.Fatal(err)
			}
			var a protocol.RegistrationRecoveryAuthorization
			if err := json.Unmarshal([]byte(cr.Spec.Authorization), &a); err != nil {
				t.Fatal(err)
			}
			a.ExpectedLeaseVersion = lease.ResourceVersion
			signed, err := protocol.SignRegistrationRecovery(a, private)
			if err != nil {
				t.Fatal(err)
			}
			cr.Spec.Authorization, cr.Spec.Signature = signed.Authorization, signed.Signature
		}},
		{name: "interrupted takeover", change: func(t *testing.T, r *RegistrationRecoveryReconciler, _ *operations.RegistrationRecovery, _ ed25519.PrivateKey) {
			var lease coordinationv1.Lease
			if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
				t.Fatal(err)
			}
			lease.Annotations["test.kordex.local/concurrent-update"] = "observed"
			if err := r.Client.Update(context.Background(), &lease); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			r, recovery, _, _, private := recoveryFixture(t, now, nil)
			tc.change(t, r, recovery, private)
			_ = r.Client.Update(context.Background(), recovery)
			if _, err := r.Reconcile(context.Background(), ctrlRequest(recovery)); err != nil {
				t.Fatal(err)
			}
			var lease coordinationv1.Lease
			if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
				t.Fatal(err)
			}
			if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != recoveryOldID {
				t.Fatal("stale or incorrectly bound authorization transferred the Lease")
			}
		})
	}
}

func ctrlRequest(recovery *operations.RegistrationRecovery) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: recovery.Namespace, Name: recovery.Name}}
}
