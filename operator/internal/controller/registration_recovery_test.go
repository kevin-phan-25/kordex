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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
)

const (
	recoveryOldID     = "11111111-1111-4111-8111-111111111111"
	recoveryNewID     = "22222222-2222-4222-8222-222222222222"
	recoveryManagedID = "44444444-4444-4444-8444-444444444444"
	recoveryID        = "33333333-3333-4333-8333-333333333333"
)

func recoveryFixture(t *testing.T, now time.Time, mutate func(*coordinationv1.Lease, *operations.NodeMaintenance)) (*RegistrationRecoveryReconciler, *operations.RegistrationRecovery, *coordinationv1.Lease, *operations.NodeMaintenance, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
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
	authorization := protocol.RegistrationRecoveryAuthorization{RecoveryID: recoveryID, OldClusterID: recoveryOldID, NewClusterID: recoveryNewID, ManagedClusterID: recoveryManagedID, NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: "cluster-uid", ExpectedLeaseVersion: lease.ResourceVersion, ExpectedFencingGeneration: 0, NewFencingGeneration: 1, OperationDigest: digest, Initiator: "oidc:first", Approver: "oidc:second", Mode: protocol.RecoveryModeIndependent, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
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
	client := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(cr).WithObjects(objects...).Build()
	r := &RegistrationRecoveryReconciler{Client: client, Reader: client, Keys: map[string]ed25519.PublicKey{protocol.KeyID(public): public}, ManagedClusterID: recoveryManagedID, RegistrationID: recoveryNewID, Namespace: "kordex-system", Now: func() time.Time { return now }}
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
}

func TestRegistrationRecoveryLostAcknowledgementIsIdempotent(t *testing.T) {
	now := time.Now().UTC()
	r, recovery, lease, _, _ := recoveryFixture(t, now, nil)
	lease.Spec.HolderIdentity = stringPointer(recoveryNewID)
	lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] = recoveryID
	lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "1"
	lease.Annotations[protocol.RegistrationClusterUIDAnnotation] = "cluster-uid"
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
