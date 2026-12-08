package controller

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"kordex.local/api/protocol"
)

func TestConnectionLeaseInitializerInitializesOnlyUnownedCurrentCluster(t *testing.T) {
	const clusterID = "11111111-1111-4111-8111-111111111111"
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	kube := fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "kordex-system"}},
	)
	initializer := ConnectionLeaseInitializer{Kube: kube, Namespace: "kordex-system", RegistrationID: clusterID, Now: func() time.Time { return now }}
	if err := initializer.initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	lease, err := kube.CoordinationV1().Leases("kordex-system").Get(context.Background(), protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != clusterID || lease.Spec.RenewTime == nil || !lease.Spec.RenewTime.Time.Equal(now) || lease.Spec.LeaseDurationSeconds == nil || *lease.Spec.LeaseDurationSeconds != int32(protocol.ConnectionTTL.Seconds()) {
		t.Fatalf("operator did not initialize the current registration Lease: %+v", lease.Spec)
	}
	if lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != "cluster-uid" || lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] != "0" || lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] != "" {
		t.Fatalf("operator initialized incorrect Lease fencing identity: %#v", lease.Annotations)
	}
}

func TestConnectionLeaseInitializerNeverAdoptsExpiredForeignHolder(t *testing.T) {
	const clusterID = "11111111-1111-4111-8111-111111111111"
	foreign := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	oldRenewal := metav1.NewMicroTime(time.Now().UTC().Add(-24 * time.Hour))
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "kordex-system", Annotations: map[string]string{
		protocol.RegistrationClusterUIDAnnotation: "cluster-uid", protocol.RegistrationFencingGenerationAnnotation: "0",
	}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &foreign, RenewTime: &oldRenewal, LeaseDurationSeconds: pointerInt32(int32(protocol.ConnectionTTL.Seconds()))}}
	kube := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}}, lease)
	initializer := ConnectionLeaseInitializer{Kube: kube, Namespace: "kordex-system", RegistrationID: clusterID}
	if err := initializer.initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	current, err := kube.CoordinationV1().Leases("kordex-system").Get(context.Background(), protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if current.Spec.HolderIdentity == nil || *current.Spec.HolderIdentity != foreign || !current.Spec.RenewTime.Equal(&oldRenewal) || current.Annotations[protocol.RegistrationFencingGenerationAnnotation] != "0" {
		t.Fatalf("expired foreign Lease was modified without authorized recovery: %+v", current)
	}
}

func TestConnectionLeaseInitializerRejectsClusterUIDAndRecoveredGenerationMismatch(t *testing.T) {
	const clusterID = "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		name        string
		annotations map[string]string
	}{
		{name: "wrong cluster UID", annotations: map[string]string{protocol.RegistrationClusterUIDAnnotation: "other-cluster", protocol.RegistrationFencingGenerationAnnotation: "0"}},
		{name: "recovered generation without recovery ID", annotations: map[string]string{protocol.RegistrationClusterUIDAnnotation: "cluster-uid", protocol.RegistrationFencingGenerationAnnotation: "1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "kordex-system", Annotations: tc.annotations}}
			kube := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}}, lease)
			initializer := ConnectionLeaseInitializer{Kube: kube, Namespace: "kordex-system", RegistrationID: clusterID}
			if err := initializer.initialize(context.Background()); err == nil {
				t.Fatal("inconsistent identity metadata was accepted")
			}
			current, err := kube.CoordinationV1().Leases("kordex-system").Get(context.Background(), protocol.ConnectionLease, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if current.Spec.HolderIdentity != nil && *current.Spec.HolderIdentity != "" {
				t.Fatalf("inconsistent Lease was assigned a holder: %q", *current.Spec.HolderIdentity)
			}
		})
	}
}

func pointerInt32(value int32) *int32 { return &value }
