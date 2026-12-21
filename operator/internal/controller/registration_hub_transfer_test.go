package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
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

const (
	hubTransferClusterID = "55555555-5555-4555-8555-555555555555"
	hubTransferOldID     = "11111111-1111-4111-8111-111111111111"
	hubTransferNewID     = "22222222-2222-4222-8222-222222222222"
	hubTransferID        = "33333333-3333-4333-8333-333333333333"
)

type transferVersionClient struct {
	client.Client
	mu       sync.Mutex
	versions map[types.NamespacedName]string
}

func (c *transferVersionClient) Get(ctx context.Context, key types.NamespacedName, object client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, object, opts...); err != nil {
		return err
	}
	if _, ok := object.(*coordinationv1.Lease); ok {
		c.mu.Lock()
		defer c.mu.Unlock()
		if version := c.versions[key]; version != "" {
			object.SetResourceVersion(version)
		}
	}
	return nil
}

func (c *transferVersionClient) Update(ctx context.Context, object client.Object, opts ...client.UpdateOption) error {
	if lease, ok := object.(*coordinationv1.Lease); ok {
		c.mu.Lock()
		defer c.mu.Unlock()
		key := types.NamespacedName{Namespace: lease.Namespace, Name: lease.Name}
		current := &coordinationv1.Lease{}
		if err := c.Client.Get(ctx, key, current); err != nil {
			return err
		}
		expected := current.ResourceVersion
		if version := c.versions[key]; version != "" {
			expected = version
		}
		if lease.ResourceVersion != expected {
			return apierrors.NewConflict(coordinationv1.Resource("leases"), lease.Name, fmt.Errorf("resourceVersion changed"))
		}
		lease.ResourceVersion = current.ResourceVersion
		if err := c.Client.Update(ctx, object, opts...); err != nil {
			return err
		}
		version, err := strconv.Atoi(expected)
		if err != nil {
			return err
		}
		c.versions[key] = fmt.Sprint(version + 1)
		return nil
	}
	return c.Client.Update(ctx, object, opts...)
}

func transferControllerFixture(t *testing.T, now time.Time) (*RegistrationHubTransferReconciler, *operations.RegistrationHubTransfer, *coordinationv1.Lease, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	sourcePublic, sourcePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	destinationPublic, destinationPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operatorPublic, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	release, err := protocol.SignRegistrationTransferRelease(protocol.RegistrationTransferRelease{
		ApprovalPolicy: protocol.RegistrationTransferTwoPerson, InitiatedBy: "oidc:source-init", ApprovedBy: "oidc:source-approve",
		TransferID: hubTransferID, DestinationHubKeyID: protocol.KeyID(destinationPublic), ManagedClusterID: hubTransferClusterID, ClusterUID: "cluster-uid",
		OldRegistrationID: hubTransferOldID, OldIdentityKeyID: protocol.KeyID(oldPublic), OldIdentityPublicKey: protocol.EncodeKey(oldPublic),
		NewRegistrationID: hubTransferNewID, NewIdentityKeyID: protocol.KeyID(newPublic), NewIdentityPublicKey: protocol.EncodeKey(newPublic),
		RecoveryOperatorKeyID: protocol.KeyID(operatorPublic), RecoveryOperatorPublicKey: protocol.EncodeKey(operatorPublic), SourceRetirementID: "44444444-4444-4444-8444-444444444444",
		FencingGeneration: 0, OperationDigest: digest, IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}, sourcePrivate)
	if err != nil {
		t.Fatal(err)
	}
	releaseJSON, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	oldHolder := hubTransferOldID
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "kordex-system", ResourceVersion: "7", Annotations: map[string]string{protocol.RegistrationClusterUIDAnnotation: "cluster-uid", protocol.RegistrationFencingGenerationAnnotation: "0"}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &oldHolder}}
	cr := &operations.RegistrationHubTransfer{ObjectMeta: metav1.ObjectMeta{Name: "transfer-" + hubTransferID, Namespace: "kordex-system", Generation: 1}, Spec: operations.RegistrationHubTransferSpec{SourceRelease: string(releaseJSON), SourceHubPublicKey: protocol.EncodeKey(sourcePublic), DestinationHubPublicKey: protocol.EncodeKey(destinationPublic), DestinationHubKeyID: protocol.KeyID(destinationPublic)}}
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
	base := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(cr).WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}}, lease, cr).Build()
	versioned := &transferVersionClient{Client: base, versions: map[types.NamespacedName]string{}}
	reconciler := &RegistrationHubTransferReconciler{Client: versioned, Reader: versioned, Keys: map[string]ed25519.PublicKey{
		protocol.KeyID(sourcePublic): sourcePublic,
	}, Signer: operatorPrivate, ManagedClusterID: hubTransferClusterID, Namespace: "kordex-system", Now: func() time.Time { return now }}
	return reconciler, cr, lease, operatorPrivate, destinationPrivate
}

func hubTransferRequest(obj *operations.RegistrationHubTransfer) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: obj.Namespace, Name: obj.Name}}
}

func TestRegistrationHubTransferRequiresOperatorConsentThenAppliesCASAndFencing(t *testing.T) {
	now := time.Now().UTC()
	r, transfer, _, operatorPrivate, destinationPrivate := transferControllerFixture(t, now)
	operatorNow := now
	r.Now = func() time.Time { return operatorNow }
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, hubTransferRequest(transfer)); err != nil {
		t.Fatal(err)
	}
	var actual operations.RegistrationHubTransfer
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: transfer.Namespace, Name: transfer.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "ConsentReady" || actual.Status.OperatorConsent == "" {
		t.Fatalf("local consent was not independently recorded: %+v", actual.Status)
	}
	var release protocol.SignedRegistrationTransferRelease
	var consent protocol.SignedRegistrationTransferOperatorConsent
	if json.Unmarshal([]byte(actual.Spec.SourceRelease), &release) != nil || json.Unmarshal([]byte(actual.Status.OperatorConsent), &consent) != nil {
		t.Fatal("transfer evidence did not decode")
	}
	sourcePublic, _ := protocol.DecodeKey(actual.Spec.SourceHubPublicKey)
	firstIssued := now.Add(10 * time.Minute)
	firstAuthorization, err := protocol.SignRegistrationTransferAuthorization(protocol.RegistrationTransferAuthorization{ApprovalPolicy: protocol.RegistrationTransferTwoPerson, ImportedBy: "oidc:destination-import", AuthorizedBy: "oidc:destination-approve", DestinationFencing: 0, LeaseResourceVersion: consent.Consent.LeaseResourceVersion, IssuedAt: firstIssued, ExpiresAt: firstIssued.Add(time.Minute)}, release, consent, destinationPrivate, sourcePublic, firstIssued)
	if err != nil {
		t.Fatal(err)
	}
	authJSON, _ := json.Marshal(firstAuthorization)
	consentJSON, _ := json.Marshal(consent)
	actual.Spec.Authorization = string(authJSON)
	actual.Spec.OperatorConsent = string(consentJSON)
	if err = r.Client.Update(ctx, &actual); err != nil {
		t.Fatal(err)
	}
	operatorNow = firstIssued.Add(time.Minute)
	if _, err = r.Reconcile(ctx, hubTransferRequest(&actual)); err != nil {
		t.Fatal(err)
	}
	var lease coordinationv1.Lease
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != hubTransferOldID {
		t.Fatalf("expired destination authorization changed Lease authority: holder=%v", lease.Spec.HolderIdentity)
	}
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: transfer.Namespace, Name: transfer.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "Blocked" || actual.Status.Reason != "DestinationAuthorizationExpired" {
		t.Fatalf("expired command was not retained as a retryable block: %+v", actual.Status)
	}
	operatorNow = operatorNow.Add(time.Second)
	renewedAuthorization, err := protocol.SignRegistrationTransferAuthorization(protocol.RegistrationTransferAuthorization{
		ApprovalPolicy: protocol.RegistrationTransferTwoPerson, ImportedBy: "oidc:destination-import", AuthorizedBy: "oidc:destination-approve",
		DestinationFencing: 0, LeaseResourceVersion: consent.Consent.LeaseResourceVersion,
		IssuedAt: operatorNow, ExpiresAt: operatorNow.Add(protocol.RegistrationTransferAuthLifetime),
	}, release, consent, destinationPrivate, sourcePublic, operatorNow)
	if err != nil {
		t.Fatal(err)
	}
	authJSON, _ = json.Marshal(renewedAuthorization)
	actual.Spec.Authorization = string(authJSON)
	if err = r.Client.Update(ctx, &actual); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Reconcile(ctx, hubTransferRequest(&actual)); err != nil {
		t.Fatal(err)
	}
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != hubTransferNewID || lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] != "1" || lease.Annotations[protocol.RegistrationTransferIDAnnotation] != hubTransferID {
		t.Fatalf("Lease handoff was not fenced: holder=%v annotations=%v", lease.Spec.HolderIdentity, lease.Annotations)
	}
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: transfer.Namespace, Name: transfer.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	var receipt protocol.SignedRegistrationTransferOperatorReceipt
	if actual.Status.Phase != "Applied" || json.Unmarshal([]byte(actual.Status.OperatorReceipt), &receipt) != nil || protocol.VerifyRegistrationTransferOperatorReceipt(receipt, operatorPrivate.Public().(ed25519.PublicKey)) != nil {
		t.Fatalf("Operator did not produce a valid applied receipt: status=%+v receipt=%+v", actual.Status, receipt)
	}
	if receipt.Receipt.LeaseResourceVersion == receipt.Receipt.ExpectedLeaseResourceVersion {
		t.Fatal("receipt did not bind the Lease CAS resourceVersion")
	}
}

func TestRegistrationHubTransferBlocksStaleLeaseWithoutMutation(t *testing.T) {
	now := time.Now().UTC()
	r, transfer, _, _, destinationPrivate := transferControllerFixture(t, now)
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, hubTransferRequest(transfer)); err != nil {
		t.Fatal(err)
	}
	var actual operations.RegistrationHubTransfer
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: transfer.Namespace, Name: transfer.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	var release protocol.SignedRegistrationTransferRelease
	var consent protocol.SignedRegistrationTransferOperatorConsent
	_ = json.Unmarshal([]byte(actual.Spec.SourceRelease), &release)
	_ = json.Unmarshal([]byte(actual.Status.OperatorConsent), &consent)
	sourcePublic, _ := protocol.DecodeKey(actual.Spec.SourceHubPublicKey)
	authorization, err := protocol.SignRegistrationTransferAuthorization(protocol.RegistrationTransferAuthorization{ApprovalPolicy: protocol.RegistrationTransferTwoPerson, ImportedBy: "oidc:destination-import", AuthorizedBy: "oidc:destination-approve", DestinationFencing: 0, LeaseResourceVersion: consent.Consent.LeaseResourceVersion, IssuedAt: now, ExpiresAt: now.Add(protocol.RegistrationTransferAuthLifetime)}, release, consent, destinationPrivate, sourcePublic, now)
	if err != nil {
		t.Fatal(err)
	}
	consentJSON, _ := json.Marshal(consent)
	authJSON, _ := json.Marshal(authorization)
	actual.Spec.OperatorConsent = string(consentJSON)
	actual.Spec.Authorization = string(authJSON)
	if err = r.Client.Update(ctx, &actual); err != nil {
		t.Fatal(err)
	}
	var changed coordinationv1.Lease
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &changed); err != nil {
		t.Fatal(err)
	}
	versioned := r.Client.(*transferVersionClient)
	versioned.mu.Lock()
	versioned.versions[types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}] = "8"
	versioned.mu.Unlock()
	if _, err = r.Reconcile(ctx, hubTransferRequest(&actual)); err != nil {
		t.Fatal(err)
	}
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: "kordex-system", Name: protocol.ConnectionLease}, &changed); err != nil {
		t.Fatal(err)
	}
	if changed.Spec.HolderIdentity == nil || *changed.Spec.HolderIdentity != hubTransferOldID || changed.Annotations[protocol.RegistrationFencingGenerationAnnotation] != "0" {
		t.Fatalf("stale Lease evidence mutated authority: holder=%v annotations=%v", changed.Spec.HolderIdentity, changed.Annotations)
	}
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: transfer.Namespace, Name: transfer.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "Blocked" || actual.Status.Reason != "SourceLeaseOwnershipChanged" {
		t.Fatalf("stale transfer should be actionable and blocked: %+v", actual.Status)
	}
}

func TestRegistrationHubTransferRejectsSelfAssertedUntrustedSourceHub(t *testing.T) {
	now := time.Now().UTC()
	r, transfer, originalLease, _, _ := transferControllerFixture(t, now)
	attackerPublic, attackerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var release protocol.SignedRegistrationTransferRelease
	if err = json.Unmarshal([]byte(transfer.Spec.SourceRelease), &release); err != nil {
		t.Fatal(err)
	}
	forged, err := protocol.SignRegistrationTransferRelease(release.Release, attackerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	transfer.Spec.SourceRelease = string(encoded)
	transfer.Spec.SourceHubPublicKey = protocol.EncodeKey(attackerPublic)
	ctx := context.Background()
	if err = r.Client.Update(ctx, transfer); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Reconcile(ctx, hubTransferRequest(transfer)); err != nil {
		t.Fatal(err)
	}
	var actual operations.RegistrationHubTransfer
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: transfer.Namespace, Name: transfer.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "Rejected" || actual.Status.Reason != "SourceHubIdentityUntrusted" {
		t.Fatalf("self-asserted source Hub was not rejected: %+v", actual.Status)
	}
	var lease coordinationv1.Lease
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: originalLease.Namespace, Name: originalLease.Name}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.ResourceVersion != originalLease.ResourceVersion || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != hubTransferOldID {
		t.Fatalf("untrusted source changed the connection Lease: rv=%q holder=%v", lease.ResourceVersion, lease.Spec.HolderIdentity)
	}
}

func TestRegistrationHubTransferRejectsDestinationKeyNotPinnedBySource(t *testing.T) {
	now := time.Now().UTC()
	r, transfer, originalLease, _, _ := transferControllerFixture(t, now)
	attackerPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	transfer.Spec.DestinationHubPublicKey = protocol.EncodeKey(attackerPublic)
	ctx := context.Background()
	if err = r.Client.Update(ctx, transfer); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Reconcile(ctx, hubTransferRequest(transfer)); err != nil {
		t.Fatal(err)
	}
	var actual operations.RegistrationHubTransfer
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: transfer.Namespace, Name: transfer.Name}, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Status.Phase != "Rejected" || actual.Status.Reason != "DestinationHubIdentityMismatch" {
		t.Fatalf("destination key not pinned by source release was not rejected: %+v", actual.Status)
	}
	var lease coordinationv1.Lease
	if err = r.Reader.Get(ctx, types.NamespacedName{Namespace: originalLease.Namespace, Name: originalLease.Name}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.ResourceVersion != originalLease.ResourceVersion || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != hubTransferOldID {
		t.Fatalf("untrusted destination key changed the connection Lease: rv=%q holder=%v", lease.ResourceVersion, lease.Spec.HolderIdentity)
	}
}
