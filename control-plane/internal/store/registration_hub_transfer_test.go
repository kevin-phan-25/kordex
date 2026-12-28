package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

func TestHubRegistrationTransferRelinquishesThenImportsIdempotently(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("disposable database required in CI")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	source, err := openIsolatedRecoveryDatabase(t, ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	destination, err := openIsolatedRecoveryDatabase(t, ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = destination.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	request := store.NewID()
	sourceOrg, err := source.CreateOrganization(ctx, "source-"+store.NewID(), "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = source.Pool.Exec(ctx, `UPDATE organizations SET recovery_approval_mode=$2 WHERE id=$1`, sourceOrg.ID, store.RecoveryApprovalSingleOwner); err != nil {
		t.Fatal(err)
	}
	sourceSite, err := source.CreateSite(ctx, sourceOrg.ID, "source-site", "test", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	sourceFleet, err := source.CreateFleet(ctx, sourceOrg.ID, "source-fleet", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	sourceCluster, err := source.CreateCluster(ctx, store.Cluster{OrganizationID: sourceOrg.ID, FleetID: sourceFleet.ID, SiteID: sourceSite.ID, Name: "source-cluster", Provider: "self-managed"}, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.SetMembership(ctx, sourceOrg.ID, "initiator", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	if err = source.SetMembership(ctx, sourceOrg.ID, "approver", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	opPublic, opPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.RegisterRegistrationRecoveryOperatorKey(ctx, sourceOrg.ID, sourceCluster.ID, "initiator", "oidc:initiator", request, opPublic); err != nil {
		t.Fatal(err)
	}
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := source.IssueEnrollment(ctx, sourceOrg.ID, sourceCluster.ID, "initiator", request)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := protocol.Enrollment{ClusterID: sourceCluster.ID, ClusterUID: "transfer-cluster-uid", Token: token.Token, PublicKey: protocol.EncodeKey(oldPublic)}
	enrollment.Proof = protocol.Proof(oldPrivate, protocol.EnrollmentMessage(enrollment))
	if _, err = source.EnrollAgent(ctx, enrollment, request); err != nil {
		t.Fatal(err)
	}
	operationDigest, err := protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: sourceCluster.ID, NewClusterID: store.NewID(), ManagedClusterID: sourceCluster.ID,
		ClusterUID: "transfer-cluster-uid", LeaseResourceVersion: "17", FencingGeneration: 0,
		OperationDigest: operationDigest, ObservedAt: time.Now().UTC(),
	}
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.RecordRegistrationRecoveryEvidence(ctx, evidence, store.NewID()); err != nil {
		t.Fatal(err)
	}
	sourceHubPublic, sourceHubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	destinationHubPublic, destinationHubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := source.InitiateHubRegistrationTransfer(ctx, sourceOrg.ID, sourceCluster.ID, protocol.KeyID(destinationHubPublic), "initiator", "oidc:initiator", request, sourceHubPublic)
	if !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("deployment-wide two-person lock accepted a single-owner organization policy: %v", err)
	}
	source.RequireTwoPersonRecovery = false // Explicit personal/development deployment opt-in.
	pending, err = source.InitiateHubRegistrationTransfer(ctx, sourceOrg.ID, sourceCluster.ID, protocol.KeyID(destinationHubPublic), "initiator", "oidc:initiator", request, sourceHubPublic)
	if err != nil {
		t.Fatal(err)
	}
	if pending.State != "PendingApproval" || pending.NewRegistrationID != evidence.NewClusterID {
		t.Fatalf("unexpected source transfer request: %+v", pending)
	}
	if _, err = source.SetRecoveryApprovalMode(ctx, sourceOrg.ID, "initiator", "oidc:initiator", request, store.RecoveryApprovalSingleOwner, store.RecoveryApprovalTwoPerson, "test policy mutation during active transfer"); !errors.Is(err, store.ErrRecoveryActionsPending) {
		t.Fatalf("governance profile changed while source transfer was pending: %v", err)
	}
	relinquished, err := source.ApproveHubRegistrationTransfer(ctx, sourceOrg.ID, sourceCluster.ID, pending.ID, "initiator", "oidc:initiator", request, sourceHubPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if relinquished.State != "Relinquished" || relinquished.Release == nil || relinquished.Release.Release.SourceRetirementID == "" {
		t.Fatalf("source authority was not durably relinquished: %+v", relinquished)
	}
	sourceReleaseNonce := store.NewID()
	if _, err = source.PendingSourceHubRegistrationTransfer(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, sourceReleaseNonce); err != nil {
		t.Fatalf("replacement Agent could not retrieve its source release: %v", err)
	}
	if _, err = source.PendingSourceHubRegistrationTransfer(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, sourceReleaseNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("source release request replay was not rejected: %v", err)
	}
	if relinquished.Release.Release.ApprovalPolicy != protocol.RegistrationTransferSingleOwner || relinquished.Release.Release.InitiatedBy != "oidc:initiator" || relinquished.Release.Release.ApprovedBy != "oidc:initiator" {
		t.Fatalf("single-owner source governance was not bound into signed release: %+v", relinquished.Release.Release)
	}
	if _, err = source.AgentIdentity(ctx, sourceCluster.ID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("source credential remained authorized after relinquishment: %v", err)
	}

	destinationOrg, err := destination.CreateOrganization(ctx, "destination-"+store.NewID(), "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = destination.Pool.Exec(ctx, `UPDATE organizations SET recovery_approval_mode=$2 WHERE id=$1`, destinationOrg.ID, store.RecoveryApprovalSingleOwner); err != nil {
		t.Fatal(err)
	}
	destinationSite, err := destination.CreateSite(ctx, destinationOrg.ID, "destination-site", "test", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	destinationFleet, err := destination.CreateFleet(ctx, destinationOrg.ID, "destination-fleet", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if err = destination.SetMembership(ctx, destinationOrg.ID, "owner", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	if err = destination.SetMembership(ctx, destinationOrg.ID, "reviewer", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	consent, err := protocol.SignRegistrationTransferOperatorConsent(*relinquished.Release, protocol.RegistrationTransferOperatorConsent{
		TransferID: pending.ID, ManagedClusterID: sourceCluster.ID, ClusterUID: "transfer-cluster-uid",
		ObservedHolderID: sourceCluster.ID, LeaseResourceVersion: evidence.LeaseResourceVersion,
		FencingGeneration: 0, OperationDigest: operationDigest, ObservedAt: now,
	}, opPrivate, sourceHubPublic, protocol.KeyID(destinationHubPublic), now)
	if err != nil {
		t.Fatal(err)
	}
	consentNonce := store.NewID()
	if err = source.RecordHubRegistrationTransferConsent(ctx, pending.ID, store.NewID(), evidence.NewIdentityKeyID, consent, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("Operator consent was accepted under a mismatched candidate registration: %v", err)
	}
	if err = source.RecordHubRegistrationTransferConsent(ctx, pending.ID, evidence.NewClusterID, evidence.NewIdentityKeyID, consent, consentNonce); err != nil {
		t.Fatalf("source rejected fresh Operator transfer consent: %v", err)
	}
	if err = source.RecordHubRegistrationTransferConsent(ctx, pending.ID, evidence.NewClusterID, evidence.NewIdentityKeyID, consent, consentNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("Operator transfer consent request replay was not rejected: %v", err)
	}
	if err = source.RecordHubRegistrationTransferConsent(ctx, pending.ID, evidence.NewClusterID, evidence.NewIdentityKeyID, consent, store.NewID()); err != nil {
		t.Fatalf("fresh-nonce identical Operator consent retry was not idempotent: %v", err)
	}
	if _, _, err = destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"migrated-cluster", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(destinationHubPublic)); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("deployment-wide two-person lock accepted a single-owner destination policy: %v", err)
	}
	destination.RequireTwoPersonRecovery = false // Explicit personal/development deployment opt-in.
	imported, destinationTransfer, err := destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"migrated-cluster", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(destinationHubPublic))
	if err != nil {
		t.Fatal(err)
	}
	if imported.ID != sourceCluster.ID || imported.ClusterUID == nil || *imported.ClusterUID != "transfer-cluster-uid" || destinationTransfer.State != "Imported" {
		t.Fatalf("destination did not preserve permanent cluster identity: cluster=%+v transfer=%+v", imported, destinationTransfer)
	}
	if _, err = destination.AgentIdentity(ctx, sourceCluster.ID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("source credential authenticated at destination: %v", err)
	}
	if _, err = destination.AgentIdentity(ctx, evidence.NewClusterID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("unapproved destination candidate authenticated: %v", err)
	}
	destinationNow := time.Now().UTC()
	destination.Clock = func() time.Time { return destinationNow }
	if _, err = destination.SetRecoveryApprovalMode(ctx, destinationOrg.ID, "owner", "oidc:owner", request, store.RecoveryApprovalSingleOwner, store.RecoveryApprovalTwoPerson, "test policy mutation during imported transfer"); !errors.Is(err, store.ErrRecoveryActionsPending) {
		t.Fatalf("governance profile changed while destination transfer was pending: %v", err)
	}
	authorized, err := destination.AuthorizeHubRegistrationTransfer(ctx, destinationOrg.ID, destinationTransfer.ID,
		"owner", "oidc:owner", request, destinationHubPrivate)
	if err != nil || authorized.Authorization == nil || authorized.State != "Imported" {
		t.Fatalf("destination approval did not issue a signed short-lived authorization: transfer=%+v err=%v", authorized, err)
	}
	if authorized.Authorization.Authorization.ApprovalPolicy != protocol.RegistrationTransferSingleOwner || authorized.Authorization.Authorization.ImportedBy != "oidc:owner" || authorized.Authorization.Authorization.AuthorizedBy != "oidc:owner" {
		t.Fatalf("single-owner destination governance was not bound into authorization: %+v", authorized.Authorization.Authorization)
	}
	firstAuthorization := *authorized.Authorization
	destinationNow = destinationNow.Add(protocol.RegistrationTransferAuthLifetime + time.Second)
	destinationAuthorizationNonce := store.NewID()
	renewed, err := destination.PendingDestinationHubRegistrationTransfer(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, destinationHubPrivate, destinationAuthorizationNonce)
	if err != nil || renewed.Authorization == nil || renewed.DestinationHubPublicKey != protocol.EncodeKey(destinationHubPublic) ||
		renewed.Authorization.Authorization.IssuedAt.Before(firstAuthorization.Authorization.ExpiresAt) || renewed.Authorization.Signature == firstAuthorization.Signature {
		t.Fatalf("expired execution authorization was not safely renewed for the same approved transfer: transfer=%+v err=%v", renewed, err)
	}
	if _, err = destination.PendingDestinationHubRegistrationTransfer(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, destinationHubPrivate, destinationAuthorizationNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("destination authorization request replay was not rejected: %v", err)
	}
	var archivedAuthorizations int
	if err = destination.Pool.QueryRow(ctx, `SELECT count(*) FROM hub_registration_transfer_authorization_history WHERE transfer_id=$1`, pending.ID).Scan(&archivedAuthorizations); err != nil || archivedAuthorizations != 1 {
		t.Fatalf("authorization renewal did not preserve the previous signed command: history=%d err=%v", archivedAuthorizations, err)
	}
	authDigest, err := protocol.RegistrationTransferAuthorizationDigest(*renewed.Authorization)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := protocol.SignRegistrationTransferOperatorReceipt(protocol.RegistrationTransferOperatorReceipt{
		TransferID: pending.ID, AuthorizationDigest: authDigest, ManagedClusterID: sourceCluster.ID,
		ClusterUID: "transfer-cluster-uid", OldRegistrationID: pending.OldRegistrationID,
		NewRegistrationID: pending.NewRegistrationID, ExpectedLeaseResourceVersion: evidence.LeaseResourceVersion,
		LeaseResourceVersion: "18", ExpectedFencingGeneration: 0, FencingGeneration: 1,
		OperationDigest: operationDigest, TransferredAt: destinationNow.Add(time.Minute),
	}, opPrivate)
	if err != nil {
		t.Fatal(err)
	}
	transferCompletionNonce := store.NewID()
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, store.NewID(), pending.NewIdentityKeyID, destinationHubPublic, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("transfer receipt was accepted under a mismatched candidate registration: %v", err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, transferCompletionNonce); err != nil {
		t.Fatalf("destination rejected valid local Operator transfer receipt: %v", err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, transferCompletionNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("identical transfer-completion request replay was not rejected: %v", err)
	}
	retryNonce := store.NewID()
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, protocol.KeyID(sourceHubPublic), destinationHubPublic, retryNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("applied transfer accepted unrelated signing key: %v", err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, retryNonce); err != nil {
		t.Fatalf("fresh-nonce transfer-completion retry was not idempotent: %v", err)
	}
	if _, err = destination.AgentIdentity(ctx, evidence.NewClusterID); err != nil {
		t.Fatalf("replacement identity did not become active after receipt validation: %v", err)
	}
	if _, err = destination.AgentIdentity(ctx, pending.OldRegistrationID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("obsolete source identity authenticated at destination after apply: %v", err)
	}
	var fencing int64
	if err = destination.Pool.QueryRow(ctx, `SELECT fencing_generation FROM clusters WHERE id=$1`, sourceCluster.ID).Scan(&fencing); err != nil || fencing != 1 {
		t.Fatalf("destination fencing generation was not monotonically advanced: generation=%d err=%v", fencing, err)
	}
	retriedCluster, retriedTransfer, err := destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"migrated-cluster", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(destinationHubPublic))
	if err != nil || retriedCluster.ID != imported.ID || retriedTransfer.ID != destinationTransfer.ID || retriedTransfer.State != "Applied" {
		t.Fatalf("identical transfer retry was not idempotent: cluster=%+v transfer=%+v err=%v", retriedCluster, retriedTransfer, err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, store.NewID()); err != nil {
		t.Fatalf("identical Operator receipt retry was not idempotent: %v", err)
	}
	wrongHub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"wrong-target", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(wrongHub)); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("transfer for another destination was accepted: %v", err)
	}
}
