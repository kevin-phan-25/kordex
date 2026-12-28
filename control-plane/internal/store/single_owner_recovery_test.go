package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

func TestSingleOwnerCompromisedKeyRotationAndRegistrationRecovery(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("disposable PostgreSQL database required in CI")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	db, err := openIsolatedRecoveryDatabase(t, ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	org, err := db.CreateOrganization(ctx, "single-owner-"+store.NewID(), "owner", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetMembership(ctx, org.ID, "owner", "administrator", "owner", store.NewID()); err != nil {
		t.Fatal(err)
	}
	if got, err := db.RecoveryApprovalMode(ctx, org.ID); err != nil || got != store.RecoveryApprovalTwoPerson {
		t.Fatalf("existing organization did not default to two-person recovery: mode=%q err=%v", got, err)
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "local", "owner", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "owner", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "single-owner-cluster", Provider: "self-managed"}, "owner", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	oldRecoveryPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, cluster.ID, "owner", "oidc:owner", store.NewID(), oldRecoveryPublic); err != nil {
		t.Fatal(err)
	}
	oldAgentPublic, oldAgentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentToken, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "owner", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	enrollment := protocol.Enrollment{ClusterID: cluster.ID, ClusterUID: "single-owner-kube-uid", Token: enrollmentToken.Token, PublicKey: protocol.EncodeKey(oldAgentPublic)}
	enrollment.Proof = protocol.Proof(oldAgentPrivate, protocol.EnrollmentMessage(enrollment))
	oldIdentity, err := db.EnrollAgent(ctx, enrollment, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	newAgentPublic, newAgentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replacementRegistration := store.NewID()
	operationDigest, err := protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := protocol.SignRegistrationRecoveryNewIdentity(protocol.RegistrationRecoveryEvidence{
		OldClusterID: oldIdentity.RegistrationID, NewClusterID: replacementRegistration, ManagedClusterID: cluster.ID,
		ClusterUID: enrollment.ClusterUID, LeaseResourceVersion: "lease-rv-10", FencingGeneration: 0,
		OperationDigest: operationDigest, ObservedAt: time.Now().UTC(), Operations: []protocol.RegistrationRecoveryOperation{},
	}, newAgentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, evidence, store.NewID()); err != nil {
		t.Fatalf("record independent replacement evidence: %v", err)
	}

	// The organization must make an explicit, audited policy choice. Deployments
	// enforcing Enterprise separation of duties cannot downgrade this mode.
	db.RequireTwoPersonRecovery = true
	if _, err = db.SetRecoveryApprovalMode(ctx, org.ID, "owner", "oidc:owner", store.NewID(), store.RecoveryApprovalTwoPerson, store.RecoveryApprovalSingleOwner, "test forced deployment lock"); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("deployment lock allowed single-owner recovery: %v", err)
	}
	db.RequireTwoPersonRecovery = false
	if _, err = db.SetRecoveryApprovalMode(ctx, org.ID, "owner", "oidc:owner", store.NewID(), store.RecoveryApprovalTwoPerson, store.RecoveryApprovalSingleOwner, "personal development owner recovery"); err != nil {
		t.Fatalf("explicit single-owner policy change failed: %v", err)
	}
	// The governance setting alone is not sufficient to rotate authority. A
	// separate cluster without a fresh replacement-Agent snapshot must remain
	// blocked even when the same owner has recently authenticated.
	noEvidenceCluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "single-owner-no-evidence", Provider: "self-managed"}, "owner", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	noEvidenceOldPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, noEvidenceCluster.ID, "owner", "oidc:owner", store.NewID(), noEvidenceOldPublic); err != nil {
		t.Fatal(err)
	}
	noEvidenceNewPublic, noEvidenceNewPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	noEvidenceRequest := store.NewID()
	noEvidencePoP, err := protocol.SignRecoveryOperatorKeyPoP(protocol.RecoveryOperatorKeyProofOfPossession{
		Version: protocol.Version, Domain: protocol.RecoveryOperatorKeyPoPDomain, OrganizationID: org.ID,
		ClusterID: noEvidenceCluster.ID, OldKeyID: protocol.KeyID(noEvidenceOldPublic), NewKeyID: protocol.KeyID(noEvidenceNewPublic),
		NewGeneration: 2, RequestID: noEvidenceRequest,
	}, noEvidenceNewPrivate)
	if err != nil {
		t.Fatal(err)
	}
	noEvidenceRotation, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, noEvidenceCluster.ID, "owner", "oidc:owner", noEvidenceRequest, noEvidenceNewPublic, noEvidencePoP, "negative test without independent evidence")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ApproveRecoveryOperatorKeyRotation(ctx, org.ID, noEvidenceCluster.ID, noEvidenceRotation.ID, "owner", "oidc:owner", store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("single-owner rotation proceeded without fresh independent evidence: %v", err)
	}
	if err = db.RejectRecoveryOperatorKeyRotation(ctx, org.ID, noEvidenceCluster.ID, noEvidenceRotation.ID, "owner", "oidc:owner", store.NewID()); err != nil {
		t.Fatalf("cancel negative test rotation: %v", err)
	}
	newRecoveryPublic, newRecoveryPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rotationRequest := store.NewID()
	pop, err := protocol.SignRecoveryOperatorKeyPoP(protocol.RecoveryOperatorKeyProofOfPossession{
		Version: protocol.Version, Domain: protocol.RecoveryOperatorKeyPoPDomain, OrganizationID: org.ID,
		ClusterID: cluster.ID, OldKeyID: protocol.KeyID(oldRecoveryPublic), NewKeyID: protocol.KeyID(newRecoveryPublic),
		NewGeneration: 2, RequestID: rotationRequest,
	}, newRecoveryPrivate)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "owner", "oidc:owner", rotationRequest, newRecoveryPublic, pop, "replace compromised recovery authority")
	if err != nil {
		t.Fatalf("initiate owner-authorized recovery-key rotation: %v", err)
	}
	rotated, err := db.ApproveRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rotation.ID, "owner", "oidc:owner", store.NewID())
	if err != nil || rotated.State != "Rotated" {
		t.Fatalf("single-owner rotation failed: state=%q err=%v", rotated.State, err)
	}
	keys, err := db.ListRecoveryOperatorKeys(ctx, org.ID, cluster.ID)
	if err != nil || len(keys) != 2 || keys[0].State != "Revoked" || keys[1].State != "Active" {
		t.Fatalf("old key not revoked and replacement not active: keys=%+v err=%v", keys, err)
	}

	recovery, err := db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, "oidc:owner", protocol.RecoveryModeIndependent, store.NewID())
	if err != nil {
		t.Fatalf("initiate independent-evidence registration recovery: %v", err)
	}
	if _, err = db.SetRecoveryApprovalMode(ctx, org.ID, "owner", "oidc:owner", store.NewID(), store.RecoveryApprovalSingleOwner, store.RecoveryApprovalTwoPerson, "verify pending recovery blocks policy transition"); !errors.Is(err, store.ErrRecoveryActionsPending) {
		t.Fatalf("pending recovery was not reported as a distinct policy blocker: %v", err)
	}
	managementPublic, managementPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, result, err := db.ApproveRegistrationRecovery(ctx, org.ID, cluster.ID, recovery.ID, "oidc:owner", store.NewID(), managementPrivate)
	if err != nil || result.State != "Authorized" {
		t.Fatalf("single-owner registration recovery failed: state=%q err=%v", result.State, err)
	}
	authorization, err := protocol.VerifyRegistrationRecovery(signed, map[string]ed25519.PublicKey{protocol.KeyID(managementPublic): managementPublic}, time.Now().UTC())
	if err != nil || authorization.ApprovalPolicy != string(store.RecoveryApprovalSingleOwner) || authorization.Initiator != authorization.Approver || authorization.Mode != protocol.RecoveryModeIndependent {
		t.Fatalf("signed owner recovery authorization does not bind policy and independent evidence: auth=%+v err=%v", authorization, err)
	}
	completion := protocol.RegistrationRecoveryCompletion{
		RecoveryID: recovery.ID, NewClusterID: replacementRegistration, ManagedClusterID: cluster.ID,
		NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: evidence.ClusterUID,
		LeaseResourceVersion: "lease-rv-11", FencingGeneration: 1,
	}
	transfer := protocol.RegistrationRecoveryTransferReceipt{
		Version:    protocol.Version,
		RecoveryID: recovery.ID, OrganizationID: org.ID, ManagedClusterID: cluster.ID,
		OldRegistrationID: evidence.OldClusterID, NewRegistrationID: replacementRegistration,
		NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: evidence.ClusterUID,
		ExpectedLeaseResourceVersion: evidence.LeaseResourceVersion,
		LeaseResourceVersion:         completion.LeaseResourceVersion,
		ExpectedFencingGeneration:    evidence.FencingGeneration, FencingGeneration: completion.FencingGeneration,
		OperationDigest: evidence.OperationDigest, TransferredAt: time.Now().UTC(),
	}
	completion.TransferReceipt, err = protocol.SignRegistrationRecoveryTransfer(transfer, newRecoveryPrivate)
	if err != nil {
		t.Fatal(err)
	}
	db.RequireTwoPersonRecovery = true
	if err = db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("single-owner completion bypassed the deployment two-person lock: %v", err)
	}
	db.RequireTwoPersonRecovery = false
	if err = db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, store.NewID()); err != nil {
		t.Fatalf("policy-authorized single-owner completion failed: %v", err)
	}
	staleAgentPublic, staleAgentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	staleRegistration := store.NewID()
	staleEvidence, err := protocol.SignRegistrationRecoveryNewIdentity(protocol.RegistrationRecoveryEvidence{
		OldClusterID: replacementRegistration, NewClusterID: staleRegistration, ManagedClusterID: cluster.ID,
		ClusterUID: evidence.ClusterUID, LeaseResourceVersion: completion.LeaseResourceVersion,
		FencingGeneration: completion.FencingGeneration, OperationDigest: operationDigest,
		ObservedAt: time.Now().UTC().Add(-10 * time.Minute), Operations: []protocol.RegistrationRecoveryOperation{},
	}, staleAgentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	// Seed an already-expired pending request as an immutable test fixture.
	// Updating a signed evidence row after insertion is deliberately forbidden.
	staleEvidenceJSON, err := json.Marshal(staleEvidence)
	if err != nil {
		t.Fatal(err)
	}
	staleEvidenceID, staleRequestID := store.NewID(), store.NewID()
	_, err = db.Pool.Exec(ctx, `INSERT INTO registration_recovery_evidence (
id, organization_id, cluster_id, old_registration_id, new_registration_id, managed_cluster_id,
cluster_uid, lease_resource_version, fencing_generation, node_maintenance_count,
active_operation_count, pending_acknowledgement_count, active_reservation_count,
operation_digest, evidence, observed_at, new_identity_key_id, new_identity_public_key,
new_identity_signature)
VALUES ($1,$2,$3,$4,$5,$3,$6,$7,$8,0,0,0,0,$9,$10::jsonb,$11,$12,$13,$14)`,
		staleEvidenceID, org.ID, cluster.ID, staleEvidence.OldClusterID, staleEvidence.NewClusterID,
		staleEvidence.ClusterUID, staleEvidence.LeaseResourceVersion, staleEvidence.FencingGeneration,
		staleEvidence.OperationDigest, staleEvidenceJSON, staleEvidence.ObservedAt,
		staleEvidence.NewIdentityKeyID, []byte(staleAgentPublic), staleEvidence.NewIdentitySignature)
	if err != nil {
		t.Fatalf("seed immutable stale evidence fixture: %v", err)
	}
	_, err = db.Pool.Exec(ctx, `INSERT INTO registration_recoveries
(id, organization_id, cluster_id, evidence_id, mode, initiated_by, state)
VALUES ($1,$2,$3,$4,'independent-evidence','oidc:owner','PendingApproval')`, staleRequestID, org.ID, cluster.ID, staleEvidenceID)
	if err != nil {
		t.Fatalf("seed stale pending recovery fixture: %v", err)
	}
	if _, err = db.SetRecoveryApprovalMode(ctx, org.ID, "owner", "oidc:owner", store.NewID(), store.RecoveryApprovalSingleOwner, store.RecoveryApprovalTwoPerson, "verify stale evidence does not block recovery-policy transition"); err != nil {
		t.Fatalf("stale pending evidence blocked the policy transition: %v", err)
	}
	if got, err := db.RecoveryApprovalMode(ctx, org.ID); err != nil || got != store.RecoveryApprovalTwoPerson {
		t.Fatalf("policy transition after stale evidence = %q, err=%v", got, err)
	}
	if protocol.KeyID(newAgentPublic) != evidence.NewIdentityKeyID {
		t.Fatal("test replacement identity evidence mismatch")
	}
	if protocol.KeyID(staleAgentPublic) != staleEvidence.NewIdentityKeyID {
		t.Fatal("stale test replacement identity evidence mismatch")
	}
	if !ed25519.PublicKey(newRecoveryPublic).Equal(ed25519.PublicKey(keys[1].PublicKey)) {
		t.Fatal("replacement recovery key does not match active key history")
	}
}
