package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
	"kordex.local/control-plane/migrations"
)

func TestRegistrationRecoveryRequiresIndependentApprovalAndCommitsFencingGeneration(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("disposable database required in CI")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := openIsolatedRecoveryDatabase(t, ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var runtimeRoleExists bool
	if err = db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='kordex_runtime')`).Scan(&runtimeRoleExists); err != nil {
		t.Fatal(err)
	}
	if !runtimeRoleExists {
		t.Fatal("restricted runtime role fixture was not provisioned before migrations")
	}
	var clusterDelete, clusterTruncate bool
	if err = db.Pool.QueryRow(ctx, `SELECT
has_table_privilege('kordex_runtime','clusters','DELETE'),
has_table_privilege('kordex_runtime','clusters','TRUNCATE')`).Scan(&clusterDelete, &clusterTruncate); err != nil || clusterDelete || clusterTruncate {
		t.Fatalf("runtime role can delete immutable registration history: DELETE=%t TRUNCATE=%t err=%v", clusterDelete, clusterTruncate, err)
	}
	var evidenceRead, evidenceInsert, evidenceConsumed, evidenceSupersede, evidenceRewrite, evidenceDelete bool
	var recoveryWrite, recoveryReceiptWrite, recoveryDelete, identityBindingWrite, identityDelete bool
	if err = db.Pool.QueryRow(ctx, `SELECT
has_table_privilege('kordex_runtime','registration_recovery_evidence','SELECT'),
has_table_privilege('kordex_runtime','registration_recovery_evidence','INSERT'),
has_column_privilege('kordex_runtime','registration_recovery_evidence','consumed_at','UPDATE'),
has_column_privilege('kordex_runtime','registration_recovery_evidence','superseded_at','UPDATE'),
has_column_privilege('kordex_runtime','registration_recovery_evidence','evidence','UPDATE'),
has_table_privilege('kordex_runtime','registration_recovery_evidence','DELETE'),
has_column_privilege('kordex_runtime','registration_recoveries','state','UPDATE'),
has_column_privilege('kordex_runtime','registration_recoveries','cancellation_receipt','UPDATE'),
has_table_privilege('kordex_runtime','registration_recoveries','DELETE'),
has_column_privilege('kordex_runtime','agent_identities','registration_id','UPDATE'),
	has_table_privilege('kordex_runtime','agent_identities','DELETE')`).Scan(&evidenceRead, &evidenceInsert, &evidenceConsumed, &evidenceSupersede, &evidenceRewrite, &evidenceDelete, &recoveryWrite, &recoveryReceiptWrite, &recoveryDelete, &identityBindingWrite, &identityDelete); err != nil || !evidenceRead || !evidenceInsert || !evidenceConsumed || !evidenceSupersede || evidenceRewrite || evidenceDelete || !recoveryWrite || !recoveryReceiptWrite || recoveryDelete || !identityBindingWrite || identityDelete {
		t.Fatalf("runtime role recovery grants are too broad or incomplete: evidence read=%t insert=%t consume=%t supersede=%t rewrite=%t delete=%t recovery update=%t receipt update=%t delete=%t identity update=%t delete=%t err=%v", evidenceRead, evidenceInsert, evidenceConsumed, evidenceSupersede, evidenceRewrite, evidenceDelete, recoveryWrite, recoveryReceiptWrite, recoveryDelete, identityBindingWrite, identityDelete, err)
	}
	verifyRuntimeRecoveryPrivileges(t, ctx, db)
	request := store.NewID()
	org, err := db.CreateOrganization(ctx, "recovery-"+store.NewID(), "test", request)
	if err != nil {
		t.Fatal(err)
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "region", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "recoverable", Provider: "self-managed"}, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetMembership(ctx, org.ID, "test", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	viewer := "recovery-viewer-" + store.NewID()
	if err = db.SetMembership(ctx, org.ID, viewer, "viewer", "test", request); err != nil {
		t.Fatal(err)
	}
	recoveryOperatorPublic, recoveryOperatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, cluster.ID, viewer, viewer, request, recoveryOperatorPublic); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("viewer registered local recovery operator key: %v", err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, cluster.ID, "test", "test", request, recoveryOperatorPublic); err != nil {
		t.Fatal(err)
	}
	// Sanitize the RC10 identity mismatch while retaining its observed identity
	// values: the original permanent/Lease identity remains a9fa and the new
	// pending registration candidate is b597.
	const permanentClusterID = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET id=$2 WHERE id=$1`, cluster.ID, permanentClusterID); err != nil {
		t.Fatal(err)
	}
	cluster.ID = permanentClusterID
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := protocol.Enrollment{ClusterID: cluster.ID, ClusterUID: "cluster-uid", Token: token.Token, PublicKey: protocol.EncodeKey(public)}
	enrollment.Proof = protocol.Proof(private, protocol.EnrollmentMessage(enrollment))
	if _, err = db.EnrollAgent(ctx, enrollment, request); err != nil {
		t.Fatal(err)
	}
	const replacementID = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	_, replacementPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operationDigest, err := protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{OldClusterID: cluster.ID, NewClusterID: replacementID, ManagedClusterID: cluster.ID, ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-1", FencingGeneration: 0, OperationDigest: operationDigest, ObservedAt: time.Now().UTC()}
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	previouslyUsedEvidence := evidence
	previouslyUsedEvidence.NewClusterID = store.NewID()
	previouslyUsedEvidence, err = protocol.SignRegistrationRecoveryNewIdentity(previouslyUsedEvidence, private)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, previouslyUsedEvidence, store.NewID()); !errors.Is(err, store.ErrConflict) || !errors.Is(err, store.ErrRecoveryCandidateConsumed) {
		t.Fatalf("recovery evidence reused a previously active agent identity key: %v", err)
	}
	wrongUID := evidence
	wrongUID.ClusterUID = "different-kubernetes-cluster-uid"
	wrongUID, err = protocol.SignRegistrationRecoveryNewIdentity(wrongUID, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, wrongUID, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("self-reported incorrect Kubernetes UID was accepted: %v", err)
	}
	wrongPermanentID := evidence
	wrongPermanentID.ManagedClusterID = "11111111-1111-4111-8111-111111111111"
	wrongPermanentID, err = protocol.SignRegistrationRecoveryNewIdentity(wrongPermanentID, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, wrongPermanentID, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("replacement could claim a different permanent cluster ID: %v", err)
	}
	if _, err = db.AgentIdentity(ctx, replacementID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("pending replacement received ordinary API identity authority: %v", err)
	}
	evidenceNonce := store.NewID()
	if err = db.RecordRegistrationRecoveryEvidence(ctx, evidence, evidenceNonce); err != nil {
		t.Fatalf("record signed replacement evidence: %v", err)
	}
	if _, err = db.CheckAgent(ctx, cluster.ID, protocol.KeyID(public), evidenceNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("recovery candidate nonce was not scoped to its permanent cluster identity: %v", err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, evidence, evidenceNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("identical recovery-evidence request replay was not rejected: %v", err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, evidence, store.NewID()); err != nil {
		t.Fatalf("fresh-nonce recovery-evidence retry was not idempotent: %v", err)
	}
	concurrentReplayNonce := store.NewID()
	var replayWG sync.WaitGroup
	replayResults := make(chan error, 2)
	for range 2 {
		replayWG.Add(1)
		go func() {
			defer replayWG.Done()
			replayResults <- db.RecordRegistrationRecoveryEvidence(ctx, evidence, concurrentReplayNonce)
		}()
	}
	replayWG.Wait()
	close(replayResults)
	acceptedReplay, rejectedReplay := 0, 0
	for replayErr := range replayResults {
		switch {
		case replayErr == nil:
			acceptedReplay++
		case errors.Is(replayErr, store.ErrUnauthorized):
			rejectedReplay++
		default:
			t.Fatalf("concurrent signed request replay failed unexpectedly: %v", replayErr)
		}
	}
	if acceptedReplay != 1 || rejectedReplay != 1 {
		t.Fatalf("concurrent replay outcomes accepted=%d rejected=%d; want one each", acceptedReplay, rejectedReplay)
	}
	var evidenceWG sync.WaitGroup
	evidenceResults := make(chan error, 2)
	for range 2 {
		evidenceWG.Add(1)
		go func() {
			defer evidenceWG.Done()
			evidenceResults <- db.RecordRegistrationRecoveryEvidence(ctx, evidence, store.NewID())
		}()
	}
	evidenceWG.Wait()
	close(evidenceResults)
	for result := range evidenceResults {
		if result != nil {
			t.Fatalf("concurrent duplicate replacement registration failed: %v", result)
		}
	}
	var evidenceCount int
	if err = db.Pool.QueryRow(ctx, `SELECT count(*) FROM registration_recovery_evidence WHERE cluster_id=$1 AND consumed_at IS NULL`, cluster.ID).Scan(&evidenceCount); err != nil {
		t.Fatal(err)
	}
	if evidenceCount != 1 {
		t.Fatalf("duplicate recovery evidence created %d live records; want one", evidenceCount)
	}
	var staleEvidenceID string
	if err = db.Pool.QueryRow(ctx, `SELECT id::text FROM registration_recovery_evidence WHERE cluster_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL`, cluster.ID).Scan(&staleEvidenceID); err != nil {
		t.Fatal(err)
	}
	// Use an isolated second cluster to simulate the race where a candidate key
	// is recorded, then independently appears in immutable history before the
	// second-person approval. Keep this probe separate from the stale-proof
	// refresh scenario below because cancellation consumes its evidence.
	raceCluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "recovery-key-race", Provider: "self-managed"}, "test", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	raceOldPublic, raceOldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raceToken, err := db.IssueEnrollment(ctx, org.ID, raceCluster.ID, "test", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	raceEnrollment := protocol.Enrollment{ClusterID: raceCluster.ID, ClusterUID: "recovery-key-race-uid", Token: raceToken.Token, PublicKey: protocol.EncodeKey(raceOldPublic)}
	raceEnrollment.Proof = protocol.Proof(raceOldPrivate, protocol.EnrollmentMessage(raceEnrollment))
	if _, err = db.EnrollAgent(ctx, raceEnrollment, store.NewID()); err != nil {
		t.Fatal(err)
	}
	_, raceCandidatePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raceEvidence := protocol.RegistrationRecoveryEvidence{OldClusterID: raceCluster.ID, NewClusterID: store.NewID(), ManagedClusterID: raceCluster.ID, ClusterUID: "recovery-key-race-uid", LeaseResourceVersion: "resource-version-1", FencingGeneration: 0, OperationDigest: operationDigest, ObservedAt: time.Now().UTC()}
	raceEvidence, err = protocol.SignRegistrationRecoveryNewIdentity(raceEvidence, raceCandidatePrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, raceEvidence, store.NewID()); err != nil {
		t.Fatalf("record recovery-key race evidence: %v", err)
	}
	raceCandidatePublic, err := protocol.DecodeKey(raceEvidence.NewIdentityPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `INSERT INTO agent_identity_key_history
(key_id,cluster_id,registration_id,public_key,state,revoked_at,revocation_reason)
VALUES($1,$2,$3,$4,'Revoked',now(),'recovery approval race fixture')`, raceEvidence.NewIdentityKeyID, raceCluster.ID, raceEvidence.NewClusterID, []byte(raceCandidatePublic)); err != nil {
		t.Fatal(err)
	}
	raceRecovery, err := db.InitiateRegistrationRecovery(ctx, org.ID, raceCluster.ID, "oidc:reused-key-initiator", protocol.RecoveryModeIndependent, store.NewID())
	if err != nil {
		t.Fatalf("could not prepare reused-key approval regression: %v", err)
	}
	retriedRecovery, err := db.InitiateRegistrationRecovery(ctx, org.ID, raceCluster.ID, "oidc:reused-key-initiator", protocol.RecoveryModeIndependent, store.NewID())
	if err != nil || retriedRecovery.ID != raceRecovery.ID || !retriedRecovery.Resumed {
		t.Fatalf("retry did not resume the existing recovery: first=%+v retry=%+v err=%v", raceRecovery, retriedRecovery, err)
	}
	activeReview, found, err := db.GetActiveRegistrationRecovery(ctx, org.ID, raceCluster.ID)
	if err != nil || !found || activeReview.Recovery.ID != raceRecovery.ID {
		t.Fatalf("active recovery lookup failed: review=%+v found=%t err=%v", activeReview, found, err)
	}
	if _, _, err = db.ApproveRegistrationRecovery(ctx, org.ID, raceCluster.ID, raceRecovery.ID, "oidc:reused-key-approver", store.NewID(), private); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("approval issued authorization for a key added to used-key history: %v", err)
	}
	var raceState string
	if err = db.Pool.QueryRow(ctx, `SELECT state FROM registration_recoveries WHERE id=$1`, raceRecovery.ID).Scan(&raceState); err != nil || raceState != "PendingApproval" {
		t.Fatalf("reused-key approval changed recovery state: state=%s err=%v", raceState, err)
	}
	// Reproduce the RC13 failure: the first immutable proof ages beyond the
	// five-minute authorization window, and a retry with the same Lease and
	// operation snapshot must replace it without rewriting signed evidence.
	recoveryNow := evidence.ObservedAt.Add(6 * time.Minute)
	db.Clock = func() time.Time { return recoveryNow }
	if _, err = db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, "oidc:stale-evidence-probe", protocol.RecoveryModeIndependent, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expired registration evidence was not rejected before refresh: %v", err)
	}
	_, replacementPrivate, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evidence.ObservedAt = recoveryNow
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	var replacementWasUsed, recoveryStillInFlight bool
	if err = db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_identity_key_history WHERE key_id=$1)`, evidence.NewIdentityKeyID).Scan(&replacementWasUsed); err != nil {
		t.Fatal(err)
	}
	if err = db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registration_recoveries WHERE cluster_id=$1 AND state IN ('PendingApproval','Authorized'))`, cluster.ID).Scan(&recoveryStillInFlight); err != nil {
		t.Fatal(err)
	}
	if replacementWasUsed || recoveryStillInFlight {
		t.Fatalf("fresh evidence retry preconditions invalid: replacementKeyUsed=%t recoveryInFlight=%t", replacementWasUsed, recoveryStillInFlight)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, evidence, store.NewID()); err != nil {
		t.Fatalf("fresh signed evidence for unchanged recovery snapshot was rejected: %v", err)
	}
	var staleWasSuperseded bool
	if err = db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registration_recovery_evidence WHERE id=$1 AND superseded_at IS NOT NULL)`, staleEvidenceID).Scan(&staleWasSuperseded); err != nil || !staleWasSuperseded {
		t.Fatalf("stale signed evidence was not marked superseded: superseded=%t err=%v", staleWasSuperseded, err)
	}
	var evidenceTotal, activeEvidence, supersededEvidence int
	if err = db.Pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE superseded_at IS NULL AND consumed_at IS NULL),count(*) FILTER (WHERE superseded_at IS NOT NULL) FROM registration_recovery_evidence WHERE cluster_id=$1`, cluster.ID).Scan(&evidenceTotal, &activeEvidence, &supersededEvidence); err != nil || evidenceTotal != 2 || activeEvidence != 1 || supersededEvidence != 1 {
		t.Fatalf("fresh evidence did not supersede the stale immutable proof: total=%d active=%d superseded=%d err=%v", evidenceTotal, activeEvidence, supersededEvidence, err)
	}
	var storedSupersededAt time.Time
	if err = db.Pool.QueryRow(ctx, `SELECT superseded_at FROM registration_recovery_evidence WHERE id=$1`, staleEvidenceID).Scan(&storedSupersededAt); err != nil || storedSupersededAt.IsZero() {
		t.Fatalf("stale proof lifecycle marker was not persisted: superseded_at=%v err=%v", storedSupersededAt, err)
	}
	// Refresh again before the five-minute boundary with the same Lease and
	// operation snapshot. The immutable prior row must be superseded rather than
	// silently winning the partial unique index and leaving stale evidence active.
	var priorFreshEvidenceID string
	if err = db.Pool.QueryRow(ctx, `SELECT id::text FROM registration_recovery_evidence WHERE cluster_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL`, cluster.ID).Scan(&priorFreshEvidenceID); err != nil {
		t.Fatal(err)
	}
	boundaryObservedAt := recoveryNow.Add(4 * time.Minute).Truncate(time.Microsecond)
	evidence.ObservedAt = boundaryObservedAt
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	db.Clock = func() time.Time { return boundaryObservedAt }
	if err = db.RecordRegistrationRecoveryEvidence(ctx, evidence, store.NewID()); err != nil {
		t.Fatalf("fresh evidence before the previous snapshot expires was rejected: %v", err)
	}
	var priorFreshWasSuperseded bool
	if err = db.Pool.QueryRow(ctx, `SELECT superseded_at IS NOT NULL FROM registration_recovery_evidence WHERE id=$1`, priorFreshEvidenceID).Scan(&priorFreshWasSuperseded); err != nil || !priorFreshWasSuperseded {
		t.Fatalf("newer evidence did not supersede the still-fresh immutable proof: superseded=%t err=%v", priorFreshWasSuperseded, err)
	}
	var latestObservedAt time.Time
	if err = db.Pool.QueryRow(ctx, `SELECT observed_at FROM registration_recovery_evidence WHERE cluster_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL ORDER BY observed_at DESC,received_at DESC LIMIT 1`, cluster.ID).Scan(&latestObservedAt); err != nil || !latestObservedAt.Equal(boundaryObservedAt) {
		t.Fatalf("fresh recovery evidence was not retained as current: observed_at=%s want=%s err=%v", latestObservedAt, boundaryObservedAt, err)
	}
	recoveryNow = boundaryObservedAt
	if err = db.Pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE superseded_at IS NULL AND consumed_at IS NULL),count(*) FILTER (WHERE superseded_at IS NOT NULL) FROM registration_recovery_evidence WHERE cluster_id=$1`, cluster.ID).Scan(&evidenceTotal, &activeEvidence, &supersededEvidence); err != nil || evidenceTotal != 3 || activeEvidence != 1 || supersededEvidence != 2 {
		t.Fatalf("newer immutable evidence did not supersede the prior proof: total=%d active=%d superseded=%d err=%v", evidenceTotal, activeEvidence, supersededEvidence, err)
	}
	initiators := []string{"oidc:first", "oidc:second"}
	var wg sync.WaitGroup
	type initiateResult struct {
		recovery store.RegistrationRecovery
		err      error
	}
	results := make(chan initiateResult, len(initiators))
	for _, actor := range initiators {
		wg.Add(1)
		go func(actor string) {
			defer wg.Done()
			recovery, initiateErr := db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, actor, protocol.RecoveryModeIndependent, store.NewID())
			results <- initiateResult{recovery: recovery, err: initiateErr}
		}(actor)
	}
	wg.Wait()
	close(results)
	var initiatedBy string
	successes := 0
	var concurrentRecoveryID string
	for result := range results {
		if result.err == nil {
			successes++
			if concurrentRecoveryID != "" && concurrentRecoveryID != result.recovery.ID {
				t.Fatalf("concurrent retry created a second recovery: %s != %s", concurrentRecoveryID, result.recovery.ID)
			}
			concurrentRecoveryID = result.recovery.ID
		} else {
			t.Fatalf("concurrent recovery initiation error = %v", result.err)
		}
	}
	if successes != len(initiators) {
		t.Fatalf("simultaneous recovery retries succeeded %d times; want all %d to resume", successes, len(initiators))
	}
	var recoveryID string
	var initiator string
	if err = db.Pool.QueryRow(ctx, `SELECT id::text,initiated_by FROM registration_recoveries WHERE cluster_id=$1 AND state='PendingApproval'`, cluster.ID).Scan(&recoveryID, &initiator); err != nil {
		t.Fatal(err)
	}
	initiatedBy = initiator
	if _, _, err = db.ApproveRegistrationRecovery(ctx, org.ID, cluster.ID, recoveryID, initiatedBy, store.NewID(), private); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("same-person approval error = %v, want conflict", err)
	}
	hubPublic, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type approvalResult struct {
		actor  string
		signed protocol.SignedRegistrationRecoveryAuthorization
		err    error
	}
	approvals := make(chan approvalResult, 2)
	for _, approver := range []string{"oidc:independent-approver-a", "oidc:independent-approver-b"} {
		wg.Add(1)
		go func(approver string) {
			defer wg.Done()
			signed, _, approvalErr := db.ApproveRegistrationRecovery(ctx, org.ID, cluster.ID, recoveryID, approver, store.NewID(), hubPrivate)
			approvals <- approvalResult{actor: approver, signed: signed, err: approvalErr}
		}(approver)
	}
	wg.Wait()
	close(approvals)
	var signed protocol.SignedRegistrationRecoveryAuthorization
	var winningApprover string
	approvalWinners := 0
	for result := range approvals {
		if result.err == nil {
			approvalWinners++
			signed, winningApprover = result.signed, result.actor
		} else if !errors.Is(result.err, store.ErrConflict) {
			t.Fatalf("concurrent independent approval error = %v", result.err)
		}
	}
	if approvalWinners != 1 {
		t.Fatalf("simultaneous independent approvals succeeded %d times; want one", approvalWinners)
	}
	verified, err := protocol.VerifyRegistrationRecovery(signed, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic}, recoveryNow)
	if err != nil || verified.Initiator != initiator || verified.Approver != winningApprover || verified.NewFencingGeneration != 1 {
		t.Fatalf("signed recovery authorization invalid: authorization=%+v err=%v", verified, err)
	}
	retriedApproval, retriedRecord, retryErr := db.ApproveRegistrationRecovery(ctx, org.ID, cluster.ID, recoveryID, winningApprover, store.NewID(), hubPrivate)
	if retryErr != nil || retriedApproval != signed || retriedRecord.State != "Authorized" {
		t.Fatalf("lost approval response was not idempotent: authorization=%+v record=%+v err=%v", retriedApproval, retriedRecord, retryErr)
	}
	recoveryAuthorizationNonce := store.NewID()
	recoveryBundle, err := db.RegistrationRecoveryAuthorization(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, recoveryAuthorizationNonce)
	if err != nil || recoveryBundle.Authorization != signed || recoveryBundle.Evidence.NewIdentityKeyID != evidence.NewIdentityKeyID {
		t.Fatalf("authorized candidate could not retrieve its signed recovery authorization: bundle=%+v err=%v", recoveryBundle, err)
	}
	if _, err = db.RegistrationRecoveryAuthorization(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, recoveryAuthorizationNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("identical signed recovery-authorization GET replay was accepted: %v", err)
	}
	freshAuthorizationRetry, err := db.RegistrationRecoveryAuthorization(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, store.NewID())
	if err != nil || freshAuthorizationRetry.Authorization != signed || freshAuthorizationRetry.Evidence.NewIdentityKeyID != evidence.NewIdentityKeyID {
		t.Fatalf("fresh-nonce authorization retry was not safely idempotent: bundle=%+v err=%v", freshAuthorizationRetry, err)
	}
	completion := protocol.RegistrationRecoveryCompletion{RecoveryID: recoveryID, NewClusterID: replacementID, ManagedClusterID: cluster.ID, NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-2", FencingGeneration: 1}
	if err = db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("completion without local operator transfer receipt was accepted: %v", err)
	}
	transfer := protocol.RegistrationRecoveryTransferReceipt{RecoveryID: recoveryID, OrganizationID: org.ID, ManagedClusterID: cluster.ID,
		OldRegistrationID: evidence.OldClusterID, NewRegistrationID: evidence.NewClusterID, NewIdentityKeyID: evidence.NewIdentityKeyID,
		ClusterUID: evidence.ClusterUID, ExpectedLeaseResourceVersion: evidence.LeaseResourceVersion, LeaseResourceVersion: completion.LeaseResourceVersion,
		ExpectedFencingGeneration: evidence.FencingGeneration, FencingGeneration: completion.FencingGeneration, OperationDigest: evidence.OperationDigest,
		TransferredAt: recoveryNow}
	forged, err := protocol.SignRegistrationRecoveryTransfer(transfer, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	completion.TransferReceipt = forged
	if err = db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("replacement agent self-attested Lease transfer: %v", err)
	}
	completion.TransferReceipt, err = protocol.SignRegistrationRecoveryTransfer(transfer, recoveryOperatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.CompleteRegistrationRecovery(ctx, completion, store.NewID(), store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("unapplied recovery accepted a different authenticated identity key: %v", err)
	}
	completeResults := make(chan error, 8)
	completionStart := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-completionStart
			completeResults <- db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, store.NewID())
		}()
	}
	cancelRace := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-completionStart
		cancelRace <- db.CancelRegistrationRecovery(ctx, org.ID, cluster.ID, recoveryID, initiator, store.NewID(), nil)
	}()
	close(completionStart)
	wg.Wait()
	close(completeResults)
	for completeErr := range completeResults {
		if completeErr != nil {
			t.Fatalf("concurrent or repeated completion was not idempotent: %v", completeErr)
		}
	}
	concurrentCompletionNonce := store.NewID()
	concurrentCompletionResults := make(chan error, 2)
	var concurrentCompletionWG sync.WaitGroup
	for range 2 {
		concurrentCompletionWG.Add(1)
		go func() {
			defer concurrentCompletionWG.Done()
			concurrentCompletionResults <- db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, concurrentCompletionNonce)
		}()
	}
	concurrentCompletionWG.Wait()
	close(concurrentCompletionResults)
	acceptedCompletion, rejectedCompletion := 0, 0
	for completionErr := range concurrentCompletionResults {
		switch {
		case completionErr == nil:
			acceptedCompletion++
		case errors.Is(completionErr, store.ErrUnauthorized):
			rejectedCompletion++
		default:
			t.Fatalf("concurrent completion replay failed unexpectedly: %v", completionErr)
		}
	}
	if acceptedCompletion != 1 || rejectedCompletion != 1 {
		t.Fatalf("concurrent completion replay outcomes accepted=%d rejected=%d; want one each", acceptedCompletion, rejectedCompletion)
	}
	completionNonce := store.NewID()
	if err = db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, completionNonce); err != nil {
		t.Fatalf("fresh-nonce completion retry was not idempotent: %v", err)
	}
	if err = db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, completionNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("identical completion request replay was not rejected: %v", err)
	}
	if cancelErr := <-cancelRace; !errors.Is(cancelErr, store.ErrConflict) {
		t.Fatalf("cancellation raced an authorized transfer and did not fail closed: %v", cancelErr)
	}
	if _, err = db.AgentIdentity(ctx, cluster.ID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("old registration retained API authority: %v", err)
	}
	active, err := db.AgentIdentity(ctx, replacementID)
	if err != nil || active.ClusterID != cluster.ID || active.RegistrationID != replacementID || active.KeyID != evidence.NewIdentityKeyID {
		t.Fatalf("replacement registration did not retain the permanent cluster identity: identity=%+v err=%v", active, err)
	}
	var generation int64
	var state string
	if err = db.Pool.QueryRow(ctx, `SELECT c.fencing_generation,r.state FROM clusters c JOIN registration_recoveries r ON r.cluster_id=c.id WHERE c.id=$1 AND r.id=$2`, cluster.ID, recoveryID).Scan(&generation, &state); err != nil {
		t.Fatal(err)
	}
	if generation != 1 || state != "Applied" {
		t.Fatalf("recovery completion left generation=%d state=%q", generation, state)
	}
	var recordedKeyID, recordedDigest string
	var recordedGeneration int64
	var recordedAt time.Time
	if err = db.Pool.QueryRow(ctx, `SELECT operator_key_id,operator_key_generation,receipt_sha256,recorded_at
FROM cluster_recovery_receipt_records WHERE recovery_id=$1`, recoveryID).Scan(&recordedKeyID, &recordedGeneration, &recordedDigest, &recordedAt); err != nil {
		t.Fatalf("successful recovery did not atomically record its trusted transfer receipt: %v", err)
	}
	if recordedKeyID != protocol.KeyID(recoveryOperatorPublic) || recordedGeneration != 1 || recordedDigest == "" || recordedAt.IsZero() {
		t.Fatalf("trusted receipt record has unexpected identity: key=%q generation=%d digest=%q recordedAt=%s", recordedKeyID, recordedGeneration, recordedDigest, recordedAt)
	}
	// The runtime-facing receipt table must not accept a record for an
	// Authorized recovery. Exercise the database guard independently of the
	// application store path.
	var appliedEvidenceID string
	if err = db.Pool.QueryRow(ctx, `SELECT evidence_id::text FROM registration_recoveries WHERE id=$1`, recoveryID).Scan(&appliedEvidenceID); err != nil {
		t.Fatal(err)
	}
	unappliedRecoveryID := store.NewID()
	guardTx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = guardTx.Exec(ctx, `INSERT INTO registration_recoveries (id,organization_id,cluster_id,evidence_id,mode,initiated_by,state,authorization_json)
VALUES ($1,$2,$3,$4,'independent-evidence','test:guard','Authorized','{}'::jsonb)`, unappliedRecoveryID, org.ID, cluster.ID, appliedEvidenceID); err != nil {
		_ = guardTx.Rollback(ctx)
		t.Fatal(err)
	}
	guardReceipt, err := json.Marshal(map[string]any{"receipt": map[string]any{
		"recoveryId": unappliedRecoveryID, "organizationId": org.ID, "managedClusterId": cluster.ID,
		"keyId": protocol.KeyID(recoveryOperatorPublic),
	}})
	if err != nil {
		_ = guardTx.Rollback(ctx)
		t.Fatal(err)
	}
	_, guardErr := guardTx.Exec(ctx, `INSERT INTO cluster_recovery_receipt_records
(recovery_id,organization_id,cluster_id,operator_key_id,operator_key_generation,receipt_sha256,receipt_json)
VALUES ($1,$2,$3,$4,1,$5,$6::jsonb)`, unappliedRecoveryID, org.ID, cluster.ID, protocol.KeyID(recoveryOperatorPublic), strings.Repeat("0", 64), guardReceipt)
	if guardErr == nil {
		_ = guardTx.Rollback(ctx)
		t.Fatal("database accepted a trusted receipt record for an Authorized, unapplied recovery")
	}
	_ = guardTx.Rollback(ctx)
	if err = db.SetMembership(ctx, org.ID, "recovery-key-approver", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	rotatedPublic, rotatedPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rotationRequest := store.NewID()
	rotationPoP := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(recoveryOperatorPublic), rotationRequest, 2, rotatedPublic, rotatedPrivate)
	rotation, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "test", "oidc:test", rotationRequest, rotatedPublic, rotationPoP, "rotate after successful recovery")
	if err != nil {
		t.Fatalf("initiate post-recovery operator-key rotation: %v", err)
	}
	if _, err = db.ApproveRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rotation.ID, "recovery-key-approver", "oidc:recovery-key-approver", store.NewID()); err != nil {
		t.Fatalf("approve post-recovery operator-key rotation: %v", err)
	}
	verifiedHistoricalKey, err := db.VerifyHistoricalRecoveryTransferReceipt(ctx, org.ID, cluster.ID, completion.TransferReceipt)
	if err != nil || verifiedHistoricalKey.Generation != 1 || verifiedHistoricalKey.State != "Revoked" {
		t.Fatalf("receipt from actual completed recovery did not verify after key rotation: key=%+v err=%v", verifiedHistoricalKey, err)
	}
	// Agent key rotation is independent of the already-applied Operator
	// recovery. An authenticated retry with the active rotated identity must
	// remain idempotent while retaining the original signed transfer receipt.
	rotatedAgentPublic, rotatedAgentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentRotation := protocol.Rotation{PublicKey: protocol.EncodeKey(rotatedAgentPublic)}
	agentRotation.Proof = protocol.Proof(rotatedAgentPrivate, protocol.RotationMessage(replacementID, evidence.NewIdentityKeyID, agentRotation.PublicKey))
	if _, err = db.RotateAgent(ctx, cluster.ID, replacementID, evidence.NewIdentityKeyID, store.NewID(), agentRotation, store.NewID()); err != nil {
		t.Fatalf("rotate Agent identity after applied recovery: %v", err)
	}
	if err = db.CompleteRegistrationRecovery(ctx, completion, protocol.KeyID(rotatedAgentPublic), store.NewID()); err != nil {
		t.Fatalf("idempotent completed recovery retry using active rotated Agent key failed: %v", err)
	}
	if err = db.CompleteRegistrationRecovery(ctx, completion, evidence.NewIdentityKeyID, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("revoked pre-rotation Agent key remained authorized for completion retry: %v", err)
	}
	var trustedReceiptCount int
	if err = db.Pool.QueryRow(ctx, `SELECT count(*) FROM cluster_recovery_receipt_records WHERE recovery_id=$1`, recoveryID).Scan(&trustedReceiptCount); err != nil || trustedReceiptCount != 1 {
		t.Fatalf("idempotent retry changed trusted receipt history: count=%d err=%v", trustedReceiptCount, err)
	}
	verifyRuntimeRecoveryStateGuards(t, ctx, db, org.ID, permanentClusterID, recoveryID, cluster.ID, staleEvidenceID)
	var recoveryAuditEvents int
	if err = db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1 AND resource_id=$2 AND action LIKE 'registration_recovery.%'`, org.ID, cluster.ID).Scan(&recoveryAuditEvents); err != nil || recoveryAuditEvents != 8 {
		t.Fatalf("recovery and operator-key decisions were not recorded exactly once in audit history: events=%d err=%v", recoveryAuditEvents, err)
	}
	var clusterCount int
	var stableUID string
	if err = db.Pool.QueryRow(ctx, `SELECT count(*),min(cluster_uid) FROM clusters WHERE id=$1`, permanentClusterID).Scan(&clusterCount, &stableUID); err != nil || clusterCount != 1 || stableUID != "cluster-uid" {
		t.Fatalf("recovery changed or duplicated the permanent cluster record: count=%d uid=%q err=%v", clusterCount, stableUID, err)
	}
	db.Clock = nil
	// Exercise a safely abandoned, already-authorized transfer. The injected
	// store clock advances beyond the signed authorization so this integration
	// test can verify the database state machine without sleeping for its TTL.
	_, cancellationPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cancellationEvidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: replacementID, NewClusterID: store.NewID(), ManagedClusterID: permanentClusterID,
		ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-generation-1",
		FencingGeneration: 1, OperationDigest: operationDigest, ObservedAt: time.Now().UTC(),
	}
	cancellationEvidence, err = protocol.SignRegistrationRecoveryNewIdentity(cancellationEvidence, cancellationPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, cancellationEvidence, store.NewID()); err != nil {
		t.Fatalf("record candidate for authorized cancellation: %v", err)
	}
	cancellationInitiator := "oidc:authorized-cancellation-initiator"
	cancellationRecovery, err := db.InitiateRegistrationRecovery(ctx, org.ID, permanentClusterID, cancellationInitiator, protocol.RecoveryModeIndependent, store.NewID())
	if err != nil {
		t.Fatalf("initiate authorized-cancellation recovery: %v", err)
	}
	cancellationAuthorization, _, err := db.ApproveRegistrationRecovery(ctx, org.ID, permanentClusterID, cancellationRecovery.ID, "oidc:authorized-cancellation-approver", store.NewID(), hubPrivate)
	if err != nil {
		t.Fatalf("approve authorized-cancellation recovery: %v", err)
	}
	var decodedAuthorization protocol.RegistrationRecoveryAuthorization
	if err = json.Unmarshal([]byte(cancellationAuthorization.Authorization), &decodedAuthorization); err != nil {
		t.Fatal(err)
	}
	observedAt := decodedAuthorization.ExpiresAt.Add(time.Second)
	db.Clock = func() time.Time { return observedAt }
	cancellationReceipt, err := protocol.SignRegistrationRecoveryCancellation(protocol.RegistrationRecoveryCancellationReceipt{
		RecoveryID: cancellationRecovery.ID, OrganizationID: org.ID, ManagedClusterID: permanentClusterID,
		OldRegistrationID: replacementID, NewRegistrationID: cancellationEvidence.NewClusterID,
		NewIdentityKeyID: cancellationEvidence.NewIdentityKeyID, ClusterUID: "cluster-uid", ObservedHolderID: replacementID,
		ExpectedLeaseResourceVersion: cancellationEvidence.LeaseResourceVersion, ObservedLeaseResourceVersion: "resource-version-still-old-holder",
		ExpectedFencingGeneration: 1, FencingGeneration: 1, OperationDigest: operationDigest, ObservedAt: observedAt,
	}, rotatedPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.CancelRegistrationRecovery(ctx, org.ID, permanentClusterID, cancellationRecovery.ID, cancellationInitiator, store.NewID(), &cancellationReceipt); err != nil {
		t.Fatalf("valid operator-proved expired recovery cancellation failed: %v", err)
	}
	if err = db.CancelRegistrationRecovery(ctx, org.ID, permanentClusterID, cancellationRecovery.ID, cancellationInitiator, store.NewID(), &cancellationReceipt); err != nil {
		t.Fatalf("lost authorized-cancellation response was not idempotent: %v", err)
	}
	db.Clock = nil
	if _, err = db.AgentIdentity(ctx, cancellationEvidence.NewClusterID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("cancelled replacement identity acquired execution authority: %v", err)
	}
	// A cancelled candidate is permanently single-use. A later request must
	// create a fresh registration identity instead of replaying the retired ID.
	replayedCancellationEvidence := cancellationEvidence
	replayedCancellationEvidence.ObservedAt = time.Now().UTC()
	replayedCancellationEvidence, err = protocol.SignRegistrationRecoveryNewIdentity(replayedCancellationEvidence, cancellationPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, replayedCancellationEvidence, store.NewID()); !errors.Is(err, store.ErrConflict) || !errors.Is(err, store.ErrRecoveryCandidateConsumed) {
		t.Fatalf("cancelled replacement registration was reusable for new recovery evidence: %v", err)
	}
	// Two distinct candidate IDs contend on the same permanent cluster. Evidence
	// may be recorded for both, but the cluster row and one-pending constraint
	// allow only one request/approval path for this fencing generation.
	type candidate struct {
		id       string
		private  ed25519.PrivateKey
		evidence protocol.RegistrationRecoveryEvidence
	}
	candidates := make([]candidate, 2)
	for i := range candidates {
		_, candidatePrivate, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		item := candidate{id: store.NewID(), private: candidatePrivate, evidence: protocol.RegistrationRecoveryEvidence{
			OldClusterID: replacementID, NewClusterID: store.NewID(), ManagedClusterID: permanentClusterID,
			ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-generation-1", FencingGeneration: 1,
			OperationDigest: operationDigest, ObservedAt: time.Now().UTC(),
		}}
		item.id = item.evidence.NewClusterID
		item.evidence, err = protocol.SignRegistrationRecoveryNewIdentity(item.evidence, candidatePrivate)
		if err != nil {
			t.Fatal(err)
		}
		candidates[i] = item
	}
	evidenceResults = make(chan error, len(candidates))
	for _, item := range candidates {
		wg.Add(1)
		go func(item candidate) {
			defer wg.Done()
			evidenceResults <- db.RecordRegistrationRecoveryEvidence(ctx, item.evidence, store.NewID())
		}(item)
	}
	wg.Wait()
	close(evidenceResults)
	for result := range evidenceResults {
		if result != nil {
			t.Fatalf("simultaneous competing candidate evidence failed: %v", result)
		}
	}
	initiators = []string{"oidc:recovery-operator-a", "oidc:recovery-operator-b"}
	results = make(chan initiateResult, len(initiators))
	for _, actor := range initiators {
		wg.Add(1)
		go func(actor string) {
			defer wg.Done()
			recovery, initiateErr := db.InitiateRegistrationRecovery(ctx, org.ID, permanentClusterID, actor, protocol.RecoveryModeIndependent, store.NewID())
			results <- initiateResult{recovery: recovery, err: initiateErr}
		}(actor)
	}
	wg.Wait()
	close(results)
	initiationWinners := 0
	var competingRecovery string
	for result := range results {
		if result.err == nil {
			initiationWinners++
			if competingRecovery != "" && competingRecovery != result.recovery.ID {
				t.Fatalf("competing retry created a second recovery: %s != %s", competingRecovery, result.recovery.ID)
			}
			competingRecovery = result.recovery.ID
		} else {
			t.Fatalf("competing registration recovery initiation failed unexpectedly: %v", result.err)
		}
	}
	if initiationWinners != len(initiators) {
		t.Fatalf("competing candidate recovery retries returned %d results; want %d existing request references", initiationWinners, len(initiators))
	}
	var competingRecoveryID, competingInitiator, competingCandidate string
	if err = db.Pool.QueryRow(ctx, `SELECT r.id::text,r.initiated_by,e.new_registration_id::text FROM registration_recoveries r JOIN registration_recovery_evidence e ON e.id=r.evidence_id WHERE r.cluster_id=$1 AND r.state='PendingApproval'`, permanentClusterID).Scan(&competingRecoveryID, &competingInitiator, &competingCandidate); err != nil {
		t.Fatal(err)
	}
	type decisionResult struct{ err error }
	decisions := make(chan decisionResult, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		decisions <- decisionResult{err: db.CancelRegistrationRecovery(ctx, org.ID, permanentClusterID, competingRecoveryID, competingInitiator, store.NewID(), nil)}
	}()
	go func() {
		defer wg.Done()
		_, _, approveErr := db.ApproveRegistrationRecovery(ctx, org.ID, permanentClusterID, competingRecoveryID, "oidc:recovery-independent-approver", store.NewID(), hubPrivate)
		decisions <- decisionResult{err: approveErr}
	}()
	wg.Wait()
	close(decisions)
	decisionWinners := 0
	for result := range decisions {
		if result.err == nil {
			decisionWinners++
		} else if !errors.Is(result.err, store.ErrConflict) {
			t.Fatalf("cancellation/approval race failed unexpectedly: %v", result.err)
		}
	}
	if decisionWinners != 1 {
		t.Fatalf("cancellation and approval both won or both lost: winners=%d", decisionWinners)
	}
	if _, err = db.AgentIdentity(ctx, candidates[0].evidence.NewClusterID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("competing candidate gained execution identity: %v", err)
	}
	if _, err = db.AgentIdentity(ctx, candidates[1].evidence.NewClusterID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("competing candidate gained execution identity: %v", err)
	}
	if err = db.RevokeAgent(ctx, org.ID, cluster.ID, "test", request); err != nil {
		t.Fatal(err)
	}
	retiredToken, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	retiredEnrollment := protocol.Enrollment{ClusterID: cluster.ID, ClusterUID: "cluster-uid", Token: retiredToken.Token, PublicKey: protocol.EncodeKey(public)}
	retiredEnrollment.Proof = protocol.Proof(private, protocol.EnrollmentMessage(retiredEnrollment))
	if _, err = db.EnrollAgent(ctx, retiredEnrollment, request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("ordinary enrollment reactivated the retired pre-recovery registration: %v", err)
	}
	var retiredTokenConsumed bool
	if err = db.Pool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM enrollment_tokens WHERE token_hash=$1`, protocol.TokenHash(retiredToken.Token)).Scan(&retiredTokenConsumed); err != nil || retiredTokenConsumed {
		t.Fatalf("failed retired-identity enrollment consumed its token: consumed=%t err=%v", retiredTokenConsumed, err)
	}
	stale := protocol.RegistrationRecoveryEvidence{OldClusterID: replacementID, NewClusterID: store.NewID(), ManagedClusterID: permanentClusterID, ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-3", FencingGeneration: 0, OperationDigest: operationDigest, ObservedAt: time.Now().UTC()}
	stale, err = protocol.SignRegistrationRecoveryNewIdentity(stale, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, stale, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale fencing generation was accepted after replacement: %v", err)
	}
}

func verifyRuntimeRecoveryPrivileges(t *testing.T, ctx context.Context, db *store.Store) {
	t.Helper()
	checks := []struct {
		name string
		sql  string
		want bool
	}{
		{name: "evidence consumption marker remains writable", sql: `UPDATE registration_recovery_evidence SET consumed_at=now() WHERE false`, want: true},
		{name: "evidence supersession marker remains writable", sql: `UPDATE registration_recovery_evidence SET superseded_at=now() WHERE false`, want: true},
		{name: "operator cancellation receipt remains writable", sql: `UPDATE registration_recoveries SET cancellation_receipt='{}'::jsonb WHERE false`, want: true},
		{name: "evidence payload rewrite denied", sql: `UPDATE registration_recovery_evidence SET evidence='{}'::jsonb WHERE false`},
		{name: "evidence deletion denied", sql: `DELETE FROM registration_recovery_evidence WHERE false`},
		{name: "cluster registration history deletion denied", sql: `DELETE FROM clusters WHERE false`},
		{name: "recovery requester rewrite denied", sql: `UPDATE registration_recoveries SET initiated_by='attacker' WHERE false`},
		{name: "identity permanent-cluster rewrite denied", sql: `UPDATE agent_identities SET cluster_id=cluster_id WHERE false`},
		{name: "identity deletion denied", sql: `DELETE FROM agent_identities WHERE false`},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			tx, err := db.Pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, `SET LOCAL ROLE kordex_runtime`); err != nil {
				t.Fatalf("assume restricted runtime role: %v", err)
			}
			_, err = tx.Exec(ctx, check.sql)
			if check.want && err != nil {
				t.Fatalf("expected allowed runtime statement: %v", err)
			}
			if !check.want && err == nil {
				t.Fatal("restricted runtime role unexpectedly executed statement")
			}
		})
	}
}

func verifyRuntimeRecoveryStateGuards(t *testing.T, ctx context.Context, db *store.Store, org, cluster, recovery, retiredRegistration, staleEvidence string) {
	t.Helper()
	checks := []struct {
		name string
		sql  string
		args []any
	}{
		{name: "approved authorization rewrite", sql: `UPDATE registration_recoveries SET authorization_json='{}'::jsonb WHERE id=$1`, args: []any{recovery}},
		{name: "approver substitution", sql: `UPDATE registration_recoveries SET approved_by='attacker' WHERE id=$1`, args: []any{recovery}},
		{name: "retired registration reactivation", sql: `UPDATE agent_identities SET registration_id=$2 WHERE cluster_id=$1`, args: []any{cluster, retiredRegistration}},
		{name: "fencing generation manipulation", sql: `UPDATE clusters SET fencing_generation=fencing_generation+1 WHERE id=$1`, args: []any{cluster}},
		{name: "stale evidence cannot be reactivated", sql: `UPDATE registration_recovery_evidence SET superseded_at=NULL WHERE id=$1`, args: []any{staleEvidence}},
		{name: "audit deletion", sql: `DELETE FROM audit_events WHERE organization_id=$1`, args: []any{org}},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			tx, err := db.Pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, `SET LOCAL ROLE kordex_runtime`); err != nil {
				t.Fatalf("assume restricted runtime role: %v", err)
			}
			if _, err = tx.Exec(ctx, check.sql, check.args...); err == nil {
				t.Fatal("runtime role mutated guarded recovery or audit state")
			}
		})
	}
}

func openIsolatedRecoveryDatabase(t *testing.T, ctx context.Context, dsn string) (*store.Store, error) {
	t.Helper()
	adminConfig, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	adminConfig.Database = "postgres"
	admin, err := pgx.ConnectConfig(ctx, adminConfig)
	if err != nil {
		return nil, err
	}
	// Migration 024/025 apply the restricted grants only if this role exists.
	// Provision it in the disposable test PostgreSQL instance before applying
	// migrations so CI cannot silently skip the runtime-privilege assertions.
	if _, err = admin.Exec(ctx, `DO $role$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kordex_runtime') THEN
    EXECUTE 'CREATE ROLE kordex_runtime NOLOGIN';
  END IF;
END
$role$`); err != nil {
		_ = admin.Close(ctx)
		return nil, fmt.Errorf("provision restricted runtime test role: %w", err)
	}
	databaseName := "kordex_registration_recovery_" + strings.ReplaceAll(store.NewID(), "-", "")
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+databaseName); err != nil {
		_ = admin.Close(ctx)
		return nil, err
	}
	testURL, err := url.Parse(dsn)
	if err != nil {
		_, _ = admin.Exec(ctx, "DROP DATABASE "+databaseName)
		_ = admin.Close(ctx)
		return nil, err
	}
	testURL.Path = "/" + databaseName
	db, err := store.Open(ctx, testURL.String())
	if err != nil {
		_, _ = admin.Exec(ctx, "DROP DATABASE "+databaseName)
		_ = admin.Close(ctx)
		return nil, err
	}
	t.Cleanup(func() {
		db.Close()
		if _, dropErr := admin.Exec(context.Background(), "DROP DATABASE "+databaseName); dropErr != nil {
			t.Errorf("drop isolated recovery test database: %v", dropErr)
		}
		if closeErr := admin.Close(context.Background()); closeErr != nil {
			t.Errorf("close isolated database admin connection: %v", closeErr)
		}
	})
	return db, nil
}

func TestStalePendingRegistrationRecoveryExpiresWithoutRewritingEvidence(t *testing.T) {
	t.Run("review", func(t *testing.T) { testPendingRecoveryExpiry(t, false) })
	t.Run("agent", func(t *testing.T) { testPendingRecoveryExpiry(t, true) })
}

func testPendingRecoveryExpiry(t *testing.T, agentFirst bool) {
	t.Helper()
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("disposable database required in CI")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := openIsolatedRecoveryDatabase(t, ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	db.Clock = func() time.Time { return now }
	request := store.NewID()
	org, err := db.CreateOrganization(ctx, "expiry-"+store.NewID(), "test", request)
	if err != nil {
		t.Fatal(err)
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "region", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "expiry-test", Provider: "self-managed"}, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetMembership(ctx, org.ID, "oidc:initiator", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	recoveryOperatorPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, cluster.ID, "oidc:initiator", "oidc:initiator", request, recoveryOperatorPublic); err != nil {
		t.Fatal(err)
	}
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := protocol.Enrollment{ClusterID: cluster.ID, ClusterUID: "expiry-test-uid", Token: token.Token, PublicKey: protocol.EncodeKey(oldPublic)}
	enrollment.Proof = protocol.Proof(oldPrivate, protocol.EnrollmentMessage(enrollment))
	if _, err = db.EnrollAgent(ctx, enrollment, request); err != nil {
		t.Fatal(err)
	}
	operationDigest, err := protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	newEvidence := func(observed time.Time) (protocol.RegistrationRecoveryEvidence, ed25519.PrivateKey, error) {
		_, replacementPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			return protocol.RegistrationRecoveryEvidence{}, nil, keyErr
		}
		evidence := protocol.RegistrationRecoveryEvidence{OldClusterID: cluster.ID, NewClusterID: store.NewID(), ManagedClusterID: cluster.ID, ClusterUID: "expiry-test-uid", LeaseResourceVersion: "lease-rv-1", FencingGeneration: 0, OperationDigest: operationDigest, ObservedAt: observed}
		signed, signErr := protocol.SignRegistrationRecoveryNewIdentity(evidence, replacementPrivate)
		return signed, replacementPrivate, signErr
	}
	compromised, compromisedPrivate, err := newEvidence(now)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, compromised, store.NewID()); err != nil {
		t.Fatal(err)
	}
	retired, err := db.RetireUnboundRegistrationRecoveryCandidates(ctx, org.ID, cluster.ID, "oidc:initiator", store.NewID(), "Owner-directed suspected exposure")
	if err != nil || retired != 1 {
		t.Fatalf("authorized unbound candidate retirement failed: count=%d err=%v", retired, err)
	}
	var candidateConsumed bool
	if err = db.Pool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM registration_recovery_evidence WHERE new_registration_id=$1`, compromised.NewClusterID).Scan(&candidateConsumed); err != nil || !candidateConsumed {
		t.Fatalf("retired candidate evidence remains reusable: consumed=%t err=%v", candidateConsumed, err)
	}
	var retirementAudit int
	if err = db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1 AND resource_id=$2 AND action='registration_recovery.candidate_retired' AND metadata->>'reason'='Owner-directed suspected exposure'`, org.ID, cluster.ID).Scan(&retirementAudit); err != nil || retirementAudit != 1 {
		t.Fatalf("candidate retirement audit missing: count=%d err=%v", retirementAudit, err)
	}
	compromised.ObservedAt = now
	compromised, err = protocol.SignRegistrationRecoveryNewIdentity(compromised, compromisedPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, compromised, store.NewID()); !errors.Is(err, store.ErrRecoveryCandidateConsumed) {
		t.Fatalf("retired candidate could be replayed: %v", err)
	}
	stale, stalePrivate, err := newEvidence(now)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, stale, store.NewID()); err != nil {
		t.Fatal(err)
	}
	first, err := db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, "oidc:initiator", protocol.RecoveryModeIndependent, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	var evidenceID, evidenceBefore string
	if err = db.Pool.QueryRow(ctx, `SELECT e.id::text,e.evidence::text FROM registration_recoveries r JOIN registration_recovery_evidence e ON e.id=r.evidence_id WHERE r.id=$1`, first.ID).Scan(&evidenceID, &evidenceBefore); err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Minute)
	if agentFirst {
		refreshed := stale
		refreshed.ObservedAt = now
		refreshed, err = protocol.SignRegistrationRecoveryNewIdentity(refreshed, stalePrivate)
		if err != nil {
			t.Fatal(err)
		}
		nonce := store.NewID()
		if err = db.RecordRegistrationRecoveryEvidence(ctx, refreshed, nonce); !errors.Is(err, store.ErrRecoveryCandidateConsumed) {
			t.Fatalf("expected consumed candidate on expiry: %v", err)
		}
		if err = db.RecordRegistrationRecoveryEvidence(ctx, refreshed, nonce); !errors.Is(err, store.ErrUnauthorized) {
			t.Fatalf("expiry nonce replay was not rejected: %v", err)
		}
		var state string
		if err = db.Pool.QueryRow(ctx, "SELECT state FROM registration_recoveries WHERE id=$1", first.ID).Scan(&state); err != nil || state != "Expired" {
			t.Fatalf("agent expiry did not persist before review: state=%s err=%v", state, err)
		}
	}
	staleReview, err := db.GetRegistrationRecovery(ctx, org.ID, cluster.ID, first.ID)
	if err != nil || staleReview.Recovery.State != "Expired" {
		t.Fatalf("direct recovery review did not expire stale pending request: review=%+v err=%v", staleReview, err)
	}
	var evidenceAfter string
	var consumed bool
	if err = db.Pool.QueryRow(ctx, `SELECT e.evidence::text,e.consumed_at IS NOT NULL FROM registration_recovery_evidence e WHERE e.id=$1`, evidenceID).Scan(&evidenceAfter, &consumed); err != nil || evidenceAfter != evidenceBefore || !consumed {
		t.Fatalf("expiry rewrote evidence or left it reusable: unchanged=%t consumed=%t err=%v", evidenceAfter == evidenceBefore, consumed, err)
	}
	var expiryAudit int
	if err = db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1 AND resource_id=$2 AND action='registration_recovery.expired' AND metadata->>'recoveryId'=$3 AND metadata->>'reason'='PendingEvidenceExpired'`, org.ID, cluster.ID, first.ID).Scan(&expiryAudit); err != nil || expiryAudit != 1 {
		t.Fatalf("stale request expiry audit missing or duplicated: count=%d err=%v", expiryAudit, err)
	}
	if _, found, getErr := db.GetActiveRegistrationRecovery(ctx, org.ID, cluster.ID); getErr != nil || found {
		t.Fatalf("expired request still blocks active recovery lookup: found=%t err=%v", found, getErr)
	}
	if _, initiateErr := db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, "oidc:initiator", protocol.RecoveryModeIndependent, store.NewID()); !errors.Is(initiateErr, store.ErrRecoveryEvidenceUnavailable) {
		t.Fatalf("new request bypassed requirement for fresh evidence: %v", initiateErr)
	}
	stale.ObservedAt = now
	stale, err = protocol.SignRegistrationRecoveryNewIdentity(stale, stalePrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, stale, store.NewID()); !errors.Is(err, store.ErrRecoveryCandidateConsumed) {
		t.Fatalf("expired replacement candidate was replayed instead of retired: %v", err)
	}
	fresh, _, err := newEvidence(now)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, fresh, store.NewID()); err != nil {
		t.Fatalf("fresh replacement candidate rejected after expiry: %v", err)
	}
	second, err := db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, "oidc:initiator", protocol.RecoveryModeIndependent, store.NewID())
	if err != nil || second.ID == first.ID || second.State != "PendingApproval" {
		t.Fatalf("fresh candidate did not create an independent review: first=%+v second=%+v err=%v", first, second, err)
	}
	if _, err = db.RetireUnboundRegistrationRecoveryCandidates(ctx, org.ID, cluster.ID, "oidc:initiator", store.NewID(), "retire during review"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("candidate retirement bypassed an active approval decision: %v", err)
	}
	hubPublic, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, authorized, err := db.ApproveRegistrationRecovery(ctx, org.ID, cluster.ID, second.ID, "oidc:independent-approver", store.NewID(), hubPrivate)
	if err != nil || authorized.State != "Authorized" {
		t.Fatalf("fresh candidate approval failed: result=%+v err=%v", authorized, err)
	}
	now = now.Add(3 * time.Minute)
	active, found, err := db.GetActiveRegistrationRecovery(ctx, org.ID, cluster.ID)
	if err != nil || !found || active.Recovery.ID != second.ID || active.Recovery.State != "Authorized" {
		t.Fatalf("expired authorization was discarded before local reconciliation: active=%+v found=%t err=%v", active, found, err)
	}
	if _, verifyErr := protocol.VerifyRegistrationRecovery(signed, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic}, now); verifyErr == nil {
		t.Fatal("expired signed authorization remained valid for local Lease transfer")
	}
	var fencing int64
	if err = db.Pool.QueryRow(ctx, `SELECT fencing_generation FROM clusters WHERE id=$1`, cluster.ID).Scan(&fencing); err != nil || fencing != 0 {
		t.Fatalf("expiry or approval changed Lease fencing without local completion: generation=%d err=%v", fencing, err)
	}
}

func TestPermanentIdentityMigrationPreservesRC10ClusterAndRecoveryEvidence(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("disposable database required in CI")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := openIsolatedRecoveryDatabase(t, ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	files, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil || len(files) < 24 {
		t.Fatalf("migration files unavailable: count=%d err=%v", len(files), err)
	}
	if _, err = db.Pool.Exec(ctx, `CREATE TABLE schema_migrations (version integer PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for i, file := range files[:23] {
		data, readErr := migrations.Files.ReadFile(file)
		if readErr != nil {
			t.Fatal(readErr)
		}
		hash := sha256.Sum256(data)
		checksum := fmt.Sprintf("%x", hash)
		tx, beginErr := db.Pool.Begin(ctx)
		if beginErr != nil {
			t.Fatal(beginErr)
		}
		if _, err = tx.Exec(ctx, string(data)); err == nil {
			_, err = tx.Exec(ctx, "INSERT INTO schema_migrations(version,checksum) VALUES ($1,$2)", i+1, checksum)
		}
		if err == nil {
			err = tx.Commit(ctx)
		} else {
			_ = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatalf("apply predecessor migration %d (%s): %v", i+1, file, err)
		}
	}
	request := store.NewID()
	org, err := db.CreateOrganization(ctx, "identity-migration-"+store.NewID(), "test", request)
	if err != nil {
		t.Fatal(err)
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "region", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	// Seed this predecessor-schema fixture directly. The current Store's
	// CreateCluster query includes post-retirement columns and therefore cannot
	// be used until the corresponding migration has been applied.
	cluster := store.Cluster{ID: store.NewID(), OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "rc10-permanent-identity", Provider: "self-managed"}
	if _, err = db.Pool.Exec(ctx, `INSERT INTO clusters(id,organization_id,fleet_id,site_id,name,provider,provider_metadata)
VALUES ($1,$2,$3,$4,$5,$6,'{}'::jsonb)`, cluster.ID, org.ID, fleet.ID, site.ID, cluster.Name, cluster.Provider); err != nil {
		t.Fatal(err)
	}
	const permanentID = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	const replacementID = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET id=$2,cluster_uid='rc10-kubernetes-uid' WHERE id=$1`, cluster.ID, permanentID); err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `INSERT INTO agent_identities(cluster_id,key_id,public_key,expires_at) VALUES ($1,$2,$3,now()+interval '24 hours')`, permanentID, protocol.KeyID(public), []byte(public)); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("0", 64)
	if _, err = db.Pool.Exec(ctx, `INSERT INTO registration_recovery_evidence
(id,organization_id,cluster_id,old_registration_id,new_registration_id,cluster_uid,lease_resource_version,fencing_generation,
 node_maintenance_count,active_operation_count,pending_acknowledgement_count,active_reservation_count,operation_digest,evidence,observed_at)
VALUES ($1,$2,$3,$3,$4,'rc10-kubernetes-uid','17',0,0,0,0,0,$5,'{}'::jsonb,now())`, store.NewID(), org.ID, permanentID, replacementID, digest); err != nil {
		t.Fatal(err)
	}
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var stableID, registrationID, managedID, historyCandidate string
	var publicKeyBytes, proposedPublicKey []byte
	if err = db.Pool.QueryRow(ctx, `SELECT c.id::text,ai.registration_id::text,e.managed_cluster_id::text,e.new_registration_id::text,ai.public_key,e.new_identity_public_key
FROM clusters c JOIN agent_identities ai ON ai.cluster_id=c.id JOIN registration_recovery_evidence e ON e.cluster_id=c.id
WHERE c.id=$1`, permanentID).Scan(&stableID, &registrationID, &managedID, &historyCandidate, &publicKeyBytes, &proposedPublicKey); err != nil {
		t.Fatal(err)
	}
	if stableID != permanentID || registrationID != permanentID || managedID != permanentID || historyCandidate != replacementID || len(publicKeyBytes) != ed25519.PublicKeySize || proposedPublicKey != nil {
		t.Fatalf("predecessor migration changed or dropped identity/recovery history: permanent=%q active=%q evidenceCluster=%q candidate=%q activeKeyBytes=%d pendingKey=%v", stableID, registrationID, managedID, historyCandidate, len(publicKeyBytes), proposedPublicKey)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE registration_recovery_evidence SET new_identity_public_key=$2 WHERE new_registration_id=$1`, replacementID, make([]byte, ed25519.PublicKeySize)); err == nil {
		t.Fatal("migration accepted a partially populated replacement key identity")
	}
	var retainedUID string
	if err = db.Pool.QueryRow(ctx, "SELECT cluster_uid FROM clusters WHERE id=$1", permanentID).Scan(&retainedUID); err != nil || retainedUID != "rc10-kubernetes-uid" {
		t.Fatalf("permanent Kubernetes UID was not preserved: uid=%q err=%v", retainedUID, err)
	}
	secondCluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "duplicate-kubernetes-uid", Provider: "self-managed"}, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, "UPDATE clusters SET cluster_uid=$2 WHERE id=$1", secondCluster.ID, retainedUID); err == nil {
		t.Fatal("migration removed uniqueness protection for Kubernetes cluster UIDs")
	}
}
