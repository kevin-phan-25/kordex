package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
	if runtimeRoleExists {
		var evidenceGrant, recoveryGrant, identityGrant bool
		if err = db.Pool.QueryRow(ctx, `SELECT
has_table_privilege('kordex_runtime','registration_recovery_evidence','SELECT,INSERT,UPDATE'),
has_table_privilege('kordex_runtime','registration_recoveries','SELECT,INSERT,UPDATE'),
has_table_privilege('kordex_runtime','agent_identities','SELECT,INSERT,UPDATE')`).Scan(&evidenceGrant, &recoveryGrant, &identityGrant); err != nil || !evidenceGrant || !recoveryGrant || !identityGrant {
			t.Fatalf("runtime role grants are incomplete: evidence=%t recovery=%t identity=%t err=%v", evidenceGrant, recoveryGrant, identityGrant, err)
		}
	}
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
	wrongUID := evidence
	wrongUID.ClusterUID = "different-kubernetes-cluster-uid"
	wrongUID, err = protocol.SignRegistrationRecoveryNewIdentity(wrongUID, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, wrongUID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("self-reported incorrect Kubernetes UID was accepted: %v", err)
	}
	wrongPermanentID := evidence
	wrongPermanentID.ManagedClusterID = "11111111-1111-4111-8111-111111111111"
	wrongPermanentID, err = protocol.SignRegistrationRecoveryNewIdentity(wrongPermanentID, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, wrongPermanentID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("replacement could claim a different permanent cluster ID: %v", err)
	}
	if _, err = db.AgentIdentity(ctx, replacementID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("pending replacement received ordinary API identity authority: %v", err)
	}
	var evidenceWG sync.WaitGroup
	evidenceResults := make(chan error, 2)
	for range 2 {
		evidenceWG.Add(1)
		go func() {
			defer evidenceWG.Done()
			evidenceResults <- db.RecordRegistrationRecoveryEvidence(ctx, evidence)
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
	initiators := []string{"oidc:first", "oidc:second"}
	var wg sync.WaitGroup
	results := make(chan error, len(initiators))
	for _, actor := range initiators {
		wg.Add(1)
		go func(actor string) {
			defer wg.Done()
			_, initiateErr := db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, actor, protocol.RecoveryModeIndependent, store.NewID())
			results <- initiateErr
		}(actor)
	}
	wg.Wait()
	close(results)
	var initiatedBy string
	successes := 0
	for result := range results {
		if result == nil {
			successes++
		} else if !errors.Is(result, store.ErrConflict) {
			t.Fatalf("concurrent recovery initiation error = %v", result)
		}
	}
	if successes != 1 {
		t.Fatalf("simultaneous recovery initiations succeeded %d times; want exactly one", successes)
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
	signed, _, err := db.ApproveRegistrationRecovery(ctx, org.ID, cluster.ID, recoveryID, "oidc:independent-approver", store.NewID(), hubPrivate)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := protocol.VerifyRegistrationRecovery(signed, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic}, time.Now().UTC())
	if err != nil || verified.Initiator != initiator || verified.Approver != "oidc:independent-approver" || verified.NewFencingGeneration != 1 {
		t.Fatalf("signed recovery authorization invalid: authorization=%+v err=%v", verified, err)
	}
	completion := protocol.RegistrationRecoveryCompletion{RecoveryID: recoveryID, NewClusterID: replacementID, ManagedClusterID: cluster.ID, NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-2", FencingGeneration: 1}
	if err = db.CompleteRegistrationRecovery(ctx, completion); err != nil {
		t.Fatal(err)
	}
	if err = db.CompleteRegistrationRecovery(ctx, completion); err != nil {
		t.Fatalf("lost completion acknowledgement was not idempotent: %v", err)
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
	var recoveryAuditEvents int
	if err = db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1 AND resource_id=$2 AND action LIKE 'registration_recovery.%'`, org.ID, cluster.ID).Scan(&recoveryAuditEvents); err != nil || recoveryAuditEvents != 4 {
		t.Fatalf("recovery decisions were not recorded exactly once in audit history: events=%d err=%v", recoveryAuditEvents, err)
	}
	var clusterCount int
	var stableUID string
	if err = db.Pool.QueryRow(ctx, `SELECT count(*),min(cluster_uid) FROM clusters WHERE id=$1`, permanentClusterID).Scan(&clusterCount, &stableUID); err != nil || clusterCount != 1 || stableUID != "cluster-uid" {
		t.Fatalf("recovery changed or duplicated the permanent cluster record: count=%d uid=%q err=%v", clusterCount, stableUID, err)
	}
	stale := protocol.RegistrationRecoveryEvidence{OldClusterID: replacementID, NewClusterID: store.NewID(), ManagedClusterID: permanentClusterID, ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-3", FencingGeneration: 0, OperationDigest: operationDigest, ObservedAt: time.Now().UTC()}
	stale, err = protocol.SignRegistrationRecoveryNewIdentity(stale, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, stale); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale fencing generation was accepted after replacement: %v", err)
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
	cluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "rc10-permanent-identity", Provider: "self-managed"}, "test", request)
	if err != nil {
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
