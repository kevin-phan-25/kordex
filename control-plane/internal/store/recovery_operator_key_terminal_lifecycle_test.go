package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

func TestPendingRecoveryKeyRotationAndTerminalRegistrationLifecycle(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("disposable database required in CI")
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
	if _, err = db.Pool.Exec(ctx, `DO $role$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kordex_migrator') THEN
    CREATE ROLE kordex_migrator NOLOGIN;
  END IF;
END
$role$`); err != nil {
		t.Fatal(err)
	}
	grants, err := os.ReadFile("../../../deployments/local/postgres-runtime-grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, string(grants)); err != nil {
		t.Fatalf("apply supported PostgreSQL runtime grants: %v", err)
	}
	org, err := db.CreateOrganization(ctx, "rotation-terminal-"+store.NewID(), "admin1", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	for subject, role := range map[string]string{"admin1": "administrator", "admin2": "administrator", "approver": "approver"} {
		if err = db.SetMembership(ctx, org.ID, subject, role, "admin1", store.NewID()); err != nil {
			t.Fatal(err)
		}
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "region", "admin1", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "admin1", store.NewID())
	if err != nil {
		t.Fatal(err)
	}

	newPendingRotation := func(name string, enroll bool) (store.Cluster, store.RecoveryOperatorKeyRotation, string) {
		t.Helper()
		cluster, createErr := db.CreateCluster(ctx, store.Cluster{
			OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: name, Provider: "self-managed",
		}, "admin1", store.NewID())
		if createErr != nil {
			t.Fatalf("create cluster: %v", createErr)
		}
		oldPub, _, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if keyErr = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", store.NewID(), oldPub); keyErr != nil {
			t.Fatalf("register initial recovery key: %v", keyErr)
		}
		if enroll {
			token, tokenErr := db.IssueEnrollment(ctx, org.ID, cluster.ID, "oidc:admin1", store.NewID())
			if tokenErr != nil {
				t.Fatal(tokenErr)
			}
			agentPub, agentPriv, agentErr := ed25519.GenerateKey(rand.Reader)
			if agentErr != nil {
				t.Fatal(agentErr)
			}
			enrollment := protocol.Enrollment{
				ClusterID: cluster.ID, ClusterUID: "k8s-" + store.NewID(),
				Token: token.Token, PublicKey: protocol.EncodeKey(agentPub),
			}
			enrollment.Proof = protocol.Proof(agentPriv, protocol.EnrollmentMessage(enrollment))
			if _, agentErr = db.EnrollAgent(ctx, enrollment, store.NewID()); agentErr != nil {
				t.Fatal(agentErr)
			}
			if agentErr = db.RevokeAgent(ctx, org.ID, cluster.ID, "oidc:admin1", store.NewID()); agentErr != nil {
				t.Fatal(agentErr)
			}
		}
		newPub, newPriv, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatalf("generate replacement key: %v", keyErr)
		}
		requestID := store.NewID()
		proof := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(oldPub), requestID, 2, newPub, newPriv)
		rotation, keyErr := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", requestID, newPub, proof, "terminal lifecycle regression")
		if keyErr != nil {
			t.Fatalf("initiate rotation: %v", keyErr)
		}
		return cluster, rotation, protocol.KeyID(oldPub)
	}

	// Abandonment must not strand a still-pending two-person rotation. The
	// database trigger also rejects a terminal-state write that bypasses Store.
	abandoned, abandonedRotation, _ := newPendingRotation("abandon-pending", false)
	if _, err = db.AbandonNeverEnrolledRegistration(ctx, org.ID, abandoned.ID, "admin1", "oidc:admin1", store.NewID(), "abandon test"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("abandonment with a pending key rotation should conflict, got %v", err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET registration_abandoned_at=now(), registration_abandoned_by='oidc:admin1', registration_abandon_reason='direct-write test' WHERE id=$1`, abandoned.ID); err == nil {
		t.Fatal("database accepted direct abandonment while a recovery-key rotation was pending")
	}
	if err = db.RejectRecoveryOperatorKeyRotation(ctx, org.ID, abandoned.ID, abandonedRotation.ID, "admin2", "oidc:admin2", store.NewID()); err != nil {
		t.Fatalf("independent rejection of pending rotation failed: %v", err)
	}
	if _, err = db.AbandonNeverEnrolledRegistration(ctx, org.ID, abandoned.ID, "admin1", "oidc:admin1", store.NewID(), "abandon test"); err != nil {
		t.Fatalf("abandonment after resolving the rotation failed: %v", err)
	}

	// Terminal lifecycle methods expire stale rotations before evaluating the
	// pending-operation guard, so an abandoned setup cannot remain stuck behind
	// an already expired two-person request.
	expired, expiredRotation, _ := newPendingRotation("abandon-expired-rotation", false)
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations DISABLE TRIGGER cluster_recovery_operator_key_rotations_guard`); err != nil {
		t.Fatal(err)
	}
	_, expireErr := db.Pool.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations SET expires_at=now()-interval '1 second' WHERE id=$1`, expiredRotation.ID)
	if _, restoreErr := db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER cluster_recovery_operator_key_rotations_guard`); restoreErr != nil {
		t.Fatalf("restore rotation guard after expiry fixture: %v", restoreErr)
	}
	if expireErr != nil {
		t.Fatalf("prepare expired rotation fixture: %v", expireErr)
	}
	if _, err = db.AbandonNeverEnrolledRegistration(ctx, org.ID, expired.ID, "admin1", "oidc:admin1", store.NewID(), "expire stale rotation"); err != nil {
		t.Fatalf("abandonment should expire a stale rotation before terminalization: %v", err)
	}
	var expiredState string
	if err = db.Pool.QueryRow(ctx, `SELECT state FROM cluster_recovery_operator_key_rotations WHERE id=$1`, expiredRotation.ID).Scan(&expiredState); err != nil || expiredState != "Expired" {
		t.Fatalf("stale rotation was not durably expired: state=%q err=%v", expiredState, err)
	}

	// A legacy terminal registration may retain a pending row from before this
	// migration. It may reject that row, but its revoked key cannot be rotated.
	legacy, legacyRotation, _ := newPendingRotation("legacy-terminal-pending", false)
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE clusters DISABLE TRIGGER clusters_guard_pending_recovery_rotation_terminal_state`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE clusters DISABLE TRIGGER clusters_terminal_registration_rotation_invariant`); err != nil {
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE clusters ENABLE TRIGGER clusters_guard_pending_recovery_rotation_terminal_state`)
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET registration_abandoned_at=now(), registration_abandoned_by='oidc:admin1', registration_abandon_reason='legacy pending rotation fixture' WHERE id=$1`, legacy.ID); err != nil {
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE clusters ENABLE TRIGGER clusters_guard_pending_recovery_rotation_terminal_state`)
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE clusters ENABLE TRIGGER clusters_terminal_registration_rotation_invariant`)
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE clusters ENABLE TRIGGER clusters_guard_pending_recovery_rotation_terminal_state`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE clusters ENABLE TRIGGER clusters_terminal_registration_rotation_invariant`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, "SET LOCAL ROLE kordex_runtime"); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations SET state='Rejected' WHERE id=$1 AND state='PendingApproval'`, legacyRotation.ID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("runtime role could not reject a legacy pending rotation after abandonment: %v", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatalf("runtime cleanup of legacy pending rotation failed at commit: %v", err)
	}

	// The historical key-rotation commit trigger must reject a legacy NULL-key
	// registration transition to Rotated even when the newer terminal-state
	// constraint trigger is disabled. This pins the original commit guard's
	// fail-closed behavior instead of relying only on the additive guard below.
	legacyNullKey, err := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "legacy-null-key-terminal", Provider: "self-managed",
	}, "admin1", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET registration_abandoned_at=now(), registration_abandoned_by='oidc:admin1', registration_abandon_reason='legacy null-key fixture' WHERE id=$1`, legacyNullKey.ID); err != nil {
		t.Fatalf("terminalize NULL-key legacy fixture: %v", err)
	}
	legacyNewPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	legacyRotationID := store.NewID()
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations DISABLE TRIGGER recovery_rotations_terminal_registration_invariant`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations DISABLE TRIGGER cluster_recovery_operator_key_rotations_lock_registration`); err != nil {
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER recovery_rotations_terminal_registration_invariant`)
		t.Fatal(err)
	}
	_, insertErr := db.Pool.Exec(ctx, `INSERT INTO cluster_recovery_operator_key_rotations (
 id,organization_id,cluster_id,old_key_id,old_generation,new_key_id,new_public_key,new_generation,
 reason,request_id,state,initiated_by,expires_at)
VALUES ($1,$2,$3,$4,1,$5,$6,2,'legacy null-key fixture',$7,'PendingApproval','oidc:admin1',now()+interval '1 hour')`,
		legacyRotationID, org.ID, legacyNullKey.ID, strings.Repeat("0", 64), protocol.KeyID(legacyNewPub), []byte(legacyNewPub), store.NewID())
	if insertErr != nil {
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER recovery_rotations_terminal_registration_invariant`)
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER cluster_recovery_operator_key_rotations_lock_registration`)
		t.Fatalf("seed legacy terminal rotation fixture: %v", insertErr)
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER recovery_rotations_terminal_registration_invariant`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER cluster_recovery_operator_key_rotations_lock_registration`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations DISABLE TRIGGER recovery_rotations_terminal_registration_invariant`); err != nil {
		t.Fatal(err)
	}
	legacyRotatedTx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = legacyRotatedTx.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations
SET state='Rotated',approved_by='oidc:admin2',approved_at=now() WHERE id=$1`, legacyRotationID); err != nil {
		_ = legacyRotatedTx.Rollback(ctx)
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER recovery_rotations_terminal_registration_invariant`)
		t.Fatalf("update legacy NULL-key rotation fixture: %v", err)
	}
	if err = legacyRotatedTx.Commit(ctx); err == nil {
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER recovery_rotations_terminal_registration_invariant`)
		t.Fatal("historical commit trigger accepted Rotated state for a terminal NULL-key registration")
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE cluster_recovery_operator_key_rotations ENABLE TRIGGER recovery_rotations_terminal_registration_invariant`); err != nil {
		t.Fatal(err)
	}

	keys, err := db.ListRecoveryOperatorKeys(ctx, org.ID, legacy.ID)
	if err != nil || len(keys) != 1 || keys[0].State != "Revoked" {
		t.Fatalf("legacy terminal registration did not retain only revoked key history: keys=%+v err=%v", keys, err)
	}

	// Enrolled registrations use the separate two-person retirement workflow;
	// the same pending-rotation guard must protect both initiation and commit.
	retired, retirementRotation, retirementKeyID := newPendingRotation("retire-pending", true)
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET registration_retired_at=now() WHERE id=$1`, retired.ID); err == nil {
		t.Fatal("database accepted direct retirement while a recovery-key rotation was pending")
	}
	var clusterUID string
	if err = db.Pool.QueryRow(ctx, `SELECT cluster_uid FROM clusters WHERE id=$1`, retired.ID).Scan(&clusterUID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.InitiateRegistrationRetirement(ctx, org.ID, retired.ID, clusterUID, retirementKeyID, "retire test", "oidc:admin1", store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retirement with a pending key rotation should conflict, got %v", err)
	}
	if err = db.RejectRecoveryOperatorKeyRotation(ctx, org.ID, retired.ID, retirementRotation.ID, "admin2", "oidc:admin2", store.NewID()); err != nil {
		t.Fatalf("reject retirement-cluster rotation: %v", err)
	}
	retirement, err := db.InitiateRegistrationRetirement(ctx, org.ID, retired.ID, clusterUID, retirementKeyID, "retire test", "oidc:admin1", store.NewID())
	if err != nil {
		t.Fatalf("retirement after resolving the rotation failed: %v", err)
	}
	if _, err = db.ApproveRegistrationRetirement(ctx, org.ID, retired.ID, retirement.ID, "oidc:admin2", store.NewID()); err != nil {
		t.Fatalf("independent retirement approval failed: %v", err)
	}

	// Approval rechecks the key-rotation guard after initiation: a new rotation
	// that starts while a retirement is awaiting its second approver blocks the
	// terminal transition until that rotation is independently resolved.
	late, initialRotation, initialKeyID := newPendingRotation("retire-approval-race", true)
	if err = db.RejectRecoveryOperatorKeyRotation(ctx, org.ID, late.ID, initialRotation.ID, "admin2", "oidc:admin2", store.NewID()); err != nil {
		t.Fatalf("resolve initial rotation before retirement-race setup: %v", err)
	}
	if err = db.Pool.QueryRow(ctx, `SELECT cluster_uid FROM clusters WHERE id=$1`, late.ID).Scan(&clusterUID); err != nil {
		t.Fatal(err)
	}
	retirement, err = db.InitiateRegistrationRetirement(ctx, org.ID, late.ID, clusterUID, initialKeyID, "rotation after initiation", "oidc:admin1", store.NewID())
	if err != nil {
		t.Fatalf("initiate retirement before late rotation: %v", err)
	}
	var currentPublic []byte
	var currentGeneration int64
	if err = db.Pool.QueryRow(ctx, `SELECT public_key,generation FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND state='Active'`, late.ID).Scan(&currentPublic, &currentGeneration); err != nil {
		t.Fatal(err)
	}
	latePub, latePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lateRequestID := store.NewID()
	lateProof := signPoPForTest(t, org.ID, late.ID, protocol.KeyID(ed25519.PublicKey(currentPublic)), lateRequestID, currentGeneration+1, latePub, latePriv)
	lateRotation, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, late.ID, "admin1", "oidc:admin1", lateRequestID, latePub, lateProof, "started after retirement request")
	if err != nil {
		t.Fatalf("initiate recovery key rotation while retirement awaits approval: %v", err)
	}
	if _, err = db.ApproveRegistrationRetirement(ctx, org.ID, late.ID, retirement.ID, "oidc:admin2", store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retirement approval should recheck a newly pending key rotation, got %v", err)
	}
	if err = db.RejectRecoveryOperatorKeyRotation(ctx, org.ID, late.ID, lateRotation.ID, "admin2", "oidc:admin2", store.NewID()); err != nil {
		t.Fatalf("resolve late key rotation before retirement approval: %v", err)
	}
	if _, err = db.ApproveRegistrationRetirement(ctx, org.ID, late.ID, retirement.ID, "oidc:admin2", store.NewID()); err != nil {
		t.Fatalf("retirement approval failed after late rotation resolution: %v", err)
	}

	// A direct SQL caller cannot insert a pending rotation after terminalization.
	terminalNoKey, err := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "terminal-no-key-insert", Provider: "self-managed",
	}, "admin1", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET registration_abandoned_at=now(), registration_abandoned_by='oidc:admin1', registration_abandon_reason='direct rotation insert test' WHERE id=$1`, terminalNoKey.ID); err != nil {
		t.Fatal(err)
	}
	insertPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	insertTx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = insertTx.Exec(ctx, `INSERT INTO cluster_recovery_operator_key_rotations (
 id,organization_id,cluster_id,old_key_id,old_generation,new_key_id,new_public_key,new_generation,
 reason,request_id,state,initiated_by,expires_at)
VALUES ($1,$2,$3,$4,1,$5,$6,2,'direct terminal insert',$7,'PendingApproval','oidc:admin1',now()+interval '1 hour')`,
		store.NewID(), org.ID, terminalNoKey.ID, strings.Repeat("1", 64), protocol.KeyID(insertPub), []byte(insertPub), store.NewID())
	if err != nil {
		_ = insertTx.Rollback(ctx)
	} else if err = insertTx.Commit(ctx); err == nil {
		t.Fatal("database accepted a pending rotation on a terminal NULL-key registration")
	}

	// Exercise the READ COMMITTED race that the deferred, row-locking invariant
	// is intended to close: a direct rotation insert races the terminal update.
	raced, err := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "terminal-rotation-race", Provider: "self-managed",
	}, "admin1", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	terminalTx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = terminalTx.Exec(ctx, `UPDATE clusters SET registration_abandoned_at=now(), registration_abandoned_by='oidc:admin1', registration_abandon_reason='concurrent direct insert test' WHERE id=$1`, raced.ID); err != nil {
		_ = terminalTx.Rollback(ctx)
		t.Fatal(err)
	}
	raceNewPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = terminalTx.Rollback(ctx)
		t.Fatal(err)
	}
	raceInsertTx, err := db.Pool.Begin(ctx)
	if err != nil {
		_ = terminalTx.Rollback(ctx)
		t.Fatal(err)
	}
	insertDone := make(chan error, 1)
	go func() {
		_, insertErr := raceInsertTx.Exec(ctx, `INSERT INTO cluster_recovery_operator_key_rotations (
 id,organization_id,cluster_id,old_key_id,old_generation,new_key_id,new_public_key,new_generation,
 reason,request_id,state,initiated_by,expires_at)
VALUES ($1,$2,$3,$4,1,$5,$6,2,'racing terminal update',$7,'PendingApproval','oidc:admin1',now()+interval '1 hour')`,
			store.NewID(), org.ID, raced.ID, strings.Repeat("2", 64), protocol.KeyID(raceNewPub), []byte(raceNewPub), store.NewID())
		if insertErr == nil {
			insertErr = raceInsertTx.Commit(ctx)
		} else {
			_ = raceInsertTx.Rollback(ctx)
		}
		insertDone <- insertErr
	}()
	if err = terminalTx.Commit(ctx); err != nil {
		t.Fatalf("terminal lifecycle transaction failed during concurrent insert: %v", err)
	}
	select {
	case err = <-insertDone:
		if err == nil {
			t.Fatal("concurrent pending rotation committed after registration became terminal")
		}
	case <-ctx.Done():
		t.Fatal("concurrent rotation commit did not resolve after terminal transaction completed")
	}
}
