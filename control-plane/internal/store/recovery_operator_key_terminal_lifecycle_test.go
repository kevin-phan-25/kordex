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

	// A legacy terminal registration may retain a pending row from before this
	// migration. It may reject that row, but its revoked key cannot be rotated.
	legacy, legacyRotation, _ := newPendingRotation("legacy-terminal-pending", false)
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE clusters DISABLE TRIGGER clusters_guard_pending_recovery_rotation_terminal_state`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET registration_abandoned_at=now(), registration_abandoned_by='oidc:admin1', registration_abandon_reason='legacy pending rotation fixture' WHERE id=$1`, legacy.ID); err != nil {
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE clusters ENABLE TRIGGER clusters_guard_pending_recovery_rotation_terminal_state`)
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `ALTER TABLE clusters ENABLE TRIGGER clusters_guard_pending_recovery_rotation_terminal_state`); err != nil {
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
	keys, err := db.ListRecoveryOperatorKeys(ctx, org.ID, legacy.ID)
	if err != nil || len(keys) != 1 || keys[0].State != "Revoked" {
		t.Fatalf("legacy terminal registration did not retain only revoked key history: keys=%+v err=%v", keys, err)
	}

	// Enrolled registrations use the separate two-person retirement workflow;
	// the same pending-rotation guard must protect both initiation and commit.
	retired, retirementRotation, retirementKeyID := newPendingRotation("retire-pending", true)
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
}
