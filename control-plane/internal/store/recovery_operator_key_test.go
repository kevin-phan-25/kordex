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

func signPoPForTest(t *testing.T, org, cluster, oldKeyID, reqID string, gen int64, newPub ed25519.PublicKey, newPriv ed25519.PrivateKey) string {
	t.Helper()
	sig, err := protocol.SignRecoveryOperatorKeyPoP(protocol.RecoveryOperatorKeyProofOfPossession{
		Version:        protocol.Version,
		Domain:         protocol.RecoveryOperatorKeyPoPDomain,
		OrganizationID: org,
		ClusterID:      cluster,
		OldKeyID:       oldKeyID,
		NewKeyID:       protocol.KeyID(newPub),
		NewGeneration:  gen,
		RequestID:      reqID,
	}, newPriv)
	if err != nil {
		t.Fatalf("sign PoP: %v", err)
	}
	return sig
}

func TestRecoveryOperatorKeyLifecycleRotationAndHistoricalVerification(t *testing.T) {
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

	// Verify restricted kordex_runtime privileges on key history, rotations, and receipt records.
	var selKeys, updKeys, delKeys, updKeyState, delRot, insRec, backdateRec, updRec, delRec bool
	if err = db.Pool.QueryRow(ctx, `SELECT
has_table_privilege('kordex_runtime','cluster_recovery_operator_keys','SELECT'),
has_table_privilege('kordex_runtime','cluster_recovery_operator_keys','UPDATE'),
has_table_privilege('kordex_runtime','cluster_recovery_operator_keys','DELETE'),
has_column_privilege('kordex_runtime','cluster_recovery_operator_keys','state','UPDATE'),
has_table_privilege('kordex_runtime','cluster_recovery_operator_key_rotations','DELETE'),
has_column_privilege('kordex_runtime','cluster_recovery_receipt_records','receipt_json','INSERT'),
has_column_privilege('kordex_runtime','cluster_recovery_receipt_records','recorded_at','INSERT'),
has_table_privilege('kordex_runtime','cluster_recovery_receipt_records','UPDATE'),
has_table_privilege('kordex_runtime','cluster_recovery_receipt_records','DELETE')`).Scan(
		&selKeys, &updKeys, &delKeys, &updKeyState, &delRot, &insRec, &backdateRec, &updRec, &delRec); err != nil {
		t.Fatal(err)
	}
	if !selKeys || updKeys || delKeys || !updKeyState || delRot || !insRec || backdateRec || updRec || delRec {
		t.Fatalf("runtime privileges not narrowly scoped: selKeys=%t updKeys=%t delKeys=%t updKeyState=%t delRot=%t insRec=%t backdateRec=%t updRec=%t delRec=%t",
			selKeys, updKeys, delKeys, updKeyState, delRot, insRec, backdateRec, updRec, delRec)
	}

	org, err := db.CreateOrganization(ctx, "key-rot-"+store.NewID(), "admin1", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	for subject, role := range map[string]string{
		"admin1":   "administrator",
		"admin2":   "administrator",
		"approver": "approver",
	} {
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
	cluster, err := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID,
		FleetID:        fleet.ID,
		SiteID:         site.ID,
		Name:           "rot-cluster",
		Provider:       "self-managed",
	}, "admin1", store.NewID())
	if err != nil {
		t.Fatal(err)
	}

	key1Pub, key1Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key2Pub, key2Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key3Pub, key3Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Register initial key (generation 1).
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", store.NewID(), key1Pub); err != nil {
		t.Fatalf("register initial key: %v", err)
	}
	// Runtime credentials may request the one-way revocation transition but
	// cannot choose a timestamp that changes trusted historical receipt checks.
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, "SET LOCAL ROLE kordex_runtime"); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	var runtimeRevokedAt, transactionTime time.Time
	if err = tx.QueryRow(ctx, `UPDATE cluster_recovery_operator_keys
SET state='Revoked',revoked_at='2000-01-01T00:00:00Z',revoked_by='test-runtime',revocation_reason='timestamp guard test'
WHERE cluster_id=$1 AND generation=1
RETURNING revoked_at,transaction_timestamp()`, cluster.ID).Scan(&runtimeRevokedAt, &transactionTime); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("runtime revocation timestamp guard did not execute: %v", err)
	}
	if !runtimeRevokedAt.Equal(transactionTime) {
		_ = tx.Rollback(ctx)
		t.Fatalf("runtime supplied a backdated recovery-key revocation timestamp: revoked=%s transaction=%s", runtimeRevokedAt, transactionTime)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `INSERT INTO cluster_recovery_operator_keys
(cluster_id,organization_id,generation,key_id,public_key,state,registered_by,revoked_at,revoked_by,revocation_reason)
VALUES ($1,$2,2,$3,$4,'Revoked','attacker',now(),'attacker','fabricated history')`,
		cluster.ID, org.ID, protocol.KeyID(key3Pub), []byte(key3Pub)); err == nil {
		t.Fatal("database accepted fabricated revoked recovery-key history")
	}

	// Sign a receipt-shaped record with key1; without successful recovery it is
	// intentionally not trusted historical evidence.
	preRotationTime := time.Now().UTC().Add(-2 * time.Minute)
	histReceipt, err := protocol.SignRegistrationRecoveryTransfer(protocol.RegistrationRecoveryTransferReceipt{
		Version:                      protocol.Version,
		RecoveryID:                   store.NewID(),
		OrganizationID:               org.ID,
		ManagedClusterID:             cluster.ID,
		OldRegistrationID:            store.NewID(),
		NewRegistrationID:            store.NewID(),
		NewIdentityKeyID:             protocol.KeyID(key2Pub),
		ClusterUID:                   "k8s-uid-1",
		ExpectedLeaseResourceVersion: "10",
		LeaseResourceVersion:         "11",
		ExpectedFencingGeneration:    1,
		FencingGeneration:            2,
		OperationDigest:              protocol.KeyID(key1Pub),
		TransferredAt:                preRotationTime,
		KeyID:                        protocol.KeyID(key1Pub),
	}, key1Priv)
	if err != nil {
		t.Fatalf("sign historical receipt: %v", err)
	}
	// A valid signature alone is not a trusted historical record. Receipts are
	// recorded only transactionally by successful registration recovery.
	if _, err = db.VerifyHistoricalRecoveryTransferReceipt(ctx, org.ID, cluster.ID, histReceipt); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("uncommitted receipt was accepted as trusted history: %v", err)
	}

	// 2. Non-admin cannot initiate rotation; missing or wrong-key PoP rejected.
	reqUnauth := store.NewID()
	pop2Unauth := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(key1Pub), reqUnauth, 2, key2Pub, key2Priv)
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "approver", "oidc:approver", reqUnauth, key2Pub, pop2Unauth, "compromised"); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-admin initiate, got %v", err)
	}
	reqBadPoP := store.NewID()
	// Compromised old key1 tries to sign PoP for key2 -> must be rejected.
	badPoP := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(key1Pub), reqBadPoP, 2, key2Pub, key1Priv)
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqBadPoP, key2Pub, badPoP, "bad pop"); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong-key PoP, got %v", err)
	}

	// 3. Direct DB update to clusters.recovery_operator_public_key without approved rotation is blocked by trigger.
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET recovery_operator_public_key=$2 WHERE id=$1`, cluster.ID, []byte(key2Pub)); err == nil {
		t.Fatal("expected trigger to reject unapproved direct key replacement")
	}

	// 4. Valid initiation by admin1 with valid replacement-key PoP + idempotent retry + replay rejected.
	reqRot1 := store.NewID()
	pop2 := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(key1Pub), reqRot1, 2, key2Pub, key2Priv)
	rot, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqRot1, key2Pub, pop2, "rotate suspected key")
	if err != nil {
		t.Fatalf("initiate rotation: %v", err)
	}
	if rot.State != "PendingApproval" || rot.OldGeneration != 1 || rot.NewGeneration != 2 {
		t.Fatalf("unexpected rotation state: %+v", rot)
	}
	rotRetry, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqRot1, key2Pub, pop2, "rotate suspected key")
	if err != nil || rotRetry.ID != rot.ID {
		t.Fatalf("idempotent retry failed: rot=%+v err=%v", rotRetry, err)
	}
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqRot1, key2Pub, "c2ln", "rotate suspected key"); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("idempotent retry accepted a missing/invalid replacement-key proof: %v", err)
	}
	pop3Replay := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(key1Pub), reqRot1, 2, key3Pub, key3Priv)
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqRot1, key3Pub, pop3Replay, "rotate suspected key"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on replayed requestId with different key, got %v", err)
	}

	// 5. Concurrent second rotation on same cluster rejected.
	reqConc := store.NewID()
	pop3Conc := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(key1Pub), reqConc, 2, key3Pub, key3Priv)
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin2", "oidc:admin2", reqConc, key3Pub, pop3Conc, "concurrent"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on concurrent pending rotation, got %v", err)
	}

	// 6. Self-approval rejected; non-admin approval rejected.
	if _, err = db.ApproveRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rot.ID, "admin1", "oidc:admin1", store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on self-approval, got %v", err)
	}
	if _, err = db.ApproveRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rot.ID, "approver", "oidc:approver", store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on non-admin approval, got %v", err)
	}

	// 7. Independent second admin approves -> atomic rotation to generation 2 + idempotent approval retry.
	rotated, err := db.ApproveRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rot.ID, "admin2", "oidc:admin2", store.NewID())
	if err != nil {
		t.Fatalf("approve rotation: %v", err)
	}
	if rotated.State != "Rotated" || rotated.NewGeneration != 2 {
		t.Fatalf("expected Rotated gen 2, got %+v", rotated)
	}
	if rotated.ApprovedAt == nil {
		t.Fatal("rotation omitted its database-assigned approval timestamp")
	}
	rotatedAgain, err := db.ApproveRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rot.ID, "admin2", "oidc:admin2", store.NewID())
	if err != nil || rotatedAgain.State != "Rotated" {
		t.Fatalf("expected idempotent approve retry, got %+v err=%v", rotatedAgain, err)
	}

	// 8. Compromised old key1 cannot be re-introduced in a subsequent rotation.
	reqReuse := store.NewID()
	pop1Reuse := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(key2Pub), reqReuse, 3, key1Pub, key1Priv)
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqReuse, key1Pub, pop1Reuse, "rollback old key"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict when attempting to re-introduce revoked key1, got %v", err)
	}

	// 9. Durable key history preserves both gen 1 (Revoked) and gen 2 (Active).
	keys, err := db.ListRecoveryOperatorKeys(ctx, org.ID, cluster.ID)
	if err != nil {
		t.Fatalf("list keys: %v", err)
	}
	if len(keys) != 2 || keys[0].Generation != 1 || keys[0].State != "Revoked" || keys[1].Generation != 2 || keys[1].State != "Active" {
		t.Fatalf("unexpected key history: %+v", keys)
	}
	if keys[0].RevokedAt == nil || !keys[0].RevokedAt.Equal(*rotated.ApprovedAt) {
		t.Fatalf("approval and revocation timestamps must share the database transaction clock: approved=%v revoked=%v", rotated.ApprovedAt, keys[0].RevokedAt)
	}

	// 10. A valid but unrecorded receipt and a forged backdated receipt signed
	//     with the compromised key MUST both be rejected.
	if _, err = db.VerifyHistoricalRecoveryTransferReceipt(ctx, org.ID, cluster.ID, histReceipt); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("unrecorded historical receipt signed by revoked key was accepted: %v", err)
	}
	backdatedForged, err := protocol.SignRegistrationRecoveryTransfer(protocol.RegistrationRecoveryTransferReceipt{
		Version:                      protocol.Version,
		RecoveryID:                   store.NewID(),
		OrganizationID:               org.ID,
		ManagedClusterID:             cluster.ID,
		OldRegistrationID:            store.NewID(),
		NewRegistrationID:            store.NewID(),
		NewIdentityKeyID:             protocol.KeyID(key3Pub),
		ClusterUID:                   "k8s-uid-1",
		ExpectedLeaseResourceVersion: "11",
		LeaseResourceVersion:         "12",
		ExpectedFencingGeneration:    2,
		FencingGeneration:            3,
		OperationDigest:              protocol.KeyID(key1Pub),
		TransferredAt:                preRotationTime, // Backdated before revocation!
		KeyID:                        protocol.KeyID(key1Pub),
	}, key1Priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.VerifyHistoricalRecoveryTransferReceipt(ctx, org.ID, cluster.ID, backdatedForged); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for backdated forged historical receipt, got %v", err)
	}

	// 11. Pending rotation can be rejected cleanly, allowing a fresh rotation afterward.
	if err = db.RejectRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, store.NewID(), "admin2", "oidc:admin2", store.NewID()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rejecting a nonexistent rotation should return ErrNotFound, got %v", err)
	}
	reqRej := store.NewID()
	pop3Rej := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(key2Pub), reqRej, 3, key3Pub, key3Priv)
	rotReject, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqRej, key3Pub, pop3Rej, "test reject")
	if err != nil {
		t.Fatalf("initiate rejectable rotation: %v", err)
	}
	if err = db.RejectRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rotReject.ID, "admin2", "oidc:admin2", store.NewID()); err != nil {
		t.Fatalf("reject rotation: %v", err)
	}
	reqAfter := store.NewID()
	pop3After := signPoPForTest(t, org.ID, cluster.ID, protocol.KeyID(key2Pub), reqAfter, 3, key3Pub, key3Priv)
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqAfter, key3Pub, pop3After, "after reject"); err != nil {
		t.Fatalf("expected fresh rotation after rejection to succeed, got %v", err)
	}
}
