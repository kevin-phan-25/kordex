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
	key2Pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key3Pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Register initial key (generation 1).
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", store.NewID(), key1Pub); err != nil {
		t.Fatalf("register initial key: %v", err)
	}

	// Sign a historical receipt with key1 BEFORE rotation.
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

	// 2. Non-admin cannot initiate rotation.
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "approver", "oidc:approver", store.NewID(), key2Pub, "compromised"); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-admin initiate, got %v", err)
	}

	// 3. Direct DB update to clusters.recovery_operator_public_key without approved rotation is blocked by trigger.
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET recovery_operator_public_key=$2 WHERE id=$1`, cluster.ID, []byte(key2Pub)); err == nil {
		t.Fatal("expected trigger to reject unapproved direct key replacement")
	}

	// 4. Valid initiation by admin1 + idempotent retry + replay with different key rejected.
	reqRot1 := store.NewID()
	rot, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqRot1, key2Pub, "rotate suspected key")
	if err != nil {
		t.Fatalf("initiate rotation: %v", err)
	}
	if rot.State != "PendingApproval" || rot.OldGeneration != 1 || rot.NewGeneration != 2 {
		t.Fatalf("unexpected rotation state: %+v", rot)
	}
	rotRetry, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqRot1, key2Pub, "rotate suspected key")
	if err != nil || rotRetry.ID != rot.ID {
		t.Fatalf("idempotent retry failed: rot=%+v err=%v", rotRetry, err)
	}
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", reqRot1, key3Pub, "rotate suspected key"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on replayed requestId with different key, got %v", err)
	}

	// 5. Concurrent second rotation on same cluster rejected.
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin2", "oidc:admin2", store.NewID(), key3Pub, "concurrent"); !errors.Is(err, store.ErrConflict) {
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
	rotatedAgain, err := db.ApproveRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rot.ID, "admin2", "oidc:admin2", store.NewID())
	if err != nil || rotatedAgain.State != "Rotated" {
		t.Fatalf("expected idempotent approve retry, got %+v err=%v", rotatedAgain, err)
	}

	// 8. Compromised old key1 cannot be re-introduced in a subsequent rotation.
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", store.NewID(), key1Pub, "rollback old key"); !errors.Is(err, store.ErrConflict) {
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

	// 10. Historical receipt signed before revocation still verifies; receipt stamped after revocation is rejected.
	matchedKey, err := db.VerifyHistoricalRecoveryTransferReceipt(ctx, org.ID, cluster.ID, histReceipt)
	if err != nil || matchedKey.Generation != 1 || matchedKey.State != "Revoked" {
		t.Fatalf("historical receipt should verify against revoked gen 1: key=%+v err=%v", matchedKey, err)
	}
	postRevokeReceipt, err := protocol.SignRegistrationRecoveryTransfer(protocol.RegistrationRecoveryTransferReceipt{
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
		TransferredAt:                time.Now().UTC().Add(5 * time.Minute),
		KeyID:                        protocol.KeyID(key1Pub),
	}, key1Priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.VerifyHistoricalRecoveryTransferReceipt(ctx, org.ID, cluster.ID, postRevokeReceipt); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for receipt stamped after key revocation, got %v", err)
	}

	// 11. Pending rotation can be rejected cleanly, allowing a fresh rotation afterward.
	rotReject, err := db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", store.NewID(), key3Pub, "test reject")
	if err != nil {
		t.Fatalf("initiate rejectable rotation: %v", err)
	}
	if err = db.RejectRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, rotReject.ID, "admin2", "oidc:admin2", store.NewID()); err != nil {
		t.Fatalf("reject rotation: %v", err)
	}
	if _, err = db.InitiateRecoveryOperatorKeyRotation(ctx, org.ID, cluster.ID, "admin1", "oidc:admin1", store.NewID(), key3Pub, "after reject"); err != nil {
		t.Fatalf("expected fresh rotation after rejection to succeed, got %v", err)
	}
}
