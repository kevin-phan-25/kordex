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

func TestRevokedAgentSigningKeyCannotBeReusedAfterLaterEnrollment(t *testing.T) {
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
	request := store.NewID()
	org, err := db.CreateOrganization(ctx, "agent-key-history-"+store.NewID(), "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "region", "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "key-history", Provider: "self-managed",
	}, "admin", request)
	if err != nil {
		t.Fatal(err)
	}

	newIdentity := func(name string) (ed25519.PublicKey, ed25519.PrivateKey, string) {
		t.Helper()
		public, private, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		token, tokenErr := db.IssueEnrollment(ctx, org.ID, cluster.ID, "admin", store.NewID())
		if tokenErr != nil {
			t.Fatal(tokenErr)
		}
		enrollment := protocol.Enrollment{
			ClusterID: cluster.ID, ClusterUID: "key-history-cluster-uid", Token: token.Token,
			PublicKey: protocol.EncodeKey(public),
		}
		enrollment.Proof = protocol.Proof(private, protocol.EnrollmentMessage(enrollment))
		if _, enrollErr := db.EnrollAgent(ctx, enrollment, store.NewID()); enrollErr != nil {
			t.Fatalf("enroll %s identity: %v", name, enrollErr)
		}
		return public, private, token.Token
	}
	revokeCurrent := func(name string) {
		t.Helper()
		if revokeErr := db.RevokeAgent(ctx, org.ID, cluster.ID, "admin", store.NewID()); revokeErr != nil {
			t.Fatalf("revoke %s identity: %v", name, revokeErr)
		}
	}

	keyA, privateA, _ := newIdentity("A")
	revokeCurrent("A")
	keyB, _, _ := newIdentity("B")
	revokeCurrent("B")

	// The same registration token remains usable after a rejected key replay,
	// because the enrollment transaction rolls back token consumption.
	tokenC, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "admin", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	replay := protocol.Enrollment{
		ClusterID: cluster.ID, ClusterUID: "key-history-cluster-uid", Token: tokenC.Token,
		PublicKey: protocol.EncodeKey(keyA),
	}
	replay.Proof = protocol.Proof(privateA, protocol.EnrollmentMessage(replay))
	if _, err = db.EnrollAgent(ctx, replay, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("previously revoked agent signing key was reusable after another enrollment: %v", err)
	}

	keyC, _, _ := func() (ed25519.PublicKey, ed25519.PrivateKey, string) {
		public, private, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		enrollment := protocol.Enrollment{
			ClusterID: cluster.ID, ClusterUID: "key-history-cluster-uid", Token: tokenC.Token,
			PublicKey: protocol.EncodeKey(public),
		}
		enrollment.Proof = protocol.Proof(private, protocol.EnrollmentMessage(enrollment))
		if _, enrollErr := db.EnrollAgent(ctx, enrollment, store.NewID()); enrollErr != nil {
			t.Fatalf("fresh C identity could not use the unconsumed enrollment token: %v", enrollErr)
		}
		return public, private, tokenC.Token
	}()

	var stateA, stateB, stateC string
	if err = db.Pool.QueryRow(ctx, `SELECT state FROM agent_identity_key_history WHERE key_id=$1`, protocol.KeyID(keyA)).Scan(&stateA); err != nil {
		t.Fatal(err)
	}
	if err = db.Pool.QueryRow(ctx, `SELECT state FROM agent_identity_key_history WHERE key_id=$1`, protocol.KeyID(keyB)).Scan(&stateB); err != nil {
		t.Fatal(err)
	}
	if err = db.Pool.QueryRow(ctx, `SELECT state FROM agent_identity_key_history WHERE key_id=$1`, protocol.KeyID(keyC)).Scan(&stateC); err != nil {
		t.Fatal(err)
	}
	if stateA != "Revoked" || stateB != "Revoked" || stateC != "Active" {
		t.Fatalf("agent signing key history has unexpected lifecycle state: A=%q B=%q C=%q", stateA, stateB, stateC)
	}
	encodedOldKey := protocol.EncodeKey(keyA)
	rotation := protocol.Rotation{
		PublicKey: encodedOldKey,
		Proof:     protocol.Proof(privateA, protocol.RotationMessage(cluster.ID, protocol.KeyID(keyC), encodedOldKey)),
	}
	if _, err = db.RotateAgent(ctx, cluster.ID, cluster.ID, protocol.KeyID(keyC), store.NewID(), rotation, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("RotateAgent did not classify reuse of a revoked signing key as conflict: %v", err)
	}

	var canSelect, canInsert, canUpdate, canDelete bool
	if err = db.Pool.QueryRow(ctx, `SELECT
has_table_privilege('kordex_runtime','agent_identity_key_history','SELECT'),
has_table_privilege('kordex_runtime','agent_identity_key_history','INSERT'),
has_table_privilege('kordex_runtime','agent_identity_key_history','UPDATE'),
has_table_privilege('kordex_runtime','agent_identity_key_history','DELETE')`).
		Scan(&canSelect, &canInsert, &canUpdate, &canDelete); err != nil {
		t.Fatal(err)
	}
	if !canSelect || canInsert || canUpdate || canDelete {
		t.Fatalf("runtime key-history privileges are not read-only: select=%t insert=%t update=%t delete=%t", canSelect, canInsert, canUpdate, canDelete)
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, "SET LOCAL ROLE kordex_runtime"); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, "UPDATE agent_identity_key_history SET state=state WHERE false"); err == nil {
		_ = tx.Rollback(ctx)
		t.Fatal("runtime role directly updated immutable agent key history")
	}
	_ = tx.Rollback(ctx)
}
