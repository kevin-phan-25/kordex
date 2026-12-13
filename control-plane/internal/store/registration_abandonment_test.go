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

func TestClusterRegistrationLifecycleAbandonCancelAndRevokedGuard(t *testing.T) {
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

	org, err := db.CreateOrganization(ctx, "abandon-"+store.NewID(), "admin", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	for subj, role := range map[string]string{"admin": "administrator", "op": "operator", "viewer": "viewer"} {
		if err = db.SetMembership(ctx, org.ID, subj, role, "admin", store.NewID()); err != nil {
			t.Fatal(err)
		}
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "region", "admin", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "admin", store.NewID())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Never-enrolled cluster: issue token, cancel unused token, verify enrollment with cancelled token fails.
	neverCluster, err := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "never-enrolled", Provider: "self-managed",
	}, "admin", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	receiptKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, neverCluster.ID, "admin", "oidc:admin", store.NewID(), receiptKey); err != nil {
		t.Fatalf("register recovery receipt key before abandoning unused registration: %v", err)
	}
	state, err := db.GetClusterRegistrationLifecycleState(ctx, org.ID, neverCluster.ID)
	if err != nil || state != store.LifecycleNeverEnrolled {
		t.Fatalf("expected NeverEnrolled, got %q err=%v", state, err)
	}
	tok, err := db.IssueEnrollment(ctx, org.ID, neverCluster.ID, "admin", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := db.CancelUnusedEnrollmentTokens(ctx, org.ID, neverCluster.ID, "op", "oidc:op", store.NewID())
	if err != nil || cancelled != 1 {
		t.Fatalf("expected 1 cancelled token, got %d err=%v", cancelled, err)
	}
	// Viewer cannot abandon; admin abandons cleanly + idempotent retry.
	if _, err = db.AbandonNeverEnrolledRegistration(ctx, org.ID, neverCluster.ID, "viewer", "oidc:viewer", store.NewID(), "abandoned setup"); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for viewer abandon, got %v", err)
	}
	ab, err := db.AbandonNeverEnrolledRegistration(ctx, org.ID, neverCluster.ID, "admin", "oidc:admin", store.NewID(), "abandoned setup")
	if err != nil || ab.State != store.LifecycleAbandoned {
		t.Fatalf("abandon failed: %+v err=%v", ab, err)
	}
	if err = db.RevokeAgent(ctx, org.ID, neverCluster.ID, "admin", store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict when revoking an abandoned registration, got %v", err)
	}
	abRetry, err := db.AbandonNeverEnrolledRegistration(ctx, org.ID, neverCluster.ID, "admin", "oidc:admin", store.NewID(), "abandoned setup")
	if err != nil || abRetry.State != store.LifecycleAbandoned {
		t.Fatalf("idempotent abandon failed: %+v err=%v", abRetry, err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET maintenance_policy_catalog='{}'::jsonb,
maintenance_policy_catalog_observed_at=now(),workload_inventory='{}'::jsonb,workload_inventory_observed_at=now()
WHERE id=$1`, neverCluster.ID); err != nil {
		t.Fatalf("seed stale observations for abandoned-registration check: %v", err)
	}
	if catalog, catalogErr := db.MaintenancePolicyCatalog(ctx, org.ID, neverCluster.ID); catalogErr != nil || catalog.Fresh {
		t.Fatalf("abandoned registration must not report a fresh policy catalog: fresh=%t err=%v", catalog.Fresh, catalogErr)
	}
	if inventory, inventoryErr := db.ClusterWorkloadInventory(ctx, org.ID, neverCluster.ID); inventoryErr != nil || inventory.Fresh {
		t.Fatalf("abandoned registration must not report fresh workload inventory: fresh=%t err=%v", inventory.Fresh, inventoryErr)
	}
	state, _ = db.GetClusterRegistrationLifecycleState(ctx, org.ID, neverCluster.ID)
	if state != store.LifecycleAbandoned {
		t.Fatalf("expected Abandoned state, got %q", state)
	}
	clusters, err := db.ListClusters(ctx, org.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	var abandonedVisible bool
	for _, item := range clusters {
		if item.ID == neverCluster.ID {
			abandonedVisible = item.RegistrationAbandonedAt != nil && !item.Connected
		}
	}
	if !abandonedVisible {
		t.Fatal("cluster inventory omitted the abandoned registration state or reported it connected")
	}
	receiptKeys, err := db.ListRecoveryOperatorKeys(ctx, org.ID, neverCluster.ID)
	if err != nil || len(receiptKeys) != 1 || receiptKeys[0].State != "Revoked" || receiptKeys[0].RevokedBy == nil || *receiptKeys[0].RevokedBy != "oidc:admin" {
		t.Fatalf("abandonment must revoke and preserve recovery key history: keys=%+v err=%v", receiptKeys, err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, neverCluster.ID, "admin", "oidc:admin", store.NewID(), receiptKey); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict when pinning a recovery key on abandoned registration, got %v", err)
	}
	// Abandoned registration CANNOT receive new enrollment tokens!
	if _, err = db.IssueEnrollment(ctx, org.ID, neverCluster.ID, "admin", store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict issuing token to abandoned cluster, got %v", err)
	}
	_ = tok

	// 2. Enrolled cluster: cannot be abandoned; after revocation, CANNOT silently receive new raw enrollment token.
	enrolledCluster, err := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "enrolled", Provider: "self-managed",
	}, "admin", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := db.IssueEnrollment(ctx, org.ID, enrolledCluster.ID, "admin", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enr := protocol.Enrollment{
		ClusterID:  enrolledCluster.ID,
		ClusterUID: "k8s-uid-" + store.NewID(),
		Token:      tok2.Token,
		PublicKey:  protocol.EncodeKey(pub),
	}
	enr.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(enr))
	if _, err = db.EnrollAgent(ctx, enr, store.NewID()); err != nil {
		t.Fatalf("enroll agent: %v", err)
	}
	if _, err = db.AbandonNeverEnrolledRegistration(ctx, org.ID, enrolledCluster.ID, "admin", "oidc:admin", store.NewID(), "try abandon enrolled"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict abandoning enrolled cluster, got %v", err)
	}
	// Revoke agent identity -> state becomes Revoked, and reusing the revoked key MUST be rejected!
	if err = db.RevokeAgent(ctx, org.ID, enrolledCluster.ID, "admin", store.NewID()); err != nil {
		t.Fatalf("revoke agent: %v", err)
	}
	state, _ = db.GetClusterRegistrationLifecycleState(ctx, org.ID, enrolledCluster.ID)
	if state != store.LifecycleRevoked {
		t.Fatalf("expected Revoked state, got %q", state)
	}
	tok3, err := db.IssueEnrollment(ctx, org.ID, enrolledCluster.ID, "admin", store.NewID())
	if err != nil {
		t.Fatalf("issue re-enrollment token for revoked same-cluster registration: %v", err)
	}
	reuseEnr := protocol.Enrollment{
		ClusterID:  enrolledCluster.ID,
		ClusterUID: enr.ClusterUID,
		Token:      tok3.Token,
		PublicKey:  protocol.EncodeKey(pub),
	}
	reuseEnr.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(reuseEnr))
	if _, err = db.EnrollAgent(ctx, reuseEnr, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict reusing compromised/revoked key, got %v", err)
	}
	// Fresh key for the same Kubernetes cluster UID succeeds after revocation.
	freshPub, freshPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	freshEnr := protocol.Enrollment{
		ClusterID:  enrolledCluster.ID,
		ClusterUID: enr.ClusterUID,
		Token:      tok3.Token,
		PublicKey:  protocol.EncodeKey(freshPub),
	}
	freshEnr.Proof = protocol.Proof(freshPriv, protocol.EnrollmentMessage(freshEnr))
	if _, err = db.EnrollAgent(ctx, freshEnr, store.NewID()); err != nil {
		t.Fatalf("expected fresh key re-enrollment to succeed, got %v", err)
	}
	state, _ = db.GetClusterRegistrationLifecycleState(ctx, org.ID, enrolledCluster.ID)
	if state != store.LifecycleActive {
		t.Fatalf("expected Active state after fresh-key re-enrollment, got %q", state)
	}
}
