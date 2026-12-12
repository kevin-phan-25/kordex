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

func TestRetiredRegistrationCanBeReplacedWithoutReusingAuthority(t *testing.T) {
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
	var selectRetirement, insertRetirement, updateRetirement, deleteRetirement bool
	var updateState, updateApprover, updateRetiredAt, updateClusters, updateClusterUID bool
	if err = db.Pool.QueryRow(ctx, `SELECT
has_table_privilege('kordex_runtime','cluster_registration_retirements','SELECT'),
has_table_privilege('kordex_runtime','cluster_registration_retirements','INSERT'),
has_table_privilege('kordex_runtime','cluster_registration_retirements','UPDATE'),
has_table_privilege('kordex_runtime','cluster_registration_retirements','DELETE'),
has_column_privilege('kordex_runtime','cluster_registration_retirements','state','UPDATE'),
has_column_privilege('kordex_runtime','cluster_registration_retirements','approved_by','UPDATE'),
	has_column_privilege('kordex_runtime','clusters','registration_retired_at','UPDATE'),
	has_table_privilege('kordex_runtime','clusters','UPDATE'),
	has_column_privilege('kordex_runtime','clusters','cluster_uid','UPDATE')`).Scan(
		&selectRetirement, &insertRetirement, &updateRetirement, &deleteRetirement,
		&updateState, &updateApprover, &updateRetiredAt, &updateClusters, &updateClusterUID); err != nil {
		t.Fatal(err)
	}
	if !selectRetirement || !insertRetirement || updateRetirement || deleteRetirement || !updateState || !updateApprover || !updateRetiredAt || updateClusters || updateClusterUID {
		t.Fatalf("registration retirement runtime privileges are not narrowly scoped: select=%t insert=%t update=%t delete=%t state=%t approver=%t retired_at=%t clusters_update=%t cluster_uid_update=%t",
			selectRetirement, insertRetirement, updateRetirement, deleteRetirement, updateState, updateApprover, updateRetiredAt, updateClusters, updateClusterUID)
	}
	request := store.NewID()
	org, err := db.CreateOrganization(ctx, "retirement-"+store.NewID(), "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	for subject, role := range map[string]string{"admin": "administrator", "approver": "approver"} {
		if err = db.SetMembership(ctx, org.ID, subject, role, "admin", store.NewID()); err != nil {
			t.Fatal(err)
		}
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "region", "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	oldCluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "old", Provider: "self-managed"}, "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	clusterUID := "retirement-k8s-uid-" + store.NewID()
	if _, err = db.Pool.Exec(ctx, "UPDATE clusters SET cluster_uid=$2 WHERE id=$1", oldCluster.ID, clusterUID); err != nil {
		t.Fatal(err)
	}
	oldRecoveryPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, oldCluster.ID, "admin", "oidc:admin", request, oldRecoveryPublic); err != nil {
		t.Fatal(err)
	}
	keyID := protocol.KeyID(oldRecoveryPublic)
	oldAgentPublic, oldAgentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := db.IssueEnrollment(ctx, org.ID, oldCluster.ID, "oidc:admin", request)
	if err != nil {
		t.Fatal(err)
	}
	oldEnrollment := protocol.Enrollment{ClusterID: oldCluster.ID, ClusterUID: clusterUID, Token: oldToken.Token, PublicKey: protocol.EncodeKey(oldAgentPublic)}
	oldEnrollment.Proof = protocol.Proof(oldAgentPrivate, protocol.EnrollmentMessage(oldEnrollment))
	oldIdentity, err := db.EnrollAgent(ctx, oldEnrollment, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.InitiateRegistrationRetirement(ctx, org.ID, oldCluster.ID, clusterUID, keyID,
		"test active registration", "oidc:admin", request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("active registration was eligible for retirement workflow: %v", err)
	}
	if err = db.RevokeAgent(ctx, org.ID, oldCluster.ID, "oidc:admin", request); err != nil {
		t.Fatal(err)
	}
	// A still-live single-use token also blocks retirement until the normal
	// revoke operation invalidates it.
	if _, err = db.IssueEnrollment(ctx, org.ID, oldCluster.ID, "oidc:admin", request); err != nil {
		t.Fatal(err)
	}
	if _, err = db.InitiateRegistrationRetirement(ctx, org.ID, oldCluster.ID, clusterUID, keyID,
		"test live token", "oidc:admin", request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retirement proceeded with a live enrollment token: %v", err)
	}
	if err = db.RevokeAgent(ctx, org.ID, oldCluster.ID, "oidc:admin", request); err != nil {
		t.Fatal(err)
	}
	var revokedAt time.Time
	if err = db.Pool.QueryRow(ctx, "SELECT revoked_at FROM agent_identities WHERE cluster_id=$1", oldCluster.ID).Scan(&revokedAt); err != nil {
		t.Fatal(err)
	}
	// A stale reservation remains a safety fence even if its operation is
	// terminal, and an empty selector is an organization-wide campaign.
	operationID := store.NewID()
	if _, err = db.Pool.Exec(ctx, `INSERT INTO node_operations(id,organization_id,cluster_id,request,command,phase,expires_at)
VALUES($1,$2,$3,'{}'::jsonb,'{}'::jsonb,'Failed',now())`, operationID, org.ID, oldCluster.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `INSERT INTO operation_reservations(operation_id,organization_id,fleet_id,site_id,cluster_id,node_uid)
VALUES($1,$2,$3,$4,$5,'retirement-test-node')`, operationID, org.ID, fleet.ID, site.ID, oldCluster.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.InitiateRegistrationRetirement(ctx, org.ID, oldCluster.ID, clusterUID, keyID,
		"test unreleased reservation", "oidc:admin", request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retirement proceeded with an unreleased operation reservation: %v", err)
	}
	if _, err = db.Pool.Exec(ctx, "DELETE FROM operation_reservations WHERE operation_id=$1", operationID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, "DELETE FROM node_operations WHERE id=$1", operationID); err != nil {
		t.Fatal(err)
	}
	campaignID := store.NewID()
	if _, err = db.Pool.Exec(ctx, `INSERT INTO campaigns(id,organization_id,spec,phase,created_by)
VALUES($1,$2,'{"selection":{"clusterIds":[],"fleetIds":[],"siteIds":[]}}'::jsonb,'Running','oidc:admin')`, campaignID, org.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.InitiateRegistrationRetirement(ctx, org.ID, oldCluster.ID, clusterUID, keyID,
		"test active organization-wide campaign", "oidc:admin", request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retirement proceeded while an organization-wide campaign was active: %v", err)
	}
	if _, err = db.Pool.Exec(ctx, "DELETE FROM campaigns WHERE id=$1", campaignID); err != nil {
		t.Fatal(err)
	}
	// Campaign targets remain a blocker even if the campaign's selector is no
	// longer sufficient to reconstruct its captured target set.
	campaignID = store.NewID()
	if _, err = db.Pool.Exec(ctx, `INSERT INTO campaigns(id,organization_id,spec,phase,created_by)
VALUES($1,$2,'{}'::jsonb,'Running','oidc:admin')`, campaignID, org.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `INSERT INTO campaign_targets(id,campaign_id,organization_id,cluster_id,fleet_id,site_id,node_uid,node_name,snapshot,ordinal,stage,state)
VALUES($1,$2,$3,$4,$5,$6,'retirement-target-node','node','{}'::jsonb,1,0,'Pending')`, store.NewID(), campaignID, org.ID, oldCluster.ID, fleet.ID, site.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.InitiateRegistrationRetirement(ctx, org.ID, oldCluster.ID, clusterUID, keyID,
		"test active captured campaign target", "oidc:admin", request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retirement proceeded with an active captured campaign target: %v", err)
	}
	if _, err = db.Pool.Exec(ctx, "DELETE FROM campaign_targets WHERE campaign_id=$1", campaignID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, "DELETE FROM campaigns WHERE id=$1", campaignID); err != nil {
		t.Fatal(err)
	}
	newCluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "new-independent-registration", Provider: "self-managed"}, "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	newRecoveryPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, newCluster.ID, "admin", "oidc:admin", request, newRecoveryPublic); err != nil {
		t.Fatal(err)
	}
	newAgentPublic, newAgentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := db.IssueEnrollment(ctx, org.ID, newCluster.ID, "oidc:admin", request)
	if err != nil {
		t.Fatal(err)
	}
	newEnrollment := protocol.Enrollment{ClusterID: newCluster.ID, ClusterUID: clusterUID, Token: newToken.Token, PublicKey: protocol.EncodeKey(newAgentPublic)}
	newEnrollment.Proof = protocol.Proof(newAgentPrivate, protocol.EnrollmentMessage(newEnrollment))
	if _, err = db.EnrollAgent(ctx, newEnrollment, request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate active cluster UID was accepted before old registration retirement: %v", err)
	}

	retirement, err := db.InitiateRegistrationRetirement(ctx, org.ID, oldCluster.ID, clusterUID, keyID,
		"recovery receipt signing key disclosed; retire this registration", "oidc:admin", request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET cluster_uid=$2,registration_retired_at=now() WHERE id=$1`, oldCluster.ID, "substituted-"+clusterUID); err == nil {
		t.Fatal("retirement trigger allowed changing the preserved cluster UID")
	}
	// The runtime SQL role cannot commit a unilateral retirement while the
	// request is still pending; the deferred constraint requires the final
	// independently approved record. Model the documented runtime grant set,
	// including SELECT needed to address the cluster row by its ID.
	if _, err = db.Pool.Exec(ctx, `GRANT SELECT ON clusters TO kordex_runtime`); err != nil {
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
	if _, err = tx.Exec(ctx, "UPDATE clusters SET registration_retired_at=now() WHERE id=$1", oldCluster.ID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("runtime could not exercise the deferred retirement guard: %v", err)
	}
	if err = tx.Commit(ctx); err == nil {
		t.Fatal("runtime committed a registration retirement before the independent approval transition")
	}
	if _, err = db.ApproveRegistrationRetirement(ctx, org.ID, oldCluster.ID, retirement.ID, "oidc:admin", request); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("retirement initiator approved their own request: %v", err)
	}
	retired, err := db.ApproveRegistrationRetirement(ctx, org.ID, oldCluster.ID, retirement.ID, "oidc:approver", request)
	if err != nil {
		t.Fatal(err)
	}
	if retired.State != "Retired" || retired.InitiatedBy == retired.ApprovedBy || retired.RecoveryOperatorKeyID != keyID {
		t.Fatalf("retirement record lost identity or independent approval: %+v", retired)
	}
	if _, err = db.CheckAgent(ctx, oldCluster.ID, oldIdentity.KeyID, "post-retirement-nonce"); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("revoked old agent credential remained usable: %v", err)
	}
	if _, err = db.AgentIdentity(ctx, oldCluster.ID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("retired registration still resolves an agent identity: %v", err)
	}
	if _, err = db.IssueEnrollment(ctx, org.ID, oldCluster.ID, "oidc:admin", request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retired registration issued a new enrollment token: %v", err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, oldCluster.ID, "admin", "oidc:admin", request, oldRecoveryPublic); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retired recovery authority remained mutable: %v", err)
	}
	if err = db.RevokeAgent(ctx, org.ID, oldCluster.ID, "oidc:admin", request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retired registration still accepted agent revocation mutation: %v", err)
	}
	var afterRevokedAt time.Time
	if err = db.Pool.QueryRow(ctx, "SELECT revoked_at FROM agent_identities WHERE cluster_id=$1", oldCluster.ID).Scan(&afterRevokedAt); err != nil || !afterRevokedAt.Equal(revokedAt) {
		t.Fatalf("retirement mutated historical agent revocation time: before=%s after=%s err=%v", revokedAt, afterRevokedAt, err)
	}
	if _, err = db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "old", Provider: "self-managed"}, "admin", request); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("replacement create returned or reused a retired named cluster: %v", err)
	}
	var preservedUID string
	var preservedRecoveryKey []byte
	if err = db.Pool.QueryRow(ctx, "SELECT cluster_uid,recovery_operator_public_key FROM clusters WHERE id=$1", oldCluster.ID).Scan(&preservedUID, &preservedRecoveryKey); err != nil {
		t.Fatal(err)
	}
	if preservedUID != clusterUID || !ed25519.PublicKey(preservedRecoveryKey).Equal(oldRecoveryPublic) {
		t.Fatal("retirement erased or changed the historical UID or recovery key")
	}

	newToken, err = db.IssueEnrollment(ctx, org.ID, newCluster.ID, "oidc:admin", request)
	if err != nil {
		t.Fatal(err)
	}
	newEnrollment.Token = newToken.Token
	newEnrollment.Proof = protocol.Proof(newAgentPrivate, protocol.EnrollmentMessage(newEnrollment))
	newIdentity, err := db.EnrollAgent(ctx, newEnrollment, request)
	if err != nil {
		t.Fatalf("fresh identity could not enroll after approved old-registration retirement: %v", err)
	}
	if newIdentity.RegistrationID != newCluster.ID || newIdentity.KeyID == oldIdentity.KeyID {
		t.Fatal("fresh enrollment reused the old registration or agent key")
	}
	var newUID string
	if err = db.Pool.QueryRow(ctx, "SELECT cluster_uid FROM clusters WHERE id=$1", newCluster.ID).Scan(&newUID); err != nil || newUID != clusterUID {
		t.Fatalf("new registration did not bind the same live cluster UID: uid=%q err=%v", newUID, err)
	}
	items, err := db.ListClusters(ctx, org.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	var retiredVisible, freshVisible bool
	for _, item := range items {
		if item.ID == oldCluster.ID {
			retiredVisible = item.RegistrationRetiredAt != nil && !item.Connected
		}
		if item.ID == newCluster.ID {
			freshVisible = item.ClusterUID != nil && *item.ClusterUID == clusterUID
		}
	}
	if !retiredVisible || !freshVisible {
		t.Fatalf("inventory did not distinguish retired and active identities: retired=%t fresh=%t", retiredVisible, freshVisible)
	}
}
