package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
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
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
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
	operationDigest, err := protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{OldClusterID: "11111111-1111-4111-8111-111111111111", NewClusterID: cluster.ID, ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-1", FencingGeneration: 0, OperationDigest: operationDigest, ObservedAt: time.Now().UTC()}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, cluster.ID, protocol.KeyID(public), store.NewID(), evidence); err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, cluster.ID, protocol.KeyID(public), store.NewID(), evidence); err != nil {
		t.Fatal(err)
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
	completion := protocol.RegistrationRecoveryCompletion{RecoveryID: recoveryID, NewClusterID: cluster.ID, ClusterUID: "cluster-uid", LeaseResourceVersion: "resource-version-2", FencingGeneration: 1}
	if err = db.CompleteRegistrationRecovery(ctx, cluster.ID, protocol.KeyID(public), store.NewID(), completion); err != nil {
		t.Fatal(err)
	}
	var generation int64
	var state string
	if err = db.Pool.QueryRow(ctx, `SELECT c.fencing_generation,r.state FROM clusters c JOIN registration_recoveries r ON r.cluster_id=c.id WHERE c.id=$1 AND r.id=$2`, cluster.ID, recoveryID).Scan(&generation, &state); err != nil {
		t.Fatal(err)
	}
	if generation != 1 || state != "Applied" {
		t.Fatalf("recovery completion left generation=%d state=%q", generation, state)
	}
}
