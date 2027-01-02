package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

func TestHubRegistrationTransferRelinquishesThenImportsIdempotently(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("disposable database required in CI")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	source, err := openIsolatedRecoveryDatabase(t, ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	destination, err := openIsolatedRecoveryDatabase(t, ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = destination.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	request := store.NewID()
	sourceOrg, err := source.CreateOrganization(ctx, "source-"+store.NewID(), "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = source.Pool.Exec(ctx, `UPDATE organizations SET recovery_approval_mode=$2 WHERE id=$1`, sourceOrg.ID, store.RecoveryApprovalSingleOwner); err != nil {
		t.Fatal(err)
	}
	sourceSite, err := source.CreateSite(ctx, sourceOrg.ID, "source-site", "test", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	sourceFleet, err := source.CreateFleet(ctx, sourceOrg.ID, "source-fleet", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	sourceCluster, err := source.CreateCluster(ctx, store.Cluster{OrganizationID: sourceOrg.ID, FleetID: sourceFleet.ID, SiteID: sourceSite.ID, Name: "source-cluster", Provider: "self-managed"}, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.SetMembership(ctx, sourceOrg.ID, "initiator", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	if err = source.SetMembership(ctx, sourceOrg.ID, "approver", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	opPublic, opPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.RegisterRegistrationRecoveryOperatorKey(ctx, sourceOrg.ID, sourceCluster.ID, "initiator", "oidc:initiator", request, opPublic); err != nil {
		t.Fatal(err)
	}
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := source.IssueEnrollment(ctx, sourceOrg.ID, sourceCluster.ID, "initiator", request)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := protocol.Enrollment{ClusterID: sourceCluster.ID, ClusterUID: "transfer-cluster-uid", Token: token.Token, PublicKey: protocol.EncodeKey(oldPublic)}
	enrollment.Proof = protocol.Proof(oldPrivate, protocol.EnrollmentMessage(enrollment))
	if _, err = source.EnrollAgent(ctx, enrollment, request); err != nil {
		t.Fatal(err)
	}
	operationDigest, err := protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: sourceCluster.ID, NewClusterID: store.NewID(), ManagedClusterID: sourceCluster.ID,
		ClusterUID: "transfer-cluster-uid", LeaseResourceVersion: "17", FencingGeneration: 0,
		OperationDigest: operationDigest, ObservedAt: time.Now().UTC(),
	}
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = source.RecordRegistrationRecoveryEvidence(ctx, evidence, store.NewID()); err != nil {
		t.Fatal(err)
	}
	sourceHubPublic, sourceHubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	destinationHubPublic, destinationHubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := source.InitiateHubRegistrationTransfer(ctx, sourceOrg.ID, sourceCluster.ID, protocol.KeyID(destinationHubPublic), "initiator", "oidc:initiator", request, sourceHubPublic)
	if !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("deployment-wide two-person lock accepted a single-owner organization policy: %v", err)
	}
	source.RequireTwoPersonRecovery = false // Explicit personal/development deployment opt-in.
	pending, err = source.InitiateHubRegistrationTransfer(ctx, sourceOrg.ID, sourceCluster.ID, protocol.KeyID(destinationHubPublic), "initiator", "oidc:initiator", request, sourceHubPublic)
	if err != nil {
		t.Fatal(err)
	}
	if pending.State != "PendingApproval" || pending.NewRegistrationID != evidence.NewClusterID {
		t.Fatalf("unexpected source transfer request: %+v", pending)
	}
	if _, err = source.SetRecoveryApprovalMode(ctx, sourceOrg.ID, "initiator", "oidc:initiator", request, store.RecoveryApprovalSingleOwner, store.RecoveryApprovalTwoPerson, "test policy mutation during active transfer"); !errors.Is(err, store.ErrRecoveryActionsPending) {
		t.Fatalf("governance profile changed while source transfer was pending: %v", err)
	}
	relinquished, err := source.ApproveHubRegistrationTransfer(ctx, sourceOrg.ID, sourceCluster.ID, pending.ID, "initiator", "oidc:initiator", request, sourceHubPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if relinquished.State != "Relinquished" || relinquished.Release == nil || relinquished.Release.Release.SourceRetirementID == "" {
		t.Fatalf("source authority was not durably relinquished: %+v", relinquished)
	}
	sourceReleaseNonce := store.NewID()
	if _, err = source.PendingSourceHubRegistrationTransfer(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, sourceReleaseNonce); err != nil {
		t.Fatalf("replacement Agent could not retrieve its source release: %v", err)
	}
	if _, err = source.PendingSourceHubRegistrationTransfer(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, sourceReleaseNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("source release request replay was not rejected: %v", err)
	}
	if relinquished.Release.Release.ApprovalPolicy != protocol.RegistrationTransferSingleOwner || relinquished.Release.Release.InitiatedBy != "oidc:initiator" || relinquished.Release.Release.ApprovedBy != "oidc:initiator" {
		t.Fatalf("single-owner source governance was not bound into signed release: %+v", relinquished.Release.Release)
	}
	if _, err = source.AgentIdentity(ctx, sourceCluster.ID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("source credential remained authorized after relinquishment: %v", err)
	}

	destinationOrg, err := destination.CreateOrganization(ctx, "destination-"+store.NewID(), "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = destination.Pool.Exec(ctx, `UPDATE organizations SET recovery_approval_mode=$2 WHERE id=$1`, destinationOrg.ID, store.RecoveryApprovalSingleOwner); err != nil {
		t.Fatal(err)
	}
	destinationSite, err := destination.CreateSite(ctx, destinationOrg.ID, "destination-site", "test", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	destinationFleet, err := destination.CreateFleet(ctx, destinationOrg.ID, "destination-fleet", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	if err = destination.SetMembership(ctx, destinationOrg.ID, "owner", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	if err = destination.SetMembership(ctx, destinationOrg.ID, "reviewer", "administrator", "test", request); err != nil {
		t.Fatal(err)
	}
	missingHistoryClusterID := store.NewID()
	missingHistoryPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = destination.Pool.Exec(ctx, `INSERT INTO clusters(id,organization_id,fleet_id,site_id,name,provider,recovery_operator_public_key)
VALUES($1,$2,$3,$4,'missing-history-probe','self-managed',$5)`, missingHistoryClusterID, destinationOrg.ID, destinationFleet.ID, destinationSite.ID, []byte(missingHistoryPublic)); err == nil {
		t.Fatal("database accepted a pinned recovery Operator key without a lifecycle row at transaction commit")
	}
	var missingHistoryClusterPersisted bool
	if err = destination.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM clusters WHERE id=$1)`, missingHistoryClusterID).Scan(&missingHistoryClusterPersisted); err != nil || missingHistoryClusterPersisted {
		t.Fatalf("failed pinned-key insert left a cluster row: exists=%t err=%v", missingHistoryClusterPersisted, err)
	}
	now := time.Now().UTC()
	consent, err := protocol.SignRegistrationTransferOperatorConsent(*relinquished.Release, protocol.RegistrationTransferOperatorConsent{
		TransferID: pending.ID, ManagedClusterID: sourceCluster.ID, ClusterUID: "transfer-cluster-uid",
		ObservedHolderID: sourceCluster.ID, LeaseResourceVersion: evidence.LeaseResourceVersion,
		FencingGeneration: 0, OperationDigest: operationDigest, ObservedAt: now,
	}, opPrivate, sourceHubPublic, protocol.KeyID(destinationHubPublic), now)
	if err != nil {
		t.Fatal(err)
	}
	consentNonce := store.NewID()
	if err = source.RecordHubRegistrationTransferConsent(ctx, pending.ID, store.NewID(), evidence.NewIdentityKeyID, consent, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("Operator consent was accepted under a mismatched candidate registration: %v", err)
	}
	if err = source.RecordHubRegistrationTransferConsent(ctx, pending.ID, evidence.NewClusterID, evidence.NewIdentityKeyID, consent, consentNonce); err != nil {
		t.Fatalf("source rejected fresh Operator transfer consent: %v", err)
	}
	if err = source.RecordHubRegistrationTransferConsent(ctx, pending.ID, evidence.NewClusterID, evidence.NewIdentityKeyID, consent, consentNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("Operator transfer consent request replay was not rejected: %v", err)
	}
	if err = source.RecordHubRegistrationTransferConsent(ctx, pending.ID, evidence.NewClusterID, evidence.NewIdentityKeyID, consent, store.NewID()); err != nil {
		t.Fatalf("fresh-nonce identical Operator consent retry was not idempotent: %v", err)
	}
	if _, _, err = destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"migrated-cluster", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(destinationHubPublic)); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("deployment-wide two-person lock accepted a single-owner destination policy: %v", err)
	}
	destination.RequireTwoPersonRecovery = false // Explicit personal/development deployment opt-in.
	if _, err = destination.Pool.Exec(ctx, `CREATE FUNCTION fail_test_transfer_import() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected import failure'; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err = destination.Pool.Exec(ctx, `CREATE TRIGGER test_fail_transfer_import BEFORE INSERT ON hub_registration_transfers FOR EACH ROW EXECUTE FUNCTION fail_test_transfer_import()`); err != nil {
		t.Fatal(err)
	}
	if _, _, err = destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"migrated-cluster", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(destinationHubPublic)); err == nil {
		t.Fatal("injected transfer import failure unexpectedly committed")
	}
	var partialClusterRows, partialKeyRows, partialTransferRows int
	if err = destination.Pool.QueryRow(ctx, `SELECT
(SELECT count(*) FROM clusters WHERE id=$1),
(SELECT count(*) FROM cluster_recovery_operator_keys WHERE cluster_id=$1),
(SELECT count(*) FROM hub_registration_transfers WHERE transfer_id=$2)`, sourceCluster.ID, pending.ID).Scan(&partialClusterRows, &partialKeyRows, &partialTransferRows); err != nil || partialClusterRows != 0 || partialKeyRows != 0 || partialTransferRows != 0 {
		t.Fatalf("failed transfer import left partial registration/key state: cluster=%d key=%d transfer=%d err=%v", partialClusterRows, partialKeyRows, partialTransferRows, err)
	}
	if _, err = destination.Pool.Exec(ctx, `DROP TRIGGER test_fail_transfer_import ON hub_registration_transfers`); err != nil {
		t.Fatal(err)
	}
	if _, err = destination.Pool.Exec(ctx, `DROP FUNCTION fail_test_transfer_import()`); err != nil {
		t.Fatal(err)
	}
	imported, destinationTransfer, err := destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"migrated-cluster", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(destinationHubPublic))
	if err != nil {
		t.Fatal(err)
	}
	if imported.ID != sourceCluster.ID || imported.ClusterUID == nil || *imported.ClusterUID != "transfer-cluster-uid" || destinationTransfer.State != "Imported" {
		t.Fatalf("destination did not preserve permanent cluster identity: cluster=%+v transfer=%+v", imported, destinationTransfer)
	}
	var importedKeyID, importedKeyState string
	var importedKeyGeneration int64
	if err = destination.Pool.QueryRow(ctx, `SELECT key_id,state,generation FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND state='Active'`, imported.ID).Scan(&importedKeyID, &importedKeyState, &importedKeyGeneration); err != nil || importedKeyID != protocol.KeyID(opPublic) || importedKeyState != "Active" || importedKeyGeneration != 1 {
		t.Fatalf("transfer import did not atomically establish generation-one recovery key state: key=%q state=%q generation=%d err=%v", importedKeyID, importedKeyState, importedKeyGeneration, err)
	}
	// Concurrent exact retries serialize through the existing organization
	// transaction lock and must return the same transfer without creating a
	// second active key generation.
	type importRetry struct {
		cluster  store.Cluster
		transfer store.HubRegistrationTransfer
		err      error
	}
	const concurrentImportRetries = 3
	retryResults := make(chan importRetry, concurrentImportRetries)
	var retryWG sync.WaitGroup
	for i := 0; i < concurrentImportRetries; i++ {
		retryWG.Add(1)
		go func() {
			defer retryWG.Done()
			c, tr, retryErr := destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
				"migrated-cluster", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(destinationHubPublic))
			retryResults <- importRetry{cluster: c, transfer: tr, err: retryErr}
		}()
	}
	retryWG.Wait()
	close(retryResults)
	for retry := range retryResults {
		if retry.err != nil || retry.cluster.ID != imported.ID || retry.transfer.ID != destinationTransfer.ID {
			t.Fatalf("concurrent exact transfer retry diverged: cluster=%+v transfer=%+v err=%v", retry.cluster, retry.transfer, retry.err)
		}
	}
	var activeImportedKeys int
	if err = destination.Pool.QueryRow(ctx, `SELECT count(*) FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND state='Active'`, imported.ID).Scan(&activeImportedKeys); err != nil || activeImportedKeys != 1 {
		t.Fatalf("concurrent import retries changed active recovery key count: count=%d err=%v", activeImportedKeys, err)
	}
	if _, err = destination.AgentIdentity(ctx, sourceCluster.ID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("source credential authenticated at destination: %v", err)
	}
	if _, err = destination.AgentIdentity(ctx, evidence.NewClusterID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("unapproved destination candidate authenticated: %v", err)
	}
	destinationNow := time.Now().UTC()
	destination.Clock = func() time.Time { return destinationNow }
	if _, err = destination.SetRecoveryApprovalMode(ctx, destinationOrg.ID, "owner", "oidc:owner", request, store.RecoveryApprovalSingleOwner, store.RecoveryApprovalTwoPerson, "test policy mutation during imported transfer"); !errors.Is(err, store.ErrRecoveryActionsPending) {
		t.Fatalf("governance profile changed while destination transfer was pending: %v", err)
	}
	authorized, err := destination.AuthorizeHubRegistrationTransfer(ctx, destinationOrg.ID, destinationTransfer.ID,
		"owner", "oidc:owner", request, destinationHubPrivate)
	if err != nil || authorized.Authorization == nil || authorized.State != "Imported" {
		t.Fatalf("destination approval did not issue a signed short-lived authorization: transfer=%+v err=%v", authorized, err)
	}
	if authorized.Authorization.Authorization.ApprovalPolicy != protocol.RegistrationTransferSingleOwner || authorized.Authorization.Authorization.ImportedBy != "oidc:owner" || authorized.Authorization.Authorization.AuthorizedBy != "oidc:owner" {
		t.Fatalf("single-owner destination governance was not bound into authorization: %+v", authorized.Authorization.Authorization)
	}
	firstAuthorization := *authorized.Authorization
	destinationNow = destinationNow.Add(protocol.RegistrationTransferAuthLifetime + time.Second)
	destinationAuthorizationNonce := store.NewID()
	renewed, err := destination.PendingDestinationHubRegistrationTransfer(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, destinationHubPrivate, destinationAuthorizationNonce)
	if err != nil || renewed.Authorization == nil || renewed.DestinationHubPublicKey != protocol.EncodeKey(destinationHubPublic) ||
		renewed.Authorization.Authorization.IssuedAt.Before(firstAuthorization.Authorization.ExpiresAt) || renewed.Authorization.Signature == firstAuthorization.Signature {
		t.Fatalf("expired execution authorization was not safely renewed for the same approved transfer: transfer=%+v err=%v", renewed, err)
	}
	if _, err = destination.PendingDestinationHubRegistrationTransfer(ctx, evidence.NewClusterID, evidence.NewIdentityKeyID, destinationHubPrivate, destinationAuthorizationNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("destination authorization request replay was not rejected: %v", err)
	}
	var archivedAuthorizations int
	if err = destination.Pool.QueryRow(ctx, `SELECT count(*) FROM hub_registration_transfer_authorization_history WHERE transfer_id=$1`, pending.ID).Scan(&archivedAuthorizations); err != nil || archivedAuthorizations != 1 {
		t.Fatalf("authorization renewal did not preserve the previous signed command: history=%d err=%v", archivedAuthorizations, err)
	}
	authDigest, err := protocol.RegistrationTransferAuthorizationDigest(*renewed.Authorization)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := protocol.SignRegistrationTransferOperatorReceipt(protocol.RegistrationTransferOperatorReceipt{
		TransferID: pending.ID, AuthorizationDigest: authDigest, ManagedClusterID: sourceCluster.ID,
		ClusterUID: "transfer-cluster-uid", OldRegistrationID: pending.OldRegistrationID,
		NewRegistrationID: pending.NewRegistrationID, ExpectedLeaseResourceVersion: evidence.LeaseResourceVersion,
		LeaseResourceVersion: "18", ExpectedFencingGeneration: 0, FencingGeneration: 1,
		OperationDigest: operationDigest, TransferredAt: destinationNow.Add(time.Minute),
	}, opPrivate)
	if err != nil {
		t.Fatal(err)
	}
	transferCompletionNonce := store.NewID()
	// A database restore/partial historical import can leave a previously
	// issued authorization paired with missing key-history rows. Its exact
	// retry and the signed receipt must remain blocked before nonce use or Hub
	// fencing advancement, then work again after migration 043 repairs the
	// uniquely evidenced transfer.
	preCompletionGapTx, err := destination.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = preCompletionGapTx.Exec(ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		_ = preCompletionGapTx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err = preCompletionGapTx.Exec(ctx, `DELETE FROM cluster_recovery_operator_keys WHERE cluster_id=$1`, sourceCluster.ID); err != nil {
		_ = preCompletionGapTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = preCompletionGapTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = destination.AuthorizeHubRegistrationTransfer(ctx, destinationOrg.ID, destinationTransfer.ID,
		"reviewer", "oidc:reviewer", store.NewID(), destinationHubPrivate); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("exact retry returned a stored transfer authorization without key-history continuity: %v", err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, transferCompletionNonce); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Hub accepted signed transfer receipt without key-history continuity: %v", err)
	}
	var beforeTransferCompletionFencing int64
	var beforeTransferCompletionState string
	if err = destination.Pool.QueryRow(ctx, `SELECT c.fencing_generation,t.state FROM clusters c JOIN hub_registration_transfers t ON t.cluster_id=c.id WHERE c.id=$1 AND t.transfer_id=$2`, sourceCluster.ID, destinationTransfer.ID).Scan(&beforeTransferCompletionFencing, &beforeTransferCompletionState); err != nil || beforeTransferCompletionFencing != 0 || beforeTransferCompletionState != "Imported" {
		t.Fatalf("rejected transfer receipt changed durable Hub state: fencing=%d transfer=%s err=%v", beforeTransferCompletionFencing, beforeTransferCompletionState, err)
	}
	if _, err = destination.Pool.Exec(ctx, `DELETE FROM schema_migrations WHERE version=43`); err != nil {
		t.Fatal(err)
	}
	if err = destination.Migrate(ctx); err != nil {
		t.Fatalf("migration 043 did not repair a uniquely verified pre-completion transfer: %v", err)
	}
	retriedAuthorization, err := destination.AuthorizeHubRegistrationTransfer(ctx, destinationOrg.ID, destinationTransfer.ID,
		"reviewer", "oidc:reviewer", store.NewID(), destinationHubPrivate)
	if err != nil || retriedAuthorization.Authorization == nil || renewed.Authorization == nil ||
		retriedAuthorization.Authorization.Signature != renewed.Authorization.Signature {
		t.Fatalf("exact authorization retry changed after safe key-state repair: authorization=%+v err=%v", retriedAuthorization.Authorization, err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, store.NewID(), pending.NewIdentityKeyID, destinationHubPublic, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("transfer receipt was accepted under a mismatched candidate registration: %v", err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, transferCompletionNonce); err != nil {
		t.Fatalf("destination rejected valid local Operator transfer receipt: %v", err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, transferCompletionNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("identical transfer-completion request replay was not rejected: %v", err)
	}
	retryNonce := store.NewID()
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, protocol.KeyID(sourceHubPublic), destinationHubPublic, retryNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("applied transfer accepted unrelated signing key: %v", err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, retryNonce); err != nil {
		t.Fatalf("fresh-nonce transfer-completion retry was not idempotent: %v", err)
	}
	if _, err = destination.AgentIdentity(ctx, evidence.NewClusterID); err != nil {
		t.Fatalf("replacement identity did not become active after receipt validation: %v", err)
	}
	if _, err = destination.AgentIdentity(ctx, pending.OldRegistrationID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("obsolete source identity authenticated at destination after apply: %v", err)
	}
	var fencing int64
	if err = destination.Pool.QueryRow(ctx, `SELECT fencing_generation FROM clusters WHERE id=$1`, sourceCluster.ID).Scan(&fencing); err != nil || fencing != 1 {
		t.Fatalf("destination fencing generation was not monotonically advanced: generation=%d err=%v", fencing, err)
	}
	retriedCluster, retriedTransfer, err := destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"migrated-cluster", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(destinationHubPublic))
	if err != nil || retriedCluster.ID != imported.ID || retriedTransfer.ID != destinationTransfer.ID || retriedTransfer.State != "Applied" {
		t.Fatalf("identical transfer retry was not idempotent: cluster=%+v transfer=%+v err=%v", retriedCluster, retriedTransfer, err)
	}
	if err = destination.CompleteHubRegistrationTransfer(ctx, receipt, pending.NewRegistrationID, pending.NewIdentityKeyID, destinationHubPublic, store.NewID()); err != nil {
		t.Fatalf("identical Operator receipt retry was not idempotent: %v", err)
	}
	wrongHub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = destination.ImportHubRegistrationTransfer(ctx, destinationOrg.ID, destinationFleet.ID, destinationSite.ID,
		"wrong-target", "self-managed", "owner", "oidc:owner", request, sourceHubPublic, *relinquished.Release, consent, protocol.KeyID(wrongHub)); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("transfer for another destination was accepted: %v", err)
	}

	// Verify an imported recovery key remains usable for registration recovery
	// and rotation. This also reproduces the historical split-state window by
	// removing the import's key row only after a valid authorization exists.
	destination.Clock = func() time.Time { return time.Now().UTC() }
	_, postTransferPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recoveryEvidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: pending.NewRegistrationID, NewClusterID: store.NewID(), ManagedClusterID: sourceCluster.ID,
		ClusterUID: "transfer-cluster-uid", LeaseResourceVersion: "19", FencingGeneration: 1,
		OperationDigest: operationDigest, ObservedAt: time.Now().UTC(),
	}
	recoveryEvidence, err = protocol.SignRegistrationRecoveryNewIdentity(recoveryEvidence, postTransferPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = destination.RecordRegistrationRecoveryEvidence(ctx, recoveryEvidence, store.NewID()); err != nil {
		t.Fatalf("record post-transfer recovery evidence: %v", err)
	}
	recovery, err := destination.InitiateRegistrationRecovery(ctx, destinationOrg.ID, sourceCluster.ID, "owner", protocol.RecoveryModeIndependent, store.NewID())
	if err != nil {
		t.Fatalf("initiate post-transfer recovery: %v", err)
	}
	signedRecoveryAuthorization, _, err := destination.ApproveRegistrationRecovery(ctx, destinationOrg.ID, sourceCluster.ID, recovery.ID, "owner", store.NewID(), destinationHubPrivate)
	if err != nil {
		t.Fatalf("approve post-transfer recovery: %v", err)
	}
	var recoveryAuthorization protocol.RegistrationRecoveryAuthorization
	if err = json.Unmarshal([]byte(signedRecoveryAuthorization.Authorization), &recoveryAuthorization); err != nil {
		t.Fatal(err)
	}
	localRecoveryReceipt, err := protocol.SignRegistrationRecoveryTransfer(protocol.RegistrationRecoveryTransferReceipt{
		RecoveryID: recovery.ID, OrganizationID: destinationOrg.ID, ManagedClusterID: sourceCluster.ID,
		OldRegistrationID: recoveryAuthorization.OldClusterID, NewRegistrationID: recoveryEvidence.NewClusterID,
		NewIdentityKeyID: recoveryEvidence.NewIdentityKeyID, ClusterUID: recoveryEvidence.ClusterUID,
		ExpectedLeaseResourceVersion: recoveryAuthorization.ExpectedLeaseVersion, LeaseResourceVersion: "20",
		ExpectedFencingGeneration: recoveryAuthorization.ExpectedFencingGeneration, FencingGeneration: recoveryAuthorization.NewFencingGeneration,
		OperationDigest: recoveryAuthorization.OperationDigest, TransferredAt: time.Now().UTC(),
	}, opPrivate)
	if err != nil {
		t.Fatal(err)
	}
	rotatedPublic, rotatedPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rotationRequest := store.NewID()
	pop, err := protocol.SignRecoveryOperatorKeyPoP(protocol.RecoveryOperatorKeyProofOfPossession{
		Version: protocol.Version, OrganizationID: destinationOrg.ID, ClusterID: sourceCluster.ID,
		OldKeyID: protocol.KeyID(opPublic), NewKeyID: protocol.KeyID(rotatedPublic), NewGeneration: 2, RequestID: rotationRequest,
	}, rotatedPrivate)
	if err != nil {
		t.Fatal(err)
	}
	legacyTx, err := destination.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = legacyTx.Exec(ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		_ = legacyTx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err = legacyTx.Exec(ctx, `DELETE FROM cluster_recovery_operator_keys WHERE cluster_id=$1`, sourceCluster.ID); err != nil {
		_ = legacyTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = legacyTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	missingKeyHistory, err := destination.ListRecoveryOperatorKeys(ctx, destinationOrg.ID, sourceCluster.ID)
	if err != nil || len(missingKeyHistory) != 0 {
		t.Fatalf("legacy imported registration did not expose its missing recovery-key readiness evidence: keys=%+v err=%v", missingKeyHistory, err)
	}
	if _, err = destination.RegistrationRecoveryAuthorization(ctx, recoveryEvidence.NewClusterID, recoveryEvidence.NewIdentityKeyID, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Hub issued a recovery authorization bundle without the imported key-state row: %v", err)
	}
	if _, _, err = destination.ApproveRegistrationRecovery(ctx, destinationOrg.ID, sourceCluster.ID, recovery.ID, "owner", store.NewID(), destinationHubPrivate); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Hub issued/reused a local fencing authorization without imported key history: %v", err)
	}
	completion := protocol.RegistrationRecoveryCompletion{
		RecoveryID: recovery.ID, NewClusterID: recoveryEvidence.NewClusterID, ManagedClusterID: sourceCluster.ID,
		NewIdentityKeyID: recoveryEvidence.NewIdentityKeyID, ClusterUID: recoveryEvidence.ClusterUID,
		LeaseResourceVersion: "20", FencingGeneration: 2, TransferReceipt: localRecoveryReceipt,
	}
	completionNonce := store.NewID()
	if err = destination.CompleteRegistrationRecovery(ctx, completion, recoveryEvidence.NewIdentityKeyID, completionNonce); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Hub accepted local Operator fencing receipt without recovery-key history: %v", err)
	}
	var fencingAfterRejectedReceipt int64
	var recoveryStateAfterRejectedReceipt string
	if err = destination.Pool.QueryRow(ctx, `SELECT c.fencing_generation,r.state FROM clusters c JOIN registration_recoveries r ON r.cluster_id=c.id WHERE c.id=$1 AND r.id=$2`, sourceCluster.ID, recovery.ID).Scan(&fencingAfterRejectedReceipt, &recoveryStateAfterRejectedReceipt); err != nil || fencingAfterRejectedReceipt != 1 || recoveryStateAfterRejectedReceipt != "Authorized" {
		t.Fatalf("rejected completion changed Hub state: fencing=%d recovery=%s err=%v", fencingAfterRejectedReceipt, recoveryStateAfterRejectedReceipt, err)
	}
	if _, err = destination.InitiateRecoveryOperatorKeyRotation(ctx, destinationOrg.ID, sourceCluster.ID, "owner", "oidc:owner", rotationRequest, rotatedPublic, pop, "post-transfer recovery key rotation"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("recovery key rotation remained ready with incomplete imported key history: %v", err)
	}
	// Reopen only migration 043's version slot to model a historical database
	// that had the defective imported rows before the forward repair existed.
	if _, err = destination.Pool.Exec(ctx, `DELETE FROM schema_migrations WHERE version=43`); err != nil {
		t.Fatal(err)
	}
	if err = destination.Migrate(ctx); err != nil {
		t.Fatalf("migration 043 did not repair uniquely evidenced imported key state: %v", err)
	}
	if err = destination.Migrate(ctx); err != nil {
		t.Fatalf("repeated migration call failed: %v", err)
	}
	var reconciliationOutcome, reconciliationReason string
	if err = destination.Pool.QueryRow(ctx, `SELECT outcome,reason_code FROM hub_transfer_recovery_key_reconciliation WHERE cluster_id=$1`, sourceCluster.ID).Scan(&reconciliationOutcome, &reconciliationReason); err != nil || reconciliationOutcome != "Repaired" || reconciliationReason != "verified_import_repaired" {
		t.Fatalf("migration did not retain repair provenance: outcome=%s reason=%s err=%v", reconciliationOutcome, reconciliationReason, err)
	}
	// The rejected pre-repair attempt must not consume its Agent nonce because
	// key-state prerequisites are checked before replay reservation. The same
	// exact request can therefore recover after the forward repair commits.
	successfulRecoveryNonce := completionNonce
	if err = destination.CompleteRegistrationRecovery(ctx, completion, recoveryEvidence.NewIdentityKeyID, successfulRecoveryNonce); err != nil {
		t.Fatalf("valid local recovery receipt did not complete after forward repair: %v", err)
	}
	if err = destination.CompleteRegistrationRecovery(ctx, completion, recoveryEvidence.NewIdentityKeyID, successfulRecoveryNonce); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("replayed recovery nonce was not rejected: %v", err)
	}
	rotation, err := destination.InitiateRecoveryOperatorKeyRotation(ctx, destinationOrg.ID, sourceCluster.ID, "owner", "oidc:owner", rotationRequest, rotatedPublic, pop, "post-transfer recovery key rotation")
	if err != nil || rotation.NewGeneration != 2 {
		t.Fatalf("recovery key rotation after Hub transfer/recovery failed: rotation=%+v err=%v", rotation, err)
	}
	rotated, err := destination.ApproveRecoveryOperatorKeyRotation(ctx, destinationOrg.ID, sourceCluster.ID, rotation.ID, "reviewer", "oidc:reviewer", store.NewID())
	if err != nil || rotated.State != "Rotated" {
		t.Fatalf("independently approved recovery key rotation after Hub transfer failed: rotation=%+v err=%v", rotated, err)
	}
	var activeKeyID string
	var activeGeneration int64
	if err = destination.Pool.QueryRow(ctx, `SELECT key_id,generation FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND state='Active'`, sourceCluster.ID).Scan(&activeKeyID, &activeGeneration); err != nil || activeKeyID != protocol.KeyID(rotatedPublic) || activeGeneration != 2 {
		t.Fatalf("rotation after Hub transfer did not preserve generation history: key=%s generation=%d err=%v", activeKeyID, activeGeneration, err)
	}

	// Migration negative controls: ambiguous transfer provenance and existing
	// revoked history are quarantined, never interpreted as permission to
	// manufacture or reactivate a key record.
	ambiguousClusterID, revokedClusterID, completeHistoryClusterID, conflictingKeyClusterID := store.NewID(), store.NewID(), store.NewID(), store.NewID()
	ambiguousPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	revokedPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	completeHistoryPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	conflictingHistoryPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	conflictingPinnedPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedCluster := func(id, name, uid string, public ed25519.PublicKey) {
		t.Helper()
		seedTx, beginErr := destination.Pool.Begin(ctx)
		if beginErr != nil {
			t.Fatal(beginErr)
		}
		if _, beginErr = seedTx.Exec(ctx, `INSERT INTO clusters(id,organization_id,fleet_id,site_id,name,provider,cluster_uid,recovery_operator_public_key)
VALUES($1,$2,$3,$4,$5,'self-managed',$6,$7)`, id, destinationOrg.ID, destinationFleet.ID, destinationSite.ID, name, uid, []byte(public)); beginErr != nil {
			_ = seedTx.Rollback(ctx)
			t.Fatal(beginErr)
		}
		if _, beginErr = seedTx.Exec(ctx, `INSERT INTO cluster_recovery_operator_keys(cluster_id,organization_id,generation,key_id,public_key,state,registered_by)
VALUES($1,$2,1,$3,$4,'Active','test-fixture')`, id, destinationOrg.ID, protocol.KeyID(public), []byte(public)); beginErr != nil {
			_ = seedTx.Rollback(ctx)
			t.Fatal(beginErr)
		}
		if beginErr = seedTx.Commit(ctx); beginErr != nil {
			t.Fatal(beginErr)
		}
	}
	seedCluster(ambiguousClusterID, "ambiguous-import-probe", "ambiguous-import-uid", ambiguousPublic)
	seedCluster(revokedClusterID, "revoked-import-probe", "revoked-import-uid", revokedPublic)
	seedCluster(completeHistoryClusterID, "complete-history-probe", "complete-history-uid", completeHistoryPublic)
	seedCluster(conflictingKeyClusterID, "conflicting-history-probe", "conflicting-history-uid", conflictingHistoryPublic)
	corruptTx, err := destination.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = corruptTx.Exec(ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		_ = corruptTx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err = corruptTx.Exec(ctx, `DELETE FROM cluster_recovery_operator_keys WHERE cluster_id=$1`, ambiguousClusterID); err != nil {
		_ = corruptTx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err = corruptTx.Exec(ctx, `UPDATE cluster_recovery_operator_keys SET state='Revoked',revoked_at=transaction_timestamp(),revoked_by='test-fixture',revocation_reason='preserve revoked history' WHERE cluster_id=$1`, revokedClusterID); err != nil {
		_ = corruptTx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err = corruptTx.Exec(ctx, `UPDATE clusters SET recovery_operator_public_key=$2 WHERE id=$1`, conflictingKeyClusterID, []byte(conflictingPinnedPublic)); err != nil {
		_ = corruptTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = corruptTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	cloneAppliedTransfer := func(clusterID, newRegistrationID string) {
		t.Helper()
		_, cloneErr := destination.Pool.Exec(ctx, `INSERT INTO hub_registration_transfers(
transfer_id,organization_id,cluster_id,direction,state,destination_hub_key_id,old_registration_id,new_registration_id,
new_identity_key_id,new_identity_public_key,source_hub_key_id,source_hub_public_key,source_release,operator_consent,
operator_receipt,applied_at,initiated_by,approval_policy)
SELECT $1,organization_id,$2,'Destination','Applied',destination_hub_key_id,old_registration_id,$3,
new_identity_key_id,new_identity_public_key,source_hub_key_id,source_hub_public_key,source_release,operator_consent,
operator_receipt,transaction_timestamp(),initiated_by,approval_policy
FROM hub_registration_transfers WHERE transfer_id=$4`, store.NewID(), clusterID, newRegistrationID, pending.ID)
		if cloneErr != nil {
			t.Fatal(cloneErr)
		}
	}
	cloneAppliedTransfer(ambiguousClusterID, store.NewID())
	cloneAppliedTransfer(ambiguousClusterID, store.NewID())
	cloneAppliedTransfer(revokedClusterID, store.NewID())
	// Multiple historical transfer rows must not multiply-count one valid key
	// generation and incorrectly classify complete lifecycle history as broken.
	cloneAppliedTransfer(completeHistoryClusterID, store.NewID())
	cloneAppliedTransfer(completeHistoryClusterID, store.NewID())
	cloneAppliedTransfer(conflictingKeyClusterID, store.NewID())
	if _, err = destination.Pool.Exec(ctx, `DELETE FROM schema_migrations WHERE version=43`); err != nil {
		t.Fatal(err)
	}
	if err = destination.Migrate(ctx); err != nil {
		t.Fatalf("migration rejected safe quarantine of ambiguous/conflicting history: %v", err)
	}
	for clusterID, wantReason := range map[string]string{
		ambiguousClusterID:      "ambiguous_transfer_provenance",
		revokedClusterID:        "existing_key_history",
		conflictingKeyClusterID: "existing_key_history",
	} {
		var outcome, reason string
		if err = destination.Pool.QueryRow(ctx, `SELECT outcome,reason_code FROM hub_transfer_recovery_key_reconciliation WHERE cluster_id=$1`, clusterID).Scan(&outcome, &reason); err != nil || outcome != "Blocked" || reason != wantReason {
			t.Fatalf("migration did not quarantine conflicted import %s: outcome=%s reason=%s err=%v", clusterID, outcome, reason, err)
		}
	}
	var completeHistoryReconciliation int
	if err = destination.Pool.QueryRow(ctx, `SELECT count(*) FROM hub_transfer_recovery_key_reconciliation WHERE cluster_id=$1`, completeHistoryClusterID).Scan(&completeHistoryReconciliation); err != nil || completeHistoryReconciliation != 0 {
		t.Fatalf("migration misclassified complete existing key history with multiple transfer rows: reconciliation=%d err=%v", completeHistoryReconciliation, err)
	}
	var resurrected, revokedRows int
	if err = destination.Pool.QueryRow(ctx, `SELECT
(SELECT count(*) FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND state='Active'),
(SELECT count(*) FROM cluster_recovery_operator_keys WHERE cluster_id=$2 AND state='Revoked')`, ambiguousClusterID, revokedClusterID).Scan(&resurrected, &revokedRows); err != nil || resurrected != 0 || revokedRows != 1 {
		t.Fatalf("migration created/revived conflicting authorization history: active=%d preservedRevoked=%d err=%v", resurrected, revokedRows, err)
	}
	var conflictingActiveKeys, matchingConflictingKeys int
	if err = destination.Pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE public_key=$2) FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND state='Active'`, conflictingKeyClusterID, []byte(conflictingPinnedPublic)).Scan(&conflictingActiveKeys, &matchingConflictingKeys); err != nil || conflictingActiveKeys != 1 || matchingConflictingKeys != 0 {
		t.Fatalf("migration modified conflicting recovery-key fingerprint history: active=%d matchingPinned=%d err=%v", conflictingActiveKeys, matchingConflictingKeys, err)
	}
	var importAuditRows, recoveryAuditRows int
	if err = destination.Pool.QueryRow(ctx, `SELECT
count(*) FILTER (WHERE action='cluster.hub_transfer_imported'),
count(*) FILTER (WHERE action='registration_recovery.applied')
FROM audit_events WHERE organization_id=$1 AND resource_id=$2`, destinationOrg.ID, sourceCluster.ID).Scan(&importAuditRows, &recoveryAuditRows); err != nil || importAuditRows != 1 || recoveryAuditRows != 1 {
		t.Fatalf("transfer ownership or recovery audit evidence was not retained: imports=%d recoveries=%d err=%v", importAuditRows, recoveryAuditRows, err)
	}
}
