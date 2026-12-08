package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

type recoveryAgentHTTPRepository struct {
	Repository
	FleetRepository
	registeredEvidence protocol.RegistrationRecoveryEvidence
	registrationID     string
	keyID              string
	completion         protocol.RegistrationRecoveryCompletion
}

func (r *recoveryAgentHTTPRepository) AgentIdentity(context.Context, string) (store.AgentKey, error) {
	return store.AgentKey{}, store.ErrUnauthorized
}

func (r *recoveryAgentHTTPRepository) RecordRegistrationRecoveryEvidence(_ context.Context, evidence protocol.RegistrationRecoveryEvidence) error {
	r.registeredEvidence = evidence
	return nil
}

func (r *recoveryAgentHTTPRepository) RegistrationRecoveryAuthorization(_ context.Context, registrationID, keyID string) (store.RegistrationRecoveryBundle, error) {
	r.registrationID, r.keyID = registrationID, keyID
	return store.RegistrationRecoveryBundle{}, nil
}

func (r *recoveryAgentHTTPRepository) CompleteRegistrationRecovery(_ context.Context, completion protocol.RegistrationRecoveryCompletion) error {
	r.completion = completion
	return nil
}

func TestPendingRegistrationCanUseOnlyAuthenticatedRecoveryRoutes(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const managedID = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	const oldRegistration = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	const newRegistration = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	const orgID = "55555555-5555-4555-8555-555555555555"
	digest, err := protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: oldRegistration, NewClusterID: newRegistration, ManagedClusterID: managedID,
		ClusterUID: "verified-later-by-local-operator", LeaseResourceVersion: "17", FencingGeneration: 0,
		OperationDigest: digest, ObservedAt: time.Now().UTC(),
	}
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, private)
	if err != nil {
		t.Fatal(err)
	}
	repository := &recoveryAgentHTTPRepository{}
	handler := NewWithOptions(repository, "unit-test-bootstrap-token-with-sufficient-length", "Kordex", slog.Default(), Options{})
	request := func(method, path string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		var body []byte
		if payload != nil {
			body, err = json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
		}
		r := httptest.NewRequest(method, "https://hub.example"+path, strings.NewReader(string(body)))
		if payload != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		protocol.Sign(r, newRegistration, private, body, time.Now())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if response := request("POST", "/v1/agent/registration-recovery/evidence", evidence); response.Code != 202 {
		t.Fatalf("pending identity could not submit signed recovery evidence: status=%d body=%s", response.Code, response.Body.String())
	}
	if repository.registeredEvidence.NewIdentityKeyID != protocol.KeyID(public) || repository.registeredEvidence.ManagedClusterID != managedID {
		t.Fatal("recovery evidence handler did not preserve the pending key and permanent cluster binding")
	}
	if response := request("GET", "/v1/agent/registration-recovery/authorization", nil); response.Code != 200 {
		t.Fatalf("pending identity could not retrieve recovery authorization: status=%d body=%s", response.Code, response.Body.String())
	}
	if repository.registrationID != newRegistration || repository.keyID != protocol.KeyID(public) {
		t.Fatal("recovery authorization lookup was not scoped to the pending registration key")
	}
	completion := protocol.RegistrationRecoveryCompletion{
		RecoveryID: store.NewID(), NewClusterID: newRegistration, ManagedClusterID: managedID,
		NewIdentityKeyID: protocol.KeyID(public), ClusterUID: evidence.ClusterUID,
		LeaseResourceVersion: "18", FencingGeneration: 1,
	}
	_, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	completion.TransferReceipt, err = protocol.SignRegistrationRecoveryTransfer(protocol.RegistrationRecoveryTransferReceipt{
		RecoveryID: completion.RecoveryID, OrganizationID: orgID, ManagedClusterID: managedID,
		OldRegistrationID: oldRegistration, NewRegistrationID: newRegistration, NewIdentityKeyID: completion.NewIdentityKeyID,
		ClusterUID: completion.ClusterUID, ExpectedLeaseResourceVersion: evidence.LeaseResourceVersion,
		LeaseResourceVersion: completion.LeaseResourceVersion, ExpectedFencingGeneration: 0, FencingGeneration: 1,
		OperationDigest: evidence.OperationDigest, TransferredAt: time.Now().UTC(),
	}, operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if response := request("POST", "/v1/agent/registration-recovery/complete", completion); response.Code != 200 {
		t.Fatalf("pending identity could not report authenticated transfer completion: status=%d body=%s", response.Code, response.Body.String())
	}
	if repository.completion != completion {
		t.Fatal("completion handler changed the authenticated replacement identity")
	}
	if response := request("GET", "/v1/agent/identity", nil); response.Code != 401 {
		t.Fatalf("pending identity received ordinary agent authority: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRegistrationRecoveryRoutesRequireOperatorAndIndependentApprover(t *testing.T) {
	initiate := httptest.NewRequest("POST", "/", nil)
	initiate.Pattern = "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries"
	approve := httptest.NewRequest("POST", "/", nil)
	approve.Pattern = "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/approve"
	review := httptest.NewRequest("GET", "/", nil)
	review.Pattern = "GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}"
	operatorKey := httptest.NewRequest("PUT", "/", nil)
	operatorKey.Pattern = "PUT /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key"
	cancel := httptest.NewRequest("POST", "/", nil)
	cancel.Pattern = "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/cancel"
	if !authorizedRoute(initiate, "operator") || authorizedRoute(initiate, "viewer") || authorizedRoute(initiate, "approver") {
		t.Fatal("recovery initiation must be operator-authorized")
	}
	if !authorizedRoute(approve, "approver") || authorizedRoute(approve, "operator") || authorizedRoute(approve, "viewer") {
		t.Fatal("recovery approval must be restricted to approvers")
	}
	if !authorizedRoute(review, "viewer") {
		t.Fatal("recovery evidence must be available for review before approval")
	}
	if !authorizedRoute(operatorKey, "administrator") || authorizedRoute(operatorKey, "operator") {
		t.Fatal("local recovery signer key must be pinned only by an organization administrator")
	}
	if !authorizedRoute(cancel, "operator") || authorizedRoute(cancel, "approver") {
		t.Fatal("only the recovery initiator's operator role can withdraw pending recovery")
	}
}
