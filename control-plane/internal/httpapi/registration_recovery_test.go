package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

type registrationRecoveryIdentityVerifier map[string]string

func (v registrationRecoveryIdentityVerifier) Verify(_ context.Context, token string) (string, error) {
	subject, ok := v[token]
	if !ok {
		return "", errors.New("invalid test token")
	}
	return subject, nil
}

type registrationRecoveryIdentityRepository struct {
	Repository
	FleetRepository
	RegistrationRecoveryRepository
	roles           map[string]string
	gotSubject      string
	gotActor        string
	activeRecovery  store.RegistrationRecoveryReview
	hasActive       bool
	retirementCalls int
}

func (r *registrationRecoveryIdentityRepository) Membership(_ context.Context, _, subject string) (string, error) {
	if role := r.roles[subject]; role != "" {
		return role, nil
	}
	return "", store.ErrUnauthorized
}
func (r *registrationRecoveryIdentityRepository) IsTokenRevoked(context.Context, []byte) (bool, error) {
	return false, nil
}
func (r *registrationRecoveryIdentityRepository) RevokeToken(context.Context, []byte, time.Time, string, string) error {
	return nil
}

func (r *registrationRecoveryIdentityRepository) RegisterRegistrationRecoveryOperatorKey(_ context.Context, _, _, subject, actor, _ string, _ ed25519.PublicKey) error {
	r.gotSubject, r.gotActor = subject, actor
	return nil
}

func (r *registrationRecoveryIdentityRepository) GetActiveRegistrationRecovery(context.Context, string, string) (store.RegistrationRecoveryReview, bool, error) {
	return r.activeRecovery, r.hasActive, nil
}

func (r *registrationRecoveryIdentityRepository) RetireUnboundRegistrationRecoveryCandidates(context.Context, string, string, string, string, string) (int, error) {
	r.retirementCalls++
	return 1, nil
}

func TestRegistrationRecoveryCandidateRetirementRequiresStrongStepUpBeforeMutation(t *testing.T) {
	const subject = "verified-operator"
	const organization = "55555555-5555-4555-8555-555555555555"
	const cluster = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	repo := &registrationRecoveryIdentityRepository{roles: map[string]string{subject: "operator"}}
	handler := NewWithOptions(repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{
		Verifier:            registrationRecoveryIdentityVerifier{"operator-token": subject},
		RecoveryRequiredACR: "urn:kordex:recovery:mfa",
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+organization+"/clusters/"+cluster+"/registration-recovery-candidates/retire", strings.NewReader(`{"reason":"suspected exposure"}`))
	req.Header.Set("Authorization", "Bearer operator-token")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "recovery_acr_missing") {
		t.Fatalf("candidate retirement without strong step-up returned status=%d body=%s", response.Code, response.Body.String())
	}
	if repo.retirementCalls != 0 {
		t.Fatalf("candidate retirement mutated state before strong step-up: calls=%d", repo.retirementCalls)
	}
}

func TestRegistrationRecoveryCollectionResumesExistingRequestForViewer(t *testing.T) {
	const subject = "verified-viewer"
	const organization = "55555555-5555-4555-8555-555555555555"
	const cluster = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	const recoveryID = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	repo := &registrationRecoveryIdentityRepository{
		roles: map[string]string{subject: "viewer"}, hasActive: true,
		activeRecovery: store.RegistrationRecoveryReview{Recovery: store.RegistrationRecovery{ID: recoveryID, ClusterID: cluster, State: "PendingApproval", Mode: protocol.RecoveryModeIndependent, InitiatedBy: "oidc:operator", CreatedAt: time.Now().UTC()}},
	}
	handler := NewWithOptions(repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{Verifier: registrationRecoveryIdentityVerifier{"viewer-token": subject}})
	req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+organization+"/clusters/"+cluster+"/registration-recoveries", nil)
	req.Header.Set("Authorization", "Bearer viewer-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), recoveryID) {
		t.Fatalf("viewer could not discover active recovery: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRegistrationRecoveryOperatorKeyUsesVerifiedSubjectAndPrefixedAuditActor(t *testing.T) {
	const subject = "raw-verified-oidc-subject"
	const organization = "55555555-5555-4555-8555-555555555555"
	const cluster = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	verifier := registrationRecoveryIdentityVerifier{"valid-admin": subject}
	repository := &registrationRecoveryIdentityRepository{roles: map[string]string{subject: "administrator"}}
	handler := NewWithOptions(repository, "", "Kordex", slog.Default(), Options{Verifier: verifier})
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"publicKeyPem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}))})
	if err != nil {
		t.Fatal(err)
	}
	request := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/v1/organizations/"+organization+"/clusters/"+cluster+"/registration-recovery-operator-key", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if response := request("valid-admin"); response.Code != http.StatusOK {
		t.Fatalf("administrator registration failed: status=%d body=%s", response.Code, response.Body.String())
	}
	if repository.gotSubject != subject || repository.gotActor != "oidc:"+subject {
		t.Fatalf("authorization/audit identities were not separated: subject=%q actor=%q", repository.gotSubject, repository.gotActor)
	}
	if response := request("forged-token"); response.Code != http.StatusUnauthorized {
		t.Fatalf("unverified token reached recovery-key repository: status=%d body=%s", response.Code, response.Body.String())
	}
}

type recoveryAgentHTTPRepository struct {
	Repository
	FleetRepository
	registeredEvidence protocol.RegistrationRecoveryEvidence
	registrationID     string
	keyID              string
	completion         protocol.RegistrationRecoveryCompletion
	completionKeyID    string
	agentNonce         string
	recordEvidenceErr  error
}

func (r *recoveryAgentHTTPRepository) AgentIdentity(context.Context, string) (store.AgentKey, error) {
	return store.AgentKey{}, store.ErrUnauthorized
}

func (r *recoveryAgentHTTPRepository) RecordRegistrationRecoveryEvidence(_ context.Context, evidence protocol.RegistrationRecoveryEvidence, nonce string) error {
	r.agentNonce = nonce
	if r.recordEvidenceErr != nil {
		return r.recordEvidenceErr
	}
	r.registeredEvidence = evidence
	return nil
}

func (r *recoveryAgentHTTPRepository) RegistrationRecoveryAuthorization(_ context.Context, registrationID, keyID, nonce string) (store.RegistrationRecoveryBundle, error) {
	r.registrationID, r.keyID = registrationID, keyID
	r.agentNonce = nonce
	return store.RegistrationRecoveryBundle{}, nil
}

func (r *recoveryAgentHTTPRepository) CompleteRegistrationRecovery(_ context.Context, completion protocol.RegistrationRecoveryCompletion, authenticatedKeyID, nonce string) error {
	r.completion, r.completionKeyID = completion, authenticatedKeyID
	r.agentNonce = nonce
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
	requestWithKey := func(method, path string, payload any, signingKey ed25519.PrivateKey) *httptest.ResponseRecorder {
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
		protocol.Sign(r, newRegistration, signingKey, body, time.Now())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	request := func(method, path string, payload any) *httptest.ResponseRecorder {
		return requestWithKey(method, path, payload, private)
	}
	if response := request("POST", "/v1/agent/registration-recovery/evidence", evidence); response.Code != 202 {
		t.Fatalf("pending identity could not submit signed recovery evidence: status=%d body=%s", response.Code, response.Body.String())
	}
	if repository.agentNonce == "" {
		t.Fatal("recovery evidence route did not forward its signed nonce to the repository")
	}
	if repository.registeredEvidence.NewIdentityKeyID != protocol.KeyID(public) || repository.registeredEvidence.ManagedClusterID != managedID {
		t.Fatal("recovery evidence handler did not preserve the pending key and permanent cluster binding")
	}
	repository.recordEvidenceErr = errors.Join(store.ErrConflict, store.ErrRecoveryCandidateConsumed)
	if response := request("POST", "/v1/agent/registration-recovery/evidence", evidence); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"recovery_candidate_consumed"`) {
		t.Fatalf("consumed candidate did not receive its specific conflict code: status=%d body=%s", response.Code, response.Body.String())
	}
	repository.recordEvidenceErr = nil
	if response := request("GET", "/v1/agent/registration-recovery/authorization", nil); response.Code != 200 {
		t.Fatalf("pending identity could not retrieve recovery authorization: status=%d body=%s", response.Code, response.Body.String())
	}
	if repository.registrationID != newRegistration || repository.keyID != protocol.KeyID(public) {
		t.Fatal("recovery authorization lookup was not scoped to the pending registration key")
	}
	if repository.agentNonce == "" {
		t.Fatal("recovery authorization route did not forward its signed nonce to the repository")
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
	if repository.completion != completion || repository.completionKeyID != completion.NewIdentityKeyID {
		t.Fatal("completion handler changed the recovery identity or lost the authenticated request key")
	}
	if repository.agentNonce == "" {
		t.Fatal("recovery completion route did not forward its signed nonce to the repository")
	}
	if repository.agentNonce == "" {
		t.Fatal("recovery completion route did not forward its signed nonce to the repository")
	}
	rotatedPublic, rotatedPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if response := requestWithKey("POST", "/v1/agent/registration-recovery/complete", completion, rotatedPrivate); response.Code != 200 {
		t.Fatalf("idempotent completion retry with a rotated active identity was rejected by the route: status=%d body=%s", response.Code, response.Body.String())
	}
	if repository.completion != completion || repository.completionKeyID != protocol.KeyID(rotatedPublic) {
		t.Fatal("completion retry did not preserve the original receipt while forwarding the currently authenticated key")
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
