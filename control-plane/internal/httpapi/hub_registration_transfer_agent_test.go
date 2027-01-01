package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

type transferAgentHTTPRepository struct {
	Repository
	FleetRepository
	registrationID string
	keyID          string
	nonce          string
}

func (r *transferAgentHTTPRepository) AgentIdentity(context.Context, string) (store.AgentKey, error) {
	return store.AgentKey{}, store.ErrUnauthorized
}

func (r *transferAgentHTTPRepository) PendingSourceHubRegistrationTransfer(_ context.Context, registrationID, keyID, nonce string) (store.HubRegistrationTransfer, error) {
	r.registrationID, r.keyID, r.nonce = registrationID, keyID, nonce
	return store.HubRegistrationTransfer{}, nil
}

func (r *transferAgentHTTPRepository) RecordHubRegistrationTransferConsent(_ context.Context, _, registrationID, keyID string, _ protocol.SignedRegistrationTransferOperatorConsent, nonce string) error {
	r.registrationID, r.keyID, r.nonce = registrationID, keyID, nonce
	return nil
}

func (r *transferAgentHTTPRepository) PendingDestinationHubRegistrationTransfer(_ context.Context, registrationID, keyID string, _ ed25519.PrivateKey, nonce string) (store.HubRegistrationTransfer, error) {
	r.registrationID, r.keyID, r.nonce = registrationID, keyID, nonce
	return store.HubRegistrationTransfer{}, nil
}

func (r *transferAgentHTTPRepository) CompleteHubRegistrationTransfer(_ context.Context, _ protocol.SignedRegistrationTransferOperatorReceipt, registrationID, keyID string, _ ed25519.PublicKey, nonce string) error {
	r.registrationID, r.keyID, r.nonce = registrationID, keyID, nonce
	return nil
}

func TestHubTransferAgentRoutesForwardSignedNonceAndCandidateIdentity(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const candidateID = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	repo := &transferAgentHTTPRepository{}
	handler := NewWithOptions(repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{MaintenanceKey: hubPrivate})
	request := func(method, path string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		var body []byte
		if payload != nil {
			body, err = json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, "https://hub.example"+path, nil)
		if len(body) > 0 {
			req.Body = io.NopCloser(bytes.NewReader(body))
			req.ContentLength = int64(len(body))
			req.Header.Set("Content-Type", "application/json")
		}
		protocol.Sign(req, candidateID, private, body, time.Now())
		nonce := req.Header.Get("X-Kordex-Nonce")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusOK {
			t.Fatalf("%s %s: status=%d body=%s", method, path, response.Code, response.Body.String())
		}
		if repo.registrationID != candidateID || repo.keyID != protocol.KeyID(public) || repo.nonce != nonce || nonce == "" {
			t.Fatalf("route lost signed identity/nonce binding: registration=%q key=%q nonce-match=%t", repo.registrationID, repo.keyID, repo.nonce == nonce)
		}
		return response
	}
	request(http.MethodGet, "/v1/agent/hub-registration-transfer/release", nil)
	request(http.MethodPost, "/v1/agent/hub-registration-transfer/consent", map[string]any{"transferId": store.NewID(), "operatorConsent": protocol.SignedRegistrationTransferOperatorConsent{}})
	request(http.MethodGet, "/v1/agent/hub-registration-transfer/authorization", nil)
	request(http.MethodPost, "/v1/agent/hub-registration-transfer/complete", protocol.SignedRegistrationTransferOperatorReceipt{})
}
