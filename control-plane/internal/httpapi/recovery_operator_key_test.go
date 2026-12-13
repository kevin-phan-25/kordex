package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

type recoveryOperatorKeyRouteRepo struct {
	*authorizationRepo
	listed    int
	initiated int
	approved  int
	rejected  int
	rotID     string
}

func (r *recoveryOperatorKeyRouteRepo) ListRecoveryOperatorKeys(_ context.Context, org, cluster string) ([]store.RecoveryOperatorKeyRecord, error) {
	r.listed++
	return []store.RecoveryOperatorKeyRecord{{
		ClusterID:      cluster,
		OrganizationID: org,
		Generation:     1,
		State:          "Active",
	}}, nil
}

func (r *recoveryOperatorKeyRouteRepo) InitiateRecoveryOperatorKeyRotation(_ context.Context, org, cluster, _, actor, reqID string, pub ed25519.PublicKey, _, reason string) (store.RecoveryOperatorKeyRotation, error) {
	r.initiated++
	r.rotID = store.NewID()
	return store.RecoveryOperatorKeyRotation{
		ID:             r.rotID,
		OrganizationID: org,
		ClusterID:      cluster,
		OldGeneration:  1,
		NewKeyID:       protocol.KeyID(pub),
		NewGeneration:  2,
		Reason:         reason,
		RequestID:      reqID,
		State:          "PendingApproval",
		InitiatedBy:    actor,
		ExpiresAt:      time.Now().UTC().Add(time.Hour),
		CreatedAt:      time.Now().UTC(),
	}, nil
}

func (r *recoveryOperatorKeyRouteRepo) ApproveRecoveryOperatorKeyRotation(_ context.Context, org, cluster, rotID, _, actor, _ string) (store.RecoveryOperatorKeyRotation, error) {
	r.approved++
	now := time.Now().UTC()
	return store.RecoveryOperatorKeyRotation{
		ID:             rotID,
		OrganizationID: org,
		ClusterID:      cluster,
		OldGeneration:  1,
		NewGeneration:  2,
		State:          "Rotated",
		InitiatedBy:    "oidc:admin1",
		ApprovedBy:     &actor,
		ApprovedAt:     &now,
	}, nil
}

func (r *recoveryOperatorKeyRouteRepo) RejectRecoveryOperatorKeyRotation(context.Context, string, string, string, string, string, string) error {
	r.rejected++
	return nil
}

func TestRecoveryOperatorKeyLifecycleHTTPHandlers(t *testing.T) {
	org, cluster := store.NewID(), store.NewID()
	repo := &recoveryOperatorKeyRouteRepo{authorizationRepo: &authorizationRepo{Repository: &fakeRepo{}, role: "administrator"}}
	h := NewWithOptions(repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{Verifier: hardeningVerifier{}})

	keysPath := "/v1/organizations/" + org + "/clusters/" + cluster + "/registration-recovery-operator-keys"
	if got := request(h, http.MethodGet, keysPath, "", "oidc").Code; got != http.StatusOK || repo.listed != 1 {
		t.Fatalf("list keys status=%d listed=%d", got, repo.listed)
	}

	rotBase := "/v1/organizations/" + org + "/clusters/" + cluster + "/registration-recovery-operator-key-rotations"
	// Invalid PEM rejected with 400.
	if got := request(h, http.MethodPost, rotBase, `{"publicKeyPem":"not-a-pem","reason":"compromised"}`, "oidc").Code; got != http.StatusBadRequest || repo.initiated != 0 {
		t.Fatalf("invalid pem status=%d initiated=%d", got, repo.initiated)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	invalidRequestPayload, _ := json.Marshal(map[string]string{
		"publicKeyPem":               pemStr,
		"proofOfPossessionSignature": "c2ln",
		"reason":                     "scheduled operator receipt key rotation",
		"requestId":                  "not-a-uuid",
	})
	if got := request(h, http.MethodPost, rotBase, string(invalidRequestPayload), "oidc").Code; got != http.StatusBadRequest || repo.initiated != 0 {
		t.Fatalf("invalid request id status=%d initiated=%d", got, repo.initiated)
	}
	payload, _ := json.Marshal(map[string]string{
		"publicKeyPem":               pemStr,
		"proofOfPossessionSignature": "c2ln",
		"reason":                     "scheduled operator receipt key rotation",
		"requestId":                  store.NewID(),
	})
	if got := request(h, http.MethodPost, rotBase, string(payload), "oidc").Code; got != http.StatusAccepted || repo.initiated != 1 {
		t.Fatalf("initiate rotation status=%d initiated=%d", got, repo.initiated)
	}

	if got := request(h, http.MethodPost, rotBase+"/"+repo.rotID+"/approve", `{}`, "oidc").Code; got != http.StatusOK || repo.approved != 1 {
		t.Fatalf("approve rotation status=%d approved=%d", got, repo.approved)
	}
	if got := request(h, http.MethodPost, rotBase+"/"+repo.rotID+"/reject", `{}`, "oidc").Code; got != http.StatusOK || repo.rejected != 1 {
		t.Fatalf("reject rotation status=%d rejected=%d", got, repo.rejected)
	}
}
