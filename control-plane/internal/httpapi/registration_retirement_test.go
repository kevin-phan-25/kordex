package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"kordex.local/control-plane/internal/store"
)

type registrationRetirementRouteRepo struct {
	*authorizationRepo
	initiated int
	approved  int
	rejected  int
	read      int
	result    store.RegistrationRetirement
}

func (r *registrationRetirementRouteRepo) InitiateRegistrationRetirement(_ context.Context, org, cluster, uid, keyID, reason, actor, _ string) (store.RegistrationRetirement, error) {
	r.initiated++
	r.result = store.RegistrationRetirement{ID: store.NewID(), ClusterID: cluster, ClusterUID: uid, RecoveryOperatorKeyID: keyID, Reason: reason, InitiatedBy: actor, State: "PendingApproval", CreatedAt: time.Now().UTC()}
	return r.result, nil
}

func (r *registrationRetirementRouteRepo) ApproveRegistrationRetirement(_ context.Context, _, cluster, id, actor, _ string) (store.RegistrationRetirement, error) {
	r.approved++
	r.result = store.RegistrationRetirement{ID: id, ClusterID: cluster, InitiatedBy: "oidc:admin", ApprovedBy: actor, State: "Retired", CreatedAt: time.Now().UTC()}
	return r.result, nil
}

func (r *registrationRetirementRouteRepo) RejectRegistrationRetirement(context.Context, string, string, string, string, string, string) error {
	r.rejected++
	return nil
}

func (r *registrationRetirementRouteRepo) GetRegistrationRetirement(_ context.Context, _, cluster, id string) (store.RegistrationRetirement, error) {
	r.read++
	return store.RegistrationRetirement{ID: id, ClusterID: cluster, State: "PendingApproval"}, nil
}

func TestRegistrationRetirementHTTPHandlersDecodeAndDispatch(t *testing.T) {
	org, cluster, retirement := store.NewID(), store.NewID(), store.NewID()
	repo := &registrationRetirementRouteRepo{authorizationRepo: &authorizationRepo{Repository: &fakeRepo{}, role: "administrator"}}
	h := NewWithOptions(repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{Verifier: hardeningVerifier{}})
	base := "/v1/organizations/" + org + "/clusters/" + cluster + "/registration-retirements"
	validRequest := `{"expectedClusterUid":"k8s-uid","recoveryOperatorKeyId":"` + strings.Repeat("a", 64) + `","reason":"compromised registration"}`
	if got := request(h, http.MethodPost, base, validRequest, "oidc").Code; got != http.StatusAccepted || repo.initiated != 1 {
		t.Fatalf("initiation status=%d calls=%d", got, repo.initiated)
	}
	item := base + "/" + retirement
	if got := request(h, http.MethodGet, item, "", "oidc").Code; got != http.StatusOK || repo.read != 1 {
		t.Fatalf("read status=%d calls=%d", got, repo.read)
	}
	if got := request(h, http.MethodHead, item, "", "oidc").Code; got != http.StatusOK || repo.read != 2 {
		t.Fatalf("HEAD status=%d calls=%d", got, repo.read)
	}
	if got := request(h, http.MethodPost, item+"/approve", "", "oidc").Code; got != http.StatusBadRequest || repo.approved != 0 {
		t.Fatalf("empty approve body status=%d calls=%d", got, repo.approved)
	}
	if got := request(h, http.MethodPost, item+"/approve", `{}`, "oidc").Code; got != http.StatusOK || repo.approved != 1 {
		t.Fatalf("approve status=%d calls=%d", got, repo.approved)
	}
	if got := request(h, http.MethodPost, item+"/reject", `{"reason":"not approved"}`, "oidc").Code; got != http.StatusOK || repo.rejected != 1 {
		t.Fatalf("reject status=%d calls=%d", got, repo.rejected)
	}
}
