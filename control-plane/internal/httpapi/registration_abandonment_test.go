package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"kordex.local/control-plane/internal/store"
)

type registrationAbandonmentRouteRepo struct {
	*authorizationRepo
	cancelled int
	abandoned int
	lastOrg   string
	lastClus  string
	lastWhy   string
}

func (r *registrationAbandonmentRouteRepo) CancelUnusedEnrollmentTokens(_ context.Context, org, cluster, _, _, _ string) (int64, error) {
	r.cancelled++
	r.lastOrg = org
	r.lastClus = cluster
	return 2, nil
}

func (r *registrationAbandonmentRouteRepo) AbandonNeverEnrolledRegistration(_ context.Context, org, cluster, _, actor, _, reason string) (store.RegistrationAbandonment, error) {
	r.abandoned++
	r.lastOrg = org
	r.lastClus = cluster
	r.lastWhy = reason
	return store.RegistrationAbandonment{
		ClusterID:      cluster,
		OrganizationID: org,
		State:          store.LifecycleAbandoned,
		AbandonedAt:    time.Now().UTC(),
		AbandonedBy:    actor,
		Reason:         reason,
		TokensRevoked:  1,
	}, nil
}

func TestRegistrationAbandonmentHTTPHandlersDecodeAndEnforceRoles(t *testing.T) {
	org, cluster := store.NewID(), store.NewID()
	repo := &registrationAbandonmentRouteRepo{authorizationRepo: &authorizationRepo{Repository: &fakeRepo{}, role: "operator"}}
	h := NewWithOptions(repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{Verifier: hardeningVerifier{}})
	base := "/v1/organizations/" + org + "/clusters/" + cluster

	// Operator can cancel unused enrollment tokens.
	res := request(h, http.MethodPost, base+"/enrollment-tokens/cancel", `{}`, "oidc")
	if res.Code != http.StatusOK || repo.cancelled != 1 {
		t.Fatalf("cancel tokens status=%d calls=%d body=%s", res.Code, repo.cancelled, res.Body.String())
	}
	var cancelBody map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &cancelBody); err != nil || cancelBody["tokensCancelled"] != float64(2) {
		t.Fatalf("unexpected cancel body=%s err=%v", res.Body.String(), err)
	}

	// Operator cannot abandon a registration (requires administrator).
	if got := request(h, http.MethodPost, base+"/abandon", `{"reason":"unused"}`, "oidc").Code; got != http.StatusForbidden || repo.abandoned != 0 {
		t.Fatalf("operator abandon status=%d calls=%d", got, repo.abandoned)
	}

	// Administrator can abandon a never-enrolled registration.
	repo.role = "administrator"
	res = request(h, http.MethodPost, base+"/abandon", `{"reason":"wrong cluster target"}`, "oidc")
	if res.Code != http.StatusOK || repo.abandoned != 1 || repo.lastWhy != "wrong cluster target" {
		t.Fatalf("admin abandon status=%d calls=%d reason=%q body=%s", res.Code, repo.abandoned, repo.lastWhy, res.Body.String())
	}

	// Invalid cluster ID is rejected before hitting repo.
	if got := request(h, http.MethodPost, "/v1/organizations/"+org+"/clusters/not-a-uuid/abandon", `{"reason":"x"}`, "oidc").Code; got != http.StatusBadRequest || repo.abandoned != 1 {
		t.Fatalf("invalid cluster id status=%d calls=%d", got, repo.abandoned)
	}
}
