package httpapi

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"

	"kordex.local/control-plane/internal/store"
	"testing"
	"time"
)

type recoveryPolicyTestRepo struct{ fakeRepo }

func (recoveryPolicyTestRepo) RecoveryApprovalMode(context.Context, string) (store.RecoveryApprovalMode, error) {
	return store.RecoveryApprovalTwoPerson, nil
}
func (recoveryPolicyTestRepo) SetRecoveryApprovalMode(context.Context, string, string, string, string, store.RecoveryApprovalMode, store.RecoveryApprovalMode, string) (store.RecoveryApprovalMode, error) {
	return store.RecoveryApprovalTwoPerson, nil
}

type recoveryContextFixture struct{ claims map[string]Principal }

func (v recoveryContextFixture) Verify(_ context.Context, token string) (string, error) {
	p, ok := v.claims[token]
	if !ok {
		return "", store.ErrUnauthorized
	}
	return p.Subject, nil
}
func (v recoveryContextFixture) VerifyWithAuthenticationContext(_ context.Context, token string) (string, time.Time, string, time.Time, error) {
	p, ok := v.claims[token]
	if !ok {
		return "", time.Time{}, "", time.Time{}, store.ErrUnauthorized
	}
	return p.Subject, time.Now().Add(time.Hour), p.ACR, p.AuthTime, nil
}

type recoveryPolicyAuthRepo struct {
	authorizationRepo
	mode  store.RecoveryApprovalMode
	roles map[string]string
	next  store.RecoveryApprovalMode
}

func (r *recoveryPolicyAuthRepo) Membership(_ context.Context, _ string, subject string) (string, error) {
	if role := r.roles[subject]; role != "" {
		return role, nil
	}
	return "", store.ErrUnauthorized
}
func (r *recoveryPolicyAuthRepo) RecoveryApprovalMode(context.Context, string) (store.RecoveryApprovalMode, error) {
	return r.mode, nil
}
func (r *recoveryPolicyAuthRepo) SetRecoveryApprovalMode(_ context.Context, _, _, _, _ string, _ store.RecoveryApprovalMode, next store.RecoveryApprovalMode, _ string) (store.RecoveryApprovalMode, error) {
	r.next = next
	return next, nil
}

func TestRecoveryPolicyStepUpEndToEndAuthorization(t *testing.T) {
	now := time.Now().UTC()
	repo := &recoveryPolicyAuthRepo{authorizationRepo: authorizationRepo{Repository: &fakeRepo{}}, mode: store.RecoveryApprovalTwoPerson, roles: map[string]string{"owner": "administrator", "viewer": "viewer"}}
	verifier := recoveryContextFixture{claims: map[string]Principal{
		"fresh":  {Subject: "owner", ACR: "urn:kordex:recovery:mfa", AuthTime: now},
		"no-acr": {Subject: "owner", AuthTime: now},
		"stale":  {Subject: "owner", ACR: "urn:kordex:recovery:mfa", AuthTime: now.Add(-6 * time.Minute)},
		"viewer": {Subject: "viewer", ACR: "urn:kordex:recovery:mfa", AuthTime: now},
	}}
	handler := NewWithOptions(repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{Verifier: verifier, RecoveryRequiredACR: "urn:kordex:recovery:mfa", AllowSingleOwnerRecovery: true})
	request := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/recovery-policy", strings.NewReader(`{"expectedMode":"two_person","mode":"single_owner","reason":"owner-operated lab"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	for _, tc := range []struct {
		token, code string
		status      int
	}{{"fresh", "", 200}, {"no-acr", "recovery_acr_missing", 403}, {"stale", "recovery_auth_time_stale", 403}, {"viewer", "forbidden", 403}} {
		response := request(tc.token)
		if response.Code != tc.status || tc.code != "" && !strings.Contains(response.Body.String(), tc.code) {
			t.Fatalf("token=%s status=%d body=%s want status=%d code=%s", tc.token, response.Code, response.Body.String(), tc.status, tc.code)
		}
	}
	if repo.next != store.RecoveryApprovalSingleOwner {
		t.Fatalf("fresh authorized administrator did not reach audited policy store: mode=%s", repo.next)
	}
}

func TestRecoveryGovernanceDefaultsToTwoPersonUnlessExplicitlyUnlocked(t *testing.T) {
	org := "80bd80f9-f097-4474-86f4-b80986fd5423"
	tests := []struct {
		name    string
		options Options
		want    string
	}{
		{name: "default remains locked", options: Options{AllowBootstrap: true, RecoveryRequiredACR: "urn:kordex:recovery:mfa"}, want: `"enterpriseTwoPersonEnforced":true`},
		{name: "explicit personal deployment opts in", options: Options{AllowBootstrap: true, RecoveryRequiredACR: "urn:kordex:recovery:mfa", AllowSingleOwnerRecovery: true}, want: `"enterpriseTwoPersonEnforced":false`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := NewWithOptions(&recoveryPolicyTestRepo{}, token, "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), test.options)
			w := request(h, http.MethodGet, "/v1/organizations/"+org+"/recovery-policy", "", token)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), test.want) {
				t.Fatalf("recovery policy status=%d body=%s; expected %s", w.Code, w.Body.String(), test.want)
			}
		})
	}
}

func TestRecoveryStepUpRequiresConfiguredRecentACR(t *testing.T) {
	now := time.Now().UTC()
	tests := []struct {
		name string
		acr  string
		at   time.Time
		want int
		code string
	}{
		{name: "matching recent ACR", acr: "urn:kordex:recovery:mfa", at: now.Add(-time.Minute), want: 200},
		{name: "missing ACR", at: now.Add(-time.Minute), want: 403, code: "recovery_acr_missing"},
		{name: "wrong ACR", acr: "urn:basic", at: now.Add(-time.Minute), want: 403, code: "recovery_acr_mismatch"},
		{name: "missing authentication time", acr: "urn:kordex:recovery:mfa", want: 403, code: "recovery_auth_time_missing"},
		{name: "stale authentication", acr: "urn:kordex:recovery:mfa", at: now.Add(-6 * time.Minute), want: 403, code: "recovery_auth_time_stale"},
		{name: "future authentication", acr: "urn:kordex:recovery:mfa", at: now.Add(time.Minute), want: 403, code: "recovery_auth_time_in_future"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := &Server{recoveryRequiredACR: "urn:kordex:recovery:mfa", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			r := httptest.NewRequest("PUT", "/", nil)
			r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Subject: "owner", ACR: test.acr, AuthTime: test.at}))
			w := httptest.NewRecorder()
			if got := s.requireRecoveryStepUp(w, r); (got && test.want != 200) || (!got && test.want != 403) {
				t.Fatalf("step-up accepted=%v, status=%d; want status=%d", got, w.Code, test.want)
			}
			if test.code != "" && !strings.Contains(w.Body.String(), test.code) {
				t.Fatalf("step-up denial code=%s; want %s", w.Body.String(), test.code)
			}
		})
	}
	if !isRecoveryAuthorizationRoute("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/approve") ||
		!isRecoveryAuthorizationRoute("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-candidates/retire") ||
		isRecoveryAuthorizationRoute("GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}") {
		t.Fatal("recovery step-up route classification is incorrect")
	}
	retireCandidate := &http.Request{Method: http.MethodPost, Pattern: "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-candidates/retire"}
	if !authorizedRoute(retireCandidate, "operator") || authorizedRoute(retireCandidate, "viewer") {
		t.Fatal("candidate retirement must require operator authority")
	}
}

func TestRecoveryACRMismatchLogsOnlyBoundedVerifiedClaims(t *testing.T) {
	now := time.Date(2026, 12, 21, 16, 56, 34, 0, time.UTC)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	s := &Server{recoveryRequiredACR: "urn:kordex:recovery:mfa", logger: logger}
	r := httptest.NewRequest(http.MethodPut, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/recovery-policy", nil)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Subject: "owner", Role: "administrator", ACR: "urn:basic", AuthTime: now}))
	r.Header.Set("Authorization", "Bearer do-not-log-this")
	w := httptest.NewRecorder()
	if s.requireRecoveryStepUp(w, r) || w.Code != http.StatusForbidden {
		t.Fatalf("mismatched ACR accepted: status=%d", w.Code)
	}
	output := logs.String()
	for _, expected := range []string{"reason=recovery_acr_mismatch", "required_acr=urn:kordex:recovery:mfa", "received_acr=urn:basic", "auth_time_utc=2026-12-21T16:56:34Z"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("missing sanitized diagnostic %q in %s", expected, output)
		}
	}
	if strings.Contains(output, "do-not-log-this") {
		t.Fatalf("authorization credential leaked into logs: %s", output)
	}
}

func TestTransferRequiresFreshRecoveryAuthenticationAndHonorsDeploymentProfile(t *testing.T) {
	now := time.Now().UTC()
	org := "80bd80f9-f097-4474-86f4-b80986fd5423"
	path := "/v1/organizations/" + org + "/clusters/22222222-2222-4222-8222-222222222222/hub-registration-transfers"
	claims := recoveryContextFixture{claims: map[string]Principal{
		"fresh": {Subject: "owner", ACR: "urn:kordex:recovery:mfa", AuthTime: now},
		"stale": {Subject: "owner", ACR: "urn:kordex:recovery:mfa", AuthTime: now.Add(-6 * time.Minute)},
	}}
	repos := []*recoveryPolicyAuthRepo{
		{authorizationRepo: authorizationRepo{Repository: &fakeRepo{}}, mode: store.RecoveryApprovalSingleOwner, roles: map[string]string{"owner": "administrator"}},
		{authorizationRepo: authorizationRepo{Repository: &fakeRepo{}}, mode: store.RecoveryApprovalTwoPerson, roles: map[string]string{"owner": "administrator"}},
	}
	tests := []struct {
		name       string
		repo       *recoveryPolicyAuthRepo
		options    Options
		token      string
		wantStatus int
		wantCode   string
	}{
		{name: "stale MFA rejected before transfer mutation", repo: repos[1], options: Options{Verifier: claims, RecoveryRequiredACR: "urn:kordex:recovery:mfa", AllowSingleOwnerRecovery: true}, token: "stale", wantStatus: http.StatusForbidden, wantCode: "recovery_auth_time_stale"},
		{name: "enterprise deployment cannot use single-owner transfer", repo: repos[0], options: Options{Verifier: claims, RecoveryRequiredACR: "urn:kordex:recovery:mfa"}, token: "fresh", wantStatus: http.StatusForbidden, wantCode: "two_person_recovery_required_by_deployment"},
		{name: "explicit development profile reaches transfer handler", repo: repos[0], options: Options{Verifier: claims, RecoveryRequiredACR: "urn:kordex:recovery:mfa", AllowSingleOwnerRecovery: true}, token: "fresh", wantStatus: http.StatusServiceUnavailable, wantCode: "hub_registration_transfer_unavailable"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler := NewWithOptions(tc.repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), tc.options)
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"destinationHubKeyId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`))
			req.Header.Set("Authorization", "Bearer "+tc.token)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != tc.wantStatus || !strings.Contains(w.Body.String(), tc.wantCode) {
				t.Fatalf("transfer auth status=%d body=%s want status=%d code=%s", w.Code, w.Body.String(), tc.wantStatus, tc.wantCode)
			}
		})
	}
}
