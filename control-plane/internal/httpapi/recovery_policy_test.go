package httpapi

import (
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
	}{
		{name: "matching recent ACR", acr: "urn:kordex:recovery:mfa", at: now.Add(-time.Minute), want: 200},
		{name: "missing ACR", at: now.Add(-time.Minute), want: 403},
		{name: "wrong ACR", acr: "urn:basic", at: now.Add(-time.Minute), want: 403},
		{name: "stale authentication", acr: "urn:kordex:recovery:mfa", at: now.Add(-6 * time.Minute), want: 403},
		{name: "future authentication", acr: "urn:kordex:recovery:mfa", at: now.Add(time.Minute), want: 403},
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
		})
	}
	if isRecoveryAuthorizationRoute("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/approve") != true || isRecoveryAuthorizationRoute("GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}") {
		t.Fatal("recovery step-up route classification is incorrect")
	}
}
