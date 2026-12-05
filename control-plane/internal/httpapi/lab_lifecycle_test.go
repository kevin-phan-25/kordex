package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"kordex.local/control-plane/internal/store"
)

func TestLabLifecycleMutationsRequireAdministrator(t *testing.T) {
	r := &http.Request{Method: http.MethodPost, Pattern: "POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/stop"}
	for _, role := range []string{"viewer", "operator", "approver"} {
		if authorizedRoute(r, role) {
			t.Fatalf("%s was allowed to change durable lab lifecycle state", role)
		}
	}
	if !authorizedRoute(r, "administrator") {
		t.Fatal("administrator could not manage the lab lifecycle")
	}
	get := &http.Request{Method: http.MethodGet, Pattern: "GET /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle"}
	if !authorizedRoute(get, "viewer") {
		t.Fatal("viewer could not read lab lifecycle status")
	}
}

func TestOrganizationRouteAuthorizationIsExactAndDenyByDefault(t *testing.T) {
	tests := []struct {
		name, pattern string
		allowed       map[string]bool
	}{
		{
			name:    "cluster read permits viewer",
			pattern: "GET /v1/organizations/{organizationID}/clusters",
			allowed: map[string]bool{"viewer": true, "operator": true, "approver": true, "administrator": true},
		},
		{
			name:    "cluster creation is operator scoped",
			pattern: "POST /v1/organizations/{organizationID}/clusters",
			allowed: map[string]bool{"operator": true, "administrator": true},
		},
		{
			name:    "fleet workload reads remain available to read-only members",
			pattern: "GET /v1/organizations/{organizationID}/workloads/pods",
			allowed: map[string]bool{"viewer": true, "operator": true, "approver": true, "administrator": true},
		},
		{
			name:    "campaign approval requires approver",
			pattern: "POST /v1/organizations/{organizationID}/campaigns/{campaignID}/approve",
			allowed: map[string]bool{"approver": true, "administrator": true},
		},
		{
			name:    "campaign resume permits operator or approver",
			pattern: "POST /v1/organizations/{organizationID}/campaigns/{campaignID}/resume",
			allowed: map[string]bool{"operator": true, "approver": true, "administrator": true},
		},
		{
			name:    "membership reads are administrator scoped",
			pattern: "GET /v1/organizations/{organizationID}/memberships",
			allowed: map[string]bool{"administrator": true},
		},
		{
			name:    "unknown route denied even to administrator",
			pattern: "GET /v1/organizations/{organizationID}/new-unreviewed-endpoint",
			allowed: map[string]bool{},
		},
		{
			name:    "unknown method denied even to administrator",
			pattern: "PATCH /v1/organizations/{organizationID}/clusters",
			allowed: map[string]bool{},
		},
	}
	roles := []string{"viewer", "operator", "approver", "administrator"}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			method, _, _ := strings.Cut(tc.pattern, " ")
			r := &http.Request{Method: method, Pattern: tc.pattern}
			for _, role := range roles {
				if got, want := authorizedRoute(r, role), tc.allowed[role]; got != want {
					t.Errorf("role %q authorized=%t, want %t for %q", role, got, want, tc.pattern)
				}
			}
		})
	}
	if authorizedRoute(&http.Request{Method: http.MethodPost, Pattern: "GET /v1/organizations/{organizationID}/clusters"}, "administrator") {
		t.Fatal("route policy ignored a mismatch between request method and matched pattern")
	}
	if !authorizedRoute(&http.Request{Method: http.MethodHead, Pattern: "GET /v1/organizations/{organizationID}/clusters"}, "viewer") {
		t.Fatal("HEAD request did not inherit the registered GET read policy")
	}
}

func TestLabLifecycleAuthorizationProbeIsReadOnlyAndAdministratorOnly(t *testing.T) {
	org, cluster := store.NewID(), store.NewID()
	for _, role := range []string{"viewer", "operator", "approver", "administrator"} {
		t.Run(role, func(t *testing.T) {
			repo := &authorizationRepo{Repository: &fakeRepo{}, role: role}
			h := NewWithOptions(repo, "", "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{Verifier: hardeningVerifier{}})
			response := request(h, "GET", "/v1/organizations/"+org+"/clusters/"+cluster+"/lab-lifecycle/authorization", "", "oidc")
			if role != "administrator" {
				if response.Code != http.StatusForbidden {
					t.Fatalf("role %q received authorization probe status %d", role, response.Code)
				}
				return
			}
			if response.Code != http.StatusOK || response.Body.String() != "{\"authorized\":true,\"role\":\"administrator\"}\n" {
				t.Fatalf("administrator probe status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
	t.Run("bootstrap is not an organization admin", func(t *testing.T) {
		token := "bootstrap-test-token-with-at-least-32-bytes"
		repo := &fakeRepo{}
		h := NewWithOptions(repo, token, "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)), Options{AllowBootstrap: true})
		response := request(h, "GET", "/v1/organizations/"+org+"/clusters/"+cluster+"/lab-lifecycle/authorization", "", token)
		if response.Code != http.StatusForbidden {
			t.Fatalf("bootstrap token was reported as an organization administrator: %d", response.Code)
		}
	})
}
