package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"kordex.local/control-plane/internal/store"
)

type RecoveryApprovalReader interface {
	RecoveryApprovalMode(context.Context, string) (store.RecoveryApprovalMode, error)
}

type RecoveryPolicyRepository interface {
	RecoveryApprovalReader
	SetRecoveryApprovalMode(context.Context, string, string, string, string, store.RecoveryApprovalMode, store.RecoveryApprovalMode, string) (store.RecoveryApprovalMode, error)
}

func isRecoveryAuthorizationRoute(pattern string) bool {
	switch pattern {
	case "PUT /v1/organizations/{organizationID}/recovery-policy",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}/approve",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}/authorize",
		"POST /v1/organizations/{organizationID}/hub-registration-transfer-imports",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-candidates/retire",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/approve",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations/{rotationID}/approve":
		return true
	default:
		return false
	}
}

func (s *Server) requireRecoveryStepUp(w http.ResponseWriter, r *http.Request) bool {
	p := principal(r)
	now := time.Now()
	code := ""
	switch {
	case s.recoveryRequiredACR == "":
		code = "recovery_step_up_not_configured"
	case p.ACR == "":
		code = "recovery_acr_missing"
	case p.ACR != s.recoveryRequiredACR:
		code = "recovery_acr_mismatch"
	case p.AuthTime.IsZero():
		code = "recovery_auth_time_missing"
	case p.AuthTime.After(now.Add(30 * time.Second)):
		code = "recovery_auth_time_in_future"
	case now.Sub(p.AuthTime) > 5*time.Minute:
		code = "recovery_auth_time_stale"
	}
	if code != "" {
		if strings.HasPrefix(code, "recovery_acr_") || strings.HasPrefix(code, "recovery_auth_time_") {
			receivedACR := boundedRecoveryClaim(p.ACR)
			authTime := "missing"
			if !p.AuthTime.IsZero() {
				authTime = p.AuthTime.UTC().Format(time.RFC3339)
			}
			s.logger.WarnContext(r.Context(), "recovery authentication context rejected",
				"request_id", requestID(r), "reason", code,
				"required_acr", boundedRecoveryClaim(s.recoveryRequiredACR),
				"received_acr", receivedACR, "auth_time_utc", authTime)
		}
		s.authorizationDenied(r, code)
		problem(w, http.StatusForbidden, code)
		return false
	}
	return true
}

// ACR is a signed identity-provider claim, but bound it before structured
// logging so a malformed or unexpectedly large value cannot inflate logs.
func boundedRecoveryClaim(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "missing"
	}
	if len(value) > 256 {
		value = value[:256]
	}
	return value
}

func (s *Server) recoveryPolicyAdmin(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.repo.(RecoveryPolicyRepository)
	if !ok {
		problem(w, http.StatusServiceUnavailable, "recovery_policy_unavailable")
		return
	}
	org := r.PathValue("organizationID")
	if !validID(org) {
		problem(w, http.StatusBadRequest, "invalid_organization_id")
		return
	}
	if r.Method == http.MethodGet {
		mode, err := repo.RecoveryApprovalMode(r.Context(), org)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]any{"mode": mode, "singleOwnerRequires": []string{"recent OIDC step-up with configured ACR", "independent local recovery evidence", "monotonic Lease and fencing verification"}, "enterpriseTwoPersonEnforced": s.requireTwoPersonRecovery})
		return
	}
	if s.requireTwoPersonRecovery {
		problem(w, http.StatusForbidden, "two_person_recovery_required_by_deployment")
		return
	}
	if !s.requireRecoveryStepUp(w, r) {
		return
	}
	var input struct {
		ExpectedMode store.RecoveryApprovalMode `json:"expectedMode"`
		Mode         store.RecoveryApprovalMode `json:"mode"`
		Reason       string                     `json:"reason"`
	}
	if !decode(w, r, &input) {
		return
	}
	p := principal(r)
	mode, err := repo.SetRecoveryApprovalMode(r.Context(), org, p.Subject, actor(r), requestID(r), input.ExpectedMode, input.Mode, input.Reason)
	if err != nil {
		s.failure(w, r, err)
		return
	}
	write(w, http.StatusOK, map[string]any{"mode": mode, "auditRecorded": true})
}

func (s *Server) requireSingleOwnerStepUp(w http.ResponseWriter, r *http.Request, org string, repo RecoveryApprovalReader) bool {
	mode, err := repo.RecoveryApprovalMode(r.Context(), org)
	if err != nil {
		s.failure(w, r, err)
		return false
	}
	if mode != store.RecoveryApprovalSingleOwner {
		return true
	}
	if s.requireTwoPersonRecovery {
		problem(w, http.StatusForbidden, "two_person_recovery_required_by_deployment")
		return false
	}
	return s.requireRecoveryStepUp(w, r)
}
