package httpapi

import (
	"net/http"
	"strings"

	"kordex.local/control-plane/internal/store"
)

func (s *Server) registrationRetirementAdmin(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.repo.(RegistrationRetirementRepository)
	if !ok {
		problem(w, http.StatusServiceUnavailable, "registration_retirement_unavailable")
		return
	}
	org, cluster := r.PathValue("organizationID"), r.PathValue("clusterID")
	if !validID(cluster) {
		problem(w, http.StatusBadRequest, "invalid_cluster_id")
		return
	}
	if r.Pattern == "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements" {
		var input struct {
			ExpectedClusterUID    string `json:"expectedClusterUid"`
			RecoveryOperatorKeyID string `json:"recoveryOperatorKeyId"`
			Reason                string `json:"reason"`
		}
		if !decode(w, r, &input) {
			return
		}
		if strings.TrimSpace(input.ExpectedClusterUID) != input.ExpectedClusterUID || strings.TrimSpace(input.RecoveryOperatorKeyID) != input.RecoveryOperatorKeyID || strings.TrimSpace(input.Reason) != input.Reason {
			problem(w, http.StatusBadRequest, "invalid_registration_retirement")
			return
		}
		result, err := repo.InitiateRegistrationRetirement(r.Context(), org, cluster, input.ExpectedClusterUID,
			input.RecoveryOperatorKeyID, input.Reason, actor(r), requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusAccepted, result)
		return
	}
	retirementID := r.PathValue("retirementID")
	if !validID(retirementID) {
		problem(w, http.StatusBadRequest, "invalid_retirement_id")
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		result, err := repo.GetRegistrationRetirement(r.Context(), org, cluster, retirementID)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, result)
		return
	}
	switch r.Pattern {
	case "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}/approve":
		var input struct{}
		if !decode(w, r, &input) {
			return
		}
		result, err := repo.ApproveRegistrationRetirement(r.Context(), org, cluster, retirementID, actor(r), requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, result)
	case "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}/reject":
		var input struct {
			Reason string `json:"reason"`
		}
		if !decode(w, r, &input) {
			return
		}
		if strings.TrimSpace(input.Reason) != input.Reason || len(input.Reason) == 0 || len(input.Reason) > 1000 {
			problem(w, http.StatusBadRequest, "invalid_rejection_reason")
			return
		}
		if err := repo.RejectRegistrationRetirement(r.Context(), org, cluster, retirementID, actor(r), input.Reason, requestID(r)); err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]string{"status": "rejected"})
	default:
		problem(w, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

var _ RegistrationRetirementRepository = (*store.Store)(nil)
