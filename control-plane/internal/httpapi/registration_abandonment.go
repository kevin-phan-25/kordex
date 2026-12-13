package httpapi

import (
	"context"
	"net/http"

	"kordex.local/control-plane/internal/store"
)

type RegistrationAbandonmentRepository interface {
	CancelUnusedEnrollmentTokens(context.Context, string, string, string, string, string) (int64, error)
	AbandonNeverEnrolledRegistration(context.Context, string, string, string, string, string, string) (store.RegistrationAbandonment, error)
}

func (s *Server) registrationAbandonmentAdmin(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.repo.(RegistrationAbandonmentRepository)
	if !ok {
		problem(w, http.StatusServiceUnavailable, "registration_lifecycle_unavailable")
		return
	}
	org := r.PathValue("organizationID")
	cluster := r.PathValue("clusterID")
	if !validID(cluster) {
		problem(w, http.StatusBadRequest, "invalid_cluster_id")
		return
	}
	p := principal(r)

	if r.Pattern == "POST /v1/organizations/{organizationID}/clusters/{clusterID}/enrollment-tokens/cancel" {
		count, err := repo.CancelUnusedEnrollmentTokens(r.Context(), org, cluster, p.Subject, actor(r), requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]any{"tokensCancelled": count})
		return
	}

	var input struct {
		Reason string `json:"reason"`
	}
	if !decode(w, r, &input) {
		return
	}
	res, err := repo.AbandonNeverEnrolledRegistration(r.Context(), org, cluster, p.Subject, actor(r), requestID(r), input.Reason)
	if err != nil {
		s.failure(w, r, err)
		return
	}
	write(w, http.StatusOK, res)
}
