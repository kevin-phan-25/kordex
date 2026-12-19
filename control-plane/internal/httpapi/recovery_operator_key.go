package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"net/http"

	"kordex.local/control-plane/internal/store"
)

type RecoveryOperatorKeyRepository interface {
	ListRecoveryOperatorKeys(context.Context, string, string) ([]store.RecoveryOperatorKeyRecord, error)
	InitiateRecoveryOperatorKeyRotation(context.Context, string, string, string, string, string, ed25519.PublicKey, string, string) (store.RecoveryOperatorKeyRotation, error)
	ApproveRecoveryOperatorKeyRotation(context.Context, string, string, string, string, string, string) (store.RecoveryOperatorKeyRotation, error)
	RejectRecoveryOperatorKeyRotation(context.Context, string, string, string, string, string, string) error
}

func (s *Server) recoveryOperatorKeyAdmin(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.repo.(RecoveryOperatorKeyRepository)
	if !ok {
		problem(w, http.StatusServiceUnavailable, "recovery_operator_key_lifecycle_unavailable")
		return
	}
	org := r.PathValue("organizationID")
	if isRecoveryAuthorizationRoute(r.Pattern) {
		policyRepo, ok := s.repo.(RecoveryApprovalReader)
		if !ok {
			problem(w, http.StatusServiceUnavailable, "recovery_policy_unavailable")
			return
		}
		if !s.requireSingleOwnerStepUp(w, r, org, policyRepo) {
			return
		}
	}
	cluster := r.PathValue("clusterID")
	if !validID(cluster) {
		problem(w, http.StatusBadRequest, "invalid_cluster_id")
		return
	}

	if r.Pattern == "GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-keys" {
		keys, err := repo.ListRecoveryOperatorKeys(r.Context(), org, cluster)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]any{"items": keys})
		return
	}

	if r.Pattern == "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations" {
		var input struct {
			PublicKeyPEM               string `json:"publicKeyPem"`
			ProofOfPossessionSignature string `json:"proofOfPossessionSignature"`
			Reason                     string `json:"reason"`
			RequestID                  string `json:"requestId,omitempty"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.RequestID != "" && !validID(input.RequestID) {
			problem(w, http.StatusBadRequest, "invalid_request_id")
			return
		}
		block, rest := pem.Decode([]byte(input.PublicKeyPEM))
		if block == nil || len(bytes.TrimSpace(rest)) != 0 {
			problem(w, http.StatusBadRequest, "invalid_recovery_operator_public_key")
			return
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		public, ok := parsed.(ed25519.PublicKey)
		if err != nil || !ok || len(public) != ed25519.PublicKeySize {
			problem(w, http.StatusBadRequest, "invalid_recovery_operator_public_key")
			return
		}
		reqID := input.RequestID
		if reqID == "" {
			reqID = requestID(r)
		}
		p := principal(r)
		rot, err := repo.InitiateRecoveryOperatorKeyRotation(r.Context(), org, cluster, p.Subject, actor(r), reqID, public, input.ProofOfPossessionSignature, input.Reason)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusAccepted, rot)
		return
	}

	rotationID := r.PathValue("rotationID")
	if !validID(rotationID) {
		problem(w, http.StatusBadRequest, "invalid_rotation_id")
		return
	}
	p := principal(r)

	if r.Pattern == "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations/{rotationID}/reject" {
		if err := repo.RejectRecoveryOperatorKeyRotation(r.Context(), org, cluster, rotationID, p.Subject, actor(r), requestID(r)); err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]string{"status": "rejected"})
		return
	}

	rot, err := repo.ApproveRecoveryOperatorKeyRotation(r.Context(), org, cluster, rotationID, p.Subject, actor(r), requestID(r))
	if err != nil {
		s.failure(w, r, err)
		return
	}
	write(w, http.StatusOK, rot)
}
