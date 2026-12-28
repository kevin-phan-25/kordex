package httpapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

func (s *Server) registrationRecoveryAdmin(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.repo.(RegistrationRecoveryRepository)
	if !ok {
		problem(w, http.StatusServiceUnavailable, "registration_recovery_unavailable")
		return
	}
	cluster := r.PathValue("clusterID")
	if !validID(cluster) {
		problem(w, http.StatusBadRequest, "invalid_cluster_id")
		return
	}
	org := r.PathValue("organizationID")
	retireCandidateRoute := r.Pattern == "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-candidates/retire"
	if retireCandidateRoute && !s.requireRecoveryStepUp(w, r) {
		return
	}
	if retireCandidateRoute {
		retirementRepo, ok := s.repo.(RegistrationRecoveryCandidateRetirementRepository)
		if !ok {
			problem(w, http.StatusServiceUnavailable, "registration_recovery_candidate_retirement_unavailable")
			return
		}
		var input struct {
			Reason string `json:"reason"`
		}
		if !decode(w, r, &input) {
			return
		}
		input.Reason = strings.TrimSpace(input.Reason)
		if input.Reason == "" || len(input.Reason) > 512 {
			problem(w, http.StatusBadRequest, "invalid_candidate_retirement_reason")
			return
		}
		count, err := retirementRepo.RetireUnboundRegistrationRecoveryCandidates(r.Context(), org, cluster, actor(r), requestID(r), input.Reason)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]any{"retiredCandidates": count})
		return
	}
	if r.Method == http.MethodGet && r.PathValue("recoveryID") == "" {
		current, found, err := repo.GetActiveRegistrationRecovery(r.Context(), org, cluster)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		if !found {
			write(w, http.StatusOK, map[string]any{"recovery": nil})
			return
		}
		write(w, http.StatusOK, current)
		return
	}
	if isRecoveryAuthorizationRoute(r.Pattern) && !retireCandidateRoute {
		policyRepo, ok := s.repo.(RecoveryApprovalReader)
		if !ok {
			problem(w, http.StatusServiceUnavailable, "recovery_policy_unavailable")
			return
		}
		if !s.requireSingleOwnerStepUp(w, r, org, policyRepo) {
			return
		}
	}
	if r.Pattern == "PUT /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key" {
		var input struct {
			PublicKeyPEM string `json:"publicKeyPem"`
		}
		if !decode(w, r, &input) {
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
		p := principal(r)
		if err = repo.RegisterRegistrationRecoveryOperatorKey(r.Context(), org, cluster, p.Subject, actor(r), requestID(r), public); err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]string{"keyId": protocol.KeyID(public)})
		return
	}
	if r.Method == http.MethodGet {
		recoveryID := r.PathValue("recoveryID")
		if !validID(recoveryID) {
			problem(w, http.StatusBadRequest, "invalid_recovery_id")
			return
		}
		result, err := repo.GetRegistrationRecovery(r.Context(), org, cluster, recoveryID)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, result)
		return
	}
	if r.Pattern == "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries" {
		var input struct {
			Mode string `json:"mode"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.Mode != protocol.RecoveryModeOldIdentity && input.Mode != protocol.RecoveryModeIndependent {
			problem(w, http.StatusBadRequest, "invalid_registration_recovery_mode")
			return
		}
		result, err := repo.InitiateRegistrationRecovery(r.Context(), org, cluster, actor(r), input.Mode, requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		status := http.StatusAccepted
		if result.Resumed {
			status = http.StatusOK
		}
		write(w, status, result)
		return
	}
	recoveryID := r.PathValue("recoveryID")
	if !validID(recoveryID) {
		problem(w, http.StatusBadRequest, "invalid_recovery_id")
		return
	}
	if r.Pattern == "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/cancel" {
		var input struct {
			Receipt *protocol.SignedRegistrationRecoveryCancellationReceipt `json:"receipt,omitempty"`
		}
		if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 && !decode(w, r, &input) {
			return
		}
		if err := repo.CancelRegistrationRecovery(r.Context(), org, cluster, recoveryID, actor(r), requestID(r), input.Receipt); err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]string{"status": "cancelled"})
		return
	}
	signed, result, err := repo.ApproveRegistrationRecovery(r.Context(), org, cluster, recoveryID, actor(r), requestID(r), s.maintenanceKey)
	if err != nil {
		s.failure(w, r, err)
		return
	}
	write(w, http.StatusOK, struct {
		Recovery      store.RegistrationRecovery                       `json:"recovery"`
		Authorization protocol.SignedRegistrationRecoveryAuthorization `json:"authorization"`
	}{Recovery: result, Authorization: signed})
}

func (s *Server) registrationRecoveryAgent(w http.ResponseWriter, r *http.Request, registrationID, keyID string, body []byte) bool {
	recoveryRepo, ok := s.repo.(RegistrationRecoveryAgentRepository)
	if !ok {
		problem(w, http.StatusServiceUnavailable, "registration_recovery_unavailable")
		return true
	}
	switch r.Pattern {
	case "GET /v1/agent/registration-recovery/authorization":
		if len(body) != 0 {
			problem(w, http.StatusBadRequest, "unexpected_body")
			return true
		}
		result, err := recoveryRepo.RegistrationRecoveryAuthorization(r.Context(), registrationID, keyID, r.Header.Get("X-Kordex-Nonce"))
		if err != nil {
			s.failure(w, r, err)
			return true
		}
		write(w, http.StatusOK, result)
		return true
	case "POST /v1/agent/registration-recovery/evidence":
		var evidence protocol.RegistrationRecoveryEvidence
		d := json.NewDecoder(bytes.NewReader(body))
		d.DisallowUnknownFields()
		if r.Header.Get("Content-Type") != "application/json" || d.Decode(&evidence) != nil || d.Decode(new(any)) != io.EOF || evidence.ValidateAt(time.Now().UTC()) != nil {
			problem(w, http.StatusBadRequest, "invalid_registration_recovery_evidence")
			return true
		}
		if evidence.NewClusterID != registrationID || evidence.NewIdentityKeyID != keyID || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) {
			problem(w, http.StatusUnauthorized, "invalid_replacement_registration_proof")
			return true
		}
		if err := recoveryRepo.RecordRegistrationRecoveryEvidence(r.Context(), evidence, r.Header.Get("X-Kordex-Nonce")); err != nil {
			s.failure(w, r, err)
			return true
		}
		write(w, http.StatusAccepted, map[string]string{"status": "evidence_recorded"})
		return true
	case "POST /v1/agent/registration-recovery/complete":
		var completion protocol.RegistrationRecoveryCompletion
		d := json.NewDecoder(bytes.NewReader(body))
		d.DisallowUnknownFields()
		if r.Header.Get("Content-Type") != "application/json" || d.Decode(&completion) != nil || d.Decode(new(any)) != io.EOF || !completion.Validate() {
			problem(w, http.StatusBadRequest, "invalid_registration_recovery_completion")
			return true
		}
		if completion.NewClusterID != registrationID {
			problem(w, http.StatusUnauthorized, "invalid_replacement_registration_proof")
			return true
		}
		// The request signature proves possession of keyID. The repository
		// binds that key to the active identity for already-applied retries;
		// first completion still requires the recovery-authorized candidate key.
		if err := recoveryRepo.CompleteRegistrationRecovery(r.Context(), completion, keyID, r.Header.Get("X-Kordex-Nonce")); err != nil {
			s.failure(w, r, err)
			return true
		}
		write(w, http.StatusOK, map[string]string{"status": "recovery_recorded"})
		return true
	default:
		return false
	}
}
