package httpapi

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"

	"kordex.local/api/protocol"
)

func (s *Server) registrationTransferHubKey(w http.ResponseWriter, _ *http.Request) {
	if len(s.maintenanceKey) != ed25519.PrivateKeySize {
		problem(w, http.StatusServiceUnavailable, "hub_transfer_signer_not_configured")
		return
	}
	public := s.maintenanceKey.Public().(ed25519.PublicKey)
	write(w, http.StatusOK, map[string]string{"keyId": protocol.KeyID(public), "publicKey": protocol.EncodeKey(public)})
}

func (s *Server) hubRegistrationTransferAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && !s.requireRecoveryStepUp(w, r) {
		return
	}
	org, cluster, transferID := r.PathValue("organizationID"), r.PathValue("clusterID"), r.PathValue("transferID")
	if !validID(org) {
		problem(w, http.StatusBadRequest, "invalid_organization_id")
		return
	}
	if r.Method != http.MethodGet {
		policyRepo, ok := s.repo.(RecoveryApprovalReader)
		if !ok {
			problem(w, http.StatusServiceUnavailable, "recovery_policy_unavailable")
			return
		}
		if !s.requireSingleOwnerStepUp(w, r, org, policyRepo) {
			return
		}
	}
	repo, ok := s.repo.(RegistrationHubTransferAdminRepository)
	if !ok {
		problem(w, http.StatusServiceUnavailable, "hub_registration_transfer_unavailable")
		return
	}
	if len(s.maintenanceKey) != ed25519.PrivateKeySize {
		problem(w, http.StatusServiceUnavailable, "hub_transfer_signer_not_configured")
		return
	}
	if r.Pattern == "POST /v1/organizations/{organizationID}/hub-registration-transfer-imports" {
		var input struct {
			FleetID            string                                             `json:"fleetId"`
			SiteID             string                                             `json:"siteId"`
			Name               string                                             `json:"name"`
			Provider           string                                             `json:"provider"`
			SourceHubPublicKey string                                             `json:"sourceHubPublicKey"`
			Release            protocol.SignedRegistrationTransferRelease         `json:"sourceRelease"`
			Consent            protocol.SignedRegistrationTransferOperatorConsent `json:"operatorConsent"`
		}
		if !decode(w, r, &input) {
			return
		}
		public, err := protocol.DecodeKey(input.SourceHubPublicKey)
		if err != nil {
			problem(w, http.StatusBadRequest, "invalid_source_hub_key")
			return
		}
		p := principal(r)
		clusterRecord, transfer, err := repo.ImportHubRegistrationTransfer(r.Context(), org, input.FleetID, input.SiteID, input.Name, input.Provider, p.Subject, actor(r), requestID(r), public, input.Release, input.Consent, protocol.KeyID(s.maintenanceKey.Public().(ed25519.PublicKey)))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusAccepted, map[string]any{"cluster": clusterRecord, "transfer": transfer})
		return
	}
	if !validID(cluster) {
		problem(w, http.StatusBadRequest, "invalid_cluster_id")
		return
	}
	if r.Method == http.MethodGet {
		if !validID(transferID) {
			problem(w, http.StatusBadRequest, "invalid_transfer_id")
			return
		}
		result, err := repo.GetHubRegistrationTransfer(r.Context(), org, cluster, transferID)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, result)
		return
	}
	p := principal(r)
	switch r.Pattern {
	case "POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers":
		var input struct {
			DestinationHubKeyID string `json:"destinationHubKeyId"`
		}
		if !decode(w, r, &input) {
			return
		}
		result, err := repo.InitiateHubRegistrationTransfer(r.Context(), org, cluster, strings.TrimSpace(input.DestinationHubKeyID), p.Subject, actor(r), requestID(r), s.maintenanceKey.Public().(ed25519.PublicKey))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusAccepted, result)
	case "POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}/approve":
		if !validID(transferID) {
			problem(w, http.StatusBadRequest, "invalid_transfer_id")
			return
		}
		result, err := repo.ApproveHubRegistrationTransfer(r.Context(), org, cluster, transferID, p.Subject, actor(r), requestID(r), s.maintenanceKey)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, result)
	case "POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}/authorize":
		if !validID(transferID) {
			problem(w, http.StatusBadRequest, "invalid_transfer_id")
			return
		}
		result, err := repo.AuthorizeHubRegistrationTransfer(r.Context(), org, transferID, p.Subject, actor(r), requestID(r), s.maintenanceKey)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusAccepted, result)
	default:
		problem(w, http.StatusNotFound, "not_found")
	}
}

func (s *Server) hubRegistrationTransferAgent(w http.ResponseWriter, r *http.Request, registrationID, keyID string, body []byte) bool {
	repo, ok := s.repo.(RegistrationHubTransferAgentRepository)
	if !ok {
		problem(w, http.StatusServiceUnavailable, "hub_registration_transfer_unavailable")
		return true
	}
	switch r.Pattern {
	case "GET /v1/agent/hub-registration-transfer/release":
		if len(body) != 0 {
			problem(w, http.StatusBadRequest, "unexpected_body")
			return true
		}
		result, err := repo.PendingSourceHubRegistrationTransfer(r.Context(), registrationID, keyID, r.Header.Get("X-Kordex-Nonce"))
		if err != nil {
			s.failure(w, r, err)
			return true
		}
		write(w, http.StatusOK, result)
	case "POST /v1/agent/hub-registration-transfer/consent":
		var input struct {
			TransferID string                                             `json:"transferId"`
			Consent    protocol.SignedRegistrationTransferOperatorConsent `json:"operatorConsent"`
		}
		if err := json.Unmarshal(body, &input); err != nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return true
		}
		if !validID(input.TransferID) {
			problem(w, http.StatusBadRequest, "invalid_transfer_id")
			return true
		}
		if err := repo.RecordHubRegistrationTransferConsent(r.Context(), input.TransferID, registrationID, keyID, input.Consent, r.Header.Get("X-Kordex-Nonce")); err != nil {
			s.failure(w, r, err)
			return true
		}
		write(w, http.StatusOK, map[string]string{"status": "recorded"})
	case "GET /v1/agent/hub-registration-transfer/authorization":
		if len(body) != 0 {
			problem(w, http.StatusBadRequest, "unexpected_body")
			return true
		}
		result, err := repo.PendingDestinationHubRegistrationTransfer(r.Context(), registrationID, keyID, s.maintenanceKey, r.Header.Get("X-Kordex-Nonce"))
		if err != nil {
			s.failure(w, r, err)
			return true
		}
		write(w, http.StatusOK, result)
	case "POST /v1/agent/hub-registration-transfer/complete":
		if len(s.maintenanceKey) != ed25519.PrivateKeySize {
			problem(w, http.StatusServiceUnavailable, "hub_transfer_signer_not_configured")
			return true
		}
		var receipt protocol.SignedRegistrationTransferOperatorReceipt
		if err := json.Unmarshal(body, &receipt); err != nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return true
		}
		if err := repo.CompleteHubRegistrationTransfer(r.Context(), receipt, registrationID, keyID, s.maintenanceKey.Public().(ed25519.PublicKey), r.Header.Get("X-Kordex-Nonce")); err != nil {
			s.failure(w, r, err)
			return true
		}
		write(w, http.StatusOK, map[string]string{"status": "applied"})
	default:
		problem(w, http.StatusNotFound, "not_found")
	}
	return true
}
