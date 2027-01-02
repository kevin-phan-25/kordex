package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kordex.local/api/protocol"
)

// HubRegistrationTransfer is an immutable review of a cross-Hub registration
// handoff. A source row is PendingApproval then Relinquished. A destination
// row is Imported until the normal locally reconciled recovery applies it.
type HubRegistrationTransfer struct {
	ID                      string                                              `json:"transferId"`
	OrganizationID          string                                              `json:"organizationId"`
	ClusterID               string                                              `json:"clusterId"`
	Direction               string                                              `json:"direction"`
	State                   string                                              `json:"state"`
	ApprovalPolicy          RecoveryApprovalMode                                `json:"approvalPolicy"`
	DestinationHubKey       string                                              `json:"destinationHubKeyId"`
	OldRegistrationID       string                                              `json:"oldRegistrationId"`
	NewRegistrationID       string                                              `json:"newRegistrationId"`
	NewIdentityKeyID        string                                              `json:"newIdentityKeyId"`
	SourceHubKeyID          string                                              `json:"sourceHubKeyId"`
	SourceHubPublicKey      string                                              `json:"sourceHubPublicKey"`
	DestinationHubPublicKey string                                              `json:"destinationHubPublicKey,omitempty"`
	Release                 *protocol.SignedRegistrationTransferRelease         `json:"sourceRelease,omitempty"`
	Consent                 *protocol.SignedRegistrationTransferOperatorConsent `json:"operatorConsent,omitempty"`
	Authorization           *protocol.SignedRegistrationTransferAuthorization   `json:"destinationAuthorization,omitempty"`
	Receipt                 *protocol.SignedRegistrationTransferOperatorReceipt `json:"operatorReceipt,omitempty"`
	InitiatedBy             string                                              `json:"initiatedBy"`
	ApprovedBy              string                                              `json:"approvedBy,omitempty"`
	CreatedAt               time.Time                                           `json:"createdAt"`
	ApprovedAt              *time.Time                                          `json:"approvedAt,omitempty"`
}

func requireOrganizationAdministrator(ctx context.Context, tx pgx.Tx, org, subject string) error {
	var role string
	err := tx.QueryRow(ctx, `SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2`, org, subject).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && role != "administrator" {
		return ErrUnauthorized
	}
	return err
}

func validHubTransferKeyID(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == ed25519.PublicKeySize && value == strings.ToLower(value)
}

// InitiateHubRegistrationTransfer binds a two-person source relinquishment
// request to the Agent's latest fresh, signed replacement candidate.
func (s *Store) InitiateHubRegistrationTransfer(ctx context.Context, org, cluster, destinationHubKeyID, subject, actor, request string, sourceHubPublic ed25519.PublicKey) (HubRegistrationTransfer, error) {
	var result HubRegistrationTransfer
	if len(sourceHubPublic) != ed25519.PublicKeySize || protocol.KeyID(sourceHubPublic) == destinationHubKeyID ||
		!validHubTransferKeyID(destinationHubKeyID) || !protocol.ValidUUID(cluster) || actor == "" || subject == "" {
		return result, ErrInvalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return result, err
	}
	if err = requireOrganizationAdministrator(ctx, tx, org, subject); err != nil {
		return result, err
	}
	var approvalMode RecoveryApprovalMode
	if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, org).Scan(&approvalMode); err != nil {
		return result, err
	}
	if !validRecoveryApprovalMode(approvalMode) || s.RequireTwoPersonRecovery && approvalMode != RecoveryApprovalTwoPerson {
		return result, ErrUnauthorized
	}
	var actualOrg, clusterUID string
	var generation int64
	var operatorPublic, oldPublic []byte
	var oldRegistration, oldKeyID string
	var retiredAt, abandonedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT c.organization_id,c.cluster_uid,c.fencing_generation,c.recovery_operator_public_key,
       c.registration_retired_at,c.registration_abandoned_at,a.registration_id::text,a.key_id,a.public_key
FROM clusters c JOIN agent_identities a ON a.cluster_id=c.id
WHERE c.id=$1 AND a.revoked_at IS NULL FOR UPDATE OF c,a`, cluster).Scan(
		&actualOrg, &clusterUID, &generation, &operatorPublic, &retiredAt, &abandonedAt, &oldRegistration, &oldKeyID, &oldPublic)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if clusterUID == "" || retiredAt != nil || abandonedAt != nil || len(operatorPublic) != ed25519.PublicKeySize || generation < 0 {
		return result, ErrConflict
	}
	var evidenceJSON []byte
	var evidenceID string
	err = tx.QueryRow(ctx, `SELECT id::text,evidence FROM registration_recovery_evidence
WHERE organization_id=$1 AND cluster_id=$2 AND old_registration_id=$3 AND consumed_at IS NULL AND superseded_at IS NULL
ORDER BY observed_at DESC,received_at DESC LIMIT 1 FOR UPDATE`, org, cluster, oldRegistration).Scan(&evidenceID, &evidenceJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, fmt.Errorf("%w: no fresh replacement candidate is available", ErrRecoveryEvidenceUnavailable)
	}
	if err != nil {
		return result, err
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if json.Unmarshal(evidenceJSON, &evidence) != nil || evidence.ValidateAt(s.now()) != nil || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) ||
		evidence.ClusterUID != clusterUID || evidence.ManagedClusterID != cluster || evidence.FencingGeneration != generation ||
		evidence.ActiveOperationCount != 0 || evidence.PendingAcknowledgement != 0 || evidence.ActiveReservationCount != 0 {
		return result, ErrRecoveryEvidenceStale
	}
	if err = ensureRecoveryQuiescent(ctx, tx, cluster, evidence); err != nil {
		return result, err
	}
	var pending bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registration_recoveries WHERE cluster_id=$1 AND state IN ('PendingApproval','Authorized')) OR
 EXISTS(SELECT 1 FROM hub_registration_transfers WHERE cluster_id=$1 AND state IN ('PendingApproval','Relinquished','Imported'))`, cluster).Scan(&pending); err != nil {
		return result, err
	}
	if pending {
		return result, ErrConflict
	}
	result = HubRegistrationTransfer{
		ID: NewID(), OrganizationID: org, ClusterID: cluster, Direction: "Source", State: "PendingApproval",
		DestinationHubKey: destinationHubKeyID, OldRegistrationID: oldRegistration, NewRegistrationID: evidence.NewClusterID,
		NewIdentityKeyID: evidence.NewIdentityKeyID, SourceHubKeyID: protocol.KeyID(sourceHubPublic),
		SourceHubPublicKey: protocol.EncodeKey(sourceHubPublic), InitiatedBy: actor, ApprovalPolicy: approvalMode,
	}
	err = tx.QueryRow(ctx, `INSERT INTO hub_registration_transfers(
transfer_id,organization_id,cluster_id,direction,state,destination_hub_key_id,old_registration_id,new_registration_id,
new_identity_key_id,new_identity_public_key,source_hub_key_id,source_hub_public_key,initiated_by,approval_policy)
VALUES($1,$2,$3,'Source','PendingApproval',$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING created_at`, result.ID, org, cluster,
		destinationHubKeyID, oldRegistration, evidence.NewClusterID, evidence.NewIdentityKeyID,
		[]byte(mustDecodeTransferPublic(evidence.NewIdentityPublicKey)), result.SourceHubKeyID, []byte(sourceHubPublic), actor, approvalMode).Scan(&result.CreatedAt)
	if err != nil {
		return HubRegistrationTransfer{}, classify(err)
	}
	if err = audit(ctx, tx, org, actor, "cluster.hub_transfer_initiated", cluster, request, transferGovernanceMetadata(result.ID, "PendingApproval", destinationHubKeyID, evidenceID, approvalMode)); err != nil {
		return HubRegistrationTransfer{}, err
	}
	return result, tx.Commit(ctx)
}

func mustDecodeTransferPublic(encoded string) ed25519.PublicKey {
	key, _ := protocol.DecodeKey(encoded)
	return key
}

func transferMetadata(id, state, destinationHubKeyID, evidenceID string) json.RawMessage {
	data, _ := json.Marshal(map[string]string{"transferId": id, "state": state, "destinationHubKeyId": destinationHubKeyID, "evidenceId": evidenceID})
	return data
}

func transferGovernanceMetadata(id, state, destinationHubKeyID, evidenceID string, policy RecoveryApprovalMode) json.RawMessage {
	data, _ := json.Marshal(map[string]string{"transferId": id, "state": state, "destinationHubKeyId": destinationHubKeyID, "evidenceId": evidenceID, "approvalPolicy": string(policy)})
	return data
}

// ApproveHubRegistrationTransfer atomically revokes the source identity and
// records a signed release. Retries return the immutable original release.
func (s *Store) ApproveHubRegistrationTransfer(ctx context.Context, org, cluster, transferID, subject, actor, request string, sourceHubSigningKey ed25519.PrivateKey) (HubRegistrationTransfer, error) {
	var result HubRegistrationTransfer
	if len(sourceHubSigningKey) != ed25519.PrivateKeySize || subject == "" || actor == "" {
		return result, ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return result, err
	}
	if err = requireOrganizationAdministrator(ctx, tx, org, subject); err != nil {
		return result, err
	}
	var state, initiatedBy, approvedBy, destinationHubKeyID, oldRegistration string
	var transferPolicy RecoveryApprovalMode
	var newRegistration, newKeyID, sourceHubKeyID string
	var newPublic, sourcePublic []byte
	var existingRelease, existingConsent []byte
	err = tx.QueryRow(ctx, `SELECT state,initiated_by,coalesce(approved_by,''),destination_hub_key_id,old_registration_id::text,new_registration_id::text,
 new_identity_key_id,new_identity_public_key,source_hub_key_id,source_hub_public_key,source_release,operator_consent,approval_policy
FROM hub_registration_transfers WHERE transfer_id=$1 AND organization_id=$2 AND cluster_id=$3 AND direction='Source' FOR UPDATE`,
		transferID, org, cluster).Scan(&state, &initiatedBy, &approvedBy, &destinationHubKeyID, &oldRegistration, &newRegistration,
		&newKeyID, &newPublic, &sourceHubKeyID, &sourcePublic, &existingRelease, &existingConsent, &transferPolicy)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if state == "Relinquished" {
		if len(existingRelease) == 0 {
			return result, ErrConflict
		}
		var signed protocol.SignedRegistrationTransferRelease
		if json.Unmarshal(existingRelease, &signed) != nil || signed.Release.InitiatedBy != initiatedBy || signed.Release.ApprovedBy != approvedBy ||
			protocol.KeyID(sourceHubSigningKey.Public().(ed25519.PublicKey)) != sourceHubKeyID ||
			protocol.VerifyRegistrationTransferRelease(signed, ed25519.PublicKey(sourcePublic), destinationHubKeyID, signed.Release.IssuedAt) != nil {
			return result, ErrConflict
		}
		return scanHubRegistrationTransfer(ctx, tx, transferID, org, cluster)
	}
	if state != "PendingApproval" {
		return result, ErrConflict
	}
	var approvalMode RecoveryApprovalMode
	if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, org).Scan(&approvalMode); err != nil {
		return result, err
	}
	if !validRecoveryApprovalMode(approvalMode) || approvalMode != transferPolicy || s.RequireTwoPersonRecovery && approvalMode != RecoveryApprovalTwoPerson {
		return result, ErrConflict
	}
	if approvalMode == RecoveryApprovalTwoPerson && actor == initiatedBy {
		return result, ErrUnauthorized
	}
	var clusterUID string
	var generation int64
	var operatorPublic, oldPublic []byte
	var activeRegistration, oldKeyID string
	err = tx.QueryRow(ctx, `SELECT c.cluster_uid,c.fencing_generation,c.recovery_operator_public_key,a.registration_id::text,a.key_id,a.public_key
FROM clusters c JOIN agent_identities a ON a.cluster_id=c.id
WHERE c.id=$1 AND c.organization_id=$2 AND a.revoked_at IS NULL FOR UPDATE OF c,a`, cluster, org).Scan(
		&clusterUID, &generation, &operatorPublic, &activeRegistration, &oldKeyID, &oldPublic)
	if err != nil {
		return result, classify(err)
	}
	if clusterUID == "" || len(operatorPublic) != ed25519.PublicKeySize || activeRegistration != oldRegistration || oldKeyID == "" ||
		protocol.KeyID(ed25519.PublicKey(oldPublic)) != oldKeyID || protocol.KeyID(sourceHubSigningKey.Public().(ed25519.PublicKey)) != sourceHubKeyID {
		return result, ErrConflict
	}
	var evidenceJSON []byte
	err = tx.QueryRow(ctx, `SELECT evidence FROM registration_recovery_evidence
WHERE cluster_id=$1 AND old_registration_id=$2 AND new_registration_id=$3 AND new_identity_key_id=$4
AND consumed_at IS NULL AND superseded_at IS NULL ORDER BY observed_at DESC,received_at DESC LIMIT 1 FOR UPDATE`,
		cluster, oldRegistration, newRegistration, newKeyID).Scan(&evidenceJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrRecoveryEvidenceUnavailable
	}
	if err != nil {
		return result, err
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if json.Unmarshal(evidenceJSON, &evidence) != nil || evidence.ValidateAt(s.now()) != nil || evidence.ClusterUID != clusterUID ||
		evidence.FencingGeneration != generation || evidence.NewIdentityKeyID != newKeyID || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) ||
		evidence.ActiveOperationCount != 0 || evidence.PendingAcknowledgement != 0 || evidence.ActiveReservationCount != 0 {
		return result, ErrRecoveryEvidenceStale
	}
	if !protocol.VerifyRegistrationRecoveryOldIdentity(evidence, ed25519.PublicKey(oldPublic)) && evidence.OldIdentityKeyID != "" {
		return result, ErrUnauthorized
	}
	if len(newPublic) != ed25519.PublicKeySize || protocol.KeyID(ed25519.PublicKey(newPublic)) != newKeyID {
		return result, ErrConflict
	}
	if err = ensureRecoveryQuiescent(ctx, tx, cluster, evidence); err != nil {
		return result, err
	}
	var pendingRotation bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registration_recoveries WHERE cluster_id=$1 AND state IN ('PendingApproval','Authorized')) OR
 EXISTS(SELECT 1 FROM operation_reservations WHERE cluster_id=$1 AND released_at IS NULL)`, cluster).Scan(&pendingRotation); err != nil {
		return result, err
	}
	if pendingRotation {
		return result, ErrConflict
	}
	var activeCampaigns int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM campaign_targets t JOIN campaigns c ON c.id=t.campaign_id WHERE t.cluster_id=$1 AND t.state NOT IN ('Succeeded','Failed','Cancelled','Skipped') AND c.phase NOT IN ('Draft','Succeeded','Failed','Cancelled','CompletedWithFailures')`, cluster).Scan(&activeCampaigns); err != nil {
		return result, err
	}
	if activeCampaigns != 0 {
		return result, ErrRecoverySafetyBlocked
	}
	now := s.now()
	var newPublicKey ed25519.PublicKey = ed25519.PublicKey(newPublic)
	release, err := protocol.SignRegistrationTransferRelease(protocol.RegistrationTransferRelease{
		ApprovalPolicy: string(transferPolicy), InitiatedBy: initiatedBy, ApprovedBy: actor,
		TransferID: transferID, DestinationHubKeyID: destinationHubKeyID, ManagedClusterID: cluster,
		ClusterUID: clusterUID, OldRegistrationID: oldRegistration,
		OldIdentityKeyID: oldKeyID, OldIdentityPublicKey: protocol.EncodeKey(ed25519.PublicKey(oldPublic)),
		NewRegistrationID: newRegistration, NewIdentityKeyID: newKeyID, NewIdentityPublicKey: protocol.EncodeKey(newPublicKey),
		RecoveryOperatorKeyID: protocol.KeyID(ed25519.PublicKey(operatorPublic)), RecoveryOperatorPublicKey: protocol.EncodeKey(ed25519.PublicKey(operatorPublic)),
		SourceRetirementID: NewID(), FencingGeneration: generation, OperationDigest: evidence.OperationDigest,
		ActiveOperationCount: 0, ActiveReservationCount: 0, IssuedAt: now, ExpiresAt: now.Add(protocol.RegistrationTransferMaxLifetime),
	}, sourceHubSigningKey)
	if err != nil {
		return result, err
	}
	encoded, err := json.Marshal(release)
	if err != nil {
		return result, err
	}
	retirementID := release.Release.SourceRetirementID
	if _, err = tx.Exec(ctx, `UPDATE agent_identities SET revoked_at=$2 WHERE cluster_id=$1 AND registration_id=$3 AND revoked_at IS NULL`, cluster, now, oldRegistration); err != nil {
		return result, classify(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE enrollment_tokens SET consumed_at=$2 WHERE cluster_id=$1 AND consumed_at IS NULL`, cluster, now); err != nil {
		return result, err
	}
	if _, err = tx.Exec(ctx, `UPDATE hub_registration_transfers SET state='Relinquished',approved_by=$2,approved_at=$3,source_release=$4::jsonb,source_retirement_id=$5 WHERE transfer_id=$1 AND state='PendingApproval'`, transferID, actor, now, encoded, retirementID); err != nil {
		return result, classify(err)
	}
	if err = audit(ctx, tx, org, actor, "cluster.hub_transfer_relinquished", cluster, request, transferGovernanceMetadata(transferID, "Relinquished", destinationHubKeyID, "", transferPolicy)); err != nil {
		return result, err
	}
	if err = tx.Commit(ctx); err != nil {
		return result, classify(err)
	}
	return scanHubRegistrationTransfer(ctx, s.Pool, transferID, org, cluster)
}

func scanHubRegistrationTransfer(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id, org, cluster string) (HubRegistrationTransfer, error) {
	var result HubRegistrationTransfer
	var sourcePublic, releaseJSON, consentJSON, authorizationJSON, receiptJSON []byte
	var approvedAt sql.NullTime
	err := q.QueryRow(ctx, `SELECT transfer_id::text,organization_id::text,cluster_id::text,direction,state,approval_policy,destination_hub_key_id,
old_registration_id::text,new_registration_id::text,new_identity_key_id,source_hub_key_id,source_hub_public_key,
source_release,operator_consent,destination_authorization,operator_receipt,initiated_by,coalesce(approved_by,''),created_at,approved_at
FROM hub_registration_transfers WHERE transfer_id=$1 AND organization_id=$2 AND cluster_id=$3`, id, org, cluster).Scan(
		&result.ID, &result.OrganizationID, &result.ClusterID, &result.Direction, &result.State, &result.ApprovalPolicy, &result.DestinationHubKey,
		&result.OldRegistrationID, &result.NewRegistrationID, &result.NewIdentityKeyID, &result.SourceHubKeyID, &sourcePublic,
		&releaseJSON, &consentJSON, &authorizationJSON, &receiptJSON, &result.InitiatedBy, &result.ApprovedBy, &result.CreatedAt, &approvedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	result.SourceHubPublicKey = protocol.EncodeKey(ed25519.PublicKey(sourcePublic))
	if approvedAt.Valid {
		result.ApprovedAt = &approvedAt.Time
	}
	if len(releaseJSON) > 0 && string(releaseJSON) != "null" {
		var release protocol.SignedRegistrationTransferRelease
		if err = json.Unmarshal(releaseJSON, &release); err != nil {
			return result, err
		}
		result.Release = &release
	}
	if len(consentJSON) > 0 && string(consentJSON) != "null" {
		var consent protocol.SignedRegistrationTransferOperatorConsent
		if err = json.Unmarshal(consentJSON, &consent); err != nil {
			return result, err
		}
		result.Consent = &consent
	}
	if len(authorizationJSON) > 0 && string(authorizationJSON) != "null" {
		var authorization protocol.SignedRegistrationTransferAuthorization
		if err = json.Unmarshal(authorizationJSON, &authorization); err != nil {
			return result, err
		}
		result.Authorization = &authorization
	}
	if len(receiptJSON) > 0 && string(receiptJSON) != "null" {
		var receipt protocol.SignedRegistrationTransferOperatorReceipt
		if err = json.Unmarshal(receiptJSON, &receipt); err != nil {
			return result, err
		}
		result.Receipt = &receipt
	}
	return result, nil
}

func (s *Store) GetHubRegistrationTransfer(ctx context.Context, org, cluster, id string) (HubRegistrationTransfer, error) {
	return scanHubRegistrationTransfer(ctx, s.Pool, id, org, cluster)
}

// Lock the transfer before its cluster, as approval and authorization do.
func lockAgentTransferCluster(ctx context.Context, tx pgx.Tx, cluster string) error {
	var id, org string
	var pinnedOperatorPublic []byte
	err := tx.QueryRow(ctx, `SELECT id::text,organization_id::text,recovery_operator_public_key FROM clusters WHERE id=$1 AND registration_retired_at IS NULL AND registration_abandoned_at IS NULL FOR UPDATE`, cluster).Scan(&id, &org, &pinnedOperatorPublic)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	return requireRecoveryOperatorKeyHistory(ctx, tx, org, cluster, pinnedOperatorPublic)
}

// PendingSourceHubRegistrationTransfer exposes a relinquished source release
// only to the exact replacement Agent identity bound to that release.
func (s *Store) PendingSourceHubRegistrationTransfer(ctx context.Context, registrationID, keyID, nonce string) (HubRegistrationTransfer, error) {
	var id, org, cluster string
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return HubRegistrationTransfer{}, err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `SELECT transfer_id::text,organization_id::text,cluster_id::text FROM hub_registration_transfers
WHERE direction='Source' AND state='Relinquished' AND new_registration_id=$1 AND new_identity_key_id=$2 FOR UPDATE`, registrationID, keyID).Scan(&id, &org, &cluster)
	if errors.Is(err, pgx.ErrNoRows) {
		return HubRegistrationTransfer{}, ErrNotFound
	}
	if err != nil {
		return HubRegistrationTransfer{}, err
	}
	if err = lockAgentTransferCluster(ctx, tx, cluster); err != nil {
		return HubRegistrationTransfer{}, err
	}
	if err = reserveAgentNonceTx(ctx, tx, cluster, nonce); err != nil {
		return HubRegistrationTransfer{}, err
	}
	result, err := scanHubRegistrationTransfer(ctx, tx, id, org, cluster)
	if err != nil {
		return result, err
	}
	if err = tx.Commit(ctx); err != nil {
		return HubRegistrationTransfer{}, err
	}
	return result, nil
}

// RecordHubRegistrationTransferConsent stores one immutable local-Operator
// consent for the replacement identity and source release.
func (s *Store) RecordHubRegistrationTransferConsent(ctx context.Context, transferID, registrationID, authenticatedKeyID string, consent protocol.SignedRegistrationTransferOperatorConsent, nonce string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var org, cluster string
	var state, destinationKeyID, candidateID, candidateKeyID string
	var sourcePublic, releaseJSON, currentConsent []byte
	err = tx.QueryRow(ctx, `SELECT state,organization_id::text,cluster_id::text,destination_hub_key_id,new_registration_id::text,new_identity_key_id,
source_hub_public_key,source_release,operator_consent FROM hub_registration_transfers
WHERE transfer_id=$1 AND direction='Source' FOR UPDATE`, transferID).Scan(&state, &org, &cluster, &destinationKeyID, &candidateID, &candidateKeyID, &sourcePublic, &releaseJSON, &currentConsent)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if state != "Relinquished" || registrationID != candidateID || authenticatedKeyID != candidateKeyID {
		return ErrUnauthorized
	}
	if err = lockAgentTransferCluster(ctx, tx, cluster); err != nil {
		return err
	}
	if err = reserveAgentNonceTx(ctx, tx, cluster, nonce); err != nil {
		return err
	}
	var release protocol.SignedRegistrationTransferRelease
	if json.Unmarshal(releaseJSON, &release) != nil {
		return ErrConflict
	}
	if release.Release.NewRegistrationID != candidateID || release.Release.NewIdentityKeyID != candidateKeyID {
		return ErrUnauthorized
	}
	if err = protocol.VerifyRegistrationTransferOperatorConsent(release, consent, ed25519.PublicKey(sourcePublic), destinationKeyID, s.now()); err != nil {
		return ErrUnauthorized
	}
	if len(currentConsent) > 0 {
		var existing protocol.SignedRegistrationTransferOperatorConsent
		if json.Unmarshal(currentConsent, &existing) == nil && existing.Signature == consent.Signature {
			return tx.Commit(ctx)
		}
		return ErrConflict
	}
	encoded, err := json.Marshal(consent)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE hub_registration_transfers SET operator_consent=$2::jsonb WHERE transfer_id=$1 AND state='Relinquished' AND operator_consent IS NULL`, transferID, encoded); err != nil {
		return classify(err)
	}
	if err = audit(ctx, tx, org, "agent:"+authenticatedKeyID, "cluster.hub_transfer_operator_consent", cluster, transferID, transferMetadata(transferID, "Relinquished", destinationKeyID, "")); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// PendingDestinationHubRegistrationTransfer returns the exact imported
// authorization bundle only to its replacement Agent key.
func (s *Store) PendingDestinationHubRegistrationTransfer(ctx context.Context, registrationID, keyID string, destinationSigningKey ed25519.PrivateKey, nonce string) (HubRegistrationTransfer, error) {
	var id, org, cluster string
	if len(destinationSigningKey) != ed25519.PrivateKeySize {
		return HubRegistrationTransfer{}, ErrUnauthorized
	}
	err := s.Pool.QueryRow(ctx, `SELECT transfer_id::text,organization_id::text,cluster_id::text FROM hub_registration_transfers
WHERE direction='Destination' AND state='Imported' AND destination_authorization IS NOT NULL AND new_registration_id=$1 AND new_identity_key_id=$2`, registrationID, keyID).Scan(&id, &org, &cluster)
	if errors.Is(err, pgx.ErrNoRows) {
		return HubRegistrationTransfer{}, ErrNotFound
	}
	if err != nil {
		return HubRegistrationTransfer{}, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return HubRegistrationTransfer{}, err
	}
	defer tx.Rollback(ctx)
	var state, destinationKeyID string
	var transferPolicy RecoveryApprovalMode
	var sourcePublic, releaseJSON, consentJSON, authorizationJSON []byte
	err = tx.QueryRow(ctx, `SELECT state,destination_hub_key_id,source_hub_public_key,source_release,operator_consent,destination_authorization,approval_policy
FROM hub_registration_transfers WHERE transfer_id=$1 AND organization_id=$2 AND cluster_id=$3 AND direction='Destination' FOR UPDATE`, id, org, cluster).
		Scan(&state, &destinationKeyID, &sourcePublic, &releaseJSON, &consentJSON, &authorizationJSON, &transferPolicy)
	if err != nil {
		return HubRegistrationTransfer{}, err
	}
	if state != "Imported" || destinationKeyID != protocol.KeyID(destinationSigningKey.Public().(ed25519.PublicKey)) {
		return HubRegistrationTransfer{}, ErrNotFound
	}
	if err = lockAgentTransferCluster(ctx, tx, cluster); err != nil {
		return HubRegistrationTransfer{}, err
	}
	if err = reserveAgentNonceTx(ctx, tx, cluster, nonce); err != nil {
		return HubRegistrationTransfer{}, err
	}
	var currentPolicy RecoveryApprovalMode
	if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, org).Scan(&currentPolicy); err != nil {
		return HubRegistrationTransfer{}, err
	}
	if !validRecoveryApprovalMode(transferPolicy) || currentPolicy != transferPolicy || s.RequireTwoPersonRecovery && transferPolicy != RecoveryApprovalTwoPerson {
		return HubRegistrationTransfer{}, ErrUnauthorized
	}
	var release protocol.SignedRegistrationTransferRelease
	var consent protocol.SignedRegistrationTransferOperatorConsent
	var previous protocol.SignedRegistrationTransferAuthorization
	if json.Unmarshal(releaseJSON, &release) != nil || json.Unmarshal(consentJSON, &consent) != nil || json.Unmarshal(authorizationJSON, &previous) != nil {
		return HubRegistrationTransfer{}, ErrConflict
	}
	now := s.now()
	public := destinationSigningKey.Public().(ed25519.PublicKey)
	if previous.Authorization.ApprovalPolicy != string(transferPolicy) || protocol.VerifyRegistrationTransferAuthorization(previous, release, consent, public, ed25519.PublicKey(sourcePublic), previous.Authorization.IssuedAt) != nil {
		return HubRegistrationTransfer{}, ErrConflict
	}
	if now.Before(previous.Authorization.ExpiresAt) {
		result, scanErr := scanHubRegistrationTransfer(ctx, tx, id, org, cluster)
		if scanErr != nil {
			return result, scanErr
		}
		if err = tx.Commit(ctx); err != nil {
			return HubRegistrationTransfer{}, err
		}
		result.DestinationHubPublicKey = protocol.EncodeKey(destinationSigningKey.Public().(ed25519.PublicKey))
		return result, nil
	}
	if err = protocol.VerifyRegistrationTransferOperatorConsent(release, consent, ed25519.PublicKey(sourcePublic), destinationKeyID, now); err != nil {
		return HubRegistrationTransfer{}, ErrRecoveryEvidenceStale
	}
	var destinationGeneration int64
	if err = tx.QueryRow(ctx, `SELECT fencing_generation FROM clusters WHERE organization_id=$1 AND id=$2 FOR UPDATE`, org, cluster).Scan(&destinationGeneration); err != nil {
		return HubRegistrationTransfer{}, classify(err)
	}
	issued := now
	refreshed, err := protocol.SignRegistrationTransferAuthorization(protocol.RegistrationTransferAuthorization{
		ApprovalPolicy: previous.Authorization.ApprovalPolicy, ImportedBy: previous.Authorization.ImportedBy,
		AuthorizedBy:         previous.Authorization.AuthorizedBy,
		LeaseResourceVersion: consent.Consent.LeaseResourceVersion,
		DestinationFencing:   destinationGeneration,
		IssuedAt:             issued, ExpiresAt: issued.Add(protocol.RegistrationTransferAuthLifetime),
	}, release, consent, destinationSigningKey, ed25519.PublicKey(sourcePublic), now)
	if err != nil {
		return HubRegistrationTransfer{}, ErrRecoveryEvidenceStale
	}
	encoded, err := json.Marshal(refreshed)
	if err != nil {
		return HubRegistrationTransfer{}, err
	}
	if _, err = tx.Exec(ctx, `UPDATE hub_registration_transfers SET destination_authorization=$2::jsonb WHERE transfer_id=$1 AND state='Imported'`, id, encoded); err != nil {
		return HubRegistrationTransfer{}, classify(err)
	}
	if err = audit(ctx, tx, org, "agent:"+keyID, "cluster.hub_transfer_authorization_renewed", cluster, id, transferMetadata(id, "Imported", keyID, "")); err != nil {
		return HubRegistrationTransfer{}, err
	}
	result, err := scanHubRegistrationTransfer(ctx, tx, id, org, cluster)
	if err != nil {
		return result, err
	}
	if err = tx.Commit(ctx); err != nil {
		return HubRegistrationTransfer{}, err
	}
	result.DestinationHubPublicKey = protocol.EncodeKey(public)
	return result, nil
}

// ImportHubRegistrationTransfer pins the source Hub public key at a strong-auth
// destination administrator boundary, verifies both source and local Operator
// signatures, and creates the permanent destination identity plus an expired
// source identity row that is usable only by the recovery-evidence path.
func (s *Store) ImportHubRegistrationTransfer(ctx context.Context, org, fleet, site, name, provider, subject, actor, request string, sourceHubPublic ed25519.PublicKey, release protocol.SignedRegistrationTransferRelease, consent protocol.SignedRegistrationTransferOperatorConsent, destinationHubKeyID string) (Cluster, HubRegistrationTransfer, error) {
	var cluster Cluster
	var transfer HubRegistrationTransfer
	if len(sourceHubPublic) != ed25519.PublicKeySize || !supportedTransferProvider(provider) || strings.TrimSpace(name) != name || len(name) < 1 || len(name) > 128 || actor == "" || subject == "" {
		return cluster, transfer, ErrInvalid
	}
	if err := protocol.VerifyRegistrationTransferOperatorConsent(release, consent, sourceHubPublic, destinationHubKeyID, s.now()); err != nil {
		return cluster, transfer, ErrUnauthorized
	}
	if sourceHubPublic == nil || release.Release.SourceHubKeyID != protocol.KeyID(sourceHubPublic) {
		return cluster, transfer, ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return cluster, transfer, err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return cluster, transfer, err
	}
	if err = requireOrganizationAdministrator(ctx, tx, org, subject); err != nil {
		return cluster, transfer, err
	}
	var destinationPolicy RecoveryApprovalMode
	if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, org).Scan(&destinationPolicy); err != nil {
		return cluster, transfer, err
	}
	if !validRecoveryApprovalMode(destinationPolicy) || s.RequireTwoPersonRecovery && destinationPolicy != RecoveryApprovalTwoPerson {
		return cluster, transfer, ErrUnauthorized
	}
	// Idempotent replay of the exact imported release returns the same durable
	// destination identity; a different receipt for the transfer ID is denied.
	var existingRelease, existingConsent []byte
	var existingPolicy RecoveryApprovalMode
	err = tx.QueryRow(ctx, `SELECT source_release,operator_consent,approval_policy FROM hub_registration_transfers WHERE transfer_id=$1 AND direction='Destination' FOR UPDATE`, release.Release.TransferID).Scan(&existingRelease, &existingConsent, &existingPolicy)
	if err == nil {
		var existing protocol.SignedRegistrationTransferRelease
		var priorConsent protocol.SignedRegistrationTransferOperatorConsent
		if existingPolicy != destinationPolicy || json.Unmarshal(existingRelease, &existing) != nil || json.Unmarshal(existingConsent, &priorConsent) != nil ||
			existing.Release.SourceRetirementID != release.Release.SourceRetirementID || existing.Signature != release.Signature || priorConsent.Signature != consent.Signature {
			return cluster, transfer, ErrConflict
		}
		cluster, err = loadClusterByID(ctx, tx, org, release.Release.ManagedClusterID)
		if err != nil {
			return cluster, transfer, err
		}
		var pinnedRecoveryKey []byte
		if err = tx.QueryRow(ctx, `SELECT recovery_operator_public_key FROM clusters WHERE organization_id=$1 AND id=$2 FOR UPDATE`, org, release.Release.ManagedClusterID).Scan(&pinnedRecoveryKey); err != nil {
			return cluster, transfer, err
		}
		// An idempotent import must not turn a partially initialized legacy row
		// into an apparently healthy transfer. Migration 043 repairs only
		// provenance-verifiable historical imports; runtime retries fail closed.
		if err = requireRecoveryOperatorKeyHistory(ctx, tx, org, release.Release.ManagedClusterID, pinnedRecoveryKey); err != nil {
			return cluster, transfer, err
		}
		transfer, err = scanHubRegistrationTransfer(ctx, tx, release.Release.TransferID, org, release.Release.ManagedClusterID)
		return cluster, transfer, err
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return cluster, transfer, err
	}
	r := release.Release
	recoveryOperatorPublic := mustDecodeTransferPublic(r.RecoveryOperatorPublicKey)
	if protocol.KeyID(recoveryOperatorPublic) != r.RecoveryOperatorKeyID {
		return cluster, transfer, ErrUnauthorized
	}
	if _, err = tx.Exec(ctx, `INSERT INTO clusters(id,organization_id,fleet_id,site_id,name,provider,cluster_uid,fencing_generation,recovery_operator_public_key)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, r.ManagedClusterID, org, fleet, site, name, provider, r.ClusterUID, r.FencingGeneration,
		recoveryOperatorPublic); err != nil {
		return cluster, transfer, classify(err)
	}
	// The cluster pin and its immutable generation-one lifecycle record form
	// one authorization state. Commit both with the transfer provenance below.
	if _, err = tx.Exec(ctx, `INSERT INTO cluster_recovery_operator_keys (
  cluster_id,organization_id,generation,key_id,public_key,state,registered_by,registered_at
) VALUES ($1,$2,1,$3,$4,'Active',$5,transaction_timestamp())`, r.ManagedClusterID, org,
		r.RecoveryOperatorKeyID, []byte(recoveryOperatorPublic), actor); err != nil {
		return cluster, transfer, classify(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO agent_identities(cluster_id,registration_id,key_id,public_key,expires_at)
VALUES($1,$2,$3,$4,$5)`, r.ManagedClusterID, r.OldRegistrationID, r.OldIdentityKeyID,
		mustDecodeTransferPublic(r.OldIdentityPublicKey), s.now().Add(-time.Second)); err != nil {
		return cluster, transfer, classify(err)
	}
	releaseJSON, err := json.Marshal(release)
	if err != nil {
		return cluster, transfer, err
	}
	consentJSON, err := json.Marshal(consent)
	if err != nil {
		return cluster, transfer, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO hub_registration_transfers(
transfer_id,organization_id,cluster_id,direction,state,destination_hub_key_id,old_registration_id,new_registration_id,
new_identity_key_id,new_identity_public_key,source_hub_key_id,source_hub_public_key,source_release,operator_consent,
source_retirement_id,initiated_by,approved_by,approved_at,approval_policy)
VALUES($1,$2,$3,'Destination','Imported',$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,NULL,NULL,$15)`,
		r.TransferID, org, r.ManagedClusterID, destinationHubKeyID, r.OldRegistrationID, r.NewRegistrationID, r.NewIdentityKeyID,
		mustDecodeTransferPublic(r.NewIdentityPublicKey), r.SourceHubKeyID, []byte(sourceHubPublic), releaseJSON, consentJSON,
		r.SourceRetirementID, actor, destinationPolicy)
	if err != nil {
		return cluster, transfer, classify(err)
	}
	if err = audit(ctx, tx, org, actor, "cluster.hub_transfer_imported", r.ManagedClusterID, request, transferGovernanceMetadata(r.TransferID, "Imported", destinationHubKeyID, "", destinationPolicy)); err != nil {
		return cluster, transfer, err
	}
	if err = tx.Commit(ctx); err != nil {
		return cluster, transfer, classify(err)
	}
	cluster, err = loadClusterByID(ctx, s.Pool, org, r.ManagedClusterID)
	if err != nil {
		return cluster, transfer, err
	}
	transfer, err = scanHubRegistrationTransfer(ctx, s.Pool, r.TransferID, org, r.ManagedClusterID)
	return cluster, transfer, err
}

func supportedTransferProvider(provider string) bool {
	switch provider {
	case "self-managed", "gke", "eks", "aks":
		return true
	default:
		return false
	}
}

func loadClusterByID(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, org, id string) (Cluster, error) {
	var result Cluster
	var clusterUID sql.NullString
	err := q.QueryRow(ctx, `SELECT id::text,organization_id::text,fleet_id::text,site_id::text,name,provider,cluster_uid,created_at
FROM clusters WHERE organization_id=$1 AND id=$2`, org, id).Scan(&result.ID, &result.OrganizationID, &result.FleetID, &result.SiteID, &result.Name, &result.Provider, &clusterUID, &result.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if clusterUID.Valid {
		result.ClusterUID = &clusterUID.String
	}
	return result, err
}

// AuthorizeHubRegistrationTransfer applies the destination organization's
// configured approval policy and issues one short-lived Lease-bound command.
func (s *Store) AuthorizeHubRegistrationTransfer(ctx context.Context, org, transferID, subject, actor, request string, destinationHubSigningKey ed25519.PrivateKey) (HubRegistrationTransfer, error) {
	var result HubRegistrationTransfer
	if len(destinationHubSigningKey) != ed25519.PrivateKeySize || subject == "" || actor == "" {
		return result, ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return result, err
	}
	if err = requireOrganizationAdministrator(ctx, tx, org, subject); err != nil {
		return result, err
	}
	var cluster, state, destinationKeyID, initiatedBy, approvedBy string
	var transferPolicy RecoveryApprovalMode
	var sourceKey, releaseJSON, consentJSON, existingAuthorization []byte
	if err = tx.QueryRow(ctx, `SELECT cluster_id::text,state,destination_hub_key_id,initiated_by,coalesce(approved_by,''),source_hub_public_key,source_release,operator_consent,destination_authorization,approval_policy
FROM hub_registration_transfers WHERE transfer_id=$1 AND organization_id=$2 AND direction='Destination' FOR UPDATE`, transferID, org).Scan(
		&cluster, &state, &destinationKeyID, &initiatedBy, &approvedBy, &sourceKey, &releaseJSON, &consentJSON, &existingAuthorization, &transferPolicy); errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	} else if err != nil {
		return result, err
	}
	if protocol.KeyID(destinationHubSigningKey.Public().(ed25519.PublicKey)) != destinationKeyID {
		return result, ErrUnauthorized
	}
	if state != "Imported" {
		return result, ErrConflict
	}
	var approvalMode RecoveryApprovalMode
	if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, org).Scan(&approvalMode); err != nil {
		return result, err
	}
	if !validRecoveryApprovalMode(approvalMode) || approvalMode != transferPolicy || s.RequireTwoPersonRecovery && approvalMode != RecoveryApprovalTwoPerson {
		return result, ErrConflict
	}
	if approvalMode == RecoveryApprovalTwoPerson && actor == initiatedBy {
		return result, ErrUnauthorized
	}
	// Check lifecycle continuity before either issuing a new authorization or
	// returning a previously signed authorization on exact retry. A retry must
	// not bypass missing/revoked history after a restore or partial repair.
	var destinationGeneration int64
	var operatorPublic []byte
	if err = tx.QueryRow(ctx, `SELECT fencing_generation,recovery_operator_public_key FROM clusters WHERE organization_id=$1 AND id=$2 FOR UPDATE`, org, cluster).Scan(&destinationGeneration, &operatorPublic); err != nil {
		return result, classify(err)
	}
	if err = requireRecoveryOperatorKeyHistory(ctx, tx, org, cluster, operatorPublic); err != nil {
		return result, err
	}
	var release protocol.SignedRegistrationTransferRelease
	var consent protocol.SignedRegistrationTransferOperatorConsent
	if json.Unmarshal(releaseJSON, &release) != nil || json.Unmarshal(consentJSON, &consent) != nil {
		return result, ErrConflict
	}
	if len(existingAuthorization) != 0 {
		var existing protocol.SignedRegistrationTransferAuthorization
		if err = json.Unmarshal(existingAuthorization, &existing); err != nil {
			return result, err
		}
		if existing.Authorization.ApprovalPolicy != string(transferPolicy) || existing.Authorization.ImportedBy != initiatedBy || existing.Authorization.AuthorizedBy != approvedBy ||
			protocol.VerifyRegistrationTransferAuthorization(existing, release, consent, destinationHubSigningKey.Public().(ed25519.PublicKey), ed25519.PublicKey(sourceKey), existing.Authorization.IssuedAt) != nil {
			return result, ErrConflict
		}
		result, err = scanHubRegistrationTransfer(ctx, tx, transferID, org, cluster)
		if err != nil {
			return result, err
		}
		return result, tx.Commit(ctx)
	}
	sourcePublic := ed25519.PublicKey(sourceKey)
	now := s.now()
	if err = protocol.VerifyRegistrationTransferOperatorConsent(release, consent, sourcePublic, destinationKeyID, now); err != nil {
		return result, ErrUnauthorized
	}
	issued := now
	authorization, err := protocol.SignRegistrationTransferAuthorization(protocol.RegistrationTransferAuthorization{
		ApprovalPolicy: string(transferPolicy), ImportedBy: initiatedBy, AuthorizedBy: actor,
		DestinationFencing: destinationGeneration, LeaseResourceVersion: consent.Consent.LeaseResourceVersion,
		IssuedAt: issued, ExpiresAt: issued.Add(protocol.RegistrationTransferAuthLifetime),
	}, release, consent, destinationHubSigningKey, sourcePublic, now)
	if err != nil {
		return result, err
	}
	encoded, err := json.Marshal(authorization)
	if err != nil {
		return result, err
	}
	if _, err = tx.Exec(ctx, `UPDATE hub_registration_transfers SET destination_authorization=$2::jsonb,approved_by=$3,approved_at=$4 WHERE transfer_id=$1 AND state='Imported' AND destination_authorization IS NULL`, transferID, encoded, actor, now); err != nil {
		return result, classify(err)
	}
	if err = audit(ctx, tx, org, actor, "cluster.hub_transfer_authorized", cluster, request, transferGovernanceMetadata(transferID, "Imported", destinationKeyID, "", transferPolicy)); err != nil {
		return result, err
	}
	if err = tx.Commit(ctx); err != nil {
		return result, classify(err)
	}
	return scanHubRegistrationTransfer(ctx, s.Pool, transferID, org, cluster)
}

// CompleteHubRegistrationTransfer consumes the local Operator's signed proof
// after its Lease CAS, activates only the candidate bound to the release, and
// advances the destination's permanent fencing generation.
func (s *Store) CompleteHubRegistrationTransfer(ctx context.Context, receipt protocol.SignedRegistrationTransferOperatorReceipt, registrationID, authenticatedKeyID string, destinationHubPublic ed25519.PublicKey, nonce string) error {
	r := receipt.Receipt
	if !r.Validate() || registrationID != r.NewRegistrationID || authenticatedKeyID == "" || len(destinationHubPublic) != ed25519.PublicKeySize {
		return ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var org, cluster string
	if err = tx.QueryRow(ctx, `SELECT organization_id::text,cluster_id::text FROM hub_registration_transfers WHERE transfer_id=$1 AND direction='Destination' FOR UPDATE`, r.TransferID).Scan(&org, &cluster); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if r.ManagedClusterID != cluster {
		return ErrUnauthorized
	}
	var lockedOrg, clusterUID string
	var pinnedOperatorPublic []byte
	if err = tx.QueryRow(ctx, `SELECT organization_id::text,cluster_uid,recovery_operator_public_key FROM clusters WHERE id=$1 AND registration_retired_at IS NULL AND registration_abandoned_at IS NULL FOR UPDATE`, cluster).Scan(&lockedOrg, &clusterUID, &pinnedOperatorPublic); errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	} else if err != nil {
		return err
	}
	if lockedOrg != org || clusterUID == "" {
		return ErrUnauthorized
	}
	if err = requireRecoveryOperatorKeyHistory(ctx, tx, org, cluster, pinnedOperatorPublic); err != nil {
		return err
	}
	if err = reserveAgentNonceTx(ctx, tx, cluster, nonce); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('agent-registration:'||$1,0))`, r.NewRegistrationID); err != nil {
		return err
	}
	var state, destinationHubKeyID string
	var releaseJSON, consentJSON, authorizationJSON, existingReceipt []byte
	var sourcePublic, operatorPublic []byte
	if err = tx.QueryRow(ctx, `SELECT t.state,t.destination_hub_key_id,t.source_hub_public_key,t.source_release,t.operator_consent,t.destination_authorization,t.operator_receipt,c.recovery_operator_public_key
FROM hub_registration_transfers t JOIN clusters c ON c.id=t.cluster_id
WHERE t.transfer_id=$1 AND t.organization_id=$2 AND t.direction='Destination' FOR UPDATE OF t,c`, r.TransferID, org).Scan(
		&state, &destinationHubKeyID, &sourcePublic, &releaseJSON, &consentJSON, &authorizationJSON, &existingReceipt, &operatorPublic); err != nil {
		return err
	}
	if state == "Applied" {
		var active bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM agent_identities
WHERE cluster_id=$1 AND registration_id=$2 AND key_id=$3 AND revoked_at IS NULL AND expires_at>now())`,
			cluster, r.NewRegistrationID, authenticatedKeyID).Scan(&active); err != nil {
			return err
		}
		if !active {
			return ErrUnauthorized
		}
		var prior protocol.SignedRegistrationTransferOperatorReceipt
		if json.Unmarshal(existingReceipt, &prior) == nil && prior.Signature == receipt.Signature {
			return tx.Commit(ctx)
		}
		return ErrConflict
	}
	if state != "Imported" || len(authorizationJSON) == 0 {
		return ErrConflict
	}
	var release protocol.SignedRegistrationTransferRelease
	var consent protocol.SignedRegistrationTransferOperatorConsent
	var authorization protocol.SignedRegistrationTransferAuthorization
	if json.Unmarshal(releaseJSON, &release) != nil || json.Unmarshal(consentJSON, &consent) != nil || json.Unmarshal(authorizationJSON, &authorization) != nil {
		return ErrConflict
	}
	if protocol.KeyID(destinationHubPublic) != destinationHubKeyID || protocol.VerifyRegistrationTransferAuthorization(authorization, release, consent, destinationHubPublic, ed25519.PublicKey(sourcePublic), r.TransferredAt) != nil ||
		protocol.VerifyRegistrationTransferOperatorReceipt(receipt, ed25519.PublicKey(operatorPublic)) != nil {
		return ErrUnauthorized
	}
	digest, err := protocol.RegistrationTransferAuthorizationDigest(authorization)
	if err != nil || digest != r.AuthorizationDigest || r.TransferID != authorization.Authorization.TransferID || r.ClusterUID != authorization.Authorization.ClusterUID ||
		r.OldRegistrationID != authorization.Authorization.OldRegistrationID || r.NewRegistrationID != authorization.Authorization.NewRegistrationID ||
		r.ExpectedLeaseResourceVersion != authorization.Authorization.LeaseResourceVersion || r.ExpectedFencingGeneration != authorization.Authorization.ExpectedFencing ||
		r.FencingGeneration != authorization.Authorization.NewFencing || r.OperationDigest != authorization.Authorization.OperationDigest ||
		r.TransferredAt.Before(authorization.Authorization.IssuedAt) || !r.TransferredAt.Before(authorization.Authorization.ExpiresAt) {
		return ErrUnauthorized
	}
	if authenticatedKeyID != authorization.Authorization.NewIdentityKeyID {
		return ErrUnauthorized
	}
	var currentGeneration int64
	var currentUID string
	if err = tx.QueryRow(ctx, `SELECT fencing_generation,cluster_uid FROM clusters WHERE organization_id=$1 AND id=$2 FOR UPDATE`, org, cluster).Scan(&currentGeneration, &currentUID); err != nil {
		return err
	}
	if currentGeneration != authorization.Authorization.DestinationFencing || currentUID != r.ClusterUID {
		return ErrConflict
	}
	encodedReceipt, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE hub_registration_transfers SET state='Applied',operator_receipt=$2::jsonb,applied_at=$3 WHERE transfer_id=$1 AND state='Imported'`, r.TransferID, encodedReceipt, s.now()); err != nil {
		return classify(err)
	}
	command := authorization.Authorization
	updated, err := tx.Exec(ctx, `UPDATE agent_identities SET registration_id=$2,key_id=$3,public_key=$4,expires_at=$5,revoked_at=NULL
WHERE cluster_id=$1 AND registration_id=$6 AND revoked_at IS NULL`, cluster, r.NewRegistrationID, command.NewIdentityKeyID,
		mustDecodeTransferPublic(command.NewIdentityPublicKey), s.now().Add(protocol.KeyLifetime), r.OldRegistrationID)
	if err != nil {
		return classify(err)
	}
	if updated.RowsAffected() != 1 {
		return ErrConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE clusters SET fencing_generation=$2 WHERE id=$1 AND fencing_generation=$3`, cluster, r.FencingGeneration, currentGeneration); err != nil {
		return classify(err)
	}
	if err = audit(ctx, tx, org, "agent:"+authenticatedKeyID, "cluster.hub_transfer_applied", cluster, r.TransferID, transferMetadata(r.TransferID, "Applied", destinationHubKeyID, "")); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
