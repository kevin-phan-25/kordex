package store

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kordex.local/api/protocol"
)

// RegistrationRetirement is an append-only, two-person record that disables
// one compromised registration while retaining its cluster and recovery
// history for audit.
type RegistrationRetirement struct {
	ID                    string     `json:"id"`
	ClusterID             string     `json:"clusterId"`
	ClusterUID            string     `json:"clusterUid"`
	RecoveryOperatorKeyID string     `json:"recoveryOperatorKeyId"`
	Reason                string     `json:"reason"`
	InitiatedBy           string     `json:"initiatedBy"`
	ApprovedBy            string     `json:"approvedBy,omitempty"`
	State                 string     `json:"state"`
	CreatedAt             time.Time  `json:"createdAt"`
	ApprovedAt            *time.Time `json:"approvedAt,omitempty"`
}

func validRetirementInput(clusterUID, keyID, reason string) bool {
	if strings.TrimSpace(clusterUID) != clusterUID || len(clusterUID) == 0 || len(clusterUID) > 128 {
		return false
	}
	decoded, err := hex.DecodeString(keyID)
	return err == nil && keyID == strings.ToLower(keyID) && len(decoded) == 32 && strings.TrimSpace(reason) == reason && len(reason) > 0 && len(reason) <= 1000
}

// lockRetirementTarget verifies the exact cluster identity and compromised
// recovery-key fingerprint, then rejects retirement while any authority,
// operation, enrollment, recovery, or campaign remains live.
func lockRetirementTarget(ctx context.Context, tx pgx.Tx, org, cluster, clusterUID, keyID string) error {
	var actualOrg, actualUID string
	var recoveryPublic []byte
	var retiredAt *time.Time
	err := tx.QueryRow(ctx, `SELECT organization_id,cluster_uid,recovery_operator_public_key,registration_retired_at
FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg, &actualUID, &recoveryPublic, &retiredAt)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if retiredAt != nil || actualUID == "" || actualUID != clusterUID || len(recoveryPublic) != ed25519.PublicKeySize || protocol.KeyID(ed25519.PublicKey(recoveryPublic)) != keyID {
		return ErrConflict
	}
	// A pending receipt-key rotation must be explicitly resolved before the
	// registration can become terminal. Expire timed-out requests here so a
	// stale request cannot permanently block a safe retirement.
	if _, err = tx.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations
SET state='Expired'
WHERE cluster_id=$1 AND state='PendingApproval' AND expires_at<=transaction_timestamp()`, cluster); err != nil {
		return classify(err)
	}
	var unsafe bool
	err = tx.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM agent_identities WHERE cluster_id=$1 AND revoked_at IS NOT NULL)
 OR EXISTS(SELECT 1 FROM agent_identities WHERE cluster_id=$1 AND revoked_at IS NULL)
 OR EXISTS(SELECT 1 FROM enrollment_tokens WHERE cluster_id=$1 AND consumed_at IS NULL AND expires_at>now())
 OR EXISTS(SELECT 1 FROM registration_recoveries WHERE cluster_id=$1 AND state IN ('PendingApproval','Authorized'))
 OR EXISTS(SELECT 1 FROM cluster_recovery_operator_key_rotations WHERE cluster_id=$1 AND state='PendingApproval')
 OR EXISTS(SELECT 1 FROM node_operations WHERE cluster_id=$1 AND phase NOT IN ('Succeeded','Failed','Cancelled'))
 OR EXISTS(SELECT 1 FROM operation_reservations WHERE cluster_id=$1 AND released_at IS NULL)
 OR EXISTS(
   SELECT 1 FROM campaign_targets t JOIN campaigns c ON c.id=t.campaign_id
   WHERE t.cluster_id=$1 AND c.organization_id=$2
     AND t.state NOT IN ('Succeeded','Failed','Cancelled','Skipped')
     AND c.phase NOT IN ('Draft','Succeeded','Failed','Cancelled','CompletedWithFailures')
 )
 OR EXISTS(
   SELECT 1 FROM campaigns c JOIN clusters target ON target.id=$1
   WHERE c.organization_id=$2 AND c.phase NOT IN ('Draft','Succeeded','Failed','Cancelled','CompletedWithFailures')
     AND (c.spec #> '{selection,clusterIds}' ? $1::text
       OR c.spec #> '{selection,fleetIds}' ? target.fleet_id::text
       OR c.spec #> '{selection,siteIds}' ? target.site_id::text
       OR (
         CASE WHEN jsonb_typeof(c.spec #> '{selection,clusterIds}')='array' THEN jsonb_array_length(c.spec #> '{selection,clusterIds}')=0 ELSE TRUE END
         AND CASE WHEN jsonb_typeof(c.spec #> '{selection,fleetIds}')='array' THEN jsonb_array_length(c.spec #> '{selection,fleetIds}')=0 ELSE TRUE END
         AND CASE WHEN jsonb_typeof(c.spec #> '{selection,siteIds}')='array' THEN jsonb_array_length(c.spec #> '{selection,siteIds}')=0 ELSE TRUE END
       ))
 )`, cluster, org).Scan(&unsafe)
	if err != nil {
		return err
	}
	if unsafe {
		return ErrConflict
	}
	return nil
}

func scanRegistrationRetirement(row pgx.Row) (RegistrationRetirement, error) {
	var result RegistrationRetirement
	err := row.Scan(&result.ID, &result.ClusterID, &result.ClusterUID, &result.RecoveryOperatorKeyID,
		&result.Reason, &result.InitiatedBy, &result.ApprovedBy, &result.State, &result.CreatedAt, &result.ApprovedAt)
	return result, err
}

const registrationRetirementColumns = `id::text,cluster_id::text,cluster_uid,recovery_operator_key_id,reason,
initiated_by,coalesce(approved_by,''),state,created_at,approved_at`

func retirementAuditMetadata(fields map[string]string) json.RawMessage {
	encoded, _ := json.Marshal(fields)
	return encoded
}

// InitiateRegistrationRetirement starts the first half of a two-person
// retirement. The old credential must already be revoked and its pending
// enrollment tokens invalidated through the normal revoke API.
func (s *Store) InitiateRegistrationRetirement(ctx context.Context, org, cluster, clusterUID, keyID, reason, actor, request string) (RegistrationRetirement, error) {
	var result RegistrationRetirement
	if !validRetirementInput(clusterUID, keyID, reason) || actor == "" {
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
	if err = lockRetirementTarget(ctx, tx, org, cluster, clusterUID, keyID); err != nil {
		return result, err
	}
	result.ID, result.ClusterID, result.ClusterUID = NewID(), cluster, clusterUID
	result.RecoveryOperatorKeyID, result.Reason, result.InitiatedBy, result.State = keyID, reason, actor, "PendingApproval"
	err = tx.QueryRow(ctx, `INSERT INTO cluster_registration_retirements
(id,organization_id,cluster_id,cluster_uid,recovery_operator_key_id,reason,initiated_by,state)
VALUES($1,$2,$3,$4,$5,$6,$7,'PendingApproval') RETURNING created_at`, result.ID, org, cluster, clusterUID, keyID, reason, actor).Scan(&result.CreatedAt)
	if err != nil {
		return RegistrationRetirement{}, classify(err)
	}
	if err = audit(ctx, tx, org, actor, "cluster.registration_retirement_initiated", cluster, request, retirementAuditMetadata(map[string]string{
		"retirementId": result.ID, "clusterUid": clusterUID, "recoveryOperatorKeyId": keyID,
	})); err != nil {
		return RegistrationRetirement{}, err
	}
	return result, tx.Commit(ctx)
}

// ApproveRegistrationRetirement completes retirement only when the approver
// is independent and every safety condition is still true at commit time.
func (s *Store) ApproveRegistrationRetirement(ctx context.Context, org, cluster, retirementID, actor, request string) (RegistrationRetirement, error) {
	var result RegistrationRetirement
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return result, err
	}
	var clusterUID, keyID, reason string
	err = tx.QueryRow(ctx, `SELECT cluster_uid,recovery_operator_key_id,reason FROM cluster_registration_retirements
WHERE id=$1 AND organization_id=$2 AND cluster_id=$3 AND state='PendingApproval' FOR UPDATE`, retirementID, org, cluster).Scan(&clusterUID, &keyID, &reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if err = lockRetirementTarget(ctx, tx, org, cluster, clusterUID, keyID); err != nil {
		return result, err
	}
	var initiator string
	if err = tx.QueryRow(ctx, `SELECT initiated_by FROM cluster_registration_retirements WHERE id=$1`, retirementID).Scan(&initiator); err != nil {
		return result, err
	}
	if actor == "" || actor == initiator {
		return result, ErrUnauthorized
	}
	tag, err := tx.Exec(ctx, `UPDATE cluster_recovery_operator_keys
SET state='Revoked',revoked_at=now(),revoked_by=$4,revocation_reason=$5
WHERE cluster_id=$1 AND organization_id=$2 AND key_id=$3 AND state='Active'`, cluster, org, keyID, actor, "registration retired: "+reason)
	if err != nil {
		return result, classify(err)
	}
	if tag.RowsAffected() != 1 {
		return result, ErrConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE clusters SET registration_retired_at=now() WHERE id=$1 AND registration_retired_at IS NULL`, cluster); err != nil {
		return result, classify(err)
	}
	err = tx.QueryRow(ctx, `UPDATE cluster_registration_retirements SET state='Retired',approved_by=$2,approved_at=now()
WHERE id=$1 AND state='PendingApproval' RETURNING `+registrationRetirementColumns, retirementID, actor).Scan(
		&result.ID, &result.ClusterID, &result.ClusterUID, &result.RecoveryOperatorKeyID, &result.Reason,
		&result.InitiatedBy, &result.ApprovedBy, &result.State, &result.CreatedAt, &result.ApprovedAt)
	if err != nil {
		return RegistrationRetirement{}, classify(err)
	}
	if err = audit(ctx, tx, org, actor, "cluster.registration_retired", cluster, request, retirementAuditMetadata(map[string]string{
		"retirementId": result.ID, "clusterUid": clusterUID, "recoveryOperatorKeyId": keyID, "initiatedBy": result.InitiatedBy,
	})); err != nil {
		return RegistrationRetirement{}, err
	}
	return result, tx.Commit(ctx)
}

// RejectRegistrationRetirement records a separate approver's rejection while
// leaving the registration in its original, already-revoked state.
func (s *Store) RejectRegistrationRetirement(ctx context.Context, org, cluster, retirementID, actor, reason, request string) error {
	if strings.TrimSpace(reason) != reason || len(reason) == 0 || len(reason) > 1000 {
		return ErrInvalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return err
	}
	var initiator string
	err = tx.QueryRow(ctx, `SELECT initiated_by FROM cluster_registration_retirements
WHERE id=$1 AND organization_id=$2 AND cluster_id=$3 AND state='PendingApproval' FOR UPDATE`, retirementID, org, cluster).Scan(&initiator)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if actor == "" || actor == initiator {
		return ErrUnauthorized
	}
	if _, err = tx.Exec(ctx, `UPDATE cluster_registration_retirements SET state='Rejected' WHERE id=$1`, retirementID); err != nil {
		return err
	}
	if err = audit(ctx, tx, org, actor, "cluster.registration_retirement_rejected", cluster, request, retirementAuditMetadata(map[string]string{"retirementId": retirementID, "initiatedBy": initiator, "reason": reason})); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) GetRegistrationRetirement(ctx context.Context, org, cluster, retirementID string) (RegistrationRetirement, error) {
	result, err := scanRegistrationRetirement(s.Pool.QueryRow(ctx, `SELECT `+registrationRetirementColumns+`
FROM cluster_registration_retirements WHERE organization_id=$1 AND cluster_id=$2 AND id=$3`, org, cluster, retirementID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RegistrationRetirement{}, ErrNotFound
	}
	return result, err
}
