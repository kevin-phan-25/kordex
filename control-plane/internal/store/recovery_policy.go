package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"kordex.local/api/protocol"
)

type RecoveryApprovalMode string

const (
	RecoveryApprovalTwoPerson   RecoveryApprovalMode = "two_person"
	RecoveryApprovalSingleOwner RecoveryApprovalMode = "single_owner"
)

func validRecoveryApprovalMode(mode RecoveryApprovalMode) bool {
	return mode == RecoveryApprovalTwoPerson || mode == RecoveryApprovalSingleOwner
}

func (s *Store) RecoveryApprovalMode(ctx context.Context, organizationID string) (RecoveryApprovalMode, error) {
	var mode RecoveryApprovalMode
	err := s.Pool.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, organizationID).Scan(&mode)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return mode, err
}

// SetRecoveryApprovalMode is an explicit, audited organization configuration
// change. The HTTP boundary requires recent OIDC step-up authentication.
// Existing installations remain two-person until an administrator changes
// the mode; Enterprise deployments can lock this store to two-person mode.
func (s *Store) SetRecoveryApprovalMode(ctx context.Context, organizationID, subject, actor, requestID string, expected, next RecoveryApprovalMode, reason string) (RecoveryApprovalMode, error) {
	reason = strings.TrimSpace(reason)
	if !validRecoveryApprovalMode(expected) || !validRecoveryApprovalMode(next) || reason == "" || len(reason) > 512 || requestID == "" || subject == "" || actor == "" {
		return "", ErrConflict
	}
	if s.RequireTwoPersonRecovery && next != RecoveryApprovalTwoPerson {
		return "", ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var current RecoveryApprovalMode
	if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1 FOR UPDATE`, organizationID).Scan(&current); errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if current != expected {
		return "", ErrConflict
	}
	if current != next {
		var pending int
		if err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM registration_recoveries r
  JOIN registration_recovery_evidence e ON e.id=r.evidence_id
  WHERE r.organization_id=$1 AND
   (r.state='Authorized' OR (r.state='PendingApproval' AND e.observed_at >= now() - interval '5 minutes'))) +
 (SELECT count(*) FROM cluster_recovery_operator_key_rotations WHERE organization_id=$1 AND state='PendingApproval') +
 (SELECT count(*) FROM hub_registration_transfers WHERE organization_id=$1 AND state IN ('PendingApproval','Imported'))`, organizationID).Scan(&pending); err != nil {
			return "", err
		}
		if pending != 0 {
			return "", fmt.Errorf("%w: %w", ErrRecoveryActionsPending, ErrConflict)
		}
	}
	var role string
	if err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2`, organizationID, subject).Scan(&role); errors.Is(err, pgx.ErrNoRows) || err == nil && role != "administrator" {
		return "", ErrUnauthorized
	}
	if err != nil {
		return "", err
	}
	if current == next {
		return current, tx.Commit(ctx)
	}
	if _, err = tx.Exec(ctx, `UPDATE organizations SET recovery_approval_mode=$2 WHERE id=$1 AND recovery_approval_mode=$3`, organizationID, next, current); err != nil {
		return "", err
	}
	metadata, _ := json.Marshal(map[string]string{"from": string(current), "to": string(next), "reason": reason})
	if err = audit(ctx, tx, organizationID, actor, "organization.recovery_approval_mode_changed", organizationID, requestID, metadata); err != nil {
		return "", err
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	return next, nil
}

// requireFreshIndependentRecoveryEvidence prevents single-owner key rotation
// from becoming a self-asserted replacement. The replacement Agent identity
// must have supplied a fresh, valid, cluster-bound independent evidence record.
func requireFreshIndependentRecoveryEvidence(ctx context.Context, tx pgx.Tx, cluster string, now time.Time) error {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT evidence FROM registration_recovery_evidence
WHERE cluster_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL
  AND old_identity_signature IS NULL AND received_at > $2
ORDER BY received_at DESC LIMIT 1 FOR UPDATE`, cluster, now.Add(-5*time.Minute)).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: fresh independent cluster recovery evidence is required", ErrConflict)
	}
	if err != nil {
		return err
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if json.Unmarshal(raw, &evidence) != nil || evidence.ValidateAt(now) != nil || evidence.ManagedClusterID != "" && evidence.ManagedClusterID != cluster || evidence.OldIdentityKeyID != "" || evidence.OldIdentitySignature != "" || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) {
		return fmt.Errorf("%w: fresh independent cluster recovery evidence is invalid", ErrConflict)
	}
	var clusterUID sql.NullString
	var fencingGeneration int64
	if err = tx.QueryRow(ctx, `SELECT cluster_uid,fencing_generation FROM clusters WHERE id=$1`, cluster).Scan(&clusterUID, &fencingGeneration); err != nil {
		return err
	}
	if !clusterUID.Valid || clusterUID.String == "" || evidence.ClusterUID != clusterUID.String || evidence.FencingGeneration != fencingGeneration {
		return fmt.Errorf("%w: recovery evidence identity or fencing state changed", ErrConflict)
	}
	if err = ensureRecoveryQuiescent(ctx, tx, cluster, evidence); err != nil {
		return err
	}
	return nil
}
