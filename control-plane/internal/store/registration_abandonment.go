package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// RegistrationLifecycleState distinguishes all six supported registration states.
const (
	LifecycleNeverEnrolled = "NeverEnrolled"
	LifecycleActive        = "Active"
	LifecycleRevoked       = "Revoked"
	LifecycleAbandoned     = "Abandoned"
	LifecycleRetired       = "Retired"
	LifecycleRecovering    = "Recovering"
)

// RegistrationAbandonment records permanent abandonment of a never-enrolled
// cluster registration.
type RegistrationAbandonment struct {
	ClusterID      string    `json:"clusterId"`
	OrganizationID string    `json:"organizationId"`
	State          string    `json:"state"`
	AbandonedBy    string    `json:"abandonedBy"`
	AbandonedAt    time.Time `json:"abandonedAt"`
	Reason         string    `json:"reason"`
	TokensRevoked  int64     `json:"tokensRevoked"`
}

// CancelUnusedEnrollmentTokens invalidates all unconsumed enrollment tokens
// for a cluster without altering any active agent identity.
func (s *Store) CancelUnusedEnrollmentTokens(ctx context.Context, org, cluster, authorizationSubject, actor, requestID string) (int64, error) {
	if authorizationSubject == "" || strings.TrimSpace(actor) == "" {
		return 0, ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	var actualOrg string
	err = tx.QueryRow(ctx, `SELECT organization_id FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && actualOrg != org) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}

	var role string
	if err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2`, org, authorizationSubject).Scan(&role); errors.Is(err, pgx.ErrNoRows) || (err == nil && role != "administrator" && role != "operator") {
		return 0, ErrUnauthorized
	}
	if err != nil {
		return 0, err
	}

	tag, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET consumed_at=now() WHERE cluster_id=$1 AND consumed_at IS NULL`, cluster)
	if err != nil {
		return 0, err
	}
	count := tag.RowsAffected()
	meta, _ := json.Marshal(map[string]any{"tokensCancelled": count})
	if err = audit(ctx, tx, org, actor, "agent.enrollment_cancelled", cluster, requestID, meta); err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return count, nil
}

// AbandonNeverEnrolledRegistration permanently marks a never-enrolled cluster
// registration as Abandoned and cancels any unused enrollment tokens.
// Fails closed (ErrConflict) if the cluster has ever enrolled (cluster_uid or
// agent_identities row exists) or has already been retired.
func (s *Store) AbandonNeverEnrolledRegistration(
	ctx context.Context,
	org, cluster, authorizationSubject, actor, requestID, reason string,
) (RegistrationAbandonment, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return RegistrationAbandonment{}, ErrConflict
	}
	if authorizationSubject == "" || strings.TrimSpace(actor) == "" {
		return RegistrationAbandonment{}, ErrUnauthorized
	}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return RegistrationAbandonment{}, err
	}
	defer tx.Rollback(ctx)

	var actualOrg string
	var clusterUID *string
	var retiredAt, abandonedAt *time.Time
	var abandonedBy, abandonReason *string
	err = tx.QueryRow(ctx, `SELECT organization_id,cluster_uid,registration_retired_at,registration_abandoned_at,registration_abandoned_by,registration_abandon_reason
FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(
		&actualOrg, &clusterUID, &retiredAt, &abandonedAt, &abandonedBy, &abandonReason,
	)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && actualOrg != org) {
		return RegistrationAbandonment{}, ErrNotFound
	}
	if err != nil {
		return RegistrationAbandonment{}, err
	}

	var role string
	if err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2`, org, authorizationSubject).Scan(&role); errors.Is(err, pgx.ErrNoRows) || (err == nil && role != "administrator") {
		return RegistrationAbandonment{}, ErrUnauthorized
	}
	if err != nil {
		return RegistrationAbandonment{}, err
	}

	// Idempotent retry if already abandoned with same reason.
	if abandonedAt != nil {
		if abandonReason != nil && *abandonReason == reason && abandonedBy != nil {
			if commitErr := tx.Commit(ctx); commitErr != nil {
				return RegistrationAbandonment{}, commitErr
			}
			return RegistrationAbandonment{
				ClusterID:      cluster,
				OrganizationID: org,
				State:          LifecycleAbandoned,
				AbandonedBy:    *abandonedBy,
				AbandonedAt:    *abandonedAt,
				Reason:         *abandonReason,
				TokensRevoked:  0,
			}, nil
		}
		return RegistrationAbandonment{}, ErrConflict
	}

	// Enrolled or retired clusters cannot be abandoned; they require authorized retirement/recovery.
	if clusterUID != nil || retiredAt != nil {
		return RegistrationAbandonment{}, ErrConflict
	}
	var hadIdentity bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_identities WHERE cluster_id=$1)`, cluster).Scan(&hadIdentity); err != nil {
		return RegistrationAbandonment{}, err
	}
	if hadIdentity {
		return RegistrationAbandonment{}, ErrConflict
	}
	// Keep the terminal lifecycle transition ordered with recovery-key rotation.
	// Timed-out requests can be expired; a live request must be rejected or
	// otherwise resolved by its authorized two-person workflow first.
	if _, err = tx.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations
SET state='Expired'
WHERE cluster_id=$1 AND state='PendingApproval' AND expires_at<=transaction_timestamp()`, cluster); err != nil {
		return RegistrationAbandonment{}, classify(err)
	}
	var pendingRotation bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(
  SELECT 1 FROM cluster_recovery_operator_key_rotations
  WHERE cluster_id=$1 AND state='PendingApproval'
)`, cluster).Scan(&pendingRotation); err != nil {
		return RegistrationAbandonment{}, err
	}
	if pendingRotation {
		return RegistrationAbandonment{}, ErrConflict
	}

	tag, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET consumed_at=now() WHERE cluster_id=$1 AND consumed_at IS NULL`, cluster)
	if err != nil {
		return RegistrationAbandonment{}, err
	}
	revokedCount := tag.RowsAffected()

	var now time.Time
	err = tx.QueryRow(ctx, `UPDATE clusters
SET registration_abandoned_at=transaction_timestamp(),registration_abandoned_by=$2,registration_abandon_reason=$3
WHERE id=$1 AND registration_abandoned_at IS NULL
RETURNING registration_abandoned_at`, cluster, actor, reason).Scan(&now)
	if err != nil {
		return RegistrationAbandonment{}, classify(err)
	}

	meta, _ := json.Marshal(map[string]any{
		"reason":        reason,
		"tokensRevoked": revokedCount,
		"state":         LifecycleAbandoned,
	})
	if err = audit(ctx, tx, org, actor, "cluster.registration_abandoned", cluster, requestID, meta); err != nil {
		return RegistrationAbandonment{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return RegistrationAbandonment{}, classify(err)
	}
	return RegistrationAbandonment{
		ClusterID:      cluster,
		OrganizationID: org,
		State:          LifecycleAbandoned,
		AbandonedBy:    actor,
		AbandonedAt:    now,
		Reason:         reason,
		TokensRevoked:  revokedCount,
	}, nil
}

// GetClusterRegistrationLifecycleState classifies a cluster's authoritative
// registration lifecycle state.
func (s *Store) GetClusterRegistrationLifecycleState(ctx context.Context, org, cluster string) (string, error) {
	var actualOrg string
	var retiredAt, abandonedAt *time.Time
	err := s.Pool.QueryRow(ctx, `SELECT organization_id,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1`, cluster).Scan(
		&actualOrg, &retiredAt, &abandonedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && actualOrg != org) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if retiredAt != nil {
		return LifecycleRetired, nil
	}
	if abandonedAt != nil {
		return LifecycleAbandoned, nil
	}
	var recovering bool
	if err = s.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registration_recoveries WHERE cluster_id=$1 AND state IN ('PendingApproval','Authorized'))`, cluster).Scan(&recovering); err != nil {
		return "", err
	}
	if recovering {
		return LifecycleRecovering, nil
	}
	var hasIdentity, hasActive bool
	if err = s.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_identities WHERE cluster_id=$1), EXISTS(SELECT 1 FROM agent_identities WHERE cluster_id=$1 AND revoked_at IS NULL)`, cluster).Scan(&hasIdentity, &hasActive); err != nil {
		return "", err
	}
	if hasActive {
		return LifecycleActive, nil
	}
	if hasIdentity {
		return LifecycleRevoked, nil
	}
	return LifecycleNeverEnrolled, nil
}
