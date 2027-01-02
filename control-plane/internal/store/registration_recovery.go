package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kordex.local/api/protocol"
)

type RegistrationRecovery struct {
	ID          string    `json:"id"`
	ClusterID   string    `json:"clusterId"`
	State       string    `json:"state"`
	Mode        string    `json:"mode"`
	InitiatedBy string    `json:"initiatedBy"`
	ApprovedBy  string    `json:"approvedBy,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	Resumed     bool      `json:"resumed,omitempty"`
}

type RegistrationRecoveryBundle struct {
	Authorization protocol.SignedRegistrationRecoveryAuthorization `json:"authorization"`
	Evidence      protocol.RegistrationRecoveryEvidence            `json:"evidence"`
}

type RegistrationRecoveryReview struct {
	Recovery RegistrationRecovery                  `json:"recovery"`
	Evidence protocol.RegistrationRecoveryEvidence `json:"evidence"`
}

// RecordRegistrationRecoveryEvidence persists a replacement registration as a
// pending candidate, anchored to the permanent cluster through its prior
// registration. Candidates can only use the recovery endpoints until the
// signed local transfer is completed.
func (s *Store) RecordRegistrationRecoveryEvidence(ctx context.Context, evidence protocol.RegistrationRecoveryEvidence, nonce string) error {
	now := s.now()
	if evidence.ValidateAt(now) != nil || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) {
		return ErrUnauthorized
	}
	newPublic, err := protocol.DecodeKey(evidence.NewIdentityPublicKey)
	if err != nil {
		return ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Resolve the permanent cluster, then acquire locks in the shared order:
	// cluster -> registration -> evidence -> recovery.
	var cluster, org string
	if err = tx.QueryRow(ctx, `SELECT a.cluster_id,c.organization_id FROM agent_identities a JOIN clusters c ON c.id=a.cluster_id
WHERE a.registration_id=$1 AND c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL`, evidence.OldClusterID).Scan(&cluster, &org); errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	} else if err != nil {
		return err
	}
	var clusterUID sql.NullString
	var retiredAt, abandonedAt *time.Time
	var oldPublic []byte
	err = tx.QueryRow(ctx, `SELECT organization_id,cluster_uid,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&org, &clusterUID, &retiredAt, &abandonedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if retiredAt != nil || abandonedAt != nil {
		return ErrUnauthorized
	}
	if err = reserveAgentNonceTx(ctx, tx, cluster, nonce); err != nil {
		return err
	}
	// Expire a stale unapproved decision only within the same transaction that
	// consumes this request nonce.
	if err = expireStalePendingRegistrationRecoveriesTx(ctx, tx, org, cluster, now); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('agent-registration:'||$1,0))`, evidence.NewClusterID); err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `SELECT public_key FROM agent_identities WHERE cluster_id=$1 AND registration_id=$2 FOR UPDATE`, cluster, evidence.OldClusterID).Scan(&oldPublic)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if !clusterUID.Valid || clusterUID.String != evidence.ClusterUID || evidence.ManagedClusterID != "" && evidence.ManagedClusterID != cluster {
		return ErrUnauthorized
	}
	var generation int64
	if err = tx.QueryRow(ctx, `SELECT fencing_generation FROM clusters WHERE id=$1`, cluster).Scan(&generation); err != nil {
		return err
	}
	if generation != evidence.FencingGeneration {
		return fmt.Errorf("%w: registration recovery fencing generation changed", ErrConflict)
	}
	var previouslyUsedKey bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_identity_key_history WHERE key_id=$1)`, evidence.NewIdentityKeyID).Scan(&previouslyUsedKey); err != nil {
		return err
	}
	if previouslyUsedKey {
		return fmt.Errorf("%w: %w: replacement agent identity key was previously used", ErrConflict, ErrRecoveryCandidateConsumed)
	}
	if evidence.OldIdentityKeyID != "" {
		if evidence.OldIdentityKeyID != protocol.KeyID(ed25519.PublicKey(oldPublic)) || !protocol.VerifyRegistrationRecoveryOldIdentity(evidence, ed25519.PublicKey(oldPublic)) {
			return ErrUnauthorized
		}
	} else if evidence.OldIdentitySignature != "" {
		return ErrUnauthorized
	}
	var activeCluster string
	err = tx.QueryRow(ctx, `SELECT cluster_id FROM agent_identities WHERE registration_id=$1`, evidence.NewClusterID).Scan(&activeCluster)
	if err == nil {
		return fmt.Errorf("%w: replacement registration already has an active identity", ErrConflict)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var reused bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(
  SELECT 1 FROM registration_recovery_evidence e
  WHERE e.new_registration_id=$1 AND (e.cluster_id<>$2 OR e.consumed_at IS NOT NULL)
  UNION ALL
  SELECT 1 FROM registration_recovery_evidence e
  JOIN registration_recoveries r ON r.evidence_id=e.id AND r.state='Applied'
  WHERE e.cluster_id=$2 AND $1 IN (e.old_registration_id,e.new_registration_id)
)`, evidence.NewClusterID, cluster).Scan(&reused); err != nil {
		return err
	}
	if reused {
		// Expiry above can consume this very candidate. Persist the expiry,
		// audit and nonce before telling the Agent to rotate its identity.
		if err = tx.Commit(ctx); err != nil {
			return err
		}
		return fmt.Errorf("%w: %w: replacement registration has prior recovery history", ErrConflict, ErrRecoveryCandidateConsumed)
	}
	// A recovery proof is immutable, including its observation time. A newer
	// signed snapshot supersedes an older unconsumed snapshot so the active
	// evidence stays fresh even when the Lease and operation digest have not
	// changed. Never supersede evidence already bound to an active decision.
	if _, err = tx.Exec(ctx, `UPDATE registration_recovery_evidence e
SET superseded_at=$3
WHERE e.cluster_id=$1 AND e.new_registration_id=$2 AND e.consumed_at IS NULL
  AND e.superseded_at IS NULL AND e.observed_at < $4
  AND NOT EXISTS (
    SELECT 1 FROM registration_recoveries r
    WHERE r.evidence_id=e.id AND r.state IN ('PendingApproval','Authorized')
  )`, cluster, evidence.NewClusterID, now, evidence.ObservedAt); err != nil {
		return err
	}
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	inserted, err := tx.Exec(ctx, `INSERT INTO registration_recovery_evidence
(id,organization_id,cluster_id,old_registration_id,new_registration_id,cluster_uid,lease_resource_version,fencing_generation,
 node_maintenance_count,active_operation_count,pending_acknowledgement_count,active_reservation_count,old_identity_key_id,old_identity_signature,old_registration_key_id,operation_digest,evidence,observed_at,
 new_identity_key_id,new_identity_public_key,new_identity_signature,managed_cluster_id)
	VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,nullif($13,''),nullif($14,''),$15,$16,$17::jsonb,$18,$19,$20,$21,$22)
	ON CONFLICT (cluster_id,new_registration_id,lease_resource_version,fencing_generation,operation_digest)
	WHERE consumed_at IS NULL AND superseded_at IS NULL DO NOTHING`, NewID(), org, cluster,
		evidence.OldClusterID, evidence.NewClusterID, evidence.ClusterUID, evidence.LeaseResourceVersion, evidence.FencingGeneration,
		evidence.NodeMaintenanceCount, evidence.ActiveOperationCount, evidence.PendingAcknowledgement, evidence.ActiveReservationCount,
		evidence.OldIdentityKeyID, evidence.OldIdentitySignature, protocol.KeyID(ed25519.PublicKey(oldPublic)), evidence.OperationDigest, encoded, evidence.ObservedAt,
		evidence.NewIdentityKeyID, []byte(newPublic), evidence.NewIdentitySignature, cluster)
	if err != nil {
		return fmt.Errorf("insert registration recovery evidence: %w", classify(err))
	}
	if inserted.RowsAffected() > 0 {
		if err = audit(ctx, tx, org, "agent:"+evidence.NewIdentityKeyID, "registration_recovery.evidence_recorded", cluster, evidence.NewClusterID, recoveryMetadata("", evidence.OperationDigest, "pending-registration")); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// InitiateRegistrationRecovery records the first person in the two-person
// decision. The old identity path is enabled only when the prior key is still
// present and cryptographically verified; otherwise reviewers must choose the
// explicit independent-evidence path.
func (s *Store) InitiateRegistrationRecovery(ctx context.Context, org, cluster, actor, mode, request string) (RegistrationRecovery, error) {
	var result RegistrationRecovery
	if mode != protocol.RecoveryModeOldIdentity && mode != protocol.RecoveryModeIndependent {
		return result, ErrConflict
	}
	if err := s.expireStalePendingRegistrationRecoveries(ctx, org, cluster, s.now()); err != nil {
		return result, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	var actualOrg string
	var generation int64
	var retiredAt, abandonedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT organization_id,fencing_generation,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg, &generation, &retiredAt, &abandonedAt)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if retiredAt != nil || abandonedAt != nil {
		return result, ErrConflict
	}
	// A retry resumes a current request only after expired pending decisions have
	// been transitioned and audited. The cluster row lock serializes this lookup
	// with initiation and cancellation, while the partial unique index remains
	// the final race guard.
	err = tx.QueryRow(ctx, `SELECT r.id::text,r.cluster_id::text,r.state,r.mode,r.initiated_by,
coalesce(r.approved_by,''),r.created_at
FROM registration_recoveries r JOIN registration_recovery_evidence e ON e.id=r.evidence_id
WHERE r.organization_id=$1 AND r.cluster_id=$2 AND r.state IN ('PendingApproval','Authorized')
ORDER BY r.created_at DESC LIMIT 1 FOR UPDATE OF r`, org, cluster).Scan(
		&result.ID, &result.ClusterID, &result.State, &result.Mode, &result.InitiatedBy,
		&result.ApprovedBy, &result.CreatedAt)
	if err == nil {
		result.Resumed = true
		return result, tx.Commit(ctx)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return RegistrationRecovery{}, err
	}
	result = RegistrationRecovery{}
	var evidenceID string
	var evidenceJSON []byte
	var oldKeyID, oldSignature sql.NullString
	var evidenceObservedAt time.Time
	var evidence protocol.RegistrationRecoveryEvidence
	err = tx.QueryRow(ctx, `SELECT id,evidence,old_identity_key_id,old_identity_signature,observed_at
FROM registration_recovery_evidence WHERE cluster_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL
ORDER BY observed_at DESC,received_at DESC LIMIT 1 FOR UPDATE`, cluster).Scan(&evidenceID, &evidenceJSON, &oldKeyID, &oldSignature, &evidenceObservedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, fmt.Errorf("%w: %w", ErrRecoveryEvidenceUnavailable, ErrConflict)
	}
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(evidenceJSON, &evidence); err != nil {
		return result, fmt.Errorf("%w: %w", ErrRecoveryEvidenceInvalid, ErrConflict)
	}
	if err = evidence.ValidateAt(s.now()); err != nil {
		if s.now().Sub(evidenceObservedAt) > 5*time.Minute || evidenceObservedAt.After(s.now().Add(protocol.ClockSkew)) {
			return result, fmt.Errorf("%w: %w", ErrRecoveryEvidenceStale, ErrConflict)
		}
		return result, fmt.Errorf("%w: %w", ErrRecoveryEvidenceInvalid, ErrConflict)
	}
	if evidence.FencingGeneration != generation {
		return result, fmt.Errorf("%w: %w", ErrRecoveryEvidenceStale, ErrConflict)
	}
	if mode == protocol.RecoveryModeOldIdentity && (!oldKeyID.Valid || !oldSignature.Valid) || mode == protocol.RecoveryModeIndependent && oldKeyID.Valid {
		return result, fmt.Errorf("%w: %w", ErrRecoveryModeMismatch, ErrConflict)
	}
	if err = ensureRecoveryQuiescent(ctx, tx, cluster, evidence); err != nil {
		return result, err
	}
	result = RegistrationRecovery{ID: NewID(), ClusterID: cluster, State: "PendingApproval", Mode: mode, InitiatedBy: actor}
	err = tx.QueryRow(ctx, `INSERT INTO registration_recoveries(id,organization_id,cluster_id,evidence_id,mode,initiated_by,state)
VALUES($1,$2,$3,$4,$5,$6,'PendingApproval') RETURNING created_at`, result.ID, org, cluster, evidenceID, mode, actor).Scan(&result.CreatedAt)
	if err != nil {
		return RegistrationRecovery{}, classify(err)
	}
	if err = audit(ctx, tx, org, actor, "registration_recovery.initiated", cluster, request, recoveryMetadata(result.ID, evidenceID, mode)); err != nil {
		return RegistrationRecovery{}, err
	}
	return result, tx.Commit(ctx)
}

// CancelRegistrationRecovery permits the initiator to withdraw a pending
// request, or to close an expired authorization only with signed local
// operator evidence that the old Lease holder and fencing generation remain.
func (s *Store) CancelRegistrationRecovery(ctx context.Context, org, cluster, recoveryID, actor, request string, local *protocol.SignedRegistrationRecoveryCancellationReceipt) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var actualOrg string
	if err = tx.QueryRow(ctx, `SELECT organization_id FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg); errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var state, initiator, evidenceID string
	var authorizationJSON []byte
	var priorCancellationJSON []byte
	if err = tx.QueryRow(ctx, `SELECT state,initiated_by,evidence_id,authorization_json,cancellation_receipt FROM registration_recoveries WHERE id=$1 AND cluster_id=$2 AND organization_id=$3 FOR UPDATE`, recoveryID, cluster, org).Scan(&state, &initiator, &evidenceID, &authorizationJSON, &priorCancellationJSON); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if initiator != actor {
		return ErrConflict
	}
	if state == "Cancelled" {
		if local == nil && len(priorCancellationJSON) == 0 {
			return tx.Commit(ctx)
		}
		if local != nil && len(priorCancellationJSON) != 0 {
			var prior protocol.SignedRegistrationRecoveryCancellationReceipt
			if json.Unmarshal(priorCancellationJSON, &prior) == nil {
				priorJSON, _ := json.Marshal(prior)
				localJSON, _ := json.Marshal(local)
				if string(priorJSON) == string(localJSON) {
					return tx.Commit(ctx)
				}
			}
		}
		return ErrConflict
	}
	if state == "Authorized" {
		if local == nil {
			return ErrConflict
		}
		var operatorPublic []byte
		var generation int64
		var clusterUID string
		if err = tx.QueryRow(ctx, `SELECT recovery_operator_public_key,fencing_generation,cluster_uid FROM clusters WHERE id=$1`, cluster).Scan(&operatorPublic, &generation, &clusterUID); err != nil {
			return err
		}
		if len(operatorPublic) != ed25519.PublicKeySize || protocol.VerifyRegistrationRecoveryCancellation(*local, ed25519.PublicKey(operatorPublic)) != nil {
			return ErrUnauthorized
		}
		var authorization protocol.SignedRegistrationRecoveryAuthorization
		var signed protocol.RegistrationRecoveryAuthorization
		if json.Unmarshal(authorizationJSON, &authorization) != nil || json.Unmarshal([]byte(authorization.Authorization), &signed) != nil {
			return ErrConflict
		}
		var approvalMode RecoveryApprovalMode
		if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, org).Scan(&approvalMode); err != nil {
			return err
		}
		receipt := local.Receipt
		now := s.now()
		if signed.RecoveryID != recoveryID || signed.OrganizationID != org || signed.ManagedClusterID != cluster || signed.Initiator != initiator ||
			!registrationRecoveryApprovalAllowsSameOwner(signed, approvalMode, s.RequireTwoPersonRecovery) ||
			receipt.RecoveryID != recoveryID || receipt.OrganizationID != org || receipt.ManagedClusterID != cluster ||
			receipt.OldRegistrationID != signed.OldClusterID || receipt.NewRegistrationID != signed.NewClusterID || receipt.NewIdentityKeyID != signed.NewIdentityKeyID ||
			receipt.ClusterUID != clusterUID || receipt.ExpectedLeaseResourceVersion != signed.ExpectedLeaseVersion || receipt.ObservedHolderID != signed.OldClusterID ||
			receipt.ExpectedFencingGeneration != signed.ExpectedFencingGeneration || receipt.FencingGeneration != generation || generation != signed.ExpectedFencingGeneration ||
			receipt.OperationDigest != signed.OperationDigest || !receipt.ObservedAt.After(signed.ExpiresAt) || receipt.ObservedAt.After(now.Add(protocol.ClockSkew)) || now.Sub(receipt.ObservedAt) > 5*time.Minute {
			return ErrUnauthorized
		}
		cancellationJSON, marshalErr := json.Marshal(local)
		if marshalErr != nil {
			return marshalErr
		}
		if _, err = tx.Exec(ctx, `UPDATE registration_recoveries SET cancellation_receipt=$2::jsonb,state='Cancelled' WHERE id=$1 AND state='Authorized'`, recoveryID, cancellationJSON); err != nil {
			return err
		}
	} else if state == "PendingApproval" {
		if local != nil {
			return ErrConflict
		}
		if _, err = tx.Exec(ctx, `UPDATE registration_recoveries SET state='Cancelled' WHERE id=$1 AND state='PendingApproval'`, recoveryID); err != nil {
			return err
		}
	} else {
		return ErrConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE registration_recovery_evidence SET consumed_at=now() WHERE id=$1 AND consumed_at IS NULL`, evidenceID); err != nil {
		return err
	}
	mode := "initiator-withdrawal"
	metadata := recoveryMetadata(recoveryID, evidenceID, mode)
	if local != nil {
		mode = "operator-proved-not-transferred"
		metadata, _ = json.Marshal(map[string]string{
			"recoveryId": recoveryID, "evidenceId": evidenceID, "mode": mode,
			"operatorKeyId": local.Receipt.KeyID, "leaseResourceVersion": local.Receipt.ObservedLeaseResourceVersion,
			"observedAt": local.Receipt.ObservedAt.UTC().Format(time.RFC3339Nano),
		})
	}
	if err = audit(ctx, tx, org, actor, "registration_recovery.cancelled", cluster, request, metadata); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RetireUnboundRegistrationRecoveryCandidates revokes only replacement
// candidates that have not been attached to any recovery decision or active
// identity. It cannot authorize a transfer, alter a Lease, or retire the
// permanent cluster registration.
func (s *Store) RetireUnboundRegistrationRecoveryCandidates(ctx context.Context, org, cluster, actor, request, reason string) (int, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 512 || actor == "" || request == "" {
		return 0, ErrUnauthorized
	}
	if err := s.expireStalePendingRegistrationRecoveries(ctx, org, cluster, s.now()); err != nil {
		return 0, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	var actualOrg string
	var retiredAt, abandonedAt *time.Time
	if err = tx.QueryRow(ctx, `SELECT organization_id,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg, &retiredAt, &abandonedAt); errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if retiredAt != nil || abandonedAt != nil {
		return 0, ErrConflict
	}
	var activeDecision bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registration_recoveries WHERE organization_id=$1 AND cluster_id=$2 AND state IN ('PendingApproval','Authorized'))`, org, cluster).Scan(&activeDecision); err != nil {
		return 0, err
	}
	if activeDecision {
		return 0, ErrConflict
	}
	rows, err := tx.Query(ctx, `SELECT e.id::text,e.new_registration_id::text
FROM registration_recovery_evidence e
WHERE e.organization_id=$1 AND e.cluster_id=$2 AND e.consumed_at IS NULL AND e.superseded_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM registration_recoveries r WHERE r.evidence_id=e.id)
  AND NOT EXISTS (SELECT 1 FROM agent_identities a WHERE a.registration_id=e.new_registration_id)
ORDER BY e.received_at
FOR UPDATE OF e`, org, cluster)
	if err != nil {
		return 0, err
	}
	type candidate struct{ evidenceID, registrationID string }
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err = rows.Scan(&item.evidenceID, &item.registrationID); err != nil {
			rows.Close()
			return 0, err
		}
		candidates = append(candidates, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(candidates) == 0 {
		return 0, ErrNotFound
	}
	registrationIDs := make([]string, 0, len(candidates))
	evidenceIDs := make([]string, 0, len(candidates))
	for _, item := range candidates {
		if _, err = tx.Exec(ctx, `UPDATE registration_recovery_evidence SET consumed_at=$2
WHERE organization_id=$3 AND cluster_id=$4 AND new_registration_id=$1 AND consumed_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM registration_recoveries r WHERE r.evidence_id=registration_recovery_evidence.id)`, item.registrationID, s.now(), org, cluster); err != nil {
			return 0, err
		}
		registrationIDs = append(registrationIDs, item.registrationID)
		evidenceIDs = append(evidenceIDs, item.evidenceID)
	}
	metadata, err := json.Marshal(map[string]any{"reason": reason, "candidateRegistrationIds": registrationIDs, "evidenceIds": evidenceIDs})
	if err != nil {
		return 0, err
	}
	if err = audit(ctx, tx, org, actor, "registration_recovery.candidate_retired", cluster, request, metadata); err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(registrationIDs), nil
}

// expireStalePendingRegistrationRecoveries invalidates only unapproved
// requests whose immutable signed evidence is outside the approval window.
// Authorized requests are deliberately preserved: an expired authorization
// cannot prove that the cluster-local Lease CAS did not already happen.
func (s *Store) expireStalePendingRegistrationRecoveries(ctx context.Context, org, cluster string, now time.Time) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var actualOrg string
	if err = tx.QueryRow(ctx, `SELECT organization_id FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg); errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err = expireStalePendingRegistrationRecoveriesTx(ctx, tx, org, cluster, now); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// expireStalePendingRegistrationRecoveriesTx requires the permanent cluster
// row to be locked by the caller. Keeping the work in the caller's transaction
// lets an Agent request consume its nonce atomically with expiry and evidence
// state changes.
func expireStalePendingRegistrationRecoveriesTx(ctx context.Context, tx pgx.Tx, org, cluster string, now time.Time) error {
	rows, err := tx.Query(ctx, `SELECT r.id::text,e.id::text,e.observed_at FROM registration_recoveries r
JOIN registration_recovery_evidence e ON e.id=r.evidence_id
WHERE r.organization_id=$1 AND r.cluster_id=$2 AND r.state='PendingApproval'
FOR UPDATE OF r,e`, org, cluster)
	if err != nil {
		return err
	}
	type candidate struct {
		id, evidenceID string
		observedAt     time.Time
	}
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err = rows.Scan(&item.id, &item.evidenceID, &item.observedAt); err != nil {
			rows.Close()
			return err
		}
		candidates = append(candidates, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, item := range candidates {
		if now.Sub(item.observedAt) <= 5*time.Minute && !item.observedAt.After(now.Add(protocol.ClockSkew)) {
			continue
		}
		if _, err = tx.Exec(ctx, `UPDATE registration_recoveries SET state='Expired' WHERE id=$1 AND state='PendingApproval'`, item.id); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE registration_recovery_evidence SET consumed_at=$2 WHERE id=$1 AND consumed_at IS NULL`, item.evidenceID, now); err != nil {
			return err
		}
		metadata, _ := json.Marshal(map[string]string{"recoveryId": item.id, "evidenceId": item.evidenceID, "reason": "PendingEvidenceExpired"})
		if err = audit(ctx, tx, org, "control-plane", "registration_recovery.expired", cluster, NewID(), metadata); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetRegistrationRecovery(ctx context.Context, org, cluster, recoveryID string) (RegistrationRecoveryReview, error) {
	var review RegistrationRecoveryReview
	var encoded []byte
	if err := s.expireStalePendingRegistrationRecoveries(ctx, org, cluster, s.now()); err != nil {
		return review, err
	}
	err := s.Pool.QueryRow(ctx, `SELECT r.id::text,r.cluster_id::text,r.state,r.mode,r.initiated_by,coalesce(r.approved_by,''),r.created_at,e.evidence
FROM registration_recoveries r JOIN registration_recovery_evidence e ON e.id=r.evidence_id
WHERE r.organization_id=$1 AND r.cluster_id=$2 AND r.id=$3`, org, cluster, recoveryID).Scan(
		&review.Recovery.ID, &review.Recovery.ClusterID, &review.Recovery.State, &review.Recovery.Mode,
		&review.Recovery.InitiatedBy, &review.Recovery.ApprovedBy, &review.Recovery.CreatedAt, &encoded)
	if errors.Is(err, pgx.ErrNoRows) {
		return review, ErrNotFound
	}
	if err != nil {
		return review, err
	}
	if err = json.Unmarshal(encoded, &review.Evidence); err != nil {
		return review, err
	}
	return review, nil
}

// GetActiveRegistrationRecovery returns the outstanding request for a cluster
// so clients can resume it after a lost response or interrupted browser flow.
// It never returns authorization material beyond the existing review object.
func (s *Store) GetActiveRegistrationRecovery(ctx context.Context, org, cluster string) (RegistrationRecoveryReview, bool, error) {
	var review RegistrationRecoveryReview
	var encoded []byte
	if err := s.expireStalePendingRegistrationRecoveries(ctx, org, cluster, s.now()); err != nil {
		return review, false, err
	}
	err := s.Pool.QueryRow(ctx, `SELECT r.id::text,r.cluster_id::text,r.state,r.mode,r.initiated_by,
coalesce(r.approved_by,''),r.created_at,e.evidence
FROM registration_recoveries r JOIN registration_recovery_evidence e ON e.id=r.evidence_id
WHERE r.organization_id=$1 AND r.cluster_id=$2 AND r.state IN ('PendingApproval','Authorized')
ORDER BY r.created_at DESC LIMIT 1`, org, cluster).Scan(
		&review.Recovery.ID, &review.Recovery.ClusterID, &review.Recovery.State, &review.Recovery.Mode,
		&review.Recovery.InitiatedBy, &review.Recovery.ApprovedBy, &review.Recovery.CreatedAt, &encoded)
	if errors.Is(err, pgx.ErrNoRows) {
		return review, false, nil
	}
	if err != nil {
		return review, false, err
	}
	if err = json.Unmarshal(encoded, &review.Evidence); err != nil {
		return RegistrationRecoveryReview{}, false, err
	}
	return review, true, nil
}

// ApproveRegistrationRecovery enforces the configured approval boundary. It
// rechecks durable hub state in the transaction and signs a short-lived,
// generation-bound authorization for local operator CAS enforcement.
func (s *Store) ApproveRegistrationRecovery(ctx context.Context, org, cluster, recoveryID, actor, request string, signingKey ed25519.PrivateKey) (protocol.SignedRegistrationRecoveryAuthorization, RegistrationRecovery, error) {
	var signed protocol.SignedRegistrationRecoveryAuthorization
	var result RegistrationRecovery
	if len(signingKey) != ed25519.PrivateKeySize {
		return signed, result, ErrUnauthorized
	}
	if err := s.expireStalePendingRegistrationRecoveries(ctx, org, cluster, s.now()); err != nil {
		return signed, result, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return signed, result, err
	}
	defer tx.Rollback(ctx)
	var actualOrg string
	var currentGeneration int64
	var operatorPublic []byte
	var retiredAt, abandonedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT organization_id,fencing_generation,recovery_operator_public_key,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg, &currentGeneration, &operatorPublic, &retiredAt, &abandonedAt)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return signed, result, ErrNotFound
	}
	if err != nil {
		return signed, result, err
	}
	if retiredAt != nil || abandonedAt != nil {
		return signed, result, ErrConflict
	}
	if len(operatorPublic) != ed25519.PublicKeySize {
		return signed, result, ErrConflict
	}
	if err = requireRecoveryOperatorKeyHistory(ctx, tx, org, cluster, operatorPublic); err != nil {
		return signed, result, err
	}
	var evidenceID string
	var mode, initiator string
	var state string
	var approvedBy sql.NullString
	var savedAuthorization []byte
	var createdAt time.Time
	err = tx.QueryRow(ctx, `SELECT evidence_id,mode,initiated_by,state,approved_by,authorization_json,created_at
FROM registration_recoveries WHERE id=$1 AND cluster_id=$2 FOR UPDATE`, recoveryID, cluster).Scan(&evidenceID, &mode, &initiator, &state, &approvedBy, &savedAuthorization, &createdAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return signed, result, ErrNotFound
	}
	if err != nil {
		return signed, result, err
	}
	if state == "Authorized" && approvedBy.Valid && approvedBy.String == actor {
		if err = json.Unmarshal(savedAuthorization, &signed); err != nil {
			return signed, result, ErrConflict
		}
		result = RegistrationRecovery{ID: recoveryID, ClusterID: cluster, State: state, Mode: mode, InitiatedBy: initiator, ApprovedBy: approvedBy.String, CreatedAt: createdAt}
		return signed, result, tx.Commit(ctx)
	}
	if state != "PendingApproval" {
		return signed, result, ErrConflict
	}
	var approvalMode RecoveryApprovalMode
	if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, org).Scan(&approvalMode); err != nil {
		return signed, result, err
	}
	if actor == initiator {
		if s.RequireTwoPersonRecovery || approvalMode != RecoveryApprovalSingleOwner {
			return signed, result, ErrConflict
		}
		if mode != protocol.RecoveryModeIndependent {
			return signed, result, ErrUnauthorized
		}
	}
	var evidenceJSON []byte
	var observedOldKeyID string
	var evidence protocol.RegistrationRecoveryEvidence
	if err = tx.QueryRow(ctx, `SELECT evidence,old_registration_key_id FROM registration_recovery_evidence WHERE id=$1 AND cluster_id=$2 AND consumed_at IS NULL AND superseded_at IS NULL FOR UPDATE`, evidenceID, cluster).Scan(&evidenceJSON, &observedOldKeyID); err != nil {
		return signed, result, err
	}
	if err = json.Unmarshal(evidenceJSON, &evidence); err != nil || evidence.ValidateAt(s.now()) != nil || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) || evidence.ManagedClusterID != "" && evidence.ManagedClusterID != cluster {
		return signed, result, ErrConflict
	}
	var previouslyUsedKey bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_identity_key_history WHERE key_id=$1)`, evidence.NewIdentityKeyID).Scan(&previouslyUsedKey); err != nil {
		return signed, result, err
	}
	if previouslyUsedKey {
		return signed, result, fmt.Errorf("%w: replacement agent identity key was previously used", ErrConflict)
	}
	if evidence.FencingGeneration != currentGeneration {
		return signed, result, ErrConflict
	}
	var currentOldKeyID string
	if err = tx.QueryRow(ctx, `SELECT key_id FROM agent_identities WHERE cluster_id=$1 AND registration_id=$2`, cluster, evidence.OldClusterID).Scan(&currentOldKeyID); err != nil || currentOldKeyID != observedOldKeyID {
		return signed, result, ErrConflict
	}
	if err = ensureRecoveryQuiescent(ctx, tx, cluster, evidence); err != nil {
		return signed, result, err
	}
	now := s.now()
	authorization := protocol.RegistrationRecoveryAuthorization{
		RecoveryID: recoveryID, OrganizationID: org, OldClusterID: evidence.OldClusterID, NewClusterID: evidence.NewClusterID,
		ManagedClusterID: cluster, NewIdentityKeyID: evidence.NewIdentityKeyID,
		ClusterUID: evidence.ClusterUID, ExpectedLeaseVersion: evidence.LeaseResourceVersion,
		ExpectedFencingGeneration: evidence.FencingGeneration, NewFencingGeneration: evidence.FencingGeneration + 1,
		OperationDigest: evidence.OperationDigest, Initiator: initiator, Approver: actor, ApprovalPolicy: string(approvalMode), Mode: mode,
		IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute),
	}
	signed, err = protocol.SignRegistrationRecovery(authorization, signingKey)
	if err != nil {
		return signed, result, err
	}
	encoded, err := json.Marshal(signed)
	if err != nil {
		return signed, result, err
	}
	if _, err = tx.Exec(ctx, `UPDATE registration_recoveries SET approved_by=$2,state='Authorized',authorization_json=$3::jsonb,approved_at=$4 WHERE id=$1 AND state='PendingApproval'`, recoveryID, actor, encoded, now); err != nil {
		return signed, result, err
	}
	if _, err = tx.Exec(ctx, `UPDATE registration_recovery_evidence SET consumed_at=$2 WHERE id=$1`, evidenceID, now); err != nil {
		return signed, result, err
	}
	if err = audit(ctx, tx, org, actor, "registration_recovery.authorized", cluster, request, recoveryMetadata(recoveryID, evidenceID, mode)); err != nil {
		return signed, result, err
	}
	result = RegistrationRecovery{ID: recoveryID, ClusterID: cluster, State: "Authorized", Mode: mode, InitiatedBy: initiator, ApprovedBy: actor, CreatedAt: now}
	return signed, result, tx.Commit(ctx)
}

func ensureRecoveryQuiescent(ctx context.Context, tx pgx.Tx, cluster string, evidence protocol.RegistrationRecoveryEvidence) error {
	var activeOperations, reservations, activeCampaignTargets int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM node_operations WHERE cluster_id=$1 AND phase NOT IN ('Succeeded','Failed','Cancelled')`, cluster).Scan(&activeOperations); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM operation_reservations WHERE cluster_id=$1 AND released_at IS NULL`, cluster).Scan(&reservations); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM campaign_targets t JOIN campaigns c ON c.id=t.campaign_id
WHERE t.cluster_id=$1 AND t.state NOT IN ('Succeeded','Failed','Cancelled','Skipped') AND c.phase NOT IN ('Draft','Succeeded','Failed','Cancelled','CompletedWithFailures')`, cluster).Scan(&activeCampaignTargets); err != nil {
		return err
	}
	if activeOperations != 0 || reservations != 0 || activeCampaignTargets != 0 || evidence.ActiveOperationCount != 0 || evidence.PendingAcknowledgement != 0 || evidence.ActiveReservationCount != 0 {
		return fmt.Errorf("%w: %w: registration recovery requires reconciled operations and reservations", ErrRecoverySafetyBlocked, ErrConflict)
	}
	return nil
}

func recoveryMetadata(recoveryID, evidenceID, mode string) json.RawMessage {
	data, _ := json.Marshal(map[string]string{"recoveryId": recoveryID, "evidenceId": evidenceID, "mode": mode})
	return data
}

func (s *Store) RegistrationRecoveryAuthorization(ctx context.Context, registrationID, keyID, nonce string) (RegistrationRecoveryBundle, error) {
	var result RegistrationRecoveryBundle
	var authorizationJSON, evidenceJSON []byte
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	var cluster string
	err = tx.QueryRow(ctx, `SELECT e.cluster_id::text FROM registration_recovery_evidence e
JOIN registration_recoveries r ON r.evidence_id=e.id
JOIN clusters c ON c.id=e.cluster_id
WHERE c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND e.new_registration_id=$1 AND e.new_identity_key_id=$2 AND r.state='Authorized' ORDER BY r.approved_at DESC LIMIT 1`, registrationID, keyID).Scan(&cluster)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	var lockedCluster string
	var lockedOrg string
	var pinnedOperatorKey []byte
	if err = tx.QueryRow(ctx, `SELECT id::text,organization_id::text,recovery_operator_public_key FROM clusters WHERE id=$1 AND registration_retired_at IS NULL AND registration_abandoned_at IS NULL FOR UPDATE`, cluster).Scan(&lockedCluster, &lockedOrg, &pinnedOperatorKey); errors.Is(err, pgx.ErrNoRows) {
		return result, ErrUnauthorized
	} else if err != nil {
		return result, err
	}
	if err = requireRecoveryOperatorKeyHistory(ctx, tx, lockedOrg, cluster, pinnedOperatorKey); err != nil {
		// The organization is derived from the locked cluster below; do not
		// reserve a replay nonce or disclose authorization while key state is
		// incomplete.
		return result, err
	}
	if err = reserveAgentNonceTx(ctx, tx, cluster, nonce); err != nil {
		return result, err
	}
	err = tx.QueryRow(ctx, `SELECT r.authorization_json,e.evidence FROM registration_recoveries r
JOIN registration_recovery_evidence e ON e.id=r.evidence_id
WHERE e.cluster_id=$1 AND e.new_registration_id=$2 AND e.new_identity_key_id=$3 AND r.state='Authorized' ORDER BY r.approved_at DESC LIMIT 1`, cluster, registrationID, keyID).Scan(&authorizationJSON, &evidenceJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(authorizationJSON, &result.Authorization); err != nil {
		return result, err
	}
	if err = json.Unmarshal(evidenceJSON, &result.Evidence); err != nil {
		return result, err
	}
	if err = tx.Commit(ctx); err != nil {
		return RegistrationRecoveryBundle{}, err
	}
	return result, nil
}

func (s *Store) CompleteRegistrationRecovery(ctx context.Context, completion protocol.RegistrationRecoveryCompletion, authenticatedKeyID, nonce string) error {
	if !completion.Validate() {
		return ErrUnauthorized
	}
	if authenticatedKeyID == "" {
		return ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Resolve without a lock, then lock the permanent cluster before recovery,
	// evidence and identity rows. This order is shared with enrollment and key
	// rotation, so competing replacement IDs serialize on the same boundary.
	var cluster string
	err = tx.QueryRow(ctx, `SELECT cluster_id FROM registration_recoveries WHERE id=$1`, completion.RecoveryID).Scan(&cluster)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var org, clusterUID string
	var generation int64
	var operatorPublic []byte
	var retiredAt, abandonedAt *time.Time
	if err = tx.QueryRow(ctx, `SELECT organization_id,cluster_uid,fencing_generation,recovery_operator_public_key,registration_retired_at,registration_abandoned_at
FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&org, &clusterUID, &generation, &operatorPublic, &retiredAt, &abandonedAt); err != nil {
		return err
	}
	if retiredAt != nil || abandonedAt != nil {
		return ErrUnauthorized
	}
	if err = requireRecoveryOperatorKeyHistory(ctx, tx, org, cluster, operatorPublic); err != nil {
		return err
	}
	if err = reserveAgentNonceTx(ctx, tx, cluster, nonce); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('agent-registration:'||$1,0))`, completion.NewClusterID); err != nil {
		return err
	}
	var state, evidenceID string
	var authorizationJSON []byte
	err = tx.QueryRow(ctx, `SELECT state,evidence_id,authorization_json FROM registration_recoveries
WHERE id=$1 AND cluster_id=$2 AND organization_id=$3 FOR UPDATE`, completion.RecoveryID, cluster, org).Scan(&state, &evidenceID, &authorizationJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var evidenceJSON, replacementPublic []byte
	var oldRegistrationID, observedOldKeyID string
	err = tx.QueryRow(ctx, `SELECT old_registration_id::text,evidence,new_identity_public_key,old_registration_key_id
	FROM registration_recovery_evidence WHERE id=$1 AND cluster_id=$2 AND new_registration_id=$3 AND managed_cluster_id=$4 FOR UPDATE`, evidenceID, cluster, completion.NewClusterID, completion.ManagedClusterID).Scan(&oldRegistrationID, &evidenceJSON, &replacementPublic, &observedOldKeyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if err = json.Unmarshal(evidenceJSON, &evidence); err != nil || evidence.ManagedClusterID != "" && evidence.ManagedClusterID != completion.ManagedClusterID || evidence.NewIdentityKeyID != completion.NewIdentityKeyID || evidence.ClusterUID != completion.ClusterUID || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) {
		return ErrUnauthorized
	}
	var signed protocol.SignedRegistrationRecoveryAuthorization
	if err = json.Unmarshal(authorizationJSON, &signed); err != nil {
		return ErrConflict
	}
	var approvalMode RecoveryApprovalMode
	if err = tx.QueryRow(ctx, `SELECT recovery_approval_mode FROM organizations WHERE id=$1`, org).Scan(&approvalMode); err != nil {
		return err
	}
	var authorization protocol.RegistrationRecoveryAuthorization
	if err = json.Unmarshal([]byte(signed.Authorization), &authorization); err != nil || authorization.RecoveryID != completion.RecoveryID || authorization.OrganizationID != org || authorization.OldClusterID != evidence.OldClusterID || authorization.NewClusterID != completion.NewClusterID ||
		authorization.ManagedClusterID != completion.ManagedClusterID || authorization.NewIdentityKeyID != completion.NewIdentityKeyID || authorization.ClusterUID != completion.ClusterUID ||
		authorization.ExpectedLeaseVersion != evidence.LeaseResourceVersion || authorization.ExpectedFencingGeneration != evidence.FencingGeneration ||
		authorization.OperationDigest != evidence.OperationDigest || !registrationRecoveryApprovalAllowsSameOwner(authorization, approvalMode, s.RequireTwoPersonRecovery) ||
		authorization.NewFencingGeneration != completion.FencingGeneration || authorization.ExpectedLeaseVersion == completion.LeaseResourceVersion || clusterUID != completion.ClusterUID {
		return ErrUnauthorized
	}
	receipt := completion.TransferReceipt.Receipt
	if receipt.RecoveryID != authorization.RecoveryID || receipt.OrganizationID != authorization.OrganizationID || receipt.ManagedClusterID != authorization.ManagedClusterID ||
		receipt.OldRegistrationID != authorization.OldClusterID || receipt.NewRegistrationID != authorization.NewClusterID || receipt.NewIdentityKeyID != authorization.NewIdentityKeyID ||
		receipt.ClusterUID != authorization.ClusterUID || receipt.ExpectedLeaseResourceVersion != authorization.ExpectedLeaseVersion || receipt.LeaseResourceVersion != completion.LeaseResourceVersion ||
		receipt.ExpectedFencingGeneration != authorization.ExpectedFencingGeneration || receipt.FencingGeneration != authorization.NewFencingGeneration || receipt.OperationDigest != authorization.OperationDigest ||
		receipt.TransferredAt.Before(authorization.IssuedAt.Add(-protocol.ClockSkew)) || receipt.TransferredAt.After(authorization.ExpiresAt) {
		return ErrUnauthorized
	}
	if state == "Applied" && generation == completion.FencingGeneration {
		var activeRegistration, activeKey string
		if err = tx.QueryRow(ctx, `SELECT registration_id::text,key_id FROM agent_identities
WHERE cluster_id=$1 AND revoked_at IS NULL AND expires_at>now()`, completion.ManagedClusterID).Scan(&activeRegistration, &activeKey); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnauthorized
			}
			return err
		}
		// Recovery evidence names the original replacement key, which may
		// legitimately have rotated after completion. An idempotent retry is
		// accepted only when signed by the currently active key for the same
		// registration and when the exact original Operator receipt is recorded.
		if activeRegistration != completion.NewClusterID || activeKey != authenticatedKeyID {
			return ErrConflict
		}
		// An idempotent retry may only verify the receipt recorded by the
		// successful transaction. Never create trusted history retroactively.
		if err = verifyRecordedRecoveryTransferReceipt(ctx, tx, org, cluster, completion.TransferReceipt); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if state != "Authorized" || generation != authorization.ExpectedFencingGeneration || oldRegistrationID != authorization.OldClusterID {
		return ErrConflict
	}
	if authenticatedKeyID != completion.NewIdentityKeyID {
		return ErrUnauthorized
	}
	if len(operatorPublic) != ed25519.PublicKeySize || protocol.VerifyRegistrationRecoveryTransfer(completion.TransferReceipt, ed25519.PublicKey(operatorPublic)) != nil {
		return ErrUnauthorized
	}
	var activeKey string
	err = tx.QueryRow(ctx, `SELECT key_id FROM agent_identities WHERE cluster_id=$1 AND registration_id=$2 AND revoked_at IS NULL FOR UPDATE`, completion.ManagedClusterID, authorization.OldClusterID).Scan(&activeKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if activeKey != observedOldKeyID {
		return ErrConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE agent_identities SET registration_id=$2,key_id=$3,public_key=$4,expires_at=now()+interval '24 hours',revoked_at=NULL WHERE cluster_id=$1 AND registration_id=$5`, completion.ManagedClusterID, completion.NewClusterID, completion.NewIdentityKeyID, replacementPublic, authorization.OldClusterID); err != nil {
		return classify(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE clusters SET fencing_generation=$2 WHERE id=$1 AND fencing_generation=$3`, completion.ManagedClusterID, completion.FencingGeneration, authorization.ExpectedFencingGeneration); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE registration_recoveries SET state='Applied',completed_at=now() WHERE id=$1 AND state='Authorized'`, completion.RecoveryID); err != nil {
		return err
	}
	// Record only after the recovery is Applied. The database trigger requires
	// this state and binds the receipt to the active pinned key in this same
	// transaction, so a runtime caller cannot manufacture an unrelated record.
	if err = recordVerifiedRecoveryTransferReceipt(ctx, tx, org, cluster, ed25519.PublicKey(operatorPublic), completion.TransferReceipt); err != nil {
		return err
	}
	if err = audit(ctx, tx, org, "agent:"+completion.NewIdentityKeyID, "registration_recovery.applied", completion.ManagedClusterID, completion.RecoveryID, recoveryMetadata(completion.RecoveryID, "", authorization.Mode)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func registrationRecoveryApprovalAllowsSameOwner(authorization protocol.RegistrationRecoveryAuthorization, currentMode RecoveryApprovalMode, requireTwoPerson bool) bool {
	if authorization.Initiator != authorization.Approver {
		return true
	}
	return !requireTwoPerson && currentMode == RecoveryApprovalSingleOwner &&
		authorization.ApprovalPolicy == string(RecoveryApprovalSingleOwner) && authorization.Mode == protocol.RecoveryModeIndependent
}

// RegisterRegistrationRecoveryOperatorKey pins the local operator's public
// transfer-receipt key. Only an organization administrator may provision it,
// and it can be set once; rotation requires a separately reviewed procedure.
// authorizationSubject is the verified identity used for the membership check;
// actor is the separately formatted audit identity.
func (s *Store) RegisterRegistrationRecoveryOperatorKey(ctx context.Context, org, cluster, authorizationSubject, actor, request string, public ed25519.PublicKey) error {
	if len(public) != ed25519.PublicKeySize {
		return ErrConflict
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var actualOrg string
	var current []byte
	var retiredAt, abandonedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT organization_id,recovery_operator_public_key,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg, &current, &retiredAt, &abandonedAt)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if retiredAt != nil || abandonedAt != nil {
		return ErrConflict
	}
	var role string
	if authorizationSubject == "" {
		return ErrUnauthorized
	}
	if err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2`, org, authorizationSubject).Scan(&role); errors.Is(err, pgx.ErrNoRows) || err == nil && role != "administrator" {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if len(current) != 0 {
		if !ed25519.PublicKey(current).Equal(public) {
			return ErrConflict
		}
		if err = requireRecoveryOperatorKeyHistory(ctx, tx, org, cluster, current); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if _, err = tx.Exec(ctx, `UPDATE clusters SET recovery_operator_public_key=$2 WHERE id=$1 AND recovery_operator_public_key IS NULL`, cluster, []byte(public)); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO cluster_recovery_operator_keys (
  cluster_id,organization_id,generation,key_id,public_key,state,registered_by
) VALUES ($1,$2,1,$3,$4,'Active',$5)`, cluster, org, protocol.KeyID(public), []byte(public), actor); err != nil {
		return classify(err)
	}
	metadata, _ := json.Marshal(map[string]string{"keyId": protocol.KeyID(public), "generation": "1"})
	if err = audit(ctx, tx, org, actor, "registration_recovery.operator_key_registered", cluster, request, metadata); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
