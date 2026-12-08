package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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
func (s *Store) RecordRegistrationRecoveryEvidence(ctx context.Context, evidence protocol.RegistrationRecoveryEvidence) error {
	now := time.Now().UTC()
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
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, evidence.NewClusterID); err != nil {
		return err
	}
	var cluster, org string
	var clusterUID sql.NullString
	var oldPublic []byte
	err = tx.QueryRow(ctx, `SELECT c.id,c.organization_id,c.cluster_uid,ai.public_key
FROM agent_identities ai JOIN clusters c ON c.id=ai.cluster_id
WHERE ai.registration_id=$1 FOR UPDATE OF ai,c`, evidence.OldClusterID).Scan(&cluster, &org, &clusterUID, &oldPublic)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if !clusterUID.Valid || clusterUID.String != evidence.ClusterUID || evidence.ManagedClusterID != "" && evidence.ManagedClusterID != cluster {
		return ErrUnauthorized
	}
	evidence.ManagedClusterID = cluster
	var generation int64
	if err = tx.QueryRow(ctx, `SELECT fencing_generation FROM clusters WHERE id=$1`, cluster).Scan(&generation); err != nil {
		return err
	}
	if generation != evidence.FencingGeneration {
		return ErrConflict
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
		return ErrConflict
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var reused bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registration_recovery_evidence WHERE new_registration_id=$1 AND (cluster_id<>$2 OR consumed_at IS NOT NULL))`, evidence.NewClusterID, cluster).Scan(&reused); err != nil {
		return err
	}
	if reused {
		return ErrConflict
	}
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	inserted, err := tx.Exec(ctx, `INSERT INTO registration_recovery_evidence
(id,organization_id,cluster_id,old_registration_id,new_registration_id,cluster_uid,lease_resource_version,fencing_generation,
 node_maintenance_count,active_operation_count,pending_acknowledgement_count,active_reservation_count,old_identity_key_id,old_identity_signature,operation_digest,evidence,observed_at,
 new_identity_key_id,new_identity_public_key,new_identity_signature,managed_cluster_id)
	VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,nullif($13,''),nullif($14,''),$15,$16::jsonb,$17,$18,$19,$20,$21)
	ON CONFLICT (cluster_id,new_registration_id,lease_resource_version,fencing_generation,operation_digest)
	WHERE consumed_at IS NULL DO NOTHING`, NewID(), org, cluster,
		evidence.OldClusterID, evidence.NewClusterID, evidence.ClusterUID, evidence.LeaseResourceVersion, evidence.FencingGeneration,
		evidence.NodeMaintenanceCount, evidence.ActiveOperationCount, evidence.PendingAcknowledgement, evidence.ActiveReservationCount,
		evidence.OldIdentityKeyID, evidence.OldIdentitySignature, evidence.OperationDigest, encoded, evidence.ObservedAt,
		evidence.NewIdentityKeyID, []byte(newPublic), evidence.NewIdentitySignature, cluster)
	if err != nil {
		return classify(err)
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
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	var actualOrg string
	var generation int64
	err = tx.QueryRow(ctx, `SELECT organization_id,fencing_generation FROM clusters WHERE id=$1 FOR UPDATE`, cluster).Scan(&actualOrg, &generation)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if err = expireAuthorizedRecoveries(ctx, tx, org, cluster); err != nil {
		return result, err
	}
	var evidenceID string
	var evidenceJSON []byte
	var oldKeyID, oldSignature sql.NullString
	var evidence protocol.RegistrationRecoveryEvidence
	err = tx.QueryRow(ctx, `SELECT id,evidence,old_identity_key_id,old_identity_signature
FROM registration_recovery_evidence WHERE cluster_id=$1 AND consumed_at IS NULL
ORDER BY received_at DESC LIMIT 1 FOR UPDATE`, cluster).Scan(&evidenceID, &evidenceJSON, &oldKeyID, &oldSignature)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrConflict
	}
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(evidenceJSON, &evidence); err != nil || evidence.ValidateAt(time.Now().UTC()) != nil || evidence.FencingGeneration != generation {
		return result, ErrConflict
	}
	if mode == protocol.RecoveryModeOldIdentity && (!oldKeyID.Valid || !oldSignature.Valid) || mode == protocol.RecoveryModeIndependent && oldKeyID.Valid {
		return result, ErrConflict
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

func expireAuthorizedRecoveries(ctx context.Context, tx pgx.Tx, org, cluster string) error {
	rows, err := tx.Query(ctx, `SELECT r.id::text,r.state,r.authorization_json,e.observed_at FROM registration_recoveries r
JOIN registration_recovery_evidence e ON e.id=r.evidence_id
WHERE r.cluster_id=$1 AND r.state IN ('PendingApproval','Authorized') FOR UPDATE OF r`, cluster)
	if err != nil {
		return err
	}
	type candidate struct {
		id, state     string
		authorization []byte
		observedAt    time.Time
	}
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err = rows.Scan(&item.id, &item.state, &item.authorization, &item.observedAt); err != nil {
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
		now := time.Now().UTC()
		expired := item.state == "PendingApproval" && now.Sub(item.observedAt) > 5*time.Minute
		if item.state == "Authorized" {
			var signed protocol.SignedRegistrationRecoveryAuthorization
			var authorization protocol.RegistrationRecoveryAuthorization
			if json.Unmarshal(item.authorization, &signed) != nil || json.Unmarshal([]byte(signed.Authorization), &authorization) != nil {
				return ErrConflict
			}
			expired = !authorization.ExpiresAt.After(now)
		}
		if !expired {
			return ErrConflict
		}
		if _, err = tx.Exec(ctx, `UPDATE registration_recoveries SET state='Expired' WHERE id=$1 AND state IN ('PendingApproval','Authorized')`, item.id); err != nil {
			return err
		}
		if item.state == "PendingApproval" {
			if _, err = tx.Exec(ctx, `UPDATE registration_recovery_evidence SET consumed_at=now() WHERE id=(SELECT evidence_id FROM registration_recoveries WHERE id=$1) AND consumed_at IS NULL`, item.id); err != nil {
				return err
			}
		}
		metadata, _ := json.Marshal(map[string]string{"recoveryId": item.id, "reason": "RecoveryEvidenceOrAuthorizationExpired"})
		if err = audit(ctx, tx, org, "control-plane", "registration_recovery.expired", cluster, "", metadata); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetRegistrationRecovery(ctx context.Context, org, cluster, recoveryID string) (RegistrationRecoveryReview, error) {
	var review RegistrationRecoveryReview
	var encoded []byte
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

// ApproveRegistrationRecovery is the independent approval boundary. It
// rechecks durable hub state in the transaction and signs a short-lived,
// generation-bound authorization for local operator CAS enforcement.
func (s *Store) ApproveRegistrationRecovery(ctx context.Context, org, cluster, recoveryID, actor, request string, signingKey ed25519.PrivateKey) (protocol.SignedRegistrationRecoveryAuthorization, RegistrationRecovery, error) {
	var signed protocol.SignedRegistrationRecoveryAuthorization
	var result RegistrationRecovery
	if len(signingKey) != ed25519.PrivateKeySize {
		return signed, result, ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return signed, result, err
	}
	defer tx.Rollback(ctx)
	var actualOrg, evidenceID string
	var mode, initiator string
	var state string
	err = tx.QueryRow(ctx, `SELECT r.organization_id,r.evidence_id,r.mode,r.initiated_by,r.state
FROM registration_recoveries r JOIN clusters c ON c.id=r.cluster_id
WHERE r.id=$1 AND r.cluster_id=$2 FOR UPDATE OF r,c`, recoveryID, cluster).Scan(&actualOrg, &evidenceID, &mode, &initiator, &state)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actualOrg != org {
		return signed, result, ErrNotFound
	}
	if err != nil {
		return signed, result, err
	}
	if state != "PendingApproval" || actor == initiator {
		return signed, result, ErrConflict
	}
	var evidenceJSON []byte
	var evidence protocol.RegistrationRecoveryEvidence
	if err = tx.QueryRow(ctx, `SELECT evidence FROM registration_recovery_evidence WHERE id=$1 AND cluster_id=$2 AND consumed_at IS NULL FOR UPDATE`, evidenceID, cluster).Scan(&evidenceJSON); err != nil {
		return signed, result, err
	}
	if err = json.Unmarshal(evidenceJSON, &evidence); err != nil || evidence.ValidateAt(time.Now().UTC()) != nil || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) || evidence.ManagedClusterID != cluster {
		return signed, result, ErrConflict
	}
	var generation int64
	if err = tx.QueryRow(ctx, `SELECT fencing_generation FROM clusters WHERE id=$1`, cluster).Scan(&generation); err != nil {
		return signed, result, err
	}
	if evidence.FencingGeneration != generation {
		return signed, result, ErrConflict
	}
	if err = ensureRecoveryQuiescent(ctx, tx, cluster, evidence); err != nil {
		return signed, result, err
	}
	now := time.Now().UTC()
	authorization := protocol.RegistrationRecoveryAuthorization{
		RecoveryID: recoveryID, OldClusterID: evidence.OldClusterID, NewClusterID: evidence.NewClusterID,
		ManagedClusterID: evidence.ManagedClusterID, NewIdentityKeyID: evidence.NewIdentityKeyID,
		ClusterUID: evidence.ClusterUID, ExpectedLeaseVersion: evidence.LeaseResourceVersion,
		ExpectedFencingGeneration: evidence.FencingGeneration, NewFencingGeneration: evidence.FencingGeneration + 1,
		OperationDigest: evidence.OperationDigest, Initiator: initiator, Approver: actor, Mode: mode,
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
		return fmt.Errorf("%w: registration recovery requires reconciled operations and reservations", ErrConflict)
	}
	return nil
}

func recoveryMetadata(recoveryID, evidenceID, mode string) json.RawMessage {
	data, _ := json.Marshal(map[string]string{"recoveryId": recoveryID, "evidenceId": evidenceID, "mode": mode})
	return data
}

func (s *Store) RegistrationRecoveryAuthorization(ctx context.Context, registrationID, keyID string) (RegistrationRecoveryBundle, error) {
	var result RegistrationRecoveryBundle
	var authorizationJSON, evidenceJSON []byte
	err := s.Pool.QueryRow(ctx, `SELECT r.authorization_json,e.evidence FROM registration_recoveries r
JOIN registration_recovery_evidence e ON e.id=r.evidence_id
WHERE e.new_registration_id=$1 AND e.new_identity_key_id=$2 AND r.state='Authorized' ORDER BY r.approved_at DESC LIMIT 1`, registrationID, keyID).Scan(&authorizationJSON, &evidenceJSON)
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
	return result, nil
}

func (s *Store) CompleteRegistrationRecovery(ctx context.Context, completion protocol.RegistrationRecoveryCompletion) error {
	if !completion.Validate() {
		return ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var org, oldRegistrationID, state, clusterUID string
	var generation int64
	var evidenceJSON, authorizationJSON, replacementPublic []byte
	err = tx.QueryRow(ctx, `SELECT r.organization_id,e.old_registration_id::text,r.state,c.cluster_uid,
 c.fencing_generation,e.evidence,r.authorization_json,e.new_identity_public_key
FROM registration_recoveries r
JOIN registration_recovery_evidence e ON e.id=r.evidence_id AND e.cluster_id=r.cluster_id
JOIN clusters c ON c.id=r.cluster_id
WHERE r.id=$1 AND e.new_registration_id=$2 AND e.managed_cluster_id=$3
FOR UPDATE OF r,c,e`, completion.RecoveryID, completion.NewClusterID, completion.ManagedClusterID).Scan(
		&org, &oldRegistrationID, &state, &clusterUID, &generation, &evidenceJSON, &authorizationJSON, &replacementPublic)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var evidence protocol.RegistrationRecoveryEvidence
	if err = json.Unmarshal(evidenceJSON, &evidence); err != nil || evidence.ManagedClusterID != completion.ManagedClusterID || evidence.NewIdentityKeyID != completion.NewIdentityKeyID || evidence.ClusterUID != completion.ClusterUID || !protocol.VerifyRegistrationRecoveryNewIdentity(evidence) {
		return ErrUnauthorized
	}
	var signed protocol.SignedRegistrationRecoveryAuthorization
	if err = json.Unmarshal(authorizationJSON, &signed); err != nil {
		return ErrConflict
	}
	var authorization protocol.RegistrationRecoveryAuthorization
	if err = json.Unmarshal([]byte(signed.Authorization), &authorization); err != nil || authorization.RecoveryID != completion.RecoveryID || authorization.OldClusterID != evidence.OldClusterID || authorization.NewClusterID != completion.NewClusterID ||
		authorization.ManagedClusterID != completion.ManagedClusterID || authorization.NewIdentityKeyID != completion.NewIdentityKeyID || authorization.ClusterUID != completion.ClusterUID ||
		authorization.NewFencingGeneration != completion.FencingGeneration || authorization.ExpectedLeaseVersion == completion.LeaseResourceVersion {
		return ErrUnauthorized
	}
	if state == "Applied" && generation == completion.FencingGeneration {
		var activeRegistration, activeKey string
		if err = tx.QueryRow(ctx, `SELECT registration_id::text,key_id FROM agent_identities WHERE cluster_id=$1`, completion.ManagedClusterID).Scan(&activeRegistration, &activeKey); err != nil {
			return err
		}
		if activeRegistration != completion.NewClusterID || activeKey != completion.NewIdentityKeyID {
			return ErrConflict
		}
		return tx.Commit(ctx)
	}
	if state != "Authorized" || generation != authorization.ExpectedFencingGeneration || oldRegistrationID != authorization.OldClusterID {
		return ErrConflict
	}
	var activeKey string
	err = tx.QueryRow(ctx, `SELECT key_id FROM agent_identities WHERE cluster_id=$1 AND registration_id=$2 AND revoked_at IS NULL FOR UPDATE`, completion.ManagedClusterID, authorization.OldClusterID).Scan(&activeKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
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
	if err = audit(ctx, tx, org, "agent:"+completion.NewIdentityKeyID, "registration_recovery.applied", completion.ManagedClusterID, completion.RecoveryID, recoveryMetadata(completion.RecoveryID, "", authorization.Mode)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
