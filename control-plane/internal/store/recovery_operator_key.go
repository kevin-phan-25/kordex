package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"kordex.local/api/protocol"
)

const recoveryOperatorKeyRotationTTL = time.Hour

// RecoveryOperatorKeyRecord captures one immutable generation of a cluster's
// local operator transfer-receipt verification key.
type RecoveryOperatorKeyRecord struct {
	ClusterID        string     `json:"clusterId"`
	OrganizationID   string     `json:"organizationId"`
	Generation       int64      `json:"generation"`
	KeyID            string     `json:"keyId"`
	PublicKey        []byte     `json:"-"`
	State            string     `json:"state"`
	RegisteredBy     string     `json:"registeredBy"`
	RegisteredAt     time.Time  `json:"registeredAt"`
	RotationID       *string    `json:"rotationId,omitempty"`
	RevokedAt        *time.Time `json:"revokedAt,omitempty"`
	RevokedBy        *string    `json:"revokedBy,omitempty"`
	RevocationReason *string    `json:"revocationReason,omitempty"`
}

// RecoveryOperatorKeyRotation tracks an auditable, two-person key rotation request.
type RecoveryOperatorKeyRotation struct {
	ID             string     `json:"id"`
	OrganizationID string     `json:"organizationId"`
	ClusterID      string     `json:"clusterId"`
	OldKeyID       string     `json:"oldKeyId"`
	OldGeneration  int64      `json:"oldGeneration"`
	NewKeyID       string     `json:"newKeyId"`
	NewGeneration  int64      `json:"newGeneration"`
	Reason         string     `json:"reason"`
	RequestID      string     `json:"requestId"`
	State          string     `json:"state"`
	InitiatedBy    string     `json:"initiatedBy"`
	ApprovedBy     *string    `json:"approvedBy,omitempty"`
	ApprovedAt     *time.Time `json:"approvedAt,omitempty"`
	ExpiresAt      time.Time  `json:"expiresAt"`
	CreatedAt      time.Time  `json:"createdAt"`
}

// InitiateRecoveryOperatorKeyRotation starts a two-person rotation of a cluster's
// pinned recovery receipt verification key. Requires an organization administrator;
// a compromised old key or non-admin cannot initiate or approve rotation.
// Retrying with the exact same (cluster, requestID, newPublic, reason) is idempotent.
func (s *Store) InitiateRecoveryOperatorKeyRotation(
	ctx context.Context,
	org, cluster, authorizationSubject, actor, requestID string,
	newPublic ed25519.PublicKey,
	popSignature, reason string,
) (RecoveryOperatorKeyRotation, error) {
	reason = strings.TrimSpace(reason)
	requestID = strings.TrimSpace(requestID)
	if len(newPublic) != ed25519.PublicKeySize || reason == "" || requestID == "" {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}
	if authorizationSubject == "" || strings.TrimSpace(actor) == "" {
		return RecoveryOperatorKeyRotation{}, ErrUnauthorized
	}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	defer tx.Rollback(ctx)

	var actualOrg string
	var currentKey []byte
	var retiredAt *time.Time
	err = tx.QueryRow(ctx, `SELECT organization_id,recovery_operator_public_key,registration_retired_at FROM clusters WHERE id=$1 FOR UPDATE`, cluster).
		Scan(&actualOrg, &currentKey, &retiredAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && actualOrg != org) {
		return RecoveryOperatorKeyRotation{}, ErrNotFound
	}
	if err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	if retiredAt != nil || len(currentKey) != ed25519.PublicKeySize {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	var role string
	if err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2`, org, authorizationSubject).Scan(&role); errors.Is(err, pgx.ErrNoRows) || (err == nil && role != "administrator") {
		return RecoveryOperatorKeyRotation{}, ErrUnauthorized
	}
	if err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}

	newKeyID := protocol.KeyID(newPublic)

	// Idempotent retry on identical (cluster, request_id); replay with altered parameters conflicts.
	var existing RecoveryOperatorKeyRotation
	err = tx.QueryRow(ctx, `SELECT id,organization_id,cluster_id,old_key_id,old_generation,new_key_id,new_generation,reason,request_id,state,initiated_by,approved_by,approved_at,expires_at,created_at
FROM cluster_recovery_operator_key_rotations WHERE cluster_id=$1 AND request_id=$2`, cluster, requestID).Scan(
		&existing.ID, &existing.OrganizationID, &existing.ClusterID,
		&existing.OldKeyID, &existing.OldGeneration, &existing.NewKeyID, &existing.NewGeneration,
		&existing.Reason, &existing.RequestID, &existing.State, &existing.InitiatedBy,
		&existing.ApprovedBy, &existing.ApprovedAt, &existing.ExpiresAt, &existing.CreatedAt,
	)
	if err == nil {
		if existing.NewKeyID == newKeyID && existing.Reason == reason && existing.InitiatedBy == actor {
			if commitErr := tx.Commit(ctx); commitErr != nil {
				return RecoveryOperatorKeyRotation{}, commitErr
			}
			return existing, nil
		}
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return RecoveryOperatorKeyRotation{}, err
	}

	// Refuse rotation while an authorized registration recovery is in flight.
	var inFlight int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM registration_recoveries WHERE cluster_id=$1 AND state='Authorized'`, cluster).Scan(&inFlight); err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	if inFlight > 0 {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	// Expire any stale pending rotations before checking concurrency.
	if _, err = tx.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations SET state='Expired' WHERE cluster_id=$1 AND state='PendingApproval' AND expires_at<=now()`, cluster); err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}

	// Fetch current active key generation.
	var oldKeyID string
	var oldGen int64
	err = tx.QueryRow(ctx, `SELECT key_id,generation FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND state='Active' FOR UPDATE`, cluster).Scan(&oldKeyID, &oldGen)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}
	if err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	if oldKeyID != protocol.KeyID(currentKey) || newKeyID == oldKeyID {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	// Verify proof-of-possession signed by the replacement private key so an
	// unowned, corrupted, or mistyped public key cannot be pinned.
	popPayload := protocol.RecoveryOperatorKeyProofOfPossession{
		Version:        protocol.Version,
		Domain:         protocol.RecoveryOperatorKeyPoPDomain,
		OrganizationID: org,
		ClusterID:      cluster,
		OldKeyID:       oldKeyID,
		NewKeyID:       newKeyID,
		NewGeneration:  oldGen + 1,
		RequestID:      requestID,
	}
	if err = protocol.VerifyRecoveryOperatorKeyPoP(popPayload, popSignature, newPublic); err != nil {
		return RecoveryOperatorKeyRotation{}, ErrUnauthorized
	}

	// Reject re-introduction of any previously used or revoked key on this cluster.
	var priorCount int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND key_id=$2`, cluster, newKeyID).Scan(&priorCount); err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	if priorCount > 0 {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	now := time.Now().UTC()
	rot := RecoveryOperatorKeyRotation{
		ID:             uuid.NewString(),
		OrganizationID: org,
		ClusterID:      cluster,
		OldKeyID:       oldKeyID,
		OldGeneration:  oldGen,
		NewKeyID:       newKeyID,
		NewGeneration:  oldGen + 1,
		Reason:         reason,
		RequestID:      requestID,
		State:          "PendingApproval",
		InitiatedBy:    actor,
		ExpiresAt:      now.Add(recoveryOperatorKeyRotationTTL),
		CreatedAt:      now,
	}

	if _, err = tx.Exec(ctx, `INSERT INTO cluster_recovery_operator_key_rotations (
  id,organization_id,cluster_id,old_key_id,old_generation,new_key_id,new_public_key,new_generation,reason,request_id,state,initiated_by,expires_at,created_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'PendingApproval',$11,$12,$13)`,
		rot.ID, rot.OrganizationID, rot.ClusterID, rot.OldKeyID, rot.OldGeneration,
		rot.NewKeyID, []byte(newPublic), rot.NewGeneration, rot.Reason, rot.RequestID,
		rot.InitiatedBy, rot.ExpiresAt, rot.CreatedAt,
	); err != nil {
		return RecoveryOperatorKeyRotation{}, classify(err)
	}

	meta, _ := json.Marshal(map[string]any{
		"rotationId":    rot.ID,
		"oldKeyId":      rot.OldKeyID,
		"oldGeneration": rot.OldGeneration,
		"newKeyId":      rot.NewKeyID,
		"newGeneration": rot.NewGeneration,
		"reason":        rot.Reason,
	})
	if err = audit(ctx, tx, org, actor, "registration_recovery.operator_key_rotation_initiated", cluster, requestID, meta); err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	return rot, nil
}

// ApproveRecoveryOperatorKeyRotation independently approves and atomically executes
// a pending recovery receipt key rotation: revokes the old key, activates the new
// key generation, updates clusters.recovery_operator_public_key, and records audit.
func (s *Store) ApproveRecoveryOperatorKeyRotation(
	ctx context.Context,
	org, cluster, rotationID, authorizationSubject, actor, requestID string,
) (RecoveryOperatorKeyRotation, error) {
	if authorizationSubject == "" || strings.TrimSpace(actor) == "" {
		return RecoveryOperatorKeyRotation{}, ErrUnauthorized
	}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	defer tx.Rollback(ctx)

	var actualOrg string
	var currentKey []byte
	var retiredAt *time.Time
	err = tx.QueryRow(ctx, `SELECT organization_id,recovery_operator_public_key,registration_retired_at FROM clusters WHERE id=$1 FOR UPDATE`, cluster).
		Scan(&actualOrg, &currentKey, &retiredAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && actualOrg != org) {
		return RecoveryOperatorKeyRotation{}, ErrNotFound
	}
	if err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	if retiredAt != nil || len(currentKey) != ed25519.PublicKeySize {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	var role string
	if err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2`, org, authorizationSubject).Scan(&role); errors.Is(err, pgx.ErrNoRows) || (err == nil && role != "administrator") {
		return RecoveryOperatorKeyRotation{}, ErrUnauthorized
	}
	if err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}

	var rot RecoveryOperatorKeyRotation
	var newPub []byte
	err = tx.QueryRow(ctx, `SELECT id,organization_id,cluster_id,old_key_id,old_generation,new_key_id,new_public_key,new_generation,reason,request_id,state,initiated_by,approved_by,approved_at,expires_at,created_at
FROM cluster_recovery_operator_key_rotations WHERE id=$1 AND cluster_id=$2 AND organization_id=$3 FOR UPDATE`, rotationID, cluster, org).Scan(
		&rot.ID, &rot.OrganizationID, &rot.ClusterID,
		&rot.OldKeyID, &rot.OldGeneration, &rot.NewKeyID, &newPub, &rot.NewGeneration,
		&rot.Reason, &rot.RequestID, &rot.State, &rot.InitiatedBy,
		&rot.ApprovedBy, &rot.ApprovedAt, &rot.ExpiresAt, &rot.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryOperatorKeyRotation{}, ErrNotFound
	}
	if err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}

	// Idempotent retry if already rotated by this approver.
	if rot.State == "Rotated" {
		if rot.ApprovedBy != nil && *rot.ApprovedBy == actor && ed25519.PublicKey(currentKey).Equal(ed25519.PublicKey(newPub)) {
			if commitErr := tx.Commit(ctx); commitErr != nil {
				return RecoveryOperatorKeyRotation{}, commitErr
			}
			return rot, nil
		}
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	if rot.State != "PendingApproval" {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}
	if rot.InitiatedBy == actor {
		return RecoveryOperatorKeyRotation{}, ErrUnauthorized
	}
	if !time.Now().UTC().Before(rot.ExpiresAt) {
		if _, expErr := tx.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations SET state='Expired' WHERE id=$1 AND state='PendingApproval'`, rot.ID); expErr != nil {
			return RecoveryOperatorKeyRotation{}, expErr
		}
		_ = tx.Commit(ctx)
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	// Refuse rotation if an authorized registration recovery started after initiation.
	var inFlight int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM registration_recoveries WHERE cluster_id=$1 AND state='Authorized'`, cluster).Scan(&inFlight); err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	if inFlight > 0 {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	// Stale request guard: active key must still match the rotation's expected old key.
	if protocol.KeyID(currentKey) != rot.OldKeyID {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	now := time.Now().UTC()
	// 1. Revoke old generation.
	tag, err := tx.Exec(ctx, `UPDATE cluster_recovery_operator_keys SET state='Revoked',revoked_at=$3,revoked_by=$4,revocation_reason=$5
WHERE cluster_id=$1 AND generation=$2 AND key_id=$6 AND state='Active'`,
		cluster, rot.OldGeneration, now, actor, rot.Reason, rot.OldKeyID,
	)
	if err != nil {
		return RecoveryOperatorKeyRotation{}, classify(err)
	}
	if tag.RowsAffected() != 1 {
		return RecoveryOperatorKeyRotation{}, ErrConflict
	}

	// 2. Activate new generation.
	if _, err = tx.Exec(ctx, `INSERT INTO cluster_recovery_operator_keys (
  cluster_id,organization_id,generation,key_id,public_key,state,registered_by,registered_at,rotation_id
) VALUES ($1,$2,$3,$4,$5,'Active',$6,$7,$8)`,
		cluster, org, rot.NewGeneration, rot.NewKeyID, newPub, actor, now, rot.ID,
	); err != nil {
		return RecoveryOperatorKeyRotation{}, classify(err)
	}

	// 3. Mark rotation record Rotated (must happen before or in same tx as cluster update; deferrable trigger validates at commit).
	if _, err = tx.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations SET state='Rotated',approved_by=$2,approved_at=$3 WHERE id=$1 AND state='PendingApproval'`,
		rot.ID, actor, now,
	); err != nil {
		return RecoveryOperatorKeyRotation{}, classify(err)
	}

	// 4. Atomically pin new active key on clusters.recovery_operator_public_key.
	if _, err = tx.Exec(ctx, `UPDATE clusters SET recovery_operator_public_key=$2 WHERE id=$1 AND recovery_operator_public_key=$3`,
		cluster, newPub, currentKey,
	); err != nil {
		return RecoveryOperatorKeyRotation{}, classify(err)
	}

	meta, _ := json.Marshal(map[string]any{
		"rotationId":    rot.ID,
		"oldKeyId":      rot.OldKeyID,
		"oldGeneration": rot.OldGeneration,
		"newKeyId":      rot.NewKeyID,
		"newGeneration": rot.NewGeneration,
		"initiatedBy":   rot.InitiatedBy,
		"approvedBy":    actor,
		"reason":        rot.Reason,
	})
	if err = audit(ctx, tx, org, actor, "registration_recovery.operator_key_rotated", cluster, requestID, meta); err != nil {
		return RecoveryOperatorKeyRotation{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return RecoveryOperatorKeyRotation{}, classify(err)
	}

	rot.State = "Rotated"
	rot.ApprovedBy = &actor
	rot.ApprovedAt = &now
	return rot, nil
}

// RejectRecoveryOperatorKeyRotation rejects/cancels a pending rotation request.
func (s *Store) RejectRecoveryOperatorKeyRotation(
	ctx context.Context,
	org, cluster, rotationID, authorizationSubject, actor, requestID string,
) error {
	if authorizationSubject == "" || strings.TrimSpace(actor) == "" {
		return ErrUnauthorized
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var role string
	if err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2`, org, authorizationSubject).Scan(&role); errors.Is(err, pgx.ErrNoRows) || (err == nil && role != "administrator") {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}

	tag, err := tx.Exec(ctx, `UPDATE cluster_recovery_operator_key_rotations SET state='Rejected' WHERE id=$1 AND cluster_id=$2 AND organization_id=$3 AND state='PendingApproval'`,
		rotationID, cluster, org,
	)
	if err != nil {
		return classify(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	meta, _ := json.Marshal(map[string]string{"rotationId": rotationID})
	if err = audit(ctx, tx, org, actor, "registration_recovery.operator_key_rotation_rejected", cluster, requestID, meta); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListRecoveryOperatorKeys returns the complete immutable generation history of
// recovery receipt verification keys for a cluster, ordered by generation ASC.
func (s *Store) ListRecoveryOperatorKeys(ctx context.Context, org, cluster string) ([]RecoveryOperatorKeyRecord, error) {
	var actualOrg string
	err := s.Pool.QueryRow(ctx, `SELECT organization_id FROM clusters WHERE id=$1`, cluster).Scan(&actualOrg)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && actualOrg != org) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	rows, err := s.Pool.Query(ctx, `SELECT cluster_id,organization_id,generation,key_id,public_key,state,registered_by,registered_at,rotation_id,revoked_at,revoked_by,revocation_reason
FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND organization_id=$2 ORDER BY generation ASC`, cluster, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []RecoveryOperatorKeyRecord{}
	for rows.Next() {
		var rec RecoveryOperatorKeyRecord
		if err := rows.Scan(
			&rec.ClusterID, &rec.OrganizationID, &rec.Generation, &rec.KeyID,
			&rec.PublicKey, &rec.State, &rec.RegisteredBy, &rec.RegisteredAt,
			&rec.RotationID, &rec.RevokedAt, &rec.RevokedBy, &rec.RevocationReason,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func canonicalTransferReceiptHash(receipt protocol.SignedRegistrationRecoveryTransferReceipt) (string, []byte, error) {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), raw, nil
}

// RecordVerifiedRecoveryTransferReceipt persists a server-timestamped copy of
// a transfer receipt verified against the cluster's currently Active operator
// receipt key. Later historical verification requires this trusted record so a
// compromised revoked key cannot forge backdated historical receipts.
func (s *Store) RecordVerifiedRecoveryTransferReceipt(
	ctx context.Context,
	org, cluster string,
	receipt protocol.SignedRegistrationRecoveryTransferReceipt,
) (RecoveryOperatorKeyRecord, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return RecoveryOperatorKeyRecord{}, err
	}
	defer tx.Rollback(ctx)

	var active RecoveryOperatorKeyRecord
	err = tx.QueryRow(ctx, `SELECT cluster_id,organization_id,generation,key_id,public_key,state,registered_by,registered_at,rotation_id,revoked_at,revoked_by,revocation_reason
FROM cluster_recovery_operator_keys WHERE cluster_id=$1 AND organization_id=$2 AND state='Active' FOR SHARE`, cluster, org).Scan(
		&active.ClusterID, &active.OrganizationID, &active.Generation, &active.KeyID,
		&active.PublicKey, &active.State, &active.RegisteredBy, &active.RegisteredAt,
		&active.RotationID, &active.RevokedAt, &active.RevokedBy, &active.RevocationReason,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryOperatorKeyRecord{}, ErrUnauthorized
	}
	if err != nil {
		return RecoveryOperatorKeyRecord{}, err
	}
	if active.KeyID != receipt.Receipt.KeyID || len(active.PublicKey) != ed25519.PublicKeySize {
		return RecoveryOperatorKeyRecord{}, ErrUnauthorized
	}
	if err := protocol.VerifyRegistrationRecoveryTransfer(receipt, ed25519.PublicKey(active.PublicKey)); err != nil {
		return RecoveryOperatorKeyRecord{}, ErrUnauthorized
	}
	digest, rawJSON, err := canonicalTransferReceiptHash(receipt)
	if err != nil {
		return RecoveryOperatorKeyRecord{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO cluster_recovery_receipt_records (
  recovery_id,organization_id,cluster_id,operator_key_id,operator_key_generation,receipt_sha256,receipt_json
) VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (recovery_id) DO NOTHING`,
		receipt.Receipt.RecoveryID, org, cluster, active.KeyID, active.Generation, digest, rawJSON,
	); err != nil {
		return RecoveryOperatorKeyRecord{}, classify(err)
	}
	// Verify idempotent match if row already existed.
	var storedDigest string
	if err = tx.QueryRow(ctx, `SELECT receipt_sha256 FROM cluster_recovery_receipt_records WHERE recovery_id=$1 AND cluster_id=$2 AND organization_id=$3`,
		receipt.Receipt.RecoveryID, cluster, org).Scan(&storedDigest); err != nil {
		return RecoveryOperatorKeyRecord{}, err
	}
	if storedDigest != digest {
		return RecoveryOperatorKeyRecord{}, ErrConflict
	}
	if err = tx.Commit(ctx); err != nil {
		return RecoveryOperatorKeyRecord{}, err
	}
	return active, nil
}

// VerifyHistoricalRecoveryTransferReceipt verifies a previously signed operator
// transfer receipt against BOTH the cluster's durable key history AND the
// server-recorded trusted receipt log. A compromised revoked key cannot forge
// a backdated historical receipt because unrecorded receipts are rejected and
// recorded_at must precede key revocation.
func (s *Store) VerifyHistoricalRecoveryTransferReceipt(
	ctx context.Context,
	org, cluster string,
	receipt protocol.SignedRegistrationRecoveryTransferReceipt,
) (RecoveryOperatorKeyRecord, error) {
	digest, _, err := canonicalTransferReceiptHash(receipt)
	if err != nil {
		return RecoveryOperatorKeyRecord{}, ErrUnauthorized
	}
	var recordedKeyID string
	var recordedGen int64
	var recordedDigest string
	var recordedAt time.Time
	err = s.Pool.QueryRow(ctx, `SELECT operator_key_id,operator_key_generation,receipt_sha256,recorded_at
FROM cluster_recovery_receipt_records WHERE recovery_id=$1 AND cluster_id=$2 AND organization_id=$3`,
		receipt.Receipt.RecoveryID, cluster, org).Scan(&recordedKeyID, &recordedGen, &recordedDigest, &recordedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// Reject unrecorded receipts (prevents post-revocation backdated forgeries).
		return RecoveryOperatorKeyRecord{}, ErrUnauthorized
	}
	if err != nil {
		return RecoveryOperatorKeyRecord{}, err
	}
	if recordedDigest != digest || recordedKeyID != receipt.Receipt.KeyID {
		return RecoveryOperatorKeyRecord{}, ErrUnauthorized
	}

	keys, err := s.ListRecoveryOperatorKeys(ctx, org, cluster)
	if err != nil {
		return RecoveryOperatorKeyRecord{}, err
	}
	for _, k := range keys {
		if k.KeyID != receipt.Receipt.KeyID || k.Generation != recordedGen {
			continue
		}
		if len(k.PublicKey) != ed25519.PublicKeySize {
			return RecoveryOperatorKeyRecord{}, ErrUnauthorized
		}
		if err := protocol.VerifyRegistrationRecoveryTransfer(receipt, ed25519.PublicKey(k.PublicKey)); err != nil {
			return RecoveryOperatorKeyRecord{}, ErrUnauthorized
		}
		// Trusted server-assigned recorded_at must not be after key revocation.
		if k.RevokedAt != nil && recordedAt.After(*k.RevokedAt) {
			return RecoveryOperatorKeyRecord{}, ErrUnauthorized
		}
		return k, nil
	}
	return RecoveryOperatorKeyRecord{}, ErrUnauthorized
}
