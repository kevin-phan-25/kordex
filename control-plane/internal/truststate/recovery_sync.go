package truststate

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// reconcileRecoveryNamespace must be called while the operational namespace
// advisory lock is held in tx. The lock is shared across replicas through the
// operational PostgreSQL cluster; authority transactions serialize separately.
func (s *Store) reconcileRecoveryNamespace(ctx context.Context, tx pgx.Tx, customerID, namespace string) (RecoveryCheckpoint, error) {
	if s.recovery == nil {
		return RecoveryCheckpoint{}, errors.New("independent recovery authority is mandatory")
	}
	var count, unbound, minimum, maximum int64
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*), COUNT(*) FILTER (WHERE recovery_sequence IS NULL), COALESCE(MIN(recovery_sequence),0), COALESCE(MAX(recovery_sequence),0)
		FROM trust_state_operations WHERE customer_id=$1 AND namespace=$2
	`, customerID, namespace).Scan(&count, &unbound, &minimum, &maximum); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if unbound != 0 {
		return RecoveryCheckpoint{}, fmt.Errorf("namespace %s/%s contains %d unanchored legacy operation(s); explicit authorized recovery is required", customerID, namespace, unbound)
	}
	if count != maximum || (count > 0 && minimum != 1) {
		return RecoveryCheckpoint{}, fmt.Errorf("namespace %s/%s recovery sequence has a gap or duplicate: operation count %d, maximum sequence %d", customerID, namespace, count, maximum)
	}
	head, err := s.queryHead(ctx, tx, customerID, namespace)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	checkpoint, err := s.recovery.Checkpoint(ctx, customerID, namespace)
	if errors.Is(err, pgx.ErrNoRows) {
		if count != 0 || head.Sequence != 0 {
			return RecoveryCheckpoint{}, fmt.Errorf("namespace %s/%s has trust state without an authenticated recovery genesis; explicit authorized recovery is required", customerID, namespace)
		}
		checkpoint, err = s.recovery.InitializeNamespace(ctx, customerID, namespace, head)
	}
	if err != nil {
		return RecoveryCheckpoint{}, fmt.Errorf("load authenticated recovery checkpoint: %w", err)
	}
	if count < checkpoint.Event.Sequence {
		return RecoveryCheckpoint{}, fmt.Errorf("operational database rollback detected for %s/%s: local operation count %d, authority sequence %d", customerID, namespace, count, checkpoint.Event.Sequence)
	}
	rows, err := tx.Query(ctx, `
		SELECT recovery_sequence,operation_id,operation_sha256,outcome,target_sequence,target_configuration_sha256,
		 target_root_fingerprint,target_root_signature_sha256,result_sequence,result_configuration_sha256,
		 result_root_fingerprint,result_root_signature_sha256,original_request_id,
		 recovery_event_payload,recovery_event_digest,recovery_event_signature
		FROM trust_state_operations WHERE customer_id=$1 AND namespace=$2 AND recovery_sequence > $3 ORDER BY recovery_sequence
	`, customerID, namespace, checkpoint.Event.Sequence)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	for rows.Next() {
		var sequence int64
		var operationID, operationSHA, outcome, targetConfig, targetRoot, targetSig, resultConfig, resultRoot, resultSig, originalRequest, digest string
		var targetSeq, resultSeq int64
		var payload, signature []byte
		if err := rows.Scan(&sequence, &operationID, &operationSHA, &outcome, &targetSeq, &targetConfig, &targetRoot, &targetSig, &resultSeq, &resultConfig, &resultRoot, &resultSig, &originalRequest, &payload, &digest, &signature); err != nil {
			rows.Close()
			return RecoveryCheckpoint{}, err
		}
		var event RecoveryEvent
		if err := jsonUnmarshalStrictRecovery(payload, &event); err != nil {
			rows.Close()
			return RecoveryCheckpoint{}, err
		}
		pending := RecoveryCheckpoint{Event: event, Payload: payload, Digest: digest, Signature: signature}
		if err := s.recovery.verifyCheckpoint(pending); err != nil {
			rows.Close()
			return RecoveryCheckpoint{}, fmt.Errorf("pending operation %s has invalid recovery authorization: %w", operationID, err)
		}
		if event.CustomerID != customerID || event.Namespace != namespace || event.Sequence != sequence || event.OperationID != operationID || event.OperationSHA256 != operationSHA || event.Outcome != outcome ||
			event.TargetSequence != targetSeq || event.TargetConfigurationSHA256 != targetConfig || event.TargetRootFingerprint != targetRoot || event.TargetRootSignatureSHA256 != targetSig ||
			event.ResultSequence != resultSeq || event.ResultConfigurationSHA256 != resultConfig || event.ResultRootFingerprint != resultRoot || event.ResultRootSignatureSHA256 != resultSig || event.OriginalRequestID != originalRequest {
			rows.Close()
			return RecoveryCheckpoint{}, fmt.Errorf("pending recovery event does not match operation record %s", operationID)
		}
		if sequence != checkpoint.Event.Sequence+1 || event.PreviousDigest != checkpoint.Digest {
			rows.Close()
			return RecoveryCheckpoint{}, fmt.Errorf("pending recovery operation %s is not the next authority transition", operationID)
		}
		if err := s.recovery.Append(ctx, pending); err != nil {
			rows.Close()
			return RecoveryCheckpoint{}, fmt.Errorf("reconcile pending recovery operation %s: %w", operationID, err)
		}
		checkpoint = pending
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return RecoveryCheckpoint{}, err
	}
	rows.Close()
	if maximum != checkpoint.Event.Sequence {
		return RecoveryCheckpoint{}, fmt.Errorf("recovery authority/local sequence mismatch for %s/%s: local %d, authority %d", customerID, namespace, maximum, checkpoint.Event.Sequence)
	}
	if checkpoint.Event.ResultSequence != head.Sequence || checkpoint.Event.ResultConfigurationSHA256 != head.ConfigurationSHA256 || checkpoint.Event.ResultRootFingerprint != head.RootFingerprint || checkpoint.Event.ResultRootSignatureSHA256 != head.RootSignatureSHA256 {
		return RecoveryCheckpoint{}, fmt.Errorf("trust-state head differs from authenticated recovery authority for %s/%s", customerID, namespace)
	}
	if checkpoint.Event.Sequence > 0 {
		var payload []byte
		var digest string
		var signature []byte
		if err := tx.QueryRow(ctx, `SELECT recovery_event_payload,recovery_event_digest,recovery_event_signature FROM trust_state_operations WHERE customer_id=$1 AND namespace=$2 AND recovery_sequence=$3`, customerID, namespace, checkpoint.Event.Sequence).Scan(&payload, &digest, &signature); err != nil {
			return RecoveryCheckpoint{}, err
		}
		if string(payload) != string(checkpoint.Payload) || digest != checkpoint.Digest || string(signature) != string(checkpoint.Signature) {
			return RecoveryCheckpoint{}, errors.New("local recovery tail differs from independent authority checkpoint")
		}
	}
	return checkpoint, nil
}

// VerifyRecoveryAuthority checks cluster availability and reconciles every
// configured production namespace before readiness is reported.
func (s *Store) VerifyRecoveryAuthority(ctx context.Context, namespaces []string, customerID string) error {
	if s.recovery == nil {
		return errors.New("independent recovery authority is mandatory")
	}
	var one int
	if err := s.recovery.pool.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil {
		return fmt.Errorf("recovery authority unavailable: %w", err)
	}
	for _, namespace := range namespaces {
		namespace = strings.TrimSpace(namespace)
		if namespace == "" {
			continue
		}
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 0))`, customerID, namespace); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		_, syncErr := s.reconcileRecoveryNamespace(ctx, tx, customerID, namespace)
		if syncErr != nil {
			_ = tx.Rollback(ctx)
			return syncErr
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}
