package truststate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// postgresTestWitness is an integration-only peer backed by a separate real
// PostgreSQL cluster. It proves protocol persistence/restart behavior, not a
// non-rollback guarantee: an administrator able to restore this database can
// roll it back too. Production must use a separately administered witness.
type postgresTestWitness struct {
	pool            *pgxpool.Pool
	id              string
	authority       string
	authorityFP     string
	authorityPub    ed25519.PublicKey
	privateKey      ed25519.PrivateKey
	publicKey       ed25519.PublicKey
	failNextAdvance atomic.Bool
	failNextAck     atomic.Bool
	onReadHead      func() error
	onAdvance       func() error
}

func newPostgresTestWitness(ctx context.Context, t *testing.T, pool *pgxpool.Pool, id, authority string,
	authorityPub ed25519.PublicKey, authorityFP string, witnessKey ed25519.PrivateKey) *postgresTestWitness {
	t.Helper()
	if pool == nil || len(authorityPub) != ed25519.PublicKeySize || len(witnessKey) != ed25519.PrivateKeySize {
		t.Fatal("test witness requires a separate PostgreSQL pool and test-only Ed25519 keys")
	}
	if _, err := SPKIFingerprint(authorityPub); err != nil {
		t.Fatal(err)
	}
	if err := applyPostgresTestWitnessSchema(ctx, pool); err != nil {
		t.Fatalf("create test witness schema: %v", err)
	}
	return &postgresTestWitness{pool: pool, id: id, authority: authority, authorityFP: authorityFP,
		authorityPub: append(ed25519.PublicKey(nil), authorityPub...), privateKey: append(ed25519.PrivateKey(nil), witnessKey...), publicKey: witnessKey.Public().(ed25519.PublicKey)}
}

func applyPostgresTestWitnessSchema(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `
CREATE TABLE IF NOT EXISTS kordex_test_witness_events (
  customer_id TEXT NOT NULL,
  namespace TEXT NOT NULL,
  sequence BIGINT NOT NULL CHECK (sequence >= 0),
  digest TEXT NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
  previous_digest TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  operation_sha256 TEXT NOT NULL,
  payload BYTEA NOT NULL,
  signature BYTEA NOT NULL CHECK (octet_length(signature)=64),
  PRIMARY KEY (customer_id, namespace, sequence),
  UNIQUE (customer_id, namespace, operation_id)
);
CREATE TABLE IF NOT EXISTS kordex_test_witness_heads (
  witness_id TEXT NOT NULL,
  authority_id TEXT NOT NULL,
  authority_key_fingerprint TEXT NOT NULL,
  customer_id TEXT NOT NULL,
  namespace TEXT NOT NULL,
  sequence BIGINT NOT NULL CHECK (sequence >= -1),
  digest TEXT NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
  previous_digest TEXT NOT NULL DEFAULT '',
  operation_id TEXT NOT NULL DEFAULT '',
  operation_sha256 TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (customer_id, namespace)
)`)
	return err
}

func (w *postgresTestWitness) WitnessID() string { return w.id }

func (w *postgresTestWitness) ReadHead(ctx context.Context, customerID, namespace string) (WitnessReceipt, error) {
	if w.onReadHead != nil {
		if err := w.onReadHead(); err != nil {
			return WitnessReceipt{}, err
		}
	}
	tx, err := w.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return WitnessReceipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var head WitnessReceipt
	err = tx.QueryRow(ctx, `SELECT witness_id,authority_id,authority_key_fingerprint,customer_id,namespace,sequence,digest,previous_digest,operation_id,operation_sha256
FROM kordex_test_witness_heads WHERE customer_id=$1 AND namespace=$2`, customerID, namespace).Scan(
		&head.WitnessID, &head.AuthorityID, &head.AuthorityKeyFingerprint, &head.CustomerID, &head.Namespace, &head.Sequence,
		&head.Digest, &head.PreviousDigest, &head.OperationID, &head.OperationSHA256)
	if errors.Is(err, pgx.ErrNoRows) {
		head = WitnessReceipt{WitnessID: w.id, AuthorityID: w.authority, AuthorityKeyFingerprint: w.authorityFP,
			CustomerID: customerID, Namespace: namespace, Sequence: -1, Digest: EmptyDigest}
	} else if err != nil {
		return WitnessReceipt{}, err
	} else if err := w.verifyPersistedHistory(ctx, tx, head); err != nil {
		return WitnessReceipt{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return WitnessReceipt{}, err
	}
	return w.signReceipt(head), nil
}

func (w *postgresTestWitness) verifyPersistedHistory(ctx context.Context, tx pgx.Tx, head WitnessReceipt) error {
	if head.WitnessID != w.id || head.AuthorityID != w.authority || head.AuthorityKeyFingerprint != w.authorityFP ||
		head.Sequence < 0 || !sha256Re.MatchString(head.Digest) {
		return errors.New("test witness persisted head identity is invalid")
	}
	rows, err := tx.Query(ctx, `SELECT sequence,digest,previous_digest,operation_id,operation_sha256,payload,signature
FROM kordex_test_witness_events WHERE customer_id=$1 AND namespace=$2 ORDER BY sequence`, head.CustomerID, head.Namespace)
	if err != nil {
		return err
	}
	defer rows.Close()
	expected, previous := int64(0), EmptyDigest
	for rows.Next() {
		var seq int64
		var digest, prevDigest, opID, opSHA string
		var payload, signature []byte
		if err := rows.Scan(&seq, &digest, &prevDigest, &opID, &opSHA, &payload, &signature); err != nil {
			return err
		}
		var event RecoveryEvent
		if err := jsonUnmarshalStrictRecovery(payload, &event); err != nil {
			return err
		}
		if seq != expected || event.Sequence != seq || event.CustomerID != head.CustomerID || event.Namespace != head.Namespace ||
			event.PreviousDigest != previous || prevDigest != previous || SHA256Hex(payload) != digest ||
			event.OperationID != opID || event.OperationSHA256 != opSHA ||
			!ed25519.Verify(w.authorityPub, payload, signature) {
			return fmt.Errorf("test witness event chain is invalid at sequence %d", expected)
		}
		previous, expected = digest, expected+1
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if expected != head.Sequence+1 || previous != head.Digest {
		return errors.New("test witness head differs from its persisted signed history")
	}
	var latestDigest, latestPrev, latestOperation, latestOperationSHA string
	if err := tx.QueryRow(ctx, `SELECT digest,previous_digest,operation_id,operation_sha256 FROM kordex_test_witness_events
WHERE customer_id=$1 AND namespace=$2 AND sequence=$3`, head.CustomerID, head.Namespace, head.Sequence).Scan(&latestDigest, &latestPrev, &latestOperation, &latestOperationSHA); err != nil {
		return err
	}
	if latestDigest != head.Digest || latestPrev != head.PreviousDigest || latestOperation != head.OperationID || latestOperationSHA != head.OperationSHA256 {
		return errors.New("test witness materialized head does not match its append-only event")
	}
	return nil
}

func (w *postgresTestWitness) Advance(ctx context.Context, checkpoint RecoveryCheckpoint) (WitnessReceipt, error) {
	if err := w.verifyCheckpoint(checkpoint); err != nil {
		return WitnessReceipt{}, err
	}
	if w.onAdvance != nil {
		if err := w.onAdvance(); err != nil {
			return WitnessReceipt{}, err
		}
	}
	if w.failNextAdvance.Swap(false) {
		return WitnessReceipt{}, errors.New("test-only witness outage before accepting advancement")
	}
	event := checkpoint.Event
	tx, err := w.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return WitnessReceipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 531771))`, event.CustomerID, event.Namespace); err != nil {
		return WitnessReceipt{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO kordex_test_witness_heads(witness_id,authority_id,authority_key_fingerprint,customer_id,namespace,sequence,digest)
VALUES($1,$2,$3,$4,$5,-1,$6) ON CONFLICT(customer_id,namespace) DO NOTHING`, w.id, w.authority, w.authorityFP, event.CustomerID, event.Namespace, EmptyDigest); err != nil {
		return WitnessReceipt{}, err
	}
	var current WitnessReceipt
	if err := tx.QueryRow(ctx, `SELECT witness_id,authority_id,authority_key_fingerprint,customer_id,namespace,sequence,digest,previous_digest,operation_id,operation_sha256
FROM kordex_test_witness_heads WHERE customer_id=$1 AND namespace=$2 FOR UPDATE`, event.CustomerID, event.Namespace).Scan(
		&current.WitnessID, &current.AuthorityID, &current.AuthorityKeyFingerprint, &current.CustomerID, &current.Namespace, &current.Sequence,
		&current.Digest, &current.PreviousDigest, &current.OperationID, &current.OperationSHA256); err != nil {
		return WitnessReceipt{}, err
	}
	requested := WitnessCheckpoint{WitnessID: w.id, AuthorityID: w.authority, AuthorityKeyFingerprint: w.authorityFP,
		CustomerID: event.CustomerID, Namespace: event.Namespace, Sequence: event.Sequence, Digest: checkpoint.Digest,
		PreviousDigest: event.PreviousDigest, OperationID: event.OperationID, OperationSHA256: event.OperationSHA256}
	if err := VerifyWitnessAdvance(current, requested); err != nil {
		return WitnessReceipt{}, err
	}
	if current.Sequence < requested.Sequence {
		if _, err := tx.Exec(ctx, `INSERT INTO kordex_test_witness_events(customer_id,namespace,sequence,digest,previous_digest,operation_id,operation_sha256,payload,signature)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, event.CustomerID, event.Namespace, event.Sequence, checkpoint.Digest, event.PreviousDigest,
			event.OperationID, event.OperationSHA256, checkpoint.Payload, checkpoint.Signature); err != nil {
			return WitnessReceipt{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE kordex_test_witness_heads SET sequence=$3,digest=$4,previous_digest=$5,operation_id=$6,operation_sha256=$7
WHERE customer_id=$1 AND namespace=$2`, event.CustomerID, event.Namespace, event.Sequence, checkpoint.Digest,
			event.PreviousDigest, event.OperationID, event.OperationSHA256); err != nil {
			return WitnessReceipt{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return WitnessReceipt{}, err
	}
	if w.failNextAck.Swap(false) {
		return WitnessReceipt{}, errors.New("test-only response lost after witness database commit")
	}
	return w.signReceipt(WitnessReceipt{WitnessID: w.id, AuthorityID: w.authority, AuthorityKeyFingerprint: w.authorityFP,
		CustomerID: event.CustomerID, Namespace: event.Namespace, Sequence: event.Sequence, Digest: checkpoint.Digest,
		PreviousDigest: event.PreviousDigest, OperationID: event.OperationID, OperationSHA256: event.OperationSHA256}), nil
}

func (w *postgresTestWitness) verifyCheckpoint(checkpoint RecoveryCheckpoint) error {
	if checkpoint.Event.AuthorityID != w.authority || checkpoint.Event.AuthorityKeyFingerprint != w.authorityFP ||
		SHA256Hex(checkpoint.Payload) != checkpoint.Digest || !ed25519.Verify(w.authorityPub, checkpoint.Payload, checkpoint.Signature) {
		return errors.New("test witness rejected untrusted recovery checkpoint")
	}
	var event RecoveryEvent
	if err := jsonUnmarshalStrictRecovery(checkpoint.Payload, &event); err != nil {
		return err
	}
	if event != checkpoint.Event {
		return errors.New("test witness event differs from its signed payload")
	}
	return nil
}

func (w *postgresTestWitness) signReceipt(receipt WitnessReceipt) WitnessReceipt {
	var requestID [32]byte
	_, _ = rand.Read(requestID[:])
	receipt.ProtocolVersion = RecoveryWitnessProtocol
	receipt.RequestID = hex.EncodeToString(requestID[:])
	receipt.IssuedAt = time.Now().UTC().Format(time.RFC3339Nano)
	unsigned := receipt
	unsigned.Signature = ""
	payload, _ := CanonicalJSON(unsigned)
	receipt.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(w.privateKey, payload))
	return receipt
}

func (w *postgresTestWitness) verifyReceiptForTest(receipt WitnessReceipt) error {
	signature, err := base64.RawStdEncoding.DecodeString(receipt.Signature)
	if err != nil {
		return err
	}
	unsigned := receipt
	unsigned.Signature = ""
	payload, err := CanonicalJSON(unsigned)
	if err != nil || !ed25519.Verify(w.publicKey, payload, signature) {
		return errors.New("test witness receipt signature is invalid")
	}
	return nil
}

var _ CheckpointWitness = (*postgresTestWitness)(nil)
