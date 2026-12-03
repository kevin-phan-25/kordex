package replayregistry

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kordex.local/control-plane/internal/truststate"
)

// postgresTestWitness is a TEST-ONLY durable witness adapter backed by a
// separate PostgreSQL cluster. It exercises the exact kordex-recovery-witness-v1
// wire contract and fail-closed rollback semantics, but does NOT provide genuine
// production non-rollbackability because a PostgreSQL database can still be
// rolled back by an operator with administrative access to that cluster.
type postgresTestWitness struct {
	pool        *pgxpool.Pool
	witnessID   string
	authorityID string
	authorityPK ed25519.PublicKey
	authorityFP string
	witnessKey  ed25519.PrivateKey
	witnessPub  ed25519.PublicKey
	witnessFP   string
	failNext    atomic.Bool
	unavailable atomic.Bool
}

func newPostgresTestWitness(ctx context.Context, t *testing.T, pool *pgxpool.Pool,
	witnessID, authorityID string, authorityPK ed25519.PublicKey, authorityFP string,
	witnessKey ed25519.PrivateKey) *postgresTestWitness {
	t.Helper()
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS kordex_replay_test_witness_heads (
			customer_id TEXT NOT NULL,
			namespace TEXT NOT NULL,
			sequence BIGINT NOT NULL CHECK (sequence >= 0),
			digest TEXT NOT NULL,
			previous_digest TEXT NOT NULL,
			operation_id TEXT NOT NULL,
			operation_sha256 TEXT NOT NULL,
			PRIMARY KEY (customer_id, namespace)
		)`,
		`CREATE TABLE IF NOT EXISTS kordex_replay_test_witness_events (
			customer_id TEXT NOT NULL,
			namespace TEXT NOT NULL,
			sequence BIGINT NOT NULL CHECK (sequence >= 0),
			digest TEXT NOT NULL,
			previous_digest TEXT NOT NULL,
			operation_id TEXT NOT NULL,
			operation_sha256 TEXT NOT NULL,
			payload BYTEA NOT NULL,
			checkpoint_signature BYTEA NOT NULL,
			PRIMARY KEY (customer_id, namespace, sequence)
		)`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("init test witness table: %v", err)
		}
	}
	pub := witnessKey.Public().(ed25519.PublicKey)
	wfp, err := truststate.SPKIFingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &postgresTestWitness{
		pool:        pool,
		witnessID:   witnessID,
		authorityID: authorityID,
		authorityPK: append(ed25519.PublicKey(nil), authorityPK...),
		authorityFP: authorityFP,
		witnessKey:  append(ed25519.PrivateKey(nil), witnessKey...),
		witnessPub:  pub,
		witnessFP:   wfp,
	}
}

func (w *postgresTestWitness) signReceipt(r WitnessReceipt) ([]byte, error) {
	r.Signature = ""
	unsigned, err := truststate.CanonicalJSON(r)
	if err != nil {
		return nil, err
	}
	r.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(w.witnessKey, unsigned))
	return truststate.CanonicalJSON(r)
}

func (w *postgresTestWitness) loadCurrentHead(ctx context.Context, tx pgx.Tx, customerID, namespace string) (WitnessReceipt, error) {
	r := WitnessReceipt{
		ProtocolVersion:         RecoveryWitnessProtocol,
		WitnessID:               w.witnessID,
		AuthorityID:             w.authorityID,
		AuthorityKeyFingerprint: w.authorityFP,
		CustomerID:              customerID,
		Namespace:               namespace,
		Sequence:                -1,
		Digest:                  EmptyDigest,
	}
	err := tx.QueryRow(ctx, `
		SELECT sequence, digest, previous_digest, operation_id, operation_sha256
		FROM kordex_replay_test_witness_heads
		WHERE customer_id = $1 AND namespace = $2
	`, customerID, namespace).Scan(&r.Sequence, &r.Digest, &r.PreviousDigest, &r.OperationID, &r.OperationSHA256)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, nil
	}
	return r, err
}

func (w *postgresTestWitness) startHTTPSServer(t *testing.T, serverCert tls.Certificate, clientCAs *x509.CertPool, allowedClientCN string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/checkpoints/read", func(rw http.ResponseWriter, r *http.Request) {
		if w.unavailable.Load() {
			http.Error(rw, "test witness unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
			r.TLS.PeerCertificates[0].Subject.CommonName != allowedClientCN {
			http.Error(rw, "unauthorized witness peer", http.StatusUnauthorized)
			return
		}
		var req WitnessReadRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(rw, "bad request", http.StatusBadRequest)
			return
		}
		if err := VerifyWitnessAuthorityRequest(req, w.authorityPK, time.Now().UTC()); err != nil {
			http.Error(rw, err.Error(), http.StatusUnauthorized)
			return
		}
		tx, err := w.pool.BeginTx(r.Context(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			http.Error(rw, err.Error(), http.StatusServiceUnavailable)
			return
		}
		defer func() { _ = tx.Rollback(r.Context()) }()
		head, err := w.loadCurrentHead(r.Context(), tx, req.CustomerID, req.Namespace)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusServiceUnavailable)
			return
		}
		head.RequestID = req.RequestID
		head.IssuedAt = time.Now().UTC().Format(time.RFC3339Nano)
		raw, err := w.signReceipt(head)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusInternalServerError)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write(raw)
	})
	mux.HandleFunc("/v1/checkpoints/advance", func(rw http.ResponseWriter, r *http.Request) {
		if w.unavailable.Load() {
			http.Error(rw, "test witness unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
			r.TLS.PeerCertificates[0].Subject.CommonName != allowedClientCN {
			http.Error(rw, "unauthorized witness peer", http.StatusUnauthorized)
			return
		}
		var req WitnessAdvanceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(rw, "bad request", http.StatusBadRequest)
			return
		}
		if err := VerifyWitnessAdvanceRequest(req, w.authorityPK, time.Now().UTC()); err != nil {
			http.Error(rw, err.Error(), http.StatusUnauthorized)
			return
		}
		tx, err := w.pool.BeginTx(r.Context(), pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			http.Error(rw, err.Error(), http.StatusServiceUnavailable)
			return
		}
		defer func() { _ = tx.Rollback(r.Context()) }()
		if _, err := tx.Exec(r.Context(),
			`SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 654321))`,
			req.Checkpoint.CustomerID, req.Checkpoint.Namespace); err != nil {
			http.Error(rw, err.Error(), http.StatusServiceUnavailable)
			return
		}
		current, err := w.loadCurrentHead(r.Context(), tx, req.Checkpoint.CustomerID, req.Checkpoint.Namespace)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if err := VerifyWitnessAdvance(current, req.Checkpoint); err != nil {
			http.Error(rw, err.Error(), http.StatusConflict)
			return
		}
		if current.Sequence < req.Checkpoint.Sequence {
			payload, _ := base64.RawStdEncoding.DecodeString(req.Payload)
			cpSig, _ := base64.RawStdEncoding.DecodeString(req.CheckpointSignature)
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO kordex_replay_test_witness_events (
					customer_id, namespace, sequence, digest, previous_digest,
					operation_id, operation_sha256, payload, checkpoint_signature
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			`, req.Checkpoint.CustomerID, req.Checkpoint.Namespace, req.Checkpoint.Sequence,
				req.Checkpoint.Digest, req.Checkpoint.PreviousDigest, req.Checkpoint.OperationID,
				req.Checkpoint.OperationSHA256, payload, cpSig); err != nil {
				http.Error(rw, err.Error(), http.StatusServiceUnavailable)
				return
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO kordex_replay_test_witness_heads (
					customer_id, namespace, sequence, digest, previous_digest, operation_id, operation_sha256
				) VALUES ($1,$2,$3,$4,$5,$6,$7)
				ON CONFLICT (customer_id, namespace) DO UPDATE SET
					sequence = EXCLUDED.sequence,
					digest = EXCLUDED.digest,
					previous_digest = EXCLUDED.previous_digest,
					operation_id = EXCLUDED.operation_id,
					operation_sha256 = EXCLUDED.operation_sha256
			`, req.Checkpoint.CustomerID, req.Checkpoint.Namespace, req.Checkpoint.Sequence,
				req.Checkpoint.Digest, req.Checkpoint.PreviousDigest, req.Checkpoint.OperationID,
				req.Checkpoint.OperationSHA256); err != nil {
				http.Error(rw, err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		if err := tx.Commit(r.Context()); err != nil {
			http.Error(rw, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if w.failNext.Swap(false) {
			http.Error(rw, "simulated lost witness acknowledgement after commit", http.StatusServiceUnavailable)
			return
		}
		receipt := WitnessReceipt{
			ProtocolVersion:         RecoveryWitnessProtocol,
			WitnessID:               w.witnessID,
			AuthorityID:             w.authorityID,
			AuthorityKeyFingerprint: w.authorityFP,
			CustomerID:              req.Checkpoint.CustomerID,
			Namespace:               req.Checkpoint.Namespace,
			Sequence:                req.Checkpoint.Sequence,
			Digest:                  req.Checkpoint.Digest,
			PreviousDigest:          req.Checkpoint.PreviousDigest,
			OperationID:             req.Checkpoint.OperationID,
			OperationSHA256:         req.Checkpoint.OperationSHA256,
			RequestID:               req.Checkpoint.RequestID,
			IssuedAt:                time.Now().UTC().Format(time.RFC3339Nano),
		}
		raw, err := w.signReceipt(receipt)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusInternalServerError)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write(raw)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	return srv
}

func postgresClusterID(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var id string
	if err := pool.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&id); err != nil {
		return "", fmt.Errorf("read postgres system_identifier: %w", err)
	}
	return id, nil
}
