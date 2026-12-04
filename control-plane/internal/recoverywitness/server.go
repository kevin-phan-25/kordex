package recoverywitness

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kordex.local/control-plane/internal/truststate"
)

const maxRequestBytes = 64 << 10

var identityPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Config binds this process to one root-authorized witness identity and one
// recovery authority. The operator of this service must control its signing
// key, database backups, and failure domain independently of both authority
// databases; PostgreSQL durability alone is not rollback resistance.
type Config struct {
	WitnessID       string
	CustomerID      string
	AuthorityID     string
	AuthorityKey    ed25519.PublicKey
	WitnessKey      ed25519.PrivateKey
	AllowedNames    []string
	AllowedSubjects []string
}

type Server struct {
	pool         *pgxpool.Pool
	cfg          Config
	authorityFP  string
	witnessFP    string
	allowedNames map[string]struct{}
	subjects     map[string]struct{}
	now          func() time.Time
}

// New validates the configured identities and applies the witness-owned
// PostgreSQL schema. Its tables intentionally live outside trust-state's
// authority and recovery schemas.
func New(ctx context.Context, pool *pgxpool.Pool, cfg Config) (*Server, error) {
	if pool == nil || !identityPattern.MatchString(cfg.WitnessID) || !identityPattern.MatchString(cfg.CustomerID) ||
		!identityPattern.MatchString(cfg.AuthorityID) || len(cfg.AuthorityKey) != ed25519.PublicKeySize ||
		len(cfg.WitnessKey) != ed25519.PrivateKeySize || len(cfg.AllowedNames) == 0 || len(cfg.AllowedSubjects) == 0 {
		return nil, errors.New("recovery witness requires valid identity keys, namespace allowlist, client subjects, and PostgreSQL")
	}
	if subtle.ConstantTimeCompare(cfg.WitnessKey.Public().(ed25519.PublicKey), cfg.AuthorityKey) == 1 {
		return nil, errors.New("witness receipt key must be distinct from the recovery authority key")
	}
	authorityFP, err := truststate.SPKIFingerprint(cfg.AuthorityKey)
	if err != nil {
		return nil, err
	}
	witnessFP, err := truststate.SPKIFingerprint(cfg.WitnessKey.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	names := make(map[string]struct{}, len(cfg.AllowedNames))
	for _, name := range cfg.AllowedNames {
		name = strings.TrimSpace(name)
		if !identityPattern.MatchString(name) {
			return nil, errors.New("recovery witness namespace allowlist contains an invalid identity")
		}
		names[name] = struct{}{}
	}
	subjects := make(map[string]struct{}, len(cfg.AllowedSubjects))
	for _, subject := range cfg.AllowedSubjects {
		subject = strings.TrimSpace(subject)
		if subject == "" || len(subject) > 512 {
			return nil, errors.New("recovery witness client subject allowlist contains an invalid subject")
		}
		subjects[subject] = struct{}{}
	}
	s := &Server{pool: pool, cfg: cfg, authorityFP: authorityFP, witnessFP: witnessFP,
		allowedNames: names, subjects: subjects, now: func() time.Time { return time.Now().UTC() }}
	if err := s.migrate(ctx); err != nil {
		return nil, fmt.Errorf("initialize recovery witness store: %w", err)
	}
	return s, nil
}

func (s *Server) WitnessID() string { return s.cfg.WitnessID }

func (s *Server) Ready(ctx context.Context) error { return s.pool.Ping(ctx) }

// Handler exposes only the signed checkpoint protocol. TLS and client
// certificate chain verification are mandatory in the executable wrapper.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/checkpoints/read", s.readHead)
	mux.HandleFunc("POST /v1/checkpoints/advance", s.advance)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if !s.authorizedPeer(r) {
			writeError(w, http.StatusForbidden, "client_certificate_not_authorized")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) authorizedPeer(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	cert := r.TLS.PeerCertificates[0]
	if cert == nil || len(cert.Subject.CommonName) == 0 {
		return false
	}
	if _, ok := s.subjects[cert.Subject.CommonName]; ok {
		return true
	}
	if _, ok := s.subjects["CN="+cert.Subject.CommonName]; ok {
		return true
	}
	for _, uri := range cert.URIs {
		if _, ok := s.subjects[uri.String()]; ok {
			return true
		}
	}
	return false
}

func (s *Server) readHead(w http.ResponseWriter, r *http.Request) {
	var request truststate.WitnessReadRequest
	if err := decodeCanonical(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if request.WitnessID != s.cfg.WitnessID || request.CustomerID != s.cfg.CustomerID || request.AuthorityID != s.cfg.AuthorityID ||
		request.AuthorityKeyFingerprint != s.authorityFP {
		writeError(w, http.StatusForbidden, "identity_binding_mismatch")
		return
	}
	if _, ok := s.allowedNames[request.Namespace]; !ok {
		writeError(w, http.StatusForbidden, "namespace_not_authorized")
		return
	}
	if err := truststate.VerifyWitnessAuthorityRequest(request, s.cfg.AuthorityKey, s.now()); err != nil {
		writeError(w, http.StatusUnauthorized, "request_signature_invalid")
		return
	}
	receipt, err := s.read(r.Context(), request)
	if err != nil {
		if errors.Is(err, errRequestReplay) {
			writeError(w, http.StatusConflict, "request_replayed")
		} else {
			writeError(w, http.StatusServiceUnavailable, "witness_unavailable")
		}
		return
	}
	writeCanonical(w, receipt)
}

func (s *Server) advance(w http.ResponseWriter, r *http.Request) {
	var request truststate.WitnessAdvanceRequest
	if err := decodeCanonical(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	cp := request.Checkpoint
	if cp.WitnessID != s.cfg.WitnessID || cp.CustomerID != s.cfg.CustomerID || cp.AuthorityID != s.cfg.AuthorityID ||
		cp.AuthorityKeyFingerprint != s.authorityFP {
		writeError(w, http.StatusForbidden, "identity_binding_mismatch")
		return
	}
	if _, ok := s.allowedNames[cp.Namespace]; !ok {
		writeError(w, http.StatusForbidden, "namespace_not_authorized")
		return
	}
	if err := truststate.VerifyWitnessAdvanceRequest(request, s.cfg.AuthorityKey, s.now()); err != nil {
		writeError(w, http.StatusUnauthorized, "request_signature_invalid")
		return
	}
	receipt, err := s.advanceCheckpoint(r.Context(), request)
	if err != nil {
		switch {
		case errors.Is(err, errRequestReplay):
			writeError(w, http.StatusConflict, "request_replayed")
		case errors.Is(err, errCheckpointConflict):
			writeError(w, http.StatusConflict, "checkpoint_conflict")
		default:
			writeError(w, http.StatusServiceUnavailable, "witness_unavailable")
		}
		return
	}
	writeCanonical(w, receipt)
}

func (s *Server) read(ctx context.Context, request truststate.WitnessReadRequest) (truststate.WitnessReceipt, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return truststate.WitnessReceipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockNamespace(ctx, tx, request.CustomerID, request.Namespace); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	head, err := s.readOrCreateHead(ctx, tx, request.CustomerID, request.Namespace)
	if err != nil {
		return truststate.WitnessReceipt{}, err
	}
	if err := s.verifyHistory(ctx, tx, head); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	if err := s.recordRequest(ctx, tx, request.RequestID, "read", request.CustomerID, request.Namespace, head.Digest); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	return s.signReceipt(head, request.RequestID), nil
}

func (s *Server) advanceCheckpoint(ctx context.Context, request truststate.WitnessAdvanceRequest) (truststate.WitnessReceipt, error) {
	cp := request.Checkpoint
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return truststate.WitnessReceipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockNamespace(ctx, tx, cp.CustomerID, cp.Namespace); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	head, err := s.readOrCreateHead(ctx, tx, cp.CustomerID, cp.Namespace)
	if err != nil {
		return truststate.WitnessReceipt{}, err
	}
	if err := s.verifyHistory(ctx, tx, head); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	requested := truststate.WitnessCheckpoint{WitnessID: cp.WitnessID, AuthorityID: cp.AuthorityID,
		AuthorityKeyFingerprint: cp.AuthorityKeyFingerprint, CustomerID: cp.CustomerID, Namespace: cp.Namespace,
		Sequence: cp.Sequence, Digest: cp.Digest, PreviousDigest: cp.PreviousDigest,
		OperationID: cp.OperationID, OperationSHA256: cp.OperationSHA256}
	if err := truststate.VerifyWitnessAdvance(head, requested); err != nil {
		return truststate.WitnessReceipt{}, fmt.Errorf("%w: %v", errCheckpointConflict, err)
	}
	payload, err := base64.RawStdEncoding.DecodeString(request.Payload)
	if err != nil {
		return truststate.WitnessReceipt{}, errors.New("checkpoint payload encoding is invalid")
	}
	signature, err := base64.RawStdEncoding.DecodeString(request.CheckpointSignature)
	if err != nil {
		return truststate.WitnessReceipt{}, errors.New("checkpoint signature encoding is invalid")
	}
	if head.Sequence == cp.Sequence {
		var oldPayload, oldSignature []byte
		if err := tx.QueryRow(ctx, `SELECT payload,signature FROM kordex_recovery_witness_events
WHERE customer_id=$1 AND namespace=$2 AND sequence=$3`, cp.CustomerID, cp.Namespace, cp.Sequence).Scan(&oldPayload, &oldSignature); err != nil ||
			!equalBytes(oldPayload, payload) || !equalBytes(oldSignature, signature) {
			return truststate.WitnessReceipt{}, fmt.Errorf("%w: idempotent checkpoint differs from committed event", errCheckpointConflict)
		}
	} else {
		if _, err := tx.Exec(ctx, `INSERT INTO kordex_recovery_witness_events
(customer_id,namespace,sequence,digest,previous_digest,operation_id,operation_sha256,payload,signature)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, cp.CustomerID, cp.Namespace, cp.Sequence, cp.Digest,
			cp.PreviousDigest, cp.OperationID, cp.OperationSHA256, payload, signature); err != nil {
			return truststate.WitnessReceipt{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE kordex_recovery_witness_heads SET sequence=$3,digest=$4,previous_digest=$5,operation_id=$6,operation_sha256=$7
WHERE customer_id=$1 AND namespace=$2`, cp.CustomerID, cp.Namespace, cp.Sequence, cp.Digest,
			cp.PreviousDigest, cp.OperationID, cp.OperationSHA256); err != nil {
			return truststate.WitnessReceipt{}, err
		}
		head = truststate.WitnessReceipt{WitnessID: s.cfg.WitnessID, AuthorityID: s.cfg.AuthorityID,
			AuthorityKeyFingerprint: s.authorityFP, CustomerID: cp.CustomerID, Namespace: cp.Namespace,
			Sequence: cp.Sequence, Digest: cp.Digest, PreviousDigest: cp.PreviousDigest,
			OperationID: cp.OperationID, OperationSHA256: cp.OperationSHA256}
	}
	if err := s.recordRequest(ctx, tx, cp.RequestID, "advance", cp.CustomerID, cp.Namespace, cp.Digest); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	return s.signReceipt(head, cp.RequestID), nil
}

func (s *Server) readOrCreateHead(ctx context.Context, tx pgx.Tx, customerID, namespace string) (truststate.WitnessReceipt, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO kordex_recovery_witness_heads
(witness_id,authority_id,authority_key_fingerprint,customer_id,namespace,sequence,digest)
VALUES($1,$2,$3,$4,$5,-1,$6) ON CONFLICT(customer_id,namespace) DO NOTHING`,
		s.cfg.WitnessID, s.cfg.AuthorityID, s.authorityFP, customerID, namespace, truststate.EmptyDigest); err != nil {
		return truststate.WitnessReceipt{}, err
	}
	var head truststate.WitnessReceipt
	err := tx.QueryRow(ctx, `SELECT witness_id,authority_id,authority_key_fingerprint,customer_id,namespace,sequence,digest,previous_digest,operation_id,operation_sha256
FROM kordex_recovery_witness_heads WHERE customer_id=$1 AND namespace=$2 FOR UPDATE`, customerID, namespace).Scan(
		&head.WitnessID, &head.AuthorityID, &head.AuthorityKeyFingerprint, &head.CustomerID, &head.Namespace,
		&head.Sequence, &head.Digest, &head.PreviousDigest, &head.OperationID, &head.OperationSHA256)
	if err != nil {
		return truststate.WitnessReceipt{}, err
	}
	if head.WitnessID != s.cfg.WitnessID || head.AuthorityID != s.cfg.AuthorityID || head.AuthorityKeyFingerprint != s.authorityFP {
		return truststate.WitnessReceipt{}, errors.New("persisted recovery witness identity differs from configured binding")
	}
	return head, nil
}

func (s *Server) verifyHistory(ctx context.Context, tx pgx.Tx, head truststate.WitnessReceipt) error {
	if head.Sequence < -1 || (head.Sequence == -1 && head.Digest != truststate.EmptyDigest) ||
		(head.Sequence >= 0 && len(head.Digest) != 64) {
		return errors.New("persisted recovery witness head is malformed")
	}
	rows, err := tx.Query(ctx, `SELECT sequence,digest,previous_digest,operation_id,operation_sha256,payload,signature
FROM kordex_recovery_witness_events WHERE customer_id=$1 AND namespace=$2 ORDER BY sequence`, head.CustomerID, head.Namespace)
	if err != nil {
		return err
	}
	defer rows.Close()
	expected, previous := int64(0), truststate.EmptyDigest
	for rows.Next() {
		var seq int64
		var digest, previousDigest, operationID, operationSHA string
		var payload, signature []byte
		if err := rows.Scan(&seq, &digest, &previousDigest, &operationID, &operationSHA, &payload, &signature); err != nil {
			return err
		}
		parsed, err := truststate.ParseStrictJSON(payload)
		if err != nil {
			return fmt.Errorf("witness history event %d has invalid JSON: %w", expected, err)
		}
		canonical, err := truststate.CanonicalJSON(parsed)
		if err != nil || !equalBytes(canonical, payload) {
			return fmt.Errorf("witness history event %d is not canonical", expected)
		}
		var event truststate.RecoveryEvent
		if err := json.Unmarshal(payload, &event); err != nil {
			return fmt.Errorf("witness history event %d is malformed", expected)
		}
		if seq != expected || event.Sequence != seq || event.AuthorityID != s.cfg.AuthorityID ||
			event.AuthorityKeyFingerprint != s.authorityFP || event.CustomerID != head.CustomerID ||
			event.Namespace != head.Namespace || event.PreviousDigest != previous || previousDigest != previous ||
			truststate.SHA256Hex(payload) != digest || event.OperationID != operationID ||
			event.OperationSHA256 != operationSHA || !ed25519.Verify(s.cfg.AuthorityKey, payload, signature) {
			return fmt.Errorf("witness history chain is invalid at sequence %d", expected)
		}
		expected++
		previous = digest
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if expected != head.Sequence+1 || previous != head.Digest {
		return errors.New("persisted witness head differs from its signed append-only history")
	}
	if head.Sequence >= 0 {
		var digest, previousDigest, operationID, operationSHA string
		if err := tx.QueryRow(ctx, `SELECT digest,previous_digest,operation_id,operation_sha256 FROM kordex_recovery_witness_events
WHERE customer_id=$1 AND namespace=$2 AND sequence=$3`, head.CustomerID, head.Namespace, head.Sequence).Scan(
			&digest, &previousDigest, &operationID, &operationSHA); err != nil {
			return err
		}
		if digest != head.Digest || previousDigest != head.PreviousDigest || operationID != head.OperationID || operationSHA != head.OperationSHA256 {
			return errors.New("persisted witness head fields differ from latest append-only event")
		}
	}
	return nil
}

func (s *Server) recordRequest(ctx context.Context, tx pgx.Tx, requestID, action, customerID, namespace, digest string) error {
	_, err := tx.Exec(ctx, `INSERT INTO kordex_recovery_witness_requests(request_id,action,customer_id,namespace,digest,occurred_at)
VALUES($1,$2,$3,$4,$5,$6)`, requestID, action, customerID, namespace, digest, s.now())
	if err != nil {
		if isUniqueViolation(err) {
			return errRequestReplay
		}
		return err
	}
	return nil
}

func (s *Server) signReceipt(head truststate.WitnessReceipt, requestID string) truststate.WitnessReceipt {
	head.ProtocolVersion = truststate.RecoveryWitnessProtocol
	head.RequestID = requestID
	head.IssuedAt = s.now().UTC().Format(time.RFC3339Nano)
	head.Signature = ""
	canonical, _ := truststate.CanonicalJSON(head)
	head.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(s.cfg.WitnessKey, canonical))
	return head
}

func (s *Server) migrate(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('kordex:recovery-witness:schema:v1', 0))`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS kordex_recovery_witness_schema_migrations (
 version INTEGER PRIMARY KEY,
 checksum TEXT NOT NULL CHECK (checksum ~ '^[a-f0-9]{64}$'),
 applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`); err != nil {
		return fmt.Errorf("bootstrap recovery witness migration table: %w", err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		var existing string
		err := tx.QueryRow(ctx, `SELECT checksum FROM kordex_recovery_witness_schema_migrations WHERE version=$1`, migration.version).Scan(&existing)
		if err == nil {
			if existing != migration.checksum {
				return fmt.Errorf("recovery witness migration %d checksum mismatch: database=%s binary=%s", migration.version, existing, migration.checksum)
			}
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read recovery witness migration %d: %w", migration.version, err)
		}
		if _, err := tx.Exec(ctx, migration.sql); err != nil {
			return fmt.Errorf("apply recovery witness migration %d: %w", migration.version, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kordex_recovery_witness_schema_migrations(version,checksum) VALUES($1,$2)`, migration.version, migration.checksum); err != nil {
			return fmt.Errorf("record recovery witness migration %d: %w", migration.version, err)
		}
	}
	applied := make(map[int]string, len(migrations))
	rows, err := tx.Query(ctx, `SELECT version,checksum FROM kordex_recovery_witness_schema_migrations ORDER BY version`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var version int
		var checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			return err
		}
		applied[version] = checksum
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if err := verifyMigrationLedger(migrations, applied); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return nil
}

var (
	errRequestReplay      = errors.New("witness challenge was already consumed")
	errCheckpointConflict = errors.New("witness checkpoint conflicts with durable head")
)

func decodeCanonical(r *http.Request, target any) error {
	if r.Header.Get("Content-Type") != "application/json" {
		return errors.New("content type must be application/json")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxRequestBytes {
		return errors.New("request body exceeds limits or is unreadable")
	}
	value, err := truststate.ParseStrictJSON(raw)
	if err != nil {
		return err
	}
	canonical, err := truststate.CanonicalJSON(value)
	if err != nil || !equalBytes(canonical, raw) {
		return errors.New("request JSON is not canonical")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	return nil
}

func writeCanonical(w http.ResponseWriter, value any) {
	data, err := truststate.CanonicalJSON(value)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "response_encoding_failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, code, status)
}

func lockNamespace(ctx context.Context, tx pgx.Tx, customerID, namespace string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 531771))`, customerID, namespace)
	return err
}

func equalBytes(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

func isUniqueViolation(err error) bool {
	var pgErr interface{ SQLState() string }
	return errors.As(err, &pgErr) && pgErr.SQLState() == "23505"
}
