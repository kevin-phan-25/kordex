package truststate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	trustmigrations "kordex.local/control-plane/migrations/truststate"
)

const (
	ProtocolVersion          = "kordex-m3-trust-state-v2"
	OperationProtocolVersion = "kordex-m3-trust-state-operation-v1"
	EmptyDigest              = "0000000000000000000000000000000000000000000000000000000000000000"
)

// RecoveryFloor defines an external monotonic recovery boundary checked after startup
// and backup restoration. If the database head is behind this floor, the service fails closed.
type RecoveryFloor struct {
	CustomerID                  string `json:"customerId"`
	Namespace                   string `json:"namespace"`
	MinSequence                 int64  `json:"minSequence"`
	ExpectedConfigurationSHA256 string `json:"expectedConfigurationSha256,omitempty"`
	ExpectedRootFingerprint     string `json:"expectedRootFingerprint,omitempty"`
}

// HeadRecord represents the durable committed head for one (customerId, namespace).
type HeadRecord struct {
	CustomerID          string
	Namespace           string
	Sequence            int64
	ConfigurationSHA256 string
	RootFingerprint     string
	RootSignatureSHA256 string
}

// Receipt is the protocol v2 signed response returned for read-state and compare-and-swap.
type Receipt struct {
	SchemaVersion          int    `json:"schemaVersion"`
	ProtocolVersion        string `json:"protocolVersion"`
	Action                 string `json:"action"`
	BackendIdentity        string `json:"backendIdentity"`
	CustomerID             string `json:"customerId"`
	Namespace              string `json:"namespace"`
	TransitionID           string `json:"transitionId"`
	RequestID              string `json:"requestId"`
	Sequence               int64  `json:"sequence"`
	ConfigurationSHA256    string `json:"configurationSha256"`
	Durable                bool   `json:"durable"`
	Status                 string `json:"status"`
	ObservedAt             string `json:"observedAt"`
	RecordedAt             string `json:"recordedAt"`
	AuditID                string `json:"auditId"`
	AttestationFingerprint string `json:"attestationFingerprint"`
	RootFingerprint        string `json:"rootFingerprint"`
	RootSignatureSHA256    string `json:"rootSignatureSha256"`
	Signature              string `json:"signature"`
}

// CASCommand carries validated parameters for an atomic compare-and-swap transaction.
type CASCommand struct {
	CustomerID                  string
	Namespace                   string
	TransitionID                string
	RequestID                   string
	ExpectedSequence            int64
	ExpectedConfigurationSHA256 string
	NewSequence                 int64
	NewConfigurationSHA256      string
	CanonicalConfigJSON         string
	RootFingerprint             string
	RootSignatureSHA256         string
	RootSignatureHex            string
	ClientSubject               string
}

// OperationReceipt is a fresh, signed response binding a transport challenge to
// the durable outcome of a stable CAS operation identity.
type OperationReceipt struct {
	SchemaVersion             int    `json:"schemaVersion"`
	ProtocolVersion           string `json:"protocolVersion"`
	Action                    string `json:"action"`
	BackendIdentity           string `json:"backendIdentity"`
	CustomerID                string `json:"customerId"`
	Namespace                 string `json:"namespace"`
	OperationID               string `json:"operationId"`
	OperationSHA256           string `json:"operationSha256"`
	Outcome                   string `json:"outcome"`
	TargetSequence            int64  `json:"targetSequence"`
	TargetConfigurationSHA256 string `json:"targetConfigurationSha256"`
	TargetRootFingerprint     string `json:"targetRootFingerprint"`
	TargetRootSignatureSHA256 string `json:"targetRootSignatureSha256"`
	ResultSequence            int64  `json:"resultSequence"`
	ResultConfigurationSHA256 string `json:"resultConfigurationSha256"`
	ResultRootFingerprint     string `json:"resultRootFingerprint"`
	ResultRootSignatureSHA256 string `json:"resultRootSignatureSha256"`
	OriginalRequestID         string `json:"originalRequestId"`
	RequestID                 string `json:"requestId"`
	ObservedAt                string `json:"observedAt"`
	RecordedAt                string `json:"recordedAt"`
	AuditID                   string `json:"auditId"`
	AttestationFingerprint    string `json:"attestationFingerprint"`
	Durable                   bool   `json:"durable"`
	Signature                 string `json:"signature"`
}

var (
	ErrOperationUnknown  = errors.New("trust-state operation outcome is unknown")
	ErrOperationMismatch = errors.New("trust-state operation identity conflicts with another payload")
	ErrRequestReplay     = errors.New("trust-state operation resolution challenge was already used")
)

// Store implements durable PostgreSQL storage for monotonic trust generations.
type Store struct {
	pool                   *pgxpool.Pool
	recovery               *RecoveryAuthority
	backendIdentity        string
	attestorKey            ed25519.PrivateKey
	attestationFingerprint string
	floors                 map[string]RecoveryFloor
	now                    func() time.Time
}

// SetRecoveryAuthority installs the required independently persisted recovery
// authority. Serving code refuses operation when this is absent.
func (s *Store) SetRecoveryAuthority(authority *RecoveryAuthority) error {
	if authority == nil {
		return errors.New("independent recovery authority is required")
	}
	if err := authority.requireWitness(); err != nil {
		return err
	}
	if authority.fingerprint == s.attestationFingerprint {
		return errors.New("recovery authority signing key must be distinct from backend attestor")
	}
	s.recovery = authority
	return nil
}

// NewStore constructs a PostgreSQL-backed trust-state store.
func NewStore(pool *pgxpool.Pool, backendIdentity string, attestorKey ed25519.PrivateKey, attestationFingerprint string) (*Store, error) {
	if pool == nil {
		return nil, errors.New("postgres pool is required")
	}
	if strings.TrimSpace(backendIdentity) == "" {
		return nil, errors.New("backend identity is required")
	}
	if len(attestorKey) != ed25519.PrivateKeySize {
		return nil, errors.New("valid Ed25519 attestor private key is required")
	}
	pub := attestorKey.Public().(ed25519.PublicKey)
	derivedFP, err := SPKIFingerprint(pub)
	if err != nil {
		return nil, err
	}
	if attestationFingerprint != "" && derivedFP != attestationFingerprint {
		return nil, errors.New("attestor key does not match expected fingerprint")
	}
	return &Store{
		pool:                   pool,
		backendIdentity:        backendIdentity,
		attestorKey:            attestorKey,
		attestationFingerprint: derivedFP,
		floors:                 make(map[string]RecoveryFloor),
		now:                    func() time.Time { return time.Now().UTC() },
	}, nil
}

// SetRecoveryFloors configures external recovery floors enforced on every read and CAS
// transaction in addition to startup and /readyz checks.
func (s *Store) SetRecoveryFloors(floors []RecoveryFloor) error {
	next := make(map[string]RecoveryFloor, len(floors))
	for _, f := range floors {
		if f.MinSequence < 0 {
			return fmt.Errorf("invalid recovery floor minSequence %d for %s/%s", f.MinSequence, f.CustomerID, f.Namespace)
		}
		key := f.CustomerID + "\x00" + f.Namespace
		next[key] = f
	}
	s.floors = next
	return nil
}

func (s *Store) checkHeadAgainstFloor(head HeadRecord) error {
	floor, ok := s.floors[head.CustomerID+"\x00"+head.Namespace]
	if !ok {
		return nil
	}
	if head.Sequence < floor.MinSequence {
		return fmt.Errorf("database rollback detected for %s/%s: observed sequence %d is below recovery floor %d",
			floor.CustomerID, floor.Namespace, head.Sequence, floor.MinSequence)
	}
	if head.Sequence == floor.MinSequence && floor.MinSequence > 0 {
		if floor.ExpectedConfigurationSHA256 != "" && head.ConfigurationSHA256 != floor.ExpectedConfigurationSHA256 {
			return fmt.Errorf("database digest mismatch at recovery floor sequence %d for %s/%s",
				floor.MinSequence, floor.CustomerID, floor.Namespace)
		}
		if floor.ExpectedRootFingerprint != "" && head.RootFingerprint != floor.ExpectedRootFingerprint {
			return fmt.Errorf("database root fingerprint mismatch at recovery floor sequence %d for %s/%s",
				floor.MinSequence, floor.CustomerID, floor.Namespace)
		}
	}
	return nil
}

// AttestationFingerprint returns the SPKI SHA-256 hex fingerprint of the active attestor key.
func (s *Store) AttestationFingerprint() string {
	return s.attestationFingerprint
}

// Ping verifies live PostgreSQL reachability.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	if err := s.pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		return err
	}
	if s.recovery == nil {
		return errors.New("independent recovery authority is not configured")
	}
	return s.recovery.pool.QueryRow(ctx, "SELECT 1").Scan(&one)
}

// ApplyMigrations applies all embedded SQL migrations in numeric order inside transactions.
func (s *Store) ApplyMigrations(ctx context.Context) error {
	entries, err := fs.ReadDir(trustmigrations.Files, ".")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}
	type migration struct {
		version int
		name    string
	}
	var ordered []migration
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		if !ok {
			return fmt.Errorf("invalid migration filename: %s", entry.Name())
		}
		ver, err := strconv.Atoi(prefix)
		if err != nil || ver <= 0 {
			return fmt.Errorf("invalid migration version in %s", entry.Name())
		}
		ordered = append(ordered, migration{version: ver, name: entry.Name()})
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].version < ordered[j].version })

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin trust-state migration transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('kordex:truststate:migrations:v1', 0))`); err != nil {
		return fmt.Errorf("lock trust-state migrations: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS trust_state_schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`); err != nil {
		return fmt.Errorf("bootstrap migrations table: %w", err)
	}

	for _, m := range ordered {
		sqlBytes, err := trustmigrations.Files.ReadFile(m.name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", m.name, err)
		}
		var exists bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM trust_state_schema_migrations WHERE version = $1)`, m.version,
		).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			return fmt.Errorf("apply migration %s: %w", m.name, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO trust_state_schema_migrations (version) VALUES ($1)`, m.version,
		); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit trust-state migrations: %w", err)
	}
	return nil
}

// VerifyRecoveryFloors fails closed if any configured recovery floor exceeds the durable DB head,
// detecting stale PostgreSQL backup restorations before the service serves signed receipts.
func (s *Store) VerifyRecoveryFloors(ctx context.Context, floors []RecoveryFloor) error {
	for _, floor := range floors {
		if floor.MinSequence < 0 {
			return fmt.Errorf("invalid recovery floor minSequence %d for %s/%s", floor.MinSequence, floor.CustomerID, floor.Namespace)
		}
		head, err := s.queryHead(ctx, s.pool, floor.CustomerID, floor.Namespace)
		if err != nil {
			return fmt.Errorf("check recovery floor for %s/%s: %w", floor.CustomerID, floor.Namespace, err)
		}
		if head.Sequence < floor.MinSequence {
			return fmt.Errorf("database rollback detected for %s/%s: observed sequence %d is below recovery floor %d",
				floor.CustomerID, floor.Namespace, head.Sequence, floor.MinSequence)
		}
		if head.Sequence == floor.MinSequence && floor.MinSequence > 0 {
			if floor.ExpectedConfigurationSHA256 != "" && head.ConfigurationSHA256 != floor.ExpectedConfigurationSHA256 {
				return fmt.Errorf("database digest mismatch at recovery floor sequence %d for %s/%s",
					floor.MinSequence, floor.CustomerID, floor.Namespace)
			}
			if floor.ExpectedRootFingerprint != "" && head.RootFingerprint != floor.ExpectedRootFingerprint {
				return fmt.Errorf("database root fingerprint mismatch at recovery floor sequence %d for %s/%s",
					floor.MinSequence, floor.CustomerID, floor.Namespace)
			}
		}
	}
	return nil
}

// ReadState reads the current durable head, persists a signed audit log entry, and returns
// the signed protocol v2 read-state receipt.
func (s *Store) ReadState(ctx context.Context, customerID, namespace, transitionID, requestID, clientSubject string) (*Receipt, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize reads with CAS so the operational DB and independent authority
	// are reconciled while no writer can advance the local operation sequence.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 0))`,
		customerID, namespace); err != nil {
		return nil, err
	}
	if _, err := s.reconcileRecoveryNamespace(ctx, tx, customerID, namespace); err != nil {
		return nil, err
	}

	observedAt := s.now().UTC().Truncate(time.Microsecond)
	head, err := s.queryHead(ctx, tx, customerID, namespace)
	if err != nil {
		return nil, err
	}
	if err := s.checkHeadAgainstFloor(head); err != nil {
		return nil, err
	}
	recordedAt := s.now().UTC().Truncate(time.Microsecond)
	if recordedAt.Before(observedAt) {
		recordedAt = observedAt
	}

	receipt, err := s.buildSignedReceipt("read-state", "current", customerID, namespace, transitionID, requestID, head, observedAt, recordedAt)
	if err != nil {
		return nil, err
	}
	if err := s.insertAuditRow(ctx, tx, receipt, observedAt, recordedAt, clientSubject); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return receipt, nil
}

// CompareAndSwap atomically advances the durable monotonic generation when expectedSequence,
// expectedConfigurationSha256, and consecutive sequence (current+1) all match. Otherwise it
// leaves durable state unchanged and returns a signed conflict receipt reporting current state.
func (s *Store) CompareAndSwap(ctx context.Context, cmd CASCommand) (*Receipt, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Exclusive transaction-scoped advisory lock linearizes all CAS updates per (customerId, namespace)
	// across concurrent clients and multiple backend replicas.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 0))`,
		cmd.CustomerID, cmd.Namespace); err != nil {
		return nil, err
	}
	recoveryHead, err := s.reconcileRecoveryNamespace(ctx, tx, cmd.CustomerID, cmd.Namespace)
	if err != nil {
		return nil, err
	}

	observedAt := s.now().UTC().Truncate(time.Microsecond)
	current, err := s.queryHead(ctx, tx, cmd.CustomerID, cmd.Namespace)
	if err != nil {
		return nil, err
	}
	if err := s.checkHeadAgainstFloor(current); err != nil {
		return nil, err
	}

	operationSHA256, err := CASOperationSHA256(s.backendIdentity, cmd)
	if err != nil {
		return nil, err
	}
	var priorOperationSHA string
	err = tx.QueryRow(ctx, `
		SELECT operation_sha256 FROM trust_state_operations
		WHERE customer_id = $1 AND namespace = $2 AND operation_id = $3
	`, cmd.CustomerID, cmd.Namespace, cmd.TransitionID).Scan(&priorOperationSHA)
	if err == nil && priorOperationSHA != operationSHA256 {
		return nil, ErrOperationMismatch
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	operationAlreadyRecorded := err == nil
	if operationAlreadyRecorded {
		authorizedOutcome, authErr := s.recovery.EventForOperation(ctx, cmd.CustomerID, cmd.Namespace, cmd.TransitionID)
		if authErr != nil {
			return nil, fmt.Errorf("verify prior operation in recovery authority: %w", authErr)
		}
		if authorizedOutcome.Event.OperationSHA256 != operationSHA256 {
			return nil, ErrOperationMismatch
		}
	}

	var (
		status string
		result HeadRecord
	)
	if operationAlreadyRecorded {
		// A stable operation identity is terminal once an outcome has committed.
		// Never re-evaluate an earlier rejection against a later head, and never
		// present an old commit as a current head. The caller can resolve the
		// immutable historical result through the signed operation endpoint.
		status = "conflict"
		result = current
	} else if current.Sequence == cmd.ExpectedSequence &&
		current.ConfigurationSHA256 == cmd.ExpectedConfigurationSHA256 &&
		cmd.NewSequence == current.Sequence+1 {
		status = "committed"
		result = HeadRecord{
			CustomerID:          cmd.CustomerID,
			Namespace:           cmd.Namespace,
			Sequence:            cmd.NewSequence,
			ConfigurationSHA256: cmd.NewConfigurationSHA256,
			RootFingerprint:     cmd.RootFingerprint,
			RootSignatureSHA256: cmd.RootSignatureSHA256,
		}
		commitTime := s.now().UTC().Truncate(time.Microsecond)
		if commitTime.Before(observedAt) {
			commitTime = observedAt
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO trust_state_heads (
				customer_id, namespace, sequence, configuration_sha256, configuration_canonical_json,
				root_fingerprint, root_signature_sha256, root_signature_hex, transition_id, updated_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (customer_id, namespace) DO UPDATE SET
				sequence = EXCLUDED.sequence,
				configuration_sha256 = EXCLUDED.configuration_sha256,
				configuration_canonical_json = EXCLUDED.configuration_canonical_json,
				root_fingerprint = EXCLUDED.root_fingerprint,
				root_signature_sha256 = EXCLUDED.root_signature_sha256,
				root_signature_hex = EXCLUDED.root_signature_hex,
				transition_id = EXCLUDED.transition_id,
				updated_at = EXCLUDED.updated_at
		`, cmd.CustomerID, cmd.Namespace, cmd.NewSequence, cmd.NewConfigurationSHA256, cmd.CanonicalConfigJSON,
			cmd.RootFingerprint, cmd.RootSignatureSHA256, cmd.RootSignatureHex, cmd.TransitionID, commitTime); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO trust_state_generations (
				customer_id, namespace, sequence, configuration_sha256, configuration_canonical_json,
				root_fingerprint, root_signature_sha256, root_signature_hex, transition_id, committed_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		`, cmd.CustomerID, cmd.Namespace, cmd.NewSequence, cmd.NewConfigurationSHA256, cmd.CanonicalConfigJSON,
			cmd.RootFingerprint, cmd.RootSignatureSHA256, cmd.RootSignatureHex, cmd.TransitionID, commitTime); err != nil {
			return nil, err
		}
	} else {
		status = "conflict"
		result = current
	}
	if !operationAlreadyRecorded {
		outcome := "rejected"
		if status == "committed" {
			outcome = "committed"
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO trust_state_operations (
				customer_id, namespace, operation_id, operation_sha256, outcome,
				target_sequence, target_configuration_sha256, target_root_fingerprint,
				target_root_signature_sha256, result_sequence, result_configuration_sha256,
				result_root_fingerprint, result_root_signature_sha256, original_request_id, decided_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		`, cmd.CustomerID, cmd.Namespace, cmd.TransitionID, operationSHA256, outcome,
			cmd.NewSequence, cmd.NewConfigurationSHA256, cmd.RootFingerprint, cmd.RootSignatureSHA256,
			result.Sequence, result.ConfigurationSHA256, result.RootFingerprint, result.RootSignatureSHA256,
			cmd.RequestID, s.now().UTC().Truncate(time.Microsecond)); err != nil {
			return nil, err
		}
	}

	recordedAt := s.now().UTC().Truncate(time.Microsecond)
	if recordedAt.Before(observedAt) {
		recordedAt = observedAt
	}
	receipt, err := s.buildSignedReceipt("compare-and-swap", status, cmd.CustomerID, cmd.Namespace,
		cmd.TransitionID, cmd.RequestID, result, observedAt, recordedAt)
	if err != nil {
		return nil, err
	}
	if err := s.insertAuditRow(ctx, tx, receipt, observedAt, recordedAt, cmd.ClientSubject); err != nil {
		return nil, err
	}
	var checkpoint RecoveryCheckpoint
	if !operationAlreadyRecorded {
		operationDecidedAt := s.now().UTC().Truncate(time.Microsecond)
		outcome := "rejected"
		if status == "committed" {
			outcome = "committed"
		}
		event := makeRecoveryEvent(s.recovery.authorityID, s.recovery.clusterID, s.recovery.fingerprint, s.recovery.trustVersion,
			recoveryHead.Event.Sequence+1, recoveryHead.Digest, cmd, operationSHA256, outcome, result, operationDecidedAt)
		checkpoint, err = eventCheckpoint(event, s.recovery.privateKey)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE trust_state_operations
			SET recovery_sequence=$4,recovery_event_payload=$5,recovery_event_digest=$6,recovery_event_signature=$7
			WHERE customer_id=$1 AND namespace=$2 AND operation_id=$3
		`, cmd.CustomerID, cmd.Namespace, cmd.TransitionID, event.Sequence, checkpoint.Payload, checkpoint.Digest, checkpoint.Signature); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	// The HTTP success receipt is withheld until the independent authority has
	// durably committed the exact operation. If this call is interrupted, the
	// next request reconciles the locally committed signed pending event.
	if !operationAlreadyRecorded {
		if err := s.recovery.Append(ctx, checkpoint); err != nil {
			return nil, fmt.Errorf("persist recovery authority checkpoint; outcome requires reconciliation: %w", err)
		}
	}
	return receipt, nil
}

// CASOperationSHA256 binds the stable operation identity to the full intended
// transition. The per-request requestId is deliberately excluded: it is a
// freshness challenge, not the durable idempotency identity.
func CASOperationSHA256(backendIdentity string, cmd CASCommand) (string, error) {
	raw, err := CanonicalJSON(map[string]any{
		"backendIdentity":             backendIdentity,
		"customerId":                  cmd.CustomerID,
		"expectedConfigurationSha256": cmd.ExpectedConfigurationSHA256,
		"expectedSequence":            cmd.ExpectedSequence,
		"namespace":                   cmd.Namespace,
		"newConfigurationSha256":      cmd.NewConfigurationSHA256,
		"newSequence":                 cmd.NewSequence,
		"operationId":                 cmd.TransitionID,
		"rootFingerprint":             cmd.RootFingerprint,
		"rootSignatureSha256":         cmd.RootSignatureSHA256,
	})
	if err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

// ResolveOperation returns an authenticated historical result for one stable
// CAS operation. The requestId is fresh for each resolution and is not the
// operation identity. Unknown and payload-conflicting identities fail closed.
func (s *Store) ResolveOperation(ctx context.Context, customerID, namespace, operationID,
	operationSHA256, requestID, clientSubject string) (*OperationReceipt, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 0))`, customerID, namespace); err != nil {
		return nil, err
	}
	if _, err := s.reconcileRecoveryNamespace(ctx, tx, customerID, namespace); err != nil {
		return nil, err
	}

	var (
		outcome, storedOperationSHA, originalRequestID string
		row                                            OperationReceipt
		decidedAt                                      time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT operation_sha256, outcome, target_sequence, target_configuration_sha256,
		       target_root_fingerprint, target_root_signature_sha256,
		       result_sequence, result_configuration_sha256, result_root_fingerprint,
		       result_root_signature_sha256, original_request_id, decided_at
		FROM trust_state_operations
		WHERE customer_id = $1 AND namespace = $2 AND operation_id = $3
	`, customerID, namespace, operationID).Scan(
		&storedOperationSHA, &outcome, &row.TargetSequence, &row.TargetConfigurationSHA256,
		&row.TargetRootFingerprint, &row.TargetRootSignatureSHA256,
		&row.ResultSequence, &row.ResultConfigurationSHA256, &row.ResultRootFingerprint,
		&row.ResultRootSignatureSHA256, &originalRequestID, &decidedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrOperationUnknown
	}
	if err != nil {
		return nil, err
	}
	if storedOperationSHA != operationSHA256 {
		return nil, ErrOperationMismatch
	}
	authorizedOutcome, err := s.recovery.EventForOperation(ctx, customerID, namespace, operationID)
	if err != nil {
		return nil, fmt.Errorf("verify historical operation against recovery authority: %w", err)
	}
	if authorizedOutcome.Event.OperationSHA256 != storedOperationSHA || authorizedOutcome.Event.Outcome != outcome ||
		authorizedOutcome.Event.TargetSequence != row.TargetSequence ||
		authorizedOutcome.Event.TargetConfigurationSHA256 != row.TargetConfigurationSHA256 ||
		authorizedOutcome.Event.TargetRootFingerprint != row.TargetRootFingerprint ||
		authorizedOutcome.Event.TargetRootSignatureSHA256 != row.TargetRootSignatureSHA256 ||
		authorizedOutcome.Event.ResultSequence != row.ResultSequence ||
		authorizedOutcome.Event.ResultConfigurationSHA256 != row.ResultConfigurationSHA256 ||
		authorizedOutcome.Event.ResultRootFingerprint != row.ResultRootFingerprint ||
		authorizedOutcome.Event.ResultRootSignatureSHA256 != row.ResultRootSignatureSHA256 ||
		authorizedOutcome.Event.OriginalRequestID != originalRequestID {
		return nil, errors.New("local operation outcome differs from authenticated recovery authority")
	}

	currentHead, err := s.queryHead(ctx, tx, customerID, namespace)
	if err != nil {
		return nil, err
	}
	if err := s.checkHeadAgainstFloor(currentHead); err != nil {
		return nil, err
	}

	observedAt := s.now().UTC().Truncate(time.Microsecond)
	recordedAt := observedAt
	if decidedAt.After(recordedAt) {
		recordedAt = decidedAt
	}
	auditID, err := newAuditID()
	if err != nil {
		return nil, err
	}
	row.SchemaVersion = 1
	row.ProtocolVersion = OperationProtocolVersion
	row.Action = "resolve-operation"
	row.BackendIdentity = s.backendIdentity
	row.CustomerID = customerID
	row.Namespace = namespace
	row.OperationID = operationID
	row.OperationSHA256 = operationSHA256
	row.Outcome = outcome
	row.OriginalRequestID = originalRequestID
	row.RequestID = requestID
	row.ObservedAt = observedAt.Format("2006-01-02T15:04:05.000000Z")
	row.RecordedAt = recordedAt.Format("2006-01-02T15:04:05.000000Z")
	row.AuditID = auditID
	row.AttestationFingerprint = s.attestationFingerprint
	row.Durable = true

	unsigned := map[string]any{
		"schemaVersion":             row.SchemaVersion,
		"protocolVersion":           row.ProtocolVersion,
		"action":                    row.Action,
		"backendIdentity":           row.BackendIdentity,
		"customerId":                row.CustomerID,
		"namespace":                 row.Namespace,
		"operationId":               row.OperationID,
		"operationSha256":           row.OperationSHA256,
		"outcome":                   row.Outcome,
		"targetSequence":            row.TargetSequence,
		"targetConfigurationSha256": row.TargetConfigurationSHA256,
		"targetRootFingerprint":     row.TargetRootFingerprint,
		"targetRootSignatureSha256": row.TargetRootSignatureSHA256,
		"resultSequence":            row.ResultSequence,
		"resultConfigurationSha256": row.ResultConfigurationSHA256,
		"resultRootFingerprint":     row.ResultRootFingerprint,
		"resultRootSignatureSha256": row.ResultRootSignatureSHA256,
		"originalRequestId":         row.OriginalRequestID,
		"requestId":                 row.RequestID,
		"observedAt":                row.ObservedAt,
		"recordedAt":                row.RecordedAt,
		"auditId":                   row.AuditID,
		"attestationFingerprint":    row.AttestationFingerprint,
		"durable":                   row.Durable,
	}
	canonical, err := CanonicalJSON(unsigned)
	if err != nil {
		return nil, err
	}
	row.Signature = hex.EncodeToString(ed25519.Sign(s.attestorKey, canonical))
	if _, err := tx.Exec(ctx, `
		INSERT INTO trust_state_operation_resolution_audit (
			audit_id, customer_id, namespace, operation_id, operation_sha256, outcome,
			request_id, attestation_fingerprint, observed_at, receipt_signature_hex, client_subject
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
	`, row.AuditID, customerID, namespace, operationID, operationSHA256, outcome,
		requestID, s.attestationFingerprint, observedAt, row.Signature, clientSubject); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" &&
			pgErr.ConstraintName == "trust_state_operation_resolution_challenge_key" {
			return nil, ErrRequestReplay
		}
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &row, nil
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *Store) queryHead(ctx context.Context, q rowQuerier, customerID, namespace string) (HeadRecord, error) {
	head := HeadRecord{
		CustomerID:          customerID,
		Namespace:           namespace,
		Sequence:            0,
		ConfigurationSHA256: EmptyDigest,
		RootFingerprint:     EmptyDigest,
		RootSignatureSHA256: EmptyDigest,
	}
	err := q.QueryRow(ctx, `
		SELECT sequence, configuration_sha256, root_fingerprint, root_signature_sha256
		FROM trust_state_heads
		WHERE customer_id = $1 AND namespace = $2
	`, customerID, namespace).Scan(
		&head.Sequence, &head.ConfigurationSHA256, &head.RootFingerprint, &head.RootSignatureSHA256,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return head, nil
	}
	if err != nil {
		return HeadRecord{}, err
	}
	return head, nil
}

func (s *Store) buildSignedReceipt(action, status, customerID, namespace, transitionID, requestID string,
	head HeadRecord, observedAt, recordedAt time.Time) (*Receipt, error) {
	auditID, err := newAuditID()
	if err != nil {
		return nil, err
	}
	obsStr := observedAt.UTC().Format("2006-01-02T15:04:05.000000Z")
	recStr := recordedAt.UTC().Format("2006-01-02T15:04:05.000000Z")
	unsigned := map[string]any{
		"schemaVersion":          1,
		"protocolVersion":        ProtocolVersion,
		"action":                 action,
		"backendIdentity":        s.backendIdentity,
		"customerId":             customerID,
		"namespace":              namespace,
		"transitionId":           transitionID,
		"requestId":              requestID,
		"sequence":               head.Sequence,
		"configurationSha256":    head.ConfigurationSHA256,
		"durable":                true,
		"status":                 status,
		"observedAt":             obsStr,
		"recordedAt":             recStr,
		"auditId":                auditID,
		"attestationFingerprint": s.attestationFingerprint,
		"rootFingerprint":        head.RootFingerprint,
		"rootSignatureSha256":    head.RootSignatureSHA256,
	}
	canonicalBytes, err := CanonicalJSON(unsigned)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(s.attestorKey, canonicalBytes)
	return &Receipt{
		SchemaVersion:          1,
		ProtocolVersion:        ProtocolVersion,
		Action:                 action,
		BackendIdentity:        s.backendIdentity,
		CustomerID:             customerID,
		Namespace:              namespace,
		TransitionID:           transitionID,
		RequestID:              requestID,
		Sequence:               head.Sequence,
		ConfigurationSHA256:    head.ConfigurationSHA256,
		Durable:                true,
		Status:                 status,
		ObservedAt:             obsStr,
		RecordedAt:             recStr,
		AuditID:                auditID,
		AttestationFingerprint: s.attestationFingerprint,
		RootFingerprint:        head.RootFingerprint,
		RootSignatureSHA256:    head.RootSignatureSHA256,
		Signature:              hex.EncodeToString(sig),
	}, nil
}

func (s *Store) insertAuditRow(ctx context.Context, tx pgx.Tx, r *Receipt, observedAt, recordedAt time.Time, clientSubject string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO trust_state_audit_log (
			audit_id, action, status, backend_identity, customer_id, namespace,
			transition_id, request_id, sequence, configuration_sha256,
			root_fingerprint, root_signature_sha256, attestation_fingerprint,
			observed_at, recorded_at, receipt_signature_hex, client_subject
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
	`, r.AuditID, r.Action, r.Status, r.BackendIdentity, r.CustomerID, r.Namespace,
		r.TransitionID, r.RequestID, r.Sequence, r.ConfigurationSHA256,
		r.RootFingerprint, r.RootSignatureSHA256, r.AttestationFingerprint,
		observedAt, recordedAt, r.Signature, clientSubject)
	return err
}

func newAuditID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "audit-" + hex.EncodeToString(raw[:]), nil
}

// SHA256Hex returns the lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
