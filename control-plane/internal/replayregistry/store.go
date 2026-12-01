package replayregistry

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kordex.local/control-plane/internal/truststate"
	replaymigrations "kordex.local/control-plane/migrations/replayregistry"
)

const (
	ProtocolVersion   = "kordex-m3-replay-registry-v1"
	ConformancePrefix = "kordex-conformance-"
)

// RecoveryFloor defines an external minimum floor checked at startup, /readyz,
// and inside every transaction so restoring PostgreSQL to an older backup fails
// closed instead of permitting replay of previously consumed runs.
type RecoveryFloor struct {
	Namespace        string `json:"namespace"`
	MinSequence      int64  `json:"minSequence"`
	MinRunsCount     int64  `json:"minRunsCount,omitempty"`
	MinAcceptedCount int64  `json:"minAcceptedCount,omitempty"`
}

// ReserveCommand carries validated inputs for POST reserve-run.
type ReserveCommand struct {
	Namespace                string
	RunID                    string
	RunNonce                 string
	CanonicalMatrixSHA256    string
	TrustConfigurationSHA256 string
	CreatedAt                time.Time
	ExpiresAt                time.Time
	ClientSubject            string
}

// ReserveReceipt matches verify-m3-evidence-provenance.py exact 10+1 wire schema.
type ReserveReceipt struct {
	SchemaVersion            int    `json:"schemaVersion"`
	Action                   string `json:"action"`
	RegistryIdentity         string `json:"registryIdentity"`
	RunID                    string `json:"runId"`
	RunNonce                 string `json:"runNonce"`
	CanonicalMatrixSHA256    string `json:"canonicalMatrixSha256"`
	TrustConfigurationSHA256 string `json:"trustConfigurationSha256"`
	Sequence                 int64  `json:"sequence"`
	Status                   string `json:"status"`
	RegisteredAt             string `json:"registeredAt"`
	Signature                string `json:"signature"`
}

// AcceptCommand carries validated inputs for POST accept-run.
type AcceptCommand struct {
	Namespace                string
	Challenge                string
	RunID                    string
	RunNonce                 string
	ManifestSHA256           string
	ReviewSHA256             string
	TrustConfigurationSHA256 string
	CanonicalMatrixSHA256    string
	ReservationSHA256        string
	ClientSubject            string
}

// AcceptReceipt matches verify-m3-evidence-provenance.py exact 14+1 wire schema.
type AcceptReceipt struct {
	SchemaVersion            int    `json:"schemaVersion"`
	Action                   string `json:"action"`
	RegistryIdentity         string `json:"registryIdentity"`
	Challenge                string `json:"challenge"`
	RunID                    string `json:"runId"`
	RunNonce                 string `json:"runNonce"`
	ManifestSHA256           string `json:"manifestSha256"`
	ReviewSHA256             string `json:"reviewSha256"`
	TrustConfigurationSHA256 string `json:"trustConfigurationSha256"`
	CanonicalMatrixSHA256    string `json:"canonicalMatrixSha256"`
	ReservationSHA256        string `json:"reservationSha256"`
	Claim                    string `json:"claim"`
	Sequence                 int64  `json:"sequence"`
	CommittedAt              string `json:"committedAt"`
	Signature                string `json:"signature"`
}

// LookupReceipt reports authenticated durable state for (runId, runNonce) for
// restart and lost-acknowledgment reconciliation.
type LookupReceipt struct {
	SchemaVersion     int    `json:"schemaVersion"`
	Action            string `json:"action"`
	RegistryIdentity  string `json:"registryIdentity"`
	RunID             string `json:"runId"`
	RunNonce          string `json:"runNonce"`
	State             string `json:"state"`
	ReservationID     string `json:"reservationId"`
	ReservationSHA256 string `json:"reservationSha256"`
	OperationID       string `json:"operationId"`
	Sequence          int64  `json:"sequence"`
	ObservedAt        string `json:"observedAt"`
	Signature         string `json:"signature"`
}

// Store implements durable PostgreSQL storage for the portable M3 replay registry.
type Store struct {
	pool             *pgxpool.Pool
	registryIdentity string
	signingKey       ed25519.PrivateKey
	keyFingerprint   string
	floors           map[string]RecoveryFloor
	now              func() time.Time
}

// NewStore validates and initializes a PostgreSQL-backed replay registry store.
func NewStore(pool *pgxpool.Pool, registryIdentity string, signingKey ed25519.PrivateKey, expectedFingerprint string) (*Store, error) {
	if pool == nil {
		return nil, errors.New("postgres pool is required")
	}
	if strings.TrimSpace(registryIdentity) == "" {
		return nil, errors.New("registry identity is required")
	}
	if len(signingKey) != ed25519.PrivateKeySize {
		return nil, errors.New("valid Ed25519 signing private key is required")
	}
	pub := signingKey.Public().(ed25519.PublicKey)
	fp, err := truststate.SPKIFingerprint(pub)
	if err != nil {
		return nil, err
	}
	if expectedFingerprint != "" && fp != expectedFingerprint {
		return nil, errors.New("registry signing key does not match expected fingerprint")
	}
	return &Store{
		pool:             pool,
		registryIdentity: registryIdentity,
		signingKey:       signingKey,
		keyFingerprint:   fp,
		floors:           make(map[string]RecoveryFloor),
		now:              func() time.Time { return time.Now().UTC() },
	}, nil
}

// Fingerprint returns the SPKI SHA-256 hex digest of the registry signing key.
func (s *Store) Fingerprint() string {
	return s.keyFingerprint
}

// Ping verifies live PostgreSQL reachability.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.pool.QueryRow(ctx, `SELECT 1`).Scan(&one)
}

// ApplyMigrations applies all embedded SQL migrations atomically inside a
// transaction guarded by an advisory lock so concurrent replicas serialize safely.
func (s *Store) ApplyMigrations(ctx context.Context) error {
	entries, err := fs.ReadDir(replaymigrations.Files, ".")
	if err != nil {
		return fmt.Errorf("read embedded replay migrations: %w", err)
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
		return fmt.Errorf("begin replay migration transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('kordex:replayregistry:migrations:v1', 0))`); err != nil {
		return fmt.Errorf("lock replay migrations: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS replay_registry_schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`); err != nil {
		return fmt.Errorf("bootstrap replay migrations table: %w", err)
	}
	for _, m := range ordered {
		var exists bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM replay_registry_schema_migrations WHERE version = $1)`, m.version,
		).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sqlBytes, err := replaymigrations.Files.ReadFile(m.name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", m.name, err)
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			return fmt.Errorf("apply migration %s: %w", m.name, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO replay_registry_schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING`, m.version,
		); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SetRecoveryFloors installs external minimum recovery floors validated on startup,
// /readyz, and every transaction. Rejects duplicate or negative floor records.
func (s *Store) SetRecoveryFloors(floors []RecoveryFloor) error {
	next := make(map[string]RecoveryFloor, len(floors))
	for _, f := range floors {
		if strings.TrimSpace(f.Namespace) == "" || f.MinSequence < 0 || f.MinRunsCount < 0 || f.MinAcceptedCount < 0 {
			return fmt.Errorf("invalid replay recovery floor for namespace %q", f.Namespace)
		}
		if _, dup := next[f.Namespace]; dup {
			return fmt.Errorf("duplicate replay recovery floor for namespace %q", f.Namespace)
		}
		next[f.Namespace] = f
	}
	s.floors = next
	return nil
}

// VerifyRecoveryFloors verifies all configured recovery floors against PostgreSQL.
func (s *Store) VerifyRecoveryFloors(ctx context.Context) error {
	for _, f := range s.floors {
		if err := s.checkNamespaceFloor(ctx, s.pool, f); err != nil {
			return err
		}
	}
	return nil
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *Store) checkNamespaceFloor(ctx context.Context, q rowQuerier, floor RecoveryFloor) error {
	var nextSeq int64
	err := q.QueryRow(ctx, `SELECT next_sequence FROM replay_registry_sequences WHERE namespace = $1`, floor.Namespace).Scan(&nextSeq)
	var currentSeq int64
	if errors.Is(err, pgx.ErrNoRows) {
		currentSeq = 0
	} else if err != nil {
		return fmt.Errorf("query sequence for %s: %w", floor.Namespace, err)
	} else {
		currentSeq = nextSeq - 1
	}
	if currentSeq < floor.MinSequence {
		return fmt.Errorf("replay registry rollback detected for namespace %s: observed sequence %d is below recovery floor %d",
			floor.Namespace, currentSeq, floor.MinSequence)
	}
	if floor.MinRunsCount > 0 {
		var runs int64
		if err := q.QueryRow(ctx, `SELECT COUNT(*) FROM replay_registry_runs WHERE namespace = $1`, floor.Namespace).Scan(&runs); err != nil {
			return err
		}
		if runs < floor.MinRunsCount {
			return fmt.Errorf("replay registry rollback detected for namespace %s: observed runs %d is below recovery floor %d",
				floor.Namespace, runs, floor.MinRunsCount)
		}
	}
	if floor.MinAcceptedCount > 0 {
		var accepted int64
		if err := q.QueryRow(ctx, `SELECT COUNT(*) FROM replay_registry_acceptances WHERE namespace = $1`, floor.Namespace).Scan(&accepted); err != nil {
			return err
		}
		if accepted < floor.MinAcceptedCount {
			return fmt.Errorf("replay registry rollback detected for namespace %s: observed acceptances %d is below recovery floor %d",
				floor.Namespace, accepted, floor.MinAcceptedCount)
		}
	}
	return nil
}

// DeterministicReservationID computes the stable reservation identifier bound to
// (registryIdentity, runId, runNonce, sequence).
func DeterministicReservationID(registryIdentity, runID, runNonce string, sequence int64) (string, error) {
	raw, err := truststate.CanonicalJSON(map[string]any{
		"registryIdentity": registryIdentity,
		"runId":            runID,
		"runNonce":         runNonce,
		"sequence":         sequence,
	})
	if err != nil {
		return "", err
	}
	return "res-" + truststate.SHA256Hex(raw)[:24], nil
}

// DeterministicOperationID computes a durable operation identity for one acceptance claim.
func DeterministicOperationID(namespace, runID, runNonce, manifestSHA, reviewSHA, reservationSHA string) (string, error) {
	raw, err := truststate.CanonicalJSON(map[string]any{
		"manifestSha256":    manifestSHA,
		"namespace":         namespace,
		"reservationSha256": reservationSHA,
		"reviewSha256":      reviewSHA,
		"runId":             runID,
		"runNonce":          runNonce,
	})
	if err != nil {
		return "", err
	}
	return "op-" + truststate.SHA256Hex(raw)[:32], nil
}

func (s *Store) lockNamespace(ctx context.Context, tx pgx.Tx, namespace string) error {
	_, err := tx.Exec(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1, 741923))`,
		namespace,
	)
	return err
}

func (s *Store) nextSequence(ctx context.Context, tx pgx.Tx, namespace string) (int64, error) {
	var allocated int64
	err := tx.QueryRow(ctx, `
		INSERT INTO replay_registry_sequences (namespace, next_sequence)
		VALUES ($1, 2)
		ON CONFLICT (namespace) DO UPDATE
			SET next_sequence = replay_registry_sequences.next_sequence + 1
		RETURNING next_sequence - 1
	`, namespace).Scan(&allocated)
	return allocated, err
}

// ReserveRun atomically reserves a globally unique (runId, runNonce) pair in namespace.
// Concurrent duplicate identical requests produce exactly one "newly-reserved" winner and
// idempotent "already-reserved" siblings sharing the exact sequence and registration timestamp.
// Conflicting runId/runNonce pairings leave durable state unchanged and return "conflict".
func (s *Store) ReserveRun(ctx context.Context, cmd ReserveCommand) (*ReserveReceipt, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := s.lockNamespace(ctx, tx, cmd.Namespace); err != nil {
		return nil, err
	}
	if floor, ok := s.floors[cmd.Namespace]; ok {
		if err := s.checkNamespaceFloor(ctx, tx, floor); err != nil {
			return nil, err
		}
	}

	// Check existing rows matching EITHER run_id OR run_nonce in this namespace.
	type existingRun struct {
		runID       string
		runNonce    string
		matrixSHA   string
		trustSHA    string
		sequence    int64
		registered  time.Time
	}
	rows, err := tx.Query(ctx, `
		SELECT run_id, run_nonce, canonical_matrix_sha256, trust_configuration_sha256,
		       reservation_sequence, registered_at
		FROM replay_registry_runs
		WHERE namespace = $1 AND (run_id = $2 OR run_nonce = $3)
		ORDER BY reservation_sequence ASC
	`, cmd.Namespace, cmd.RunID, cmd.RunNonce)
	if err != nil {
		return nil, err
	}
	var existing []existingRun
	for rows.Next() {
		var r existingRun
		if err := rows.Scan(&r.runID, &r.runNonce, &r.matrixSHA, &r.trustSHA, &r.sequence, &r.registered); err != nil {
			rows.Close()
			return nil, err
		}
		existing = append(existing, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	now := s.now().UTC().Truncate(time.Microsecond)
	var receipt *ReserveReceipt

	if len(existing) == 0 {
		seq, err := s.nextSequence(ctx, tx, cmd.Namespace)
		if err != nil {
			return nil, err
		}
		regTime := now
		if regTime.Before(cmd.CreatedAt.UTC()) {
			regTime = cmd.CreatedAt.UTC().Truncate(time.Microsecond)
		}
		receipt, err = s.signReserveReceipt(cmd, seq, "newly-reserved", regTime)
		if err != nil {
			return nil, err
		}
		receiptJSON, err := truststate.CanonicalJSON(receipt)
		if err != nil {
			return nil, err
		}
		reservationSHA := truststate.SHA256Hex(receiptJSON)
		reservationID, err := DeterministicReservationID(s.registryIdentity, cmd.RunID, cmd.RunNonce, seq)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO replay_registry_runs (
				namespace, run_id, run_nonce, canonical_matrix_sha256, trust_configuration_sha256,
				reservation_sequence, reservation_id, reservation_sha256, reservation_receipt_json,
				state, created_at, expires_at, registered_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'reserved',$10,$11,$12)
		`, cmd.Namespace, cmd.RunID, cmd.RunNonce, cmd.CanonicalMatrixSHA256, cmd.TrustConfigurationSHA256,
			seq, reservationID, reservationSHA, string(receiptJSON),
			cmd.CreatedAt.UTC(), cmd.ExpiresAt.UTC(), regTime); err != nil {
			return nil, err
		}
	} else if len(existing) == 1 &&
		existing[0].runID == cmd.RunID &&
		existing[0].runNonce == cmd.RunNonce &&
		existing[0].matrixSHA == cmd.CanonicalMatrixSHA256 &&
		existing[0].trustSHA == cmd.TrustConfigurationSHA256 {
		receipt, err = s.signReserveReceipt(cmd, existing[0].sequence, "already-reserved", existing[0].registered.UTC())
		if err != nil {
			return nil, err
		}
	} else {
		// Conflict: runId paired with different nonce, nonce paired with different runId,
		// or identical pair with different matrix/trust bindings.
		receipt, err = s.signReserveReceipt(cmd, existing[0].sequence, "conflict", existing[0].registered.UTC())
		if err != nil {
			return nil, err
		}
	}

	if err := s.insertAudit(ctx, tx, cmd.Namespace, "reserve-run", receipt.Status,
		cmd.RunID, cmd.RunNonce, receipt.Sequence, "", "", "", cmd.ClientSubject, now, receipt.Signature); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return receipt, nil
}

// AcceptRun atomically consumes a previously reserved run and prevents duplicate
// acceptance of any runId, runNonce, manifestSha256, reviewSha256, or reservationSha256.
func (s *Store) AcceptRun(ctx context.Context, cmd AcceptCommand) (*AcceptReceipt, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := s.lockNamespace(ctx, tx, cmd.Namespace); err != nil {
		return nil, err
	}
	if floor, ok := s.floors[cmd.Namespace]; ok {
		if err := s.checkNamespaceFloor(ctx, tx, floor); err != nil {
			return nil, err
		}
	}

	now := s.now().UTC().Truncate(time.Microsecond)
	opID, err := DeterministicOperationID(cmd.Namespace, cmd.RunID, cmd.RunNonce,
		cmd.ManifestSHA256, cmd.ReviewSHA256, cmd.ReservationSHA256)
	if err != nil {
		return nil, err
	}

	var (
		runNonce       string
		matrixSHA      string
		trustSHA       string
		reservationSeq int64
		reservationSHA string
		runState       string
		expiresAt      time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT run_nonce, canonical_matrix_sha256, trust_configuration_sha256,
		       reservation_sequence, reservation_sha256, state, expires_at
		FROM replay_registry_runs
		WHERE namespace = $1 AND run_id = $2
	`, cmd.Namespace, cmd.RunID).Scan(
		&runNonce, &matrixSHA, &trustSHA, &reservationSeq, &reservationSHA, &runState, &expiresAt,
	)

	var receipt *AcceptReceipt
	if errors.Is(err, pgx.ErrNoRows) {
		// Unreserved run cannot be accepted.
		receipt, err = s.signAcceptReceipt(cmd, 0, "conflict", now)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if runNonce != cmd.RunNonce ||
		matrixSHA != cmd.CanonicalMatrixSHA256 ||
		trustSHA != cmd.TrustConfigurationSHA256 ||
		reservationSHA != cmd.ReservationSHA256 {
		// Reservation binding mismatch.
		receipt, err = s.signAcceptReceipt(cmd, reservationSeq, "conflict", now)
		if err != nil {
			return nil, err
		}
	} else if runState == "accepted" {
		// Already accepted: return authenticated "already-accepted" with original
		// durable sequence and committedAt; never mutate the committed claim.
		var accSeq int64
		var committedAt time.Time
		if err := tx.QueryRow(ctx, `
			SELECT acceptance_sequence, committed_at
			FROM replay_registry_acceptances
			WHERE namespace = $1 AND run_id = $2
		`, cmd.Namespace, cmd.RunID).Scan(&accSeq, &committedAt); err != nil {
			return nil, err
		}
		receipt, err = s.signAcceptReceipt(cmd, accSeq, "already-accepted", committedAt.UTC())
		if err != nil {
			return nil, err
		}
	} else if now.After(expiresAt.UTC()) {
		// Reservation expired before acceptance; record remains indefinitely so it
		// can never be re-reserved or accepted.
		receipt, err = s.signAcceptReceipt(cmd, reservationSeq, "conflict", now)
		if err != nil {
			return nil, err
		}
	} else {
		// Verify neither manifestSha256 nor reviewSha256 was already accepted under another run.
		var dupSeq int64
		dupErr := tx.QueryRow(ctx, `
			SELECT acceptance_sequence
			FROM replay_registry_acceptances
			WHERE namespace = $1 AND (manifest_sha256 = $2 OR review_sha256 = $3)
			LIMIT 1
		`, cmd.Namespace, cmd.ManifestSHA256, cmd.ReviewSHA256).Scan(&dupSeq)
		if dupErr == nil {
			receipt, err = s.signAcceptReceipt(cmd, dupSeq, "conflict", now)
			if err != nil {
				return nil, err
			}
		} else if !errors.Is(dupErr, pgx.ErrNoRows) {
			return nil, dupErr
		} else {
			accSeq, err := s.nextSequence(ctx, tx, cmd.Namespace)
			if err != nil {
				return nil, err
			}
			receipt, err = s.signAcceptReceipt(cmd, accSeq, "newly-accepted", now)
			if err != nil {
				return nil, err
			}
			receiptJSON, err := truststate.CanonicalJSON(receipt)
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO replay_registry_acceptances (
					namespace, run_id, run_nonce, operation_id, challenge,
					manifest_sha256, review_sha256, trust_configuration_sha256,
					canonical_matrix_sha256, reservation_sha256, acceptance_sequence,
					committed_at, acceptance_receipt_json
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			`, cmd.Namespace, cmd.RunID, cmd.RunNonce, opID, cmd.Challenge,
				cmd.ManifestSHA256, cmd.ReviewSHA256, cmd.TrustConfigurationSHA256,
				cmd.CanonicalMatrixSHA256, cmd.ReservationSHA256, accSeq,
				now, string(receiptJSON)); err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `
				UPDATE replay_registry_runs SET state = 'accepted'
				WHERE namespace = $1 AND run_id = $2
			`, cmd.Namespace, cmd.RunID); err != nil {
				return nil, err
			}
		}
	}

	if err := s.insertAudit(ctx, tx, cmd.Namespace, "accept-run", receipt.Claim,
		cmd.RunID, cmd.RunNonce, receipt.Sequence, opID, cmd.ManifestSHA256, cmd.ReviewSHA256,
		cmd.ClientSubject, now, receipt.Signature); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return receipt, nil
}

// LookupRun returns a signed durable status record for (runId, runNonce) in namespace,
// supporting restart verification and lost-acknowledgment recovery.
func (s *Store) LookupRun(ctx context.Context, namespace, runID, runNonce, clientSubject string) (*LookupReceipt, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := s.lockNamespace(ctx, tx, namespace); err != nil {
		return nil, err
	}
	if floor, ok := s.floors[namespace]; ok {
		if err := s.checkNamespaceFloor(ctx, tx, floor); err != nil {
			return nil, err
		}
	}

	now := s.now().UTC().Truncate(time.Microsecond)
	var (
		state          = "not-found"
		reservationID  = ""
		reservationSHA = ""
		operationID    = ""
		sequence       int64
	)
	var storedNonce string
	err = tx.QueryRow(ctx, `
		SELECT run_nonce, state, reservation_id, reservation_sha256, reservation_sequence
		FROM replay_registry_runs
		WHERE namespace = $1 AND run_id = $2
	`, namespace, runID).Scan(&storedNonce, &state, &reservationID, &reservationSHA, &sequence)
	if errors.Is(err, pgx.ErrNoRows) {
		state = "not-found"
	} else if err != nil {
		return nil, err
	} else if storedNonce != runNonce {
		state = "conflict"
		reservationID = ""
		reservationSHA = ""
	} else if state == "accepted" {
		if err := tx.QueryRow(ctx, `
			SELECT operation_id, acceptance_sequence
			FROM replay_registry_acceptances
			WHERE namespace = $1 AND run_id = $2
		`, namespace, runID).Scan(&operationID, &sequence); err != nil {
			return nil, err
		}
	}

	obsStr := now.Format("2006-01-02T15:04:05.000000Z")
	unsigned := map[string]any{
		"schemaVersion":     1,
		"action":            "lookup-run",
		"registryIdentity":  s.registryIdentity,
		"runId":             runID,
		"runNonce":          runNonce,
		"state":             state,
		"reservationId":     reservationID,
		"reservationSha256": reservationSHA,
		"operationId":       operationID,
		"sequence":          sequence,
		"observedAt":        obsStr,
	}
	canon, err := truststate.CanonicalJSON(unsigned)
	if err != nil {
		return nil, err
	}
	sigHex := hex.EncodeToString(ed25519.Sign(s.signingKey, canon))
	receipt := &LookupReceipt{
		SchemaVersion:     1,
		Action:            "lookup-run",
		RegistryIdentity:  s.registryIdentity,
		RunID:             runID,
		RunNonce:          runNonce,
		State:             state,
		ReservationID:     reservationID,
		ReservationSHA256: reservationSHA,
		OperationID:       operationID,
		Sequence:          sequence,
		ObservedAt:        obsStr,
		Signature:         sigHex,
	}
	if err := s.insertAudit(ctx, tx, namespace, "lookup-run", state,
		runID, runNonce, sequence, operationID, "", "", clientSubject, now, sigHex); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return receipt, nil
}

func (s *Store) signReserveReceipt(cmd ReserveCommand, sequence int64, status string, registeredAt time.Time) (*ReserveReceipt, error) {
	regStr := registeredAt.UTC().Format("2006-01-02T15:04:05.000000Z")
	unsigned := map[string]any{
		"schemaVersion":            1,
		"action":                   "reserve-run",
		"registryIdentity":         s.registryIdentity,
		"runId":                    cmd.RunID,
		"runNonce":                 cmd.RunNonce,
		"canonicalMatrixSha256":    cmd.CanonicalMatrixSHA256,
		"trustConfigurationSha256": cmd.TrustConfigurationSHA256,
		"sequence":                 sequence,
		"status":                   status,
		"registeredAt":             regStr,
	}
	canon, err := truststate.CanonicalJSON(unsigned)
	if err != nil {
		return nil, err
	}
	sigHex := hex.EncodeToString(ed25519.Sign(s.signingKey, canon))
	return &ReserveReceipt{
		SchemaVersion:            1,
		Action:                   "reserve-run",
		RegistryIdentity:         s.registryIdentity,
		RunID:                    cmd.RunID,
		RunNonce:                 cmd.RunNonce,
		CanonicalMatrixSHA256:    cmd.CanonicalMatrixSHA256,
		TrustConfigurationSHA256: cmd.TrustConfigurationSHA256,
		Sequence:                 sequence,
		Status:                   status,
		RegisteredAt:             regStr,
		Signature:                sigHex,
	}, nil
}

func (s *Store) signAcceptReceipt(cmd AcceptCommand, sequence int64, claim string, committedAt time.Time) (*AcceptReceipt, error) {
	commitStr := committedAt.UTC().Format("2006-01-02T15:04:05.000000Z")
	unsigned := map[string]any{
		"schemaVersion":            1,
		"action":                   "accept-run",
		"registryIdentity":         s.registryIdentity,
		"challenge":                cmd.Challenge,
		"runId":                    cmd.RunID,
		"runNonce":                 cmd.RunNonce,
		"manifestSha256":           cmd.ManifestSHA256,
		"reviewSha256":             cmd.ReviewSHA256,
		"trustConfigurationSha256": cmd.TrustConfigurationSHA256,
		"canonicalMatrixSha256":    cmd.CanonicalMatrixSHA256,
		"reservationSha256":        cmd.ReservationSHA256,
		"claim":                    claim,
		"sequence":                 sequence,
		"committedAt":              commitStr,
	}
	canon, err := truststate.CanonicalJSON(unsigned)
	if err != nil {
		return nil, err
	}
	sigHex := hex.EncodeToString(ed25519.Sign(s.signingKey, canon))
	return &AcceptReceipt{
		SchemaVersion:            1,
		Action:                   "accept-run",
		RegistryIdentity:         s.registryIdentity,
		Challenge:                cmd.Challenge,
		RunID:                    cmd.RunID,
		RunNonce:                 cmd.RunNonce,
		ManifestSHA256:           cmd.ManifestSHA256,
		ReviewSHA256:             cmd.ReviewSHA256,
		TrustConfigurationSHA256: cmd.TrustConfigurationSHA256,
		CanonicalMatrixSHA256:    cmd.CanonicalMatrixSHA256,
		ReservationSHA256:        cmd.ReservationSHA256,
		Claim:                    claim,
		Sequence:                 sequence,
		CommittedAt:              commitStr,
		Signature:                sigHex,
	}, nil
}

func (s *Store) insertAudit(ctx context.Context, tx pgx.Tx, namespace, action, outcome,
	runID, runNonce string, sequence int64, operationID, manifestSHA, reviewSHA, clientSubject string,
	observedAt time.Time, signatureHex string) error {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	auditID := "replay-audit-" + hex.EncodeToString(raw[:])
	_, err := tx.Exec(ctx, `
		INSERT INTO replay_registry_audit_log (
			audit_id, namespace, action, outcome, run_id, run_nonce, sequence,
			operation_id, manifest_sha256, review_sha256, client_subject,
			observed_at, receipt_signature_hex
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
	`, auditID, namespace, action, outcome, runID, runNonce, sequence,
		operationID, manifestSHA, reviewSHA, clientSubject, observedAt, signatureHex)
	return err
}
