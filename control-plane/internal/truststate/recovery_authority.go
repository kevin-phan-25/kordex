package truststate

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	authoritymigrations "kordex.local/control-plane/migrations/trustauthority"
)

const recoveryProtocolVersion = "kordex-trust-recovery-authority-v1"

var errAuthorityChangedDuringWitnessReconciliation = errors.New("authority changed during witness reconciliation")

// RecoveryEvent is a canonical, signed operation checkpoint stored outside the
// trust-state database. Sequence counts every accepted or rejected CAS intent.
type RecoveryEvent struct {
	ProtocolVersion           string `json:"protocolVersion"`
	AuthorityID               string `json:"authorityId"`
	AuthorityClusterID        string `json:"authorityClusterId"`
	AuthorityKeyFingerprint   string `json:"authorityKeyFingerprint"`
	BindingTrustVersion       int64  `json:"bindingTrustVersion"`
	CustomerID                string `json:"customerId"`
	Namespace                 string `json:"namespace"`
	Sequence                  int64  `json:"sequence"`
	PreviousDigest            string `json:"previousDigest"`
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
	DecidedAt                 string `json:"decidedAt"`
}

// RecoveryCheckpoint is a signed authority head. Its payload is the exact
// canonical RecoveryEvent for the current namespace sequence.
type RecoveryCheckpoint struct {
	Event     RecoveryEvent
	Payload   []byte
	Digest    string
	Signature []byte
}

// RecoveryAuthority is backed by a PostgreSQL cluster independent from the
// operational trust-state cluster. Its signing key must be separately
// protected and its database backup/restore domain independently controlled.
type RecoveryAuthority struct {
	pool         *pgxpool.Pool
	witness      CheckpointWitness
	authorityID  string
	publicKey    ed25519.PublicKey
	signer       RecoveryEventSigner
	fingerprint  string
	clusterID    string
	trustVersion int64
	validUntil   time.Time
}

// SetWitness attaches the root-pinned independently administered monotonic
// witness. Production Store configuration rejects an authority without one.
func (a *RecoveryAuthority) SetWitness(witness CheckpointWitness) error {
	if a == nil || witness == nil || !identityRe.MatchString(witness.WitnessID()) {
		return errors.New("a root-authorized independent recovery witness is mandatory")
	}
	a.witness = witness
	return nil
}

func (a *RecoveryAuthority) requireWitness() error {
	if a == nil || a.witness == nil {
		return errors.New("independent non-rollback recovery witness is mandatory")
	}
	return nil
}

// NewRecoveryAuthority requires a different PostgreSQL cluster from the
// operational store. pg_control_system access must be granted to the service
// identity (for example through pg_monitor); failure to verify separation is
// fatal rather than falling back to database-name comparison.
func NewRecoveryAuthority(ctx context.Context, operationalPool, authorityPool *pgxpool.Pool, authorityID, expectedClusterID, expectedFingerprint string, trustVersion int64, validUntil time.Time, key ed25519.PrivateKey) (*RecoveryAuthority, error) {
	signer, err := NewEd25519RecoveryEventSigner(key)
	if err != nil {
		return nil, err
	}
	return NewRecoveryAuthorityWithSigner(ctx, operationalPool, authorityPool, authorityID, expectedClusterID,
		expectedFingerprint, trustVersion, validUntil, signer.PublicKey(), signer)
}

// NewRecoveryAuthorityWithSigner lets the operational trust-state service use
// a root-pinned remote signing boundary without loading the authority key.
func NewRecoveryAuthorityWithSigner(ctx context.Context, operationalPool, authorityPool *pgxpool.Pool, authorityID, expectedClusterID, expectedFingerprint string, trustVersion int64, validUntil time.Time, publicKey ed25519.PublicKey, signer RecoveryEventSigner) (*RecoveryAuthority, error) {
	if operationalPool == nil || authorityPool == nil {
		return nil, errors.New("operational and recovery authority PostgreSQL pools are required")
	}
	if !identityRe.MatchString(authorityID) {
		return nil, errors.New("recovery authority identity is invalid")
	}
	if len(publicKey) != ed25519.PublicKeySize || signer == nil {
		return nil, errors.New("root-pinned Ed25519 public key and recovery signer are required")
	}
	if !ValidPostgresSystemIdentifier(expectedClusterID) || len(expectedFingerprint) != 64 || !sha256Re.MatchString(expectedFingerprint) || trustVersion < 1 || !validUntil.After(time.Now().UTC()) {
		return nil, errors.New("root-authorized recovery authority cluster identity, fingerprint, version, and future expiry are required")
	}
	operationalSystemID, err := postgresSystemIdentifier(ctx, operationalPool)
	if err != nil {
		return nil, fmt.Errorf("verify operational PostgreSQL cluster identity: %w", err)
	}
	authoritySystemID, err := postgresSystemIdentifier(ctx, authorityPool)
	if err != nil {
		return nil, fmt.Errorf("verify recovery PostgreSQL cluster identity: %w", err)
	}
	if operationalSystemID == authoritySystemID {
		return nil, errors.New("recovery authority must use an independently persisted PostgreSQL cluster")
	}
	if authoritySystemID != expectedClusterID {
		return nil, errors.New("recovery PostgreSQL cluster identity does not match the root-authorized binding")
	}
	pub := append(ed25519.PublicKey(nil), publicKey...)
	fingerprint, err := SPKIFingerprint(pub)
	if err != nil {
		return nil, err
	}
	if fingerprint != expectedFingerprint || signer.Fingerprint() != expectedFingerprint || string(signer.PublicKey()) != string(pub) {
		return nil, errors.New("recovery signer identity does not match the root-authorized public key fingerprint")
	}
	return &RecoveryAuthority{pool: authorityPool, authorityID: authorityID, publicKey: pub, signer: signer, fingerprint: fingerprint, clusterID: authoritySystemID, trustVersion: trustVersion, validUntil: validUntil.UTC()}, nil
}

// ValidPostgresSystemIdentifier accepts PostgreSQL's canonical unsigned decimal
// system identifier representation used by the root-signed authority binding.
func ValidPostgresSystemIdentifier(value string) bool {
	if strings.TrimSpace(value) != value || value == "" {
		return false
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && parsed > 0 && strconv.FormatUint(parsed, 10) == value
}

func (a *RecoveryAuthority) checkBindingFresh() error {
	if a == nil || !a.validUntil.After(time.Now().UTC()) {
		return errors.New("root-authorized recovery authority binding has expired")
	}
	return nil
}

func postgresSystemIdentifier(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var id string
	if err := pool.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&id); err != nil {
		return "", err
	}
	if strings.TrimSpace(id) == "" {
		return "", errors.New("PostgreSQL returned an empty system identifier")
	}
	return id, nil
}

func (a *RecoveryAuthority) Fingerprint() string { return a.fingerprint }

// ApplyMigrations applies the authority schema to the separate authority DB.
func (a *RecoveryAuthority) ApplyMigrations(ctx context.Context) error {
	entries, err := fs.ReadDir(authoritymigrations.Files, ".")
	if err != nil {
		return fmt.Errorf("read recovery authority migrations: %w", err)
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
			return fmt.Errorf("invalid authority migration filename %s", entry.Name())
		}
		version, err := strconv.Atoi(prefix)
		if err != nil || version <= 0 {
			return fmt.Errorf("invalid authority migration version %s", entry.Name())
		}
		ordered = append(ordered, migration{version, entry.Name()})
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].version < ordered[j].version })
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin recovery authority migration transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('kordex:truststate:recovery-authority:migrations:v1', 0))`); err != nil {
		return fmt.Errorf("lock recovery authority migrations: %w", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS kordex_recovery_schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`); err != nil {
		return err
	}
	for _, m := range ordered {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kordex_recovery_schema_migrations WHERE version=$1)`, m.version).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		raw, err := authoritymigrations.Files.ReadFile(m.name)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, string(raw)); err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO kordex_recovery_schema_migrations(version) VALUES($1)`, m.version)
		}
		if err != nil {
			return fmt.Errorf("apply authority migration %s: %w", m.name, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit recovery authority migrations: %w", err)
	}
	return nil
}

func (a *RecoveryAuthority) signEvent(ctx context.Context, event RecoveryEvent) (RecoveryCheckpoint, error) {
	payload, err := CanonicalJSON(event)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	digest := SHA256Hex(payload)
	if a.signer == nil {
		return RecoveryCheckpoint{}, errors.New("recovery signer is unavailable")
	}
	signature, err := a.signer.SignRecoveryEvent(ctx, event)
	if err != nil {
		return RecoveryCheckpoint{}, fmt.Errorf("sign recovery event through authorized signer: %w", err)
	}
	return RecoveryCheckpoint{Event: event, Payload: payload, Digest: digest, Signature: signature}, nil
}

func (a *RecoveryAuthority) verifyCheckpoint(checkpoint RecoveryCheckpoint) error {
	if checkpoint.Event.ProtocolVersion != recoveryProtocolVersion || checkpoint.Event.AuthorityID != a.authorityID || checkpoint.Event.AuthorityClusterID != a.clusterID ||
		checkpoint.Event.AuthorityKeyFingerprint != a.fingerprint || checkpoint.Event.BindingTrustVersion != a.trustVersion {
		return errors.New("recovery checkpoint protocol or authority identity mismatch")
	}
	canonical, err := CanonicalJSON(checkpoint.Event)
	if err != nil {
		return err
	}
	if string(canonical) != string(checkpoint.Payload) {
		return errors.New("recovery checkpoint payload is not canonical")
	}
	if SHA256Hex(canonical) != checkpoint.Digest {
		return errors.New("recovery checkpoint digest does not match payload")
	}
	if len(checkpoint.Signature) != ed25519.SignatureSize || !ed25519.Verify(a.publicKey, canonical, checkpoint.Signature) {
		return fmt.Errorf("recovery checkpoint signature verification failed (length %d)", len(checkpoint.Signature))
	}
	return nil
}

func (a *RecoveryAuthority) readCheckpoint(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, customerID, namespace string) (RecoveryCheckpoint, error) {
	if err := a.checkBindingFresh(); err != nil {
		return RecoveryCheckpoint{}, err
	}
	var cp RecoveryCheckpoint
	var payload, signature []byte
	err := q.QueryRow(ctx, `SELECT payload,payload_sha256,signature FROM kordex_recovery_heads WHERE customer_id=$1 AND namespace=$2`, customerID, namespace).Scan(&payload, &cp.Digest, &signature)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryCheckpoint{}, pgx.ErrNoRows
	}
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	if err := jsonUnmarshalStrictRecovery(payload, &cp.Event); err != nil {
		return RecoveryCheckpoint{}, err
	}
	cp.Payload, cp.Signature = payload, signature
	if err := a.verifyCheckpoint(cp); err != nil {
		return RecoveryCheckpoint{}, err
	}
	var storedSequence int64
	if err := q.QueryRow(ctx, `SELECT sequence FROM kordex_recovery_heads WHERE customer_id=$1 AND namespace=$2`, customerID, namespace).Scan(&storedSequence); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if storedSequence != cp.Event.Sequence {
		return RecoveryCheckpoint{}, errors.New("recovery checkpoint sequence differs from persisted head")
	}
	var eventCount, minSequence, maxSequence int64
	if err := q.QueryRow(ctx, `SELECT COUNT(*),COALESCE(MIN(sequence),0),COALESCE(MAX(sequence),0) FROM kordex_recovery_events WHERE customer_id=$1 AND namespace=$2`, customerID, namespace).Scan(&eventCount, &minSequence, &maxSequence); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if eventCount != storedSequence+1 || minSequence != 0 || maxSequence != storedSequence {
		return RecoveryCheckpoint{}, errors.New("recovery authority event history is incomplete or out of sequence")
	}
	// Validate the complete authenticated history. Validating only the signed head
	// would allow corruption or deletion of an earlier event to remain invisible.
	eventRows, err := q.Query(ctx, `SELECT sequence,payload,payload_sha256,signature FROM kordex_recovery_events WHERE customer_id=$1 AND namespace=$2 ORDER BY sequence`, customerID, namespace)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	previous := EmptyDigest
	var expected int64
	for eventRows.Next() {
		var sequence int64
		var eventPayload, eventSignature []byte
		var eventDigest string
		if err := eventRows.Scan(&sequence, &eventPayload, &eventDigest, &eventSignature); err != nil {
			eventRows.Close()
			return RecoveryCheckpoint{}, err
		}
		var event RecoveryEvent
		if err := jsonUnmarshalStrictRecovery(eventPayload, &event); err != nil {
			eventRows.Close()
			return RecoveryCheckpoint{}, err
		}
		entry := RecoveryCheckpoint{Event: event, Payload: eventPayload, Digest: eventDigest, Signature: eventSignature}
		if err := a.verifyCheckpoint(entry); err != nil {
			eventRows.Close()
			return RecoveryCheckpoint{}, fmt.Errorf("verify recovery event %d: %w", sequence, err)
		}
		if sequence != expected || event.Sequence != sequence || event.CustomerID != customerID || event.Namespace != namespace || event.PreviousDigest != previous {
			eventRows.Close()
			return RecoveryCheckpoint{}, fmt.Errorf("recovery authority event chain is invalid at sequence %d", sequence)
		}
		if sequence == 0 && (event.Outcome != "genesis" || event.OperationID != "") {
			eventRows.Close()
			return RecoveryCheckpoint{}, errors.New("recovery authority genesis event is malformed")
		}
		previous = eventDigest
		expected++
	}
	if err := eventRows.Err(); err != nil {
		eventRows.Close()
		return RecoveryCheckpoint{}, err
	}
	eventRows.Close()
	if expected != storedSequence+1 || previous != cp.Digest || string(payload) != string(cp.Payload) || string(signature) != string(cp.Signature) {
		return RecoveryCheckpoint{}, errors.New("recovery authority head does not match the verified immutable event chain")
	}
	return cp, nil
}

// Checkpoint loads and authenticates the current namespace checkpoint.
func (a *RecoveryAuthority) Checkpoint(ctx context.Context, customerID, namespace string) (RecoveryCheckpoint, error) {
	if err := a.requireWitness(); err != nil {
		return RecoveryCheckpoint{}, err
	}
	// A concurrent replica may advance both durable stores after this snapshot
	// is read but before witness reconciliation completes. Return only a head
	// observed after the witness has been reconciled to it; bounded retries
	// keep sustained write contention fail-closed instead of returning stale
	// operation evidence.
	for attempt := 0; attempt < 4; attempt++ {
		checkpoint, err := a.loadCheckpointSnapshot(ctx, customerID, namespace)
		if err != nil {
			return RecoveryCheckpoint{}, err
		}
		if err := a.reconcileWitness(ctx, customerID, namespace, checkpoint); err != nil {
			if errors.Is(err, errAuthorityChangedDuringWitnessReconciliation) {
				continue
			}
			return RecoveryCheckpoint{}, fmt.Errorf("reconcile independent recovery witness: %w", err)
		}
		latest, err := a.loadCheckpointSnapshot(ctx, customerID, namespace)
		if err != nil {
			return RecoveryCheckpoint{}, err
		}
		if latest.Event.Sequence == checkpoint.Event.Sequence && latest.Digest == checkpoint.Digest {
			return latest, nil
		}
	}
	return RecoveryCheckpoint{}, errors.New("recovery authority changed repeatedly during witness reconciliation")
}

func (a *RecoveryAuthority) loadCheckpointSnapshot(ctx context.Context, customerID, namespace string) (RecoveryCheckpoint, error) {
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	checkpoint, err := a.readCheckpoint(ctx, tx, customerID, namespace)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RecoveryCheckpoint{}, err
	}
	return checkpoint, nil
}

// reconcileWitness advances a lagging witness only along the complete,
// authenticated authority event chain. A witness ahead of PostgreSQL, a fork,
// a corrupt receipt, or an unavailable witness fails closed. A lost response
// can therefore be reconciled from already committed authority events without
// accepting a stale database restore.
func (a *RecoveryAuthority) reconcileWitness(ctx context.Context, customerID, namespace string, databaseHead RecoveryCheckpoint) error {
	if err := a.requireWitness(); err != nil {
		return err
	}
	witnessHead, err := a.witness.ReadHead(ctx, customerID, namespace)
	if err != nil {
		return fmt.Errorf("read witness head: %w", err)
	}
	if witnessHead.WitnessID != a.witness.WitnessID() || witnessHead.AuthorityID != a.authorityID ||
		witnessHead.AuthorityKeyFingerprint != a.fingerprint || witnessHead.CustomerID != customerID || witnessHead.Namespace != namespace {
		return errors.New("witness head identity does not match the root-authorized namespace binding")
	}
	if witnessHead.Sequence < -1 || (witnessHead.Sequence == -1 && witnessHead.Digest != EmptyDigest) {
		return errors.New("witness head sequence or empty digest is invalid")
	}
	if witnessHead.Sequence > databaseHead.Event.Sequence {
		// A caller may have loaded its authority snapshot immediately before a
		// concurrent replica committed and advanced the witness. Refresh the
		// authority from a new consistent snapshot before classifying this as a
		// rollback. A real stale restore remains behind the signed witness head
		// and still fails closed.
		latest, err := a.loadCheckpointSnapshot(ctx, customerID, namespace)
		if err != nil {
			return fmt.Errorf("refresh authority head after concurrent witness advancement: %w", err)
		}
		databaseHead = latest
		if witnessHead.Sequence > databaseHead.Event.Sequence {
			return fmt.Errorf("database rollback detected: witness sequence %d is ahead of authority database sequence %d", witnessHead.Sequence, databaseHead.Event.Sequence)
		}
	}
	if witnessHead.Sequence == databaseHead.Event.Sequence {
		if witnessHead.Digest != databaseHead.Digest || witnessHead.OperationID != databaseHead.Event.OperationID || witnessHead.OperationSHA256 != databaseHead.Event.OperationSHA256 {
			return errors.New("witness and authority database disagree at the same sequence")
		}
		return nil
	}
	// Verify the entire chain against one snapshot, then release PostgreSQL
	// before making remote calls. Batches below bound memory use for long-lived
	// namespaces while each batch's query transaction is closed before RPC.
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	latest, err := a.readCheckpoint(ctx, tx, customerID, namespace)
	if err != nil {
		return err
	}
	if latest.Event.Sequence != databaseHead.Event.Sequence || latest.Digest != databaseHead.Digest {
		return fmt.Errorf("%w while reading its snapshot", errAuthorityChangedDuringWitnessReconciliation)
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	previous, expected := witnessHead.Digest, witnessHead.Sequence+1
	const reconciliationBatchSize = 128
	for expected <= databaseHead.Event.Sequence {
		batchTx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return err
		}
		rows, err := batchTx.Query(ctx, `SELECT sequence,payload,payload_sha256,signature FROM kordex_recovery_events
WHERE customer_id=$1 AND namespace=$2 AND sequence >= $3 AND sequence <= $4 ORDER BY sequence LIMIT $5`,
			customerID, namespace, expected, databaseHead.Event.Sequence, reconciliationBatchSize)
		if err != nil {
			_ = batchTx.Rollback(ctx)
			return err
		}
		type persistedEvent struct {
			sequence  int64
			payload   []byte
			digest    string
			signature []byte
		}
		batch := make([]persistedEvent, 0, reconciliationBatchSize)
		for rows.Next() {
			var entry persistedEvent
			if err := rows.Scan(&entry.sequence, &entry.payload, &entry.digest, &entry.signature); err != nil {
				rows.Close()
				_ = batchTx.Rollback(ctx)
				return err
			}
			entry.payload = append([]byte(nil), entry.payload...)
			entry.signature = append([]byte(nil), entry.signature...)
			batch = append(batch, entry)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			_ = batchTx.Rollback(ctx)
			return err
		}
		rows.Close()
		if err := batchTx.Commit(ctx); err != nil {
			return err
		}
		if len(batch) == 0 {
			return fmt.Errorf("authority event history ended before expected sequence %d", expected)
		}
		checkpoints := make([]RecoveryCheckpoint, 0, len(batch))
		for _, persisted := range batch {
			var event RecoveryEvent
			if err := jsonUnmarshalStrictRecovery(persisted.payload, &event); err != nil {
				return err
			}
			checkpoint := RecoveryCheckpoint{Event: event, Payload: persisted.payload, Digest: persisted.digest, Signature: persisted.signature}
			if err := a.verifyCheckpoint(checkpoint); err != nil {
				return err
			}
			if persisted.sequence != expected || event.Sequence != expected || event.PreviousDigest != previous || event.CustomerID != customerID || event.Namespace != namespace {
				return fmt.Errorf("authority event chain cannot advance witness at sequence %d", expected)
			}
			checkpoints = append(checkpoints, checkpoint)
			previous, expected = persisted.digest, expected+1
		}
		// Every RPC uses only a bounded batch copied from a closed transaction.
		for _, checkpoint := range checkpoints {
			event := checkpoint.Event
			receipt, err := a.witness.Advance(ctx, checkpoint)
			if err != nil {
				current, readErr := a.witness.ReadHead(ctx, customerID, namespace)
				if readErr == nil && current.WitnessID == a.witness.WitnessID() && current.AuthorityID == a.authorityID &&
					current.AuthorityKeyFingerprint == a.fingerprint && current.CustomerID == customerID && current.Namespace == namespace &&
					current.Sequence > event.Sequence {
					return fmt.Errorf("%w: witness advanced concurrently to sequence %d", errAuthorityChangedDuringWitnessReconciliation, current.Sequence)
				}
				if readErr != nil {
					return fmt.Errorf("advance witness at sequence %d: %w (confirmation read failed: %v)", event.Sequence, err, readErr)
				}
				return fmt.Errorf("advance witness at sequence %d: %w", event.Sequence, err)
			}
			if receipt.WitnessID != a.witness.WitnessID() || receipt.AuthorityID != a.authorityID || receipt.AuthorityKeyFingerprint != a.fingerprint ||
				receipt.CustomerID != customerID || receipt.Namespace != namespace || receipt.Sequence != event.Sequence || receipt.Digest != checkpoint.Digest ||
				receipt.PreviousDigest != event.PreviousDigest || receipt.OperationID != event.OperationID || receipt.OperationSHA256 != event.OperationSHA256 {
				return errors.New("witness advancement receipt does not bind the exact authority event")
			}
		}
	}
	if expected-1 != databaseHead.Event.Sequence || previous != databaseHead.Digest {
		return errors.New("reconciled authority history does not reach the verified database head")
	}
	return nil
}

// EventForOperation returns a cryptographically verified immutable historical
// outcome from the independent ledger.
func (a *RecoveryAuthority) EventForOperation(ctx context.Context, customerID, namespace, operationID string) (RecoveryCheckpoint, error) {
	if _, err := a.Checkpoint(ctx, customerID, namespace); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if err := a.checkBindingFresh(); err != nil {
		return RecoveryCheckpoint{}, err
	}
	var payload, signature []byte
	var digest string
	err := a.pool.QueryRow(ctx, `SELECT payload,payload_sha256,signature FROM kordex_recovery_events WHERE customer_id=$1 AND namespace=$2 AND operation_id=$3`, customerID, namespace, operationID).Scan(&payload, &digest, &signature)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryCheckpoint{}, pgx.ErrNoRows
	}
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	var event RecoveryEvent
	if err := jsonUnmarshalStrictRecovery(payload, &event); err != nil {
		return RecoveryCheckpoint{}, err
	}
	cp := RecoveryCheckpoint{Event: event, Payload: payload, Digest: digest, Signature: signature}
	if err := a.verifyCheckpoint(cp); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if event.CustomerID != customerID || event.Namespace != namespace || event.OperationID != operationID || event.Sequence <= 0 {
		return RecoveryCheckpoint{}, errors.New("recovery operation event identity mismatch")
	}
	return cp, nil
}

// InitializeNamespace creates a signed genesis checkpoint only for an empty
// operational namespace. Existing unanchored history must use an explicitly
// authorized recovery/bootstrap procedure and is never adopted automatically.
func (a *RecoveryAuthority) InitializeNamespace(ctx context.Context, customerID, namespace string, head HeadRecord) (RecoveryCheckpoint, error) {
	if err := a.requireWitness(); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if err := a.checkBindingFresh(); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if head.Sequence != 0 || head.ConfigurationSHA256 != EmptyDigest || head.RootFingerprint != EmptyDigest || head.RootSignatureSHA256 != EmptyDigest {
		return RecoveryCheckpoint{}, errors.New("only an empty trust-state namespace can be initialized automatically")
	}
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 917331))`, customerID, namespace); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if existing, err := a.readCheckpoint(ctx, tx, customerID, namespace); err == nil {
		if existing.Event.Sequence != 0 || existing.Event.ResultSequence != 0 || existing.Event.ResultConfigurationSHA256 != EmptyDigest {
			return RecoveryCheckpoint{}, errors.New("recovery namespace already has a non-genesis checkpoint")
		}
		if err := tx.Commit(ctx); err != nil {
			return RecoveryCheckpoint{}, err
		}
		if err := a.reconcileWitness(ctx, customerID, namespace, existing); err != nil {
			return RecoveryCheckpoint{}, err
		}
		return existing, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return RecoveryCheckpoint{}, err
	}
	event := RecoveryEvent{ProtocolVersion: recoveryProtocolVersion, AuthorityID: a.authorityID, AuthorityClusterID: a.clusterID,
		AuthorityKeyFingerprint: a.fingerprint, BindingTrustVersion: a.trustVersion, CustomerID: customerID, Namespace: namespace,
		Sequence: 0, PreviousDigest: EmptyDigest, OperationSHA256: EmptyDigest, Outcome: "genesis",
		TargetConfigurationSHA256: EmptyDigest, TargetRootFingerprint: EmptyDigest, TargetRootSignatureSHA256: EmptyDigest,
		ResultConfigurationSHA256: EmptyDigest, ResultRootFingerprint: EmptyDigest, ResultRootSignatureSHA256: EmptyDigest,
		OriginalRequestID: EmptyDigest, DecidedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	cp, err := a.signEvent(ctx, event)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	if err := a.verifyCheckpoint(cp); err != nil {
		return RecoveryCheckpoint{}, fmt.Errorf("verify generated recovery genesis: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO kordex_recovery_heads(customer_id,namespace,sequence,payload,payload_sha256,signature) VALUES($1,$2,0,$3,$4,$5)`, customerID, namespace, cp.Payload, cp.Digest, cp.Signature); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO kordex_recovery_events(customer_id,namespace,sequence,operation_id,operation_sha256,payload,payload_sha256,signature) VALUES($1,$2,0,'',$3,$4,$5,$6)`, customerID, namespace, EmptyDigest, cp.Payload, cp.Digest, cp.Signature); err != nil {
		return RecoveryCheckpoint{}, err
	}
	var storedSignature []byte
	if err := tx.QueryRow(ctx, `SELECT signature FROM kordex_recovery_heads WHERE customer_id=$1 AND namespace=$2`, customerID, namespace).Scan(&storedSignature); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if string(storedSignature) != string(cp.Signature) {
		return RecoveryCheckpoint{}, errors.New("PostgreSQL changed recovery genesis signature bytes")
	}
	if err := tx.Commit(ctx); err != nil {
		return RecoveryCheckpoint{}, err
	}
	if err := a.reconcileWitness(ctx, customerID, namespace, cp); err != nil {
		return RecoveryCheckpoint{}, fmt.Errorf("persist recovery genesis to independent witness: %w", err)
	}
	return cp, nil
}

// Append persists one operation checkpoint with compare-and-swap sequence and
// previous-digest checks. Repeating the exact operation is idempotent.
func (a *RecoveryAuthority) Append(ctx context.Context, checkpoint RecoveryCheckpoint) error {
	if err := a.requireWitness(); err != nil {
		return err
	}
	if err := a.checkBindingFresh(); err != nil {
		return err
	}
	if err := a.verifyCheckpoint(checkpoint); err != nil {
		return err
	}
	e := checkpoint.Event
	if e.Sequence <= 0 || e.OperationID == "" || e.OperationSHA256 == "" || (e.Outcome != "committed" && e.Outcome != "rejected") {
		return errors.New("invalid recovery operation checkpoint")
	}
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 917331))`, e.CustomerID, e.Namespace); err != nil {
		return err
	}
	if existing, err := a.readCheckpoint(ctx, tx, e.CustomerID, e.Namespace); err != nil {
		return fmt.Errorf("load recovery authority head: %w", err)
	} else if existing.Event.Sequence >= e.Sequence {
		var payload []byte
		if err := tx.QueryRow(ctx, `SELECT payload FROM kordex_recovery_events WHERE customer_id=$1 AND namespace=$2 AND operation_id=$3`, e.CustomerID, e.Namespace, e.OperationID).Scan(&payload); err != nil {
			return errors.New("recovery authority sequence advanced without matching operation")
		}
		if string(payload) != string(checkpoint.Payload) {
			return errors.New("recovery operation identity conflicts with an existing authority event")
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return a.reconcileWitness(ctx, e.CustomerID, e.Namespace, existing)
	} else if existing.Event.Sequence+1 != e.Sequence || existing.Digest != e.PreviousDigest {
		return fmt.Errorf("recovery authority compare-and-swap mismatch: current sequence %d, requested %d", existing.Event.Sequence, e.Sequence)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO kordex_recovery_events(customer_id,namespace,sequence,operation_id,operation_sha256,payload,payload_sha256,signature) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, e.CustomerID, e.Namespace, e.Sequence, e.OperationID, e.OperationSHA256, checkpoint.Payload, checkpoint.Digest, checkpoint.Signature); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE kordex_recovery_heads SET sequence=$3,payload=$4,payload_sha256=$5,signature=$6,updated_at=NOW() WHERE customer_id=$1 AND namespace=$2`, e.CustomerID, e.Namespace, e.Sequence, checkpoint.Payload, checkpoint.Digest, checkpoint.Signature); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return a.reconcileWitness(ctx, e.CustomerID, e.Namespace, checkpoint)
}

func makeRecoveryEvent(authorityID, authorityClusterID, authorityKeyFingerprint string, trustVersion int64, seq int64, previousDigest string, cmd CASCommand, operationSHA, outcome string, result HeadRecord, decidedAt time.Time) RecoveryEvent {
	return RecoveryEvent{ProtocolVersion: recoveryProtocolVersion, AuthorityID: authorityID, AuthorityClusterID: authorityClusterID,
		AuthorityKeyFingerprint: authorityKeyFingerprint, BindingTrustVersion: trustVersion, CustomerID: cmd.CustomerID, Namespace: cmd.Namespace,
		Sequence: seq, PreviousDigest: previousDigest, OperationID: cmd.TransitionID, OperationSHA256: operationSHA, Outcome: outcome,
		TargetSequence: cmd.NewSequence, TargetConfigurationSHA256: cmd.NewConfigurationSHA256,
		TargetRootFingerprint: cmd.RootFingerprint, TargetRootSignatureSHA256: cmd.RootSignatureSHA256,
		ResultSequence: result.Sequence, ResultConfigurationSHA256: result.ConfigurationSHA256,
		ResultRootFingerprint: result.RootFingerprint, ResultRootSignatureSHA256: result.RootSignatureSHA256,
		OriginalRequestID: cmd.RequestID, DecidedAt: decidedAt.UTC().Format(time.RFC3339Nano)}
}

func eventCheckpoint(event RecoveryEvent, key ed25519.PrivateKey) (RecoveryCheckpoint, error) {
	payload, err := CanonicalJSON(event)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	return RecoveryCheckpoint{Event: event, Payload: payload, Digest: SHA256Hex(payload), Signature: ed25519.Sign(key, payload)}, nil
}

func jsonUnmarshalStrictRecovery(payload []byte, out *RecoveryEvent) error {
	value, err := ParseStrictJSON(payload)
	if err != nil {
		return err
	}
	canonical, err := CanonicalJSON(value)
	if err != nil || string(canonical) != string(payload) {
		return errors.New("recovery authority payload is not canonical JSON")
	}
	// The struct decoder rejects missing fields by an explicit round-trip below.
	if err := json.Unmarshal(payload, out); err != nil {
		return err
	}
	reencoded, err := CanonicalJSON(*out)
	if err != nil || string(reencoded) != string(payload) {
		return errors.New("recovery authority payload has missing or unknown fields")
	}
	return nil
}
