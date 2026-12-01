package truststate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// memoryTestWitness is a test-only protocol peer. It exercises monotonic
// reconciliation behavior but is not durable production witness evidence.
type memoryTestWitness struct {
	mu          sync.Mutex
	id          string
	authorityID string
	authorityFP string
	heads       map[string]WitnessReceipt
	failNext    bool
}

func newMemoryTestWitness(id, authorityID, authorityFP string) *memoryTestWitness {
	return &memoryTestWitness{id: id, authorityID: authorityID, authorityFP: authorityFP, heads: map[string]WitnessReceipt{}}
}

func (w *memoryTestWitness) WitnessID() string { return w.id }

func (w *memoryTestWitness) ReadHead(_ context.Context, customerID, namespace string) (WitnessReceipt, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	key := customerID + "/" + namespace
	if head, ok := w.heads[key]; ok {
		return head, nil
	}
	return WitnessReceipt{WitnessID: w.id, AuthorityID: w.authorityID, AuthorityKeyFingerprint: w.authorityFP,
		CustomerID: customerID, Namespace: namespace, Sequence: -1, Digest: EmptyDigest, IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)}, nil
}

func (w *memoryTestWitness) Advance(_ context.Context, checkpoint RecoveryCheckpoint) (WitnessReceipt, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failNext {
		w.failNext = false
		return WitnessReceipt{}, errors.New("test-only injected witness acknowledgement failure")
	}
	event := checkpoint.Event
	key := event.CustomerID + "/" + event.Namespace
	current, exists := w.heads[key]
	if !exists {
		current = WitnessReceipt{WitnessID: w.id, AuthorityID: w.authorityID, AuthorityKeyFingerprint: w.authorityFP,
			CustomerID: event.CustomerID, Namespace: event.Namespace, Sequence: -1, Digest: EmptyDigest}
	}
	requested := WitnessCheckpoint{WitnessID: w.id, AuthorityID: w.authorityID, AuthorityKeyFingerprint: w.authorityFP,
		CustomerID: event.CustomerID, Namespace: event.Namespace, Sequence: event.Sequence, Digest: checkpoint.Digest,
		PreviousDigest: event.PreviousDigest, OperationID: event.OperationID, OperationSHA256: event.OperationSHA256}
	if err := VerifyWitnessAdvance(current, requested); err != nil {
		return WitnessReceipt{}, err
	}
	receipt := WitnessReceipt{WitnessID: w.id, AuthorityID: w.authorityID, AuthorityKeyFingerprint: w.authorityFP,
		CustomerID: event.CustomerID, Namespace: event.Namespace, Sequence: event.Sequence, Digest: checkpoint.Digest,
		PreviousDigest: event.PreviousDigest, OperationID: event.OperationID, OperationSHA256: event.OperationSHA256,
		IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	w.heads[key] = receipt
	return receipt, nil
}

// firstReadGateWitness deterministically holds one read after the caller has
// already captured its authority snapshot. A concurrent append can then move
// both durable heads before the delayed read resumes.
type firstReadGateWitness struct {
	base    CheckpointWitness
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *firstReadGateWitness) WitnessID() string { return w.base.WitnessID() }

func (w *firstReadGateWitness) ReadHead(ctx context.Context, customerID, namespace string) (WitnessReceipt, error) {
	blocked := false
	w.once.Do(func() {
		blocked = true
		close(w.started)
	})
	if blocked {
		select {
		case <-w.release:
		case <-ctx.Done():
			return WitnessReceipt{}, ctx.Err()
		}
	}
	return w.base.ReadHead(ctx, customerID, namespace)
}

func (w *firstReadGateWitness) Advance(ctx context.Context, checkpoint RecoveryCheckpoint) (WitnessReceipt, error) {
	return w.base.Advance(ctx, checkpoint)
}

func TestCanonicalJSONMatchesPythonRules(t *testing.T) {
	input := map[string]any{
		"z":      1,
		"a":      "https://example.internal/v2?x=1&y=<tag>",
		"nested": map[string]any{"b": true, "a": nil, "u": "café"},
		"list":   []any{json.Number("0"), json.Number("42"), "ok"},
	}
	got, err := CanonicalJSON(input)
	if err != nil {
		t.Fatalf("CanonicalJSON failed: %v", err)
	}
	want := `{"a":"https://example.internal/v2?x=1&y=<tag>","list":[0,42,"ok"],"nested":{"a":null,"b":true,"u":"café"},"z":1}` + "\n"
	if string(got) != want {
		t.Fatalf("canonical mismatch:\ngot:  %s\nwant: %s", string(got), want)
	}

	if _, err := CanonicalJSON(math.NaN()); err == nil {
		t.Fatal("expected error for NaN")
	}
	if _, err := CanonicalJSON(math.Inf(1)); err == nil {
		t.Fatal("expected error for +Inf")
	}
	if _, err := ParseStrictJSON([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("expected duplicate key error")
	}
	if _, err := ParseStrictJSON([]byte(`{"a":1} trailing`)); err == nil {
		t.Fatal("expected trailing token error")
	}
}

func TestCryptoSPKIFingerprintAndProtectedFiles(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	fp, err := SPKIFingerprint(pub)
	if err != nil {
		t.Fatalf("SPKIFingerprint: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal pub: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal priv: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})

	tmp := t.TempDir()
	pubPath := filepath.Join(tmp, "pub.pem")
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		t.Fatalf("write pub: %v", err)
	}
	if _, err := exec.LookPath("openssl"); err == nil {
		out, err := exec.Command("openssl", "pkey", "-pubin", "-in", pubPath, "-outform", "DER").Output()
		if err != nil {
			t.Fatalf("openssl pkey failed: %v", err)
		}
		if got := SHA256Hex(out); got != fp {
			t.Fatalf("SPKIFingerprint %s != openssl DER sha256 %s", fp, got)
		}
	}

	// Valid 0600 PKCS#8 PEM private key.
	privPath := filepath.Join(tmp, "priv.pem")
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		t.Fatalf("write priv: %v", err)
	}
	loadedPriv, loadedFP, err := LoadPrivateKeyFile(privPath, false)
	if err != nil {
		t.Fatalf("LoadPrivateKeyFile PEM: %v", err)
	}
	if loadedFP != fp || !bytes.Equal(loadedPriv, priv) {
		t.Fatal("loaded PEM private key mismatch")
	}

	// Valid 0600 base64 seed private key.
	seedPath := filepath.Join(tmp, "seed.b64")
	if err := os.WriteFile(seedPath, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}
	loadedSeedPriv, loadedSeedFP, err := LoadPrivateKeyFile(seedPath, false)
	if err != nil {
		t.Fatalf("LoadPrivateKeyFile seed: %v", err)
	}
	if loadedSeedFP != fp || !bytes.Equal(loadedSeedPriv, priv) {
		t.Fatal("loaded seed private key mismatch")
	}

	// Overly permissive mode must be rejected.
	loosePath := filepath.Join(tmp, "loose.pem")
	if err := os.WriteFile(loosePath, privPEM, 0o644); err != nil {
		t.Fatalf("write loose: %v", err)
	}
	if _, _, err := LoadPrivateKeyFile(loosePath, false); err == nil {
		t.Fatal("expected error for 0644 private key")
	}

	// Symlink must be rejected when allowProjectedSecret is false.
	linkPath := filepath.Join(tmp, "link.pem")
	if err := os.Symlink(privPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := LoadPrivateKeyFile(linkPath, false); err == nil {
		t.Fatal("expected symlink rejection without projected secret flag")
	}

	// Kubernetes projected Secret layout (..data -> ..ts/key.pem, mode 0440) succeeds when allowed.
	mountDir := filepath.Join(tmp, "secret-mount")
	dataDir := filepath.Join(mountDir, "..2026_11_30_12_00_00")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	realKey := filepath.Join(dataDir, "attestor.pem")
	if err := os.WriteFile(realKey, privPEM, 0o440); err != nil {
		t.Fatalf("write projected key: %v", err)
	}
	if err := os.Symlink("..2026_11_30_12_00_00", filepath.Join(mountDir, "..data")); err != nil {
		t.Fatalf("symlink ..data: %v", err)
	}
	projectedKey := filepath.Join(mountDir, "attestor.pem")
	if err := os.Symlink("..data/attestor.pem", projectedKey); err != nil {
		t.Fatalf("symlink projectedKey: %v", err)
	}
	if _, projFP, err := LoadPrivateKeyFile(projectedKey, true); err != nil || projFP != fp {
		t.Fatalf("expected projected secret load success, got fp=%s err=%v", projFP, err)
	}

	// Escaping symlink must STILL fail even when allowProjectedSecret is true.
	escapeLink := filepath.Join(mountDir, "escape.pem")
	if err := os.Symlink("../priv.pem", escapeLink); err != nil {
		t.Fatalf("symlink escape: %v", err)
	}
	if _, _, err := LoadPrivateKeyFile(escapeLink, true); err == nil {
		t.Fatal("expected escaping projected secret symlink rejection")
	}
}

func TestNewServerRejectsMissingRecoveryAuthority(t *testing.T) {
	_, attestorKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err := NewStore(pool, "test-backend", attestorKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(store, ServerConfig{}); err == nil || !strings.Contains(err.Error(), "recovery authority is mandatory") {
		t.Fatalf("serving must reject missing independent recovery authority, got %v", err)
	}
}

func TestNewServerRejectsRecoveryAuthorityKeyReusedAsConformanceRoot(t *testing.T) {
	_, attestorKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err := NewStore(pool, "test-backend", attestorKey, "")
	if err != nil {
		t.Fatal(err)
	}
	_, recoveryKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, productionRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recoveryPub := recoveryKey.Public().(ed25519.PublicKey)
	recoveryFP, err := SPKIFingerprint(recoveryPub)
	if err != nil {
		t.Fatal(err)
	}
	authority := &RecoveryAuthority{authorityID: "test-authority", fingerprint: recoveryFP}
	if err := authority.SetWitness(newMemoryTestWitness("test-witness", authority.authorityID, recoveryFP)); err != nil {
		t.Fatal(err)
	}
	if err := store.SetRecoveryAuthority(authority); err != nil {
		t.Fatal(err)
	}
	_, err = NewServer(store, ServerConfig{
		CustomerID: "test-customer", BackendIdentity: "test-backend", BearerToken: "test-bearer-token-long-enough",
		ProductionRootPubKey:  productionRoot.Public().(ed25519.PublicKey),
		ConformanceRootPubKey: recoveryPub,
	})
	if err == nil || !strings.Contains(err.Error(), "distinct from production and conformance") {
		t.Fatalf("recovery key reused as conformance root was accepted: %v", err)
	}
}

func TestStoreRejectsRecoveryAuthorityWithoutIndependentWitness(t *testing.T) {
	_, attestorKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err := NewStore(pool, "test-backend", attestorKey, "")
	if err != nil {
		t.Fatal(err)
	}
	_, authorityKey, _ := ed25519.GenerateKey(rand.Reader)
	public := authorityKey.Public().(ed25519.PublicKey)
	fingerprint, _ := SPKIFingerprint(public)
	authority := &RecoveryAuthority{authorityID: "test-authority", fingerprint: fingerprint}
	if err := store.SetRecoveryAuthority(authority); err == nil || !strings.Contains(err.Error(), "witness") {
		t.Fatalf("production store must reject an authority without independent witness: %v", err)
	}
}

func TestRecoveryAuthorityBindingRequiresRootSignatureAndFreshIdentity(t *testing.T) {
	rootPub, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authorityPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootFP, err := SPKIFingerprint(rootPub)
	if err != nil {
		t.Fatal(err)
	}
	authorityFP, err := SPKIFingerprint(authorityPub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 15, 0, 0, 0, time.UTC)
	fields := map[string]any{
		"schemaVersion": 2, "protocolVersion": recoveryBindingProtocol, "trustVersion": int64(1),
		"customerId": "kordex-internal-qualification", "backendIdentity": "kiqt-trust-state-ref-v1",
		"authorityId": "kiqt-recovery-authority-1", "authorityClusterId": "765611980000000001", "keyFingerprint": authorityFP, "rootFingerprint": rootFP,
		"issuedAt": now.Add(-time.Minute).Format(time.RFC3339), "expiresAt": now.Add(time.Hour).Format(time.RFC3339),
	}
	payload, err := CanonicalJSON(fields)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(rootKey, payload)
	got, err := VerifyRecoveryAuthorityBinding(payload, signature, rootPub, "kordex-internal-qualification", "kiqt-trust-state-ref-v1", now)
	if err != nil || got.TrustVersion != 1 || got.KeyFingerprint != authorityFP {
		t.Fatalf("valid binding rejected: %+v %v", got, err)
	}
	badSig := append([]byte(nil), signature...)
	badSig[0] ^= 0x80
	if _, err := VerifyRecoveryAuthorityBinding(payload, badSig, rootPub, "kordex-internal-qualification", "kiqt-trust-state-ref-v1", now); err == nil {
		t.Fatal("tampered signature accepted")
	}
	if _, err := VerifyRecoveryAuthorityBinding(payload, signature, rootPub, "another-customer", "kiqt-trust-state-ref-v1", now); err == nil {
		t.Fatal("binding replayed for another customer")
	}
	wrongCluster := map[string]any{}
	for k, v := range fields {
		wrongCluster[k] = v
	}
	wrongCluster["authorityClusterId"] = "not-a-postgres-system-identifier"
	wrongClusterPayload, _ := CanonicalJSON(wrongCluster)
	if _, err := VerifyRecoveryAuthorityBinding(wrongClusterPayload, ed25519.Sign(rootKey, wrongClusterPayload), rootPub, "kordex-internal-qualification", "kiqt-trust-state-ref-v1", now); err == nil {
		t.Fatal("malformed authority cluster identity accepted")
	}
	expired := map[string]any{}
	for k, v := range fields {
		expired[k] = v
	}
	expired["expiresAt"] = now.Add(-time.Second).Format(time.RFC3339)
	expiredPayload, _ := CanonicalJSON(expired)
	if _, err := VerifyRecoveryAuthorityBinding(expiredPayload, ed25519.Sign(rootKey, expiredPayload), rootPub, "kordex-internal-qualification", "kiqt-trust-state-ref-v1", now); err == nil {
		t.Fatal("expired binding accepted")
	}
}

func TestRecoveryAuthorityBindingExpiryIsRecheckedDuringRuntime(t *testing.T) {
	authority := &RecoveryAuthority{validUntil: time.Now().UTC().Add(-time.Second)}
	if err := authority.checkBindingFresh(); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired binding remained usable at runtime: %v", err)
	}
}

func TestPostgresEndToEndProtocolV2(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("KORDEX_TEST_DATABASE_URL"))
	recoveryDBURL := strings.TrimSpace(os.Getenv("KORDEX_RECOVERY_TEST_DATABASE_URL"))
	witnessDBURL := strings.TrimSpace(os.Getenv("KORDEX_WITNESS_TEST_DATABASE_URL"))
	if dbURL == "" || recoveryDBURL == "" || witnessDBURL == "" {
		t.Skip("KORDEX_TEST_DATABASE_URL, KORDEX_RECOVERY_TEST_DATABASE_URL, and KORDEX_WITNESS_TEST_DATABASE_URL are required for independent real PostgreSQL integration tests")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()
	recoveryPool, err := pgxpool.New(ctx, recoveryDBURL)
	if err != nil {
		t.Fatalf("recovery pgxpool.New: %v", err)
	}
	defer recoveryPool.Close()
	witnessPool, err := pgxpool.New(ctx, witnessDBURL)
	if err != nil {
		t.Fatalf("witness pgxpool.New: %v", err)
	}
	defer witnessPool.Close()
	operationalSystemID, err := postgresSystemIdentifier(ctx, pool)
	if err != nil {
		t.Fatalf("read operational PostgreSQL system identifier: %v", err)
	}
	recoverySystemID, err := postgresSystemIdentifier(ctx, recoveryPool)
	if err != nil {
		t.Fatalf("read recovery PostgreSQL system identifier: %v", err)
	}
	witnessSystemID, err := postgresSystemIdentifier(ctx, witnessPool)
	if err != nil {
		t.Fatalf("read witness PostgreSQL system identifier: %v", err)
	}
	if operationalSystemID == recoverySystemID || operationalSystemID == witnessSystemID || recoverySystemID == witnessSystemID {
		t.Fatal("operational, recovery-authority, and witness test databases must be separate PostgreSQL clusters")
	}
	var oldLockA, oldLockB, framedLockA, framedLockB int64
	if err := recoveryPool.QueryRow(ctx, `SELECT hashtextextended($1 || ':' || $2, 917331),
hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 917331)`, "tenant:org", "space").Scan(&oldLockA, &framedLockA); err != nil {
		t.Fatalf("compute recovery lock key A: %v", err)
	}
	if err := recoveryPool.QueryRow(ctx, `SELECT hashtextextended($1 || ':' || $2, 917331),
hashtextextended(length($1)::text || ':' || $1 || ':' || $2, 917331)`, "tenant", "org:space").Scan(&oldLockB, &framedLockB); err != nil {
		t.Fatalf("compute recovery lock key B: %v", err)
	}
	if oldLockA != oldLockB {
		t.Fatal("test cases no longer collide under the old ambiguous advisory-lock key")
	}
	if framedLockA == framedLockB {
		t.Fatal("length-prefixed recovery advisory-lock key still collides for delimiter-bearing identities")
	}

	// Clean any prior test tables in isolated test DB.
	for _, stmt := range []string{
		`DROP TABLE IF EXISTS trust_state_operation_resolution_audit`,
		`DROP TABLE IF EXISTS trust_state_operations`,
		`DROP TABLE IF EXISTS trust_state_audit_log`,
		`DROP TABLE IF EXISTS trust_state_generations`,
		`DROP TABLE IF EXISTS trust_state_heads`,
		`DROP TABLE IF EXISTS trust_state_schema_migrations`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("cleanup %s: %v", stmt, err)
		}
	}
	for _, stmt := range []string{
		`DROP TABLE IF EXISTS kordex_test_witness_events`,
		`DROP TABLE IF EXISTS kordex_test_witness_heads`,
	} {
		if _, err := witnessPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("witness cleanup %s: %v", stmt, err)
		}
	}
	for _, stmt := range []string{
		`DROP TABLE IF EXISTS kordex_recovery_events`,
		`DROP TABLE IF EXISTS kordex_recovery_heads`,
		`DROP TABLE IF EXISTS kordex_recovery_schema_migrations`,
	} {
		if _, err := recoveryPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("recovery cleanup %s: %v", stmt, err)
		}
	}

	attestorPub, attestorPriv, _ := ed25519.GenerateKey(rand.Reader)
	prodRootPub, prodRootPriv, _ := ed25519.GenerateKey(rand.Reader)
	confRootPub, confRootPriv, _ := ed25519.GenerateKey(rand.Reader)
	attestorFP, _ := SPKIFingerprint(attestorPub)
	prodRootFP, _ := SPKIFingerprint(prodRootPub)
	confRootFP, _ := SPKIFingerprint(confRootPub)

	store, err := NewStore(pool, "kiqt-trust-state-ref-v1", attestorPriv, attestorFP)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Concurrent replica startup must serialize schema migration and commit one
	// complete migration history without duplicate DDL or version rows.
	migrationPeer, err := NewStore(pool, "kiqt-trust-state-migration-peer", attestorPriv, attestorFP)
	if err != nil {
		t.Fatalf("NewStore migration peer: %v", err)
	}
	startMigrations := make(chan struct{})
	migrationErrors := make(chan error, 2)
	var migrationWG sync.WaitGroup
	for _, candidate := range []*Store{store, migrationPeer} {
		migrationWG.Add(1)
		go func(candidate *Store) {
			defer migrationWG.Done()
			<-startMigrations
			migrationErrors <- candidate.ApplyMigrations(ctx)
		}(candidate)
	}
	close(startMigrations)
	migrationWG.Wait()
	close(migrationErrors)
	for err := range migrationErrors {
		if err != nil {
			t.Fatalf("concurrent ApplyMigrations: %v", err)
		}
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("ApplyMigrations idempotency: %v", err)
	}
	_, recoveryPriv, _ := ed25519.GenerateKey(rand.Reader)
	recoveryFP, _ := SPKIFingerprint(recoveryPriv.Public().(ed25519.PublicKey))
	if _, err := NewRecoveryAuthority(ctx, pool, pool, "same-cluster-rejected", "765611980000000001", recoveryFP, 1, time.Now().Add(24*time.Hour), recoveryPriv); err == nil {
		t.Fatal("recovery authority must reject the operational PostgreSQL cluster")
	}
	authorityClusterID, err := postgresSystemIdentifier(ctx, recoveryPool)
	if err != nil {
		t.Fatalf("read recovery PostgreSQL system identifier: %v", err)
	}
	if _, err := NewRecoveryAuthority(ctx, pool, recoveryPool, "wrong-authority-cluster-rejected", authorityClusterID+"1", recoveryFP, 1, time.Now().Add(24*time.Hour), recoveryPriv); err == nil {
		t.Fatal("authority cluster replacement must be rejected against the root-authorized identity")
	}
	recovery, err := NewRecoveryAuthority(ctx, pool, recoveryPool, "kiqt-recovery-authority-test", authorityClusterID, recoveryFP, 1, time.Now().Add(24*time.Hour), recoveryPriv)
	if err != nil {
		t.Fatalf("NewRecoveryAuthority: %v", err)
	}
	_, witnessPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	testWitness := newPostgresTestWitness(ctx, t, witnessPool, "kiqt-independent-witness-test", "kiqt-recovery-authority-test",
		recovery.publicKey, recoveryFP, witnessPrivate)
	if err := recovery.SetWitness(testWitness); err != nil {
		t.Fatalf("set test-only witness: %v", err)
	}
	recoveryPeer, err := NewRecoveryAuthority(ctx, pool, recoveryPool, "kiqt-recovery-authority-test", authorityClusterID, recoveryFP, 1, time.Now().Add(24*time.Hour), recoveryPriv)
	if err != nil {
		t.Fatalf("NewRecoveryAuthority migration peer: %v", err)
	}
	startAuthorityMigrations := make(chan struct{})
	authorityMigrationErrors := make(chan error, 2)
	var authorityMigrationWG sync.WaitGroup
	for _, candidate := range []*RecoveryAuthority{recovery, recoveryPeer} {
		authorityMigrationWG.Add(1)
		go func(candidate *RecoveryAuthority) {
			defer authorityMigrationWG.Done()
			<-startAuthorityMigrations
			authorityMigrationErrors <- candidate.ApplyMigrations(ctx)
		}(candidate)
	}
	close(startAuthorityMigrations)
	authorityMigrationWG.Wait()
	close(authorityMigrationErrors)
	for err := range authorityMigrationErrors {
		if err != nil {
			t.Fatalf("concurrent recovery authority migration: %v", err)
		}
	}
	if err := store.SetRecoveryAuthority(recovery); err != nil {
		t.Fatalf("SetRecoveryAuthority: %v", err)
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("ApplyMigrations #2: %v", err)
	}

	const (
		customerID = "kordex-internal-qualification"
		backendID  = "kiqt-trust-state-ref-v1"
		prodNS     = "kordex-prod-trust"
		confNS     = "kordex-conformance-integration-test"
		token      = "kordex-test-bearer-token-0123456789abcdef"
	)

	// A replica can read authority sequence 0, pause before reading the
	// witness, and resume after another replica has durably advanced both to 1.
	// This is concurrent progress, not a database restore; refresh the
	// authoritative snapshot before classifying witness-ahead as rollback.
	const concurrentWitnessNS = "kordex-concurrent-witness-read"
	emptyHead := HeadRecord{CustomerID: customerID, Namespace: concurrentWitnessNS, Sequence: 0,
		ConfigurationSHA256: EmptyDigest, RootFingerprint: EmptyDigest, RootSignatureSHA256: EmptyDigest}
	genesis, err := recovery.InitializeNamespace(ctx, customerID, concurrentWitnessNS, emptyHead)
	if err != nil {
		t.Fatalf("initialize concurrent witness namespace: %v", err)
	}
	gatedWitness := &firstReadGateWitness{base: testWitness, started: make(chan struct{}), release: make(chan struct{})}
	if err := recovery.SetWitness(gatedWitness); err != nil {
		t.Fatalf("gate witness read: %v", err)
	}
	// Use a second authority instance over the same durable stores to model two
	// service replicas racing a checkpoint read and witness advancement.
	recoveryReplica, err := NewRecoveryAuthority(ctx, pool, recoveryPool, recovery.authorityID, authorityClusterID,
		recoveryFP, 1, time.Now().Add(24*time.Hour), recoveryPriv)
	if err != nil {
		t.Fatalf("construct second recovery-authority replica: %v", err)
	}
	if err := recoveryReplica.SetWitness(testWitness); err != nil {
		t.Fatalf("attach independent replica witness client: %v", err)
	}
	checkpointResult := make(chan struct {
		checkpoint RecoveryCheckpoint
		err        error
	}, 1)
	go func() {
		checkpoint, err := recovery.Checkpoint(ctx, customerID, concurrentWitnessNS)
		checkpointResult <- struct {
			checkpoint RecoveryCheckpoint
			err        error
		}{checkpoint: checkpoint, err: err}
	}()
	select {
	case <-gatedWitness.started:
	case <-time.After(5 * time.Second):
		close(gatedWitness.release)
		t.Fatal("checkpoint did not reach the gated witness read")
	}
	releaseGatedRead := sync.OnceFunc(func() { close(gatedWitness.release) })
	defer releaseGatedRead()
	operation := CASCommand{CustomerID: customerID, Namespace: concurrentWitnessNS,
		TransitionID: "concurrent-witness-advance", RequestID: strings.Repeat("f", 64), NewSequence: 1,
		NewConfigurationSHA256: strings.Repeat("d", 64), RootFingerprint: prodRootFP,
		RootSignatureSHA256: strings.Repeat("e", 64)}
	operationSHA := SHA256Hex([]byte("deterministic concurrent witness advancement"))
	concurrentEvent := makeRecoveryEvent(recoveryReplica.authorityID, recoveryReplica.clusterID, recoveryReplica.fingerprint,
		recoveryReplica.trustVersion, 1, genesis.Digest, operation, operationSHA, "rejected", emptyHead, time.Now().UTC())
	concurrentCheckpoint, err := recoveryReplica.signEvent(ctx, concurrentEvent)
	if err != nil {
		t.Fatalf("sign concurrent witness advancement: %v", err)
	}
	if err := recoveryReplica.Append(ctx, concurrentCheckpoint); err != nil {
		t.Fatalf("advance authority and witness from concurrent replica during stale checkpoint read: %v", err)
	}
	releaseGatedRead()
	select {
	case result := <-checkpointResult:
		if result.err != nil || result.checkpoint.Event.Sequence != 1 || result.checkpoint.Digest != concurrentCheckpoint.Digest {
			t.Fatalf("concurrent checkpoint should refresh and accept the current authority head: sequence=%d err=%v",
				result.checkpoint.Event.Sequence, result.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not finish after releasing the witness read")
	}
	if err := recovery.SetWitness(testWitness); err != nil {
		t.Fatalf("restore base witness after concurrency regression: %v", err)
	}

	// Generate real mTLS PKI (CA + server + authorized client + unauthorized client).
	pki := generateTestPKI(t, "kordex-trust-client")

	srvHandler, err := NewServer(store, ServerConfig{
		CustomerID:            customerID,
		BackendIdentity:       backendID,
		AllowedNamespaces:     []string{prodNS},
		ProductionRootPubKey:  prodRootPub,
		ConformanceRootPubKey: confRootPub,
		BearerToken:           token,
		RequireClientCert:     true,
		AllowedClientSubjects: []string{"kordex-trust-client"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	startServer := func(h http.Handler) *httptest.Server {
		ts := httptest.NewUnstartedServer(h)
		ts.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.VerifyClientCertIfGiven,
		}
		ts.StartTLS()
		return ts
	}

	ts := startServer(srvHandler)
	defer ts.Close()

	authClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      pki.caPool,
				Certificates: []tls.Certificate{pki.clientCert},
			},
		},
	}
	noCertClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pki.caPool},
		},
	}
	wrongSubjClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      pki.caPool,
				Certificates: []tls.Certificate{pki.otherClientCert},
			},
		},
	}

	postJSON := func(c *http.Client, path string, bearer string, body map[string]any) (int, []byte) {
		t.Helper()
		raw, err := CanonicalJSON(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	verifySignedReceipt := func(raw []byte, expectedAction, expectedNS, expectedReqID string) map[string]any {
		t.Helper()
		val, err := ParseStrictJSON(raw)
		if err != nil {
			t.Fatalf("parse receipt: %v (raw=%s)", err, string(raw))
		}
		obj := val.(map[string]any)
		sigHex, _ := obj["signature"].(string)
		sigBytes, err := hex.DecodeString(sigHex)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			t.Fatalf("invalid receipt signature hex: %q", sigHex)
		}
		unsigned := make(map[string]any, len(obj)-1)
		for k, v := range obj {
			if k != "signature" {
				unsigned[k] = v
			}
		}
		canon, err := CanonicalJSON(unsigned)
		if err != nil {
			t.Fatalf("canonicalize unsigned receipt: %v", err)
		}
		if !ed25519.Verify(attestorPub, canon, sigBytes) {
			t.Fatalf("receipt Ed25519 signature verification failed")
		}
		if obj["action"] != expectedAction || obj["namespace"] != expectedNS || obj["requestId"] != expectedReqID {
			t.Fatalf("receipt field mismatch: %v", obj)
		}
		if obj["durable"] != true || obj["attestationFingerprint"] != attestorFP {
			t.Fatalf("receipt durability/attestation mismatch: %v", obj)
		}
		return obj
	}
	verifyOperationReceipt := func(raw []byte, expectedNS, expectedOperationID, expectedOperationSHA, expectedReqID string) map[string]any {
		t.Helper()
		val, err := ParseStrictJSON(raw)
		if err != nil {
			t.Fatalf("parse operation receipt: %v (raw=%s)", err, string(raw))
		}
		obj := val.(map[string]any)
		sigHex, _ := obj["signature"].(string)
		sigBytes, err := hex.DecodeString(sigHex)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			t.Fatalf("invalid operation signature hex: %q", sigHex)
		}
		unsigned := make(map[string]any, len(obj)-1)
		for k, v := range obj {
			if k != "signature" {
				unsigned[k] = v
			}
		}
		canon, err := CanonicalJSON(unsigned)
		if err != nil || !ed25519.Verify(attestorPub, canon, sigBytes) {
			t.Fatalf("operation receipt signature verification failed: %v", err)
		}
		if obj["protocolVersion"] != OperationProtocolVersion || obj["action"] != "resolve-operation" ||
			obj["namespace"] != expectedNS || obj["operationId"] != expectedOperationID ||
			obj["operationSha256"] != expectedOperationSHA || obj["requestId"] != expectedReqID || obj["durable"] != true {
			t.Fatalf("operation receipt field mismatch: %v", obj)
		}
		return obj
	}

	randomHex32 := func() string {
		var b [32]byte
		_, _ = rand.Read(b[:])
		return hex.EncodeToString(b[:])
	}

	makeDoc := func(ns string, seq int64, payload string) (map[string]any, string) {
		doc := map[string]any{
			"schemaVersion": 1,
			"customerId":    customerID,
			"sequence":      seq,
			"trustState": map[string]any{
				"backendIdentity": backendID,
				"namespace":       ns,
			},
			"payload": payload,
		}
		raw, err := CanonicalJSON(doc)
		if err != nil {
			t.Fatalf("CanonicalJSON doc: %v", err)
		}
		return doc, SHA256Hex(raw)
	}

	makeCASReq := func(ns string, expSeq int64, expDigest string, newSeq int64, doc map[string]any, rootPriv ed25519.PrivateKey, rootFP string) (map[string]any, string, string) {
		raw, _ := CanonicalJSON(doc)
		digest := SHA256Hex(raw)
		sig := ed25519.Sign(rootPriv, raw)
		reqID := randomHex32()
		transID := SHA256Hex([]byte(fmt.Sprintf("%s:%d:%s", ns, newSeq, digest)))[:32]
		return map[string]any{
			"schemaVersion":               1,
			"protocolVersion":             ProtocolVersion,
			"action":                      "compare-and-swap",
			"customerId":                  customerID,
			"backendIdentity":             backendID,
			"namespace":                   ns,
			"transitionId":                transID,
			"requestId":                   reqID,
			"expectedSequence":            expSeq,
			"expectedConfigurationSha256": expDigest,
			"newSequence":                 newSeq,
			"newConfigurationSha256":      digest,
			"configuration":               doc,
			"rootFingerprint":             rootFP,
			"rootSignatureSha256":         SHA256Hex(sig),
			"rootSignature":               hex.EncodeToString(sig),
		}, reqID, digest
	}
	operationSHAForCAS := func(request map[string]any) string {
		t.Helper()
		expectedSequence, _ := asInt64(request["expectedSequence"])
		newSequence, _ := asInt64(request["newSequence"])
		configuration, err := CanonicalJSON(request["configuration"])
		if err != nil {
			t.Fatalf("canonicalize CAS configuration: %v", err)
		}
		cmd := CASCommand{
			CustomerID: request["customerId"].(string), Namespace: request["namespace"].(string),
			TransitionID: request["transitionId"].(string), ExpectedSequence: expectedSequence,
			ExpectedConfigurationSHA256: request["expectedConfigurationSha256"].(string),
			NewSequence:                 newSequence, NewConfigurationSHA256: request["newConfigurationSha256"].(string),
			CanonicalConfigJSON: string(configuration), RootFingerprint: request["rootFingerprint"].(string),
			RootSignatureSHA256: request["rootSignatureSha256"].(string), RootSignatureHex: request["rootSignature"].(string),
		}
		sha, err := CASOperationSHA256(backendID, cmd)
		if err != nil {
			t.Fatalf("CASOperationSHA256: %v", err)
		}
		return sha
	}

	// 1. Health & readiness work without client cert (kubelet probe compatibility).
	if err := store.VerifyRecoveryAuthority(ctx, []string{prodNS}, customerID); err != nil {
		t.Fatalf("initial recovery authority verification: %v", err)
	}
	resp, err := noCertClient.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz failed: err=%v status=%v", err, resp)
	}
	resp.Body.Close()
	resp, err = noCertClient.Get(ts.URL + "/readyz")
	if err != nil || resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("/readyz failed: err=%v status=%v body=%s", err, resp, raw)
	}
	resp.Body.Close()

	// 2. Authentication failures (missing mTLS cert, unauthorized mTLS CN, missing/wrong Bearer token).
	readReq := func(ns, reqID string) map[string]any {
		return map[string]any{
			"schemaVersion":   1,
			"protocolVersion": ProtocolVersion,
			"action":          "read-state",
			"customerId":      customerID,
			"backendIdentity": backendID,
			"namespace":       ns,
			"transitionId":    "trans-init-0001",
			"requestId":       reqID,
		}
	}
	if code, _ := postJSON(noCertClient, "/v2/trust-state/read", token, readReq(prodNS, randomHex32())); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without mTLS cert, got %d", code)
	}
	if code, _ := postJSON(wrongSubjClient, "/v2/trust-state/read", token, readReq(prodNS, randomHex32())); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with unauthorized client subject, got %d", code)
	}
	if code, _ := postJSON(authClient, "/v2/trust-state/read", "", readReq(prodNS, randomHex32())); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", code)
	}
	if code, _ := postJSON(authClient, "/v2/trust-state/read", "wrong-token-0123456789abcdef", readReq(prodNS, randomHex32())); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong Bearer token, got %d", code)
	}

	// 3. Initial empty read returns sequence=0 and valid Ed25519 signature.
	reqID0 := randomHex32()
	code, raw := postJSON(authClient, "/v2/trust-state/read", token, readReq(prodNS, reqID0))
	if code != http.StatusOK {
		t.Fatalf("initial read failed: %d %s", code, string(raw))
	}
	r0 := verifySignedReceipt(raw, "read-state", prodNS, reqID0)
	if seq, _ := asInt64(r0["sequence"]); seq != 0 || r0["configurationSha256"] != EmptyDigest {
		t.Fatalf("expected empty sequence 0, got %v", r0)
	}

	// 4. Namespace isolation and cross-root signature rejection.
	if code, _ := postJSON(authClient, "/v2/trust-state/read", token, readReq("unconfigured-ns", randomHex32())); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unconfigured namespace, got %d", code)
	}
	doc1, digest1 := makeDoc(prodNS, 1, "gen-1-prod")
	crossRootCAS, _, _ := makeCASReq(prodNS, 0, EmptyDigest, 1, doc1, confRootPriv, confRootFP)
	if code, _ := postJSON(authClient, "/v2/trust-state/cas", token, crossRootCAS); code != http.StatusForbidden {
		t.Fatalf("expected 403 when signing prod namespace with conformance root, got %d", code)
	}
	confDoc1, _ := makeDoc(confNS, 1, "gen-1-conf")
	prodOnConfCAS, _, _ := makeCASReq(confNS, 0, EmptyDigest, 1, confDoc1, prodRootPriv, prodRootFP)
	if code, _ := postJSON(authClient, "/v2/trust-state/cas", token, prodOnConfCAS); code != http.StatusForbidden {
		t.Fatalf("expected 403 when signing conformance namespace with production root, got %d", code)
	}
	badSigCAS, _, _ := makeCASReq(prodNS, 0, EmptyDigest, 1, doc1, prodRootPriv, prodRootFP)
	badSig := make([]byte, 64)
	badSigCAS["rootSignature"] = hex.EncodeToString(badSig)
	badSigCAS["rootSignatureSha256"] = SHA256Hex(badSig)
	if code, _ := postJSON(authClient, "/v2/trust-state/cas", token, badSigCAS); code != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid root signature, got %d", code)
	}

	// 5. Concurrent CAS (12 goroutines racing 0 -> 1): exactly 1 committed, 11 conflict, all unique auditIds.
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		committed int
		conflicts int
		auditIDs  = map[string]bool{}
	)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			casReq, casReqID, _ := makeCASReq(prodNS, 0, EmptyDigest, 1, doc1, prodRootPriv, prodRootFP)
			status, body := postJSON(authClient, "/v2/trust-state/cas", token, casReq)
			if status != http.StatusOK {
				t.Errorf("concurrent CAS HTTP %d: %s", status, string(body))
				return
			}
			rec := verifySignedReceipt(body, "compare-and-swap", prodNS, casReqID)
			mu.Lock()
			defer mu.Unlock()
			aid := rec["auditId"].(string)
			if auditIDs[aid] {
				t.Errorf("duplicate auditId: %s", aid)
			}
			auditIDs[aid] = true
			if rec["configurationSha256"] != digest1 {
				t.Errorf("unexpected digest %v != %s", rec["configurationSha256"], digest1)
			}
			switch rec["status"] {
			case "committed":
				committed++
			case "conflict":
				conflicts++
			default:
				t.Errorf("unexpected CAS status: %v", rec["status"])
			}
		}()
	}
	wg.Wait()
	if committed != 1 || conflicts != 11 {
		t.Fatalf("expected 1 committed and 11 conflicts, got committed=%d conflicts=%d", committed, conflicts)
	}

	// 6. Conflicting same-sequence different-digest CAS returns signed conflict without mutating state.
	altDoc1, _ := makeDoc(prodNS, 1, "gen-1-conflict")
	altCAS, altReqID, _ := makeCASReq(prodNS, 1, digest1, 1, altDoc1, prodRootPriv, prodRootFP)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, altCAS)
	if code != http.StatusOK {
		t.Fatalf("same-seq conflict CAS HTTP %d: %s", code, string(raw))
	}
	rc := verifySignedReceipt(raw, "compare-and-swap", prodNS, altReqID)
	if rc["status"] != "conflict" || rc["configurationSha256"] != digest1 {
		t.Fatalf("expected conflict preserving digest1, got %v", rc)
	}

	// 7. Sequence skip (1 -> 3) returns signed conflict without mutating state.
	doc3Skip, _ := makeDoc(prodNS, 3, "gen-3-skip")
	skipCAS, skipReqID, _ := makeCASReq(prodNS, 1, digest1, 3, doc3Skip, prodRootPriv, prodRootFP)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, skipCAS)
	if code != http.StatusOK {
		t.Fatalf("skip CAS HTTP %d: %s", code, string(raw))
	}
	rs := verifySignedReceipt(raw, "compare-and-swap", prodNS, skipReqID)
	if rs["status"] != "conflict" {
		t.Fatalf("expected conflict on sequence skip, got %v", rs)
	}

	// 8. Valid advance 1 -> 2, and isolated conformance namespace stays independent at 0 -> 1.
	doc2, digest2 := makeDoc(prodNS, 2, "gen-2-prod")
	cas2, cas2ReqID, _ := makeCASReq(prodNS, 1, digest1, 2, doc2, prodRootPriv, prodRootFP)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, cas2)
	if code != http.StatusOK {
		t.Fatalf("CAS 1->2 HTTP %d: %s", code, string(raw))
	}
	r2 := verifySignedReceipt(raw, "compare-and-swap", prodNS, cas2ReqID)
	if r2["status"] != "committed" || r2["configurationSha256"] != digest2 {
		t.Fatalf("expected committed seq 2, got %v", r2)
	}
	confCAS1, confReqID, confDigest1 := makeCASReq(confNS, 0, EmptyDigest, 1, confDoc1, confRootPriv, confRootFP)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, confCAS1)
	if code != http.StatusOK {
		t.Fatalf("conformance CAS 0->1 HTTP %d: %s", code, string(raw))
	}
	rConf := verifySignedReceipt(raw, "compare-and-swap", confNS, confReqID)
	if rConf["status"] != "committed" || rConf["configurationSha256"] != confDigest1 {
		t.Fatalf("expected conformance committed seq 1, got %v", rConf)
	}

	// 9. Reusing generation 1's stable operation ID with a different expected
	// head is rejected rather than conflated with the earlier successful intent.
	rbCAS, rbReqID, _ := makeCASReq(prodNS, 2, digest2, 1, doc1, prodRootPriv, prodRootFP)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, rbCAS)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 when a stable operation identity is reused with another payload; got %d %s (request %s)", code, string(raw), rbReqID)
	}

	// 10. Service restart durability: tear down server and pool, reconnect fresh, verify seq 2 + audit log intact.
	ts.Close()
	pool.Close()

	pool2, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("reconnect pgxpool: %v", err)
	}
	defer pool2.Close()
	store2, err := NewStore(pool2, backendID, attestorPriv, attestorFP)
	if err != nil {
		t.Fatalf("NewStore after restart: %v", err)
	}
	if err := store2.SetRecoveryAuthority(recovery); err != nil {
		t.Fatalf("SetRecoveryAuthority after restart: %v", err)
	}
	floors := []RecoveryFloor{{
		CustomerID:                  customerID,
		Namespace:                   prodNS,
		MinSequence:                 2,
		ExpectedConfigurationSHA256: digest2,
		ExpectedRootFingerprint:     prodRootFP,
	}}
	if err := store2.SetRecoveryFloors(floors); err != nil {
		t.Fatalf("SetRecoveryFloors: %v", err)
	}
	if err := store2.VerifyRecoveryFloors(ctx, floors); err != nil {
		t.Fatalf("VerifyRecoveryFloors should pass at seq 2: %v", err)
	}
	srv2, err := NewServer(store2, ServerConfig{
		CustomerID:            customerID,
		BackendIdentity:       backendID,
		AllowedNamespaces:     []string{prodNS},
		ProductionRootPubKey:  prodRootPub,
		ConformanceRootPubKey: confRootPub,
		BearerToken:           token,
		RequireClientCert:     true,
		AllowedClientSubjects: []string{"kordex-trust-client"},
		RecoveryFloors:        floors,
	})
	if err != nil {
		t.Fatalf("NewServer after restart: %v", err)
	}
	ts = startServer(srv2)
	defer ts.Close()

	afterRestartReqID := randomHex32()
	code, raw = postJSON(authClient, "/v2/trust-state/read", token, readReq(prodNS, afterRestartReqID))
	if code != http.StatusOK {
		t.Fatalf("read after restart failed: %d %s", code, string(raw))
	}
	rRestart := verifySignedReceipt(raw, "read-state", prodNS, afterRestartReqID)
	if seq, _ := asInt64(rRestart["sequence"]); seq != 2 || rRestart["configurationSha256"] != digest2 {
		t.Fatalf("expected seq 2 after restart, got %v", rRestart)
	}

	// 11. A commits generation 1 and loses its response; the service restarts,
	// B commits generation 2, then A resolves its exact durable historical result.
	const lostAckNS = "kordex-conformance-lost-ack"
	lostDoc1, lostDigest1 := makeDoc(lostAckNS, 1, "lost-ack-A")
	genesisRequest := randomHex32()
	code, raw = postJSON(authClient, "/v2/trust-state/read", token, readReq(lostAckNS, genesisRequest))
	genesisReceipt := verifySignedReceipt(raw, "read-state", lostAckNS, genesisRequest)
	genesisSequence, _ := asInt64(genesisReceipt["sequence"])
	if code != http.StatusOK || genesisSequence != 0 {
		t.Fatalf("initialize lost-ack namespace before witness fault injection: status=%d body=%s", code, string(raw))
	}
	casA, requestA, _ := makeCASReq(lostAckNS, 0, EmptyDigest, 1, lostDoc1, confRootPriv, confRootFP)
	opA, opASHA := casA["transitionId"].(string), operationSHAForCAS(casA)
	testWitness.failNextAck.Store(true)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, casA)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("operation A must withhold a success receipt when witness advancement is not acknowledged, got status=%d body=%s", code, string(raw))
	}
	// The witness PostgreSQL commit precedes the simulated lost response. Build
	// a fresh adapter object over the third cluster to model witness process restart.
	testWitness = newPostgresTestWitness(ctx, t, witnessPool, "kiqt-independent-witness-test", "kiqt-recovery-authority-test",
		recovery.publicKey, recoveryFP, witnessPrivate)
	if err := recovery.SetWitness(testWitness); err != nil {
		t.Fatalf("reattach witness after simulated restart: %v", err)
	}
	witnessAfterLostAck, err := testWitness.ReadHead(ctx, customerID, lostAckNS)
	if err != nil || witnessAfterLostAck.Sequence != 1 || witnessAfterLostAck.OperationID != opA || witnessAfterLostAck.Digest == EmptyDigest {
		t.Fatalf("third PostgreSQL witness did not retain A's committed checkpoint after lost response/restart: receipt=%+v err=%v", witnessAfterLostAck, err)
	}
	if err := testWitness.verifyReceiptForTest(witnessAfterLostAck); err != nil {
		t.Fatalf("persisted witness receipt failed signature verification: %v", err)
	}
	ts.Close()
	pool2.Close()
	pool3, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("reconnect PostgreSQL before operation reconciliation: %v", err)
	}
	defer pool3.Close()
	store3, err := NewStore(pool3, backendID, attestorPriv, attestorFP)
	if err != nil {
		t.Fatalf("NewStore before operation reconciliation: %v", err)
	}
	if err := store3.SetRecoveryAuthority(recovery); err != nil {
		t.Fatalf("SetRecoveryAuthority before operation reconciliation: %v", err)
	}
	if err := store3.ApplyMigrations(ctx); err != nil {
		t.Fatalf("ApplyMigrations after restart: %v", err)
	}
	if err := store3.SetRecoveryFloors(floors); err != nil {
		t.Fatalf("SetRecoveryFloors after restart: %v", err)
	}
	srv3, err := NewServer(store3, ServerConfig{
		CustomerID: customerID, BackendIdentity: backendID, AllowedNamespaces: []string{prodNS},
		ProductionRootPubKey: prodRootPub, ConformanceRootPubKey: confRootPub,
		BearerToken: token, RequireClientCert: true, AllowedClientSubjects: []string{"kordex-trust-client"},
		RecoveryFloors: floors,
	})
	if err != nil {
		t.Fatalf("NewServer before operation reconciliation: %v", err)
	}
	ts = startServer(srv3)
	lostDoc2, lostDigest2 := makeDoc(lostAckNS, 2, "lost-ack-B")
	casB, requestB, _ := makeCASReq(lostAckNS, 1, lostDigest1, 2, lostDoc2, confRootPriv, confRootFP)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, casB)
	if code != http.StatusOK || verifySignedReceipt(raw, "compare-and-swap", lostAckNS, requestB)["configurationSha256"] != lostDigest2 {
		t.Fatalf("operation B should advance after A: status=%d body=%s", code, string(raw))
	}
	casAReplay := make(map[string]any, len(casA))
	for key, value := range casA {
		casAReplay[key] = value
	}
	casAReplayRequest := randomHex32()
	casAReplay["requestId"] = casAReplayRequest
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, casAReplay)
	if code != http.StatusOK {
		t.Fatalf("replayed operation A must return a signed conflict, got %d %s", code, string(raw))
	}
	replayReceipt := verifySignedReceipt(raw, "compare-and-swap", lostAckNS, casAReplayRequest)
	replaySequence, _ := asInt64(replayReceipt["sequence"])
	if replayReceipt["status"] != "conflict" || replaySequence != 2 ||
		replayReceipt["configurationSha256"] != lostDigest2 {
		t.Fatalf("replayed operation A must not report stale success or alter B: %v", replayReceipt)
	}
	resolveRequest := randomHex32()
	resolveBody := map[string]any{
		"schemaVersion": 1, "protocolVersion": OperationProtocolVersion, "action": "resolve-operation",
		"customerId": customerID, "backendIdentity": backendID, "namespace": lostAckNS,
		"operationId": opA, "operationSha256": opASHA, "requestId": resolveRequest,
	}
	code, raw = postJSON(authClient, "/v1/trust-state/operation-result", token, resolveBody)
	if code != http.StatusOK {
		t.Fatalf("resolve historical operation A failed: %d %s", code, string(raw))
	}
	opReceipt := verifyOperationReceipt(raw, lostAckNS, opA, opASHA, resolveRequest)
	targetSequence, _ := asInt64(opReceipt["targetSequence"])
	resultSequence, _ := asInt64(opReceipt["resultSequence"])
	if opReceipt["outcome"] != "committed" || opReceipt["originalRequestId"] != requestA ||
		targetSequence != 1 || opReceipt["targetConfigurationSha256"] != lostDigest1 ||
		resultSequence != 1 || opReceipt["resultConfigurationSha256"] != lostDigest1 {
		t.Fatalf("historical operation A receipt does not prove its exact commit: %v", opReceipt)
	}
	if code, _ := postJSON(authClient, "/v1/trust-state/operation-result", token, resolveBody); code != http.StatusConflict {
		t.Fatalf("replayed operation-result challenge must be rejected, got %d", code)
	}
	conflictingResolve := map[string]any{}
	for key, value := range resolveBody {
		conflictingResolve[key] = value
	}
	conflictingResolve["operationSha256"] = strings.Repeat("f", 64)
	conflictingResolve["requestId"] = randomHex32()
	if code, _ := postJSON(authClient, "/v1/trust-state/operation-result", token, conflictingResolve); code != http.StatusConflict {
		t.Fatalf("expected 409 for conflicting operation payload, got %d", code)
	}
	unknownResolve := map[string]any{}
	for key, value := range resolveBody {
		unknownResolve[key] = value
	}
	unknownResolve["operationId"] = "operation-never-submitted"
	unknownResolve["requestId"] = randomHex32()
	if code, _ := postJSON(authClient, "/v1/trust-state/operation-result", token, unknownResolve); code != http.StatusNotFound {
		t.Fatalf("expected 404 for never-submitted operation, got %d", code)
	}
	rejectedDoc, _ := makeDoc(lostAckNS, 3, "durably-rejected")
	rejectedCAS, rejectedRequest, _ := makeCASReq(lostAckNS, 0, EmptyDigest, 3, rejectedDoc, confRootPriv, confRootFP)
	rejectedOperationID, rejectedOperationSHA := rejectedCAS["transitionId"].(string), operationSHAForCAS(rejectedCAS)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, rejectedCAS)
	if code != http.StatusOK || verifySignedReceipt(raw, "compare-and-swap", lostAckNS, rejectedRequest)["status"] != "conflict" {
		t.Fatalf("stale operation must be durably rejected: status=%d body=%s", code, string(raw))
	}
	rejectedResolve := map[string]any{
		"schemaVersion": 1, "protocolVersion": OperationProtocolVersion, "action": "resolve-operation",
		"customerId": customerID, "backendIdentity": backendID, "namespace": lostAckNS,
		"operationId": rejectedOperationID, "operationSha256": rejectedOperationSHA, "requestId": randomHex32(),
	}
	rejectedResolveID := rejectedResolve["requestId"].(string)
	code, raw = postJSON(authClient, "/v1/trust-state/operation-result", token, rejectedResolve)
	if code != http.StatusOK || verifyOperationReceipt(raw, lostAckNS, rejectedOperationID, rejectedOperationSHA, rejectedResolveID)["outcome"] != "rejected" {
		t.Fatalf("historical operation rejection did not resolve exactly: status=%d body=%s", code, string(raw))
	}
	const rejectedThenEligibleNS = "kordex-conformance-rejected-terminal"
	eligibleDoc1, eligibleDigest1 := makeDoc(rejectedThenEligibleNS, 1, "eligible-generation-one")
	eligibleDoc2, _ := makeDoc(rejectedThenEligibleNS, 2, "rejected-generation-two")
	tooEarlyCAS, tooEarlyRequest, _ := makeCASReq(rejectedThenEligibleNS, 1, eligibleDigest1, 2,
		eligibleDoc2, confRootPriv, confRootFP)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, tooEarlyCAS)
	if code != http.StatusOK || verifySignedReceipt(raw, "compare-and-swap", rejectedThenEligibleNS, tooEarlyRequest)["status"] != "conflict" {
		t.Fatalf("operation should be durably rejected before its expected head exists: status=%d body=%s", code, string(raw))
	}
	eligibleCAS, eligibleRequest, _ := makeCASReq(rejectedThenEligibleNS, 0, EmptyDigest, 1,
		eligibleDoc1, confRootPriv, confRootFP)
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, eligibleCAS)
	if code != http.StatusOK || verifySignedReceipt(raw, "compare-and-swap", rejectedThenEligibleNS, eligibleRequest)["status"] != "committed" {
		t.Fatalf("prerequisite generation should commit: status=%d body=%s", code, string(raw))
	}
	tooEarlyReplay := make(map[string]any, len(tooEarlyCAS))
	for key, value := range tooEarlyCAS {
		tooEarlyReplay[key] = value
	}
	tooEarlyReplayRequest := randomHex32()
	tooEarlyReplay["requestId"] = tooEarlyReplayRequest
	code, raw = postJSON(authClient, "/v2/trust-state/cas", token, tooEarlyReplay)
	if code != http.StatusOK {
		t.Fatalf("replayed rejected operation must return a signed conflict, got %d %s", code, string(raw))
	}
	terminalReject := verifySignedReceipt(raw, "compare-and-swap", rejectedThenEligibleNS, tooEarlyReplayRequest)
	terminalRejectSequence, _ := asInt64(terminalReject["sequence"])
	if terminalReject["status"] != "conflict" || terminalRejectSequence != 1 ||
		terminalReject["configurationSha256"] != eligibleDigest1 {
		t.Fatalf("durably rejected operation must not become eligible on retry: %v", terminalReject)
	}
	resolveRejectedID := tooEarlyCAS["transitionId"].(string)
	resolveRejectedSHA := operationSHAForCAS(tooEarlyCAS)
	resolveRejectedBody := map[string]any{
		"schemaVersion": 1, "protocolVersion": OperationProtocolVersion, "action": "resolve-operation",
		"customerId": customerID, "backendIdentity": backendID, "namespace": rejectedThenEligibleNS,
		"operationId": resolveRejectedID, "operationSha256": resolveRejectedSHA, "requestId": randomHex32(),
	}
	resolveRejectedReq := resolveRejectedBody["requestId"].(string)
	code, raw = postJSON(authClient, "/v1/trust-state/operation-result", token, resolveRejectedBody)
	if code != http.StatusOK || verifyOperationReceipt(raw, rejectedThenEligibleNS, resolveRejectedID,
		resolveRejectedSHA, resolveRejectedReq)["outcome"] != "rejected" {
		t.Fatalf("historically rejected operation must remain rejected after head advances: status=%d body=%s", code, string(raw))
	}
	// A database restoration that loses an operation row must make the
	// namespace unavailable because its local history no longer matches the
	// independent authority. It must not infer success or return an unknown result.
	if _, err := pool3.Exec(ctx, `DELETE FROM trust_state_operations WHERE customer_id=$1 AND namespace=$2 AND operation_id=$3`, customerID, lostAckNS, opA); err != nil {
		t.Fatalf("simulate restoring a snapshot without operation A: %v", err)
	}
	resolveBody["requestId"] = randomHex32()
	if code, _ := postJSON(authClient, "/v1/trust-state/operation-result", token, resolveBody); code != http.StatusServiceUnavailable {
		t.Fatalf("restored database without authority-matching operation history must fail closed, got %d", code)
	}

	var auditCount int
	if err := pool3.QueryRow(ctx, `SELECT COUNT(*) FROM trust_state_audit_log WHERE namespace = $1`, prodNS).Scan(&auditCount); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if auditCount < 16 {
		t.Fatalf("expected durable audit rows >= 16, got %d", auditCount)
	}

	// 11. Stale backup restoration rollback detection via external recovery floor:
	// Simulate restoring PostgreSQL to an older backup at sequence 1 while external recovery floor is 2.
	if _, err := pool3.Exec(ctx, `
		UPDATE trust_state_heads
		SET sequence = 1, configuration_sha256 = $1
		WHERE customer_id = $2 AND namespace = $3
	`, digest1, customerID, prodNS); err != nil {
		t.Fatalf("simulate stale backup restore: %v", err)
	}
	if err := store3.VerifyRecoveryFloors(ctx, floors); err == nil {
		t.Fatal("expected VerifyRecoveryFloors to detect rollback below sequence 2")
	}
	resp, err = noCertClient.Get(ts.URL + "/readyz")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 on rollback, got err=%v status=%v", err, resp)
	}
	resp.Body.Close()
	if code, _ := postJSON(authClient, "/v2/trust-state/read", token, readReq(prodNS, randomHex32())); code != http.StatusServiceUnavailable {
		t.Fatalf("expected /v2/trust-state/read 503 on rollback below floor, got %d", code)
	}

	// 12. Database outage fail-closed: closing pool forces 503 on /readyz and /v2/* and increments metrics.
	pool2.Close()
	resp, err = noCertClient.Get(ts.URL + "/readyz")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 on DB outage, got err=%v status=%v", err, resp)
	}
	resp.Body.Close()
	if code, _ := postJSON(authClient, "/v2/trust-state/read", token, readReq(prodNS, randomHex32())); code != http.StatusServiceUnavailable {
		t.Fatalf("expected /v2/trust-state/read 503 on DB outage, got %d", code)
	}
	resp, err = noCertClient.Get(ts.URL + "/metrics")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected /metrics 200, got err=%v status=%v", err, resp)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(metricsBody), "kordex_trust_state_db_errors_total") {
		t.Fatalf("metrics missing db_errors_total:\n%s", string(metricsBody))
	}
	// A valid signed head must not hide tampering in an earlier authority event.
	if _, err := recoveryPool.Exec(ctx, `UPDATE kordex_recovery_events SET signature=decode(repeat('00',64),'hex') WHERE customer_id=$1 AND namespace=$2 AND sequence=1`, customerID, prodNS); err != nil {
		t.Fatalf("tamper historical recovery event fixture: %v", err)
	}
	if _, err := recovery.Checkpoint(ctx, customerID, prodNS); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("historical authority event tampering was not detected: %v", err)
	}
	// Restoring only the authority PostgreSQL database to its signed genesis
	// still cannot roll the independent test witness backwards. This exercises
	// the real PostgreSQL restore boundary with a separate witness fixture.
	var genesisPayload, genesisSignature []byte
	var genesisDigest string
	if err := recoveryPool.QueryRow(ctx, `SELECT payload,payload_sha256,signature FROM kordex_recovery_events WHERE customer_id=$1 AND namespace=$2 AND sequence=0`, customerID, prodNS).Scan(&genesisPayload, &genesisDigest, &genesisSignature); err != nil {
		t.Fatalf("load recovery genesis for test restore: %v", err)
	}
	restoreTx, err := recoveryPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreTx.Exec(ctx, `DELETE FROM kordex_recovery_events WHERE customer_id=$1 AND namespace=$2 AND sequence>0`, customerID, prodNS); err != nil {
		_ = restoreTx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := restoreTx.Exec(ctx, `UPDATE kordex_recovery_heads SET sequence=0,payload=$3,payload_sha256=$4,signature=$5 WHERE customer_id=$1 AND namespace=$2`, customerID, prodNS, genesisPayload, genesisDigest, genesisSignature); err != nil {
		_ = restoreTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := restoreTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := recovery.Checkpoint(ctx, customerID, prodNS); err == nil || !strings.Contains(err.Error(), "witness sequence") {
		t.Fatalf("restored authority database was not detected against independent witness: %v", err)
	}
}

type testPKI struct {
	caPool          *x509.CertPool
	serverCert      tls.Certificate
	clientCert      tls.Certificate
	otherClientCert tls.Certificate
}

func TestRecoveryAuthorityReconcilesCommittedOperationAfterServiceRestart(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("KORDEX_TEST_DATABASE_URL"))
	authorityURL := strings.TrimSpace(os.Getenv("KORDEX_RECOVERY_TEST_DATABASE_URL"))
	witnessURL := strings.TrimSpace(os.Getenv("KORDEX_WITNESS_TEST_DATABASE_URL"))
	if dbURL == "" || authorityURL == "" || witnessURL == "" {
		t.Skip("three independent real PostgreSQL databases are required")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	authorityPool, err := pgxpool.New(ctx, authorityURL)
	if err != nil {
		t.Fatal(err)
	}
	defer authorityPool.Close()
	witnessPool, err := pgxpool.New(ctx, witnessURL)
	if err != nil {
		t.Fatal(err)
	}
	defer witnessPool.Close()
	clusterIDs := make(map[string]bool)
	for _, candidate := range []*pgxpool.Pool{pool, authorityPool, witnessPool} {
		clusterID, err := postgresSystemIdentifier(ctx, candidate)
		if err != nil {
			t.Fatal(err)
		}
		if clusterIDs[clusterID] {
			t.Fatal("operational, authority, and witness databases must use distinct PostgreSQL clusters")
		}
		clusterIDs[clusterID] = true
	}
	attPub, attKey, _ := ed25519.GenerateKey(rand.Reader)
	attFP, _ := SPKIFingerprint(attPub)
	_, recoveryKey, _ := ed25519.GenerateKey(rand.Reader)
	store, err := NewStore(pool, "kiqt-recovery-crash-test", attKey, attFP)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatal(err)
	}
	recoveryFP, _ := SPKIFingerprint(recoveryKey.Public().(ed25519.PublicKey))
	authorityClusterID, err := postgresSystemIdentifier(ctx, authorityPool)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := NewRecoveryAuthority(ctx, pool, authorityPool, "kiqt-recovery-authority-crash-test", authorityClusterID, recoveryFP, 1, time.Now().Add(24*time.Hour), recoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	_, witnessKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	witness := newPostgresTestWitness(ctx, t, witnessPool, "kiqt-independent-witness-crash-test",
		"kiqt-recovery-authority-crash-test", recovery.publicKey, recoveryFP, witnessKey)
	if err := recovery.SetWitness(witness); err != nil {
		t.Fatal(err)
	}
	if err := recovery.ApplyMigrations(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.SetRecoveryAuthority(recovery); err != nil {
		t.Fatal(err)
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	namespace := "kordex-conformance-pending-" + hex.EncodeToString(suffix[:])
	if _, err := recovery.InitializeNamespace(ctx, "kordex-internal-qualification", namespace, HeadRecord{
		CustomerID: "kordex-internal-qualification", Namespace: namespace, Sequence: 0,
		ConfigurationSHA256: EmptyDigest, RootFingerprint: EmptyDigest, RootSignatureSHA256: EmptyDigest,
	}); err != nil {
		t.Fatalf("initialize recovery genesis before fault injection: %v", err)
	}
	// Persist historically timestamped events while the independently stored
	// witness is unavailable, then reconcile after reconstructing the authority
	// process. The same real PostgreSQL path covers short and multi-day outages.
	assertAuthorityPoolReleased := func() error {
		if acquired := authorityPool.Stat().AcquiredConns(); acquired != 0 {
			return fmt.Errorf("authority PostgreSQL connection remains acquired during witness RPC: %d", acquired)
		}
		return nil
	}
	witness.onReadHead = assertAuthorityPoolReleased
	witness.onAdvance = assertAuthorityPoolReleased
	for index, age := range []time.Duration{3 * time.Minute, time.Hour, 72 * time.Hour} {
		ageLabel := []string{"3m", "1h", "72h"}[index]
		delayedNamespace := "kordex-conformance-delayed-" + ageLabel + "-" + hex.EncodeToString(suffix[:])
		genesis, err := recovery.InitializeNamespace(ctx, "kordex-internal-qualification", delayedNamespace, HeadRecord{
			CustomerID: "kordex-internal-qualification", Namespace: delayedNamespace, Sequence: 0,
			ConfigurationSHA256: EmptyDigest, RootFingerprint: EmptyDigest, RootSignatureSHA256: EmptyDigest,
		})
		if err != nil {
			t.Fatalf("initialize delayed witness namespace: %v", err)
		}
		delayedCommand := CASCommand{CustomerID: "kordex-internal-qualification", Namespace: delayedNamespace,
			TransitionID: "delayed-witness-recovery-" + ageLabel, RequestID: strings.Repeat("a", 64), NewSequence: 1,
			NewConfigurationSHA256: strings.Repeat("b", 64), RootFingerprint: strings.Repeat("c", 64), RootSignatureSHA256: strings.Repeat("d", 64)}
		delayedEvent := makeRecoveryEvent(recovery.authorityID, recovery.clusterID, recovery.fingerprint, recovery.trustVersion,
			1, genesis.Digest, delayedCommand, SHA256Hex([]byte("delayed witness event "+ageLabel)), "rejected",
			HeadRecord{CustomerID: delayedCommand.CustomerID, Namespace: delayedNamespace, Sequence: 0,
				ConfigurationSHA256: EmptyDigest, RootFingerprint: EmptyDigest, RootSignatureSHA256: EmptyDigest}, time.Now().UTC().Add(-age))
		delayedCheckpoint, err := eventCheckpoint(delayedEvent, recoveryKey)
		if err != nil {
			t.Fatal(err)
		}
		witness.failNextAdvance.Store(true)
		if err := recovery.Append(ctx, delayedCheckpoint); err == nil {
			t.Fatalf("%s delayed append should preserve the committed authority event but report unavailable witness", ageLabel)
		}
		restartedRecovery, err := NewRecoveryAuthority(ctx, pool, authorityPool, recovery.authorityID, authorityClusterID,
			recoveryFP, 1, time.Now().Add(24*time.Hour), recoveryKey)
		if err != nil {
			t.Fatalf("construct restarted authority after %s outage: %v", ageLabel, err)
		}
		if err := restartedRecovery.SetWitness(witness); err != nil {
			t.Fatal(err)
		}
		reconciled, err := restartedRecovery.Checkpoint(ctx, delayedCommand.CustomerID, delayedNamespace)
		if err != nil || reconciled.Digest != delayedCheckpoint.Digest || reconciled.Event.DecidedAt != delayedEvent.DecidedAt {
			t.Fatalf("%s historical event did not reconcile after restart: digest=%s err=%v", ageLabel, reconciled.Digest, err)
		}
	}
	rootPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rootFP, _ := SPKIFingerprint(rootPub)
	config := "{\"schemaVersion\":1,\"namespace\":\"" + namespace + "\"}"
	digest := SHA256Hex([]byte(config))
	rootSignature := strings.Repeat("a", 128)
	rootSignatureSHA := SHA256Hex([]byte(rootSignature))
	var requestBytes, operationBytes [32]byte
	_, _ = rand.Read(requestBytes[:])
	_, _ = rand.Read(operationBytes[:])
	command := CASCommand{CustomerID: "kordex-internal-qualification", Namespace: namespace, TransitionID: hex.EncodeToString(operationBytes[:]), RequestID: hex.EncodeToString(requestBytes[:]),
		ExpectedSequence: 0, ExpectedConfigurationSHA256: EmptyDigest, NewSequence: 1, NewConfigurationSHA256: digest, CanonicalConfigJSON: config,
		RootFingerprint: rootFP, RootSignatureSHA256: rootSignatureSHA, RootSignatureHex: rootSignature, ClientSubject: "integration-test"}
	_, _ = authorityPool.Exec(ctx, "DROP TRIGGER IF EXISTS kordex_test_fail_recovery_append ON kordex_recovery_events")
	_, _ = authorityPool.Exec(ctx, "DROP FUNCTION IF EXISTS kordex_test_fail_recovery_append()")
	if _, err := authorityPool.Exec(ctx, "CREATE OR REPLACE FUNCTION kordex_test_fail_recovery_append() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected authority outage'; END $$"); err != nil {
		t.Fatal(err)
	}
	if _, err := authorityPool.Exec(ctx, "CREATE TRIGGER kordex_test_fail_recovery_append BEFORE INSERT ON kordex_recovery_events FOR EACH ROW EXECUTE FUNCTION kordex_test_fail_recovery_append()"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompareAndSwap(ctx, command); err == nil {
		t.Fatal("CAS returned success while authority append failed")
	}
	var localCount int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM trust_state_operations WHERE customer_id=$1 AND namespace=$2", command.CustomerID, namespace).Scan(&localCount); err != nil {
		t.Fatal(err)
	}
	if localCount != 1 {
		t.Fatalf("expected one committed local outcome pending authority reconciliation, got %d", localCount)
	}
	var authorityCount int
	if err := authorityPool.QueryRow(ctx, "SELECT COUNT(*) FROM kordex_recovery_events WHERE customer_id=$1 AND namespace=$2", command.CustomerID, namespace).Scan(&authorityCount); err != nil {
		t.Fatal(err)
	}
	if authorityCount != 1 {
		t.Fatalf("authority genesis is missing or injected operation was accepted: event count %d", authorityCount)
	}
	if _, err := authorityPool.Exec(ctx, "DROP TRIGGER kordex_test_fail_recovery_append ON kordex_recovery_events"); err != nil {
		t.Fatal(err)
	}
	if _, err := authorityPool.Exec(ctx, "DROP FUNCTION kordex_test_fail_recovery_append()"); err != nil {
		t.Fatal(err)
	}
	// A fresh Store models process restart. Its first read must reconcile the
	// locally committed, signed pending event before returning any receipt.
	restarted, err := NewStore(pool, "kiqt-recovery-crash-test", attKey, attFP)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.SetRecoveryAuthority(recovery); err != nil {
		t.Fatal(err)
	}
	receipt, err := restarted.ReadState(ctx, command.CustomerID, namespace, command.TransitionID, strings.Repeat("b", 64), "integration-test")
	if err != nil {
		t.Fatalf("read did not reconcile pending operation: %v", err)
	}
	if receipt.Sequence != 1 || receipt.ConfigurationSHA256 != digest {
		t.Fatalf("unexpected reconciled head: %+v", receipt)
	}
	operationSHA, err := CASOperationSHA256("kiqt-recovery-crash-test", command)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := restarted.ResolveOperation(ctx, command.CustomerID, namespace, command.TransitionID, operationSHA, strings.Repeat("c", 64), "integration-test")
	if err != nil {
		t.Fatalf("resolve exact outcome after restart: %v", err)
	}
	if resolved.Outcome != "committed" || resolved.OperationSHA256 != operationSHA || resolved.ResultSequence != 1 {
		t.Fatalf("wrong reconciled outcome: %+v", resolved)
	}
	checkpoint, err := recovery.Checkpoint(ctx, command.CustomerID, namespace)
	if err != nil || checkpoint.Event.Sequence != 1 {
		t.Fatalf("authority did not persist reconciled checkpoint: seq=%d err=%v", checkpoint.Event.Sequence, err)
	}
	// A stale operational PostgreSQL restore must not be accepted even when
	// the service process restarts and the authority database remains available.
	if _, err := pool.Exec(ctx, `DELETE FROM trust_state_heads WHERE customer_id=$1 AND namespace=$2`, command.CustomerID, namespace); err != nil {
		t.Fatalf("simulate stale operational database restore: %v", err)
	}
	if err := restarted.VerifyRecoveryAuthority(ctx, []string{namespace}, command.CustomerID); err == nil {
		t.Fatal("stale operational PostgreSQL state was accepted against the independent recovery authority")
	}
}

func generateTestPKI(t *testing.T, allowedCN string) testPKI {
	t.Helper()
	now := time.Now().Add(-time.Minute)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kordex-test-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, isServer bool) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now,
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, _ := x509.MarshalECPrivateKey(key)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("X509KeyPair: %v", err)
		}
		return tlsCert
	}

	return testPKI{
		caPool:          caPool,
		serverCert:      signLeaf(2, "localhost", true),
		clientCert:      signLeaf(3, allowedCN, false),
		otherClientCert: signLeaf(4, "unauthorized-client", false),
	}
}
