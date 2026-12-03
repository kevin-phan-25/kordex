package replayregistry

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
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"kordex.local/control-plane/internal/truststate"
)

type stubUnitWitness struct{ id string }

func (w stubUnitWitness) WitnessID() string { return w.id }
func (w stubUnitWitness) ReadHead(context.Context, string, string) (WitnessReceipt, error) {
	return WitnessReceipt{}, nil
}
func (w stubUnitWitness) Advance(context.Context, ReplayCheckpoint) (WitnessReceipt, error) {
	return WitnessReceipt{}, nil
}

func TestNewServerEnforcesAuthMandatoryProductionFloorAndWitness(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	_, sigKey, _ := ed25519.GenerateKey(rand.Reader)
	_, cpKey, _ := ed25519.GenerateKey(rand.Reader)

	store, err := NewStore(pool, "kiqt-replay-unit-v1", sigKey, "")
	if err != nil {
		t.Fatal(err)
	}

	// Reusing receipt signing key as checkpoint authority key must fail closed.
	sameKeyAuth, err := NewReplayCheckpointAuthority(pool, "kordex-cust", "kiqt-replay-unit-v1", sigKey, time.Now().Add(time.Hour), stubUnitWitness{"w-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetCheckpointAuthority(sameKeyAuth); err == nil {
		t.Fatal("expected rejection when checkpoint authority key equals receipt signing key")
	}

	// Missing checkpoint authority / witness must fail closed in NewServer.
	if err := store.SetRecoveryFloors([]RecoveryFloor{{Namespace: "production", MinSequence: 0}}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:    "kiqt-replay-unit-v1",
		ProductionNamespace: "production",
		BearerToken:         "unit-bearer-token-0123456789",
	}); err == nil || !strings.Contains(err.Error(), "witness") {
		t.Fatalf("expected missing witness rejection, got %v", err)
	}

	// Attach distinct checkpoint authority with witness.
	auth, err := NewReplayCheckpointAuthority(pool, "kordex-cust", "kiqt-replay-unit-v1", cpKey, time.Now().Add(time.Hour), stubUnitWitness{"w-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetCheckpointAuthority(auth); err != nil {
		t.Fatal(err)
	}

	// Empty floor list must fail closed.
	if err := store.SetRecoveryFloors(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:    "kiqt-replay-unit-v1",
		ProductionNamespace: "production",
		BearerToken:         "unit-bearer-token-0123456789",
	}); err == nil || !strings.Contains(err.Error(), "production") {
		t.Fatalf("expected missing production floor rejection, got %v", err)
	}

	// Unrelated namespace floor MUST NOT satisfy the production namespace requirement!
	if err := store.SetRecoveryFloors([]RecoveryFloor{{Namespace: "unrelated-staging", MinSequence: 5}}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:    "kiqt-replay-unit-v1",
		ProductionNamespace: "production",
		BearerToken:         "unit-bearer-token-0123456789",
	}); err == nil || !strings.Contains(err.Error(), "production") {
		t.Fatalf("expected unrelated-namespace floor rejection, got %v", err)
	}

	// Configure valid production floor.
	if err := store.SetRecoveryFloors([]RecoveryFloor{{Namespace: "production", MinSequence: 0}}); err != nil {
		t.Fatal(err)
	}

	// No credentials (neither mTLS nor Bearer) must fail closed.
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:    "kiqt-replay-unit-v1",
		ProductionNamespace: "production",
	}); err == nil {
		t.Fatal("expected unauthenticated server configuration to fail closed")
	}

	// mTLS without explicit AllowedClientSubjects must fail closed.
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:    "kiqt-replay-unit-v1",
		ProductionNamespace: "production",
		RequireClientCert:   true,
	}); err == nil {
		t.Fatal("expected mTLS without allowed subjects to fail closed")
	}

	// Short bearer token must fail closed.
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:    "kiqt-replay-unit-v1",
		ProductionNamespace: "production",
		BearerToken:         "too-short",
	}); err == nil {
		t.Fatal("expected short bearer token to fail closed")
	}

	// Authenticated clients without an explicit action policy must not receive
	// implicit access to every registry action.
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:      "kiqt-replay-unit-v1",
		ProductionNamespace:   "production",
		RequireClientCert:     true,
		AllowedClientSubjects: []string{"CN=kordex-replay-client"},
		BearerToken:           "unit-bearer-token-0123456789",
	}); err == nil || !strings.Contains(err.Error(), "authorization policy") {
		t.Fatalf("valid authentication without an explicit action policy must be rejected, got %v", err)
	}

	// A valid configuration includes exact namespace/action grants.
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:      "kiqt-replay-unit-v1",
		ProductionNamespace:   "production",
		RequireClientCert:     true,
		AllowedClientSubjects: []string{"CN=kordex-replay-client"},
		BearerToken:           "unit-bearer-token-0123456789",
		SubjectAuthorizations: map[string]SubjectAuthorization{
			"CN=kordex-replay-client": {Namespaces: []string{"production"}, Actions: []string{"lookup-run"}},
		},
	}); err != nil {
		t.Fatalf("valid server config rejected: %v", err)
	}
}

func TestAuthorizeRequiresExplicitNamespaceAndActionGrant(t *testing.T) {
	s := &Server{
		cfg: ServerConfig{ProductionNamespace: "production", EnableConformanceNamespace: true},
		subjectAuthz: map[string]compiledAuthz{
			"reader": {
				namespaces: map[string]struct{}{"production": {}},
				actions:    map[string]struct{}{"lookup-run": {}},
			},
		},
	}
	if !s.authorize("reader", "production", "lookup-run") {
		t.Fatal("explicitly granted action was denied")
	}
	for _, tc := range []struct{ subject, namespace, action string }{
		{"reader", "production", "accept-run"},
		{"reader", "other", "lookup-run"},
		{"unlisted", "production", "lookup-run"},
	} {
		if s.authorize(tc.subject, tc.namespace, tc.action) {
			t.Fatalf("unauthorized request was allowed: subject=%q namespace=%q action=%q", tc.subject, tc.namespace, tc.action)
		}
	}
}

func TestWitnessBindingAndMonotonicContract(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	authPub, _, _ := ed25519.GenerateKey(rand.Reader)
	witPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rootFP, _ := truststate.SPKIFingerprint(rootPub)
	authFP, _ := truststate.SPKIFingerprint(authPub)
	witFP, _ := truststate.SPKIFingerprint(witPub)
	now := time.Now().UTC().Truncate(time.Second)

	doc := map[string]any{
		"schemaVersion":           1,
		"protocolVersion":         RecoveryWitnessBindingProtocol,
		"witnessId":               "wit-1",
		"endpoint":                "https://witness.internal:8443",
		"keyFingerprint":          witFP,
		"authorityKeyFingerprint": authFP,
		"rootFingerprint":         rootFP,
		"customerId":              "cust-1",
		"authorityId":             "kiqt-replay-v1",
		"issuedAt":                now.Add(-time.Minute).Format(time.RFC3339),
		"expiresAt":               now.Add(time.Hour).Format(time.RFC3339),
	}
	payload, _ := truststate.CanonicalJSON(doc)
	sig := ed25519.Sign(rootPriv, payload)
	if _, err := VerifyWitnessBinding(payload, sig, rootPub, "cust-1", "kiqt-replay-v1", authFP, now); err != nil {
		t.Fatalf("valid witness binding rejected: %v", err)
	}
	doc["endpoint"] = "http://witness.internal:8443"
	badHTTP, _ := truststate.CanonicalJSON(doc)
	if _, err := VerifyWitnessBinding(badHTTP, ed25519.Sign(rootPriv, badHTTP), rootPub, "cust-1", "kiqt-replay-v1", authFP, now); err == nil {
		t.Fatal("non-HTTPS witness binding accepted")
	}

	// Monotonic advance verification.
	cur := WitnessReceipt{
		WitnessID: "wit-1", AuthorityID: "kiqt-replay-v1", AuthorityKeyFingerprint: authFP,
		CustomerID: "cust-1", Namespace: "production", Sequence: -1, Digest: EmptyDigest,
	}
	gen := WitnessCheckpoint{
		WitnessID: "wit-1", AuthorityID: "kiqt-replay-v1", AuthorityKeyFingerprint: authFP,
		CustomerID: "cust-1", Namespace: "production", Sequence: 0, Digest: strings.Repeat("a", 64),
		PreviousDigest: EmptyDigest, OperationSHA256: EmptyDigest,
	}
	if err := VerifyWitnessAdvance(cur, gen); err != nil {
		t.Fatalf("genesis advance failed: %v", err)
	}
	cur.Sequence, cur.Digest, cur.PreviousDigest, cur.OperationSHA256 = 0, gen.Digest, EmptyDigest, EmptyDigest
	// Exact idempotent replay succeeds.
	if err := VerifyWitnessAdvance(cur, gen); err != nil {
		t.Fatalf("idempotent replay failed: %v", err)
	}
	// Fork at same sequence fails.
	fork := gen
	fork.Digest = strings.Repeat("b", 64)
	if err := VerifyWitnessAdvance(cur, fork); err == nil {
		t.Fatal("fork at same sequence accepted")
	}
}

func TestPostgresReplayRegistryFullSecurityAndWitnessContract(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("KORDEX_TEST_DATABASE_URL"))
	witnessDBURL := strings.TrimSpace(os.Getenv("KORDEX_WITNESS_TEST_DATABASE_URL"))
	if dbURL == "" || witnessDBURL == "" {
		t.Skip("KORDEX_TEST_DATABASE_URL and KORDEX_WITNESS_TEST_DATABASE_URL (two distinct PostgreSQL clusters) are required")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect operational postgres: %v", err)
	}
	defer pool.Close()

	witnessPool, err := pgxpool.New(ctx, witnessDBURL)
	if err != nil {
		t.Fatalf("connect witness postgres: %v", err)
	}
	defer witnessPool.Close()

	opClusterID, err := postgresClusterID(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	witClusterID, err := postgresClusterID(ctx, witnessPool)
	if err != nil {
		t.Fatal(err)
	}
	if opClusterID == witClusterID {
		t.Fatal("operational replay DB and test witness DB must be distinct PostgreSQL clusters")
	}

	for _, stmt := range []string{
		`DROP TABLE IF EXISTS replay_registry_checkpoints`,
		`DROP TABLE IF EXISTS replay_registry_checkpoint_heads`,
		`DROP TABLE IF EXISTS replay_registry_audit_log`,
		`DROP TABLE IF EXISTS replay_registry_acceptances`,
		`DROP TABLE IF EXISTS replay_registry_runs`,
		`DROP TABLE IF EXISTS replay_registry_sequences`,
		`DROP TABLE IF EXISTS replay_registry_schema_migrations`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("cleanup operational %s: %v", stmt, err)
		}
	}
	for _, stmt := range []string{
		`DROP TABLE IF EXISTS kordex_replay_test_witness_events`,
		`DROP TABLE IF EXISTS kordex_replay_test_witness_heads`,
	} {
		if _, err := witnessPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("cleanup witness %s: %v", stmt, err)
		}
	}

	const (
		customerID = "kordex-internal-qualification"
		registryID = "kiqt-replay-registry-test-v1"
		prodNS     = "production"
		confNS     = "kordex-conformance-pg-test"
		token      = "kordex-replay-bearer-token-0123456789"
	)

	regPub, regPriv, _ := ed25519.GenerateKey(rand.Reader)
	regFP, _ := truststate.SPKIFingerprint(regPub)
	cpPub, cpPriv, _ := ed25519.GenerateKey(rand.Reader)
	cpFP, _ := truststate.SPKIFingerprint(cpPub)
	_, witPriv, _ := ed25519.GenerateKey(rand.Reader)

	pki := generateReplayTestPKI(t)
	roguePKI := generateReplayTestPKI(t)

	// Start real HTTPS mTLS test-only PostgreSQL witness.
	pgWitness := newPostgresTestWitness(ctx, t, witnessPool, "kiqt-replay-witness-test", registryID, cpPub, cpFP, witPriv)
	witnessSrv := pgWitness.startHTTPSServer(t, pki.serverCert, pki.caPool, "kordex-replay-prod-client")
	defer witnessSrv.Close()

	witnessTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{pki.prodClientCert},
		ServerName:   "localhost",
	}
	witnessClient, err := NewWitnessClient(
		witnessSrv.URL, "kiqt-replay-witness-test", registryID, cpFP, pgWitness.witnessFP,
		time.Now().UTC().Add(time.Hour), cpPriv, pgWitness.witnessPub, witnessTLS,
	)
	if err != nil {
		t.Fatalf("NewWitnessClient: %v", err)
	}

	buildStoreAndServer := func(p *pgxpool.Pool, floors []RecoveryFloor) (*Store, *Server, *httptest.Server) {
		st, err := NewStore(p, registryID, regPriv, regFP)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		if err := st.ApplyMigrations(ctx); err != nil {
			t.Fatalf("ApplyMigrations: %v", err)
		}
		auth, err := NewReplayCheckpointAuthority(p, customerID, registryID, cpPriv, time.Now().UTC().Add(time.Hour), witnessClient)
		if err != nil {
			t.Fatalf("NewReplayCheckpointAuthority: %v", err)
		}
		if err := st.SetCheckpointAuthority(auth); err != nil {
			t.Fatalf("SetCheckpointAuthority: %v", err)
		}
		if err := st.SetRecoveryFloors(floors); err != nil {
			t.Fatalf("SetRecoveryFloors: %v", err)
		}
		srv, err := NewServer(st, ServerConfig{
			RegistryIdentity:           registryID,
			ProductionNamespace:        prodNS,
			EnableConformanceNamespace: true,
			BearerToken:                token,
			RequireClientCert:          true,
			SubjectAuthorizations: map[string]SubjectAuthorization{
				"kordex-replay-prod-client": {
					Namespaces: []string{prodNS},
					Actions:    []string{"reserve-run", "accept-run", "lookup-run", "resolve-operation"},
				},
				"kordex-replay-conf-client": {
					AllowConformance: true,
					Actions:          []string{"reserve-run", "accept-run", "lookup-run", "resolve-operation"},
				},
				"kordex-replay-readonly-client": {
					Namespaces: []string{prodNS},
					Actions:    []string{"lookup-run", "resolve-operation"},
				},
			},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		ts := httptest.NewUnstartedServer(srv)
		ts.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.VerifyClientCertIfGiven,
		}
		ts.StartTLS()
		return st, srv, ts
	}

	// Concurrent migrations from two replicas.
	storeA, _, tsA := buildStoreAndServer(pool, []RecoveryFloor{{Namespace: prodNS, MinSequence: 0}})
	defer tsA.Close()
	storeB, _, tsB := buildStoreAndServer(pool, []RecoveryFloor{{Namespace: prodNS, MinSequence: 0}})
	defer tsB.Close()
	_ = storeB

	makeClient := func(cert *tls.Certificate) *http.Client {
		tlsCfg := &tls.Config{RootCAs: pki.caPool, ServerName: "localhost"}
		if cert != nil {
			tlsCfg.Certificates = []tls.Certificate{*cert}
		}
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	}
	prodClient := makeClient(&pki.prodClientCert)
	confClient := makeClient(&pki.confClientCert)
	readonlyClient := makeClient(&pki.readonlyClientCert)
	unauthorizedSubjClient := makeClient(&pki.unauthorizedCert)
	rogueCAClient := makeClient(&roguePKI.prodClientCert)
	noCertClient := makeClient(nil)

	post := func(baseURL string, c *http.Client, path, bearer string, body map[string]any) (int, []byte, error) {
		raw, err := truststate.CanonicalJSON(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := c.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out, nil
	}

	verifySigned := func(raw []byte, expectedAction string) map[string]any {
		t.Helper()
		val, err := truststate.ParseStrictJSON(raw)
		if err != nil {
			t.Fatalf("parse receipt: %v raw=%s", err, string(raw))
		}
		obj := val.(map[string]any)
		sigHex, _ := obj["signature"].(string)
		sigBytes, err := hex.DecodeString(sigHex)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			t.Fatalf("bad signature hex: %q", sigHex)
		}
		unsigned := make(map[string]any, len(obj)-1)
		for k, v := range obj {
			if k != "signature" {
				unsigned[k] = v
			}
		}
		canon, err := truststate.CanonicalJSON(unsigned)
		if err != nil || !ed25519.Verify(regPub, canon, sigBytes) {
			t.Fatalf("receipt Ed25519 verification failed for %s", expectedAction)
		}
		if obj["action"] != expectedAction || obj["registryIdentity"] != registryID {
			t.Fatalf("receipt action/identity mismatch: %v", obj)
		}
		return obj
	}

	now := time.Now().UTC().Truncate(time.Second)
	matrixSHA := strings.Repeat("a", 64)
	trustSHA := strings.Repeat("b", 64)
	runID := "run-auth-neg-001"
	runNonce := randHex32()
	reserveBody := map[string]any{
		"schemaVersion": 1, "action": "reserve-run", "runId": runID, "runNonce": runNonce,
		"canonicalMatrixSha256": matrixSHA, "trustConfigurationSha256": trustSHA,
		"createdAt": now.Format(time.RFC3339), "expiresAt": now.Add(time.Hour).Format(time.RFC3339),
	}

	// === 1. Negative authentication & authorization tests ===
	if code, _, err := post(tsA.URL, noCertClient, "/v1/replay-registry", "", reserveBody); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("no credentials must return 401; got code=%d err=%v", code, err)
	}
	if code, _, err := post(tsA.URL, prodClient, "/v1/replay-registry", "wrong-bearer-token-000000", reserveBody); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("invalid bearer token must return 401; got code=%d err=%v", code, err)
	}
	if code, _, err := post(tsA.URL, noCertClient, "/v1/replay-registry", token, reserveBody); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("missing client cert when mTLS required must return 401; got code=%d err=%v", code, err)
	}
	if code, _, err := post(tsA.URL, rogueCAClient, "/v1/replay-registry", token, reserveBody); err == nil && code != http.StatusUnauthorized {
		t.Fatalf("untrusted CA cert must be rejected at TLS or 401; got code=%d", code)
	}
	if code, _, err := post(tsA.URL, unauthorizedSubjClient, "/v1/replay-registry", token, reserveBody); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("unauthorized certificate subject must return 401; got code=%d err=%v", code, err)
	}
	// Cross-namespace access: confClient -> production must return 403!
	if code, _, err := post(tsA.URL, confClient, "/v1/replay-registry", token, reserveBody); err != nil || code != http.StatusForbidden {
		t.Fatalf("conformance-only subject targeting production must return 403; got code=%d err=%v", code, err)
	}
	// Cross-namespace access: prodClient -> conformance must return 403!
	if code, _, err := post(tsA.URL, prodClient, "/v1/conformance/"+confNS, token, reserveBody); err != nil || code != http.StatusForbidden {
		t.Fatalf("production-only subject targeting conformance must return 403; got code=%d err=%v", code, err)
	}
	// Invalid conformance path targeting production must return 403!
	if code, _, err := post(tsA.URL, confClient, "/v1/conformance/production", token, reserveBody); err != nil || code != http.StatusForbidden {
		t.Fatalf("non-conformance namespace under /v1/conformance/ must return 403; got code=%d err=%v", code, err)
	}
	// Disallowed action: readonlyClient attempting reserve-run must return 403!
	if code, _, err := post(tsA.URL, readonlyClient, "/v1/replay-registry", token, reserveBody); err != nil || code != http.StatusForbidden {
		t.Fatalf("lookup-only subject attempting reserve-run must return 403; got code=%d err=%v", code, err)
	}

	// === 2. Concurrent reserve & accept across two replicas + immutable acceptance ===
	code, rawRes, err := post(tsA.URL, prodClient, "/v1/replay-registry", token, reserveBody)
	if err != nil || code != http.StatusOK {
		t.Fatalf("authorized reserve-run failed: code=%d err=%v body=%s", code, err, string(rawRes))
	}
	resReceipt := verifySigned(rawRes, "reserve-run")
	if resReceipt["status"] != "newly-reserved" {
		t.Fatalf("expected newly-reserved, got %v", resReceipt)
	}
	resSHA := truststate.SHA256Hex(rawRes)

	manifestA := strings.Repeat("1", 64)
	reviewA := strings.Repeat("2", 64)
	acceptBody := map[string]any{
		"schemaVersion": 1, "action": "accept-run", "challenge": randHex32(),
		"runId": runID, "runNonce": runNonce, "manifestSha256": manifestA, "reviewSha256": reviewA,
		"trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA, "reservationSha256": resSHA,
	}

	// 12 concurrent accept calls split across replica A and replica B.
	const workers = 12
	var wg sync.WaitGroup
	results := make([]map[string]any, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			target := tsA.URL
			if idx%2 == 1 {
				target = tsB.URL
			}
			body := make(map[string]any, len(acceptBody))
			for k, v := range acceptBody {
				body[k] = v
			}
			body["challenge"] = randHex32()
			c, raw, e := post(target, prodClient, "/v1/replay-registry", token, body)
			if e != nil || c != http.StatusOK {
				t.Errorf("worker %d accept failed: code=%d err=%v body=%s", idx, c, e, string(raw))
				return
			}
			results[idx] = verifySigned(raw, "accept-run")
		}(i)
	}
	wg.Wait()
	winners := 0
	var winSeq any
	var winTime any
	for _, r := range results {
		if r == nil {
			t.Fatal("nil concurrent result")
		}
		if r["claim"] == "newly-accepted" {
			winners++
			winSeq = r["sequence"]
			winTime = r["committedAt"]
		} else if r["claim"] != "already-accepted" {
			t.Fatalf("unexpected concurrent claim: %v", r)
		}
	}
	if winners != 1 {
		t.Fatalf("expected exactly 1 newly-accepted winner across replicas, got %d", winners)
	}
	for _, r := range results {
		if r["sequence"] != winSeq || r["committedAt"] != winTime {
			t.Fatalf("concurrent duplicate acceptance returned inconsistent sequence/time: %v vs (%v,%v)", r, winSeq, winTime)
		}
	}

	// Changed manifestSha256 MUST be rejected with "conflict" (NEVER "already-accepted")!
	changedManifest := cloneMap(acceptBody)
	changedManifest["challenge"] = randHex32()
	changedManifest["manifestSha256"] = strings.Repeat("9", 64)
	code, raw, err := post(tsA.URL, prodClient, "/v1/replay-registry", token, changedManifest)
	if err != nil || code != http.StatusOK {
		t.Fatalf("changed manifest call failed: %d %v", code, err)
	}
	rChangedManifest := verifySigned(raw, "accept-run")
	if rChangedManifest["claim"] != "conflict" {
		t.Fatalf("SECURITY DEFECT: changed manifestSha256 returned claim=%v instead of conflict", rChangedManifest["claim"])
	}

	// Changed reviewSha256 MUST be rejected with "conflict"!
	changedReview := cloneMap(acceptBody)
	changedReview["challenge"] = randHex32()
	changedReview["reviewSha256"] = strings.Repeat("8", 64)
	code, raw, err = post(tsA.URL, prodClient, "/v1/replay-registry", token, changedReview)
	if err != nil || code != http.StatusOK {
		t.Fatalf("changed review call failed: %d %v", code, err)
	}
	rChangedReview := verifySigned(raw, "accept-run")
	if rChangedReview["claim"] != "conflict" {
		t.Fatalf("SECURITY DEFECT: changed reviewSha256 returned claim=%v instead of conflict", rChangedReview["claim"])
	}

	// Changed runNonce MUST be rejected with "conflict"!
	changedNonce := cloneMap(acceptBody)
	changedNonce["challenge"] = randHex32()
	changedNonce["runNonce"] = randHex32()
	code, raw, err = post(tsA.URL, prodClient, "/v1/replay-registry", token, changedNonce)
	if err != nil || code != http.StatusOK {
		t.Fatalf("changed nonce call failed: %d %v", code, err)
	}
	if verifySigned(raw, "accept-run")["claim"] != "conflict" {
		t.Fatal("changed runNonce must return conflict")
	}

	// Historical outcome resolution via readonlyClient proves original immutable bindings!
	resolveReq := map[string]any{
		"schemaVersion": 1, "action": "resolve-operation", "challenge": randHex32(),
		"runId": runID, "runNonce": runNonce,
	}
	code, raw, err = post(tsB.URL, readonlyClient, "/v1/replay-registry", token, resolveReq)
	if err != nil || code != http.StatusOK {
		t.Fatalf("resolve-operation failed: %d %v %s", code, err, string(raw))
	}
	resolved := verifySigned(raw, "resolve-operation")
	if resolved["state"] != "accepted" || resolved["manifestSha256"] != manifestA || resolved["reviewSha256"] != reviewA || resolved["sequence"] != winSeq {
		t.Fatalf("historical resolve-operation did not preserve exact accepted evidence: %v", resolved)
	}

	// === 3. Witness outage fail-closed & crash-consistent lost-ack reconciliation ===
	run2 := "run-lost-ack-002"
	nonce2 := randHex32()
	res2Body := map[string]any{
		"schemaVersion": 1, "action": "reserve-run", "runId": run2, "runNonce": nonce2,
		"canonicalMatrixSha256": matrixSHA, "trustConfigurationSha256": trustSHA,
		"createdAt": now.Format(time.RFC3339), "expiresAt": now.Add(time.Hour).Format(time.RFC3339),
	}
	// Inject lost witness acknowledgement during reserve-run: DB commits, HTTP returns 503.
	pgWitness.failNext.Store(true)
	code, _, err = post(tsA.URL, prodClient, "/v1/replay-registry", token, res2Body)
	if err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when witness ack fails, got code=%d err=%v", code, err)
	}
	// Total witness outage forces fail-closed 503 on /readyz and reads.
	pgWitness.unavailable.Store(true)
	resp, err := noCertClient.Get(tsA.URL + "/readyz")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 during witness outage, got err=%v resp=%v", err, resp)
	}
	resp.Body.Close()
	if code, _, err := post(tsA.URL, readonlyClient, "/v1/replay-registry", token, resolveReq); err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 during witness outage on read, got %d %v", code, err)
	}
	// Witness recovers; fresh restarted server reconciles run2 cleanly.
	pgWitness.unavailable.Store(false)
	_, _, tsRestarted := buildStoreAndServer(pool, []RecoveryFloor{{Namespace: prodNS, MinSequence: 2}})
	defer tsRestarted.Close()
	lookup2 := map[string]any{"schemaVersion": 1, "action": "lookup-run", "runId": run2, "runNonce": nonce2}
	code, raw, err = post(tsRestarted.URL, readonlyClient, "/v1/replay-registry", token, lookup2)
	if err != nil || code != http.StatusOK {
		t.Fatalf("reconciled lookup after witness recovery failed: %d %v %s", code, err, string(raw))
	}
	if verifySigned(raw, "lookup-run")["state"] != "reserved" {
		t.Fatalf("expected run2 to reconcile to reserved after restart, got %s", string(raw))
	}

	// === 4. Stale PostgreSQL restore detection via independent witness ===
	// Simulate restoring operational PostgreSQL back to genesis checkpoint 0 while witness is at sequence >= 3!
	var genPayload, genSig []byte
	var genDigest string
	if err := pool.QueryRow(ctx, `SELECT payload, payload_sha256, signature FROM replay_registry_checkpoints WHERE namespace=$1 AND sequence=0`, prodNS).Scan(&genPayload, &genDigest, &genSig); err != nil {
		t.Fatalf("read genesis checkpoint: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM replay_registry_checkpoints WHERE namespace=$1 AND sequence > 0`, prodNS); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE replay_registry_checkpoint_heads SET sequence=0, payload=$2, payload_sha256=$3, signature=$4 WHERE namespace=$1`,
		prodNS, genPayload, genDigest, genSig); err != nil {
		t.Fatal(err)
	}
	// Witness immediately detects rollback even if floor is 0!
	if err := storeA.VerifyRecoveryFloors(ctx); err == nil || !strings.Contains(err.Error(), "rollback detected") {
		t.Fatalf("expected witness rollback detection after stale DB restore, got %v", err)
	}
	resp, err = noCertClient.Get(tsA.URL + "/readyz")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 after stale DB restore, got err=%v resp=%v", err, resp)
	}
	resp.Body.Close()
	if code, _, err := post(tsA.URL, prodClient, "/v1/replay-registry", token, lookup2); err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after stale DB restore, got %d %v", code, err)
	}
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func randHex32() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type replayTestPKI struct {
	caPool             *x509.CertPool
	serverCert         tls.Certificate
	prodClientCert     tls.Certificate
	confClientCert     tls.Certificate
	readonlyClientCert tls.Certificate
	unauthorizedCert   tls.Certificate
}

func generateReplayTestPKI(t *testing.T) replayTestPKI {
	t.Helper()
	now := time.Now().Add(-time.Minute)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kordex-replay-test-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, isServer bool) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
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
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, _ := x509.MarshalECPrivateKey(k)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}

	return replayTestPKI{
		caPool:             caPool,
		serverCert:         signLeaf(2, "localhost", true),
		prodClientCert:     signLeaf(3, "kordex-replay-prod-client", false),
		confClientCert:     signLeaf(4, "kordex-replay-conf-client", false),
		readonlyClientCert: signLeaf(5, "kordex-replay-readonly-client", false),
		unauthorizedCert:   signLeaf(6, "kordex-unauthorized-client", false),
	}
}
