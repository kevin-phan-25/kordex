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

func TestServerConfigAndFloorValidation(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := NewStore(nil, "reg-1", priv, ""); err == nil {
		t.Fatal("expected error for nil pool")
	}
	store := &Store{registryIdentity: "reg-1", signingKey: priv, floors: map[string]RecoveryFloor{}}
	if _, err := NewServer(store, ServerConfig{RegistryIdentity: "reg-1"}); err == nil {
		t.Fatal("expected error when no auth mechanism is configured")
	}
	if _, err := NewServer(store, ServerConfig{
		RegistryIdentity:    "reg-1",
		ProductionNamespace: "kordex-conformance-bad",
		BearerToken:         "0123456789abcdef",
	}); err == nil {
		t.Fatal("expected error when production namespace uses conformance prefix")
	}
	if err := store.SetRecoveryFloors([]RecoveryFloor{
		{Namespace: "production", MinSequence: 1},
		{Namespace: "production", MinSequence: 2},
	}); err == nil {
		t.Fatal("expected error on duplicate namespace recovery floor")
	}
	if err := store.SetRecoveryFloors([]RecoveryFloor{
		{Namespace: "production", MinSequence: -1},
	}); err == nil {
		t.Fatal("expected error on negative recovery floor")
	}
}

func TestReplayRegistryRealPostgresEndToEnd(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("KORDEX_TEST_DATABASE_URL"))
	if dbURL == "" {
		t.Skip("KORDEX_TEST_DATABASE_URL not set; skipping real PostgreSQL replay-registry tests")
	}

	ctx := context.Background()
	pool1, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("pgxpool.New #1: %v", err)
	}
	defer pool1.Close()

	for _, stmt := range []string{
		`DROP TABLE IF EXISTS replay_registry_audit_log`,
		`DROP TABLE IF EXISTS replay_registry_acceptances`,
		`DROP TABLE IF EXISTS replay_registry_runs`,
		`DROP TABLE IF EXISTS replay_registry_sequences`,
		`DROP TABLE IF EXISTS replay_registry_schema_migrations`,
	} {
		if _, err := pool1.Exec(ctx, stmt); err != nil {
			t.Fatalf("cleanup %s: %v", stmt, err)
		}
	}

	pool2, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("pgxpool.New #2: %v", err)
	}
	defer pool2.Close()

	regPub, regPriv, _ := ed25519.GenerateKey(rand.Reader)
	regFP, _ := truststate.SPKIFingerprint(regPub)

	const (
		regID = "kiqt-replay-registry-v1"
		token = "kordex-replay-bearer-token-0123456789abcdef"
	)

	store1, err := NewStore(pool1, regID, regPriv, regFP)
	if err != nil {
		t.Fatalf("NewStore #1: %v", err)
	}
	store2, err := NewStore(pool2, regID, regPriv, regFP)
	if err != nil {
		t.Fatalf("NewStore #2: %v", err)
	}

	// 1. Concurrent multi-replica migration safety.
	var migWG sync.WaitGroup
	migErrs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		migWG.Add(1)
		st := store1
		if i%2 == 1 {
			st = store2
		}
		go func(s *Store) {
			defer migWG.Done()
			if err := s.ApplyMigrations(ctx); err != nil {
				migErrs <- err
			}
		}(st)
	}
	migWG.Wait()
	close(migErrs)
	for err := range migErrs {
		t.Fatalf("concurrent ApplyMigrations failed: %v", err)
	}

	pki := generateTestPKI(t, "kordex-replay-client")

	startReplica := func(st *Store, enableConf bool) *httptest.Server {
		h, err := NewServer(st, ServerConfig{
			RegistryIdentity:           regID,
			ProductionNamespace:        "production",
			EnableConformanceNamespace: enableConf,
			BearerToken:                token,
			RequireClientCert:          true,
			AllowedClientSubjects:      []string{"kordex-replay-client"},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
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

	ts1 := startReplica(store1, true)
	defer ts1.Close()
	ts2 := startReplica(store2, false) // second replica without conformance enabled
	defer ts2.Close()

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

	post := func(c *http.Client, baseURL, path, bearer string, body map[string]any) (int, []byte) {
		t.Helper()
		raw, err := truststate.CanonicalJSON(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("POST %s%s: %v", baseURL, path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	verifyReceipt := func(raw []byte, expectedAction string) map[string]any {
		t.Helper()
		val, err := truststate.ParseStrictJSON(raw)
		if err != nil {
			t.Fatalf("parse receipt: %v raw=%s", err, string(raw))
		}
		obj := val.(map[string]any)
		// Exact canonical wire format check matching verify-m3-evidence-provenance.py.
		reCanon, err := truststate.CanonicalJSON(obj)
		if err != nil || string(reCanon) != string(raw) {
			t.Fatalf("wire receipt is not canonical JSON")
		}
		sigHex, _ := obj["signature"].(string)
		sig, err := hex.DecodeString(sigHex)
		if err != nil || len(sig) != ed25519.SignatureSize {
			t.Fatalf("invalid signature hex: %q", sigHex)
		}
		unsigned := make(map[string]any, len(obj)-1)
		for k, v := range obj {
			if k != "signature" {
				unsigned[k] = v
			}
		}
		canonUnsigned, err := truststate.CanonicalJSON(unsigned)
		if err != nil {
			t.Fatalf("canonicalize unsigned: %v", err)
		}
		if !ed25519.Verify(regPub, canonUnsigned, sig) {
			t.Fatalf("Ed25519 verification failed for %s receipt", expectedAction)
		}
		if obj["action"] != expectedAction || obj["registryIdentity"] != regID {
			t.Fatalf("unexpected receipt action/identity: %v", obj)
		}
		return obj
	}

	randHex32 := func() string {
		var b [32]byte
		_, _ = rand.Read(b[:])
		return hex.EncodeToString(b[:])
	}

	now := time.Now().UTC()
	runID := "run-m3-001"
	nonce := randHex32()
	matrixSHA := truststate.SHA256Hex([]byte("canonical-matrix-v1"))
	trustSHA := truststate.SHA256Hex([]byte("customer-trust-v1"))
	reserveBody := map[string]any{
		"schemaVersion":            1,
		"action":                   "reserve-run",
		"runId":                    runID,
		"runNonce":                 nonce,
		"canonicalMatrixSha256":    matrixSHA,
		"trustConfigurationSha256": trustSHA,
		"createdAt":                now.Add(-time.Minute).Format(time.RFC3339),
		"expiresAt":                now.Add(24 * time.Hour).Format(time.RFC3339),
	}

	// 2. Auth failures and probe readiness.
	if resp, err := noCertClient.Get(ts1.URL + "/readyz"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz failed: err=%v resp=%v", err, resp)
	} else {
		resp.Body.Close()
	}
	if code, _ := post(noCertClient, ts1.URL, "/v1/replay-registry", token, reserveBody); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without mTLS cert, got %d", code)
	}
	if code, _ := post(authClient, ts1.URL, "/v1/replay-registry", "wrong-token-0123456789", reserveBody); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong bearer token, got %d", code)
	}

	// 3. Multi-replica concurrent reserve-run (12 goroutines split across ts1 and ts2).
	var (
		wg            sync.WaitGroup
		mu            sync.Mutex
		newlyReserved int
		alreadyRes    int
		winnerRaw     []byte
		winnerSeq     int64
	)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		target := ts1.URL
		if i%2 == 1 {
			target = ts2.URL
		}
		go func(url string) {
			defer wg.Done()
			code, raw := post(authClient, url, "/v1/replay-registry", token, reserveBody)
			if code != http.StatusOK {
				t.Errorf("concurrent reserve HTTP %d: %s", code, string(raw))
				return
			}
			rec := verifyReceipt(raw, "reserve-run")
			seq, _ := asInt64(rec["sequence"])
			mu.Lock()
			defer mu.Unlock()
			if winnerSeq == 0 {
				winnerSeq = seq
			} else if seq != winnerSeq {
				t.Errorf("inconsistent sequence across replicas: %d vs %d", seq, winnerSeq)
			}
			switch rec["status"] {
			case "newly-reserved":
				newlyReserved++
				winnerRaw = raw
			case "already-reserved":
				alreadyRes++
			default:
				t.Errorf("unexpected reserve status: %v", rec["status"])
			}
		}(target)
	}
	wg.Wait()
	if newlyReserved != 1 || alreadyRes != 11 {
		t.Fatalf("expected 1 newly-reserved and 11 already-reserved, got %d / %d", newlyReserved, alreadyRes)
	}
	reservationSHA := truststate.SHA256Hex(winnerRaw)

	// 4. Conflicting runId/runNonce pairings rejected cleanly.
	altNonceBody := map[string]any{
		"schemaVersion": 1, "action": "reserve-run", "runId": runID, "runNonce": randHex32(),
		"canonicalMatrixSha256": matrixSHA, "trustConfigurationSha256": trustSHA,
		"createdAt": reserveBody["createdAt"], "expiresAt": reserveBody["expiresAt"],
	}
	code, raw := post(authClient, ts1.URL, "/v1/replay-registry", token, altNonceBody)
	if code != http.StatusOK || verifyReceipt(raw, "reserve-run")["status"] != "conflict" {
		t.Fatalf("expected conflict for same runId with new nonce, got %d %s", code, string(raw))
	}
	altRunBody := map[string]any{
		"schemaVersion": 1, "action": "reserve-run", "runId": "run-m3-other", "runNonce": nonce,
		"canonicalMatrixSha256": matrixSHA, "trustConfigurationSha256": trustSHA,
		"createdAt": reserveBody["createdAt"], "expiresAt": reserveBody["expiresAt"],
	}
	code, raw = post(authClient, ts2.URL, "/v1/replay-registry", token, altRunBody)
	if code != http.StatusOK || verifyReceipt(raw, "reserve-run")["status"] != "conflict" {
		t.Fatalf("expected conflict for reused nonce with new runId, got %d %s", code, string(raw))
	}

	// 5. Namespace isolation: same runId/runNonce is isolated in kordex-conformance-* on ts1,
	// and blocked (403) on ts2 where conformance is disabled.
	if code, _ := post(authClient, ts2.URL, "/v1/conformance/kordex-conformance-iso1", token, reserveBody); code != http.StatusForbidden {
		t.Fatalf("expected 403 on disabled conformance replica, got %d", code)
	}
	if code, _ := post(authClient, ts1.URL, "/v1/conformance/production", token, reserveBody); code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-conformance path under /v1/conformance/, got %d", code)
	}
	code, raw = post(authClient, ts1.URL, "/v1/conformance/kordex-conformance-iso1", token, reserveBody)
	if code != http.StatusOK || verifyReceipt(raw, "reserve-run")["status"] != "newly-reserved" {
		t.Fatalf("expected isolated conformance namespace to reserve independently, got %d %s", code, string(raw))
	}

	// 6. Multi-replica concurrent accept-run (12 goroutines across ts1 and ts2).
	manifestSHA := truststate.SHA256Hex([]byte("manifest-001"))
	reviewSHA := truststate.SHA256Hex([]byte("review-001"))
	acceptBody := map[string]any{
		"schemaVersion":            1,
		"action":                   "accept-run",
		"challenge":                randHex32(),
		"runId":                    runID,
		"runNonce":                 nonce,
		"manifestSha256":           manifestSHA,
		"reviewSha256":             reviewSHA,
		"trustConfigurationSha256": trustSHA,
		"canonicalMatrixSha256":    matrixSHA,
		"reservationSha256":        reservationSHA,
	}
	var (
		newlyAcc   int
		alreadyAcc int
		accSeq     int64
	)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		target := ts1.URL
		if i%2 == 1 {
			target = ts2.URL
		}
		go func(url string) {
			defer wg.Done()
			code, raw := post(authClient, url, "/v1/replay-registry", token, acceptBody)
			if code != http.StatusOK {
				t.Errorf("concurrent accept HTTP %d: %s", code, string(raw))
				return
			}
			rec := verifyReceipt(raw, "accept-run")
			seq, _ := asInt64(rec["sequence"])
			mu.Lock()
			defer mu.Unlock()
			if accSeq == 0 {
				accSeq = seq
			} else if seq != accSeq {
				t.Errorf("inconsistent accept sequence: %d vs %d", seq, accSeq)
			}
			switch rec["claim"] {
			case "newly-accepted":
				newlyAcc++
			case "already-accepted":
				alreadyAcc++
			default:
				t.Errorf("unexpected accept claim: %v", rec["claim"])
			}
		}(target)
	}
	wg.Wait()
	if newlyAcc != 1 || alreadyAcc != 11 {
		t.Fatalf("expected 1 newly-accepted and 11 already-accepted, got %d / %d", newlyAcc, alreadyAcc)
	}

	// 7. Replaying same manifestSha256 under a brand-new reserved run must return conflict.
	run2ID, run2Nonce := "run-m3-002", randHex32()
	res2Body := map[string]any{
		"schemaVersion": 1, "action": "reserve-run", "runId": run2ID, "runNonce": run2Nonce,
		"canonicalMatrixSha256": matrixSHA, "trustConfigurationSha256": trustSHA,
		"createdAt": reserveBody["createdAt"], "expiresAt": reserveBody["expiresAt"],
	}
	code, res2Raw := post(authClient, ts1.URL, "/v1/replay-registry", token, res2Body)
	if code != http.StatusOK || verifyReceipt(res2Raw, "reserve-run")["status"] != "newly-reserved" {
		t.Fatalf("reserve run 2 failed: %d %s", code, string(res2Raw))
	}
	dupManifestAccept := map[string]any{
		"schemaVersion": 1, "action": "accept-run", "challenge": randHex32(),
		"runId": run2ID, "runNonce": run2Nonce,
		"manifestSha256": manifestSHA, "reviewSha256": truststate.SHA256Hex([]byte("review-002")),
		"trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA,
		"reservationSha256": truststate.SHA256Hex(res2Raw),
	}
	code, raw = post(authClient, ts2.URL, "/v1/replay-registry", token, dupManifestAccept)
	if code != http.StatusOK || verifyReceipt(raw, "accept-run")["claim"] != "conflict" {
		t.Fatalf("expected conflict on duplicate manifestSha256 across runs, got %d %s", code, string(raw))
	}

	// 8. Expiration + indefinite retention: expired reservation cannot be accepted, nor re-reserved.
	expRunID, expNonce := "run-m3-expired", randHex32()
	expReserve := map[string]any{
		"schemaVersion": 1, "action": "reserve-run", "runId": expRunID, "runNonce": expNonce,
		"canonicalMatrixSha256": matrixSHA, "trustConfigurationSha256": trustSHA,
		"createdAt": now.Add(-2 * time.Hour).Format(time.RFC3339),
		"expiresAt": now.Add(-1 * time.Hour).Format(time.RFC3339),
	}
	code, expResRaw := post(authClient, ts1.URL, "/v1/replay-registry", token, expReserve)
	if code != http.StatusOK || verifyReceipt(expResRaw, "reserve-run")["status"] != "newly-reserved" {
		t.Fatalf("expired reservation insert failed: %d %s", code, string(expResRaw))
	}
	expAccept := map[string]any{
		"schemaVersion": 1, "action": "accept-run", "challenge": randHex32(),
		"runId": expRunID, "runNonce": expNonce,
		"manifestSha256": truststate.SHA256Hex([]byte("manifest-exp")),
		"reviewSha256":   truststate.SHA256Hex([]byte("review-exp")),
		"trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA,
		"reservationSha256": truststate.SHA256Hex(expResRaw),
	}
	code, raw = post(authClient, ts1.URL, "/v1/replay-registry", token, expAccept)
	if code != http.StatusOK || verifyReceipt(raw, "accept-run")["claim"] != "conflict" {
		t.Fatalf("expected conflict for expired reservation accept, got %d %s", code, string(raw))
	}

	// 9. Lookup reconciliation & restart durability.
	ts1.Close()
	ts2.Close()
	pool1.Close()
	pool2.Close()

	pool3, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("reconnect pgxpool: %v", err)
	}
	defer pool3.Close()
	store3, err := NewStore(pool3, regID, regPriv, regFP)
	if err != nil {
		t.Fatalf("NewStore after restart: %v", err)
	}
	// Configure recovery floor matching current production state (sequence >= 4, runs >= 3, accepted >= 1).
	if err := store3.SetRecoveryFloors([]RecoveryFloor{{
		Namespace:        "production",
		MinSequence:      4,
		MinRunsCount:     3,
		MinAcceptedCount: 1,
	}}); err != nil {
		t.Fatalf("SetRecoveryFloors: %v", err)
	}
	ts3 := startReplica(store3, true)
	defer ts3.Close()

	code, raw = post(authClient, ts3.URL, "/v1/replay-registry", token, map[string]any{
		"schemaVersion": 1, "action": "lookup-run", "runId": runID, "runNonce": nonce,
	})
	if code != http.StatusOK {
		t.Fatalf("lookup after restart HTTP %d: %s", code, string(raw))
	}
	lk := verifyReceipt(raw, "lookup-run")
	if lk["state"] != "accepted" || lk["reservationSha256"] != reservationSHA || lk["operationId"] == "" {
		t.Fatalf("unexpected lookup state after restart: %v", lk)
	}

	var auditCount int
	if err := pool3.QueryRow(ctx, `SELECT COUNT(*) FROM replay_registry_audit_log WHERE namespace = 'production'`).Scan(&auditCount); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if auditCount < 28 {
		t.Fatalf("expected durable audit rows >= 28, got %d", auditCount)
	}

	// 10. Stale restoration rollback detection via recovery floor fails closed.
	if _, err := pool3.Exec(ctx, `UPDATE replay_registry_sequences SET next_sequence = 2 WHERE namespace = 'production'`); err != nil {
		t.Fatalf("simulate stale sequence rollback: %v", err)
	}
	if resp, err := noCertClient.Get(ts3.URL + "/readyz"); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 after stale DB rollback, got err=%v resp=%v", err, resp)
	} else {
		resp.Body.Close()
	}
	if code, _ := post(authClient, ts3.URL, "/v1/replay-registry", token, reserveBody); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on reserve-run after stale DB rollback, got %d", code)
	}

	// 11. Database outage fail-closed.
	pool3.Close()
	if resp, err := noCertClient.Get(ts3.URL + "/readyz"); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 on DB outage, got err=%v resp=%v", err, resp)
	} else {
		resp.Body.Close()
	}
	if code, _ := post(authClient, ts3.URL, "/v1/replay-registry", token, reserveBody); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on DB outage, got %d", code)
	}
}

type testPKI struct {
	caPool     *x509.CertPool
	serverCert tls.Certificate
	clientCert tls.Certificate
}

func generateTestPKI(t *testing.T, cn string) testPKI {
	t.Helper()
	now := time.Now().Add(-time.Minute)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kordex-replay-ca"},
		NotBefore: now, NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, name string, isServer bool) tls.Certificate {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now, NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, _ := x509.MarshalECPrivateKey(key)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		tc, _ := tls.X509KeyPair(certPEM, keyPEM)
		return tc
	}
	return testPKI{
		caPool:     caPool,
		serverCert: signLeaf(2, "localhost", true),
		clientCert: signLeaf(3, cn, false),
	}
}
