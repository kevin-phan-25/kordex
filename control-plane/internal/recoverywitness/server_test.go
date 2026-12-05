package recoverywitness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"kordex.local/control-plane/internal/truststate"
)

func TestPostgresWitnessHTTPProtocol(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("KORDEX_WITNESS_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("KORDEX_WITNESS_TEST_DATABASE_URL is required for the independent PostgreSQL witness integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	server, authorityPrivate, witnessPublic, clientCert := newIntegrationServer(t, ctx, pool)
	handler := server.Handler()
	customerID := server.cfg.CustomerID
	namespace := "production"
	unauthenticated := httptest.NewRequest(http.MethodPost, "/v1/checkpoints/read", strings.NewReader("{}"))
	unauthenticated.Header.Set("Content-Type", "application/json")
	unauthenticatedResponse := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticatedResponse, unauthenticated)
	if unauthenticatedResponse.Code != http.StatusForbidden {
		t.Fatalf("request without verified mTLS identity status=%d", unauthenticatedResponse.Code)
	}
	wrongClient := *clientCert
	wrongClient.Subject.CommonName = "unapproved-client"
	unauthorized := httptest.NewRequest(http.MethodPost, "/v1/checkpoints/read", strings.NewReader("{}"))
	unauthorized.Header.Set("Content-Type", "application/json")
	unauthorized.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{&wrongClient}, VerifiedChains: [][]*x509.Certificate{{&wrongClient}}}
	unauthorizedResponse := httptest.NewRecorder()
	handler.ServeHTTP(unauthorizedResponse, unauthorized)
	if unauthorizedResponse.Code != http.StatusForbidden {
		t.Fatalf("request from an unapproved mTLS subject status=%d", unauthorizedResponse.Code)
	}
	wrongNamespace := signedRead(t, server, authorityPrivate, customerID, "other-namespace", "scope")
	if got := postAsClient(t, handler, "/v1/checkpoints/read", wrongNamespace, clientCert).Code; got != http.StatusForbidden {
		t.Fatalf("request for unauthorized namespace status=%d", got)
	}
	invalidSignature := signedRead(t, server, authorityPrivate, customerID, namespace, "invalid-signature")
	invalidSignature.Signature = strings.Repeat("A", 86)
	if got := postAsClient(t, handler, "/v1/checkpoints/read", invalidSignature, clientCert).Code; got != http.StatusUnauthorized {
		t.Fatalf("request with invalid authority signature status=%d", got)
	}

	read := signedRead(t, server, authorityPrivate, customerID, namespace, "initial-read")
	response := postAsClient(t, handler, "/v1/checkpoints/read", read, clientCert)
	if response.Code != http.StatusOK {
		t.Fatalf("read empty head status = %d: %s", response.Code, response.Body.String())
	}
	empty := decodeReceipt(t, response.Body.Bytes())
	verifyReceipt(t, empty, witnessPublic, read.RequestID)
	if empty.Sequence != -1 || empty.Digest != truststate.EmptyDigest {
		t.Fatalf("unexpected empty head: sequence=%d", empty.Sequence)
	}

	genesis := signedAdvance(t, server, authorityPrivate, 0, truststate.EmptyDigest, "", truststate.EmptyDigest)
	response = postAsClient(t, handler, "/v1/checkpoints/advance", genesis, clientCert)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized genesis advance status = %d: %s", response.Code, response.Body.String())
	}
	genesisReceipt := decodeReceipt(t, response.Body.Bytes())
	verifyReceipt(t, genesisReceipt, witnessPublic, genesis.Checkpoint.RequestID)
	if genesisReceipt.Sequence != 0 || genesisReceipt.Digest != genesis.Checkpoint.Digest {
		t.Fatal("genesis receipt does not bind committed checkpoint")
	}

	// Lost acknowledgment recovery retries the same signed event with a fresh
	// challenge; the witness returns the already committed head without a second
	// event or operation.
	genesisRetry := genesis
	genesisRetry.Checkpoint.RequestID = challenge(t)
	genesisRetry.Checkpoint.IssuedAt = time.Now().UTC().Format(time.RFC3339Nano)
	genesisRetry.RequestSignature = signCanonical(t, authorityPrivate, func() any { x := genesisRetry; x.RequestSignature = ""; return x }())
	response = postAsClient(t, handler, "/v1/checkpoints/advance", genesisRetry, clientCert)
	if response.Code != http.StatusOK {
		t.Fatalf("idempotent retry status = %d: %s", response.Code, response.Body.String())
	}
	retryReceipt := decodeReceipt(t, response.Body.Bytes())
	verifyReceipt(t, retryReceipt, witnessPublic, genesisRetry.Checkpoint.RequestID)
	if retryReceipt.Sequence != 0 || retryReceipt.Digest != genesisReceipt.Digest {
		t.Fatal("idempotent retry changed the durable head")
	}

	// A reused transport challenge is rejected even when the signed request is
	// otherwise valid.
	response = postAsClient(t, handler, "/v1/checkpoints/advance", genesisRetry, clientCert)
	if response.Code != http.StatusConflict {
		t.Fatalf("replayed advance status = %d, want conflict", response.Code)
	}

	operationID := "operation-test-0001"
	opHash := digestText("operation")
	next := signedAdvance(t, server, authorityPrivate, 1, genesisReceipt.Digest, operationID, opHash)
	response = postAsClient(t, handler, "/v1/checkpoints/advance", next, clientCert)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized next advance status = %d: %s", response.Code, response.Body.String())
	}
	advanced := decodeReceipt(t, response.Body.Bytes())
	verifyReceipt(t, advanced, witnessPublic, next.Checkpoint.RequestID)
	if advanced.Sequence != 1 || advanced.OperationID != operationID {
		t.Fatal("receipt omitted committed operation binding")
	}

	// Concurrent advancement from the same prior head is linearized: exactly
	// one successor is accepted and the conflicting branch cannot replace it.
	branchA := signedAdvance(t, server, authorityPrivate, 2, advanced.Digest, "operation-test-0002", digestText("operation-2"))
	branchB := signedAdvance(t, server, authorityPrivate, 2, advanced.Digest, "operation-test-0003", digestText("operation-3"))
	results := make(chan int, 2)
	for _, item := range []truststate.WitnessAdvanceRequest{branchA, branchB} {
		go func(req truststate.WitnessAdvanceRequest) {
			results <- postAsClient(t, handler, "/v1/checkpoints/advance", req, clientCert).Code
		}(item)
	}
	status1, status2 := <-results, <-results
	if !((status1 == http.StatusOK && status2 == http.StatusConflict) || (status2 == http.StatusOK && status1 == http.StatusConflict)) {
		t.Fatalf("concurrent successors statuses=(%d,%d), want one success and one conflict", status1, status2)
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM kordex_recovery_witness_events WHERE customer_id=$1 AND namespace=$2`, customerID, namespace).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("persisted event count=%d, want 3", count)
	}
	if _, err := pool.Exec(ctx, `UPDATE kordex_recovery_witness_events SET digest=$3 WHERE customer_id=$1 AND namespace=$2 AND sequence=1`, customerID, namespace, digestText("tamper")); err == nil {
		t.Fatal("witness event update was not blocked by append-only protection")
	}

	// Reconstruct the service after a process restart and confirm its signed head
	// is still read from the independent PostgreSQL store.
	restarted, err := New(ctx, pool, server.cfg)
	if err != nil {
		t.Fatal(err)
	}
	readAfterRestart := signedRead(t, restarted, authorityPrivate, customerID, namespace, "restart-read")
	response = postAsClient(t, restarted.Handler(), "/v1/checkpoints/read", readAfterRestart, clientCert)
	if response.Code != http.StatusOK {
		t.Fatalf("post-restart read status = %d: %s", response.Code, response.Body.String())
	}
	final := decodeReceipt(t, response.Body.Bytes())
	verifyReceipt(t, final, witnessPublic, readAfterRestart.RequestID)
	if final.Sequence != 2 || (final.Digest != branchA.Checkpoint.Digest && final.Digest != branchB.Checkpoint.Digest) {
		t.Fatal("post-restart head does not match the single committed successor")
	}
}

func newIntegrationServer(t *testing.T, ctx context.Context, pool *pgxpool.Pool) (*Server, ed25519.PrivateKey, ed25519.PublicKey, *x509.Certificate) {
	t.Helper()
	_, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, witnessPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "witness-integration-client"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, clientTemplate, clientPrivate.Public(), clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	identity := fmt.Sprintf("witness-test-%x", serial.Bytes())
	customer := "customer-test-" + identity
	server, err := New(ctx, pool, Config{WitnessID: identity, CustomerID: customer, AuthorityID: "authority-test-01",
		AuthorityKey: authorityPrivate.Public().(ed25519.PublicKey), WitnessKey: witnessPrivate,
		AllowedNames: []string{"production"}, AllowedSubjects: []string{"witness-integration-client"}})
	if err != nil {
		t.Fatal(err)
	}
	return server, authorityPrivate, witnessPrivate.Public().(ed25519.PublicKey), clientCert
}

func signedRead(t *testing.T, server *Server, authority ed25519.PrivateKey, customer, namespace, suffix string) truststate.WitnessReadRequest {
	t.Helper()
	request := truststate.WitnessReadRequest{ProtocolVersion: truststate.RecoveryWitnessProtocol, WitnessID: server.cfg.WitnessID,
		AuthorityID: server.cfg.AuthorityID, AuthorityKeyFingerprint: server.authorityFP, CustomerID: customer,
		Namespace: namespace, RequestID: challenge(t), IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	request.Signature = signCanonical(t, authority, func() any { x := request; x.Signature = ""; return x }())
	_ = suffix
	return request
}

func signedAdvance(t *testing.T, server *Server, authority ed25519.PrivateKey, sequence int64, previous, operationID, operationSHA string) truststate.WitnessAdvanceRequest {
	t.Helper()
	event := truststate.RecoveryEvent{ProtocolVersion: "kordex-trust-recovery-authority-v1", AuthorityID: server.cfg.AuthorityID,
		AuthorityClusterID: "postgres-system-identifier-test", AuthorityKeyFingerprint: server.authorityFP,
		BindingTrustVersion: 1, CustomerID: server.cfg.CustomerID, Namespace: "production", Sequence: sequence,
		PreviousDigest: previous, OperationID: operationID, OperationSHA256: operationSHA, Outcome: "accepted",
		TargetSequence: sequence, TargetConfigurationSHA256: digestText("target"), TargetRootFingerprint: digestText("root"),
		TargetRootSignatureSHA256: digestText("root-signature"), ResultSequence: sequence,
		ResultConfigurationSHA256: digestText("result"), ResultRootFingerprint: digestText("result-root"),
		ResultRootSignatureSHA256: digestText("result-signature"), OriginalRequestID: challenge(t), DecidedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if sequence == 0 {
		event.OperationSHA256 = truststate.EmptyDigest
	}
	payload, err := truststate.CanonicalJSON(event)
	if err != nil {
		t.Fatal(err)
	}
	digest := truststate.SHA256Hex(payload)
	cp := truststate.WitnessCheckpoint{ProtocolVersion: truststate.RecoveryWitnessProtocol, WitnessID: server.cfg.WitnessID,
		AuthorityID: server.cfg.AuthorityID, AuthorityKeyFingerprint: server.authorityFP, CustomerID: server.cfg.CustomerID,
		Namespace: event.Namespace, Sequence: sequence, Digest: digest, PreviousDigest: previous,
		OperationID: operationID, OperationSHA256: event.OperationSHA256, RequestID: challenge(t), IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if sequence > 0 {
		cp.OperationSHA256 = operationSHA
	}
	request := truststate.WitnessAdvanceRequest{Checkpoint: cp, Payload: base64.RawStdEncoding.EncodeToString(payload),
		CheckpointSignature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(authority, payload))}
	request.RequestSignature = signCanonical(t, authority, func() any { x := request; x.RequestSignature = ""; return x }())
	return request
}

func postAsClient(t *testing.T, handler http.Handler, path string, value any, cert *x509.Certificate) *httptest.ResponseRecorder {
	t.Helper()
	body, err := truststate.CanonicalJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func decodeReceipt(t *testing.T, raw []byte) truststate.WitnessReceipt {
	t.Helper()
	var receipt truststate.WitnessReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func verifyReceipt(t *testing.T, receipt truststate.WitnessReceipt, public ed25519.PublicKey, requestID string) {
	t.Helper()
	sig, err := base64.RawStdEncoding.DecodeString(receipt.Signature)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := receipt
	unsigned.Signature = ""
	payload, err := truststate.CanonicalJSON(unsigned)
	if err != nil || !ed25519.Verify(public, payload, sig) || receipt.RequestID != requestID ||
		receipt.ProtocolVersion != truststate.RecoveryWitnessProtocol {
		t.Fatal("witness receipt signature or request binding is invalid")
	}
}

func signCanonical(t *testing.T, key ed25519.PrivateKey, value any) string {
	t.Helper()
	canonical, err := truststate.CanonicalJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawStdEncoding.EncodeToString(ed25519.Sign(key, canonical))
}

func challenge(t *testing.T) string {
	t.Helper()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(nonce[:])
}

func digestText(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
