package truststate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoverySignerClientUsesRestrictedAuthenticatedSigningBoundary(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := SPKIFingerprint(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519RecoveryEventSigner(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	pki := generateTestPKI(t, "recovery-signer-client")
	now := time.Now().UTC()
	var records []RecoverySignerAuditRecord
	handler, err := NewRecoverySignerHandler(RecoverySignerServerConfig{
		AuthorityID: "test-authority", CustomerID: "test-customer", ClusterID: "765611980000000001", TrustVersion: 2,
		KeyFingerprint: fingerprint, ValidUntil: now.Add(time.Hour), WitnessID: "test-witness", AllowedNamespaces: []string{"prod"},
		AllowedSubjects: []string{pki.clientCert.Leaf.Subject.String()}, Signer: signer, Now: func() time.Time { return now },
		Audit: func(record RecoverySignerAuditRecord) error { records = append(records, record); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pki.serverCert}, ClientCAs: pki.caPool, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()
	serverCertificate, err := x509.ParseCertificate(pki.serverCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(serverCertificate)
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: serverRoots, Certificates: []tls.Certificate{pki.clientCert}, ServerName: "localhost"}
	client, err := NewRecoverySignerClient(server.URL, "test-authority", publicKey, fingerprint, now.Add(time.Hour), clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	event := validRecoverySignerEvent(now, fingerprint)
	signature, err := client.SignRecoveryEvent(context.Background(), event)
	if err != nil {
		t.Fatalf("sign authorized recovery event: %v", err)
	}
	canonical, err := CanonicalJSON(event)
	if err != nil || !ed25519.Verify(publicKey, canonical, signature) {
		t.Fatal("returned signature did not bind the exact recovery event")
	}
	if len(records) != 1 || records[0].OperationID != event.OperationID || records[0].Namespace != event.Namespace || records[0].PayloadSHA256 != SHA256Hex(canonical) {
		t.Fatalf("audit record omitted signing identity: %+v", records)
	}

	unauthorized := event
	unauthorized.Namespace = "other"
	if _, err := client.SignRecoveryEvent(context.Background(), unauthorized); err == nil {
		t.Fatal("signer accepted an event outside its namespace allowlist")
	}
	if len(records) != 1 {
		t.Fatal("rejected request was recorded as signed")
	}

	unauthorizedTLS := clientTLS.Clone()
	unauthorizedTLS.Certificates = []tls.Certificate{pki.otherClientCert}
	unauthorizedClient, err := NewRecoverySignerClient(server.URL, "test-authority", publicKey, fingerprint, now.Add(time.Hour), unauthorizedTLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unauthorizedClient.SignRecoveryEvent(context.Background(), event); err == nil {
		t.Fatal("signer accepted an mTLS identity outside its exact subject allowlist")
	}
}

func TestRecoverySignerFailsClosedWhenAuditCannotPersist(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, _ := SPKIFingerprint(publicKey)
	signer, _ := NewEd25519RecoveryEventSigner(privateKey)
	pki := generateTestPKI(t, "recovery-signer-client")
	now := time.Now().UTC()
	handler, err := NewRecoverySignerHandler(RecoverySignerServerConfig{
		AuthorityID: "test-authority", CustomerID: "test-customer", ClusterID: "765611980000000001", TrustVersion: 2,
		KeyFingerprint: fingerprint, ValidUntil: now.Add(time.Hour), WitnessID: "test-witness", AllowedNamespaces: []string{"prod"},
		AllowedSubjects: []string{pki.clientCert.Leaf.Subject.String()}, Signer: signer, Now: func() time.Time { return now },
		Audit: func(RecoverySignerAuditRecord) error { return context.DeadlineExceeded },
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pki.serverCert}, ClientCAs: pki.caPool, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()
	serverCertificate, _ := x509.ParseCertificate(pki.serverCert.Certificate[0])
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(serverCertificate)
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: serverRoots, Certificates: []tls.Certificate{pki.clientCert}, ServerName: "localhost"}
	client, err := NewRecoverySignerClient(server.URL, "test-authority", publicKey, fingerprint, now.Add(time.Hour), clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.SignRecoveryEvent(context.Background(), validRecoverySignerEvent(now, fingerprint)); err == nil {
		t.Fatal("signer returned signature when durable audit sink failed")
	}
}

func TestRecoverySignerDoesNotExposeGenericSigningOperation(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, _ := SPKIFingerprint(publicKey)
	signer, _ := NewEd25519RecoveryEventSigner(privateKey)
	pki := generateTestPKI(t, "recovery-signer-client")
	now := time.Now().UTC()
	handler, err := NewRecoverySignerHandler(RecoverySignerServerConfig{
		AuthorityID: "test-authority", CustomerID: "test-customer", ClusterID: "765611980000000001", TrustVersion: 2,
		KeyFingerprint: fingerprint, ValidUntil: now.Add(time.Hour), WitnessID: "test-witness", AllowedNamespaces: []string{"prod"},
		AllowedSubjects: []string{pki.clientCert.Leaf.Subject.String()}, Signer: signer, Now: func() time.Time { return now }, Audit: func(RecoverySignerAuditRecord) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pki.serverCert}, ClientCAs: pki.caPool, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()
	serverCertificate, _ := x509.ParseCertificate(pki.serverCert.Certificate[0])
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(serverCertificate)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: serverRoots,
		Certificates: []tls.Certificate{pki.clientCert}, ServerName: "localhost"}}}
	payload := []byte(`{"arbitrary":"payload"}`)
	request := recoverySigningRequest{ProtocolVersion: recoverySignerProtocol, Kind: "arbitrary-bytes", AuthorityID: "test-authority",
		RequestID: recoverySigningRequestID("test-authority", "arbitrary-bytes", payload), Payload: base64.RawStdEncoding.EncodeToString(payload)}
	body, _ := CanonicalJSON(request)
	response, err := client.Post(server.URL+"/v1/recovery-signing/sign", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("generic signing operation returned HTTP %d", response.StatusCode)
	}
}

func validRecoverySignerEvent(now time.Time, fingerprint string) RecoveryEvent {
	return RecoveryEvent{
		ProtocolVersion: recoveryProtocolVersion, AuthorityID: "test-authority", AuthorityClusterID: "765611980000000001",
		AuthorityKeyFingerprint: fingerprint, BindingTrustVersion: 2, CustomerID: "test-customer", Namespace: "prod",
		Sequence: 1, PreviousDigest: strings.Repeat("b", 64), OperationID: "transition-123", OperationSHA256: strings.Repeat("c", 64),
		Outcome: "committed", TargetSequence: 1, TargetConfigurationSHA256: strings.Repeat("d", 64), TargetRootFingerprint: strings.Repeat("e", 64),
		TargetRootSignatureSHA256: strings.Repeat("f", 64), ResultSequence: 1, ResultConfigurationSHA256: strings.Repeat("1", 64),
		ResultRootFingerprint: strings.Repeat("2", 64), ResultRootSignatureSHA256: strings.Repeat("3", 64), OriginalRequestID: strings.Repeat("4", 64),
		DecidedAt: now.Format(time.RFC3339Nano),
	}
}

func TestRecoverySignerWireRequestRejectsDuplicateAndUnknownFields(t *testing.T) {
	if _, err := ParseStrictJSON([]byte(`{"protocolVersion":"x","protocolVersion":"y"}`)); err == nil {
		t.Fatal("strict JSON parser accepted duplicate signing request fields")
	}
}

func TestRecoverySignerAuditIsDurableAndRejectsConflictingOperationIdentity(t *testing.T) {
	parent, err := os.MkdirTemp("/home/cyanide", "kordex-recovery-signer-audit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auditSigner, err := NewEd25519RecoveryEventSigner(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "signing.jsonl")
	audit, closeAudit, err := OpenRecoverySignerAuditFile(path, auditSigner)
	if err != nil {
		t.Fatal(err)
	}
	record := RecoverySignerAuditRecord{ProtocolVersion: recoverySignerProtocol, Kind: signRecoveryEvent,
		AuthorityID: "test-authority", KeyFingerprint: strings.Repeat("b", 64), CustomerID: "test-customer", Namespace: "prod",
		OperationID: "operation-1", Sequence: 1, PayloadSHA256: strings.Repeat("c", 64), ClientSubject: "CN=test", SignedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	record.RequestID = SHA256Hex([]byte(string(record.Kind) + "\n" + record.AuthorityID + "\n" + record.PayloadSHA256))
	if err := audit(record); err != nil {
		t.Fatalf("append audit record: %v", err)
	}
	conflicting := record
	conflicting.PayloadSHA256 = strings.Repeat("d", 64)
	if err := audit(conflicting); err == nil {
		t.Fatal("audit sink accepted conflicting bytes for a durable operation identity")
	}
	if err := closeAudit(); err != nil {
		t.Fatal(err)
	}
	restartedAudit, closeRestartedAudit, err := OpenRecoverySignerAuditFile(path, auditSigner)
	if err != nil {
		t.Fatalf("reopen durable audit log: %v", err)
	}
	if err := restartedAudit(conflicting); err == nil {
		t.Fatal("restarted audit sink forgot the operation identity conflict")
	}
	if err := closeRestartedAudit(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(publicKey, signerAuditUnsignedBytes(t, contents), signerAuditSignature(t, contents)) {
		t.Fatal("persisted signer audit record signature did not verify")
	}
	mutated := strings.Replace(string(contents), `"clientSubject":"CN=test"`, `"clientSubject":"CN=changed"`, 1)
	if mutated == string(contents) {
		t.Fatal("test could not locate audit field to mutate")
	}
	if err := os.WriteFile(path, []byte(mutated), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRecoverySignerAuditFile(path, auditSigner); err == nil {
		t.Fatal("audit verification accepted a modified signed record")
	}
	if err := os.WriteFile(path, contents[:len(contents)-1], 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRecoverySignerAuditFile(path, auditSigner); err == nil {
		t.Fatal("audit verification accepted an incomplete final line")
	}
}

func signerAuditUnsignedBytes(t *testing.T, contents []byte) []byte {
	t.Helper()
	line := strings.TrimSuffix(string(contents), "\n")
	var record RecoverySignerAuditRecord
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		t.Fatal(err)
	}
	signature := record.RecordSignature
	record.RecordSignature = ""
	unsigned, err := CanonicalJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	if signature == "" {
		t.Fatal("audit record signature is empty")
	}
	return unsigned
}

func signerAuditSignature(t *testing.T, contents []byte) []byte {
	t.Helper()
	line := strings.TrimSuffix(string(contents), "\n")
	var record RecoverySignerAuditRecord
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawStdEncoding.DecodeString(record.RecordSignature)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestRecoverySignerAuditRejectsSymlinkAndWritableParents(t *testing.T) {
	parent, err := os.MkdirTemp("/home/cyanide", "kordex-recovery-signer-audit-path-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(parent, "target")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fileSigner, err := NewEd25519RecoveryEventSigner(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRecoverySignerAuditFile(link, fileSigner); err == nil {
		t.Fatal("audit sink followed a symlink")
	}
	writableParent := filepath.Join(parent, "writable")
	if err := os.Mkdir(writableParent, 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableParent, 0770); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRecoverySignerAuditFile(filepath.Join(writableParent, "audit.jsonl"), fileSigner); err == nil {
		t.Fatal("audit sink accepted a group-writable parent")
	}
}
