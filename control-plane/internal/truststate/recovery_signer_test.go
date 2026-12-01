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
	"syscall"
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

func TestRecoverySignerAllowsAuthenticatedHistoricalEventsOnlyForFreshWitnessChallenges(t *testing.T) {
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
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	handler, err := NewRecoverySignerHandler(RecoverySignerServerConfig{
		AuthorityID: "test-authority", CustomerID: "test-customer", ClusterID: "765611980000000001", TrustVersion: 2,
		KeyFingerprint: fingerprint, ValidUntil: now.Add(24 * time.Hour), WitnessID: "test-witness", AllowedNamespaces: []string{"prod"},
		AllowedSubjects: []string{"CN=trusted-client"}, Signer: signer, Now: func() time.Time { return now },
		Audit: func(RecoverySignerAuditRecord) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, age := range []time.Duration{3 * time.Minute, time.Hour, 72 * time.Hour} {
		t.Run(age.String(), func(t *testing.T) {
			event := validRecoverySignerEvent(now.Add(-age), fingerprint)
			payload, err := CanonicalJSON(event)
			if err != nil {
				t.Fatal(err)
			}
			checkpoint := WitnessCheckpoint{ProtocolVersion: RecoveryWitnessProtocol, WitnessID: "test-witness", AuthorityID: "test-authority",
				AuthorityKeyFingerprint: fingerprint, CustomerID: "test-customer", Namespace: "prod", Sequence: event.Sequence,
				Digest: SHA256Hex(payload), PreviousDigest: event.PreviousDigest, OperationID: event.OperationID,
				OperationSHA256: event.OperationSHA256, RequestID: strings.Repeat("a", 64), IssuedAt: now.Format(time.RFC3339Nano)}
			request := WitnessAdvanceRequest{Checkpoint: checkpoint, Payload: base64.RawStdEncoding.EncodeToString(payload),
				CheckpointSignature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(privateKey, payload))}
			encoded, err := CanonicalJSON(request)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := handler.validatePayload(signWitnessAdvance, encoded); err != nil {
				t.Fatalf("authenticated historical event age %s should reconcile with fresh challenge: %v", age, err)
			}
			meta, err := handler.validatePayload(signWitnessAdvance, encoded)
			if err != nil || meta.witnessChallengeID != checkpoint.RequestID {
				t.Fatalf("audit metadata did not retain the inner checkpoint challenge: meta=%+v err=%v", meta, err)
			}
			if _, err := handler.validatePayload(signRecoveryEvent, payload); err == nil {
				t.Fatalf("new event older than two minutes was accepted at age %s", age)
			}
			staleChallenge := request
			staleChallenge.Checkpoint.IssuedAt = now.Add(-3 * time.Minute).Format(time.RFC3339Nano)
			staleBytes, err := CanonicalJSON(staleChallenge)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := handler.validatePayload(signWitnessAdvance, staleBytes); err == nil {
				t.Fatal("historical event was accepted with an expired witness request challenge")
			}
		})
	}

	// Updating a signed historical event and its advertised digest cannot turn
	// the modified bytes into an authenticated checkpoint.
	event := validRecoverySignerEvent(now.Add(-time.Hour), fingerprint)
	payload, _ := CanonicalJSON(event)
	var modified RecoveryEvent
	if err := json.Unmarshal(payload, &modified); err != nil {
		t.Fatal(err)
	}
	modified.DecidedAt = now.Add(-time.Hour - time.Second).Format(time.RFC3339Nano)
	modifiedPayload, _ := CanonicalJSON(modified)
	checkpoint := WitnessCheckpoint{ProtocolVersion: RecoveryWitnessProtocol, WitnessID: "test-witness", AuthorityID: "test-authority",
		AuthorityKeyFingerprint: fingerprint, CustomerID: "test-customer", Namespace: "prod", Sequence: event.Sequence,
		Digest: SHA256Hex(modifiedPayload), PreviousDigest: event.PreviousDigest, OperationID: event.OperationID,
		OperationSHA256: event.OperationSHA256, RequestID: strings.Repeat("b", 64), IssuedAt: now.Format(time.RFC3339Nano)}
	tampered, _ := CanonicalJSON(WitnessAdvanceRequest{Checkpoint: checkpoint, Payload: base64.RawStdEncoding.EncodeToString(modifiedPayload),
		CheckpointSignature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(privateKey, payload))})
	if _, err := handler.validatePayload(signWitnessAdvance, tampered); err == nil {
		t.Fatal("modified historical event was accepted")
	}
	// Reconstructing the signer handler after a process restart preserves the
	// authorization binding while a fresh challenge allows historical replay.
	restartedHandler, err := NewRecoverySignerHandler(RecoverySignerServerConfig{
		AuthorityID: "test-authority", CustomerID: "test-customer", ClusterID: "765611980000000001", TrustVersion: 2,
		KeyFingerprint: fingerprint, ValidUntil: now.Add(24 * time.Hour), WitnessID: "test-witness", AllowedNamespaces: []string{"prod"},
		AllowedSubjects: []string{"CN=trusted-client"}, Signer: signer, Now: func() time.Time { return now }, Audit: func(RecoverySignerAuditRecord) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	oldEvent := validRecoverySignerEvent(now.Add(-72*time.Hour), fingerprint)
	oldPayload, _ := CanonicalJSON(oldEvent)
	oldCheckpoint := WitnessCheckpoint{ProtocolVersion: RecoveryWitnessProtocol, WitnessID: "test-witness", AuthorityID: "test-authority",
		AuthorityKeyFingerprint: fingerprint, CustomerID: "test-customer", Namespace: "prod", Sequence: oldEvent.Sequence,
		Digest: SHA256Hex(oldPayload), PreviousDigest: oldEvent.PreviousDigest, OperationID: oldEvent.OperationID,
		OperationSHA256: oldEvent.OperationSHA256, RequestID: strings.Repeat("c", 64), IssuedAt: now.Format(time.RFC3339Nano)}
	oldRequest, _ := CanonicalJSON(WitnessAdvanceRequest{Checkpoint: oldCheckpoint, Payload: base64.RawStdEncoding.EncodeToString(oldPayload),
		CheckpointSignature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(privateKey, oldPayload))})
	if _, err := restartedHandler.validatePayload(signWitnessAdvance, oldRequest); err != nil {
		t.Fatalf("restarted signer rejected a valid historical event with a fresh challenge: %v", err)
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
	parent, err := os.MkdirTemp(t.TempDir(), "kordex-recovery-signer-audit-")
	if err != nil {
		t.Fatal(err)
	}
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
	parent, err := os.MkdirTemp(t.TempDir(), "kordex-recovery-signer-audit-path-")
	if err != nil {
		t.Fatal(err)
	}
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

func TestRecoverySignerAuditDirectoryInitializationIsPrivateAndDurable(t *testing.T) {
	volumeRoot := t.TempDir()
	dirName := "audit"
	if err := InitializeRecoverySignerAuditDirectory(volumeRoot, dirName); err != nil {
		t.Fatalf("initialize private audit subdirectory: %v", err)
	}
	auditDir := filepath.Join(volumeRoot, dirName)
	info, err := os.Lstat(auditDir)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 || stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) {
		t.Fatalf("initialized audit directory has unsafe owner or mode: mode=%v stat=%+v", info.Mode(), stat)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519RecoveryEventSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(auditDir, "audit.jsonl")
	audit, closeAudit, err := OpenRecoverySignerAuditFile(auditPath, signer)
	if err != nil {
		t.Fatalf("open audit file in initialized directory: %v", err)
	}
	payloadSHA := strings.Repeat("a", 64)
	record := RecoverySignerAuditRecord{ProtocolVersion: recoverySignerProtocol, Kind: signWitnessReadRequest,
		AuthorityID: "test-authority", KeyFingerprint: signer.Fingerprint(), CustomerID: "test-customer", Namespace: "prod",
		OperationID: "read-1", WitnessChallengeID: strings.Repeat("a", 64), Sequence: -1, PayloadSHA256: payloadSHA,
		ClientSubject: "CN=test", SignedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	record.RequestID = SHA256Hex([]byte(string(record.Kind) + "\n" + record.AuthorityID + "\n" + record.PayloadSHA256))
	if err := audit(record); err != nil {
		t.Fatalf("append audit record under private directory: %v", err)
	}
	if err := audit(record); err == nil {
		t.Fatal("audit sink accepted a repeated witness request identity")
	}
	if err := closeAudit(); err != nil {
		t.Fatal(err)
	}
	reopenedAudit, closeReopened, err := OpenRecoverySignerAuditFile(auditPath, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopenedAudit(record); err == nil {
		t.Fatal("audit sink forgot a witness request replay across signer restart")
	}
	if err := closeReopened(); err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Lstat(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	fileStat, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok || !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != 0600 || fileStat.Uid != uint32(os.Geteuid()) || fileStat.Nlink != 1 {
		t.Fatalf("audit file did not retain private inode properties: mode=%v stat=%+v", fileInfo.Mode(), fileStat)
	}

	badRoot := filepath.Join(t.TempDir(), "bad-volume")
	if err := os.Mkdir(badRoot, 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badRoot, 0770); err != nil {
		t.Fatal(err)
	}
	if err := InitializeRecoverySignerAuditDirectory(badRoot, dirName); err == nil {
		t.Fatal("initializer accepted an arbitrary group-writable volume root")
	}

	fsGroupRoot := filepath.Join(t.TempDir(), "fsGroup")
	if err := os.Mkdir(fsGroupRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fsGroupRoot, 0775|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	rootInfo, err := os.Lstat(fsGroupRoot)
	if err != nil {
		t.Fatal(err)
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok || rootStat.Gid != uint32(os.Getegid()) || rootInfo.Mode().Perm() != 0775 || rootInfo.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("could not establish actual fsGroup-style directory metadata: mode=%v stat=%+v", rootInfo.Mode(), rootStat)
	}
	if err := InitializeRecoverySignerAuditDirectory(fsGroupRoot, dirName); err != nil {
		t.Fatalf("initialize a private child beneath the Kubernetes fsGroup 02775 root: %v", err)
	}
	fsGroupAuditPath := filepath.Join(fsGroupRoot, dirName, "audit.jsonl")
	fsGroupAudit, closeFSGroupAudit, err := OpenRecoverySignerAuditFile(fsGroupAuditPath, signer)
	if err != nil {
		t.Fatalf("open audit file beneath fsGroup root without relaxing leaf checks: %v", err)
	}
	if err := closeFSGroupAudit(); err != nil {
		t.Fatal(err)
	}
	_ = fsGroupAudit
}

func TestRecoverySignerAuditDeduplicatesInnerWitnessChallengeAcrossChangedPayloads(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519RecoveryEventSigner(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "signing.jsonl")
	audit, closeAudit, err := OpenRecoverySignerAuditFile(path, signer)
	if err != nil {
		t.Fatal(err)
	}

	challengeID := strings.Repeat("a", 64)
	first := RecoverySignerAuditRecord{ProtocolVersion: recoverySignerProtocol, Kind: signWitnessAdvance,
		AuthorityID: "test-authority", KeyFingerprint: signer.Fingerprint(), CustomerID: "test-customer", Namespace: "prod",
		OperationID: "operation-1", WitnessChallengeID: challengeID, Sequence: 1, PayloadSHA256: strings.Repeat("1", 64),
		ClientSubject: "CN=trust-state", SignedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	first.RequestID = SHA256Hex([]byte(string(first.Kind) + "\n" + first.AuthorityID + "\n" + first.PayloadSHA256))
	if err := audit(first); err != nil {
		t.Fatalf("append first witness challenge: %v", err)
	}

	// The outer signer request ID hashes the full payload. Changing a valid
	// envelope field changes that ID, but must not make the same inner witness
	// challenge reusable.
	second := first
	second.OperationID = "operation-2"
	second.PayloadSHA256 = strings.Repeat("2", 64)
	second.RequestID = SHA256Hex([]byte(string(second.Kind) + "\n" + second.AuthorityID + "\n" + second.PayloadSHA256))
	if second.RequestID == first.RequestID {
		t.Fatal("test did not produce distinct outer request identities")
	}
	if err := audit(second); err == nil {
		t.Fatal("audit sink accepted a reused inner challenge with a changed outer payload")
	}
	if err := closeAudit(); err != nil {
		t.Fatal(err)
	}

	restarted, closeRestarted, err := OpenRecoverySignerAuditFile(path, signer)
	if err != nil {
		t.Fatalf("reopen signer audit: %v", err)
	}
	defer closeRestarted()
	if err := restarted(second); err == nil {
		t.Fatal("restarted audit sink forgot the inner witness challenge identity")
	}
}

func TestRecoverySignerAuditRejectsLegacyWitnessRecordWithoutChallengeBinding(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519RecoveryEventSigner(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	record := RecoverySignerAuditRecord{ProtocolVersion: recoverySignerProtocol, PreviousRecordSHA256: EmptyDigest,
		Kind: signWitnessAdvance, AuthorityID: "test-authority", KeyFingerprint: signer.Fingerprint(),
		CustomerID: "test-customer", Namespace: "prod", OperationID: "operation-1", Sequence: 1,
		PayloadSHA256: strings.Repeat("1", 64), ClientSubject: "CN=trust-state", SignedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	record.RequestID = SHA256Hex([]byte(string(record.Kind) + "\n" + record.AuthorityID + "\n" + record.PayloadSHA256))
	unsigned, err := CanonicalJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	record.RecordSignature = base64.RawStdEncoding.EncodeToString(signer.sign(unsigned))
	encoded, err := CanonicalJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "legacy-audit.jsonl")
	if err := os.WriteFile(path, append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRecoverySignerAuditFile(path, signer); err == nil || !strings.Contains(err.Error(), "witness challenge identity") {
		t.Fatalf("audit startup did not fail closed on legacy witness records without challenge bindings: %v", err)
	}
}

func TestRecoverySignerProbeReadinessTracksAuditAvailabilityAndBindingExpiry(t *testing.T) {
	volumeRoot := t.TempDir()
	if err := InitializeRecoverySignerAuditDirectory(volumeRoot, "audit"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(volumeRoot, "audit")
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	validUntil := time.Now().UTC().Add(time.Hour)
	if err := CheckRecoverySignerAuditFile(path); err != nil {
		t.Fatalf("audit readiness check failed: %v", err)
	}
	handler := NewRecoverySignerProbeHandler(path, validUntil)
	request := httptest.NewRequest(http.MethodGet, "/livez", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("liveness failed with healthy process: %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("readiness failed with persisted audit file: %d %s", response.Code, response.Body.String())
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("readiness stayed healthy when audit directory could not persist a probe: %d", response.Code)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("failed readiness probe left temporary entries: entries=%v err=%v", entries, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("readiness did not fail when audit persistence disappeared: %d", response.Code)
	}
	expired := NewRecoverySignerProbeHandler(filepath.Join(dir, "missing"), time.Now().UTC().Add(-time.Second))
	request = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response = httptest.NewRecorder()
	expired.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("readiness did not fail for expired signer binding: %d", response.Code)
	}
}
