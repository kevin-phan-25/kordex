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
	"strings"
	"testing"
	"time"
)

func TestVerifyWitnessAdvanceEnforcesMonotonicIdentityAndIdempotency(t *testing.T) {
	current := WitnessReceipt{WitnessID: "lab-witness-1", AuthorityID: "lab-authority-1", AuthorityKeyFingerprint: strings.Repeat("f", 64), CustomerID: "lab-customer", Namespace: "prod", Sequence: -1, Digest: EmptyDigest}
	genesis := WitnessCheckpoint{WitnessID: current.WitnessID, AuthorityID: current.AuthorityID, AuthorityKeyFingerprint: current.AuthorityKeyFingerprint, CustomerID: current.CustomerID, Namespace: current.Namespace,
		Sequence: 0, Digest: strings.Repeat("a", 64), PreviousDigest: EmptyDigest, OperationSHA256: EmptyDigest}
	if err := VerifyWitnessAdvance(current, genesis); err != nil {
		t.Fatalf("valid genesis rejected: %v", err)
	}
	current.Sequence, current.Digest, current.PreviousDigest, current.OperationID, current.OperationSHA256 =
		genesis.Sequence, genesis.Digest, genesis.PreviousDigest, genesis.OperationID, genesis.OperationSHA256
	first := WitnessCheckpoint{WitnessID: current.WitnessID, AuthorityID: current.AuthorityID, AuthorityKeyFingerprint: current.AuthorityKeyFingerprint, CustomerID: current.CustomerID, Namespace: current.Namespace,
		Sequence: 1, Digest: strings.Repeat("b", 64), PreviousDigest: current.Digest, OperationID: "transition-1", OperationSHA256: strings.Repeat("c", 64)}
	if err := VerifyWitnessAdvance(current, first); err != nil {
		t.Fatalf("valid next checkpoint rejected: %v", err)
	}
	current.Sequence, current.Digest, current.PreviousDigest, current.OperationID, current.OperationSHA256 = first.Sequence, first.Digest, first.PreviousDigest, first.OperationID, first.OperationSHA256
	if err := VerifyWitnessAdvance(current, first); err != nil {
		t.Fatalf("exact idempotent replay rejected: %v", err)
	}
	conflict := first
	conflict.Digest = strings.Repeat("d", 64)
	if err := VerifyWitnessAdvance(current, conflict); err == nil {
		t.Fatal("same operation identity with different checkpoint digest was accepted")
	}
	rollback := first
	rollback.Sequence = 0
	if err := VerifyWitnessAdvance(current, rollback); err == nil {
		t.Fatal("stale sequence was accepted")
	}
	crossNamespace := first
	crossNamespace.Namespace = "other"
	if err := VerifyWitnessAdvance(current, crossNamespace); err == nil {
		t.Fatal("cross-namespace checkpoint was accepted")
	}
	wrongAuthorityKey := first
	wrongAuthorityKey.AuthorityKeyFingerprint = strings.Repeat("e", 64)
	if err := VerifyWitnessAdvance(current, wrongAuthorityKey); err == nil {
		t.Fatal("checkpoint authorized by a different authority key was accepted")
	}
	malformedDigest := first
	malformedDigest.Digest = "not-a-digest"
	if err := VerifyWitnessAdvance(current, malformedDigest); err == nil {
		t.Fatal("checkpoint with malformed digest was accepted")
	}
}

func TestWitnessClientRejectsMalformedSignedCheckpointHeads(t *testing.T) {
	witnessPub, witnessPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	witnessFP, err := SPKIFingerprint(witnessPub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	client := &WitnessClient{witnessID: "lab-witness-1", authorityID: "lab-authority-1",
		authorityFP: strings.Repeat("f", 64), witnessKey: witnessPub, witnessFP: witnessFP,
		validUntil: now.Add(time.Hour), now: func() time.Time { return now }}
	valid := WitnessReceipt{ProtocolVersion: RecoveryWitnessProtocol, WitnessID: client.witnessID, AuthorityID: client.authorityID,
		AuthorityKeyFingerprint: client.authorityFP, CustomerID: "lab-customer", Namespace: "prod", Sequence: 0,
		Digest: strings.Repeat("a", 64), PreviousDigest: EmptyDigest, OperationSHA256: EmptyDigest,
		RequestID: strings.Repeat("b", 64), IssuedAt: now.Format(time.RFC3339Nano)}
	sign := func(receipt WitnessReceipt) WitnessReceipt {
		receipt.Signature = ""
		payload, _ := CanonicalJSON(receipt)
		receipt.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(witnessPriv, payload))
		return receipt
	}
	if err := client.verifyReceipt(sign(valid), valid.RequestID, valid.CustomerID, valid.Namespace); err != nil {
		t.Fatalf("valid signed genesis head rejected: %v", err)
	}
	malformedGenesis := valid
	malformedGenesis.OperationID = "replayed-operation"
	if err := client.verifyReceipt(sign(malformedGenesis), valid.RequestID, valid.CustomerID, valid.Namespace); err == nil {
		t.Fatal("malformed signed genesis operation fields were accepted")
	}
	malformedOperation := valid
	malformedOperation.Sequence = 1
	malformedOperation.Digest = strings.Repeat("c", 64)
	malformedOperation.PreviousDigest = valid.Digest
	if err := client.verifyReceipt(sign(malformedOperation), valid.RequestID, valid.CustomerID, valid.Namespace); err == nil {
		t.Fatal("signed non-genesis head without operation identity was accepted")
	}
}

func TestWitnessClientAuthenticatesFreshChallengeAndCheckpoint(t *testing.T) {
	authorityPub, authorityPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	witnessPub, witnessPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authorityFP, _ := SPKIFingerprint(authorityPub)
	witnessFP, _ := SPKIFingerprint(witnessPub)
	pki := generateTestPKI(t, "recovery-witness-client")
	now := time.Now().UTC().Truncate(time.Second)
	checkpointEvent := RecoveryEvent{ProtocolVersion: recoveryProtocolVersion, AuthorityID: "lab-authority-1", AuthorityClusterID: "765611980000000001",
		AuthorityKeyFingerprint: authorityFP, BindingTrustVersion: 1, CustomerID: "lab-customer", Namespace: "prod", Sequence: 1,
		PreviousDigest: EmptyDigest, OperationID: "transition-1", OperationSHA256: strings.Repeat("c", 64), Outcome: "committed",
		TargetConfigurationSHA256: strings.Repeat("1", 64), TargetRootFingerprint: strings.Repeat("2", 64), TargetRootSignatureSHA256: strings.Repeat("3", 64),
		ResultSequence: 1, ResultConfigurationSHA256: strings.Repeat("1", 64), ResultRootFingerprint: strings.Repeat("2", 64), ResultRootSignatureSHA256: strings.Repeat("3", 64),
		OriginalRequestID: strings.Repeat("4", 64), DecidedAt: now.Format(time.RFC3339Nano)}
	checkpoint, err := eventCheckpoint(checkpointEvent, authorityPriv)
	if err != nil {
		t.Fatal(err)
	}
	wrongChallenge := false
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 ||
			r.TLS.PeerCertificates[0].Subject.CommonName != "recovery-witness-client" {
			http.Error(w, "unauthorized witness client", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/checkpoints/advance" {
			http.Error(w, "unexpected request", http.StatusNotFound)
			return
		}
		var envelope WitnessAdvanceRequest
		if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if envelope.Checkpoint.WitnessID != "lab-witness-1" || envelope.Checkpoint.AuthorityID != "lab-authority-1" ||
			envelope.Checkpoint.CustomerID != "lab-customer" || envelope.Checkpoint.Namespace != "prod" ||
			envelope.Checkpoint.Sequence != checkpoint.Event.Sequence || envelope.Checkpoint.Digest != checkpoint.Digest {
			http.Error(w, "identity mismatch", http.StatusConflict)
			return
		}
		payloadBytes, decodeErr := base64.RawStdEncoding.DecodeString(envelope.Payload)
		if decodeErr != nil || string(payloadBytes) != string(checkpoint.Payload) || VerifyWitnessAdvanceRequest(envelope, authorityPub, time.Now().UTC()) != nil {
			http.Error(w, "authority checkpoint invalid", http.StatusUnauthorized)
			return
		}
		requestID := envelope.Checkpoint.RequestID
		if wrongChallenge {
			requestID = strings.Repeat("0", 64)
		}
		receipt := WitnessReceipt{ProtocolVersion: RecoveryWitnessProtocol, WitnessID: "lab-witness-1", AuthorityID: "lab-authority-1",
			AuthorityKeyFingerprint: authorityFP, CustomerID: "lab-customer", Namespace: "prod", Sequence: checkpoint.Event.Sequence,
			Digest: checkpoint.Digest, PreviousDigest: checkpoint.Event.PreviousDigest, OperationID: checkpoint.Event.OperationID,
			OperationSHA256: checkpoint.Event.OperationSHA256, RequestID: requestID, IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)}
		unsigned := receipt
		unsigned.Signature = ""
		canonical, _ := CanonicalJSON(unsigned)
		receipt.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(witnessPriv, canonical))
		response, _ := CanonicalJSON(receipt)
		_, _ = w.Write(response)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs: pki.caPool, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()
	serverCert, err := x509.ParseCertificate(pki.serverCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(serverCert)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pki.clientCert}}
	tlsConfig.ServerName = "localhost"
	authoritySigner, err := NewEd25519RecoveryEventSigner(authorityPriv)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewWitnessClient(server.URL, "lab-witness-1", "lab-authority-1", authorityFP, witnessFP,
		now.Add(time.Hour), authoritySigner, authorityPub, witnessPub, tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := client.Advance(context.Background(), checkpoint)
	if err != nil {
		t.Fatalf("valid witness advance rejected: %v", err)
	}
	if receipt.Sequence != 1 || receipt.Digest != checkpoint.Digest {
		t.Fatalf("witness receipt does not bind checkpoint: %+v", receipt)
	}
	unauthorizedTLS := tlsConfig.Clone()
	unauthorizedTLS.Certificates = []tls.Certificate{pki.otherClientCert}
	unauthorizedClient, err := NewWitnessClient(server.URL, "lab-witness-1", "lab-authority-1", authorityFP, witnessFP,
		now.Add(time.Hour), authoritySigner, authorityPub, witnessPub, unauthorizedTLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unauthorizedClient.Advance(context.Background(), checkpoint); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("unauthorized mTLS peer was accepted: %v", err)
	}
	wrongChallenge = true
	if _, err := client.Advance(context.Background(), checkpoint); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replayed challenge accepted: %v", err)
	}
}

func TestVerifyWitnessAdvanceRequestAcceptsSignedReplayRegistryCheckpoint(t *testing.T) {
	authorityPub, authorityPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authorityFP, err := SPKIFingerprint(authorityPub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const replayProtocol = "kordex-replay-recovery-authority-v1"
	event := replayWitnessCheckpointEvent{
		ProtocolVersion: replayProtocol, AuthorityID: "replay-authority-1", AuthorityKeyFingerprint: authorityFP,
		CustomerID: "replay-customer", Namespace: "production", Sequence: 1,
		PreviousDigest: strings.Repeat("a", 64), OperationID: "reserve-run-1",
		OperationSHA256: strings.Repeat("b", 64), Action: "reserve-run", RunID: "00000000-0000-4000-8000-000000000001",
		RunNonce: strings.Repeat("c", 64), RegistrySequence: 1, ManifestSHA256: EmptyDigest,
		ReviewSHA256: EmptyDigest, TrustConfigurationSHA256: strings.Repeat("d", 64),
		CanonicalMatrixSHA256: strings.Repeat("e", 64), ReservationSHA256: strings.Repeat("f", 64),
		DecidedAt: now.Format(time.RFC3339Nano),
	}
	payload, err := CanonicalJSON(event)
	if err != nil {
		t.Fatal(err)
	}
	digest := SHA256Hex(payload)
	checkpoint := WitnessCheckpoint{
		ProtocolVersion: RecoveryWitnessProtocol, WitnessID: "replay-witness-1", AuthorityID: event.AuthorityID,
		AuthorityKeyFingerprint: authorityFP, CustomerID: event.CustomerID, Namespace: event.Namespace,
		Sequence: event.Sequence, Digest: digest, PreviousDigest: event.PreviousDigest,
		OperationID: event.OperationID, OperationSHA256: event.OperationSHA256,
		RequestID: strings.Repeat("1", 64), IssuedAt: now.Format(time.RFC3339Nano),
	}
	request := WitnessAdvanceRequest{
		Checkpoint: checkpoint, Payload: base64.RawStdEncoding.EncodeToString(payload),
		CheckpointSignature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(authorityPriv, payload)),
	}
	unsigned := request
	unsigned.RequestSignature = ""
	requestPayload, err := CanonicalJSON(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	request.RequestSignature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(authorityPriv, requestPayload))
	if err := VerifyWitnessAdvanceRequest(request, authorityPub, now); err != nil {
		t.Fatalf("valid replay-registry checkpoint was rejected by shared witness protocol: %v", err)
	}
	if err := VerifyWitnessCheckpointPayload(payload, ed25519.Sign(authorityPriv, payload), authorityPub, checkpoint); err != nil {
		t.Fatalf("valid replay-registry event failed durable history verification: %v", err)
	}

	unknownPayload, err := CanonicalJSON(map[string]any{"protocolVersion": "unknown-checkpoint-v9"})
	if err != nil {
		t.Fatal(err)
	}
	unknown := checkpoint
	unknown.Digest = SHA256Hex(unknownPayload)
	if err := VerifyWitnessCheckpointPayload(unknownPayload, ed25519.Sign(authorityPriv, unknownPayload), authorityPub, unknown); err == nil {
		t.Fatal("unknown signed checkpoint event format was accepted")
	}
}

func TestWitnessBindingRequiresApprovedHTTPSIdentityAndSignature(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	witnessPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rootFP, _ := SPKIFingerprint(rootPub)
	witnessFP, _ := SPKIFingerprint(witnessPub)
	authorityPub, _, _ := ed25519.GenerateKey(rand.Reader)
	authorityFP, _ := SPKIFingerprint(authorityPub)
	now := time.Now().UTC().Truncate(time.Second)
	fields := map[string]any{"schemaVersion": 1, "protocolVersion": "kordex-recovery-witness-binding-v1",
		"witnessId": "lab-witness-1", "endpoint": "https://witness.example.test", "keyFingerprint": witnessFP,
		"authorityKeyFingerprint": authorityFP,
		"rootFingerprint":         rootFP, "customerId": "lab-customer", "authorityId": "lab-authority-1",
		"issuedAt": now.Add(-time.Minute).Format(time.RFC3339), "expiresAt": now.Add(time.Hour).Format(time.RFC3339)}
	payload, err := CanonicalJSON(fields)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(rootPriv, payload)
	if _, err := VerifyWitnessBinding(payload, signature, rootPub, "lab-customer", "lab-authority-1", authorityFP, now); err != nil {
		t.Fatalf("valid witness binding rejected: %v", err)
	}
	fields["endpoint"] = "http://witness.example.test"
	badEndpoint, _ := CanonicalJSON(fields)
	if _, err := VerifyWitnessBinding(badEndpoint, ed25519.Sign(rootPriv, badEndpoint), rootPub, "lab-customer", "lab-authority-1", authorityFP, now); err == nil {
		t.Fatal("non-HTTPS witness endpoint accepted")
	}
	if _, err := VerifyWitnessBinding(payload, signature, rootPub, "other-customer", "lab-authority-1", authorityFP, now); err == nil {
		t.Fatal("witness binding replayed across customer identities")
	}
}
