package truststate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// RecoveryWitnessProtocol is a provider-neutral wire contract for a witness
// operated in a failure and administrative domain independent of both
// PostgreSQL clusters. The witness implementation must provide durable,
// linearizable append-only state; this client cannot make a rollbackable
// witness store non-rollbackable.
const RecoveryWitnessProtocol = "kordex-recovery-witness-v1"

const maxWitnessResponseBytes = 64 * 1024

// WitnessCheckpoint is the immutable identity an external witness commits.
// RequestID is a fresh challenge for each network attempt; operationID and
// digest are stable across retries.
type WitnessCheckpoint struct {
	ProtocolVersion         string `json:"protocolVersion"`
	WitnessID               string `json:"witnessId"`
	AuthorityID             string `json:"authorityId"`
	AuthorityKeyFingerprint string `json:"authorityKeyFingerprint"`
	CustomerID              string `json:"customerId"`
	Namespace               string `json:"namespace"`
	Sequence                int64  `json:"sequence"`
	Digest                  string `json:"digest"`
	PreviousDigest          string `json:"previousDigest"`
	OperationID             string `json:"operationId"`
	OperationSHA256         string `json:"operationSha256"`
	RequestID               string `json:"requestId"`
	IssuedAt                string `json:"issuedAt"`
}

// WitnessReadRequest is signed by the recovery authority. A witness must
// authenticate the authority key and return a newly signed receipt binding
// the unpredictable request ID.
type WitnessReadRequest struct {
	ProtocolVersion         string `json:"protocolVersion"`
	WitnessID               string `json:"witnessId"`
	AuthorityID             string `json:"authorityId"`
	AuthorityKeyFingerprint string `json:"authorityKeyFingerprint"`
	CustomerID              string `json:"customerId"`
	Namespace               string `json:"namespace"`
	RequestID               string `json:"requestId"`
	IssuedAt                string `json:"issuedAt"`
	Signature               string `json:"signature"`
}

// WitnessAdvanceRequest carries a signed recovery event and a separate
// authority signature over the transport challenge and event binding.
type WitnessAdvanceRequest struct {
	Checkpoint          WitnessCheckpoint `json:"checkpoint"`
	Payload             string            `json:"payload"`
	CheckpointSignature string            `json:"checkpointSignature"`
	RequestSignature    string            `json:"requestSignature"`
}

// WitnessReceipt is the witness's independently authenticated statement of
// the current head, or its signed assertion that the namespace is empty.
type WitnessReceipt struct {
	ProtocolVersion         string `json:"protocolVersion"`
	WitnessID               string `json:"witnessId"`
	AuthorityID             string `json:"authorityId"`
	AuthorityKeyFingerprint string `json:"authorityKeyFingerprint"`
	CustomerID              string `json:"customerId"`
	Namespace               string `json:"namespace"`
	Sequence                int64  `json:"sequence"`
	Digest                  string `json:"digest"`
	PreviousDigest          string `json:"previousDigest"`
	OperationID             string `json:"operationId"`
	OperationSHA256         string `json:"operationSha256"`
	RequestID               string `json:"requestId"`
	IssuedAt                string `json:"issuedAt"`
	Signature               string `json:"signature"`
}

// CheckpointWitness is deliberately small so customer-owned append-only
// services can implement it without bringing a cloud SDK into Kordex.
type CheckpointWitness interface {
	WitnessID() string
	ReadHead(ctx context.Context, customerID, namespace string) (WitnessReceipt, error)
	Advance(ctx context.Context, checkpoint RecoveryCheckpoint) (WitnessReceipt, error)
}

// WitnessClient authenticates both directions of the witness protocol. Its
// transport must use HTTPS with a private CA and a client certificate; the
// witness must additionally verify authority signatures on every request.
type WitnessClient struct {
	endpoint        *url.URL
	client          *http.Client
	witnessID       string
	authorityID     string
	authorityFP     string
	authoritySigner RecoveryEventSigner
	witnessKey      ed25519.PublicKey
	witnessFP       string
	validUntil      time.Time
	now             func() time.Time
}

// NewWitnessClient creates a fail-closed HTTPS client. Redirects are disabled
// to prevent credentials or signed requests from being forwarded elsewhere.
func NewWitnessClient(endpoint, witnessID, authorityID, authorityFingerprint string,
	expectedWitnessFingerprint string, validUntil time.Time, authoritySigner RecoveryEventSigner, authorityKey ed25519.PublicKey, witnessKey ed25519.PublicKey,
	tlsConfig *tls.Config) (*WitnessClient, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return nil, errors.New("recovery witness endpoint must be an absolute HTTPS URL without credentials, query, or fragment")
	}
	if !identityRe.MatchString(witnessID) || !identityRe.MatchString(authorityID) || !sha256Re.MatchString(authorityFingerprint) {
		return nil, errors.New("recovery witness and authority identities are invalid")
	}
	if authoritySigner == nil || len(authorityKey) != ed25519.PublicKeySize || len(witnessKey) != ed25519.PublicKeySize {
		return nil, errors.New("recovery witness requires a recovery signer and pinned Ed25519 authority and witness keys")
	}
	if !validUntil.After(time.Now().UTC()) {
		return nil, errors.New("root-authorized recovery witness binding is expired")
	}
	if tlsConfig == nil || tlsConfig.RootCAs == nil || len(tlsConfig.Certificates) == 0 || tlsConfig.InsecureSkipVerify {
		return nil, errors.New("recovery witness requires verified TLS roots and an authenticated client certificate")
	}
	if tlsConfig.MinVersion < tls.VersionTLS12 {
		tlsConfig = tlsConfig.Clone()
		tlsConfig.MinVersion = tls.VersionTLS12
	}
	witnessFP, err := SPKIFingerprint(witnessKey)
	if err != nil {
		return nil, err
	}
	if !sha256Re.MatchString(expectedWitnessFingerprint) || witnessFP != expectedWitnessFingerprint {
		return nil, errors.New("recovery witness key does not match its root-authorized fingerprint")
	}
	authorityFP, err := SPKIFingerprint(authorityKey)
	if err != nil || authorityFP != authorityFingerprint || authoritySigner.Fingerprint() != authorityFingerprint || string(authoritySigner.PublicKey()) != string(authorityKey) {
		return nil, errors.New("recovery authority signer does not match its approved public-key fingerprint")
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig.Clone(), Proxy: nil}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &WitnessClient{endpoint: parsed, client: client, witnessID: witnessID, authorityID: authorityID,
		authorityFP: authorityFingerprint, authoritySigner: authoritySigner, witnessKey: witnessKey,
		witnessFP: witnessFP, validUntil: validUntil.UTC(), now: time.Now}, nil
}

func (w *WitnessClient) WitnessID() string { return w.witnessID }

func (w *WitnessClient) ReadHead(ctx context.Context, customerID, namespace string) (WitnessReceipt, error) {
	requestID, err := freshWitnessRequestID()
	if err != nil {
		return WitnessReceipt{}, err
	}
	request := WitnessReadRequest{ProtocolVersion: RecoveryWitnessProtocol, WitnessID: w.witnessID,
		AuthorityID: w.authorityID, AuthorityKeyFingerprint: w.authorityFP, CustomerID: customerID,
		Namespace: namespace, RequestID: requestID, IssuedAt: w.now().UTC().Format(time.RFC3339Nano)}
	signature, err := w.authoritySigner.SignWitnessReadRequest(ctx, request)
	if err != nil {
		return WitnessReceipt{}, err
	}
	request.Signature = base64.RawStdEncoding.EncodeToString(signature)
	var receipt WitnessReceipt
	if err := w.post(ctx, "/v1/checkpoints/read", request, &receipt); err != nil {
		return WitnessReceipt{}, err
	}
	if err := w.verifyReceipt(receipt, requestID, customerID, namespace); err != nil {
		return WitnessReceipt{}, err
	}
	return receipt, nil
}

func (w *WitnessClient) Advance(ctx context.Context, checkpoint RecoveryCheckpoint) (WitnessReceipt, error) {
	if err := w.checkFresh(); err != nil {
		return WitnessReceipt{}, err
	}
	if len(checkpoint.Signature) != ed25519.SignatureSize || SHA256Hex(checkpoint.Payload) != checkpoint.Digest {
		return WitnessReceipt{}, errors.New("recovery checkpoint is not signed or digest-bound")
	}
	requestID, err := freshWitnessRequestID()
	if err != nil {
		return WitnessReceipt{}, err
	}
	request := WitnessCheckpoint{ProtocolVersion: RecoveryWitnessProtocol, WitnessID: w.witnessID,
		AuthorityID: w.authorityID, AuthorityKeyFingerprint: w.authorityFP, CustomerID: checkpoint.Event.CustomerID,
		Namespace: checkpoint.Event.Namespace, Sequence: checkpoint.Event.Sequence, Digest: checkpoint.Digest,
		PreviousDigest: checkpoint.Event.PreviousDigest, OperationID: checkpoint.Event.OperationID,
		OperationSHA256: checkpoint.Event.OperationSHA256, RequestID: requestID, IssuedAt: w.now().UTC().Format(time.RFC3339Nano)}
	// Event bytes and their authority signature are included in a separate
	// envelope so the witness can verify the exact transition, not just a hash.
	envelope := WitnessAdvanceRequest{Checkpoint: request, Payload: base64.RawStdEncoding.EncodeToString(checkpoint.Payload),
		CheckpointSignature: base64.RawStdEncoding.EncodeToString(checkpoint.Signature)}
	requestSignature, err := w.authoritySigner.SignWitnessAdvanceRequest(ctx, envelope)
	if err != nil {
		return WitnessReceipt{}, err
	}
	envelope.RequestSignature = base64.RawStdEncoding.EncodeToString(requestSignature)
	var receipt WitnessReceipt
	if err := w.post(ctx, "/v1/checkpoints/advance", envelope, &receipt); err != nil {
		return WitnessReceipt{}, err
	}
	if err := w.verifyReceipt(receipt, requestID, request.CustomerID, request.Namespace); err != nil {
		return WitnessReceipt{}, err
	}
	if receipt.Sequence != request.Sequence || receipt.Digest != request.Digest || receipt.PreviousDigest != request.PreviousDigest ||
		receipt.OperationID != request.OperationID || receipt.OperationSHA256 != request.OperationSHA256 {
		return WitnessReceipt{}, errors.New("recovery witness receipt does not bind the requested checkpoint")
	}
	return receipt, nil
}

func (w *WitnessClient) post(ctx context.Context, path string, body any, out any) error {
	if err := w.checkFresh(); err != nil {
		return err
	}
	encoded, err := CanonicalJSON(body)
	if err != nil {
		return err
	}
	endpoint := *w.endpoint
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + path
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(string(encoded)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := w.client.Do(request)
	if err != nil {
		return fmt.Errorf("recovery witness request failed: %w", err)
	}
	defer response.Body.Close()
	limited := io.LimitReader(response.Body, maxWitnessResponseBytes+1)
	bytes, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if len(bytes) > maxWitnessResponseBytes {
		return errors.New("recovery witness response exceeds size limit")
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("recovery witness returned HTTP %d", response.StatusCode)
	}
	value, err := ParseStrictJSON(bytes)
	if err != nil {
		return fmt.Errorf("parse strict recovery witness response: %w", err)
	}
	canonical, err := CanonicalJSON(value)
	if err != nil || string(canonical) != string(bytes) {
		return errors.New("recovery witness response is not canonical JSON")
	}
	if err := json.Unmarshal(bytes, out); err != nil {
		return err
	}
	reencoded, err := CanonicalJSON(out)
	if err != nil || string(reencoded) != string(bytes) {
		return errors.New("recovery witness response has missing or unknown fields")
	}
	return nil
}

func (w *WitnessClient) verifyReceipt(receipt WitnessReceipt, requestID, customerID, namespace string) error {
	if err := w.checkFresh(); err != nil {
		return err
	}
	signature, err := base64.RawStdEncoding.DecodeString(receipt.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return errors.New("recovery witness receipt signature encoding is invalid")
	}
	unsigned := receipt
	unsigned.Signature = ""
	payload, err := CanonicalJSON(unsigned)
	if err != nil {
		return err
	}
	if receipt.ProtocolVersion != RecoveryWitnessProtocol || receipt.WitnessID != w.witnessID ||
		receipt.AuthorityID != w.authorityID || receipt.AuthorityKeyFingerprint != w.authorityFP ||
		receipt.CustomerID != customerID || receipt.Namespace != namespace || receipt.RequestID != requestID ||
		!ed25519.Verify(w.witnessKey, payload, signature) {
		return errors.New("recovery witness receipt is invalid, replayed, or bound to another identity")
	}
	issued, err := time.Parse(time.RFC3339Nano, receipt.IssuedAt)
	if err != nil || issued.After(w.now().Add(30*time.Second)) || w.now().Sub(issued) > 2*time.Minute {
		return errors.New("recovery witness receipt is stale or has an invalid timestamp")
	}
	malformedHead := receipt.Sequence < -1
	switch receipt.Sequence {
	case -1:
		malformedHead = malformedHead || receipt.Digest != EmptyDigest || receipt.OperationID != "" || receipt.OperationSHA256 != "" || receipt.PreviousDigest != ""
	case 0:
		malformedHead = malformedHead || !sha256Re.MatchString(receipt.Digest) || receipt.OperationID != "" ||
			receipt.OperationSHA256 != EmptyDigest || receipt.PreviousDigest != EmptyDigest
	default:
		malformedHead = malformedHead || !sha256Re.MatchString(receipt.Digest) || !identityRe.MatchString(receipt.OperationID) ||
			!sha256Re.MatchString(receipt.OperationSHA256) || !sha256Re.MatchString(receipt.PreviousDigest)
	}
	if malformedHead {
		return errors.New("recovery witness receipt sequence or digest is malformed")
	}
	return nil
}

func (w *WitnessClient) checkFresh() error {
	if w == nil || !w.validUntil.After(w.now().UTC()) {
		return errors.New("root-authorized recovery witness binding has expired")
	}
	return nil
}

func freshWitnessRequestID() (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("generate recovery witness request challenge: %w", err)
	}
	return fmt.Sprintf("%x", nonce[:]), nil
}

// VerifyWitnessAdvance enforces the monotonic sequence contract for a witness
// service. A durable witness must apply this check atomically with its append.
func VerifyWitnessAdvance(current WitnessReceipt, requested WitnessCheckpoint) error {
	if current.WitnessID != requested.WitnessID || current.CustomerID != requested.CustomerID || current.Namespace != requested.Namespace ||
		current.AuthorityID != requested.AuthorityID || current.AuthorityKeyFingerprint != requested.AuthorityKeyFingerprint ||
		!identityRe.MatchString(requested.WitnessID) || !identityRe.MatchString(requested.AuthorityID) ||
		!identityRe.MatchString(requested.CustomerID) || !identityRe.MatchString(requested.Namespace) ||
		!sha256Re.MatchString(requested.AuthorityKeyFingerprint) || !sha256Re.MatchString(requested.Digest) || current.Sequence < -1 ||
		(current.Sequence == -1 && current.Digest != EmptyDigest) || (current.Sequence >= 0 && !sha256Re.MatchString(current.Digest)) {
		return errors.New("witness checkpoint identity mismatch")
	}
	if current.Sequence == -1 {
		if current.PreviousDigest != "" || current.OperationID != "" || current.OperationSHA256 != "" {
			return errors.New("witness empty head contains operation fields")
		}
	} else if current.Sequence == 0 {
		if current.PreviousDigest != EmptyDigest || current.OperationID != "" || current.OperationSHA256 != EmptyDigest {
			return errors.New("witness genesis head is malformed")
		}
	} else if !identityRe.MatchString(current.OperationID) || !sha256Re.MatchString(current.PreviousDigest) || !sha256Re.MatchString(current.OperationSHA256) {
		return errors.New("witness operation head is malformed")
	}
	if requested.Sequence == 0 && (requested.OperationID != "" || requested.OperationSHA256 != EmptyDigest || requested.PreviousDigest != EmptyDigest) {
		return errors.New("witness genesis checkpoint is malformed")
	}
	if requested.Sequence > 0 && (!identityRe.MatchString(requested.OperationID) || !sha256Re.MatchString(requested.PreviousDigest) || !sha256Re.MatchString(requested.OperationSHA256)) {
		return errors.New("witness operation identity is missing or malformed")
	}
	if current.Sequence == requested.Sequence && current.Digest == requested.Digest && current.PreviousDigest == requested.PreviousDigest &&
		current.OperationID == requested.OperationID && current.OperationSHA256 == requested.OperationSHA256 {
		return nil // exact idempotent replay of the same durable operation
	}
	if requested.Sequence != current.Sequence+1 || requested.PreviousDigest != current.Digest {
		return fmt.Errorf("witness sequence conflict: current %d, requested %d", current.Sequence, requested.Sequence)
	}
	if requested.Sequence == 0 && current.Sequence != -1 {
		return errors.New("witness genesis checkpoint is not the first transition")
	}
	return nil
}

// VerifyWitnessAuthorityRequest validates the request signature a witness
// implementation must check before reading or advancing its durable state.
func VerifyWitnessAuthorityRequest(request WitnessReadRequest, key ed25519.PublicKey, now time.Time) error {
	signature, err := base64.RawStdEncoding.DecodeString(request.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return errors.New("witness read request signature encoding is invalid")
	}
	unsigned := request
	unsigned.Signature = ""
	payload, err := CanonicalJSON(unsigned)
	if err != nil {
		return err
	}
	fingerprint, fpErr := SPKIFingerprint(key)
	if request.ProtocolVersion != RecoveryWitnessProtocol || len(key) != ed25519.PublicKeySize || fpErr != nil || fingerprint != request.AuthorityKeyFingerprint ||
		!identityRe.MatchString(request.WitnessID) || !identityRe.MatchString(request.AuthorityID) || !identityRe.MatchString(request.CustomerID) || !identityRe.MatchString(request.Namespace) ||
		!ed25519.Verify(key, payload, signature) || len(request.RequestID) != 64 || !sha256Re.MatchString(request.RequestID) {
		return errors.New("witness read request authentication failed")
	}
	issued, err := time.Parse(time.RFC3339Nano, request.IssuedAt)
	if err != nil || issued.After(now.Add(30*time.Second)) || now.Sub(issued) > 2*time.Minute {
		return errors.New("witness read request is stale or has an invalid timestamp")
	}
	return nil
}

// VerifyWitnessAdvanceRequest authenticates both the original recovery event
// and the transport request. The witness must call this before mutating its
// own monotonic store.
func VerifyWitnessAdvanceRequest(request WitnessAdvanceRequest, key ed25519.PublicKey, now time.Time) error {
	requestSignature, err := base64.RawStdEncoding.DecodeString(request.RequestSignature)
	if err != nil || len(requestSignature) != ed25519.SignatureSize {
		return errors.New("witness advance request signature encoding is invalid")
	}
	unsigned := request
	unsigned.RequestSignature = ""
	requestPayload, err := CanonicalJSON(unsigned)
	if err != nil || !ed25519.Verify(key, requestPayload, requestSignature) {
		return errors.New("witness advance request authentication failed")
	}
	checkpoint := request.Checkpoint
	fingerprint, fpErr := SPKIFingerprint(key)
	if checkpoint.ProtocolVersion != RecoveryWitnessProtocol || len(key) != ed25519.PublicKeySize ||
		!identityRe.MatchString(checkpoint.WitnessID) || !identityRe.MatchString(checkpoint.AuthorityID) ||
		fpErr != nil || fingerprint != checkpoint.AuthorityKeyFingerprint || !identityRe.MatchString(checkpoint.CustomerID) || !identityRe.MatchString(checkpoint.Namespace) ||
		checkpoint.Sequence < 0 || !sha256Re.MatchString(checkpoint.Digest) || len(checkpoint.RequestID) != 64 || !sha256Re.MatchString(checkpoint.RequestID) ||
		(checkpoint.Sequence == 0 && (checkpoint.OperationID != "" || checkpoint.PreviousDigest != EmptyDigest)) ||
		(checkpoint.Sequence > 0 && (checkpoint.OperationID == "" || !sha256Re.MatchString(checkpoint.PreviousDigest) || !sha256Re.MatchString(checkpoint.OperationSHA256))) {
		return errors.New("witness advance checkpoint identity is invalid")
	}
	issued, err := time.Parse(time.RFC3339Nano, checkpoint.IssuedAt)
	if err != nil || issued.After(now.Add(30*time.Second)) || now.Sub(issued) > 2*time.Minute {
		return errors.New("witness advance request is stale or has an invalid timestamp")
	}
	payload, err := base64.RawStdEncoding.DecodeString(request.Payload)
	if err != nil || !sha256Re.MatchString(checkpoint.Digest) || SHA256Hex(payload) != checkpoint.Digest {
		return errors.New("witness advance checkpoint payload digest is invalid")
	}
	checkpointSignature, err := base64.RawStdEncoding.DecodeString(request.CheckpointSignature)
	if err != nil || len(checkpointSignature) != ed25519.SignatureSize || !ed25519.Verify(key, payload, checkpointSignature) {
		return errors.New("witness advance checkpoint signature is invalid")
	}
	return VerifyWitnessCheckpointPayload(payload, checkpointSignature, key, checkpoint)
}

// VerifyWitnessCheckpointPayload validates a canonical signed checkpoint event
// carried by the shared recovery-witness protocol. The witness protocol is
// shared by trust-state recovery and the replay registry, whose signed event
// schemas have separate protocol versions. Unknown formats fail closed.
func VerifyWitnessCheckpointPayload(payload, signature []byte, key ed25519.PublicKey, checkpoint WitnessCheckpoint) error {
	fingerprint, fpErr := SPKIFingerprint(key)
	if len(key) != ed25519.PublicKeySize || fpErr != nil || fingerprint != checkpoint.AuthorityKeyFingerprint ||
		!sha256Re.MatchString(checkpoint.Digest) || SHA256Hex(payload) != checkpoint.Digest ||
		len(signature) != ed25519.SignatureSize || !ed25519.Verify(key, payload, signature) {
		return errors.New("witness checkpoint event signature or digest is invalid")
	}
	value, err := ParseStrictJSON(payload)
	if err != nil {
		return fmt.Errorf("parse witness checkpoint event: %w", err)
	}
	canonical, err := CanonicalJSON(value)
	if err != nil || !bytes.Equal(canonical, payload) {
		return errors.New("witness checkpoint event is not canonical JSON")
	}
	var version struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(payload, &version); err != nil {
		return errors.New("witness checkpoint event protocol is malformed")
	}
	switch version.ProtocolVersion {
	case recoveryProtocolVersion:
		var event RecoveryEvent
		if err := jsonUnmarshalStrictRecovery(payload, &event); err != nil {
			return err
		}
		if event.AuthorityID != checkpoint.AuthorityID || event.AuthorityKeyFingerprint != checkpoint.AuthorityKeyFingerprint ||
			event.CustomerID != checkpoint.CustomerID || event.Namespace != checkpoint.Namespace || event.Sequence != checkpoint.Sequence || event.PreviousDigest != checkpoint.PreviousDigest ||
			event.OperationID != checkpoint.OperationID || event.OperationSHA256 != checkpoint.OperationSHA256 {
			return errors.New("witness checkpoint does not bind the signed trust-state recovery event")
		}
		return nil
	case ReplayWitnessCheckpointProtocolVersion:
		var event replayWitnessCheckpointEvent
		if err := json.Unmarshal(payload, &event); err != nil {
			return fmt.Errorf("decode replay witness checkpoint event: %w", err)
		}
		reencoded, err := CanonicalJSON(event)
		if err != nil || !bytes.Equal(reencoded, payload) {
			return errors.New("replay witness checkpoint event has missing or unknown fields")
		}
		if event.AuthorityID != checkpoint.AuthorityID || event.AuthorityKeyFingerprint != checkpoint.AuthorityKeyFingerprint ||
			event.CustomerID != checkpoint.CustomerID || event.Namespace != checkpoint.Namespace || event.Sequence != checkpoint.Sequence || event.PreviousDigest != checkpoint.PreviousDigest ||
			event.OperationID != checkpoint.OperationID || event.OperationSHA256 != checkpoint.OperationSHA256 {
			return errors.New("witness checkpoint does not bind the signed replay event")
		}
		if err := validateReplayWitnessCheckpointEvent(event); err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("unsupported witness checkpoint event protocol %q", version.ProtocolVersion)
	}
}

// ReplayWitnessCheckpointProtocolVersion identifies the replay-registry event
// format accepted by the shared recovery-witness protocol.
const ReplayWitnessCheckpointProtocolVersion = "kordex-replay-recovery-authority-v1"

// replayWitnessCheckpointEvent mirrors the replay-registry's canonical event
// wire shape. Keeping this small verifier-side type avoids an import cycle
// between the common trust-state contract and replayregistry.
type replayWitnessCheckpointEvent struct {
	ProtocolVersion          string `json:"protocolVersion"`
	AuthorityID              string `json:"authorityId"`
	AuthorityKeyFingerprint  string `json:"authorityKeyFingerprint"`
	CustomerID               string `json:"customerId"`
	Namespace                string `json:"namespace"`
	Sequence                 int64  `json:"sequence"`
	PreviousDigest           string `json:"previousDigest"`
	OperationID              string `json:"operationId"`
	OperationSHA256          string `json:"operationSha256"`
	Action                   string `json:"action"`
	RunID                    string `json:"runId"`
	RunNonce                 string `json:"runNonce"`
	RegistrySequence         int64  `json:"registrySequence"`
	ManifestSHA256           string `json:"manifestSha256"`
	ReviewSHA256             string `json:"reviewSha256"`
	TrustConfigurationSHA256 string `json:"trustConfigurationSha256"`
	CanonicalMatrixSHA256    string `json:"canonicalMatrixSha256"`
	ReservationSHA256        string `json:"reservationSha256"`
	DecidedAt                string `json:"decidedAt"`
}

func validateReplayWitnessCheckpointEvent(event replayWitnessCheckpointEvent) error {
	if event.ProtocolVersion != ReplayWitnessCheckpointProtocolVersion || !identityRe.MatchString(event.AuthorityID) ||
		!sha256Re.MatchString(event.AuthorityKeyFingerprint) || !identityRe.MatchString(event.CustomerID) || !identityRe.MatchString(event.Namespace) ||
		!sha256Re.MatchString(event.PreviousDigest) || !sha256Re.MatchString(event.OperationSHA256) {
		return errors.New("replay witness checkpoint identity or digest is malformed")
	}
	decidedAt, err := time.Parse(time.RFC3339Nano, event.DecidedAt)
	if err != nil || decidedAt.IsZero() {
		return errors.New("replay witness checkpoint decision time is malformed")
	}
	if event.Sequence == 0 {
		if event.Action != "genesis" || event.OperationID != "" || event.OperationSHA256 != EmptyDigest || event.PreviousDigest != EmptyDigest ||
			event.RunID != "" || event.RunNonce != EmptyDigest || event.RegistrySequence != 0 || event.ManifestSHA256 != EmptyDigest ||
			event.ReviewSHA256 != EmptyDigest || event.TrustConfigurationSHA256 != EmptyDigest ||
			event.CanonicalMatrixSHA256 != EmptyDigest || event.ReservationSHA256 != EmptyDigest {
			return errors.New("replay witness genesis checkpoint is malformed")
		}
		return nil
	}
	if event.Sequence < 1 || (event.Action != "reserve-run" && event.Action != "accept-run") ||
		!identityRe.MatchString(event.OperationID) || !identityRe.MatchString(event.RunID) ||
		!sha256Re.MatchString(event.RunNonce) || event.RegistrySequence < 1 ||
		!sha256Re.MatchString(event.TrustConfigurationSHA256) || !sha256Re.MatchString(event.CanonicalMatrixSHA256) {
		return errors.New("replay witness operation checkpoint is malformed")
	}
	for _, digest := range []string{event.ManifestSHA256, event.ReviewSHA256, event.ReservationSHA256} {
		if !sha256Re.MatchString(digest) {
			return errors.New("replay witness operation checkpoint contains a malformed digest")
		}
	}
	return nil
}

// WitnessBinding is independently authorized by the production trust root.
// The non-rollback guarantee depends on how the designated witness is operated.
type WitnessBinding struct {
	WitnessID               string
	Endpoint                string
	KeyFingerprint          string
	AuthorityKeyFingerprint string
	RootFingerprint         string
	IssuedAt                string
	ExpiresAt               string
}

// VerifyWitnessBinding verifies the exact root-signed witness designation.
func VerifyWitnessBinding(payload, signature []byte, root ed25519.PublicKey, customerID, authorityID, authorityFingerprint string, now time.Time) (WitnessBinding, error) {
	var binding WitnessBinding
	if len(root) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return binding, errors.New("recovery witness binding requires a production root and detached Ed25519 signature")
	}
	value, err := ParseStrictJSON(payload)
	if err != nil {
		return binding, err
	}
	canonical, err := CanonicalJSON(value)
	if err != nil || string(canonical) != string(payload) {
		return binding, errors.New("recovery witness binding is not canonical JSON")
	}
	fields, ok := value.(map[string]any)
	if !ok || len(fields) != 11 {
		return binding, errors.New("recovery witness binding has an incomplete or unexpected field set")
	}
	schema, schemaOK := asInt64(fields["schemaVersion"])
	protocol, protocolOK := fields["protocolVersion"].(string)
	binding.WitnessID, _ = fields["witnessId"].(string)
	binding.Endpoint, _ = fields["endpoint"].(string)
	binding.KeyFingerprint, _ = fields["keyFingerprint"].(string)
	binding.AuthorityKeyFingerprint, _ = fields["authorityKeyFingerprint"].(string)
	binding.RootFingerprint, _ = fields["rootFingerprint"].(string)
	binding.IssuedAt, _ = fields["issuedAt"].(string)
	binding.ExpiresAt, _ = fields["expiresAt"].(string)
	boundCustomer, _ := fields["customerId"].(string)
	boundAuthority, _ := fields["authorityId"].(string)
	rootFP, err := SPKIFingerprint(root)
	if err != nil {
		return binding, err
	}
	parsed, parseErr := url.Parse(binding.Endpoint)
	if !schemaOK || schema != 1 || !protocolOK || protocol != "kordex-recovery-witness-binding-v1" ||
		!identityRe.MatchString(binding.WitnessID) || parseErr != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" ||
		boundCustomer != customerID || boundAuthority != authorityID || !sha256Re.MatchString(binding.KeyFingerprint) ||
		binding.AuthorityKeyFingerprint != authorityFingerprint || !sha256Re.MatchString(binding.AuthorityKeyFingerprint) || binding.RootFingerprint != rootFP {
		return binding, errors.New("recovery witness binding identity or fingerprint is invalid")
	}
	issued, err := time.Parse(time.RFC3339, binding.IssuedAt)
	if err != nil {
		return binding, errors.New("recovery witness binding issuedAt is invalid")
	}
	expires, err := time.Parse(time.RFC3339, binding.ExpiresAt)
	if err != nil || !expires.After(issued) || now.Before(issued) || !now.Before(expires) {
		return binding, errors.New("recovery witness binding is expired or has an invalid interval")
	}
	if !ed25519.Verify(root, payload, signature) {
		return binding, errors.New("recovery witness binding root signature is invalid")
	}
	return binding, nil
}
