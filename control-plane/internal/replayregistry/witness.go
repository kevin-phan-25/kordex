package replayregistry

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

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kordex.local/control-plane/internal/truststate"
)

// RecoveryWitnessProtocol matches the provider-neutral wire contract defined by
// trust-state (kordex-recovery-witness-v1) so both services share one
// independently administered witness architecture rather than competing formats.
const (
	RecoveryWitnessProtocol         = "kordex-recovery-witness-v1"
	RecoveryWitnessBindingProtocol  = "kordex-recovery-witness-binding-v1"
	ReplayCheckpointProtocolVersion = "kordex-replay-recovery-authority-v1"
	EmptyDigest                     = truststate.EmptyDigest
	maxWitnessResponseBytes         = 64 * 1024
)

// ReplayCheckpointEvent is a canonical, Ed25519-signed monotonic checkpoint
// persisted atomically with each replay-registry state transition and mirrored
// to the independently administered external witness.
type ReplayCheckpointEvent struct {
	ProtocolVersion           string `json:"protocolVersion"`
	AuthorityID               string `json:"authorityId"`
	AuthorityKeyFingerprint   string `json:"authorityKeyFingerprint"`
	CustomerID                string `json:"customerId"`
	Namespace                 string `json:"namespace"`
	Sequence                  int64  `json:"sequence"`
	PreviousDigest            string `json:"previousDigest"`
	OperationID               string `json:"operationId"`
	OperationSHA256           string `json:"operationSha256"`
	Action                    string `json:"action"`
	RunID                     string `json:"runId"`
	RunNonce                  string `json:"runNonce"`
	RegistrySequence          int64  `json:"registrySequence"`
	ManifestSHA256            string `json:"manifestSha256"`
	ReviewSHA256              string `json:"reviewSha256"`
	TrustConfigurationSHA256  string `json:"trustConfigurationSha256"`
	CanonicalMatrixSHA256     string `json:"canonicalMatrixSha256"`
	ReservationSHA256         string `json:"reservationSha256"`
	DecidedAt                 string `json:"decidedAt"`
}

// ReplayCheckpoint pairs a validated event with its exact canonical JSON bytes,
// SHA-256 digest, and Ed25519 checkpoint-authority signature.
type ReplayCheckpoint struct {
	Event     ReplayCheckpointEvent
	Payload   []byte
	Digest    string
	Signature []byte
}

// WitnessCheckpoint matches kordex-recovery-witness-v1 wire fields exactly.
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

// WitnessReadRequest matches kordex-recovery-witness-v1 /v1/checkpoints/read.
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

// WitnessAdvanceRequest matches kordex-recovery-witness-v1 /v1/checkpoints/advance.
type WitnessAdvanceRequest struct {
	Checkpoint          WitnessCheckpoint `json:"checkpoint"`
	Payload             string            `json:"payload"`
	CheckpointSignature string            `json:"checkpointSignature"`
	RequestSignature    string            `json:"requestSignature"`
}

// WitnessReceipt matches kordex-recovery-witness-v1 signed witness responses.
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

// CheckpointWitness is the provider-neutral monotonic external witness contract.
type CheckpointWitness interface {
	WitnessID() string
	ReadHead(ctx context.Context, customerID, namespace string) (WitnessReceipt, error)
	Advance(ctx context.Context, checkpoint ReplayCheckpoint) (WitnessReceipt, error)
}

// WitnessBinding is the root-authorized designation of an independent witness.
type WitnessBinding struct {
	WitnessID               string
	Endpoint                string
	KeyFingerprint          string
	AuthorityKeyFingerprint string
	RootFingerprint         string
	IssuedAt                string
	ExpiresAt               string
}

// VerifyWitnessBinding verifies a canonical root-signed kordex-recovery-witness-binding-v1 document.
func VerifyWitnessBinding(payload, signature []byte, root ed25519.PublicKey,
	customerID, authorityID, authorityFingerprint string, now time.Time) (WitnessBinding, error) {
	var binding WitnessBinding
	if len(root) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return binding, errors.New("witness binding requires a production root key and detached Ed25519 signature")
	}
	value, err := truststate.ParseStrictJSON(payload)
	if err != nil {
		return binding, err
	}
	canonical, err := truststate.CanonicalJSON(value)
	if err != nil || !bytes.Equal(canonical, payload) {
		return binding, errors.New("witness binding is not canonical JSON")
	}
	fields, ok := value.(map[string]any)
	if !ok || len(fields) != 11 {
		return binding, errors.New("witness binding has missing or unexpected fields")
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
	rootFP, err := truststate.SPKIFingerprint(root)
	if err != nil {
		return binding, err
	}
	parsed, parseErr := url.Parse(binding.Endpoint)
	if !schemaOK || schema != 1 || !protocolOK || protocol != RecoveryWitnessBindingProtocol ||
		!identityRe.MatchString(binding.WitnessID) || parseErr != nil || parsed.Scheme != "https" ||
		parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" ||
		boundCustomer != customerID || boundAuthority != authorityID ||
		!sha256Re.MatchString(binding.KeyFingerprint) ||
		binding.AuthorityKeyFingerprint != authorityFingerprint ||
		!sha256Re.MatchString(binding.AuthorityKeyFingerprint) ||
		binding.RootFingerprint != rootFP {
		return binding, errors.New("witness binding identity, endpoint, or fingerprint is invalid")
	}
	if binding.KeyFingerprint == rootFP || binding.KeyFingerprint == authorityFingerprint || authorityFingerprint == rootFP {
		return binding, errors.New("witness, checkpoint authority, and root keys must be distinct")
	}
	issued, err := time.Parse(time.RFC3339, binding.IssuedAt)
	if err != nil {
		return binding, errors.New("witness binding issuedAt is invalid")
	}
	expires, err := time.Parse(time.RFC3339, binding.ExpiresAt)
	if err != nil || !expires.After(issued) || now.Before(issued) || !now.Before(expires) {
		return binding, errors.New("witness binding is expired or not yet valid")
	}
	if !ed25519.Verify(root, payload, signature) {
		return binding, errors.New("witness binding root signature verification failed")
	}
	return binding, nil
}

// WitnessClient implements the fail-closed mTLS + Ed25519 kordex-recovery-witness-v1 client.
type WitnessClient struct {
	endpoint    *url.URL
	client      *http.Client
	witnessID   string
	authorityID string
	authorityFP string
	authorityK  ed25519.PrivateKey
	witnessKey  ed25519.PublicKey
	witnessFP   string
	validUntil  time.Time
	now         func() time.Time
}

// NewWitnessClient builds a fail-closed HTTPS mTLS witness client with redirects disabled.
func NewWitnessClient(endpoint, witnessID, authorityID, authorityFingerprint, expectedWitnessFingerprint string,
	validUntil time.Time, authorityKey ed25519.PrivateKey, witnessKey ed25519.PublicKey,
	tlsConfig *tls.Config) (*WitnessClient, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return nil, errors.New("witness endpoint must be a credential-free HTTPS URL")
	}
	if !identityRe.MatchString(witnessID) || !identityRe.MatchString(authorityID) || !sha256Re.MatchString(authorityFingerprint) {
		return nil, errors.New("witness or authority identity is invalid")
	}
	if len(authorityKey) != ed25519.PrivateKeySize || len(witnessKey) != ed25519.PublicKeySize {
		return nil, errors.New("valid Ed25519 authority private key and pinned witness public key are required")
	}
	if !validUntil.After(time.Now().UTC()) {
		return nil, errors.New("root-authorized witness binding is expired")
	}
	if tlsConfig == nil || tlsConfig.RootCAs == nil || len(tlsConfig.Certificates) == 0 || tlsConfig.InsecureSkipVerify {
		return nil, errors.New("witness transport requires verified TLS roots and client certificate mTLS")
	}
	cloned := tlsConfig.Clone()
	if cloned.MinVersion < tls.VersionTLS12 {
		cloned.MinVersion = tls.VersionTLS12
	}
	witnessFP, err := truststate.SPKIFingerprint(witnessKey)
	if err != nil {
		return nil, err
	}
	if !sha256Re.MatchString(expectedWitnessFingerprint) || witnessFP != expectedWitnessFingerprint {
		return nil, errors.New("witness public key does not match root-authorized fingerprint")
	}
	actualAuthFP, err := truststate.SPKIFingerprint(authorityKey.Public().(ed25519.PublicKey))
	if err != nil || actualAuthFP != authorityFingerprint {
		return nil, errors.New("checkpoint authority key does not match expected fingerprint")
	}
	if witnessFP == actualAuthFP {
		return nil, errors.New("witness key and checkpoint authority key must be distinct")
	}
	transport := &http.Transport{TLSClientConfig: cloned, Proxy: nil}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &WitnessClient{
		endpoint:    parsed,
		client:      client,
		witnessID:   witnessID,
		authorityID: authorityID,
		authorityFP: authorityFingerprint,
		authorityK:  append(ed25519.PrivateKey(nil), authorityKey...),
		witnessKey:  append(ed25519.PublicKey(nil), witnessKey...),
		witnessFP:   witnessFP,
		validUntil:  validUntil.UTC(),
		now:         func() time.Time { return time.Now().UTC() },
	}, nil
}

func (w *WitnessClient) WitnessID() string { return w.witnessID }

func (w *WitnessClient) checkFresh() error {
	if w == nil || !w.validUntil.After(w.now().UTC()) {
		return errors.New("root-authorized witness binding has expired")
	}
	return nil
}

func (w *WitnessClient) ReadHead(ctx context.Context, customerID, namespace string) (WitnessReceipt, error) {
	if err := w.checkFresh(); err != nil {
		return WitnessReceipt{}, err
	}
	requestID, err := freshRequestID()
	if err != nil {
		return WitnessReceipt{}, err
	}
	req := WitnessReadRequest{
		ProtocolVersion:         RecoveryWitnessProtocol,
		WitnessID:               w.witnessID,
		AuthorityID:             w.authorityID,
		AuthorityKeyFingerprint: w.authorityFP,
		CustomerID:              customerID,
		Namespace:               namespace,
		RequestID:               requestID,
		IssuedAt:                w.now().UTC().Format(time.RFC3339Nano),
	}
	unsigned, err := truststate.CanonicalJSON(req)
	if err != nil {
		return WitnessReceipt{}, err
	}
	req.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(w.authorityK, unsigned))
	var receipt WitnessReceipt
	if err := w.post(ctx, "/v1/checkpoints/read", req, &receipt); err != nil {
		return WitnessReceipt{}, err
	}
	if err := w.verifyReceipt(receipt, requestID, customerID, namespace); err != nil {
		return WitnessReceipt{}, err
	}
	return receipt, nil
}

func (w *WitnessClient) Advance(ctx context.Context, cp ReplayCheckpoint) (WitnessReceipt, error) {
	if err := w.checkFresh(); err != nil {
		return WitnessReceipt{}, err
	}
	if len(cp.Signature) != ed25519.SignatureSize || truststate.SHA256Hex(cp.Payload) != cp.Digest {
		return WitnessReceipt{}, errors.New("replay checkpoint is unsigned or digest-mismatched")
	}
	requestID, err := freshRequestID()
	if err != nil {
		return WitnessReceipt{}, err
	}
	wc := WitnessCheckpoint{
		ProtocolVersion:         RecoveryWitnessProtocol,
		WitnessID:               w.witnessID,
		AuthorityID:             w.authorityID,
		AuthorityKeyFingerprint: w.authorityFP,
		CustomerID:              cp.Event.CustomerID,
		Namespace:               cp.Event.Namespace,
		Sequence:                cp.Event.Sequence,
		Digest:                  cp.Digest,
		PreviousDigest:          cp.Event.PreviousDigest,
		OperationID:             cp.Event.OperationID,
		OperationSHA256:         cp.Event.OperationSHA256,
		RequestID:               requestID,
		IssuedAt:                w.now().UTC().Format(time.RFC3339Nano),
	}
	env := WitnessAdvanceRequest{
		Checkpoint:          wc,
		Payload:             base64.RawStdEncoding.EncodeToString(cp.Payload),
		CheckpointSignature: base64.RawStdEncoding.EncodeToString(cp.Signature),
	}
	unsigned, err := truststate.CanonicalJSON(env)
	if err != nil {
		return WitnessReceipt{}, err
	}
	env.RequestSignature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(w.authorityK, unsigned))
	var receipt WitnessReceipt
	if err := w.post(ctx, "/v1/checkpoints/advance", env, &receipt); err != nil {
		return WitnessReceipt{}, err
	}
	if err := w.verifyReceipt(receipt, requestID, wc.CustomerID, wc.Namespace); err != nil {
		return WitnessReceipt{}, err
	}
	if receipt.Sequence != wc.Sequence || receipt.Digest != wc.Digest || receipt.PreviousDigest != wc.PreviousDigest ||
		receipt.OperationID != wc.OperationID || receipt.OperationSHA256 != wc.OperationSHA256 {
		return WitnessReceipt{}, errors.New("witness advancement receipt does not bind the exact replay checkpoint")
	}
	return receipt, nil
}

func (w *WitnessClient) post(ctx context.Context, path string, body any, out any) error {
	encoded, err := truststate.CanonicalJSON(body)
	if err != nil {
		return err
	}
	endpoint := *w.endpoint
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("witness request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxWitnessResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxWitnessResponseBytes {
		return errors.New("witness response exceeds size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("witness returned HTTP %d", resp.StatusCode)
	}
	val, err := truststate.ParseStrictJSON(raw)
	if err != nil {
		return fmt.Errorf("parse witness response: %w", err)
	}
	canon, err := truststate.CanonicalJSON(val)
	if err != nil || !bytes.Equal(canon, raw) {
		return errors.New("witness response is not canonical JSON")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return err
	}
	reencoded, err := truststate.CanonicalJSON(out)
	if err != nil || !bytes.Equal(reencoded, raw) {
		return errors.New("witness response has missing or unknown fields")
	}
	return nil
}

func (w *WitnessClient) verifyReceipt(receipt WitnessReceipt, requestID, customerID, namespace string) error {
	if err := w.checkFresh(); err != nil {
		return err
	}
	sig, err := base64.RawStdEncoding.DecodeString(receipt.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("witness receipt signature encoding is invalid")
	}
	unsigned := receipt
	unsigned.Signature = ""
	payload, err := truststate.CanonicalJSON(unsigned)
	if err != nil {
		return err
	}
	if receipt.ProtocolVersion != RecoveryWitnessProtocol || receipt.WitnessID != w.witnessID ||
		receipt.AuthorityID != w.authorityID || receipt.AuthorityKeyFingerprint != w.authorityFP ||
		receipt.CustomerID != customerID || receipt.Namespace != namespace || receipt.RequestID != requestID ||
		!ed25519.Verify(w.witnessKey, payload, sig) {
		return errors.New("witness receipt authentication or identity check failed")
	}
	issued, err := time.Parse(time.RFC3339Nano, receipt.IssuedAt)
	if err != nil || issued.After(w.now().Add(30*time.Second)) || w.now().Sub(issued) > 2*time.Minute {
		return errors.New("witness receipt is stale or future-dated")
	}
	malformed := receipt.Sequence < -1
	switch receipt.Sequence {
	case -1:
		malformed = malformed || receipt.Digest != EmptyDigest || receipt.OperationID != "" || receipt.OperationSHA256 != "" || receipt.PreviousDigest != ""
	case 0:
		malformed = malformed || !sha256Re.MatchString(receipt.Digest) || receipt.OperationID != "" || receipt.OperationSHA256 != EmptyDigest || receipt.PreviousDigest != EmptyDigest
	default:
		malformed = malformed || !sha256Re.MatchString(receipt.Digest) || !identityRe.MatchString(receipt.OperationID) ||
			!sha256Re.MatchString(receipt.OperationSHA256) || !sha256Re.MatchString(receipt.PreviousDigest)
	}
	if malformed {
		return errors.New("witness receipt sequence or digest is malformed")
	}
	return nil
}

// VerifyWitnessAdvance enforces monotonic sequence advancement & idempotency.
func VerifyWitnessAdvance(current WitnessReceipt, requested WitnessCheckpoint) error {
	if current.WitnessID != requested.WitnessID || current.CustomerID != requested.CustomerID || current.Namespace != requested.Namespace ||
		current.AuthorityID != requested.AuthorityID || current.AuthorityKeyFingerprint != requested.AuthorityKeyFingerprint ||
		!identityRe.MatchString(requested.WitnessID) || !identityRe.MatchString(requested.AuthorityID) ||
		!identityRe.MatchString(requested.CustomerID) || !identityRe.MatchString(requested.Namespace) ||
		!sha256Re.MatchString(requested.AuthorityKeyFingerprint) || !sha256Re.MatchString(requested.Digest) || current.Sequence < -1 ||
		(current.Sequence == -1 && current.Digest != EmptyDigest) || (current.Sequence >= 0 && !sha256Re.MatchString(current.Digest)) {
		return errors.New("witness checkpoint identity mismatch")
	}
	if requested.Sequence == 0 && (requested.OperationID != "" || requested.OperationSHA256 != EmptyDigest || requested.PreviousDigest != EmptyDigest) {
		return errors.New("witness genesis checkpoint is malformed")
	}
	if requested.Sequence > 0 && (!identityRe.MatchString(requested.OperationID) || !sha256Re.MatchString(requested.PreviousDigest) || !sha256Re.MatchString(requested.OperationSHA256)) {
		return errors.New("witness operation identity is missing or malformed")
	}
	if current.Sequence == requested.Sequence && current.Digest == requested.Digest && current.PreviousDigest == requested.PreviousDigest &&
		current.OperationID == requested.OperationID && current.OperationSHA256 == requested.OperationSHA256 {
		return nil
	}
	if requested.Sequence != current.Sequence+1 || requested.PreviousDigest != current.Digest {
		return fmt.Errorf("witness sequence conflict: current %d, requested %d", current.Sequence, requested.Sequence)
	}
	return nil
}

// VerifyWitnessAuthorityRequest validates a signed WitnessReadRequest.
func VerifyWitnessAuthorityRequest(request WitnessReadRequest, key ed25519.PublicKey, now time.Time) error {
	sig, err := base64.RawStdEncoding.DecodeString(request.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("witness read request signature is invalid")
	}
	unsigned := request
	unsigned.Signature = ""
	payload, err := truststate.CanonicalJSON(unsigned)
	if err != nil {
		return err
	}
	fp, fpErr := truststate.SPKIFingerprint(key)
	if request.ProtocolVersion != RecoveryWitnessProtocol || len(key) != ed25519.PublicKeySize || fpErr != nil || fp != request.AuthorityKeyFingerprint ||
		!identityRe.MatchString(request.WitnessID) || !identityRe.MatchString(request.AuthorityID) || !identityRe.MatchString(request.CustomerID) || !identityRe.MatchString(request.Namespace) ||
		!ed25519.Verify(key, payload, sig) || !sha256Re.MatchString(request.RequestID) {
		return errors.New("witness read request authentication failed")
	}
	issued, err := time.Parse(time.RFC3339Nano, request.IssuedAt)
	if err != nil || issued.After(now.Add(30*time.Second)) || now.Sub(issued) > 2*time.Minute {
		return errors.New("witness read request is stale")
	}
	return nil
}

// VerifyWitnessAdvanceRequest validates a signed WitnessAdvanceRequest for replay checkpoints.
func VerifyWitnessAdvanceRequest(request WitnessAdvanceRequest, key ed25519.PublicKey, now time.Time) error {
	reqSig, err := base64.RawStdEncoding.DecodeString(request.RequestSignature)
	if err != nil || len(reqSig) != ed25519.SignatureSize {
		return errors.New("witness advance request signature is invalid")
	}
	unsigned := request
	unsigned.RequestSignature = ""
	reqPayload, err := truststate.CanonicalJSON(unsigned)
	if err != nil || !ed25519.Verify(key, reqPayload, reqSig) {
		return errors.New("witness advance request authentication failed")
	}
	cp := request.Checkpoint
	fp, fpErr := truststate.SPKIFingerprint(key)
	if cp.ProtocolVersion != RecoveryWitnessProtocol || len(key) != ed25519.PublicKeySize || fpErr != nil || fp != cp.AuthorityKeyFingerprint ||
		!identityRe.MatchString(cp.WitnessID) || !identityRe.MatchString(cp.AuthorityID) || !identityRe.MatchString(cp.CustomerID) || !identityRe.MatchString(cp.Namespace) ||
		cp.Sequence < 0 || !sha256Re.MatchString(cp.Digest) || !sha256Re.MatchString(cp.RequestID) {
		return errors.New("witness advance checkpoint identity is invalid")
	}
	issued, err := time.Parse(time.RFC3339Nano, cp.IssuedAt)
	if err != nil || issued.After(now.Add(30*time.Second)) || now.Sub(issued) > 2*time.Minute {
		return errors.New("witness advance request is stale")
	}
	payload, err := base64.RawStdEncoding.DecodeString(request.Payload)
	if err != nil || truststate.SHA256Hex(payload) != cp.Digest {
		return errors.New("witness advance checkpoint payload digest mismatch")
	}
	cpSig, err := base64.RawStdEncoding.DecodeString(request.CheckpointSignature)
	if err != nil || len(cpSig) != ed25519.SignatureSize || !ed25519.Verify(key, payload, cpSig) {
		return errors.New("witness advance checkpoint signature verification failed")
	}
	var event ReplayCheckpointEvent
	if err := jsonUnmarshalStrictCheckpoint(payload, &event); err != nil {
		return err
	}
	if event.ProtocolVersion != ReplayCheckpointProtocolVersion || event.AuthorityID != cp.AuthorityID ||
		event.AuthorityKeyFingerprint != cp.AuthorityKeyFingerprint || event.CustomerID != cp.CustomerID ||
		event.Namespace != cp.Namespace || event.Sequence != cp.Sequence || event.PreviousDigest != cp.PreviousDigest ||
		event.OperationID != cp.OperationID || event.OperationSHA256 != cp.OperationSHA256 {
		return errors.New("witness advance checkpoint does not bind signed replay event")
	}
	return nil
}

// ReplayCheckpointAuthority maintains the namespace-scoped monotonic checkpoint
// chain in PostgreSQL and reconciles every transition against an independently
// administered kordex-recovery-witness-v1 witness.
type ReplayCheckpointAuthority struct {
	pool        *pgxpool.Pool
	witness     CheckpointWitness
	customerID  string
	authorityID string
	signingKey  ed25519.PrivateKey
	publicKey   ed25519.PublicKey
	fingerprint string
	validUntil  time.Time
	now         func() time.Time
}

// NewReplayCheckpointAuthority builds a mandatory witness-backed checkpoint authority.
func NewReplayCheckpointAuthority(pool *pgxpool.Pool, customerID, authorityID string,
	signingKey ed25519.PrivateKey, validUntil time.Time, witness CheckpointWitness) (*ReplayCheckpointAuthority, error) {
	if pool == nil {
		return nil, errors.New("postgres pool is required for replay checkpoint authority")
	}
	if !identityRe.MatchString(customerID) || !identityRe.MatchString(authorityID) {
		return nil, errors.New("valid customerId and authorityId are required")
	}
	if len(signingKey) != ed25519.PrivateKeySize {
		return nil, errors.New("valid Ed25519 checkpoint authority private key is required")
	}
	if !validUntil.After(time.Now().UTC()) {
		return nil, errors.New("checkpoint authority binding has expired")
	}
	if witness == nil || !identityRe.MatchString(witness.WitnessID()) {
		return nil, errors.New("independent non-rollback witness is mandatory")
	}
	pub := append(ed25519.PublicKey(nil), signingKey.Public().(ed25519.PublicKey)...)
	fp, err := truststate.SPKIFingerprint(pub)
	if err != nil {
		return nil, err
	}
	return &ReplayCheckpointAuthority{
		pool:        pool,
		witness:     witness,
		customerID:  customerID,
		authorityID: authorityID,
		signingKey:  append(ed25519.PrivateKey(nil), signingKey...),
		publicKey:   pub,
		fingerprint: fp,
		validUntil:  validUntil.UTC(),
		now:         func() time.Time { return time.Now().UTC() },
	}, nil
}

func (a *ReplayCheckpointAuthority) Fingerprint() string        { return a.fingerprint }
func (a *ReplayCheckpointAuthority) PublicKey() ed25519.PublicKey { return append(ed25519.PublicKey(nil), a.publicKey...) }
func (a *ReplayCheckpointAuthority) WitnessID() string          { return a.witness.WitnessID() }

func (a *ReplayCheckpointAuthority) checkFresh() error {
	if a == nil || a.witness == nil {
		return errors.New("independent witness is not configured")
	}
	if !a.validUntil.After(a.now().UTC()) {
		return errors.New("replay checkpoint authority binding has expired")
	}
	return nil
}

func (a *ReplayCheckpointAuthority) signEvent(event ReplayCheckpointEvent) (ReplayCheckpoint, error) {
	if err := a.checkFresh(); err != nil {
		return ReplayCheckpoint{}, err
	}
	payload, err := truststate.CanonicalJSON(event)
	if err != nil {
		return ReplayCheckpoint{}, err
	}
	cp := ReplayCheckpoint{
		Event:     event,
		Payload:   payload,
		Digest:    truststate.SHA256Hex(payload),
		Signature: ed25519.Sign(a.signingKey, payload),
	}
	if err := a.verifyCheckpoint(cp); err != nil {
		return ReplayCheckpoint{}, err
	}
	return cp, nil
}

func (a *ReplayCheckpointAuthority) verifyCheckpoint(cp ReplayCheckpoint) error {
	if cp.Event.ProtocolVersion != ReplayCheckpointProtocolVersion || cp.Event.AuthorityID != a.authorityID ||
		cp.Event.AuthorityKeyFingerprint != a.fingerprint || cp.Event.CustomerID != a.customerID {
		return errors.New("replay checkpoint authority or customer binding mismatch")
	}
	canon, err := truststate.CanonicalJSON(cp.Event)
	if err != nil || !bytes.Equal(canon, cp.Payload) {
		return errors.New("replay checkpoint payload is not canonical JSON")
	}
	if truststate.SHA256Hex(canon) != cp.Digest {
		return errors.New("replay checkpoint digest mismatch")
	}
	if len(cp.Signature) != ed25519.SignatureSize || !ed25519.Verify(a.publicKey, canon, cp.Signature) {
		return errors.New("replay checkpoint signature verification failed")
	}
	return nil
}

type checkpointQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func (a *ReplayCheckpointAuthority) readCheckpointChain(ctx context.Context, q checkpointQuerier, namespace string) (ReplayCheckpoint, error) {
	if err := a.checkFresh(); err != nil {
		return ReplayCheckpoint{}, err
	}
	var (
		headSeq   int64
		payload   []byte
		digest    string
		signature []byte
	)
	err := q.QueryRow(ctx, `
		SELECT sequence, payload, payload_sha256, signature
		FROM replay_registry_checkpoint_heads
		WHERE namespace = $1
	`, namespace).Scan(&headSeq, &payload, &digest, &signature)
	if errors.Is(err, pgx.ErrNoRows) {
		return ReplayCheckpoint{}, pgx.ErrNoRows
	}
	if err != nil {
		return ReplayCheckpoint{}, err
	}
	var headEvent ReplayCheckpointEvent
	if err := jsonUnmarshalStrictCheckpoint(payload, &headEvent); err != nil {
		return ReplayCheckpoint{}, err
	}
	headCP := ReplayCheckpoint{Event: headEvent, Payload: payload, Digest: digest, Signature: signature}
	if err := a.verifyCheckpoint(headCP); err != nil {
		return ReplayCheckpoint{}, err
	}
	if headEvent.Sequence != headSeq || headEvent.Namespace != namespace {
		return ReplayCheckpoint{}, errors.New("replay checkpoint head sequence or namespace mismatch")
	}
	var count, minSeq, maxSeq int64
	if err := q.QueryRow(ctx, `
		SELECT COUNT(*), COALESCE(MIN(sequence), 0), COALESCE(MAX(sequence), 0)
		FROM replay_registry_checkpoints
		WHERE namespace = $1
	`, namespace).Scan(&count, &minSeq, &maxSeq); err != nil {
		return ReplayCheckpoint{}, err
	}
	if count != headSeq+1 || minSeq != 0 || maxSeq != headSeq {
		return ReplayCheckpoint{}, errors.New("replay checkpoint event history is incomplete or out of sequence")
	}
	rows, err := q.Query(ctx, `
		SELECT sequence, payload, payload_sha256, signature
		FROM replay_registry_checkpoints
		WHERE namespace = $1
		ORDER BY sequence ASC
	`, namespace)
	if err != nil {
		return ReplayCheckpoint{}, err
	}
	defer rows.Close()
	previous := EmptyDigest
	var expected int64
	var lastPayload, lastSig []byte
	for rows.Next() {
		var seq int64
		var p, sig []byte
		var d string
		if err := rows.Scan(&seq, &p, &d, &sig); err != nil {
			return ReplayCheckpoint{}, err
		}
		var ev ReplayCheckpointEvent
		if err := jsonUnmarshalStrictCheckpoint(p, &ev); err != nil {
			return ReplayCheckpoint{}, err
		}
		entry := ReplayCheckpoint{Event: ev, Payload: p, Digest: d, Signature: sig}
		if err := a.verifyCheckpoint(entry); err != nil {
			return ReplayCheckpoint{}, fmt.Errorf("verify replay checkpoint %d: %w", seq, err)
		}
		if seq != expected || ev.Sequence != seq || ev.Namespace != namespace || ev.PreviousDigest != previous {
			return ReplayCheckpoint{}, fmt.Errorf("replay checkpoint chain invalid at sequence %d", seq)
		}
		if seq == 0 && (ev.Action != "genesis" || ev.OperationID != "" || ev.OperationSHA256 != EmptyDigest) {
			return ReplayCheckpoint{}, errors.New("replay checkpoint genesis is malformed")
		}
		previous = d
		lastPayload = p
		lastSig = sig
		expected++
	}
	if err := rows.Err(); err != nil {
		return ReplayCheckpoint{}, err
	}
	if expected != headSeq+1 || previous != headCP.Digest || !bytes.Equal(lastPayload, headCP.Payload) || !bytes.Equal(lastSig, headCP.Signature) {
		return ReplayCheckpoint{}, errors.New("replay checkpoint head does not match verified chain")
	}
	return headCP, nil
}

func (a *ReplayCheckpointAuthority) loadSnapshot(ctx context.Context, namespace string) (ReplayCheckpoint, bool, error) {
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return ReplayCheckpoint{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	cp, err := a.readCheckpointChain(ctx, tx, namespace)
	if errors.Is(err, pgx.ErrNoRows) {
		return ReplayCheckpoint{}, false, nil
	}
	if err != nil {
		return ReplayCheckpoint{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ReplayCheckpoint{}, false, err
	}
	return cp, true, nil
}

// ReconcileNamespace verifies local database state against the independent
// witness. If the database is behind the witness (e.g., stale backup restore),
// it fails closed after refreshing a consistent snapshot. If the witness lags
// behind committed database checkpoints (crash/lost ack), it advances the
// witness sequentially along the verified chain without holding a DB tx open
// during network RPCs.
func (a *ReplayCheckpointAuthority) ReconcileNamespace(ctx context.Context, namespace string) (ReplayCheckpoint, bool, error) {
	if err := a.checkFresh(); err != nil {
		return ReplayCheckpoint{}, false, err
	}
	for attempt := 0; attempt < 4; attempt++ {
		dbHead, exists, err := a.loadSnapshot(ctx, namespace)
		if err != nil {
			return ReplayCheckpoint{}, false, err
		}
		witnessHead, err := a.witness.ReadHead(ctx, a.customerID, namespace)
		if err != nil {
			return ReplayCheckpoint{}, false, fmt.Errorf("read independent witness head: %w", err)
		}
		if witnessHead.WitnessID != a.witness.WitnessID() || witnessHead.AuthorityID != a.authorityID ||
			witnessHead.AuthorityKeyFingerprint != a.fingerprint || witnessHead.CustomerID != a.customerID ||
			witnessHead.Namespace != namespace {
			return ReplayCheckpoint{}, false, errors.New("witness head identity does not match replay checkpoint authority")
		}
		dbSeq := int64(-1)
		if exists {
			dbSeq = dbHead.Event.Sequence
		}
		if witnessHead.Sequence > dbSeq {
			// Refresh once in case a concurrent replica committed and advanced the witness.
			latest, latestExists, err := a.loadSnapshot(ctx, namespace)
			if err != nil {
				return ReplayCheckpoint{}, false, err
			}
			dbHead, exists = latest, latestExists
			dbSeq = -1
			if exists {
				dbSeq = dbHead.Event.Sequence
			}
			if witnessHead.Sequence > dbSeq {
				return ReplayCheckpoint{}, false, fmt.Errorf(
					"replay registry database rollback detected for namespace %s: witness sequence %d is ahead of database sequence %d",
					namespace, witnessHead.Sequence, dbSeq)
			}
		}
		if witnessHead.Sequence == dbSeq {
			if !exists {
				return ReplayCheckpoint{}, false, nil
			}
			if witnessHead.Digest != dbHead.Digest || witnessHead.OperationID != dbHead.Event.OperationID ||
				witnessHead.OperationSHA256 != dbHead.Event.OperationSHA256 {
				return ReplayCheckpoint{}, false, errors.New("witness and replay registry database disagree at the same checkpoint sequence")
			}
			return dbHead, true, nil
		}
		// Witness lags behind committed DB checkpoints: read lagging events in one
		// RepeatableRead snapshot, close the DB transaction, then advance witness.
		pending, snapshotHead, err := a.loadLaggingCheckpoints(ctx, namespace, witnessHead.Sequence, witnessHead.Digest)
		if err != nil {
			return ReplayCheckpoint{}, false, err
		}
		for _, cp := range pending {
			receipt, err := a.witness.Advance(ctx, cp)
			if err != nil {
				return ReplayCheckpoint{}, false, fmt.Errorf("advance witness to checkpoint %d: %w", cp.Event.Sequence, err)
			}
			if receipt.Sequence != cp.Event.Sequence || receipt.Digest != cp.Digest ||
				receipt.OperationID != cp.Event.OperationID || receipt.OperationSHA256 != cp.Event.OperationSHA256 {
				return ReplayCheckpoint{}, false, errors.New("witness advancement receipt mismatch")
			}
		}
		latest, latestExists, err := a.loadSnapshot(ctx, namespace)
		if err != nil {
			return ReplayCheckpoint{}, false, err
		}
		if latestExists && latest.Event.Sequence == snapshotHead.Event.Sequence && latest.Digest == snapshotHead.Digest {
			return latest, true, nil
		}
	}
	return ReplayCheckpoint{}, false, errors.New("replay checkpoint authority changed repeatedly during witness reconciliation")
}

func (a *ReplayCheckpointAuthority) loadLaggingCheckpoints(ctx context.Context, namespace string, afterSeq int64, afterDigest string) ([]ReplayCheckpoint, ReplayCheckpoint, error) {
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ReplayCheckpoint{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	head, err := a.readCheckpointChain(ctx, tx, namespace)
	if err != nil {
		return nil, ReplayCheckpoint{}, err
	}
	rows, err := tx.Query(ctx, `
		SELECT payload, payload_sha256, signature
		FROM replay_registry_checkpoints
		WHERE namespace = $1 AND sequence > $2
		ORDER BY sequence ASC
	`, namespace, afterSeq)
	if err != nil {
		return nil, ReplayCheckpoint{}, err
	}
	defer rows.Close()
	var list []ReplayCheckpoint
	prevDigest := afterDigest
	expectedSeq := afterSeq + 1
	for rows.Next() {
		var payload, sig []byte
		var digest string
		if err := rows.Scan(&payload, &digest, &sig); err != nil {
			return nil, ReplayCheckpoint{}, err
		}
		var ev ReplayCheckpointEvent
		if err := jsonUnmarshalStrictCheckpoint(payload, &ev); err != nil {
			return nil, ReplayCheckpoint{}, err
		}
		cp := ReplayCheckpoint{Event: ev, Payload: payload, Digest: digest, Signature: sig}
		if err := a.verifyCheckpoint(cp); err != nil {
			return nil, ReplayCheckpoint{}, err
		}
		if ev.Sequence != expectedSeq || ev.PreviousDigest != prevDigest || ev.Namespace != namespace {
			return nil, ReplayCheckpoint{}, fmt.Errorf("replay checkpoint chain cannot advance witness at sequence %d", expectedSeq)
		}
		list = append(list, cp)
		prevDigest = digest
		expectedSeq++
	}
	if err := rows.Err(); err != nil {
		return nil, ReplayCheckpoint{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, ReplayCheckpoint{}, err
	}
	if expectedSeq-1 != head.Event.Sequence || prevDigest != head.Digest {
		return nil, ReplayCheckpoint{}, errors.New("lagging checkpoint list does not reach verified head")
	}
	return list, head, nil
}

// ensureGenesisTx inserts the signed genesis checkpoint inside an active
// namespace-locked write transaction if none exists yet.
func (a *ReplayCheckpointAuthority) ensureGenesisTx(ctx context.Context, tx pgx.Tx, namespace string) (ReplayCheckpoint, error) {
	head, err := a.readCheckpointChain(ctx, tx, namespace)
	if err == nil {
		return head, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return ReplayCheckpoint{}, err
	}
	ev := ReplayCheckpointEvent{
		ProtocolVersion:          ReplayCheckpointProtocolVersion,
		AuthorityID:              a.authorityID,
		AuthorityKeyFingerprint:  a.fingerprint,
		CustomerID:               a.customerID,
		Namespace:                namespace,
		Sequence:                 0,
		PreviousDigest:           EmptyDigest,
		OperationID:              "",
		OperationSHA256:          EmptyDigest,
		Action:                   "genesis",
		RunID:                    "",
		RunNonce:                 EmptyDigest,
		RegistrySequence:         0,
		ManifestSHA256:           EmptyDigest,
		ReviewSHA256:             EmptyDigest,
		TrustConfigurationSHA256: EmptyDigest,
		CanonicalMatrixSHA256:    EmptyDigest,
		ReservationSHA256:        EmptyDigest,
		DecidedAt:                a.now().UTC().Format(time.RFC3339Nano),
	}
	cp, err := a.signEvent(ev)
	if err != nil {
		return ReplayCheckpoint{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO replay_registry_checkpoint_heads (namespace, sequence, payload, payload_sha256, signature)
		VALUES ($1, 0, $2, $3, $4)
	`, namespace, cp.Payload, cp.Digest, cp.Signature); err != nil {
		return ReplayCheckpoint{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO replay_registry_checkpoints (namespace, sequence, operation_id, operation_sha256, action, payload, payload_sha256, signature)
		VALUES ($1, 0, '', $2, 'genesis', $3, $4, $5)
	`, namespace, EmptyDigest, cp.Payload, cp.Digest, cp.Signature); err != nil {
		return ReplayCheckpoint{}, err
	}
	return cp, nil
}

// appendTransitionTx appends one signed transition checkpoint inside the active
// namespace-locked PostgreSQL transaction so local state and checkpoint chain
// commit atomically.
func (a *ReplayCheckpointAuthority) appendTransitionTx(ctx context.Context, tx pgx.Tx, prev ReplayCheckpoint,
	action, operationID, operationSHA, runID, runNonce string, registrySeq int64,
	manifestSHA, reviewSHA, trustSHA, matrixSHA, reservationSHA string) (ReplayCheckpoint, error) {
	if manifestSHA == "" {
		manifestSHA = EmptyDigest
	}
	if reviewSHA == "" {
		reviewSHA = EmptyDigest
	}
	if reservationSHA == "" {
		reservationSHA = EmptyDigest
	}
	ev := ReplayCheckpointEvent{
		ProtocolVersion:          ReplayCheckpointProtocolVersion,
		AuthorityID:              a.authorityID,
		AuthorityKeyFingerprint:  a.fingerprint,
		CustomerID:               a.customerID,
		Namespace:                prev.Event.Namespace,
		Sequence:                 prev.Event.Sequence + 1,
		PreviousDigest:           prev.Digest,
		OperationID:              operationID,
		OperationSHA256:          operationSHA,
		Action:                   action,
		RunID:                    runID,
		RunNonce:                 runNonce,
		RegistrySequence:         registrySeq,
		ManifestSHA256:           manifestSHA,
		ReviewSHA256:             reviewSHA,
		TrustConfigurationSHA256: trustSHA,
		CanonicalMatrixSHA256:    matrixSHA,
		ReservationSHA256:        reservationSHA,
		DecidedAt:                a.now().UTC().Format(time.RFC3339Nano),
	}
	cp, err := a.signEvent(ev)
	if err != nil {
		return ReplayCheckpoint{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO replay_registry_checkpoints (namespace, sequence, operation_id, operation_sha256, action, payload, payload_sha256, signature)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, ev.Namespace, ev.Sequence, ev.OperationID, ev.OperationSHA256, ev.Action, cp.Payload, cp.Digest, cp.Signature); err != nil {
		return ReplayCheckpoint{}, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE replay_registry_checkpoint_heads
		SET sequence = $2, payload = $3, payload_sha256 = $4, signature = $5, updated_at = NOW()
		WHERE namespace = $1
	`, ev.Namespace, ev.Sequence, cp.Payload, cp.Digest, cp.Signature); err != nil {
		return ReplayCheckpoint{}, err
	}
	return cp, nil
}

func jsonUnmarshalStrictCheckpoint(payload []byte, out *ReplayCheckpointEvent) error {
	val, err := truststate.ParseStrictJSON(payload)
	if err != nil {
		return err
	}
	canon, err := truststate.CanonicalJSON(val)
	if err != nil || !bytes.Equal(canon, payload) {
		return errors.New("replay checkpoint payload is not canonical JSON")
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return err
	}
	reencoded, err := truststate.CanonicalJSON(*out)
	if err != nil || !bytes.Equal(reencoded, payload) {
		return errors.New("replay checkpoint payload has missing or unknown fields")
	}
	return nil
}

func freshRequestID() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", raw[:]), nil
}
