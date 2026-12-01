package truststate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const recoverySignerProtocol = "kordex-recovery-signing-v1"
const maxRecoverySigningMessageBytes = 128 * 1024

type recoverySigningKind string

const (
	signRecoveryEvent      recoverySigningKind = "recovery-event"
	signWitnessReadRequest recoverySigningKind = "witness-read-request"
	signWitnessAdvance     recoverySigningKind = "witness-advance-request"
)

// RecoveryEventSigner exposes only the protocol-defined signing operations.
// It intentionally has no Sign([]byte) method, preventing callers from using
// the recovery key as a general-purpose signing oracle.
type RecoveryEventSigner interface {
	Fingerprint() string
	PublicKey() ed25519.PublicKey
	SignRecoveryEvent(context.Context, RecoveryEvent) ([]byte, error)
	SignWitnessReadRequest(context.Context, WitnessReadRequest) ([]byte, error)
	SignWitnessAdvanceRequest(context.Context, WitnessAdvanceRequest) ([]byte, error)
}

// Ed25519RecoveryEventSigner is intended for the isolated signer process and
// tests. Production trust-state service processes should use RecoverySignerClient.
type Ed25519RecoveryEventSigner struct {
	key         ed25519.PrivateKey
	publicKey   ed25519.PublicKey
	fingerprint string
}

func NewEd25519RecoveryEventSigner(key ed25519.PrivateKey) (*Ed25519RecoveryEventSigner, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("recovery signer requires an Ed25519 private key")
	}
	publicKey := append(ed25519.PublicKey(nil), key.Public().(ed25519.PublicKey)...)
	fingerprint, err := SPKIFingerprint(publicKey)
	if err != nil {
		return nil, err
	}
	return &Ed25519RecoveryEventSigner{key: append(ed25519.PrivateKey(nil), key...), publicKey: publicKey, fingerprint: fingerprint}, nil
}

func (s *Ed25519RecoveryEventSigner) Fingerprint() string { return s.fingerprint }
func (s *Ed25519RecoveryEventSigner) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.publicKey...)
}
func (s *Ed25519RecoveryEventSigner) SignRecoveryEvent(_ context.Context, event RecoveryEvent) ([]byte, error) {
	payload, err := CanonicalJSON(event)
	if err != nil {
		return nil, err
	}
	return s.sign(payload), nil
}
func (s *Ed25519RecoveryEventSigner) SignWitnessReadRequest(_ context.Context, request WitnessReadRequest) ([]byte, error) {
	request.Signature = ""
	payload, err := CanonicalJSON(request)
	if err != nil {
		return nil, err
	}
	return s.sign(payload), nil
}
func (s *Ed25519RecoveryEventSigner) SignWitnessAdvanceRequest(_ context.Context, request WitnessAdvanceRequest) ([]byte, error) {
	request.RequestSignature = ""
	payload, err := CanonicalJSON(request)
	if err != nil {
		return nil, err
	}
	return s.sign(payload), nil
}
func (s *Ed25519RecoveryEventSigner) sign(payload []byte) []byte {
	return ed25519.Sign(s.key, payload)
}

type recoverySigningRequest struct {
	ProtocolVersion string              `json:"protocolVersion"`
	Kind            recoverySigningKind `json:"kind"`
	RequestID       string              `json:"requestId"`
	AuthorityID     string              `json:"authorityId"`
	Payload         string              `json:"payload"`
}

type recoverySigningResponse struct {
	ProtocolVersion string              `json:"protocolVersion"`
	Kind            recoverySigningKind `json:"kind"`
	RequestID       string              `json:"requestId"`
	AuthorityID     string              `json:"authorityId"`
	CustomerID      string              `json:"customerId"`
	Namespace       string              `json:"namespace"`
	OperationID     string              `json:"operationId"`
	Sequence        int64               `json:"sequence"`
	KeyFingerprint  string              `json:"keyFingerprint"`
	PayloadSHA256   string              `json:"payloadSha256"`
	Signature       string              `json:"signature"`
	SignedAt        string              `json:"signedAt"`
}

// RecoverySignerClient calls an independently deployed signer using verified
// HTTPS and client-certificate authentication. The signing public key remains
// root-pinned by the recovery authority binding and every returned signature is
// checked locally against the exact canonical request bytes.
type RecoverySignerClient struct {
	endpoint    *url.URL
	client      *http.Client
	authorityID string
	publicKey   ed25519.PublicKey
	fingerprint string
	validUntil  time.Time
	now         func() time.Time
}

func NewRecoverySignerClient(endpoint, authorityID string, publicKey ed25519.PublicKey, expectedFingerprint string,
	validUntil time.Time, tlsConfig *tls.Config) (*RecoverySignerClient, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return nil, errors.New("recovery signer endpoint must be an absolute HTTPS URL without credentials, query, or fragment")
	}
	if !identityRe.MatchString(authorityID) || len(publicKey) != ed25519.PublicKeySize || !validUntil.After(time.Now().UTC()) {
		return nil, errors.New("recovery signer requires a root-authorized authority identity, key, and future expiry")
	}
	if tlsConfig == nil || tlsConfig.RootCAs == nil || len(tlsConfig.Certificates) == 0 || tlsConfig.InsecureSkipVerify {
		return nil, errors.New("recovery signer requires verified TLS roots and an authenticated client certificate")
	}
	if tlsConfig.MinVersion < tls.VersionTLS12 {
		tlsConfig = tlsConfig.Clone()
		tlsConfig.MinVersion = tls.VersionTLS12
	}
	fingerprint, err := SPKIFingerprint(publicKey)
	if err != nil || fingerprint != expectedFingerprint || !sha256Re.MatchString(expectedFingerprint) {
		return nil, errors.New("recovery signer public key does not match the root-authorized fingerprint")
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig.Clone(), Proxy: nil}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &RecoverySignerClient{endpoint: parsed, client: client, authorityID: authorityID,
		publicKey: append(ed25519.PublicKey(nil), publicKey...), fingerprint: fingerprint, validUntil: validUntil.UTC(), now: time.Now}, nil
}

func (c *RecoverySignerClient) Fingerprint() string { return c.fingerprint }
func (c *RecoverySignerClient) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), c.publicKey...)
}
func (c *RecoverySignerClient) SignRecoveryEvent(ctx context.Context, event RecoveryEvent) ([]byte, error) {
	payload, err := CanonicalJSON(event)
	if err != nil {
		return nil, err
	}
	return c.sign(ctx, signRecoveryEvent, event.CustomerID, event.Namespace, event.OperationID, event.Sequence, payload)
}
func (c *RecoverySignerClient) SignWitnessReadRequest(ctx context.Context, request WitnessReadRequest) ([]byte, error) {
	request.Signature = ""
	payload, err := CanonicalJSON(request)
	if err != nil {
		return nil, err
	}
	return c.sign(ctx, signWitnessReadRequest, request.CustomerID, request.Namespace, request.RequestID, -1, payload)
}
func (c *RecoverySignerClient) SignWitnessAdvanceRequest(ctx context.Context, request WitnessAdvanceRequest) ([]byte, error) {
	request.RequestSignature = ""
	payload, err := CanonicalJSON(request)
	if err != nil {
		return nil, err
	}
	checkpoint := request.Checkpoint
	return c.sign(ctx, signWitnessAdvance, checkpoint.CustomerID, checkpoint.Namespace, checkpoint.OperationID, checkpoint.Sequence, payload)
}

func (c *RecoverySignerClient) sign(ctx context.Context, kind recoverySigningKind, customerID, namespace, operationID string, sequence int64, payload []byte) ([]byte, error) {
	if !c.validUntil.After(c.now().UTC()) {
		return nil, errors.New("root-authorized recovery signer binding has expired")
	}
	requestID := recoverySigningRequestID(c.authorityID, kind, payload)
	request := recoverySigningRequest{ProtocolVersion: recoverySignerProtocol, Kind: kind, RequestID: requestID,
		AuthorityID: c.authorityID, Payload: base64.RawStdEncoding.EncodeToString(payload)}
	body, err := CanonicalJSON(request)
	if err != nil {
		return nil, err
	}
	endpoint := *c.endpoint
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/v1/recovery-signing/sign"
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(httpRequest)
	if err != nil {
		return nil, fmt.Errorf("recovery signer request failed: %w", err)
	}
	defer response.Body.Close()
	responseBytes, err := io.ReadAll(io.LimitReader(response.Body, maxRecoverySigningMessageBytes+1))
	if err != nil {
		return nil, err
	}
	if len(responseBytes) > maxRecoverySigningMessageBytes {
		return nil, errors.New("recovery signer response exceeds size limit")
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("recovery signer returned HTTP %d", response.StatusCode)
	}
	value, err := ParseStrictJSON(responseBytes)
	if err != nil {
		return nil, fmt.Errorf("parse strict recovery signer response: %w", err)
	}
	canonical, err := CanonicalJSON(value)
	if err != nil || !bytes.Equal(canonical, responseBytes) {
		return nil, errors.New("recovery signer response is not canonical JSON")
	}
	var signed recoverySigningResponse
	if err := json.Unmarshal(responseBytes, &signed); err != nil {
		return nil, err
	}
	reencoded, err := CanonicalJSON(signed)
	if err != nil || !bytes.Equal(reencoded, responseBytes) {
		return nil, errors.New("recovery signer response has missing or unknown fields")
	}
	if signed.ProtocolVersion != recoverySignerProtocol || signed.Kind != kind || signed.RequestID != requestID || signed.AuthorityID != c.authorityID ||
		signed.CustomerID != customerID || signed.Namespace != namespace || signed.OperationID != operationID || signed.Sequence != sequence ||
		signed.KeyFingerprint != c.fingerprint || signed.PayloadSHA256 != SHA256Hex(payload) {
		return nil, errors.New("recovery signer response does not bind the exact authorized request")
	}
	signedAt, err := time.Parse(time.RFC3339Nano, signed.SignedAt)
	if err != nil || signedAt.After(c.now().Add(30*time.Second)) || c.now().Sub(signedAt) > 2*time.Minute {
		return nil, errors.New("recovery signer response is stale or has an invalid timestamp")
	}
	signature, err := base64.RawStdEncoding.DecodeString(signed.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(c.publicKey, payload, signature) {
		return nil, errors.New("recovery signer returned an invalid signature")
	}
	return signature, nil
}

func recoverySigningRequestID(authorityID string, kind recoverySigningKind, payload []byte) string {
	return SHA256Hex([]byte(string(kind) + "\n" + authorityID + "\n" + SHA256Hex(payload)))
}

// RecoverySignerAudit is called before a signature is returned. Implementations
// must durably append and flush the record or return an error so signing fails closed.
type RecoverySignerAudit func(RecoverySignerAuditRecord) error

type RecoverySignerAuditRecord struct {
	ProtocolVersion      string              `json:"protocolVersion"`
	PreviousRecordSHA256 string              `json:"previousRecordSha256"`
	RequestID            string              `json:"requestId"`
	Kind                 recoverySigningKind `json:"kind"`
	AuthorityID          string              `json:"authorityId"`
	KeyFingerprint       string              `json:"keyFingerprint"`
	CustomerID           string              `json:"customerId"`
	Namespace            string              `json:"namespace"`
	OperationID          string              `json:"operationId"`
	Sequence             int64               `json:"sequence"`
	PayloadSHA256        string              `json:"payloadSha256"`
	ClientSubject        string              `json:"clientSubject"`
	SignedAt             string              `json:"signedAt"`
	RecordSignature      string              `json:"recordSignature"`
}

// OpenRecoverySignerAuditFile opens a private append-only audit file. The signer
// fails closed if the file is replaced, becomes writable by other users, or
// cannot be flushed. Deployments must use independently retained durable storage
// and define rotation outside the signer process.
func OpenRecoverySignerAuditFile(path string, signer *Ed25519RecoveryEventSigner) (RecoverySignerAudit, func() error, error) {
	if signer == nil {
		return nil, nil, errors.New("recovery signer audit requires its authorized Ed25519 verification key")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, nil, errors.New("recovery signer audit path must be absolute and normalized")
	}
	for directory := filepath.Dir(path); ; directory = filepath.Dir(directory) {
		info, err := os.Lstat(directory)
		writableWithoutStickyBit := info != nil && info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || writableWithoutStickyBit {
			return nil, nil, errors.New("recovery signer audit parent directories must exist, be non-symlinked, and not be group/world writable")
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			break
		}
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_APPEND|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, nil, fmt.Errorf("open recovery signer audit file: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		_ = file.Close()
		return nil, nil, errors.New("recovery signer audit file must be a private, singly linked regular file owned by the signer")
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("set recovery signer audit file mode: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("lock recovery signer audit file: %w", err)
	}
	info, err = file.Stat()
	if err != nil {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
		return nil, nil, err
	}
	if info.Size() > 0 {
		var finalByte [1]byte
		if _, err := file.ReadAt(finalByte[:], info.Size()-1); err != nil || finalByte[0] != '\n' {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, errors.New("recovery signer audit log ends with an incomplete record")
		}
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
		return nil, nil, err
	}
	operationDigests := make(map[string]string)
	headDigest := EmptyDigest
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 256*1024)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		if len(line) == 0 {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, errors.New("recovery signer audit log contains an empty record")
		}
		if _, err := ParseStrictJSON(line); err != nil {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, errors.New("recovery signer audit log contains malformed JSON")
		}
		var record RecoverySignerAuditRecord
		if err := json.Unmarshal(line, &record); err != nil {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, err
		}
		canonical, err := CanonicalJSON(record)
		if err == nil && len(canonical) > 0 {
			canonical = canonical[:len(canonical)-1]
		}
		if err != nil || !bytes.Equal(canonical, line) {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, errors.New("recovery signer audit log contains a noncanonical record")
		}
		if record.PreviousRecordSHA256 != headDigest {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, errors.New("recovery signer audit hash chain is discontinuous")
		}
		recordSignature, err := base64.RawStdEncoding.DecodeString(record.RecordSignature)
		unsignedRecord := record
		unsignedRecord.RecordSignature = ""
		unsignedBytes, unsignedErr := CanonicalJSON(unsignedRecord)
		if err != nil || unsignedErr != nil || len(recordSignature) != ed25519.SignatureSize ||
			!ed25519.Verify(signer.PublicKey(), unsignedBytes, recordSignature) {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, errors.New("recovery signer audit record signature is invalid")
		}
		if record.ProtocolVersion != recoverySignerProtocol || !identityRe.MatchString(record.AuthorityID) ||
			!sha256Re.MatchString(record.KeyFingerprint) || !sha256Re.MatchString(record.PayloadSHA256) ||
			!identityRe.MatchString(record.CustomerID) || !identityRe.MatchString(record.Namespace) || record.ClientSubject == "" ||
			len(record.RequestID) != 64 || !sha256Re.MatchString(record.RequestID) || record.Sequence < -1 ||
			(record.Kind != signRecoveryEvent && record.Kind != signWitnessReadRequest && record.Kind != signWitnessAdvance) ||
			record.RequestID != SHA256Hex([]byte(string(record.Kind)+"\n"+record.AuthorityID+"\n"+record.PayloadSHA256)) {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, errors.New("recovery signer audit log contains an incomplete record")
		}
		if _, err := time.Parse(time.RFC3339Nano, record.SignedAt); err != nil {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, nil, errors.New("recovery signer audit log contains an invalid timestamp")
		}
		headDigest = SHA256Hex(append(append([]byte(nil), line...), '\n'))
		if record.Kind == signRecoveryEvent && record.Sequence > 0 {
			key := record.CustomerID + "\x00" + record.Namespace + "\x00" + record.OperationID
			if prior, exists := operationDigests[key]; exists && prior != record.PayloadSHA256 {
				_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
				_ = file.Close()
				return nil, nil, errors.New("recovery signer audit log has conflicting payloads for one operation identity")
			}
			operationDigests[key] = record.PayloadSHA256
		}
	}
	if err := scanner.Err(); err != nil {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
		return nil, nil, fmt.Errorf("read recovery signer audit log: %w", err)
	}
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
		return nil, nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	initial := stat
	var mu sync.Mutex
	audit := func(record RecoverySignerAuditRecord) error {
		mu.Lock()
		defer mu.Unlock()
		current, err := file.Stat()
		if err != nil {
			return err
		}
		currentStat, ok := current.Sys().(*syscall.Stat_t)
		if !ok || currentStat.Dev != initial.Dev || currentStat.Ino != initial.Ino || currentStat.Nlink != 1 || current.Mode().Perm()&0077 != 0 {
			return errors.New("recovery signer audit file identity or permissions changed")
		}
		pathInfo, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("recovery signer audit path unavailable: %w", err)
		}
		pathStat, ok := pathInfo.Sys().(*syscall.Stat_t)
		if !ok || !pathInfo.Mode().IsRegular() || pathStat.Dev != initial.Dev || pathStat.Ino != initial.Ino {
			return errors.New("recovery signer audit path was replaced")
		}
		if record.Kind == signRecoveryEvent && record.Sequence > 0 {
			operationKey := record.CustomerID + "\x00" + record.Namespace + "\x00" + record.OperationID
			if prior, exists := operationDigests[operationKey]; exists && prior != record.PayloadSHA256 {
				return errors.New("recovery signer rejected conflicting payload for an existing operation identity")
			}
		}
		record.PreviousRecordSHA256 = headDigest
		record.RecordSignature = ""
		unsignedBytes, err := CanonicalJSON(record)
		if err != nil {
			return err
		}
		record.RecordSignature = base64.RawStdEncoding.EncodeToString(signer.sign(unsignedBytes))
		encoded, err := CanonicalJSON(record)
		if err != nil {
			return err
		}
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
			return err
		}
		defer func() { _ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN) }()
		if _, err := file.Write(encoded); err != nil {
			return err
		}
		if err := file.Sync(); err != nil {
			return err
		}
		headDigest = SHA256Hex(encoded)
		if record.Kind == signRecoveryEvent && record.Sequence > 0 {
			operationKey := record.CustomerID + "\x00" + record.Namespace + "\x00" + record.OperationID
			operationDigests[operationKey] = record.PayloadSHA256
		}
		return nil
	}
	return audit, file.Close, nil
}

// RecoverySignerServerConfig is constructed only after root verification of
// the authority binding. Private key custody belongs to the signer process.
type RecoverySignerServerConfig struct {
	AuthorityID              string
	CustomerID               string
	ClusterID                string
	TrustVersion             int64
	KeyFingerprint           string
	ValidUntil               time.Time
	WitnessID                string
	AllowedNamespaces        []string
	AllowedNamespacePrefixes []string
	AllowedSubjects          []string
	Signer                   *Ed25519RecoveryEventSigner
	Audit                    RecoverySignerAudit
	Now                      func() time.Time
}

type RecoverySignerHandler struct {
	cfg        RecoverySignerServerConfig
	namespaces map[string]struct{}
	prefixes   []string
	subjects   map[string]struct{}
}

func NewRecoverySignerHandler(cfg RecoverySignerServerConfig) (*RecoverySignerHandler, error) {
	if cfg.Signer == nil || !identityRe.MatchString(cfg.AuthorityID) || !identityRe.MatchString(cfg.CustomerID) ||
		!ValidPostgresSystemIdentifier(cfg.ClusterID) || cfg.TrustVersion < 1 || !sha256Re.MatchString(cfg.KeyFingerprint) ||
		cfg.Signer.Fingerprint() != cfg.KeyFingerprint || !cfg.ValidUntil.After(time.Now().UTC()) ||
		!identityRe.MatchString(cfg.WitnessID) || len(cfg.AllowedNamespaces) == 0 || len(cfg.AllowedSubjects) == 0 || cfg.Audit == nil {
		return nil, errors.New("recovery signer requires a root-pinned binding, namespace/client allowlists, signer, and durable audit sink")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	namespaces := make(map[string]struct{}, len(cfg.AllowedNamespaces))
	for _, namespace := range cfg.AllowedNamespaces {
		if !identityRe.MatchString(namespace) {
			return nil, errors.New("recovery signer namespace allowlist contains an invalid identity")
		}
		if _, duplicate := namespaces[namespace]; duplicate {
			return nil, errors.New("recovery signer namespace allowlist contains a duplicate")
		}
		namespaces[namespace] = struct{}{}
	}
	sort.Strings(cfg.AllowedNamespaces)
	for _, prefix := range cfg.AllowedNamespacePrefixes {
		if prefix != "kordex-conformance-" {
			return nil, errors.New("recovery signer permits only the explicitly scoped conformance namespace prefix")
		}
	}
	sort.Strings(cfg.AllowedNamespacePrefixes)
	subjects := make(map[string]struct{}, len(cfg.AllowedSubjects))
	for _, subject := range cfg.AllowedSubjects {
		if strings.TrimSpace(subject) == "" {
			return nil, errors.New("recovery signer client subject allowlist contains an empty identity")
		}
		if _, duplicate := subjects[subject]; duplicate {
			return nil, errors.New("recovery signer client subject allowlist contains a duplicate")
		}
		subjects[subject] = struct{}{}
	}
	return &RecoverySignerHandler{cfg: cfg, namespaces: namespaces, prefixes: append([]string(nil), cfg.AllowedNamespacePrefixes...), subjects: subjects}, nil
}

func (h *RecoverySignerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/recovery-signing/sign" {
		http.NotFound(w, r)
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "verified mTLS client identity required", http.StatusUnauthorized)
		return
	}
	subject := r.TLS.PeerCertificates[0].Subject.String()
	if _, ok := h.subjects[subject]; !ok {
		http.Error(w, "client identity is not authorized for recovery signing", http.StatusForbidden)
		return
	}
	if r.ContentLength > maxRecoverySigningMessageBytes {
		http.Error(w, "signing request exceeds size limit", http.StatusRequestEntityTooLarge)
		return
	}
	encoded, err := io.ReadAll(io.LimitReader(r.Body, maxRecoverySigningMessageBytes+1))
	if err != nil || len(encoded) > maxRecoverySigningMessageBytes {
		http.Error(w, "invalid signing request body", http.StatusBadRequest)
		return
	}
	value, err := ParseStrictJSON(encoded)
	if err != nil {
		http.Error(w, "invalid strict signing request JSON", http.StatusBadRequest)
		return
	}
	canonicalRequest, err := CanonicalJSON(value)
	if err != nil || !bytes.Equal(canonicalRequest, encoded) {
		http.Error(w, "signing request must be canonical JSON", http.StatusBadRequest)
		return
	}
	var request recoverySigningRequest
	if err := json.Unmarshal(encoded, &request); err != nil {
		http.Error(w, "invalid signing request fields", http.StatusBadRequest)
		return
	}
	reencoded, err := CanonicalJSON(request)
	if err != nil || !bytes.Equal(reencoded, encoded) || request.ProtocolVersion != recoverySignerProtocol || request.AuthorityID != h.cfg.AuthorityID {
		http.Error(w, "signing request protocol or authority mismatch", http.StatusForbidden)
		return
	}
	payload, err := base64.RawStdEncoding.DecodeString(request.Payload)
	if err != nil || len(payload) == 0 || len(payload) > maxRecoverySigningMessageBytes {
		http.Error(w, "signing payload encoding or size is invalid", http.StatusBadRequest)
		return
	}
	if request.RequestID != recoverySigningRequestID(request.AuthorityID, request.Kind, payload) {
		http.Error(w, "signing request id does not bind its canonical payload", http.StatusConflict)
		return
	}
	meta, err := h.validatePayload(request.Kind, payload)
	if err != nil {
		http.Error(w, "signing payload rejected", http.StatusForbidden)
		return
	}
	if !h.cfg.ValidUntil.After(h.cfg.Now().UTC()) {
		http.Error(w, "root-authorized recovery signing binding has expired", http.StatusForbidden)
		return
	}
	signature := h.cfg.Signer.sign(payload)
	now := h.cfg.Now().UTC()
	record := RecoverySignerAuditRecord{ProtocolVersion: recoverySignerProtocol, RequestID: request.RequestID, Kind: request.Kind,
		AuthorityID: h.cfg.AuthorityID, KeyFingerprint: h.cfg.KeyFingerprint, CustomerID: meta.customerID, Namespace: meta.namespace,
		OperationID: meta.operationID, Sequence: meta.sequence, PayloadSHA256: SHA256Hex(payload), ClientSubject: subject, SignedAt: now.Format(time.RFC3339Nano)}
	if err := h.cfg.Audit(record); err != nil {
		http.Error(w, "recovery signing audit persistence failed", http.StatusServiceUnavailable)
		return
	}
	response := recoverySigningResponse{ProtocolVersion: recoverySignerProtocol, Kind: request.Kind, RequestID: request.RequestID,
		AuthorityID: h.cfg.AuthorityID, CustomerID: meta.customerID, Namespace: meta.namespace, OperationID: meta.operationID,
		Sequence: meta.sequence, KeyFingerprint: h.cfg.KeyFingerprint, PayloadSHA256: SHA256Hex(payload),
		Signature: base64.RawStdEncoding.EncodeToString(signature), SignedAt: record.SignedAt}
	responseBytes, err := CanonicalJSON(response)
	if err != nil {
		http.Error(w, "unable to encode signing response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(responseBytes)
}

type recoverySigningMetadata struct {
	customerID, namespace, operationID string
	sequence                           int64
}

func (h *RecoverySignerHandler) validatePayload(kind recoverySigningKind, payload []byte) (recoverySigningMetadata, error) {
	switch kind {
	case signRecoveryEvent:
		var event RecoveryEvent
		if err := jsonUnmarshalStrictRecovery(payload, &event); err != nil {
			return recoverySigningMetadata{}, err
		}
		if err := h.validateEvent(event); err != nil {
			return recoverySigningMetadata{}, err
		}
		return recoverySigningMetadata{event.CustomerID, event.Namespace, event.OperationID, event.Sequence}, nil
	case signWitnessReadRequest:
		var request WitnessReadRequest
		if err := parseCanonicalSigningPayload(payload, &request); err != nil {
			return recoverySigningMetadata{}, err
		}
		if request.Signature != "" || request.ProtocolVersion != RecoveryWitnessProtocol || request.WitnessID != h.cfg.WitnessID ||
			request.AuthorityID != h.cfg.AuthorityID || request.AuthorityKeyFingerprint != h.cfg.KeyFingerprint ||
			request.CustomerID != h.cfg.CustomerID || !h.namespaceAllowed(request.Namespace) || !validWitnessChallenge(request.RequestID, request.IssuedAt, h.cfg.Now()) {
			return recoverySigningMetadata{}, errors.New("witness read request is outside the authorized signing scope")
		}
		return recoverySigningMetadata{request.CustomerID, request.Namespace, request.RequestID, -1}, nil
	case signWitnessAdvance:
		var request WitnessAdvanceRequest
		if err := parseCanonicalSigningPayload(payload, &request); err != nil {
			return recoverySigningMetadata{}, err
		}
		if request.RequestSignature != "" || request.Checkpoint.WitnessID != h.cfg.WitnessID ||
			request.Checkpoint.AuthorityID != h.cfg.AuthorityID || request.Checkpoint.AuthorityKeyFingerprint != h.cfg.KeyFingerprint ||
			request.Checkpoint.CustomerID != h.cfg.CustomerID || !h.namespaceAllowed(request.Checkpoint.Namespace) ||
			!validWitnessChallenge(request.Checkpoint.RequestID, request.Checkpoint.IssuedAt, h.cfg.Now()) {
			return recoverySigningMetadata{}, errors.New("witness advance request is outside the authorized signing scope")
		}
		checkpoint := request.Checkpoint
		checkpointSignature, err := base64.RawStdEncoding.DecodeString(request.CheckpointSignature)
		if err != nil || len(checkpointSignature) != ed25519.SignatureSize {
			return recoverySigningMetadata{}, errors.New("witness advance checkpoint signature is malformed")
		}
		checkpointPayload, err := base64.RawStdEncoding.DecodeString(request.Payload)
		if err != nil || SHA256Hex(checkpointPayload) != checkpoint.Digest || !ed25519.Verify(h.cfg.Signer.PublicKey(), checkpointPayload, checkpointSignature) {
			return recoverySigningMetadata{}, errors.New("witness advance checkpoint is not signed by this authority")
		}
		var event RecoveryEvent
		if err := jsonUnmarshalStrictRecovery(checkpointPayload, &event); err != nil {
			return recoverySigningMetadata{}, err
		}
		if err := h.validateEvent(event); err != nil || event.CustomerID != checkpoint.CustomerID || event.Namespace != checkpoint.Namespace ||
			event.Sequence != checkpoint.Sequence || event.PreviousDigest != checkpoint.PreviousDigest || event.OperationID != checkpoint.OperationID ||
			event.OperationSHA256 != checkpoint.OperationSHA256 {
			return recoverySigningMetadata{}, errors.New("witness advance checkpoint does not match authorized recovery event")
		}
		return recoverySigningMetadata{checkpoint.CustomerID, checkpoint.Namespace, checkpoint.OperationID, checkpoint.Sequence}, nil
	default:
		return recoverySigningMetadata{}, errors.New("unsupported recovery signing operation")
	}
}

func (h *RecoverySignerHandler) validateEvent(event RecoveryEvent) error {
	if event.ProtocolVersion != recoveryProtocolVersion || event.AuthorityID != h.cfg.AuthorityID || event.AuthorityClusterID != h.cfg.ClusterID ||
		event.AuthorityKeyFingerprint != h.cfg.KeyFingerprint || event.BindingTrustVersion != h.cfg.TrustVersion || event.CustomerID != h.cfg.CustomerID ||
		!h.namespaceAllowed(event.Namespace) || event.Sequence < 0 {
		return errors.New("recovery event authority or namespace binding mismatch")
	}
	decidedAt, err := time.Parse(time.RFC3339Nano, event.DecidedAt)
	if err != nil || decidedAt.After(h.cfg.Now().Add(30*time.Second)) || h.cfg.Now().Sub(decidedAt) > 2*time.Minute {
		return errors.New("recovery event signing request is stale")
	}
	if event.Sequence == 0 {
		if event.Outcome != "genesis" || event.OperationID != "" || event.OperationSHA256 != EmptyDigest || event.PreviousDigest != EmptyDigest ||
			event.TargetSequence != 0 || event.ResultSequence != 0 || event.TargetConfigurationSHA256 != EmptyDigest || event.ResultConfigurationSHA256 != EmptyDigest ||
			event.TargetRootFingerprint != EmptyDigest || event.ResultRootFingerprint != EmptyDigest || event.TargetRootSignatureSHA256 != EmptyDigest ||
			event.ResultRootSignatureSHA256 != EmptyDigest || event.OriginalRequestID != EmptyDigest {
			return errors.New("recovery genesis event is malformed")
		}
		return nil
	}
	if !identityRe.MatchString(event.OperationID) || !sha256Re.MatchString(event.OperationSHA256) || !sha256Re.MatchString(event.PreviousDigest) ||
		!sha256Re.MatchString(event.TargetConfigurationSHA256) || !sha256Re.MatchString(event.TargetRootFingerprint) ||
		!sha256Re.MatchString(event.TargetRootSignatureSHA256) || !sha256Re.MatchString(event.ResultConfigurationSHA256) ||
		!sha256Re.MatchString(event.ResultRootFingerprint) || !sha256Re.MatchString(event.ResultRootSignatureSHA256) ||
		!sha256Re.MatchString(event.OriginalRequestID) || event.TargetSequence < 1 || event.ResultSequence < 0 ||
		(event.Outcome != "committed" && event.Outcome != "rejected") {
		return errors.New("recovery transition event is incomplete or has an unsupported outcome")
	}
	return nil
}

func (h *RecoverySignerHandler) namespaceAllowed(namespace string) bool {
	_, ok := h.namespaces[namespace]
	if ok {
		return true
	}
	for _, prefix := range h.prefixes {
		if strings.HasPrefix(namespace, prefix) && len(namespace) > len(prefix) {
			return true
		}
	}
	return false
}

func parseCanonicalSigningPayload(payload []byte, out any) error {
	value, err := ParseStrictJSON(payload)
	if err != nil {
		return err
	}
	canonical, err := CanonicalJSON(value)
	if err != nil || !bytes.Equal(canonical, payload) {
		return errors.New("signing payload is not canonical JSON")
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return err
	}
	reencoded, err := CanonicalJSON(out)
	if err != nil || !bytes.Equal(reencoded, payload) {
		return errors.New("signing payload has unknown or missing fields")
	}
	return nil
}

func validWitnessChallenge(requestID, issuedAt string, now time.Time) bool {
	if len(requestID) != 64 || !sha256Re.MatchString(requestID) {
		return false
	}
	issued, err := time.Parse(time.RFC3339Nano, issuedAt)
	return err == nil && !issued.After(now.Add(30*time.Second)) && now.Sub(issued) <= 2*time.Minute
}
