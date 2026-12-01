package truststate

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxRequestBytes       = 1 << 20 // 1 MiB
	conformancePrefix     = "kordex-conformance-"
	minReadRequestTimeout = 10 * time.Second
)

var (
	identityRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{2,127}$`)
	sha256Re    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	signatureRe = regexp.MustCompile(`^[a-f0-9]{128}$`)
)

// ServerConfig controls trust-state v2 policy, root keys, authentication, and namespace isolation.
type ServerConfig struct {
	CustomerID            string
	BackendIdentity       string
	AllowedNamespaces     []string
	ProductionRootPubKey  ed25519.PublicKey
	ConformanceRootPubKey ed25519.PublicKey // optional; enables isolated kordex-conformance-* namespaces
	BearerToken           string            // optional if mTLS client cert verification is required
	RequireClientCert     bool
	AllowedClientSubjects []string
	RecoveryFloors        []RecoveryFloor
	Logger                *slog.Logger
}

// Server serves the portable HTTPS trust-state v2 API.
type Server struct {
	store                *Store
	cfg                  ServerConfig
	allowedNamespaces    map[string]struct{}
	allowedSubjects      map[string]struct{}
	productionRootFP     string
	conformanceRootFP    string
	logger               *slog.Logger
	mux                  *http.ServeMux
	metricsMu            sync.Mutex
	requestCounts        map[string]uint64
	requestDurationSumMs map[string]float64
	dbErrorCount         atomic.Uint64
	authRejectionCount   atomic.Uint64
	sigRejectionCount    atomic.Uint64
}

// NewServer validates configuration and returns an HTTP handler ready for TLS serving.
func NewServer(store *Store, cfg ServerConfig) (*Server, error) {
	if store == nil {
		return nil, errors.New("trust-state store is required")
	}
	if store.recovery == nil {
		return nil, errors.New("independent recovery authority is mandatory for production and qualification serving")
	}
	if !identityRe.MatchString(cfg.CustomerID) || !identityRe.MatchString(cfg.BackendIdentity) {
		return nil, errors.New("customerId and backendIdentity must be valid identifiers")
	}
	if !cfg.RequireClientCert && len(cfg.BearerToken) < 16 {
		return nil, errors.New("at least one authentication mechanism (mTLS client cert or >=16-char bearer token) is required")
	}
	var prodFP, confFP string
	var err error
	if len(cfg.ProductionRootPubKey) > 0 {
		prodFP, err = SPKIFingerprint(cfg.ProductionRootPubKey)
		if err != nil {
			return nil, fmt.Errorf("invalid production root public key: %w", err)
		}
		if prodFP == store.AttestationFingerprint() {
			return nil, errors.New("production root key must be distinct from backend attestor key")
		}
	}
	if len(cfg.ConformanceRootPubKey) > 0 {
		confFP, err = SPKIFingerprint(cfg.ConformanceRootPubKey)
		if err != nil {
			return nil, fmt.Errorf("invalid conformance root public key: %w", err)
		}
		if confFP == store.AttestationFingerprint() || (prodFP != "" && confFP == prodFP) {
			return nil, errors.New("conformance root key must be distinct from production root and backend attestor keys")
		}
	}
	if store.recovery != nil && (store.recovery.fingerprint == prodFP || (confFP != "" && store.recovery.fingerprint == confFP)) {
		return nil, errors.New("recovery authority key must be distinct from production and conformance root keys")
	}
	if prodFP == "" && confFP == "" {
		return nil, errors.New("at least one root public key (production or isolated conformance) is required")
	}
	allowedNS := make(map[string]struct{}, len(cfg.AllowedNamespaces))
	for _, ns := range cfg.AllowedNamespaces {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		if !identityRe.MatchString(ns) || strings.HasPrefix(ns, conformancePrefix) {
			return nil, fmt.Errorf("invalid production namespace %q", ns)
		}
		allowedNS[ns] = struct{}{}
	}
	if len(allowedNS) > 0 && prodFP == "" {
		return nil, errors.New("production namespaces require a production root public key")
	}
	allowedSubj := make(map[string]struct{}, len(cfg.AllowedClientSubjects))
	for _, subj := range cfg.AllowedClientSubjects {
		subj = strings.TrimSpace(subj)
		if subj != "" {
			allowedSubj[subj] = struct{}{}
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		store:                store,
		cfg:                  cfg,
		allowedNamespaces:    allowedNS,
		allowedSubjects:      allowedSubj,
		productionRootFP:     prodFP,
		conformanceRootFP:    confFP,
		logger:               logger,
		mux:                  http.NewServeMux(),
		requestCounts:        make(map[string]uint64),
		requestDurationSumMs: make(map[string]float64),
	}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/readyz", s.handleReadyz)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	s.mux.HandleFunc("/v2/trust-state/read", s.handleRead)
	s.mux.HandleFunc("/v2/trust-state/cas", s.handleCAS)
	s.mux.HandleFunc("/v1/trust-state/operation-result", s.handleResolveOperation)
	return s, nil
}

// handleResolveOperation returns a fresh signed challenge receipt for a durable
// CAS outcome. This additive endpoint uses an explicit protocol version and
// never treats an unknown operation as success.
func (s *Server) handleResolveOperation(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	subject, ok := s.authenticate(r)
	if !ok {
		s.recordMetric("resolve-operation", "unauthorized", start)
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	obj, err := readStrictJSONObject(r.Body)
	if err != nil {
		s.recordMetric("resolve-operation", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "malformed JSON request")
		return
	}
	fields := []string{"schemaVersion", "protocolVersion", "action", "customerId", "backendIdentity", "namespace", "operationId", "operationSha256", "requestId"}
	if !hasExactKeys(obj, fields) {
		s.recordMetric("resolve-operation", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "incomplete or unexpected fields in operation-result request")
		return
	}
	schemaVer, okVer := asInt64(obj["schemaVersion"])
	protocol, _ := obj["protocolVersion"].(string)
	action, _ := obj["action"].(string)
	customerID, _ := obj["customerId"].(string)
	backendID, _ := obj["backendIdentity"].(string)
	namespace, _ := obj["namespace"].(string)
	operationID, _ := obj["operationId"].(string)
	operationSHA, _ := obj["operationSha256"].(string)
	requestID, _ := obj["requestId"].(string)
	if !okVer || schemaVer != 1 || protocol != OperationProtocolVersion || action != "resolve-operation" ||
		customerID != s.cfg.CustomerID || backendID != s.cfg.BackendIdentity ||
		!identityRe.MatchString(namespace) || !identityRe.MatchString(operationID) ||
		!sha256Re.MatchString(operationSHA) || !sha256Re.MatchString(requestID) {
		s.recordMetric("resolve-operation", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "invalid operation-result request parameters")
		return
	}
	if _, _, allowed := s.rootForNamespace(namespace); !allowed {
		s.recordMetric("resolve-operation", "forbidden", start)
		writeJSONError(w, http.StatusForbidden, "namespace is not authorized on this backend")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), minReadRequestTimeout)
	defer cancel()
	receipt, err := s.store.ResolveOperation(ctx, customerID, namespace, operationID, operationSHA, requestID, subject)
	if errors.Is(err, ErrOperationUnknown) {
		s.recordMetric("resolve-operation", "unknown", start)
		writeJSONError(w, http.StatusNotFound, "operation outcome is not present in durable history")
		return
	}
	if errors.Is(err, ErrOperationMismatch) {
		s.recordMetric("resolve-operation", "conflict", start)
		writeJSONError(w, http.StatusConflict, "operation identity is bound to a different payload")
		return
	}
	if errors.Is(err, ErrRequestReplay) {
		s.recordMetric("resolve-operation", "replayed-challenge", start)
		writeJSONError(w, http.StatusConflict, "operation-result request challenge was already used")
		return
	}
	if err != nil {
		s.dbErrorCount.Add(1)
		s.recordMetric("resolve-operation", "unavailable", start)
		s.logger.Error("trust-state operation resolution failed", "namespace", namespace, "requestId", requestID, "error", err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "durable trust-state storage unavailable")
		return
	}
	s.recordMetric("resolve-operation", receipt.Outcome, start)
	s.logger.Info("trust-state operation resolved", "customerId", customerID, "namespace", namespace,
		"operationId", operationID, "outcome", receipt.Outcome, "requestId", requestID, "auditId", receipt.AuditID)
	writeCanonicalJSON(w, http.StatusOK, receipt)
}

// ServeHTTP dispatches HTTP requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// ProbeHandler returns an http.Handler exposing only /healthz, /readyz, and /metrics
// for internal health probes and telemetry scraping separate from the mTLS API port.
func (s *Server) ProbeHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/metrics", s.handleMetrics)
	return mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeCanonicalJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.dbErrorCount.Add(1)
		writeJSONError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if err := s.store.VerifyRecoveryAuthority(ctx, s.cfg.AllowedNamespaces, s.cfg.CustomerID); err != nil {
		s.dbErrorCount.Add(1)
		writeJSONError(w, http.StatusServiceUnavailable, "recovery authority verification failed")
		return
	}
	if len(s.cfg.RecoveryFloors) > 0 {
		if err := s.store.VerifyRecoveryFloors(ctx, s.cfg.RecoveryFloors); err != nil {
			s.dbErrorCount.Add(1)
			writeJSONError(w, http.StatusServiceUnavailable, "additional recovery floor verification failed")
			return
		}
	}
	writeCanonicalJSON(w, http.StatusOK, map[string]any{
		"status":                 "ready",
		"protocolVersion":        ProtocolVersion,
		"backendIdentity":        s.cfg.BackendIdentity,
		"attestationFingerprint": s.store.AttestationFingerprint(),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var sb strings.Builder
	sb.WriteString("# HELP kordex_trust_state_requests_total Total trust-state requests by action and status.\n")
	sb.WriteString("# TYPE kordex_trust_state_requests_total counter\n")
	s.metricsMu.Lock()
	keys := make([]string, 0, len(s.requestCounts))
	for k := range s.requestCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		action, status, _ := strings.Cut(k, "|")
		sb.WriteString(fmt.Sprintf("kordex_trust_state_requests_total{action=%q,status=%q} %d\n", action, status, s.requestCounts[k]))
	}
	sb.WriteString("# HELP kordex_trust_state_request_duration_ms_sum Cumulative request duration in milliseconds.\n")
	sb.WriteString("# TYPE kordex_trust_state_request_duration_ms_sum counter\n")
	for _, k := range keys {
		action, status, _ := strings.Cut(k, "|")
		sb.WriteString(fmt.Sprintf("kordex_trust_state_request_duration_ms_sum{action=%q,status=%q} %.3f\n", action, status, s.requestDurationSumMs[k]))
	}
	s.metricsMu.Unlock()
	sb.WriteString("# HELP kordex_trust_state_db_errors_total Total database errors.\n")
	sb.WriteString("# TYPE kordex_trust_state_db_errors_total counter\n")
	sb.WriteString(fmt.Sprintf("kordex_trust_state_db_errors_total %d\n", s.dbErrorCount.Load()))
	sb.WriteString("# HELP kordex_trust_state_auth_rejections_total Total authentication rejections.\n")
	sb.WriteString("# TYPE kordex_trust_state_auth_rejections_total counter\n")
	sb.WriteString(fmt.Sprintf("kordex_trust_state_auth_rejections_total %d\n", s.authRejectionCount.Load()))
	sb.WriteString("# HELP kordex_trust_state_signature_rejections_total Total root signature verification rejections.\n")
	sb.WriteString("# TYPE kordex_trust_state_signature_rejections_total counter\n")
	sb.WriteString(fmt.Sprintf("kordex_trust_state_signature_rejections_total %d\n", s.sigRejectionCount.Load()))
	_, _ = io.WriteString(w, sb.String())
}

func (s *Server) authenticate(r *http.Request) (string, bool) {
	var subject string
	if s.cfg.RequireClientCert {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			s.authRejectionCount.Add(1)
			return "", false
		}
		cert := r.TLS.PeerCertificates[0]
		subject = cert.Subject.CommonName
		if len(cert.URIs) > 0 {
			subject = cert.URIs[0].String()
		}
		if len(s.allowedSubjects) > 0 {
			if _, ok := s.allowedSubjects[subject]; !ok {
				s.authRejectionCount.Add(1)
				return "", false
			}
		}
	}
	if s.cfg.BearerToken != "" {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			s.authRejectionCount.Add(1)
			return "", false
		}
		provided := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.cfg.BearerToken)) != 1 {
			s.authRejectionCount.Add(1)
			return "", false
		}
		if subject == "" {
			subject = "bearer-authenticated"
		}
	}
	return subject, true
}

func (s *Server) rootForNamespace(namespace string) (ed25519.PublicKey, string, bool) {
	if strings.HasPrefix(namespace, conformancePrefix) {
		if len(s.cfg.ConformanceRootPubKey) == 0 || !identityRe.MatchString(namespace) {
			return nil, "", false
		}
		return s.cfg.ConformanceRootPubKey, s.conformanceRootFP, true
	}
	if _, ok := s.allowedNamespaces[namespace]; ok && len(s.cfg.ProductionRootPubKey) > 0 {
		return s.cfg.ProductionRootPubKey, s.productionRootFP, true
	}
	return nil, "", false
}

func (s *Server) handleRead(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	subject, ok := s.authenticate(r)
	if !ok {
		s.recordMetric("read-state", "unauthorized", start)
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	obj, err := readStrictJSONObject(r.Body)
	if err != nil {
		s.recordMetric("read-state", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "malformed JSON request")
		return
	}
	expectedFields := []string{"schemaVersion", "protocolVersion", "action", "customerId", "backendIdentity", "namespace", "transitionId", "requestId"}
	if !hasExactKeys(obj, expectedFields) {
		s.recordMetric("read-state", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "incomplete or unexpected fields in read-state request")
		return
	}
	schemaVer, okVer := asInt64(obj["schemaVersion"])
	protocol, _ := obj["protocolVersion"].(string)
	action, _ := obj["action"].(string)
	customerID, _ := obj["customerId"].(string)
	backendID, _ := obj["backendIdentity"].(string)
	namespace, _ := obj["namespace"].(string)
	transitionID, _ := obj["transitionId"].(string)
	requestID, _ := obj["requestId"].(string)
	if !okVer || schemaVer != 1 || protocol != ProtocolVersion || action != "read-state" ||
		customerID != s.cfg.CustomerID || backendID != s.cfg.BackendIdentity ||
		!identityRe.MatchString(namespace) || !identityRe.MatchString(transitionID) || !sha256Re.MatchString(requestID) {
		s.recordMetric("read-state", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "invalid read-state request parameters")
		return
	}
	if _, _, allowed := s.rootForNamespace(namespace); !allowed {
		s.recordMetric("read-state", "forbidden", start)
		writeJSONError(w, http.StatusForbidden, "namespace is not authorized on this backend")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), minReadRequestTimeout)
	defer cancel()
	receipt, err := s.store.ReadState(ctx, customerID, namespace, transitionID, requestID, subject)
	if err != nil {
		s.dbErrorCount.Add(1)
		s.recordMetric("read-state", "unavailable", start)
		s.logger.Error("trust-state read failed", "namespace", namespace, "requestId", requestID, "error", err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "durable trust-state storage unavailable")
		return
	}
	s.recordMetric("read-state", receipt.Status, start)
	s.logger.Info("trust-state read",
		"customerId", customerID, "namespace", namespace, "sequence", receipt.Sequence,
		"requestId", requestID, "auditId", receipt.AuditID)
	writeCanonicalJSON(w, http.StatusOK, receipt)
}

func (s *Server) handleCAS(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	subject, ok := s.authenticate(r)
	if !ok {
		s.recordMetric("compare-and-swap", "unauthorized", start)
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	obj, err := readStrictJSONObject(r.Body)
	if err != nil {
		s.recordMetric("compare-and-swap", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "malformed JSON request")
		return
	}
	expectedFields := []string{
		"schemaVersion", "protocolVersion", "action", "customerId", "backendIdentity",
		"namespace", "transitionId", "requestId", "expectedSequence", "expectedConfigurationSha256",
		"newSequence", "newConfigurationSha256", "configuration", "rootFingerprint",
		"rootSignatureSha256", "rootSignature",
	}
	if !hasExactKeys(obj, expectedFields) {
		s.recordMetric("compare-and-swap", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "incomplete or unexpected fields in compare-and-swap request")
		return
	}
	schemaVer, okVer := asInt64(obj["schemaVersion"])
	protocol, _ := obj["protocolVersion"].(string)
	action, _ := obj["action"].(string)
	customerID, _ := obj["customerId"].(string)
	backendID, _ := obj["backendIdentity"].(string)
	namespace, _ := obj["namespace"].(string)
	transitionID, _ := obj["transitionId"].(string)
	requestID, _ := obj["requestId"].(string)
	expectedSeq, okExpSeq := asInt64(obj["expectedSequence"])
	expectedDigest, _ := obj["expectedConfigurationSha256"].(string)
	newSeq, okNewSeq := asInt64(obj["newSequence"])
	newDigest, _ := obj["newConfigurationSha256"].(string)
	rootFP, _ := obj["rootFingerprint"].(string)
	rootSigSHA, _ := obj["rootSignatureSha256"].(string)
	rootSigHex, _ := obj["rootSignature"].(string)
	configObj, okCfg := obj["configuration"].(map[string]any)

	if !okVer || schemaVer != 1 || protocol != ProtocolVersion || action != "compare-and-swap" ||
		customerID != s.cfg.CustomerID || backendID != s.cfg.BackendIdentity ||
		!identityRe.MatchString(namespace) || !identityRe.MatchString(transitionID) ||
		!sha256Re.MatchString(requestID) || !okExpSeq || expectedSeq < 0 ||
		!sha256Re.MatchString(expectedDigest) || !okNewSeq || newSeq < 1 ||
		!sha256Re.MatchString(newDigest) || newDigest == EmptyDigest ||
		!sha256Re.MatchString(rootFP) || !sha256Re.MatchString(rootSigSHA) ||
		!signatureRe.MatchString(rootSigHex) || !okCfg {
		s.recordMetric("compare-and-swap", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "invalid compare-and-swap request parameters")
		return
	}

	pinnedRootPub, pinnedRootFP, allowed := s.rootForNamespace(namespace)
	if !allowed {
		s.recordMetric("compare-and-swap", "forbidden", start)
		writeJSONError(w, http.StatusForbidden, "namespace is not authorized on this backend")
		return
	}

	// Verify canonical configuration digest and internal customer/backend/namespace/sequence bindings.
	canonicalCfg, err := CanonicalJSON(configObj)
	if err != nil {
		s.recordMetric("compare-and-swap", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "configuration is not canonicalizable")
		return
	}
	if SHA256Hex(canonicalCfg) != newDigest {
		s.sigRejectionCount.Add(1)
		s.recordMetric("compare-and-swap", "digest-mismatch", start)
		writeJSONError(w, http.StatusForbidden, "configuration digest mismatch")
		return
	}
	cfgCustomer, _ := configObj["customerId"].(string)
	cfgSeq, okCfgSeq := asInt64(configObj["sequence"])
	cfgTS, _ := configObj["trustState"].(map[string]any)
	cfgBackend, _ := cfgTS["backendIdentity"].(string)
	cfgNS, _ := cfgTS["namespace"].(string)
	if cfgCustomer != customerID || !okCfgSeq || cfgSeq != newSeq || cfgBackend != backendID || cfgNS != namespace {
		s.sigRejectionCount.Add(1)
		s.recordMetric("compare-and-swap", "forbidden", start)
		writeJSONError(w, http.StatusForbidden, "signed configuration identity or sequence mismatch")
		return
	}

	// Verify root key pinning and Ed25519 root signature BEFORE touching durable storage.
	rootSigBytes, err := hex.DecodeString(rootSigHex)
	if err != nil || len(rootSigBytes) != ed25519.SignatureSize || SHA256Hex(rootSigBytes) != rootSigSHA {
		s.sigRejectionCount.Add(1)
		s.recordMetric("compare-and-swap", "forbidden", start)
		writeJSONError(w, http.StatusForbidden, "root signature digest mismatch")
		return
	}
	if rootFP != pinnedRootFP || !ed25519.Verify(pinnedRootPub, canonicalCfg, rootSigBytes) {
		s.sigRejectionCount.Add(1)
		s.recordMetric("compare-and-swap", "forbidden", start)
		writeJSONError(w, http.StatusForbidden, "root signature verification failed")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), minReadRequestTimeout)
	defer cancel()
	receipt, err := s.store.CompareAndSwap(ctx, CASCommand{
		CustomerID:                  customerID,
		Namespace:                   namespace,
		TransitionID:                transitionID,
		RequestID:                   requestID,
		ExpectedSequence:            expectedSeq,
		ExpectedConfigurationSHA256: expectedDigest,
		NewSequence:                 newSeq,
		NewConfigurationSHA256:      newDigest,
		CanonicalConfigJSON:         string(canonicalCfg),
		RootFingerprint:             rootFP,
		RootSignatureSHA256:         rootSigSHA,
		RootSignatureHex:            rootSigHex,
		ClientSubject:               subject,
	})
	if err != nil {
		if errors.Is(err, ErrOperationMismatch) {
			s.recordMetric("compare-and-swap", "operation-conflict", start)
			writeJSONError(w, http.StatusConflict, "stable operation identity is bound to a different payload")
			return
		}
		s.dbErrorCount.Add(1)
		s.recordMetric("compare-and-swap", "unavailable", start)
		s.logger.Error("trust-state CAS failed", "namespace", namespace, "requestId", requestID, "error", err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "durable trust-state storage unavailable")
		return
	}
	s.recordMetric("compare-and-swap", receipt.Status, start)
	s.logger.Info("trust-state cas",
		"customerId", customerID, "namespace", namespace, "status", receipt.Status,
		"sequence", receipt.Sequence, "requestId", requestID, "auditId", receipt.AuditID)
	writeCanonicalJSON(w, http.StatusOK, receipt)
}

func (s *Server) recordMetric(action, status string, start time.Time) {
	key := action + "|" + status
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	s.metricsMu.Lock()
	s.requestCounts[key]++
	s.requestDurationSumMs[key] += elapsedMs
	s.metricsMu.Unlock()
}

func readStrictJSONObject(body io.Reader) (map[string]any, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxRequestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > maxRequestBytes {
		return nil, errors.New("request body empty or exceeds limit")
	}
	val, err := ParseStrictJSON(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("JSON body must be an object")
	}
	return obj, nil
}

func hasExactKeys(obj map[string]any, keys []string) bool {
	if len(obj) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := obj[k]; !ok {
			return false
		}
	}
	return true
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := n.String()
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		val, err := strconv.ParseInt(s, 10, 64)
		return val, err == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	default:
		return 0, false
	}
}

func writeCanonicalJSON(w http.ResponseWriter, code int, payload any) {
	raw, err := CanonicalJSON(payload)
	if err != nil {
		http.Error(w, `{"error":"internal serialization error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(raw)
}

func writeJSONError(w http.ResponseWriter, code int, message string) {
	writeCanonicalJSON(w, code, map[string]any{"error": message})
}
