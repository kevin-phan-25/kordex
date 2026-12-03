package replayregistry

import (
	"context"
	"crypto/subtle"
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

	"kordex.local/control-plane/internal/truststate"
)

const (
	maxRequestBytes = 256 * 1024
	requestTimeout  = 10 * time.Second
	maxRunLifetime  = 30 * 24 * time.Hour
)

var (
	identityRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{2,127}$`)
	runIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$`)
	sha256Re   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// SubjectAuthorization restricts an authenticated caller identity to specific
// namespaces and replay-registry actions.
type SubjectAuthorization struct {
	Namespaces       []string `json:"namespaces"`
	AllowConformance bool     `json:"allowConformance,omitempty"`
	Actions          []string `json:"actions"`
}

// ServerConfig controls HTTP authentication, namespace/operation authorization,
// mandatory rollback protection, and health checks. There is intentionally no
// unauthenticated TLS-only mode.
type ServerConfig struct {
	RegistryIdentity           string
	ProductionNamespace        string
	EnableConformanceNamespace bool
	BearerToken                string
	RequireClientCert          bool
	AllowedClientSubjects      []string
	SubjectAuthorizations      map[string]SubjectAuthorization
	Logger                     *slog.Logger
}

type compiledAuthz struct {
	namespaces       map[string]struct{}
	allowConformance bool
	actions          map[string]struct{}
}

// Server serves the portable HTTPS durable replay registry v1 API.
type Server struct {
	store                *Store
	cfg                  ServerConfig
	allowedSubjects      map[string]struct{}
	subjectAuthz         map[string]compiledAuthz
	logger               *slog.Logger
	mux                  *http.ServeMux
	metricsMu            sync.Mutex
	requestCounts        map[string]uint64
	requestDurationSumMs map[string]float64
	dbErrorCount         atomic.Uint64
	authRejectionCount   atomic.Uint64
	authzRejectionCount  atomic.Uint64
}

var validActions = map[string]struct{}{
	"reserve-run":       {},
	"accept-run":        {},
	"lookup-run":        {},
	"resolve-operation": {},
}

// NewServer validates configuration and returns an HTTP handler ready for TLS serving.
// Production serving fails closed unless client authentication, a production-namespace
// recovery floor, and an independent witness-backed checkpoint authority are configured.
func NewServer(store *Store, cfg ServerConfig) (*Server, error) {
	if store == nil {
		return nil, errors.New("replay registry store is required")
	}
	if !identityRe.MatchString(cfg.RegistryIdentity) {
		return nil, errors.New("registryIdentity is invalid")
	}
	if cfg.ProductionNamespace == "" {
		cfg.ProductionNamespace = "production"
	}
	if !identityRe.MatchString(cfg.ProductionNamespace) || strings.HasPrefix(cfg.ProductionNamespace, ConformancePrefix) {
		return nil, fmt.Errorf("invalid production namespace %q", cfg.ProductionNamespace)
	}
	if !store.HasCheckpointAuthority() {
		return nil, errors.New("independent witness-backed checkpoint authority is mandatory")
	}
	if err := store.RequireProductionNamespaceFloor(cfg.ProductionNamespace); err != nil {
		return nil, err
	}
	if len(cfg.SubjectAuthorizations) == 0 {
		return nil, errors.New("explicit subject namespace/action authorization policy is mandatory")
	}

	allowedSubj := make(map[string]struct{}, len(cfg.AllowedClientSubjects)+len(cfg.SubjectAuthorizations))
	for _, s := range cfg.AllowedClientSubjects {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			allowedSubj[trimmed] = struct{}{}
		}
	}
	compiled := make(map[string]compiledAuthz, len(cfg.SubjectAuthorizations))
	for subj, policy := range cfg.SubjectAuthorizations {
		trimmed := strings.TrimSpace(subj)
		if trimmed == "" {
			return nil, errors.New("authorization policy contains an empty subject")
		}
		if len(policy.Actions) == 0 {
			return nil, fmt.Errorf("authorization policy for %q must list at least one action", trimmed)
		}
		if len(policy.Namespaces) == 0 && !policy.AllowConformance {
			return nil, fmt.Errorf("authorization policy for %q must authorize at least one namespace", trimmed)
		}
		actSet := make(map[string]struct{}, len(policy.Actions))
		for _, a := range policy.Actions {
			if _, ok := validActions[a]; !ok {
				return nil, fmt.Errorf("authorization policy for %q contains unsupported action %q", trimmed, a)
			}
			actSet[a] = struct{}{}
		}
		nsSet := make(map[string]struct{}, len(policy.Namespaces))
		for _, ns := range policy.Namespaces {
			if !identityRe.MatchString(ns) {
				return nil, fmt.Errorf("authorization policy for %q contains invalid namespace %q", trimmed, ns)
			}
			nsSet[ns] = struct{}{}
		}
		compiled[trimmed] = compiledAuthz{
			namespaces:       nsSet,
			allowConformance: policy.AllowConformance,
			actions:          actSet,
		}
		if trimmed != "bearer-authenticated" {
			allowedSubj[trimmed] = struct{}{}
		}
	}

	if cfg.RequireClientCert && len(allowedSubj) == 0 {
		return nil, errors.New("mTLS client authentication requires at least one explicitly authorized client subject")
	}
	if cfg.BearerToken != "" && len(cfg.BearerToken) < 16 {
		return nil, errors.New("bearer token must be at least 16 characters")
	}
	if !cfg.RequireClientCert && len(cfg.BearerToken) < 16 {
		return nil, errors.New("authenticated client identity (verified mTLS with authorized subjects or >=16-char bearer token) is required")
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		store:                store,
		cfg:                  cfg,
		allowedSubjects:      allowedSubj,
		subjectAuthz:         compiled,
		logger:               logger,
		mux:                  http.NewServeMux(),
		requestCounts:        make(map[string]uint64),
		requestDurationSumMs: make(map[string]float64),
	}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/readyz", s.handleReadyz)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	s.mux.HandleFunc("/v1/replay-registry", s.handleProductionDispatch)
	s.mux.HandleFunc("/v1/conformance/", s.handleConformanceDispatch)
	s.mux.HandleFunc("/", s.handleRoot)
	return s, nil
}

// ServeHTTP dispatches HTTP requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// ProbeHandler exposes only /healthz, /readyz, and /metrics for internal cluster probes.
func (s *Server) ProbeHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/metrics", s.handleMetrics)
	return mux
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	s.handleProductionDispatch(w, r)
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
	if err := s.store.VerifyRecoveryFloors(ctx); err != nil {
		s.dbErrorCount.Add(1)
		writeJSONError(w, http.StatusServiceUnavailable, "recovery floor or independent witness verification failed")
		return
	}
	writeCanonicalJSON(w, http.StatusOK, map[string]any{
		"status":           "ready",
		"protocolVersion":  ProtocolVersion,
		"registryIdentity": s.cfg.RegistryIdentity,
		"keyFingerprint":   s.store.Fingerprint(),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var sb strings.Builder
	sb.WriteString("# HELP kordex_replay_registry_requests_total Total replay registry requests by action and outcome.\n")
	sb.WriteString("# TYPE kordex_replay_registry_requests_total counter\n")
	s.metricsMu.Lock()
	keys := make([]string, 0, len(s.requestCounts))
	for k := range s.requestCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		action, outcome, _ := strings.Cut(k, "|")
		sb.WriteString(fmt.Sprintf("kordex_replay_registry_requests_total{action=%q,outcome=%q} %d\n", action, outcome, s.requestCounts[k]))
	}
	sb.WriteString("# HELP kordex_replay_registry_request_duration_ms_sum Cumulative request duration in milliseconds.\n")
	sb.WriteString("# TYPE kordex_replay_registry_request_duration_ms_sum counter\n")
	for _, k := range keys {
		action, outcome, _ := strings.Cut(k, "|")
		sb.WriteString(fmt.Sprintf("kordex_replay_registry_request_duration_ms_sum{action=%q,outcome=%q} %.3f\n", action, outcome, s.requestDurationSumMs[k]))
	}
	s.metricsMu.Unlock()
	sb.WriteString("# HELP kordex_replay_registry_db_errors_total Total database, witness, or recovery-floor errors.\n")
	sb.WriteString("# TYPE kordex_replay_registry_db_errors_total counter\n")
	sb.WriteString(fmt.Sprintf("kordex_replay_registry_db_errors_total %d\n", s.dbErrorCount.Load()))
	sb.WriteString("# HELP kordex_replay_registry_auth_rejections_total Total authentication rejections.\n")
	sb.WriteString("# TYPE kordex_replay_registry_auth_rejections_total counter\n")
	sb.WriteString(fmt.Sprintf("kordex_replay_registry_auth_rejections_total %d\n", s.authRejectionCount.Load()))
	sb.WriteString("# HELP kordex_replay_registry_authz_rejections_total Total namespace or operation authorization rejections.\n")
	sb.WriteString("# TYPE kordex_replay_registry_authz_rejections_total counter\n")
	sb.WriteString(fmt.Sprintf("kordex_replay_registry_authz_rejections_total %d\n", s.authzRejectionCount.Load()))
	_, _ = io.WriteString(w, sb.String())
}

func (s *Server) authenticate(r *http.Request) (string, bool) {
	var matchedSubject string
	if s.cfg.RequireClientCert {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			s.authRejectionCount.Add(1)
			return "", false
		}
		cert := r.TLS.PeerCertificates[0]
		candidates := make([]string, 0, 2+len(cert.URIs))
		if dn := strings.TrimSpace(cert.Subject.String()); dn != "" {
			candidates = append(candidates, dn)
		}
		if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
			candidates = append(candidates, cn)
		}
		for _, u := range cert.URIs {
			if us := strings.TrimSpace(u.String()); us != "" {
				candidates = append(candidates, us)
			}
		}
		for _, c := range candidates {
			if _, ok := s.allowedSubjects[c]; ok {
				matchedSubject = c
				break
			}
		}
		if matchedSubject == "" {
			s.authRejectionCount.Add(1)
			return "", false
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
		if matchedSubject == "" {
			matchedSubject = "bearer-authenticated"
		}
	}
	if matchedSubject == "" {
		s.authRejectionCount.Add(1)
		return "", false
	}
	return matchedSubject, true
}

func (s *Server) authorize(subject, namespace, action string) bool {
	isConformance := strings.HasPrefix(namespace, ConformancePrefix)
	if isConformance && !s.cfg.EnableConformanceNamespace {
		return false
	}
	if !isConformance && namespace != s.cfg.ProductionNamespace {
		return false
	}
	policy, ok := s.subjectAuthz[subject]
	if !ok {
		return false
	}
	if _, ok := policy.actions[action]; !ok {
		return false
	}
	if _, ok := policy.namespaces[namespace]; ok {
		return true
	}
	if isConformance && policy.allowConformance {
		return true
	}
	return false
}

func (s *Server) handleProductionDispatch(w http.ResponseWriter, r *http.Request) {
	s.dispatchNamespace(w, r, s.cfg.ProductionNamespace)
}

func (s *Server) handleConformanceDispatch(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.EnableConformanceNamespace {
		writeJSONError(w, http.StatusForbidden, "conformance namespaces are disabled on this registry")
		return
	}
	ns := strings.TrimPrefix(r.URL.Path, "/v1/conformance/")
	if ns == "" || strings.Contains(ns, "/") || !strings.HasPrefix(ns, ConformancePrefix) || !identityRe.MatchString(ns) {
		writeJSONError(w, http.StatusForbidden, "conformance path must target an isolated kordex-conformance-* namespace")
		return
	}
	s.dispatchNamespace(w, r, ns)
}

func (s *Server) dispatchNamespace(w http.ResponseWriter, r *http.Request, namespace string) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	subject, ok := s.authenticate(r)
	if !ok {
		s.recordMetric("dispatch", "unauthorized", start)
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	obj, err := readStrictJSONObject(r.Body)
	if err != nil {
		s.recordMetric("dispatch", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "malformed JSON request")
		return
	}
	schemaVer, okVer := asInt64(obj["schemaVersion"])
	action, _ := obj["action"].(string)
	if !okVer || schemaVer != 1 {
		s.recordMetric("dispatch", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "unsupported schemaVersion")
		return
	}
	if _, valid := validActions[action]; !valid {
		s.recordMetric("dispatch", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "unsupported action")
		return
	}
	if !s.authorize(subject, namespace, action) {
		s.authzRejectionCount.Add(1)
		s.recordMetric(action, "forbidden", start)
		writeJSONError(w, http.StatusForbidden, "caller is not authorized for this namespace or operation")
		return
	}

	switch action {
	case "reserve-run":
		s.handleReserve(w, r, namespace, subject, obj, start)
	case "accept-run":
		s.handleAccept(w, r, namespace, subject, obj, start)
	case "lookup-run":
		s.handleLookup(w, r, namespace, subject, obj, start)
	case "resolve-operation":
		s.handleResolveOperation(w, r, namespace, subject, obj, start)
	}
}

func (s *Server) handleReserve(w http.ResponseWriter, r *http.Request, namespace, subject string, obj map[string]any, start time.Time) {
	expected := []string{
		"schemaVersion", "action", "runId", "runNonce",
		"canonicalMatrixSha256", "trustConfigurationSha256", "createdAt", "expiresAt",
	}
	if !hasExactKeys(obj, expected) {
		s.recordMetric("reserve-run", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "incomplete or unexpected fields in reserve-run request")
		return
	}
	runID, _ := obj["runId"].(string)
	runNonce, _ := obj["runNonce"].(string)
	matrixSHA, _ := obj["canonicalMatrixSha256"].(string)
	trustSHA, _ := obj["trustConfigurationSha256"].(string)
	createdRaw, _ := obj["createdAt"].(string)
	expiresRaw, _ := obj["expiresAt"].(string)
	createdAt, errC := time.Parse(time.RFC3339Nano, createdRaw)
	expiresAt, errE := time.Parse(time.RFC3339Nano, expiresRaw)
	if !runIDRe.MatchString(runID) || !sha256Re.MatchString(runNonce) ||
		!sha256Re.MatchString(matrixSHA) || !sha256Re.MatchString(trustSHA) ||
		errC != nil || errE != nil || !expiresAt.After(createdAt) || expiresAt.Sub(createdAt) > maxRunLifetime {
		s.recordMetric("reserve-run", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "invalid reserve-run parameters")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	receipt, err := s.store.ReserveRun(ctx, ReserveCommand{
		Namespace:                namespace,
		RunID:                    runID,
		RunNonce:                 runNonce,
		CanonicalMatrixSHA256:    matrixSHA,
		TrustConfigurationSHA256: trustSHA,
		CreatedAt:                createdAt.UTC(),
		ExpiresAt:                expiresAt.UTC(),
		ClientSubject:            subject,
	})
	if err != nil {
		s.dbErrorCount.Add(1)
		s.recordMetric("reserve-run", "unavailable", start)
		s.logger.Error("replay reserve-run failed", "namespace", namespace, "runId", runID, "error", err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "durable replay registry storage or witness unavailable")
		return
	}
	s.recordMetric("reserve-run", receipt.Status, start)
	s.logger.Info("replay reserve-run",
		"namespace", namespace, "runId", runID, "status", receipt.Status, "sequence", receipt.Sequence)
	writeCanonicalJSON(w, http.StatusOK, receipt)
}

func (s *Server) handleAccept(w http.ResponseWriter, r *http.Request, namespace, subject string, obj map[string]any, start time.Time) {
	expected := []string{
		"schemaVersion", "action", "challenge", "runId", "runNonce",
		"manifestSha256", "reviewSha256", "trustConfigurationSha256",
		"canonicalMatrixSha256", "reservationSha256",
	}
	if !hasExactKeys(obj, expected) {
		s.recordMetric("accept-run", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "incomplete or unexpected fields in accept-run request")
		return
	}
	challenge, _ := obj["challenge"].(string)
	runID, _ := obj["runId"].(string)
	runNonce, _ := obj["runNonce"].(string)
	manifestSHA, _ := obj["manifestSha256"].(string)
	reviewSHA, _ := obj["reviewSha256"].(string)
	trustSHA, _ := obj["trustConfigurationSha256"].(string)
	matrixSHA, _ := obj["canonicalMatrixSha256"].(string)
	reservationSHA, _ := obj["reservationSha256"].(string)
	if !sha256Re.MatchString(challenge) || !runIDRe.MatchString(runID) || !sha256Re.MatchString(runNonce) ||
		!sha256Re.MatchString(manifestSHA) || !sha256Re.MatchString(reviewSHA) ||
		!sha256Re.MatchString(trustSHA) || !sha256Re.MatchString(matrixSHA) || !sha256Re.MatchString(reservationSHA) {
		s.recordMetric("accept-run", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "invalid accept-run parameters")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	receipt, err := s.store.AcceptRun(ctx, AcceptCommand{
		Namespace:                namespace,
		Challenge:                challenge,
		RunID:                    runID,
		RunNonce:                 runNonce,
		ManifestSHA256:           manifestSHA,
		ReviewSHA256:             reviewSHA,
		TrustConfigurationSHA256: trustSHA,
		CanonicalMatrixSHA256:    matrixSHA,
		ReservationSHA256:        reservationSHA,
		ClientSubject:            subject,
	})
	if err != nil {
		s.dbErrorCount.Add(1)
		s.recordMetric("accept-run", "unavailable", start)
		s.logger.Error("replay accept-run failed", "namespace", namespace, "runId", runID, "error", err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "durable replay registry storage or witness unavailable")
		return
	}
	s.recordMetric("accept-run", receipt.Claim, start)
	s.logger.Info("replay accept-run",
		"namespace", namespace, "runId", runID, "claim", receipt.Claim, "sequence", receipt.Sequence)
	writeCanonicalJSON(w, http.StatusOK, receipt)
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request, namespace, subject string, obj map[string]any, start time.Time) {
	expected := []string{"schemaVersion", "action", "runId", "runNonce"}
	if !hasExactKeys(obj, expected) {
		s.recordMetric("lookup-run", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "incomplete or unexpected fields in lookup-run request")
		return
	}
	runID, _ := obj["runId"].(string)
	runNonce, _ := obj["runNonce"].(string)
	if !runIDRe.MatchString(runID) || !sha256Re.MatchString(runNonce) {
		s.recordMetric("lookup-run", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "invalid lookup-run parameters")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	receipt, err := s.store.LookupRun(ctx, namespace, runID, runNonce, subject)
	if err != nil {
		s.dbErrorCount.Add(1)
		s.recordMetric("lookup-run", "unavailable", start)
		s.logger.Error("replay lookup-run failed", "namespace", namespace, "runId", runID, "error", err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "durable replay registry storage or witness unavailable")
		return
	}
	s.recordMetric("lookup-run", receipt.State, start)
	writeCanonicalJSON(w, http.StatusOK, receipt)
}

func (s *Server) handleResolveOperation(w http.ResponseWriter, r *http.Request, namespace, subject string, obj map[string]any, start time.Time) {
	expected := []string{"schemaVersion", "action", "challenge", "runId", "runNonce"}
	if !hasExactKeys(obj, expected) {
		s.recordMetric("resolve-operation", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "incomplete or unexpected fields in resolve-operation request")
		return
	}
	challenge, _ := obj["challenge"].(string)
	runID, _ := obj["runId"].(string)
	runNonce, _ := obj["runNonce"].(string)
	if !sha256Re.MatchString(challenge) || !runIDRe.MatchString(runID) || !sha256Re.MatchString(runNonce) {
		s.recordMetric("resolve-operation", "bad-request", start)
		writeJSONError(w, http.StatusBadRequest, "invalid resolve-operation parameters")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	receipt, err := s.store.ResolveOperation(ctx, namespace, challenge, runID, runNonce, subject)
	if err != nil {
		s.dbErrorCount.Add(1)
		s.recordMetric("resolve-operation", "unavailable", start)
		s.logger.Error("replay resolve-operation failed", "namespace", namespace, "runId", runID, "error", err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "durable replay registry storage or witness unavailable")
		return
	}
	s.recordMetric("resolve-operation", receipt.State, start)
	writeCanonicalJSON(w, http.StatusOK, receipt)
}

func (s *Server) recordMetric(action, outcome string, start time.Time) {
	key := action + "|" + outcome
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
	val, err := truststate.ParseStrictJSON(raw)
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
	raw, err := truststate.CanonicalJSON(payload)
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
