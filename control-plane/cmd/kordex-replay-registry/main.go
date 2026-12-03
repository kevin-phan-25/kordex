package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kordex.local/control-plane/internal/replayregistry"
	"kordex.local/control-plane/internal/truststate"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "kordex-replay-registry error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listenAddr              = flag.String("listen", ":8443", "HTTPS listen address")
		probeListenAddr         = flag.String("probe-listen", "", "Optional internal HTTP listen address serving only /healthz, /readyz, and /metrics")
		databaseURLFile         = flag.String("database-url-file", "", "Protected file containing PostgreSQL connection URL (fallback: DATABASE_URL env)")
		customerID              = flag.String("customer-id", "", "Customer identity bound to the root-signed witness binding")
		registryIdentity        = flag.String("registry-identity", "", "Canonical replay-registry identity matching customer trust")
		productionNamespace     = flag.String("namespace", "production", "Production replay registry namespace")
		enableConformance       = flag.Bool("enable-conformance-namespaces", false, "Enable isolated /v1/conformance/kordex-conformance-* endpoints")
		signingKeyFile          = flag.String("signing-key-file", "", "Protected Ed25519 receipt signing private key file (PKCS#8 PEM or base64 seed)")
		checkpointKeyFile       = flag.String("checkpoint-authority-key-file", "", "Protected Ed25519 checkpoint authority private key file (must be distinct from --signing-key-file)")
		productionRootPubFile   = flag.String("production-root-pub-file", "", "Production root Ed25519 public key PEM file verifying the independent witness binding")
		witnessBindingFile      = flag.String("recovery-witness-binding-file", "", "Canonical root-signed kordex-recovery-witness-binding-v1 JSON file")
		witnessBindingSigFile   = flag.String("recovery-witness-binding-signature-file", "", "Detached 64-byte Ed25519 root signature over --recovery-witness-binding-file")
		witnessPubKeyFile       = flag.String("recovery-witness-public-key-file", "", "Pinned independent witness Ed25519 public key PEM file")
		witnessCAFile           = flag.String("recovery-witness-ca-file", "", "Private CA PEM bundle verifying the independent witness TLS certificate")
		witnessClientCertFile   = flag.String("recovery-witness-client-cert-file", "", "mTLS client certificate PEM presented to the independent witness")
		witnessClientKeyFile    = flag.String("recovery-witness-client-key-file", "", "Protected mTLS client private key PEM presented to the independent witness")
		tlsCertFile             = flag.String("tls-cert-file", "", "Server TLS certificate PEM file")
		tlsKeyFile              = flag.String("tls-key-file", "", "Server TLS private key PEM file")
		clientCAFile            = flag.String("client-ca-file", "", "Client CA PEM bundle enabling mTLS verification")
		allowedClientSubjects   = flag.String("allowed-client-subjects", "", "Comma-separated allowed mTLS client CN/URI SAN values")
		allowedSubjectsJSON     = flag.String("allowed-client-subjects-json", "", "Canonical JSON array of allowed exact mTLS client subject identities")
		authzPolicyFile         = flag.String("authorization-policy-file", "", "Required JSON file mapping authenticated subjects to allowed namespaces and actions")
		authTokenFile           = flag.String("auth-token-file", "", "Optional protected file containing Bearer authentication token")
		recoveryFloorFile       = flag.String("recovery-floor-file", "", "Mandatory JSON file listing external minimum recovery floors covering --namespace")
		allowProjectedSecretKey = flag.Bool("allow-projected-secret-key", false, "Allow Kubernetes projected Secret/ConfigMap relative symlinks and 0440 read-only group mode")
		migrateOnly             = flag.Bool("migrate-only", false, "Apply PostgreSQL migrations and exit without serving")
	)
	flag.Parse()
	if !*migrateOnly && strings.TrimSpace(*authzPolicyFile) == "" {
		return errors.New("--authorization-policy-file is mandatory")
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if *databaseURLFile != "" {
		raw, err := truststate.ReadFileProtected(*databaseURLFile, 8192, true, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("read database-url-file: %w", err)
		}
		dbURL = strings.TrimSpace(string(raw))
	}
	if dbURL == "" {
		return errors.New("database URL is required via --database-url-file or DATABASE_URL")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	poolCfg, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		return fmt.Errorf("parse postgres config: %w", err)
	}
	poolCfg.HealthCheckPeriod = 5 * time.Second
	poolCfg.BeforeAcquire = func(acquireCtx context.Context, conn *pgx.Conn) bool {
		return conn.Ping(acquireCtx) == nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return fmt.Errorf("connect postgres pool: %w", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping postgres: %w", err)
	}

	if *migrateOnly {
		_, tmpPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		tmpStore, err := replayregistry.NewStore(pool, "migrate-only", tmpPriv, "")
		if err != nil {
			return err
		}
		if err := tmpStore.ApplyMigrations(ctx); err != nil {
			return fmt.Errorf("apply replay migrations: %w", err)
		}
		logger.Info("replay-registry migrations applied")
		return nil
	}

	if *signingKeyFile == "" {
		return errors.New("--signing-key-file is required")
	}
	if *checkpointKeyFile == "" {
		return errors.New("--checkpoint-authority-key-file is required")
	}
	if *productionRootPubFile == "" {
		return errors.New("--production-root-pub-file is required")
	}
	if *customerID == "" || *registryIdentity == "" {
		return errors.New("--customer-id and --registry-identity are required")
	}
	if *tlsCertFile == "" || *tlsKeyFile == "" {
		return errors.New("--tls-cert-file and --tls-key-file are required (HTTPS only)")
	}
	if *recoveryFloorFile == "" {
		return errors.New("--recovery-floor-file covering the production namespace is mandatory")
	}
	if *witnessBindingFile == "" || *witnessBindingSigFile == "" || *witnessPubKeyFile == "" ||
		*witnessCAFile == "" || *witnessClientCertFile == "" || *witnessClientKeyFile == "" {
		return errors.New("independent witness binding, signature, public key, CA, and mTLS client certificate/key are mandatory")
	}

	signingKey, keyFP, err := truststate.LoadPrivateKeyFile(*signingKeyFile, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("load registry signing key: %w", err)
	}
	checkpointKey, checkpointFP, err := truststate.LoadPrivateKeyFile(*checkpointKeyFile, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("load checkpoint authority key: %w", err)
	}
	if checkpointFP == keyFP {
		return errors.New("--checkpoint-authority-key-file must be distinct from --signing-key-file")
	}
	rootPub, rootFP, err := truststate.LoadPublicKeyFileWithOptions(*productionRootPubFile, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("load production root public key: %w", err)
	}
	if rootFP == keyFP || rootFP == checkpointFP {
		return errors.New("production root key must be distinct from replay-registry signing and checkpoint authority keys")
	}

	witnessBindingBytes, err := truststate.ReadFileProtected(*witnessBindingFile, 64*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read witness binding: %w", err)
	}
	witnessBindingSig, err := truststate.ReadFileProtected(*witnessBindingSigFile, 128, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read witness binding signature: %w", err)
	}
	witnessBinding, err := replayregistry.VerifyWitnessBinding(
		witnessBindingBytes, witnessBindingSig, rootPub, *customerID, *registryIdentity, checkpointFP, time.Now().UTC(),
	)
	if err != nil {
		return fmt.Errorf("verify root-signed witness binding: %w", err)
	}
	witnessExpires, err := time.Parse(time.RFC3339, witnessBinding.ExpiresAt)
	if err != nil {
		return fmt.Errorf("parse witness binding expiry: %w", err)
	}
	witnessPub, witnessPubFP, err := truststate.LoadPublicKeyFileWithOptions(*witnessPubKeyFile, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("load witness public key: %w", err)
	}
	if witnessPubFP != witnessBinding.KeyFingerprint || witnessPubFP == keyFP || witnessPubFP == checkpointFP {
		return errors.New("witness public key must match binding fingerprint and be distinct from registry keys")
	}
	witnessCAPEM, err := truststate.ReadFileProtected(*witnessCAFile, 256*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read witness CA file: %w", err)
	}
	witnessRoots := x509.NewCertPool()
	if !witnessRoots.AppendCertsFromPEM(witnessCAPEM) {
		return errors.New("witness CA bundle contains no valid certificates")
	}
	witnessCertPEM, err := truststate.ReadFileProtected(*witnessClientCertFile, 128*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read witness client cert: %w", err)
	}
	witnessKeyPEM, err := truststate.ReadFileProtected(*witnessClientKeyFile, 128*1024, true, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read witness client key: %w", err)
	}
	witnessClientCert, err := tls.X509KeyPair(witnessCertPEM, witnessKeyPEM)
	if err != nil {
		return fmt.Errorf("parse witness mTLS client identity: %w", err)
	}
	witnessTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      witnessRoots,
		Certificates: []tls.Certificate{witnessClientCert},
	}
	witnessClient, err := replayregistry.NewWitnessClient(
		witnessBinding.Endpoint, witnessBinding.WitnessID, *registryIdentity,
		checkpointFP, witnessBinding.KeyFingerprint, witnessExpires,
		checkpointKey, witnessPub, witnessTLS,
	)
	if err != nil {
		return fmt.Errorf("configure witness client: %w", err)
	}
	authority, err := replayregistry.NewReplayCheckpointAuthority(
		pool, *customerID, *registryIdentity, checkpointKey, witnessExpires, witnessClient,
	)
	if err != nil {
		return fmt.Errorf("configure replay checkpoint authority: %w", err)
	}

	var bearerToken string
	if *authTokenFile != "" {
		bearerToken, err = truststate.LoadSecretTokenFile(*authTokenFile, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("load auth token: %w", err)
		}
	}

	rawFloors, err := truststate.ReadFileProtected(*recoveryFloorFile, 256*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery floor file: %w", err)
	}
	var floors []replayregistry.RecoveryFloor
	if err := json.Unmarshal(rawFloors, &floors); err != nil {
		return fmt.Errorf("parse recovery floor file: %w", err)
	}
	if len(floors) == 0 {
		return errors.New("recovery floor file must contain at least one floor covering the production namespace")
	}

	subjects, err := parseAllowedSubjects(*allowedSubjectsJSON, *allowedClientSubjects)
	if err != nil {
		return err
	}
	var subjectAuthz map[string]replayregistry.SubjectAuthorization
	if *authzPolicyFile != "" {
		rawPolicy, err := truststate.ReadFileProtected(*authzPolicyFile, 256*1024, false, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("read authorization policy file: %w", err)
		}
		if err := json.Unmarshal(rawPolicy, &subjectAuthz); err != nil {
			return fmt.Errorf("parse authorization policy file: %w", err)
		}
	}
	if len(subjectAuthz) == 0 {
		return errors.New("authorization policy must contain at least one subject grant")
	}

	store, err := replayregistry.NewStore(pool, *registryIdentity, signingKey, keyFP)
	if err != nil {
		return err
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		return fmt.Errorf("apply replay migrations: %w", err)
	}
	if err := store.SetCheckpointAuthority(authority); err != nil {
		return fmt.Errorf("attach replay checkpoint authority: %w", err)
	}
	if err := store.SetRecoveryFloors(floors); err != nil {
		return fmt.Errorf("configure recovery floors: %w", err)
	}
	if err := store.RequireProductionNamespaceFloor(*productionNamespace); err != nil {
		return fmt.Errorf("validate production recovery floor: %w", err)
	}
	if err := store.VerifyRecoveryFloors(ctx); err != nil {
		return fmt.Errorf("startup recovery floor / witness check failed: %w", err)
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
	requireClientCert := false
	if *clientCAFile != "" {
		caPEM, err := truststate.ReadFileProtected(*clientCAFile, 256*1024, false, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("read client CA file: %w", err)
		}
		poolCA := x509.NewCertPool()
		if !poolCA.AppendCertsFromPEM(caPEM) {
			return errors.New("client CA bundle contains no valid certificates")
		}
		tlsCfg.ClientCAs = poolCA
		if *probeListenAddr != "" {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
		requireClientCert = true
	}

	srvHandler, err := replayregistry.NewServer(store, replayregistry.ServerConfig{
		RegistryIdentity:           *registryIdentity,
		ProductionNamespace:        *productionNamespace,
		EnableConformanceNamespace: *enableConformance,
		BearerToken:                bearerToken,
		RequireClientCert:          requireClientCert,
		AllowedClientSubjects:      subjects,
		SubjectAuthorizations:      subjectAuthz,
		Logger:                     logger,
	})
	if err != nil {
		return err
	}

	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srvHandler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	var probeServer *http.Server
	errCh := make(chan error, 2)
	if *probeListenAddr != "" {
		probeServer = &http.Server{
			Addr:              *probeListenAddr,
			Handler:           srvHandler.ProbeHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			logger.Info("starting kordex-replay-registry probe listener", "probeListen", *probeListenAddr)
			if err := probeServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	go func() {
		logger.Info("starting kordex-replay-registry HTTPS service",
			"listen", *listenAddr,
			"registryIdentity", *registryIdentity,
			"keyFingerprint", keyFP,
			"checkpointAuthorityFingerprint", checkpointFP,
			"witnessId", witnessBinding.WitnessID,
			"mtlsRequired", requireClientCert,
			"bearerAuthEnabled", bearerToken != "",
			"conformanceEnabled", *enableConformance)
		if err := httpServer.ListenAndServeTLS(*tlsCertFile, *tlsKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down kordex-replay-registry")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if probeServer != nil {
			_ = probeServer.Shutdown(shutCtx)
		}
		return httpServer.Shutdown(shutCtx)
	case err := <-errCh:
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if probeServer != nil {
			_ = probeServer.Shutdown(shutCtx)
		}
		_ = httpServer.Shutdown(shutCtx)
		return err
	}
}

func parseAllowedSubjects(jsonValue, legacyCSV string) ([]string, error) {
	if strings.TrimSpace(jsonValue) != "" && strings.TrimSpace(legacyCSV) != "" {
		return nil, errors.New("supply only one of --allowed-client-subjects-json or --allowed-client-subjects")
	}
	if strings.TrimSpace(jsonValue) == "" {
		return splitCSV(legacyCSV), nil
	}
	val, err := truststate.ParseStrictJSON([]byte(jsonValue))
	if err != nil {
		return nil, fmt.Errorf("parse --allowed-client-subjects-json: %w", err)
	}
	canon, err := truststate.CanonicalJSON(val)
	if err != nil || !bytes.Equal(bytes.TrimSuffix(canon, []byte("\n")), []byte(jsonValue)) {
		return nil, errors.New("--allowed-client-subjects-json must be canonical JSON array")
	}
	items, ok := val.([]any)
	if !ok || len(items) == 0 {
		return nil, errors.New("--allowed-client-subjects-json must be a non-empty JSON array of strings")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok || strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
			return nil, errors.New("--allowed-client-subjects-json contains an empty or non-string subject")
		}
		out = append(out, s)
	}
	return out, nil
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
