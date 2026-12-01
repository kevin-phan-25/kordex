package main

import (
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
		registryIdentity        = flag.String("registry-identity", "", "Canonical replay-registry identity matching customer trust")
		productionNamespace     = flag.String("namespace", "production", "Production replay registry namespace")
		enableConformance       = flag.Bool("enable-conformance-namespaces", false, "Enable isolated /v1/conformance/kordex-conformance-* endpoints")
		signingKeyFile          = flag.String("signing-key-file", "", "Protected Ed25519 private key file (PKCS#8 PEM or base64 seed)")
		tlsCertFile             = flag.String("tls-cert-file", "", "Server TLS certificate PEM file")
		tlsKeyFile              = flag.String("tls-key-file", "", "Server TLS private key PEM file")
		clientCAFile            = flag.String("client-ca-file", "", "Optional client CA PEM bundle enabling mTLS verification")
		allowedClientSubjects   = flag.String("allowed-client-subjects", "", "Optional comma-separated allowed mTLS client CN/URI SAN values")
		authTokenFile           = flag.String("auth-token-file", "", "Optional protected file containing Bearer authentication token")
		allowTLSOnlyPrivateNet  = flag.Bool("allow-tls-only-private-network", false, "Permit private-network HTTPS calls without client cert or Bearer token (explicit opt-in for direct provenance verifier integration)")
		recoveryFloorFile       = flag.String("recovery-floor-file", "", "JSON file listing external minimum recovery floors checked on startup, /readyz, and every transaction")
		requireRecoveryFloor    = flag.Bool("require-recovery-floor", false, "Fail closed at startup if --recovery-floor-file is omitted or empty")
		allowProjectedSecretKey = flag.Bool("allow-projected-secret-key", false, "Allow Kubernetes projected Secret/ConfigMap relative symlinks and 0440 read-only group mode")
		migrateOnly             = flag.Bool("migrate-only", false, "Apply PostgreSQL migrations and exit without serving")
	)
	flag.Parse()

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
	if *tlsCertFile == "" || *tlsKeyFile == "" {
		return errors.New("--tls-cert-file and --tls-key-file are required (HTTPS only)")
	}
	signingKey, keyFP, err := truststate.LoadPrivateKeyFile(*signingKeyFile, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("load registry signing key: %w", err)
	}

	var bearerToken string
	if *authTokenFile != "" {
		bearerToken, err = truststate.LoadSecretTokenFile(*authTokenFile, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("load auth token: %w", err)
		}
	}

	var floors []replayregistry.RecoveryFloor
	if *recoveryFloorFile != "" {
		raw, err := truststate.ReadFileProtected(*recoveryFloorFile, 256*1024, false, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("read recovery floor file: %w", err)
		}
		if err := json.Unmarshal(raw, &floors); err != nil {
			return fmt.Errorf("parse recovery floor file: %w", err)
		}
	}
	if *requireRecoveryFloor && len(floors) == 0 {
		return errors.New("--require-recovery-floor is set but no external recovery floors were supplied")
	}

	store, err := replayregistry.NewStore(pool, *registryIdentity, signingKey, keyFP)
	if err != nil {
		return err
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		return fmt.Errorf("apply replay migrations: %w", err)
	}
	if err := store.SetRecoveryFloors(floors); err != nil {
		return fmt.Errorf("configure recovery floors: %w", err)
	}
	if err := store.VerifyRecoveryFloors(ctx); err != nil {
		return fmt.Errorf("startup recovery floor check failed: %w", err)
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
		AllowedClientSubjects:      splitCSV(*allowedClientSubjects),
		AllowTLSOnlyPrivateNetwork: *allowTLSOnlyPrivateNet,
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
