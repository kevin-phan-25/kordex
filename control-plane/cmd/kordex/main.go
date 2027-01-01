package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"kordex.local/api/outboundproxy"
	"kordex.local/control-plane/internal/auditchain"
	"kordex.local/control-plane/internal/config"
	"kordex.local/control-plane/internal/httpapi"
	"kordex.local/control-plane/internal/identity"
	"kordex.local/control-plane/internal/store"
	"kordex.local/control-plane/internal/telemetry"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("service stopped", "error", err.Error())
		os.Exit(1)
	}
}
func run(logger *slog.Logger) error {
	migrate := flag.Bool("migrate", false, "apply migrations and exit")
	bootstrapOrganization := flag.Bool("bootstrap-first-organization", false, "create the first organization and administrator from the supplied OIDC subject, then exit")
	bootstrapName := flag.String("bootstrap-organization-name", "", "initial organization name (requires -bootstrap-first-organization)")
	bootstrapSubject := flag.String("bootstrap-admin-subject", "", "exact OIDC subject for the initial administrator (requires -bootstrap-first-organization)")
	confirmBootstrap := flag.Bool("confirm-empty-database", false, "confirm one-time first-organization provisioning")
	flag.Parse()
	if *bootstrapOrganization {
		if *migrate || !*confirmBootstrap || *bootstrapName == "" || *bootstrapSubject == "" {
			return errors.New("first-organization provisioning requires -bootstrap-first-organization, -confirm-empty-database, -bootstrap-organization-name, and -bootstrap-admin-subject; it cannot be combined with -migrate")
		}
		return bootstrapFirstOrganization(logger, *bootstrapName, *bootstrapSubject)
	}
	if *confirmBootstrap || *bootstrapName != "" || *bootstrapSubject != "" {
		return errors.New("bootstrap arguments require -bootstrap-first-organization")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if _, err = outboundproxy.ConfigureDefaultTransport(); err != nil {
		return errors.New("required outbound proxy configuration is invalid")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	db, err := store.Open(startup, cfg.DatabaseURL)
	if err != nil {
		return errors.New("database connection failed; verify configuration and availability")
	}
	db.RequireTwoPersonRecovery = cfg.RequireTwoPersonRecovery
	db.RequireIndependentManualMaintenanceApproval = cfg.RequireIndependentManualMaintenanceApproval
	db.AgentRenewalTrustLifetime = cfg.AgentRenewalTrustLifetime
	defer db.Close()
	if *migrate {
		if err := db.Migrate(startup); err != nil {
			return errors.New("migration failed; verify schema compatibility and database privileges")
		}
		logger.Info("database migrations complete")
		return nil
	}
	if err := db.Ready(startup); err != nil {
		return errors.New("database not ready; run kordex -migrate first")
	}
	go cleanupPodLogs(ctx, db, logger)
	shutdown, err := telemetry.Setup(startup)
	if err != nil {
		return errors.New("telemetry setup failed")
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			logger.Error("telemetry shutdown failed")
		}
	}()
	maintenanceKey, err := httpapi.LoadMaintenanceKey(os.Getenv("KORDEX_MAINTENANCE_SIGNING_KEY_FILE"))
	if err != nil {
		return errors.New("invalid maintenance signing key file")
	}
	var auditKey ed25519.PrivateKey
	if path := os.Getenv("KORDEX_AUDIT_SIGNING_KEY_FILE"); path != "" {
		auditKey, err = auditchain.LoadMountedPrivateKeyFile(path)
		if err != nil {
			return errors.New("invalid audit signing key file")
		}
	}
	options := httpapi.Options{AllowBootstrap: cfg.AllowBootstrap, MaintenanceKey: maintenanceKey, AuditKey: auditKey, RateLimitRPS: cfg.APIRateLimitRPS, RateLimitBurst: cfg.APIRateLimitBurst, RecoveryRequiredACR: cfg.RecoveryRequiredACR, AllowSingleOwnerRecovery: !cfg.RequireTwoPersonRecovery}
	if cfg.OIDCIssuer != "" {
		verifier, err := identity.NewWithContract(startup, cfg.OIDCIssuer, cfg.OIDCAudience, identity.TokenContract{
			Mode:                 identity.TokenMode(cfg.OIDCTokenMode),
			AccessClientID:       cfg.OIDCAccessClientID,
			RequiredAccessScopes: cfg.OIDCAccessRequiredScopes,
		})
		if err != nil {
			return err
		}
		options.Verifier = verifier
	}
	server := &http.Server{Addr: cfg.Address, Handler: httpapi.NewWithOptions(db, cfg.AdminToken, cfg.ProductName, logger, options), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	metricsServer := &http.Server{Addr: cfg.MetricsAddress, Handler: httpapi.MetricsHandler(server.Handler), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	return serve(ctx, server, metricsServer, logger, cfg.ProductName)
}

func bootstrapFirstOrganization(logger *slog.Logger, name, subject string) error {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return errors.New("DATABASE_URL is required for one-time first-organization provisioning")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return errors.New("database connection failed; verify the migration state and database URL")
	}
	defer db.Close()
	if err := db.Ready(ctx); err != nil {
		return errors.New("database schema is not ready; apply migrations before first-organization provisioning")
	}
	org, err := db.BootstrapFirstOrganization(ctx, name, subject)
	if err != nil {
		if errors.Is(err, store.ErrBootstrapAlreadyInitialized) {
			return err
		}
		return errors.New("first-organization provisioning failed; no partial organization or membership was committed")
	}
	logger.Info("first organization provisioned", "organization_id", org.ID, "initial_administrator_membership", "created")
	return nil
}

func cleanupPodLogs(ctx context.Context, db *store.Store, logger *slog.Logger) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		cleanupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := db.CleanupPodLogs(cleanupCtx); err != nil && ctx.Err() == nil {
			logger.Warn("pod log transient data cleanup failed", "error", err.Error())
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func serve(ctx context.Context, api, metrics *http.Server, logger *slog.Logger, product string) error {
	apiListener, err := net.Listen("tcp", api.Addr)
	if err != nil {
		return err
	}
	metricsListener, err := net.Listen("tcp", metrics.Addr)
	if err != nil {
		_ = apiListener.Close()
		return err
	}
	done := make(chan error, 2)
	go func() {
		logger.Info("starting control plane", "address", api.Addr, "product", product)
		done <- api.Serve(apiListener)
	}()
	go func() {
		logger.Info("starting metrics listener", "address", metrics.Addr)
		done <- metrics.Serve(metricsListener)
	}()
	var first error
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			first = err
		}
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, server := range []*http.Server{metrics, api} {
		if err := server.Shutdown(drain); err != nil {
			_ = server.Close()
			if first == nil {
				first = err
			}
		}
	}
	for i := 0; i < 2; i++ {
		if err := <-done; !errors.Is(err, http.ErrServerClosed) && first == nil {
			first = err
		}
	}
	return first
}
