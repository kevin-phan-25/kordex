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

	"kordex.local/control-plane/internal/truststate"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "kordex-trust-state error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listenAddr                            = flag.String("listen", ":8443", "HTTPS listen address")
		probeListenAddr                       = flag.String("probe-listen", "", "Optional internal HTTP listen address serving only /healthz, /readyz, and /metrics")
		databaseURLFile                       = flag.String("database-url-file", "", "Protected file containing PostgreSQL connection URL (fallback: DATABASE_URL env)")
		recoveryDatabaseURLFile               = flag.String("recovery-database-url-file", "", "Protected file containing connection URL for the independent recovery PostgreSQL cluster (required when serving)")
		recoveryAuthorityBindingFile          = flag.String("recovery-authority-binding-file", "", "Root-signed recovery authority binding JSON (required when serving)")
		recoveryAuthorityBindingSignatureFile = flag.String("recovery-authority-binding-signature-file", "", "Detached Ed25519 signature over the canonical recovery binding JSON")
		recoveryAuthorityPublicKeyFile        = flag.String("recovery-authority-public-key-file", "", "Root-pinned Ed25519 recovery authority public key")
		recoverySignerEndpoint                = flag.String("recovery-signer-endpoint", "", "HTTPS endpoint of the separately deployed recovery signer")
		recoverySignerCAFile                  = flag.String("recovery-signer-ca-file", "", "Private CA bundle for the recovery signer")
		recoverySignerClientCertFile          = flag.String("recovery-signer-client-cert-file", "", "Client certificate authorized by the recovery signer")
		recoverySignerClientKeyFile           = flag.String("recovery-signer-client-key-file", "", "Protected client private key for recovery signer mTLS")
		recoveryWitnessBindingFile            = flag.String("recovery-witness-binding-file", "", "Root-signed independent recovery witness designation (required when serving)")
		recoveryWitnessBindingSignatureFile   = flag.String("recovery-witness-binding-signature-file", "", "Detached root signature over recovery witness designation")
		recoveryWitnessPublicKeyFile          = flag.String("recovery-witness-public-key-file", "", "Root-pinned Ed25519 recovery witness receipt key")
		recoveryWitnessCAFile                 = flag.String("recovery-witness-ca-file", "", "Private CA bundle for authenticated HTTPS recovery witness")
		recoveryWitnessClientCertFile         = flag.String("recovery-witness-client-cert-file", "", "Protected client certificate for recovery witness mTLS")
		recoveryWitnessClientKeyFile          = flag.String("recovery-witness-client-key-file", "", "Protected client private key for recovery witness mTLS")
		customerID                            = flag.String("customer-id", "", "Authorized customer/organization ID")
		backendIdentity                       = flag.String("backend-identity", "", "Canonical trust-state backend identity")
		allowedNamespaces                     = flag.String("allowed-namespaces", "", "Comma-separated production trust namespaces")
		attestorKeyFile                       = flag.String("attestor-key-file", "", "Protected Ed25519 attestor private key file (PKCS#8 PEM or base64 seed)")
		productionRootPubFile                 = flag.String("production-root-pub-file", "", "Ed25519 production qualification root public key PEM")
		conformanceRootPubFile                = flag.String("conformance-root-pub-file", "", "Optional isolated Ed25519 conformance root public key PEM (enables kordex-conformance-* namespaces)")
		tlsCertFile                           = flag.String("tls-cert-file", "", "Server TLS certificate PEM file")
		tlsKeyFile                            = flag.String("tls-key-file", "", "Server TLS private key PEM file")
		clientCAFile                          = flag.String("client-ca-file", "", "Optional client CA PEM bundle enabling mTLS verification")
		allowedClientSubjects                 = flag.String("allowed-client-subjects", "", "Optional comma-separated allowed mTLS client CN/URI SAN values")
		authTokenFile                         = flag.String("auth-token-file", "", "Optional protected file containing Bearer authentication token")
		recoveryFloorFile                     = flag.String("recovery-floor-file", "", "Optional additional JSON recovery floor policy; does not replace the mandatory independent recovery authority")
		allowProjectedSecretKey               = flag.Bool("allow-projected-secret-key", false, "Allow Kubernetes projected Secret/ConfigMap relative symlinks and 0440 read-only group mode")
		migrateOnly                           = flag.Bool("migrate-only", false, "Apply PostgreSQL migrations and exit without serving")
		printPostgresSystemIdentifier         = flag.Bool("print-postgres-system-identifier", false, "Print the connected PostgreSQL cluster system identifier and exit")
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
	// Verify idle pooled connections before starting a transaction so PostgreSQL
	// restarts or primary failovers transparently replace dead sockets.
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
	if *printPostgresSystemIdentifier {
		var systemIdentifier string
		if err := pool.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&systemIdentifier); err != nil {
			return fmt.Errorf("read PostgreSQL system identifier: %w", err)
		}
		if !truststate.ValidPostgresSystemIdentifier(systemIdentifier) {
			return errors.New("PostgreSQL returned an invalid system identifier")
		}
		fmt.Println(systemIdentifier)
		return nil
	}

	if *migrateOnly {
		// Bootstrap a minimal store just to run embedded migrations.
		_, seedPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		tmpStore, err := truststate.NewStore(pool, "migrate-only", seedPriv, "")
		if err != nil {
			return err
		}
		if err := tmpStore.ApplyMigrations(ctx); err != nil {
			return fmt.Errorf("apply migrations: %w", err)
		}
		logger.Info("trust-state migrations applied")
		return nil
	}

	if *attestorKeyFile == "" {
		return errors.New("--attestor-key-file is required")
	}
	if *tlsCertFile == "" || *tlsKeyFile == "" {
		return errors.New("--tls-cert-file and --tls-key-file are required (HTTPS only)")
	}
	attestorKey, attestorFP, err := truststate.LoadPrivateKeyFile(*attestorKeyFile, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("load attestor private key: %w", err)
	}

	var prodRootPub, confRootPub ed25519.PublicKey
	if *productionRootPubFile != "" {
		prodRootPub, _, err = truststate.LoadPublicKeyFileWithOptions(*productionRootPubFile, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("load production root public key: %w", err)
		}
	}
	if *conformanceRootPubFile != "" {
		confRootPub, _, err = truststate.LoadPublicKeyFileWithOptions(*conformanceRootPubFile, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("load conformance root public key: %w", err)
		}
	}

	var bearerToken string
	if *authTokenFile != "" {
		bearerToken, err = truststate.LoadSecretTokenFile(*authTokenFile, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("load auth token: %w", err)
		}
	}

	var floors []truststate.RecoveryFloor
	if *recoveryFloorFile != "" {
		raw, err := truststate.ReadFileProtected(*recoveryFloorFile, 256*1024, false, *allowProjectedSecretKey)
		if err != nil {
			return fmt.Errorf("read recovery floor file: %w", err)
		}
		if err := json.Unmarshal(raw, &floors); err != nil {
			return fmt.Errorf("parse recovery floor file: %w", err)
		}
	}

	store, err := truststate.NewStore(pool, *backendIdentity, attestorKey, attestorFP)
	if err != nil {
		return err
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	if *recoveryDatabaseURLFile == "" || *recoveryAuthorityPublicKeyFile == "" || *recoveryAuthorityBindingFile == "" || *recoveryAuthorityBindingSignatureFile == "" ||
		*recoverySignerEndpoint == "" || *recoverySignerCAFile == "" || *recoverySignerClientCertFile == "" || *recoverySignerClientKeyFile == "" {
		return errors.New("recovery database, root-authorized recovery binding, public key, and authenticated remote signer settings are required when serving")
	}
	if *recoveryWitnessBindingFile == "" || *recoveryWitnessBindingSignatureFile == "" || *recoveryWitnessPublicKeyFile == "" ||
		*recoveryWitnessCAFile == "" || *recoveryWitnessClientCertFile == "" || *recoveryWitnessClientKeyFile == "" {
		return errors.New("root-authorized witness binding, witness key, private CA, and mTLS client certificate/key are mandatory when serving")
	}
	if len(prodRootPub) != ed25519.PublicKeySize {
		return errors.New("a production root public key is required to authenticate the recovery authority binding")
	}
	bindingPayload, err := truststate.ReadFileProtected(*recoveryAuthorityBindingFile, 64*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery authority binding: %w", err)
	}
	bindingSignature, err := truststate.ReadFileProtected(*recoveryAuthorityBindingSignatureFile, 128, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery authority binding signature: %w", err)
	}
	recoveryBinding, err := truststate.VerifyRecoveryAuthorityBinding(bindingPayload, bindingSignature, prodRootPub, *customerID, *backendIdentity, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("verify root-signed recovery authority binding: %w", err)
	}
	recoveryURLRaw, err := truststate.ReadFileProtected(*recoveryDatabaseURLFile, 8192, true, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery database URL: %w", err)
	}
	recoveryURL := strings.TrimSpace(string(recoveryURLRaw))
	if recoveryURL == "" {
		return errors.New("recovery database URL file is empty")
	}
	recoveryPoolCfg, err := pgxpool.ParseConfig(recoveryURL)
	if err != nil {
		return fmt.Errorf("parse recovery PostgreSQL config: %w", err)
	}
	recoveryPoolCfg.HealthCheckPeriod = 5 * time.Second
	recoveryPoolCfg.BeforeAcquire = func(acquireCtx context.Context, conn *pgx.Conn) bool { return conn.Ping(acquireCtx) == nil }
	recoveryPool, err := pgxpool.NewWithConfig(ctx, recoveryPoolCfg)
	if err != nil {
		return fmt.Errorf("connect recovery PostgreSQL pool: %w", err)
	}
	defer recoveryPool.Close()
	if err := recoveryPool.Ping(ctx); err != nil {
		return fmt.Errorf("ping recovery PostgreSQL: %w", err)
	}
	recoveryPublicKey, recoveryFingerprint, err := truststate.LoadPublicKeyFileWithOptions(*recoveryAuthorityPublicKeyFile, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("load root-pinned recovery authority public key: %w", err)
	}
	if recoveryFingerprint != recoveryBinding.KeyFingerprint {
		return errors.New("recovery authority public key does not match root-authorized fingerprint")
	}
	recoverySignerCABytes, err := truststate.ReadFileProtected(*recoverySignerCAFile, 256*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery signer CA bundle: %w", err)
	}
	recoverySignerRoots := x509.NewCertPool()
	if !recoverySignerRoots.AppendCertsFromPEM(recoverySignerCABytes) {
		return errors.New("recovery signer CA bundle contains no valid certificates")
	}
	recoverySignerCertBytes, err := truststate.ReadFileProtected(*recoverySignerClientCertFile, 128*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery signer client certificate: %w", err)
	}
	recoverySignerClientKeyBytes, err := truststate.ReadFileProtected(*recoverySignerClientKeyFile, 128*1024, true, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery signer client key: %w", err)
	}
	recoverySignerCert, err := tls.X509KeyPair(recoverySignerCertBytes, recoverySignerClientKeyBytes)
	if err != nil {
		return fmt.Errorf("parse recovery signer mTLS client identity: %w", err)
	}
	recoveryExpires, err := time.Parse(time.RFC3339, recoveryBinding.ExpiresAt)
	if err != nil {
		return fmt.Errorf("parse verified recovery authority expiry: %w", err)
	}
	recoverySigner, err := truststate.NewRecoverySignerClient(*recoverySignerEndpoint, recoveryBinding.AuthorityID, recoveryPublicKey,
		recoveryBinding.KeyFingerprint, recoveryExpires, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: recoverySignerRoots, Certificates: []tls.Certificate{recoverySignerCert}})
	if err != nil {
		return fmt.Errorf("configure isolated recovery signer client: %w", err)
	}
	recovery, err := truststate.NewRecoveryAuthorityWithSigner(ctx, pool, recoveryPool, recoveryBinding.AuthorityID, recoveryBinding.AuthorityClusterID,
		recoveryBinding.KeyFingerprint, recoveryBinding.TrustVersion, recoveryExpires, recoveryPublicKey, recoverySigner)
	if err != nil {
		return fmt.Errorf("configure independent recovery authority: %w", err)
	}
	if recovery.Fingerprint() == attestorFP {
		return errors.New("recovery authority key must be distinct from backend attestor key")
	}
	witnessBindingBytes, err := truststate.ReadFileProtected(*recoveryWitnessBindingFile, 64*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery witness binding: %w", err)
	}
	witnessBindingSignature, err := truststate.ReadFileProtected(*recoveryWitnessBindingSignatureFile, 128, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery witness binding signature: %w", err)
	}
	witnessBinding, err := truststate.VerifyWitnessBinding(witnessBindingBytes, witnessBindingSignature, prodRootPub,
		*customerID, recoveryBinding.AuthorityID, recovery.Fingerprint(), time.Now().UTC())
	if err != nil {
		return fmt.Errorf("verify root-signed independent recovery witness binding: %w", err)
	}
	witnessExpires, err := time.Parse(time.RFC3339, witnessBinding.ExpiresAt)
	if err != nil {
		return fmt.Errorf("parse verified recovery witness expiry: %w", err)
	}
	witnessPublicKey, witnessFP, err := truststate.LoadPublicKeyFileWithOptions(*recoveryWitnessPublicKeyFile, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("load pinned recovery witness public key: %w", err)
	}
	if witnessFP != witnessBinding.KeyFingerprint {
		return errors.New("recovery witness public key does not match root-authorized fingerprint")
	}
	witnessCABytes, err := truststate.ReadFileProtected(*recoveryWitnessCAFile, 256*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery witness CA bundle: %w", err)
	}
	witnessRoots := x509.NewCertPool()
	if !witnessRoots.AppendCertsFromPEM(witnessCABytes) {
		return errors.New("recovery witness CA bundle contains no valid certificates")
	}
	witnessCertBytes, err := truststate.ReadFileProtected(*recoveryWitnessClientCertFile, 128*1024, false, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery witness client certificate: %w", err)
	}
	witnessClientKeyBytes, err := truststate.ReadFileProtected(*recoveryWitnessClientKeyFile, 128*1024, true, *allowProjectedSecretKey)
	if err != nil {
		return fmt.Errorf("read recovery witness client key: %w", err)
	}
	witnessClientCert, err := tls.X509KeyPair(witnessCertBytes, witnessClientKeyBytes)
	if err != nil {
		return fmt.Errorf("parse recovery witness mTLS client identity: %w", err)
	}
	witnessClient, err := truststate.NewWitnessClient(witnessBinding.Endpoint, witnessBinding.WitnessID, recoveryBinding.AuthorityID,
		recovery.Fingerprint(), witnessBinding.KeyFingerprint, witnessExpires,
		recoverySigner, recoveryPublicKey, witnessPublicKey, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: witnessRoots, Certificates: []tls.Certificate{witnessClientCert}})
	if err != nil {
		return fmt.Errorf("configure independent recovery witness: %w", err)
	}
	if err := recovery.SetWitness(witnessClient); err != nil {
		return err
	}
	if err := recovery.ApplyMigrations(ctx); err != nil {
		return fmt.Errorf("apply recovery authority migrations: %w", err)
	}
	if err := store.SetRecoveryAuthority(recovery); err != nil {
		return err
	}
	if err := store.SetRecoveryFloors(floors); err != nil {
		return fmt.Errorf("configure recovery floors: %w", err)
	}
	if err := store.VerifyRecoveryFloors(ctx, floors); err != nil {
		return fmt.Errorf("startup recovery floor check failed: %w", err)
	}
	if err := store.VerifyRecoveryAuthority(ctx, splitCSV(*allowedNamespaces), *customerID); err != nil {
		return fmt.Errorf("startup recovery authority check failed: %w", err)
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
			// When a dedicated internal probe listener is configured, require a valid client certificate
			// at the TLS handshake layer on the API port.
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			// When probes share the HTTPS port, verify presented client certificates against ClientCAs
			// and enforce verified client certificates strictly inside /v2/* authentication handlers.
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
		requireClientCert = true
	}

	srvHandler, err := truststate.NewServer(store, truststate.ServerConfig{
		CustomerID:            *customerID,
		BackendIdentity:       *backendIdentity,
		AllowedNamespaces:     splitCSV(*allowedNamespaces),
		ProductionRootPubKey:  prodRootPub,
		ConformanceRootPubKey: confRootPub,
		BearerToken:           bearerToken,
		RequireClientCert:     requireClientCert,
		AllowedClientSubjects: splitCSV(*allowedClientSubjects),
		RecoveryFloors:        floors,
		Logger:                logger,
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
			logger.Info("starting kordex-trust-state probe listener", "probeListen", *probeListenAddr)
			if err := probeServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	go func() {
		logger.Info("starting kordex-trust-state HTTPS service",
			"listen", *listenAddr,
			"backendIdentity", *backendIdentity,
			"attestationFingerprint", attestorFP,
			"mtlsRequired", requireClientCert,
			"bearerAuthEnabled", bearerToken != "",
			"conformanceEnabled", len(confRootPub) > 0)
		if err := httpServer.ListenAndServeTLS(*tlsCertFile, *tlsKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down kordex-trust-state")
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
