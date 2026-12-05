package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kordex.local/control-plane/internal/recoverywitness"
	"kordex.local/control-plane/internal/truststate"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "kordex-recovery-witness error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listenAddr      = flag.String("listen", ":8446", "HTTPS listen address")
		probeAddr       = flag.String("probe-listen", ":8081", "internal health-probe listen address")
		databaseURLFile = flag.String("database-url-file", "", "protected PostgreSQL URL file")
		witnessID       = flag.String("witness-id", "", "root-authorized witness identity")
		customerID      = flag.String("customer-id", "", "authorized customer/organization identity")
		authorityID     = flag.String("authority-id", "", "authorized recovery authority identity")
		namespaces      = flag.String("allowed-namespaces", "", "comma-separated exact trust namespaces")
		endpoint        = flag.String("endpoint", "", "exact HTTPS endpoint in the signed witness binding")
		authorityPub    = flag.String("authority-public-key-file", "", "recovery authority public key")
		witnessPriv     = flag.String("witness-private-key-file", "", "protected witness Ed25519 private key")
		rootPub         = flag.String("production-root-public-key-file", "", "production root public key")
		bindingFile     = flag.String("witness-binding-file", "", "root-signed witness binding JSON")
		bindingSigFile  = flag.String("witness-binding-signature-file", "", "detached Ed25519 witness binding signature")
		serverCertFile  = flag.String("tls-cert-file", "", "server TLS certificate")
		serverKeyFile   = flag.String("tls-key-file", "", "protected server TLS private key")
		clientCAFile    = flag.String("client-ca-file", "", "mTLS client CA bundle")
		clientSubjects  = flag.String("allowed-client-subjects-json", "", "JSON array of exact client certificate CN/URI subjects")
		allowProjected  = flag.Bool("allow-projected-secret-key", false, "allow protected Kubernetes projected secret paths")
	)
	flag.Parse()
	for label, value := range map[string]string{
		"database URL file": *databaseURLFile, "witness ID": *witnessID, "customer ID": *customerID,
		"authority ID": *authorityID, "namespace allowlist": *namespaces, "external endpoint": *endpoint,
		"authority public key": *authorityPub, "witness private key": *witnessPriv, "production root public key": *rootPub,
		"witness binding": *bindingFile, "witness binding signature": *bindingSigFile, "TLS certificate": *serverCertFile,
		"TLS private key": *serverKeyFile, "client CA": *clientCAFile, "allowed client subjects": *clientSubjects,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("--%s is required", strings.ReplaceAll(label, " ", "-"))
		}
	}

	dbBytes, err := truststate.ReadFileProtected(*databaseURLFile, 8192, true, *allowProjected)
	if err != nil {
		return fmt.Errorf("read database URL file: %w", err)
	}
	poolCfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(dbBytes)))
	if err != nil {
		return fmt.Errorf("parse witness PostgreSQL URL: %w", err)
	}
	poolCfg.HealthCheckPeriod = 5 * time.Second
	poolCfg.BeforeAcquire = func(ctx context.Context, conn *pgx.Conn) bool { return conn.Ping(ctx) == nil }
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return fmt.Errorf("connect witness PostgreSQL: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping witness PostgreSQL: %w", err)
	}

	keyRead := func(path string, limit int64, secret bool) ([]byte, error) {
		return truststate.ReadFileProtected(path, limit, secret, *allowProjected)
	}
	authorityKey, authorityFP, err := truststate.LoadPublicKeyFileWithOptions(*authorityPub, *allowProjected)
	if err != nil {
		return fmt.Errorf("load recovery authority public key: %w", err)
	}
	witnessKey, witnessFP, err := truststate.LoadPrivateKeyFile(*witnessPriv, *allowProjected)
	if err != nil {
		return fmt.Errorf("load witness signing key: %w", err)
	}
	rootKey, _, err := truststate.LoadPublicKeyFileWithOptions(*rootPub, *allowProjected)
	if err != nil {
		return fmt.Errorf("load production root public key: %w", err)
	}
	binding, err := keyRead(*bindingFile, 64*1024, false)
	if err != nil {
		return fmt.Errorf("read witness binding: %w", err)
	}
	bindingSignature, err := keyRead(*bindingSigFile, 128, false)
	if err != nil {
		return fmt.Errorf("read witness binding signature: %w", err)
	}
	configuredBinding, err := truststate.VerifyWitnessBinding(binding, bindingSignature, rootKey, *customerID, *authorityID, authorityFP, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("verify root-signed witness binding: %w", err)
	}
	if configuredBinding.WitnessID != *witnessID || configuredBinding.KeyFingerprint != witnessFP || configuredBinding.Endpoint != *endpoint {
		return errors.New("witness ID, signing key, or public endpoint differs from the root-signed binding")
	}
	parsedEndpoint, err := url.Parse(*endpoint)
	if err != nil || parsedEndpoint.Scheme != "https" || parsedEndpoint.Host == "" || parsedEndpoint.User != nil || parsedEndpoint.RawQuery != "" || parsedEndpoint.Fragment != "" || parsedEndpoint.Path != "" {
		return errors.New("endpoint must be an absolute HTTPS origin with no path, credentials, query, or fragment")
	}
	if authorityFP == witnessFP {
		return errors.New("witness key must be distinct from the recovery authority key")
	}

	certPEM, err := keyRead(*serverCertFile, 256*1024, false)
	if err != nil {
		return fmt.Errorf("read witness server certificate: %w", err)
	}
	serverKeyPEM, err := keyRead(*serverKeyFile, 128*1024, true)
	if err != nil {
		return fmt.Errorf("read witness server key: %w", err)
	}
	serverCert, err := tls.X509KeyPair(certPEM, serverKeyPEM)
	if err != nil {
		return fmt.Errorf("parse witness TLS identity: %w", err)
	}
	if serverCert.Leaf == nil {
		serverCert.Leaf, err = x509.ParseCertificate(serverCert.Certificate[0])
		if err != nil {
			return fmt.Errorf("parse leaf witness TLS certificate: %w", err)
		}
	}
	if err := serverCert.Leaf.VerifyHostname(parsedEndpoint.Hostname()); err != nil {
		return fmt.Errorf("witness TLS certificate does not cover bound endpoint: %w", err)
	}
	caPEM, err := keyRead(*clientCAFile, 256*1024, false)
	if err != nil {
		return fmt.Errorf("read witness mTLS client CA: %w", err)
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(caPEM) {
		return errors.New("mTLS client CA file contains no certificates")
	}
	var subjects []string
	if err := json.Unmarshal([]byte(*clientSubjects), &subjects); err != nil || len(subjects) == 0 {
		return errors.New("allowed client subjects must be a non-empty JSON string array")
	}
	server, err := recoverywitness.New(ctx, pool, recoverywitness.Config{
		WitnessID: *witnessID, CustomerID: *customerID, AuthorityID: *authorityID,
		AuthorityKey: authorityKey, WitnessKey: witnessKey, AllowedNames: split(*namespaces), AllowedSubjects: subjects,
	})
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	dataHandler := server.Handler()
	publicServer := &http.Server{Addr: *listenAddr, Handler: dataHandler,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert},
			ClientCAs: clientRoots, ClientAuth: tls.RequireAndVerifyClientCert}}
	probeMux := http.NewServeMux()
	probeMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	probeMux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		probeCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := server.Ready(probeCtx); err != nil {
			http.Error(w, "not_ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	probeServer := &http.Server{Addr: *probeAddr, Handler: probeMux, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 10 * time.Second}
	probeListener, err := net.Listen("tcp", *probeAddr)
	if err != nil {
		return fmt.Errorf("listen for witness probes: %w", err)
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = publicServer.Shutdown(shutdownCtx)
		_ = probeServer.Shutdown(shutdownCtx)
	}()
	probeErrors := make(chan error, 1)
	go func() {
		if serveErr := probeServer.Serve(probeListener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			probeErrors <- serveErr
			stop()
		}
	}()
	logger.Info("recovery witness listening", "address", *listenAddr, "witness_id", *witnessID,
		"customer_id", *customerID, "authority_id", *authorityID, "authority_fingerprint", authorityFP,
		"witness_fingerprint", witnessFP, "namespace_count", len(split(*namespaces)))
	err = publicServer.ListenAndServeTLS("", "")
	select {
	case probeErr := <-probeErrors:
		return fmt.Errorf("witness probe listener failed: %w", probeErr)
	default:
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func split(value string) []string {
	var values []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			values = append(values, item)
		}
	}
	return values
}
