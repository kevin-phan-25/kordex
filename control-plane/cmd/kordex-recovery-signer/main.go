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
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"kordex.local/control-plane/internal/truststate"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "kordex-recovery-signer error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listenAddr          = flag.String("listen", ":8444", "HTTPS listen address")
		probeListenAddr     = flag.String("probe-listen", ":8081", "HTTP liveness/readiness probe address")
		initializeAuditDir  = flag.String("initialize-audit-directory", "", "one-shot: initialize a private audit subdirectory beneath this mounted volume root")
		tlsCertFile         = flag.String("tls-cert-file", "", "Signer HTTPS server certificate PEM")
		tlsKeyFile          = flag.String("tls-key-file", "", "Protected signer HTTPS server private key PEM")
		clientCAFile        = flag.String("client-ca-file", "", "CA bundle used to verify authorized trust-state client certificates")
		allowedSubjects     = flag.String("allowed-client-subjects", "", "Comma-separated exact certificate Subject.String() allowlist")
		allowedSubjectsJSON = flag.String("allowed-client-subjects-json", "", "Canonical JSON string array of exact certificate Subject.String() identities")
		customerID          = flag.String("customer-id", "", "Root-authorized customer identity")
		backendIdentity     = flag.String("backend-identity", "", "Root-authorized trust-state backend identity")
		rootPublicFile      = flag.String("production-root-pub-file", "", "Pinned Ed25519 production root public key")
		bindingFile         = flag.String("recovery-authority-binding-file", "", "Root-signed recovery authority binding")
		bindingSigFile      = flag.String("recovery-authority-binding-signature-file", "", "Detached recovery authority binding signature")
		witnessFile         = flag.String("recovery-witness-binding-file", "", "Root-signed recovery witness binding")
		witnessSigFile      = flag.String("recovery-witness-binding-signature-file", "", "Detached recovery witness binding signature")
		privateKeyFile      = flag.String("recovery-authority-key-file", "", "Protected Ed25519 authority key, loaded only by this signer process")
		auditFile           = flag.String("audit-log-file", "", "Private append-only signing audit file on durable storage")
		allowedNamespace    = flag.String("allowed-namespaces", "", "Comma-separated namespaces permitted by this signer instance")
		allowedPrefixes     = flag.String("allowed-namespace-prefixes", "", "Optional restricted namespace prefixes; only kordex-conformance- is supported")
		allowProjected      = flag.Bool("allow-projected-secret-key", false, "Allow protected Kubernetes projected Secret key paths")
	)
	flag.Parse()
	if *initializeAuditDir != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			return errors.New("audit directory initialization must be the only command-line option")
		}
		return truststate.InitializeRecoverySignerAuditDirectory(filepath.Dir(*initializeAuditDir), filepath.Base(*initializeAuditDir))
	}
	if *tlsCertFile == "" || *tlsKeyFile == "" || *clientCAFile == "" || (*allowedSubjects == "" && *allowedSubjectsJSON == "") || *customerID == "" || *backendIdentity == "" ||
		*rootPublicFile == "" || *bindingFile == "" || *bindingSigFile == "" || *witnessFile == "" || *witnessSigFile == "" || *privateKeyFile == "" ||
		*auditFile == "" || *allowedNamespace == "" {
		return errors.New("TLS, exact client identities, root-signed authority and witness bindings, protected signing key, durable audit path, and namespace allowlist are required")
	}
	clientSubjects, err := parseAllowedSubjects(*allowedSubjectsJSON, *allowedSubjects)
	if err != nil {
		return fmt.Errorf("parse authorized signer client identities: %w", err)
	}

	rootPublic, _, err := truststate.LoadPublicKeyFileWithOptions(*rootPublicFile, *allowProjected)
	if err != nil {
		return fmt.Errorf("load production root public key: %w", err)
	}
	bindingBytes, err := truststate.ReadFileProtected(*bindingFile, 64*1024, false, *allowProjected)
	if err != nil {
		return fmt.Errorf("read recovery authority binding: %w", err)
	}
	bindingSignature, err := truststate.ReadFileProtected(*bindingSigFile, 128, false, *allowProjected)
	if err != nil {
		return fmt.Errorf("read recovery authority binding signature: %w", err)
	}
	binding, err := truststate.VerifyRecoveryAuthorityBinding(bindingBytes, bindingSignature, rootPublic, *customerID, *backendIdentity, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("verify recovery authority binding: %w", err)
	}
	privateKey, fingerprint, err := truststate.LoadPrivateKeyFile(*privateKeyFile, *allowProjected)
	if err != nil {
		return fmt.Errorf("load isolated recovery signing key: %w", err)
	}
	if fingerprint != binding.KeyFingerprint {
		return errors.New("recovery signing key does not match root-authorized fingerprint")
	}
	signer, err := truststate.NewEd25519RecoveryEventSigner(privateKey)
	if err != nil {
		return err
	}
	witnessBytes, err := truststate.ReadFileProtected(*witnessFile, 64*1024, false, *allowProjected)
	if err != nil {
		return fmt.Errorf("read recovery witness binding: %w", err)
	}
	witnessSignature, err := truststate.ReadFileProtected(*witnessSigFile, 128, false, *allowProjected)
	if err != nil {
		return fmt.Errorf("read recovery witness binding signature: %w", err)
	}
	witness, err := truststate.VerifyWitnessBinding(witnessBytes, witnessSignature, rootPublic, *customerID, binding.AuthorityID, binding.KeyFingerprint, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("verify recovery witness binding: %w", err)
	}
	validUntil, err := time.Parse(time.RFC3339, binding.ExpiresAt)
	if err != nil {
		return fmt.Errorf("parse recovery authority expiry: %w", err)
	}
	audit, closeAudit, err := truststate.OpenRecoverySignerAuditFile(*auditFile, signer)
	if err != nil {
		return err
	}
	defer func() { _ = closeAudit() }()
	handler, err := truststate.NewRecoverySignerHandler(truststate.RecoverySignerServerConfig{
		AuthorityID: binding.AuthorityID, CustomerID: binding.CustomerID, ClusterID: binding.AuthorityClusterID,
		TrustVersion: binding.TrustVersion, KeyFingerprint: binding.KeyFingerprint, ValidUntil: validUntil,
		WitnessID: witness.WitnessID, AllowedNamespaces: split(*allowedNamespace), AllowedSubjects: clientSubjects,
		AllowedNamespacePrefixes: split(*allowedPrefixes),
		Signer:                   signer, Audit: audit,
	})
	if err != nil {
		return fmt.Errorf("configure recovery signing boundary: %w", err)
	}
	certBytes, err := truststate.ReadFileProtected(*tlsCertFile, 128*1024, false, *allowProjected)
	if err != nil {
		return fmt.Errorf("read signer TLS certificate: %w", err)
	}
	keyBytes, err := truststate.ReadFileProtected(*tlsKeyFile, 128*1024, true, *allowProjected)
	if err != nil {
		return fmt.Errorf("read signer TLS private key: %w", err)
	}
	serverCert, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		return fmt.Errorf("parse signer TLS identity: %w", err)
	}
	caBytes, err := truststate.ReadFileProtected(*clientCAFile, 256*1024, false, *allowProjected)
	if err != nil {
		return fmt.Errorf("read signer client CA bundle: %w", err)
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(caBytes) {
		return errors.New("signer client CA bundle contains no certificates")
	}
	server := &http.Server{
		Addr: *listenAddr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
			Certificates: []tls.Certificate{serverCert}, ClientCAs: clientRoots, ClientAuth: tls.RequireAndVerifyClientCert},
	}
	probeServer := &http.Server{Addr: *probeListenAddr, Handler: truststate.NewRecoverySignerProbeHandler(*auditFile, validUntil),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 10 * time.Second}
	probeListener, err := net.Listen("tcp", *probeListenAddr)
	if err != nil {
		return fmt.Errorf("listen for recovery signer health probes: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		_ = probeServer.Shutdown(shutdownCtx)
	}()
	probeErrors := make(chan error, 1)
	go func() {
		if probeErr := probeServer.Serve(probeListener); probeErr != nil && !errors.Is(probeErr, http.ErrServerClosed) {
			probeErrors <- probeErr
			stop()
		}
	}()
	slog.Info("recovery signing boundary listening", "address", *listenAddr, "authority_id", binding.AuthorityID,
		"key_fingerprint", binding.KeyFingerprint, "witness_id", witness.WitnessID, "namespace_count", len(split(*allowedNamespace)))
	err = server.ListenAndServeTLS("", "")
	select {
	case probeErr := <-probeErrors:
		return fmt.Errorf("recovery signer probe server failed: %w", probeErr)
	default:
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func split(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			result = append(result, item)
		}
	}
	return result
}

func parseAllowedSubjects(jsonValue, legacyCSV string) ([]string, error) {
	if jsonValue != "" && legacyCSV != "" {
		return nil, errors.New("supply one client subject format, not both JSON and CSV")
	}
	if jsonValue == "" {
		return split(legacyCSV), nil
	}
	value, err := truststate.ParseStrictJSON([]byte(jsonValue))
	if err != nil {
		return nil, err
	}
	canonical, err := truststate.CanonicalJSON(value)
	if err != nil || strings.TrimSuffix(string(canonical), "\n") != jsonValue {
		return nil, errors.New("client subject JSON must be canonical")
	}
	var subjects []string
	if err := json.Unmarshal([]byte(jsonValue), &subjects); err != nil || len(subjects) == 0 {
		return nil, errors.New("client subject JSON must be a non-empty string array")
	}
	for _, subject := range subjects {
		if strings.TrimSpace(subject) == "" {
			return nil, errors.New("client subject JSON contains an empty identity")
		}
	}
	return subjects, nil
}
