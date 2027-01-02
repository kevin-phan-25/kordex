package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"kordex.local/agent/internal/client"
	"kordex.local/agent/internal/connectivitycheck"
	"kordex.local/agent/internal/state"
)

type connectivityTestResolver struct{}

func (connectivityTestResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
}

func TestSelectConnectivityTransportFollowsPersistedHubTransferState(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := state.State{ClusterID: "a9fa8677-6480-4581-8cde-949b6577eb5c", ClusterUID: "cluster-uid", PrivateKey: private}
	env := map[string]string{
		"KORDEX_MTLS_ENABLED":                   "true",
		"KORDEX_CONTROL_PLANE_URL":              "https://source.example.test",
		"KORDEX_MTLS_CLIENT_CERT_FILE":          "/source/client.crt",
		"KORDEX_MTLS_CLIENT_KEY_FILE":           "/source/client.key",
		"KORDEX_MTLS_SERVER_CA_FILE":            "/source/ca.pem",
		"KORDEX_MTLS_SERVER_NAME":               "source.example.test",
		"KORDEX_TRANSFER_MTLS_ENABLED":          "true",
		"KORDEX_TRANSFER_CONTROL_PLANE_URL":     "https://destination.example.test",
		"KORDEX_TRANSFER_MTLS_CLIENT_CERT_FILE": "/destination/client.crt",
		"KORDEX_TRANSFER_MTLS_CLIENT_KEY_FILE":  "/destination/client.key",
		"KORDEX_TRANSFER_MTLS_SERVER_CA_FILE":   "/destination/ca.pem",
		"KORDEX_TRANSFER_MTLS_SERVER_NAME":      "destination.example.test",
	}
	lookup := func(key string) string { return env[key] }

	got, err := selectConnectivityTransport(base, lookup)
	if err != nil || got.Endpoint != env["KORDEX_CONTROL_PLANE_URL"] || got.ServerName != "source.example.test" {
		t.Fatalf("ordinary state did not select source transport: %+v err=%v", got, err)
	}

	transferred := base
	transferred.HubTransferTransport = true
	delete(env, "KORDEX_MTLS_ENABLED") // The retired source endpoint is not required after transfer.
	got, err = selectConnectivityTransport(transferred, lookup)
	if err != nil || got.Endpoint != env["KORDEX_TRANSFER_CONTROL_PLANE_URL"] || got.ServerName != "destination.example.test" || got.ClientCertificateFile != "/destination/client.crt" {
		t.Fatalf("persisted transfer did not select destination mTLS transport: %+v err=%v", got, err)
	}

	recovering := transferred
	recovering.RecoveryPending = true
	recovering.RecoveryOldRegistrationID = "b5978677-6480-4581-8cde-949b6577eb5c"
	started := time.Now().UTC()
	recovering.RecoveryStartedAt = &started
	got, err = selectConnectivityTransport(recovering, lookup)
	if err != nil || got.Endpoint != env["KORDEX_TRANSFER_CONTROL_PLANE_URL"] {
		t.Fatalf("recovery state fell back from authorized transfer transport: %+v err=%v", got, err)
	}

	delete(env, "KORDEX_TRANSFER_CONTROL_PLANE_URL")
	if _, err = selectConnectivityTransport(transferred, lookup); err == nil {
		t.Fatal("missing destination endpoint silently fell back to the retired source transport")
	}
	invalid := transferred
	invalid.PrivateKey = nil
	if _, err = selectConnectivityTransport(invalid, lookup); err == nil {
		t.Fatal("invalid persisted identity was accepted for connectivity diagnostics")
	}
}

func TestTransferredConnectivityCheckUsesUnavailableDestinationWithoutFallback(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := state.State{ClusterID: "a9fa8677-6480-4581-8cde-949b6577eb5c", ClusterUID: "cluster-uid", PrivateKey: private, HubTransferTransport: true}
	env := map[string]string{
		"KORDEX_CONTROL_PLANE_URL":              "https://retired-source.example.test:443",
		"KORDEX_MTLS_ENABLED":                   "true",
		"KORDEX_MTLS_CLIENT_CERT_FILE":          "/source/cert",
		"KORDEX_MTLS_CLIENT_KEY_FILE":           "/source/key",
		"KORDEX_MTLS_SERVER_CA_FILE":            "/source/ca",
		"KORDEX_MTLS_SERVER_NAME":               "retired-source.example.test",
		"KORDEX_TRANSFER_MTLS_ENABLED":          "true",
		"KORDEX_TRANSFER_CONTROL_PLANE_URL":     "https://active-destination.example.test:443",
		"KORDEX_TRANSFER_MTLS_CLIENT_CERT_FILE": "/destination/cert",
		"KORDEX_TRANSFER_MTLS_CLIENT_KEY_FILE":  "/destination/key",
		"KORDEX_TRANSFER_MTLS_SERVER_CA_FILE":   "/destination/ca",
		"KORDEX_TRANSFER_MTLS_SERVER_NAME":      "active-destination.example.test",
	}
	settings, err := selectConnectivityTransport(identity, func(key string) string { return env[key] })
	if err != nil || settings.Endpoint != env["KORDEX_TRANSFER_CONTROL_PLANE_URL"] {
		t.Fatalf("transfer diagnostics did not select the active destination: %+v err=%v", settings, err)
	}
	mtls := disposableConnectivityMTLS(t)
	var dialTarget string
	result := connectivitycheck.Check(context.Background(), connectivitycheck.Config{
		Endpoint: settings.Endpoint, ClusterID: identity.ClusterID, Identity: identity, MTLS: mtls,
		AllowedCIDRs: []string{"10.20.30.0/24"}, Timeout: time.Second,
	}, connectivitycheck.Dependencies{
		Resolver: connectivityTestResolver{},
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			dialTarget = address
			return nil, &net.OpError{Op: "dial", Net: network, Addr: nil, Err: syscall.ECONNREFUSED}
		},
	})
	if result.Status != "relay_unreachable" || result.Endpoint != env["KORDEX_TRANSFER_CONTROL_PLANE_URL"] || dialTarget != "10.20.30.40:443" {
		t.Fatalf("unavailable destination was hidden by a source fallback: result=%+v dial=%s", result, dialTarget)
	}
}

func disposableConnectivityMTLS(t *testing.T) client.MTLSConfig {
	t.Helper()
	now := time.Now()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable Test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Disposable Agent"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caTemplate, clientPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	clientKeyDER, err := x509.MarshalPKCS8PrivateKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return client.MTLSConfig{
		ClientCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
		ClientKeyPEM:         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKeyDER}),
		ServerCAPEM:          pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		ServerName:           "active-destination.example.test",
	}
}
