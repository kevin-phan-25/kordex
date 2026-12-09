// Command smoke_oidc_issuer provides signed, short-lived OIDC ID tokens for
// the real control-plane verifier in the disposable maintenance smoke test.
// It listens only on loopback and is not a product authentication service.
package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "loopback listen address")
	issuer := flag.String("issuer", "", "exact HTTPS issuer URL")
	cert := flag.String("cert", "", "TLS certificate file")
	keyFile := flag.String("key", "", "TLS private key file")
	audience := flag.String("audience", "kordex-api", "ID-token audience")
	flag.Parse()
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || (host != "127.0.0.1" && host != "localhost") || !strings.HasPrefix(*issuer, "https://") || *cert == "" || *keyFile == "" {
		log.Fatal("issuer requires loopback HTTPS and certificate files")
	}
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal("generate test signing key")
	}
	server := &issuerServer{issuer: *issuer, audience: *audience, signer: signer}
	mux := http.NewServeMux()
	mux.HandleFunc(path(*issuer, "/.well-known/openid-configuration"), server.discovery)
	mux.HandleFunc(path(*issuer, "/keys"), server.jwks)
	mux.HandleFunc(path(*issuer, "/test-token"), server.issue)
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal("listen on loopback")
	}
	log.Printf("disposable OIDC issuer ready at %s", *issuer)
	httpServer := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.ServeTLS(listener, *cert, *keyFile) }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(signals)
	select {
	case err = <-serveErr:
		if err != nil && err != http.ErrServerClosed {
			log.Fatal("serve disposable OIDC issuer")
		}
	case <-signals:
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err = httpServer.Shutdown(ctx); err != nil {
			log.Fatal("gracefully stop disposable OIDC issuer")
		}
		if err = <-serveErr; err != http.ErrServerClosed {
			log.Fatal("disposable OIDC issuer did not stop cleanly")
		}
	}
}

func path(issuer, suffix string) string {
	parsed, err := url.Parse(issuer)
	if err != nil {
		return "invalid-issuer-path"
	}
	return strings.TrimRight(parsed.EscapedPath(), "/") + suffix
}

type issuerServer struct {
	issuer   string
	audience string
	signer   *rsa.PrivateKey
}

func (s *issuerServer) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"issuer": s.issuer, "jwks_uri": strings.TrimRight(s.issuer, "/") + "/keys",
		"authorization_endpoint":                strings.TrimRight(s.issuer, "/") + "/authorize",
		"token_endpoint":                        strings.TrimRight(s.issuer, "/") + "/token",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"response_types_supported":              []string{"code"}, "subject_types_supported": []string{"public"},
	})
}

func (s *issuerServer) jwks(w http.ResponseWriter, _ *http.Request) {
	e := big.NewInt(int64(s.signer.PublicKey.E)).Bytes()
	writeJSON(w, map[string]any{"keys": []any{map[string]string{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "smoke-issuer-key",
		"n": base64.RawURLEncoding.EncodeToString(s.signer.PublicKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(e),
	}}})
}

func (s *issuerServer) issue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	subject := r.URL.Query().Get("subject")
	if subject == "" || len(subject) > 255 || strings.TrimSpace(subject) != subject {
		http.Error(w, "invalid subject", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "smoke-issuer-key", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{"iss": s.issuer, "sub": subject, "aud": s.audience,
		"azp": s.audience, "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "jti": fmt.Sprintf("%d", now.UnixNano())})
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.signer, crypto.SHA256, digest[:])
	if err != nil {
		http.Error(w, "token signing failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"id_token": input + "." + base64.RawURLEncoding.EncodeToString(signature)})
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(value)
}
