package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kordex.local/api/protocol"
)

func TestCreateKeyPairWritesMatchingProtectedSeedAndTrustBundle(t *testing.T) {
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "maintenance.seed")
	publicPath := filepath.Join(dir, "keys.json")
	if err := createKeyPair(privatePath, publicPath); err != nil {
		t.Fatal(err)
	}

	privateInfo, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal("private seed missing:", err)
	}
	if privateInfo.Mode().Perm()&0077 != 0 {
		t.Fatalf("private seed permissions = %04o", privateInfo.Mode().Perm())
	}
	seedText, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(seedText)))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("private seed encoding invalid: length=%d error=%v", len(seed), err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)

	trustData, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal("public trust bundle missing:", err)
	}
	var trust map[string]string
	if err := json.Unmarshal(trustData, &trust); err != nil || len(trust) != 1 {
		t.Fatalf("public trust bundle invalid: keys=%d error=%v", len(trust), err)
	}
	for keyID, encoded := range trust {
		publicKey, err := protocol.DecodeKey(encoded)
		if err != nil {
			t.Fatal("decode public trust key:", err)
		}
		if keyID != protocol.KeyID(publicKey) || !publicKey.Equal(privateKey.Public()) {
			t.Fatal("public trust key does not match the private seed")
		}
		message := []byte("kordex key provisioning test")
		if !ed25519.Verify(publicKey, message, ed25519.Sign(privateKey, message)) {
			t.Fatal("generated signing key failed verification")
		}
	}
}

func TestCreateKeyPairDoesNotLeavePrivateSeedWhenPublicPathExists(t *testing.T) {
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "maintenance.seed")
	publicPath := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(publicPath, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := createKeyPair(privatePath, publicPath); err == nil {
		t.Fatal("existing public trust bundle was overwritten")
	}
	if _, err := os.Lstat(privatePath); !os.IsNotExist(err) {
		t.Fatalf("orphan private seed exists after rejected provisioning: %v", err)
	}
	if got, err := os.ReadFile(publicPath); err != nil || string(got) != "existing" {
		t.Fatalf("existing public bundle changed: %q error=%v", got, err)
	}
}

func TestCreateKeyPairRemovesPrivateSeedWhenPublicDestinationCannotBeCreated(t *testing.T) {
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "maintenance.seed")
	publicPath := filepath.Join(dir, "missing", "keys.json")
	if err := createKeyPair(privatePath, publicPath); err == nil {
		t.Fatal("key generation unexpectedly succeeded without the public destination directory")
	}
	if _, err := os.Lstat(privatePath); !os.IsNotExist(err) {
		t.Fatalf("private seed remains without its public trust bundle: %v", err)
	}
}
