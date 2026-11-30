package truststate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	maxKeyFileBytes         = 64 * 1024
	maxProjectedSecretLinks = 8
)

// SPKIFingerprint returns the lowercase SHA-256 hex digest of the Ed25519 public key's
// SubjectPublicKeyInfo DER encoding, matching `openssl pkey -pubin -outform DER | sha256sum`.
func SPKIFingerprint(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", errors.New("invalid Ed25519 public key length")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal Ed25519 public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// ParseEd25519PublicKeyPEM parses a PEM-encoded Ed25519 PUBLIC KEY.
func ParseEd25519PublicKeyPEM(pemBytes []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(bytes.TrimSpace(pemBytes))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || block.Type != "PUBLIC KEY" {
		return nil, errors.New("public key must be a single PEM PUBLIC KEY block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse Ed25519 public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("public key must be Ed25519")
	}
	return pub, nil
}

// LoadPublicKeyFile reads a regular non-symlink Ed25519 PEM public key file.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, string, error) {
	return LoadPublicKeyFileWithOptions(path, false)
}

// LoadPublicKeyFileWithOptions reads an Ed25519 PEM public key file, optionally allowing
// Kubernetes projected Secret/ConfigMap relative symlinks contained within the mount root.
func LoadPublicKeyFileWithOptions(path string, allowProjectedSecret bool) (ed25519.PublicKey, string, error) {
	raw, err := ReadFileProtected(path, maxKeyFileBytes, false, allowProjectedSecret)
	if err != nil {
		return nil, "", err
	}
	pub, err := ParseEd25519PublicKeyPEM(raw)
	if err != nil {
		return nil, "", err
	}
	fp, err := SPKIFingerprint(pub)
	if err != nil {
		return nil, "", err
	}
	return pub, fp, nil
}

// ReadFileProtected reads a regular file safely. When allowProjectedSecret is true,
// relative symlinks inside the mount root (Kubernetes projected Secret/ConfigMap layout)
// are resolved within the mount root before opening with O_NOFOLLOW|O_NONBLOCK.
func ReadFileProtected(path string, limit int64, strictSecretMode bool, allowProjectedSecret bool) ([]byte, error) {
	target := path
	if allowProjectedSecret {
		resolved, err := resolveProjectedSecretPath(path)
		if err != nil {
			return nil, fmt.Errorf("resolve projected secret file: %w", err)
		}
		target = resolved
	}
	return ReadRegularFileNoFollow(target, limit, strictSecretMode, allowProjectedSecret)
}

// LoadPrivateKeyFile reads an Ed25519 private key (PKCS#8 PEM or base64 32-byte seed)
// from a protected regular file using O_NOFOLLOW|O_NONBLOCK.
// When allowProjectedSecret is false, refuses symlinks and any group/other permissions (mode & 0077 != 0).
// When allowProjectedSecret is true, resolves Kubernetes projected Secret relative symlinks within the
// mount root and permits read-only 0440 mode (refusing group-write or any other permissions).
func LoadPrivateKeyFile(path string, allowProjectedSecret bool) (ed25519.PrivateKey, string, error) {
	raw, err := ReadFileProtected(path, maxKeyFileBytes, true, allowProjectedSecret)
	if err != nil {
		return nil, "", err
	}
	priv, err := parseEd25519PrivateKey(raw)
	if err != nil {
		return nil, "", err
	}
	pub := priv.Public().(ed25519.PublicKey)
	fp, err := SPKIFingerprint(pub)
	if err != nil {
		return nil, "", err
	}
	return priv, fp, nil
}

// LoadSecretTokenFile reads a non-empty bearer token from a protected file (0600 or 0440 projected secret).
func LoadSecretTokenFile(path string, allowProjectedSecret bool) (string, error) {
	raw, err := ReadFileProtected(path, 4096, true, allowProjectedSecret)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 16 {
		return "", errors.New("auth token must be at least 16 characters")
	}
	return token, nil
}

func parseEd25519PrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if block, rest := pem.Decode(trimmed); block != nil {
		if len(bytes.TrimSpace(rest)) != 0 || block.Type != "PRIVATE KEY" {
			return nil, errors.New("PEM private key must be a single PKCS#8 PRIVATE KEY block")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok || len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("private key must be Ed25519")
		}
		return priv, nil
	}
	seed, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("private key must be PKCS#8 Ed25519 PEM or base64 32-byte Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ReadRegularFileNoFollow opens path without following symlinks or blocking on FIFOs,
// checks permissions, and confirms file identity did not change while reading.
func ReadRegularFileNoFollow(path string, limit int64, strictSecretMode bool, allowGroupReadOnly bool) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("empty file path")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open regular file %s: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()

	before, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("path must be a regular file")
	}
	perm := before.Mode().Perm()
	if strictSecretMode {
		if allowGroupReadOnly {
			if perm&0o027 != 0 {
				return nil, fmt.Errorf("secret file %s permissions %04o exceed 0440/0640", path, perm)
			}
		} else if perm&0o077 != 0 {
			return nil, fmt.Errorf("secret file %s permissions %04o must not be group/world accessible", path, perm)
		}
	} else if perm&0o022 != 0 {
		return nil, fmt.Errorf("file %s permissions %04o must not be group/world writable", path, perm)
	}
	if before.Size() > limit {
		return nil, fmt.Errorf("file %s exceeds maximum size %d", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file %s exceeds maximum size %d", path, limit)
	}
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	bStat, okB := before.Sys().(*syscall.Stat_t)
	aStat, okA := after.Sys().(*syscall.Stat_t)
	if !okB || !okA || bStat.Dev != aStat.Dev || bStat.Ino != aStat.Ino ||
		before.Size() != after.Size() || int64(len(data)) != before.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("file changed while being read")
	}
	return data, nil
}

func resolveProjectedSecretPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("empty projected secret path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	root := filepath.Clean(filepath.Dir(abs))
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("projected secret mount root must be a real directory")
	}
	current := filepath.Clean(abs)
	links := 0
	for {
		rel, err := filepath.Rel(root, current)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", errors.New("projected secret path escapes mount root")
		}
		parts := strings.Split(rel, string(filepath.Separator))
		walk := root
		restarted := false
		for i, part := range parts {
			walk = filepath.Join(walk, part)
			info, err := os.Lstat(walk)
			if err != nil {
				return "", err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				links++
				if links > maxProjectedSecretLinks {
					return "", errors.New("projected secret has too many symlinks")
				}
				target, err := os.Readlink(walk)
				if err != nil || filepath.IsAbs(target) {
					return "", errors.New("projected secret symlink must be relative")
				}
				target = filepath.Clean(filepath.Join(filepath.Dir(walk), target))
				targetRel, err := filepath.Rel(root, target)
				if err != nil || targetRel == ".." || strings.HasPrefix(targetRel, ".."+string(filepath.Separator)) || filepath.IsAbs(targetRel) {
					return "", errors.New("projected secret symlink escapes mount root")
				}
				current = filepath.Join(append([]string{target}, parts[i+1:]...)...)
				restarted = true
				break
			}
			if i < len(parts)-1 && !info.IsDir() {
				return "", errors.New("projected secret parent is not a directory")
			}
			if i == len(parts)-1 && !info.Mode().IsRegular() {
				return "", errors.New("projected secret target is not a regular file")
			}
		}
		if !restarted {
			return current, nil
		}
	}
}
