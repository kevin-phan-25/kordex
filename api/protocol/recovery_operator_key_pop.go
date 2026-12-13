package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

const RecoveryOperatorKeyPoPDomain = "kordex-recovery-operator-key-pop-v1"

// RecoveryOperatorKeyProofOfPossession binds a replacement recovery operator
// public key to the exact cluster, old key, target generation, and request ID.
// Signing this payload with the replacement private key proves possession of
// the new key before rotation is accepted.
type RecoveryOperatorKeyProofOfPossession struct {
	Version        string `json:"version"`
	Domain         string `json:"domain"`
	OrganizationID string `json:"organizationId"`
	ClusterID      string `json:"clusterId"`
	OldKeyID       string `json:"oldKeyId"`
	NewKeyID       string `json:"newKeyId"`
	NewGeneration  int64  `json:"newGeneration"`
	RequestID      string `json:"requestId"`
}

func canonicalRecoveryKeyPoPBytes(p RecoveryOperatorKeyProofOfPossession) ([]byte, error) {
	if p.Version != Version || p.Domain != RecoveryOperatorKeyPoPDomain ||
		!ValidUUID(p.OrganizationID) || !ValidUUID(p.ClusterID) ||
		len(p.OldKeyID) != 64 || len(p.NewKeyID) != 64 || p.OldKeyID == p.NewKeyID ||
		p.NewGeneration < 2 || strings.TrimSpace(p.RequestID) == "" {
		return nil, fmt.Errorf("invalid recovery operator key proof-of-possession payload")
	}
	return json.Marshal(p)
}

// SignRecoveryOperatorKeyPoP produces a base64 Ed25519 signature proving
// possession of the replacement recovery operator private key.
func SignRecoveryOperatorKeyPoP(p RecoveryOperatorKeyProofOfPossession, newPrivate ed25519.PrivateKey) (string, error) {
	if len(newPrivate) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid Ed25519 private key")
	}
	p.Version = Version
	p.Domain = RecoveryOperatorKeyPoPDomain
	raw, err := canonicalRecoveryKeyPoPBytes(p)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(newPrivate, raw)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyRecoveryOperatorKeyPoP verifies a base64 Ed25519 proof-of-possession
// signature against the replacement public key.
func VerifyRecoveryOperatorKeyPoP(p RecoveryOperatorKeyProofOfPossession, signatureB64 string, newPublic ed25519.PublicKey) error {
	if len(newPublic) != ed25519.PublicKeySize || KeyID(newPublic) != p.NewKeyID {
		return fmt.Errorf("replacement public key mismatch")
	}
	p.Version = Version
	p.Domain = RecoveryOperatorKeyPoPDomain
	raw, err := canonicalRecoveryKeyPoPBytes(p)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid proof-of-possession signature encoding")
	}
	if !ed25519.Verify(newPublic, raw, sig) {
		return fmt.Errorf("proof-of-possession signature verification failed")
	}
	return nil
}
