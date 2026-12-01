package truststate

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

const recoveryBindingProtocol = "kordex-trust-recovery-authority-binding-v2"

// RecoveryAuthorityBinding is a root-signed pin for the independent recovery
// authority. The detached signature covers the canonical JSON bytes exactly.
type RecoveryAuthorityBinding struct {
	TrustVersion       int64
	CustomerID         string
	BackendIdentity    string
	AuthorityID        string
	AuthorityClusterID string
	KeyFingerprint     string
	RootFingerprint    string
	IssuedAt           string
	ExpiresAt          string
}

// VerifyRecoveryAuthorityBinding authenticates and validates a root-signed
// authority designation. It never creates or accepts a local trust-on-first-use
// binding.
func VerifyRecoveryAuthorityBinding(payload, signature []byte, root ed25519.PublicKey, customerID, backendIdentity string, now time.Time) (RecoveryAuthorityBinding, error) {
	var binding RecoveryAuthorityBinding
	if len(root) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return binding, errors.New("recovery authority binding requires a production root and detached Ed25519 signature")
	}
	value, err := ParseStrictJSON(payload)
	if err != nil {
		return binding, fmt.Errorf("parse recovery authority binding: %w", err)
	}
	canonical, err := CanonicalJSON(value)
	if err != nil || string(canonical) != string(payload) {
		return binding, errors.New("recovery authority binding is not canonical JSON")
	}
	fields, ok := value.(map[string]any)
	if !ok || len(fields) != 11 {
		return binding, errors.New("recovery authority binding has an incomplete or unexpected field set")
	}
	schema, schemaOK := asInt64(fields["schemaVersion"])
	protocol, protocolOK := fields["protocolVersion"].(string)
	trustVersion, versionOK := asInt64(fields["trustVersion"])
	binding.TrustVersion = trustVersion
	binding.CustomerID, _ = fields["customerId"].(string)
	binding.BackendIdentity, _ = fields["backendIdentity"].(string)
	binding.AuthorityID, _ = fields["authorityId"].(string)
	binding.AuthorityClusterID, _ = fields["authorityClusterId"].(string)
	binding.KeyFingerprint, _ = fields["keyFingerprint"].(string)
	binding.RootFingerprint, _ = fields["rootFingerprint"].(string)
	binding.IssuedAt, _ = fields["issuedAt"].(string)
	binding.ExpiresAt, _ = fields["expiresAt"].(string)
	rootFP, err := SPKIFingerprint(root)
	if err != nil {
		return binding, err
	}
	if !schemaOK || schema != 2 || !protocolOK || protocol != recoveryBindingProtocol || !versionOK || trustVersion < 1 ||
		binding.CustomerID != customerID || binding.BackendIdentity != backendIdentity ||
		!identityRe.MatchString(binding.AuthorityID) || !ValidPostgresSystemIdentifier(binding.AuthorityClusterID) || !sha256Re.MatchString(binding.KeyFingerprint) || binding.RootFingerprint != rootFP ||
		binding.IssuedAt == "" || binding.ExpiresAt == "" {
		return binding, errors.New("recovery authority binding identity, version, or fingerprint is invalid")
	}
	issued, err := time.Parse(time.RFC3339, binding.IssuedAt)
	if err != nil {
		return binding, errors.New("recovery authority binding issuedAt is invalid")
	}
	expires, err := time.Parse(time.RFC3339, binding.ExpiresAt)
	if err != nil || !expires.After(issued) {
		return binding, errors.New("recovery authority binding expiresAt is invalid")
	}
	if now.Before(issued) || !now.Before(expires) {
		return binding, errors.New("recovery authority binding is not currently valid")
	}
	if !ed25519.Verify(root, payload, signature) {
		return binding, errors.New("recovery authority binding root signature is invalid")
	}
	return binding, nil
}
