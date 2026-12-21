package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"time"
)

const (
	RegistrationTransferVersion       = "v2"
	RegistrationTransferTwoPerson     = "two_person"
	RegistrationTransferSingleOwner   = "single_owner"
	RegistrationTransferReleaseDomain = "kordex.registration-transfer-release.v2\n"
	RegistrationTransferConsentDomain = "kordex.registration-transfer-operator-consent.v2\n"
	RegistrationTransferAuthDomain    = "kordex.registration-transfer-authorization.v2\n"
	RegistrationTransferMaxLifetime   = 24 * time.Hour
	RegistrationTransferAuthLifetime  = 5 * time.Minute
	RegistrationTransferReceiptDomain = "kordex.registration-transfer-receipt.v2\n"
)

// RegistrationTransferRelease is the source Hub's one-time statement that it
// atomically relinquished a permanent cluster registration to one exact
// destination. The source service may issue it only after its durable
// relinquishment transaction has revoked the old identity and blocked further
// authorization. A valid signature alone does not change cluster authority.
type RegistrationTransferRelease struct {
	Version                   string    `json:"version"`
	ApprovalPolicy            string    `json:"approvalPolicy"`
	InitiatedBy               string    `json:"initiatedBy"`
	ApprovedBy                string    `json:"approvedBy"`
	TransferID                string    `json:"transferId"`
	SourceHubKeyID            string    `json:"sourceHubKeyId"`
	DestinationHubKeyID       string    `json:"destinationHubKeyId"`
	ManagedClusterID          string    `json:"managedClusterId"`
	ClusterUID                string    `json:"clusterUid"`
	OldRegistrationID         string    `json:"oldRegistrationId"`
	OldIdentityKeyID          string    `json:"oldIdentityKeyId"`
	OldIdentityPublicKey      string    `json:"oldIdentityPublicKey"`
	NewRegistrationID         string    `json:"newRegistrationId"`
	NewIdentityKeyID          string    `json:"newIdentityKeyId"`
	NewIdentityPublicKey      string    `json:"newIdentityPublicKey"`
	RecoveryOperatorKeyID     string    `json:"recoveryOperatorKeyId"`
	RecoveryOperatorPublicKey string    `json:"recoveryOperatorPublicKey"`
	SourceRetirementID        string    `json:"sourceRetirementId"`
	FencingGeneration         int64     `json:"fencingGeneration"`
	OperationDigest           string    `json:"operationDigest"`
	ActiveOperationCount      int       `json:"activeOperationCount"`
	ActiveReservationCount    int       `json:"activeReservationCount"`
	IssuedAt                  time.Time `json:"issuedAt"`
	ExpiresAt                 time.Time `json:"expiresAt"`
}

type SignedRegistrationTransferRelease struct {
	Release   RegistrationTransferRelease `json:"release"`
	Signature string                      `json:"signature"`
}

// RegistrationTransferOperatorConsent is the local Operator's independent
// acceptance of the source release. It binds consent to the actual Kubernetes
// UID, current protected Lease holder and fencing value, current Lease
// resourceVersion, and a fresh local quiescence snapshot.
type RegistrationTransferOperatorConsent struct {
	Version                string    `json:"version"`
	TransferID             string    `json:"transferId"`
	ReleaseDigest          string    `json:"releaseDigest"`
	ManagedClusterID       string    `json:"managedClusterId"`
	ClusterUID             string    `json:"clusterUid"`
	ObservedHolderID       string    `json:"observedHolderId"`
	LeaseResourceVersion   string    `json:"leaseResourceVersion"`
	FencingGeneration      int64     `json:"fencingGeneration"`
	OperationDigest        string    `json:"operationDigest"`
	ActiveOperationCount   int       `json:"activeOperationCount"`
	ActiveReservationCount int       `json:"activeReservationCount"`
	ObservedAt             time.Time `json:"observedAt"`
}

type SignedRegistrationTransferOperatorConsent struct {
	Consent   RegistrationTransferOperatorConsent `json:"consent"`
	Signature string                              `json:"signature"`
}

// RegistrationTransferAuthorization is the destination Hub's short-lived
// command to move the local Lease to exactly one fresh destination identity.
// The local Operator remains the only writer allowed to apply it.
type RegistrationTransferAuthorization struct {
	Version              string    `json:"version"`
	ApprovalPolicy       string    `json:"approvalPolicy"`
	ImportedBy           string    `json:"importedBy"`
	AuthorizedBy         string    `json:"authorizedBy"`
	TransferID           string    `json:"transferId"`
	DestinationHubKeyID  string    `json:"destinationHubKeyId"`
	ReleaseDigest        string    `json:"releaseDigest"`
	ConsentDigest        string    `json:"consentDigest"`
	ManagedClusterID     string    `json:"managedClusterId"`
	ClusterUID           string    `json:"clusterUid"`
	OldRegistrationID    string    `json:"oldRegistrationId"`
	NewRegistrationID    string    `json:"newRegistrationId"`
	NewIdentityKeyID     string    `json:"newIdentityKeyId"`
	NewIdentityPublicKey string    `json:"newIdentityPublicKey"`
	LeaseResourceVersion string    `json:"leaseResourceVersion"`
	ExpectedFencing      int64     `json:"expectedFencingGeneration"`
	DestinationFencing   int64     `json:"destinationFencingGeneration"`
	NewFencing           int64     `json:"newFencingGeneration"`
	OperationDigest      string    `json:"operationDigest"`
	IssuedAt             time.Time `json:"issuedAt"`
	ExpiresAt            time.Time `json:"expiresAt"`
}

type SignedRegistrationTransferAuthorization struct {
	Authorization RegistrationTransferAuthorization `json:"authorization"`
	Signature     string                            `json:"signature"`
}

// RegistrationTransferOperatorReceipt proves that the local Operator applied
// the destination Hub's authorization to the exact Lease and fencing state.
type RegistrationTransferOperatorReceipt struct {
	Version                      string    `json:"version"`
	TransferID                   string    `json:"transferId"`
	AuthorizationDigest          string    `json:"authorizationDigest"`
	ManagedClusterID             string    `json:"managedClusterId"`
	ClusterUID                   string    `json:"clusterUid"`
	OldRegistrationID            string    `json:"oldRegistrationId"`
	NewRegistrationID            string    `json:"newRegistrationId"`
	ExpectedLeaseResourceVersion string    `json:"expectedLeaseResourceVersion"`
	LeaseResourceVersion         string    `json:"leaseResourceVersion"`
	ExpectedFencingGeneration    int64     `json:"expectedFencingGeneration"`
	FencingGeneration            int64     `json:"fencingGeneration"`
	OperationDigest              string    `json:"operationDigest"`
	TransferredAt                time.Time `json:"transferredAt"`
	KeyID                        string    `json:"keyId"`
}

type SignedRegistrationTransferOperatorReceipt struct {
	Receipt   RegistrationTransferOperatorReceipt `json:"receipt"`
	Signature string                              `json:"signature"`
}

func (r RegistrationTransferOperatorReceipt) Validate() bool {
	return r.Version == RegistrationTransferVersion && ValidUUID(r.TransferID) && validDigest(r.AuthorizationDigest) &&
		ValidUUID(r.ManagedClusterID) && r.ClusterUID != "" && len(r.ClusterUID) <= 128 &&
		ValidUUID(r.OldRegistrationID) && ValidUUID(r.NewRegistrationID) && r.OldRegistrationID != r.NewRegistrationID &&
		r.ExpectedLeaseResourceVersion != "" && len(r.ExpectedLeaseResourceVersion) <= 64 &&
		r.LeaseResourceVersion != "" && len(r.LeaseResourceVersion) <= 64 && r.LeaseResourceVersion != r.ExpectedLeaseResourceVersion &&
		r.ExpectedFencingGeneration >= 0 && r.ExpectedFencingGeneration < math.MaxInt64 && r.FencingGeneration > r.ExpectedFencingGeneration &&
		validDigest(r.OperationDigest) && !r.TransferredAt.IsZero() && validDigest(r.KeyID)
}

func RegistrationTransferAuthorizationDigest(auth SignedRegistrationTransferAuthorization) (string, error) {
	encoded, err := json.Marshal(auth)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func SignRegistrationTransferOperatorReceipt(receipt RegistrationTransferOperatorReceipt, key ed25519.PrivateKey) (SignedRegistrationTransferOperatorReceipt, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRegistrationTransferOperatorReceipt{}, fmt.Errorf("invalid operator transfer receipt key")
	}
	receipt.Version = RegistrationTransferVersion
	receipt.KeyID = KeyID(key.Public().(ed25519.PublicKey))
	if !receipt.Validate() {
		return SignedRegistrationTransferOperatorReceipt{}, fmt.Errorf("invalid operator transfer receipt")
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return SignedRegistrationTransferOperatorReceipt{}, err
	}
	return SignedRegistrationTransferOperatorReceipt{Receipt: receipt, Signature: Proof(key, append([]byte(RegistrationTransferReceiptDomain), encoded...))}, nil
}

func VerifyRegistrationTransferOperatorReceipt(signed SignedRegistrationTransferOperatorReceipt, public ed25519.PublicKey) error {
	r := signed.Receipt
	if len(public) != ed25519.PublicKeySize || r.KeyID != KeyID(public) || !r.Validate() {
		return fmt.Errorf("invalid operator transfer receipt")
	}
	encoded, err := json.Marshal(r)
	if err != nil || len(signed.Signature) != 86 || !VerifyProof(public, append([]byte(RegistrationTransferReceiptDomain), encoded...), signed.Signature) {
		return fmt.Errorf("invalid operator transfer receipt signature")
	}
	return nil
}

func (r RegistrationTransferRelease) ValidateAt(now time.Time) error {
	oldKey, err := DecodeKey(r.OldIdentityPublicKey)
	if err != nil || KeyID(oldKey) != r.OldIdentityKeyID {
		return fmt.Errorf("invalid source agent identity")
	}
	newKey, err := DecodeKey(r.NewIdentityPublicKey)
	if err != nil || KeyID(newKey) != r.NewIdentityKeyID || r.NewIdentityKeyID == r.OldIdentityKeyID {
		return fmt.Errorf("invalid destination agent identity")
	}
	operatorKey, err := DecodeKey(r.RecoveryOperatorPublicKey)
	if err != nil || KeyID(operatorKey) != r.RecoveryOperatorKeyID {
		return fmt.Errorf("invalid local operator identity")
	}
	if r.Version != RegistrationTransferVersion || !validTransferApproval(r.ApprovalPolicy) || len(r.InitiatedBy) == 0 || len(r.InitiatedBy) > 255 || len(r.ApprovedBy) == 0 || len(r.ApprovedBy) > 255 ||
		(r.ApprovalPolicy == RegistrationTransferTwoPerson && r.InitiatedBy == r.ApprovedBy) ||
		!ValidUUID(r.TransferID) || !ValidUUID(r.SourceRetirementID) ||
		!ValidUUID(r.ManagedClusterID) || !ValidUUID(r.OldRegistrationID) || !ValidUUID(r.NewRegistrationID) ||
		r.OldRegistrationID == r.NewRegistrationID || !validDigest(r.SourceHubKeyID) || !validDigest(r.DestinationHubKeyID) ||
		len(r.SourceHubKeyID) > 128 || len(r.DestinationHubKeyID) > 128 || r.SourceHubKeyID == r.DestinationHubKeyID ||
		r.ClusterUID == "" || len(r.ClusterUID) > 128 || r.FencingGeneration < 0 ||
		!validDigest(r.OperationDigest) || r.FencingGeneration == math.MaxInt64 || r.ActiveOperationCount != 0 || r.ActiveReservationCount != 0 ||
		r.IssuedAt.IsZero() || r.ExpiresAt.IsZero() || !r.ExpiresAt.After(r.IssuedAt) ||
		r.ExpiresAt.Sub(r.IssuedAt) > RegistrationTransferMaxLifetime ||
		r.IssuedAt.After(now.Add(ClockSkew)) || !now.Before(r.ExpiresAt) {
		return fmt.Errorf("invalid or expired registration transfer release")
	}
	return nil
}

func SignRegistrationTransferRelease(release RegistrationTransferRelease, key ed25519.PrivateKey) (SignedRegistrationTransferRelease, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRegistrationTransferRelease{}, fmt.Errorf("invalid source Hub signing key")
	}
	release.Version = RegistrationTransferVersion
	release.SourceHubKeyID = KeyID(key.Public().(ed25519.PublicKey))
	if err := release.ValidateAt(release.IssuedAt); err != nil {
		return SignedRegistrationTransferRelease{}, err
	}
	encoded, err := json.Marshal(release)
	if err != nil {
		return SignedRegistrationTransferRelease{}, err
	}
	return SignedRegistrationTransferRelease{Release: release, Signature: Proof(key, append([]byte(RegistrationTransferReleaseDomain), encoded...))}, nil
}

func VerifyRegistrationTransferRelease(signed SignedRegistrationTransferRelease, trustedSource ed25519.PublicKey, destinationHubKeyID string, now time.Time) error {
	if len(trustedSource) != ed25519.PublicKeySize || signed.Release.SourceHubKeyID != KeyID(trustedSource) {
		return fmt.Errorf("untrusted source Hub identity")
	}
	if destinationHubKeyID == "" || signed.Release.DestinationHubKeyID != destinationHubKeyID {
		return fmt.Errorf("registration transfer targets a different destination Hub")
	}
	if err := signed.Release.ValidateAt(now); err != nil {
		return err
	}
	encoded, err := json.Marshal(signed.Release)
	if err != nil || len(signed.Signature) != 86 || !VerifyProof(trustedSource, append([]byte(RegistrationTransferReleaseDomain), encoded...), signed.Signature) {
		return fmt.Errorf("invalid source Hub registration transfer signature")
	}
	return nil
}

func RegistrationTransferReleaseDigest(signed SignedRegistrationTransferRelease) (string, error) {
	encoded, err := json.Marshal(signed)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func (c RegistrationTransferOperatorConsent) ValidateAgainst(release RegistrationTransferRelease, now time.Time) error {
	if c.Version != RegistrationTransferVersion || c.TransferID != release.TransferID || c.ManagedClusterID != release.ManagedClusterID ||
		c.ClusterUID != release.ClusterUID || c.ObservedHolderID != release.OldRegistrationID ||
		c.LeaseResourceVersion == "" || len(c.LeaseResourceVersion) > 64 || c.FencingGeneration != release.FencingGeneration ||
		c.OperationDigest != release.OperationDigest || !validDigest(c.OperationDigest) ||
		c.ActiveOperationCount != 0 || c.ActiveReservationCount != 0 || c.ObservedAt.IsZero() ||
		c.ObservedAt.Before(release.IssuedAt.Add(-ClockSkew)) || !c.ObservedAt.Before(release.ExpiresAt) ||
		c.ObservedAt.After(now.Add(ClockSkew)) || now.Sub(c.ObservedAt) > RegistrationTransferMaxLifetime {
		return fmt.Errorf("local operator did not verify a matching quiescent source Lease")
	}
	return nil
}

func SignRegistrationTransferOperatorConsent(release SignedRegistrationTransferRelease, consent RegistrationTransferOperatorConsent, key ed25519.PrivateKey, trustedSource ed25519.PublicKey, destinationHubKeyID string, now time.Time) (SignedRegistrationTransferOperatorConsent, error) {
	if len(key) != ed25519.PrivateKeySize || KeyID(key.Public().(ed25519.PublicKey)) != release.Release.RecoveryOperatorKeyID {
		return SignedRegistrationTransferOperatorConsent{}, fmt.Errorf("local operator signer does not match source release")
	}
	if err := VerifyRegistrationTransferRelease(release, trustedSource, destinationHubKeyID, now); err != nil {
		return SignedRegistrationTransferOperatorConsent{}, err
	}
	consent.Version = RegistrationTransferVersion
	var err error
	consent.ReleaseDigest, err = RegistrationTransferReleaseDigest(release)
	if err != nil {
		return SignedRegistrationTransferOperatorConsent{}, err
	}
	if err := consent.ValidateAgainst(release.Release, now); err != nil {
		return SignedRegistrationTransferOperatorConsent{}, err
	}
	encoded, err := json.Marshal(consent)
	if err != nil {
		return SignedRegistrationTransferOperatorConsent{}, err
	}
	return SignedRegistrationTransferOperatorConsent{Consent: consent, Signature: Proof(key, append([]byte(RegistrationTransferConsentDomain), encoded...))}, nil
}

func VerifyRegistrationTransferOperatorConsent(release SignedRegistrationTransferRelease, consent SignedRegistrationTransferOperatorConsent, trustedSource ed25519.PublicKey, destinationHubKeyID string, now time.Time) error {
	if err := VerifyRegistrationTransferRelease(release, trustedSource, destinationHubKeyID, now); err != nil {
		return err
	}
	operatorKey, err := DecodeKey(release.Release.RecoveryOperatorPublicKey)
	if err != nil || KeyID(operatorKey) != release.Release.RecoveryOperatorKeyID {
		return fmt.Errorf("invalid local Operator key")
	}
	releaseDigest, err := RegistrationTransferReleaseDigest(release)
	if err != nil || consent.Consent.ReleaseDigest != releaseDigest {
		return fmt.Errorf("Operator consent does not bind the source release")
	}
	if err = consent.Consent.ValidateAgainst(release.Release, now); err != nil {
		return err
	}
	encoded, err := json.Marshal(consent.Consent)
	if err != nil || len(consent.Signature) != 86 || !VerifyProof(operatorKey, append([]byte(RegistrationTransferConsentDomain), encoded...), consent.Signature) {
		return fmt.Errorf("invalid local Operator transfer consent")
	}
	return nil
}

func RegistrationTransferConsentDigest(consent SignedRegistrationTransferOperatorConsent) (string, error) {
	encoded, err := json.Marshal(consent)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func (a RegistrationTransferAuthorization) ValidateAgainst(release SignedRegistrationTransferRelease, consent SignedRegistrationTransferOperatorConsent, now time.Time) error {
	releaseDigest, err := RegistrationTransferReleaseDigest(release)
	if err != nil {
		return err
	}
	consentDigest, err := RegistrationTransferConsentDigest(consent)
	if err != nil {
		return err
	}
	newKey, err := DecodeKey(a.NewIdentityPublicKey)
	if err != nil || KeyID(newKey) != a.NewIdentityKeyID {
		return fmt.Errorf("invalid destination Agent identity")
	}
	if a.Version != RegistrationTransferVersion || !validTransferApproval(a.ApprovalPolicy) || len(a.ImportedBy) == 0 || len(a.ImportedBy) > 255 || len(a.AuthorizedBy) == 0 || len(a.AuthorizedBy) > 255 ||
		(a.ApprovalPolicy == RegistrationTransferTwoPerson && a.ImportedBy == a.AuthorizedBy) ||
		a.TransferID != release.Release.TransferID || a.DestinationHubKeyID != release.Release.DestinationHubKeyID ||
		a.ReleaseDigest != releaseDigest || a.ConsentDigest != consentDigest ||
		a.ManagedClusterID != release.Release.ManagedClusterID || a.ClusterUID != release.Release.ClusterUID ||
		a.OldRegistrationID != release.Release.OldRegistrationID || a.NewRegistrationID != release.Release.NewRegistrationID ||
		a.NewIdentityKeyID != release.Release.NewIdentityKeyID || a.NewIdentityPublicKey != release.Release.NewIdentityPublicKey ||
		a.LeaseResourceVersion != consent.Consent.LeaseResourceVersion || a.ExpectedFencing != release.Release.FencingGeneration ||
		a.DestinationFencing < 0 || a.DestinationFencing == math.MaxInt64 || a.NewFencing != max(a.ExpectedFencing, a.DestinationFencing)+1 || a.OperationDigest != release.Release.OperationDigest ||
		a.IssuedAt.IsZero() || a.ExpiresAt.IsZero() || !a.ExpiresAt.After(a.IssuedAt) ||
		a.ExpiresAt.Sub(a.IssuedAt) > RegistrationTransferAuthLifetime || a.ExpiresAt.After(release.Release.ExpiresAt) ||
		a.IssuedAt.Before(consent.Consent.ObservedAt.Add(-ClockSkew)) || a.IssuedAt.After(now.Add(ClockSkew)) || !now.Before(a.ExpiresAt) {
		return fmt.Errorf("invalid or expired destination transfer authorization")
	}
	return nil
}

func SignRegistrationTransferAuthorization(auth RegistrationTransferAuthorization, release SignedRegistrationTransferRelease, consent SignedRegistrationTransferOperatorConsent, key ed25519.PrivateKey, trustedSource ed25519.PublicKey, now time.Time) (SignedRegistrationTransferAuthorization, error) {
	if len(key) != ed25519.PrivateKeySize || KeyID(key.Public().(ed25519.PublicKey)) != release.Release.DestinationHubKeyID {
		return SignedRegistrationTransferAuthorization{}, fmt.Errorf("destination Hub signer does not match transfer target")
	}
	if err := VerifyRegistrationTransferOperatorConsent(release, consent, trustedSource, release.Release.DestinationHubKeyID, now); err != nil {
		return SignedRegistrationTransferAuthorization{}, err
	}
	auth.Version = RegistrationTransferVersion
	auth.DestinationHubKeyID = release.Release.DestinationHubKeyID
	auth.ReleaseDigest, _ = RegistrationTransferReleaseDigest(release)
	auth.ConsentDigest, _ = RegistrationTransferConsentDigest(consent)
	auth.TransferID = release.Release.TransferID
	auth.ManagedClusterID = release.Release.ManagedClusterID
	auth.ClusterUID = release.Release.ClusterUID
	auth.OldRegistrationID = release.Release.OldRegistrationID
	auth.NewRegistrationID = release.Release.NewRegistrationID
	auth.NewIdentityKeyID = release.Release.NewIdentityKeyID
	auth.NewIdentityPublicKey = release.Release.NewIdentityPublicKey
	auth.ExpectedFencing = release.Release.FencingGeneration
	if auth.DestinationFencing < 0 || auth.DestinationFencing == math.MaxInt64 {
		return SignedRegistrationTransferAuthorization{}, fmt.Errorf("invalid destination fencing generation")
	}
	auth.NewFencing = max(auth.ExpectedFencing, auth.DestinationFencing) + 1
	auth.OperationDigest = release.Release.OperationDigest
	if err := auth.ValidateAgainst(release, consent, now); err != nil {
		return SignedRegistrationTransferAuthorization{}, err
	}
	encoded, err := json.Marshal(auth)
	if err != nil {
		return SignedRegistrationTransferAuthorization{}, err
	}
	return SignedRegistrationTransferAuthorization{Authorization: auth, Signature: Proof(key, append([]byte(RegistrationTransferAuthDomain), encoded...))}, nil
}

func VerifyRegistrationTransferAuthorization(auth SignedRegistrationTransferAuthorization, release SignedRegistrationTransferRelease, consent SignedRegistrationTransferOperatorConsent, trustedDestination ed25519.PublicKey, trustedSource ed25519.PublicKey, now time.Time) error {
	if len(trustedDestination) != ed25519.PublicKeySize || KeyID(trustedDestination) != release.Release.DestinationHubKeyID {
		return fmt.Errorf("untrusted destination Hub identity")
	}
	if err := VerifyRegistrationTransferOperatorConsent(release, consent, trustedSource, KeyID(trustedDestination), now); err != nil {
		return err
	}
	if err := auth.Authorization.ValidateAgainst(release, consent, now); err != nil {
		return err
	}
	encoded, err := json.Marshal(auth.Authorization)
	if err != nil || len(auth.Signature) != 86 || !VerifyProof(trustedDestination, append([]byte(RegistrationTransferAuthDomain), encoded...), auth.Signature) {
		return fmt.Errorf("invalid destination Hub transfer authorization")
	}
	return nil
}

func validTransferApproval(mode string) bool {
	return mode == RegistrationTransferTwoPerson || mode == RegistrationTransferSingleOwner
}
