package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const RegistrationRecoveryDomain = "kordex.registration-recovery.v1\n"
const RegistrationRecoveryTransferDomain = "kordex.registration-recovery-transfer.v1\n"
const MaxRegistrationRecoveryOperations = 10000
const MaxRegistrationRecoveryEvidenceBytes = 256 << 10

type RegistrationRecoveryOperation struct {
	Name               string `json:"name"`
	UID                string `json:"uid"`
	Phase              string `json:"phase"`
	Sequence           int64  `json:"sequence"`
	Acknowledged       int64  `json:"acknowledged"`
	HasSafetyFinalizer bool   `json:"hasSafetyFinalizer"`
}

func RegistrationRecoveryOperationDigest(operations []RegistrationRecoveryOperation) (string, error) {
	if len(operations) > MaxRegistrationRecoveryOperations {
		return "", fmt.Errorf("too many maintenance records")
	}
	ordered := append([]RegistrationRecoveryOperation(nil), operations...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Name == ordered[j].Name {
			return ordered[i].UID < ordered[j].UID
		}
		return ordered[i].Name < ordered[j].Name
	})
	for i, item := range ordered {
		if item.Name == "" || len(item.Name) > 253 || item.UID == "" || len(item.UID) > 128 || len(item.Phase) > 64 || item.Sequence < 0 || item.Acknowledged < 0 || i > 0 && ordered[i-1].Name == item.Name {
			return "", fmt.Errorf("invalid maintenance record snapshot")
		}
	}
	data, err := json.Marshal(ordered)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

const (
	RecoveryModeOldIdentity = "old-identity"
	RecoveryModeIndependent = "independent-evidence"
)

// RegistrationRecoveryEvidence is the agent-authenticated snapshot of local
// identity and durable operation state. It is advisory to the hub; the local
// operator independently rechecks every safety boundary before transfer.
type RegistrationRecoveryEvidence struct {
	// OldClusterID and NewClusterID are registration identities. ManagedClusterID
	// is the permanent KORDEX cluster record ID; the API derives it from the
	// existing registration and binds it into the signed authorization.
	OldClusterID           string                          `json:"oldClusterId"`
	NewClusterID           string                          `json:"newClusterId"`
	ManagedClusterID       string                          `json:"managedClusterId,omitempty"`
	ClusterUID             string                          `json:"clusterUid"`
	LeaseResourceVersion   string                          `json:"leaseResourceVersion"`
	FencingGeneration      int64                           `json:"fencingGeneration"`
	NodeMaintenanceCount   int                             `json:"nodeMaintenanceCount"`
	ActiveOperationCount   int                             `json:"activeOperationCount"`
	PendingAcknowledgement int                             `json:"pendingAcknowledgementCount"`
	ActiveReservationCount int                             `json:"activeReservationCount"`
	OldIdentityKeyID       string                          `json:"oldIdentityKeyId,omitempty"`
	OldIdentitySignature   string                          `json:"oldIdentitySignature,omitempty"`
	NewIdentityKeyID       string                          `json:"newIdentityKeyId"`
	NewIdentityPublicKey   string                          `json:"newIdentityPublicKey"`
	NewIdentitySignature   string                          `json:"newIdentitySignature"`
	Operations             []RegistrationRecoveryOperation `json:"operations"`
	OperationDigest        string                          `json:"operationDigest"`
	ObservedAt             time.Time                       `json:"observedAt"`
}

func (e RegistrationRecoveryEvidence) ValidateAt(now time.Time) error {
	if !ValidUUID(e.OldClusterID) || !ValidUUID(e.NewClusterID) || e.OldClusterID == e.NewClusterID ||
		(e.ManagedClusterID != "" && !ValidUUID(e.ManagedClusterID)) ||
		strings.TrimSpace(e.ClusterUID) == "" || len(e.ClusterUID) > 128 ||
		e.LeaseResourceVersion == "" || len(e.LeaseResourceVersion) > 64 ||
		e.FencingGeneration < 0 || e.NodeMaintenanceCount < 0 || e.NodeMaintenanceCount > MaxRegistrationRecoveryOperations ||
		e.ActiveOperationCount < 0 || e.ActiveOperationCount > e.NodeMaintenanceCount ||
		e.PendingAcknowledgement < 0 || e.PendingAcknowledgement > e.NodeMaintenanceCount ||
		e.ActiveReservationCount < 0 || e.ActiveReservationCount > MaxRegistrationRecoveryOperations ||
		(e.OldIdentityKeyID == "") != (e.OldIdentitySignature == "") || len(e.OldIdentityKeyID) > 128 || len(e.OldIdentitySignature) > 128 ||
		len(e.NewIdentityKeyID) != 64 || len(e.NewIdentitySignature) == 0 || len(e.NewIdentitySignature) > 128 ||
		len(e.Operations) != e.NodeMaintenanceCount ||
		!validDigest(e.OperationDigest) || e.ObservedAt.IsZero() || e.ObservedAt.After(now.Add(ClockSkew)) || now.Sub(e.ObservedAt) > 5*time.Minute {
		return fmt.Errorf("invalid registration recovery evidence")
	}
	newPublicKey, err := DecodeKey(e.NewIdentityPublicKey)
	if err != nil || KeyID(newPublicKey) != e.NewIdentityKeyID {
		return fmt.Errorf("invalid replacement registration key")
	}
	digest, err := RegistrationRecoveryOperationDigest(e.Operations)
	if err != nil || digest != e.OperationDigest {
		return fmt.Errorf("invalid registration recovery operation snapshot")
	}
	active, pendingAcknowledgements := 0, 0
	for _, operation := range e.Operations {
		if !TerminalPhase(operation.Phase) {
			active++
		}
		if operation.Acknowledged < operation.Sequence {
			pendingAcknowledgements++
		}
	}
	if active != e.ActiveOperationCount || pendingAcknowledgements != e.PendingAcknowledgement {
		return fmt.Errorf("registration recovery counts do not match operation snapshot")
	}
	encoded, err := json.Marshal(e)
	if err != nil || len(encoded) > MaxRegistrationRecoveryEvidenceBytes {
		return fmt.Errorf("registration recovery evidence exceeds size limit")
	}
	return nil
}

func SignRegistrationRecoveryEvidence(e RegistrationRecoveryEvidence, key ed25519.PrivateKey) (RegistrationRecoveryEvidence, error) {
	if len(key) != ed25519.PrivateKeySize {
		return e, fmt.Errorf("invalid old registration signing key")
	}
	e.OldIdentityKeyID = KeyID(key.Public().(ed25519.PublicKey))
	e.OldIdentitySignature = ""
	payload, err := registrationRecoveryEvidenceSigningBytes(e)
	if err != nil {
		return e, err
	}
	e.OldIdentitySignature = Proof(key, append([]byte(RegistrationRecoveryDomain+"old-registration\n"), payload...))
	return e, nil
}

// SignRegistrationRecoveryNewIdentity binds the proposed replacement key to
// the complete local snapshot. Its HTTP signature alone is not persisted, so
// the evidence carries this independently verifiable proof for reviewers and
// the local operator.
func SignRegistrationRecoveryNewIdentity(e RegistrationRecoveryEvidence, key ed25519.PrivateKey) (RegistrationRecoveryEvidence, error) {
	if len(key) != ed25519.PrivateKeySize {
		return e, fmt.Errorf("invalid replacement registration signing key")
	}
	e.NewIdentityKeyID = KeyID(key.Public().(ed25519.PublicKey))
	e.NewIdentityPublicKey = EncodeKey(key.Public().(ed25519.PublicKey))
	e.NewIdentitySignature = ""
	payload, err := registrationRecoveryNewIdentitySigningBytes(e)
	if err != nil {
		return e, err
	}
	e.NewIdentitySignature = Proof(key, append([]byte(RegistrationRecoveryDomain+"new-registration\n"), payload...))
	return e, nil
}

func registrationRecoveryEvidenceSigningBytes(e RegistrationRecoveryEvidence) ([]byte, error) {
	e.OldIdentitySignature = ""
	e.NewIdentitySignature = ""
	return json.Marshal(e)
}

func registrationRecoveryNewIdentitySigningBytes(e RegistrationRecoveryEvidence) ([]byte, error) {
	// The replacement proof is independent of whether the former identity can
	// participate. Old-identity fields are separately authenticated when present.
	// ManagedClusterID remains part of the signed bytes when supplied. The hub
	// preserves omission and binds the derived permanent identity in its signed
	// authorization rather than mutating signed evidence after receipt.
	e.OldIdentityKeyID = ""
	e.OldIdentitySignature = ""
	e.NewIdentitySignature = ""
	return json.Marshal(e)
}

func VerifyRegistrationRecoveryNewIdentity(e RegistrationRecoveryEvidence) bool {
	public, err := DecodeKey(e.NewIdentityPublicKey)
	if err != nil || len(public) != ed25519.PublicKeySize || KeyID(public) != e.NewIdentityKeyID {
		return false
	}
	payload, err := registrationRecoveryNewIdentitySigningBytes(e)
	return err == nil && VerifyProof(public, append([]byte(RegistrationRecoveryDomain+"new-registration\n"), payload...), e.NewIdentitySignature)
}

// VerifyRegistrationRecoveryOldIdentity proves participation by the former
// registration. It verifies the canonical payload with proof fields blanked.
func VerifyRegistrationRecoveryOldIdentity(e RegistrationRecoveryEvidence, key ed25519.PublicKey) bool {
	if len(key) != ed25519.PublicKeySize || e.OldIdentityKeyID == "" || e.OldIdentitySignature == "" || KeyID(key) != e.OldIdentityKeyID {
		return false
	}
	signature := e.OldIdentitySignature
	payload, err := registrationRecoveryEvidenceSigningBytes(e)
	return err == nil && VerifyProof(key, append([]byte(RegistrationRecoveryDomain+"old-registration\n"), payload...), signature)
}

// RegistrationRecoveryAuthorization is signed by the management authority
// after configured policy authorization and durable-state reconciliation.
// The exact old Lease version and generation make the local transfer a CAS.
type RegistrationRecoveryAuthorization struct {
	Version                   string    `json:"version"`
	RecoveryID                string    `json:"recoveryId"`
	OrganizationID            string    `json:"organizationId"`
	OldClusterID              string    `json:"oldClusterId"`
	NewClusterID              string    `json:"newClusterId"`
	ManagedClusterID          string    `json:"managedClusterId"`
	NewIdentityKeyID          string    `json:"newIdentityKeyId"`
	ClusterUID                string    `json:"clusterUid"`
	ExpectedLeaseVersion      string    `json:"expectedLeaseResourceVersion"`
	ExpectedFencingGeneration int64     `json:"expectedFencingGeneration"`
	NewFencingGeneration      int64     `json:"newFencingGeneration"`
	OperationDigest           string    `json:"operationDigest"`
	Initiator                 string    `json:"initiator"`
	Approver                  string    `json:"approver"`
	ApprovalPolicy            string    `json:"approvalPolicy,omitempty"`
	Mode                      string    `json:"mode"`
	IssuedAt                  time.Time `json:"issuedAt"`
	ExpiresAt                 time.Time `json:"expiresAt"`
	KeyID                     string    `json:"keyId"`
}

type SignedRegistrationRecoveryAuthorization struct {
	Authorization string `json:"authorization"`
	Signature     string `json:"signature"`
}

type RegistrationRecoveryCompletion struct {
	RecoveryID           string                                    `json:"recoveryId"`
	NewClusterID         string                                    `json:"newClusterId"`
	ManagedClusterID     string                                    `json:"managedClusterId"`
	NewIdentityKeyID     string                                    `json:"newIdentityKeyId"`
	ClusterUID           string                                    `json:"clusterUid"`
	LeaseResourceVersion string                                    `json:"leaseResourceVersion"`
	FencingGeneration    int64                                     `json:"fencingGeneration"`
	TransferReceipt      SignedRegistrationRecoveryTransferReceipt `json:"transferReceipt"`
}

func (c RegistrationRecoveryCompletion) Validate() bool {
	return ValidUUID(c.RecoveryID) && ValidUUID(c.NewClusterID) && ValidUUID(c.ManagedClusterID) && len(c.NewIdentityKeyID) == 64 && c.ClusterUID != "" && len(c.ClusterUID) <= 128 &&
		c.LeaseResourceVersion != "" && len(c.LeaseResourceVersion) <= 64 && c.FencingGeneration > 0 &&
		validRegistrationRecoveryTransfer(c.TransferReceipt.Receipt) && len(c.TransferReceipt.Signature) == 86
}

// RegistrationRecoveryTransferReceipt is signed by the pre-provisioned local
// operator key only after the Kubernetes API has committed the Lease CAS.
// The replacement agent transports this receipt but cannot create it.
type RegistrationRecoveryTransferReceipt struct {
	Version                      string    `json:"version"`
	RecoveryID                   string    `json:"recoveryId"`
	OrganizationID               string    `json:"organizationId"`
	ManagedClusterID             string    `json:"managedClusterId"`
	OldRegistrationID            string    `json:"oldRegistrationId"`
	NewRegistrationID            string    `json:"newRegistrationId"`
	NewIdentityKeyID             string    `json:"newIdentityKeyId"`
	ClusterUID                   string    `json:"clusterUid"`
	ExpectedLeaseResourceVersion string    `json:"expectedLeaseResourceVersion"`
	LeaseResourceVersion         string    `json:"leaseResourceVersion"`
	ExpectedFencingGeneration    int64     `json:"expectedFencingGeneration"`
	FencingGeneration            int64     `json:"fencingGeneration"`
	OperationDigest              string    `json:"operationDigest"`
	TransferredAt                time.Time `json:"transferredAt"`
	KeyID                        string    `json:"keyId"`
}

type SignedRegistrationRecoveryTransferReceipt struct {
	Receipt   RegistrationRecoveryTransferReceipt `json:"receipt"`
	Signature string                              `json:"signature"`
}

// RegistrationRecoveryCancellationReceipt proves that, after authorization
// expiry, the local operator observed the old holder and fencing generation
// still in place. It never authorizes or mutates the Lease.
type RegistrationRecoveryCancellationReceipt struct {
	Version                      string    `json:"version"`
	RecoveryID                   string    `json:"recoveryId"`
	OrganizationID               string    `json:"organizationId"`
	ManagedClusterID             string    `json:"managedClusterId"`
	OldRegistrationID            string    `json:"oldRegistrationId"`
	NewRegistrationID            string    `json:"newRegistrationId"`
	NewIdentityKeyID             string    `json:"newIdentityKeyId"`
	ClusterUID                   string    `json:"clusterUid"`
	ObservedHolderID             string    `json:"observedHolderId"`
	ExpectedLeaseResourceVersion string    `json:"expectedLeaseResourceVersion"`
	ObservedLeaseResourceVersion string    `json:"observedLeaseResourceVersion"`
	ExpectedFencingGeneration    int64     `json:"expectedFencingGeneration"`
	FencingGeneration            int64     `json:"fencingGeneration"`
	OperationDigest              string    `json:"operationDigest"`
	ObservedAt                   time.Time `json:"observedAt"`
	KeyID                        string    `json:"keyId"`
}

type SignedRegistrationRecoveryCancellationReceipt struct {
	Receipt   RegistrationRecoveryCancellationReceipt `json:"receipt"`
	Signature string                                  `json:"signature"`
}

func SignRegistrationRecoveryTransfer(r RegistrationRecoveryTransferReceipt, key ed25519.PrivateKey) (SignedRegistrationRecoveryTransferReceipt, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRegistrationRecoveryTransferReceipt{}, fmt.Errorf("invalid operator recovery signing key")
	}
	r.Version = Version
	r.KeyID = KeyID(key.Public().(ed25519.PublicKey))
	if !validRegistrationRecoveryTransfer(r) {
		return SignedRegistrationRecoveryTransferReceipt{}, fmt.Errorf("invalid registration recovery transfer receipt")
	}
	data, err := json.Marshal(r)
	if err != nil {
		return SignedRegistrationRecoveryTransferReceipt{}, err
	}
	return SignedRegistrationRecoveryTransferReceipt{Receipt: r, Signature: Proof(key, append([]byte(RegistrationRecoveryTransferDomain), data...))}, nil
}

func VerifyRegistrationRecoveryTransfer(s SignedRegistrationRecoveryTransferReceipt, public ed25519.PublicKey) error {
	r := s.Receipt
	if len(public) != ed25519.PublicKeySize || r.KeyID != KeyID(public) || !validRegistrationRecoveryTransfer(r) {
		return fmt.Errorf("invalid registration recovery transfer receipt")
	}
	data, err := json.Marshal(r)
	if err != nil || !VerifyProof(public, append([]byte(RegistrationRecoveryTransferDomain), data...), s.Signature) {
		return fmt.Errorf("invalid registration recovery transfer signature")
	}
	return nil
}

func SignRegistrationRecoveryCancellation(r RegistrationRecoveryCancellationReceipt, key ed25519.PrivateKey) (SignedRegistrationRecoveryCancellationReceipt, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRegistrationRecoveryCancellationReceipt{}, fmt.Errorf("invalid operator recovery signing key")
	}
	r.Version = Version
	r.KeyID = KeyID(key.Public().(ed25519.PublicKey))
	if !validRegistrationRecoveryCancellation(r) {
		return SignedRegistrationRecoveryCancellationReceipt{}, fmt.Errorf("invalid registration recovery cancellation receipt")
	}
	data, err := json.Marshal(r)
	if err != nil {
		return SignedRegistrationRecoveryCancellationReceipt{}, err
	}
	return SignedRegistrationRecoveryCancellationReceipt{Receipt: r, Signature: Proof(key, append([]byte(RegistrationRecoveryTransferDomain+"cancel\n"), data...))}, nil
}

func VerifyRegistrationRecoveryCancellation(s SignedRegistrationRecoveryCancellationReceipt, public ed25519.PublicKey) error {
	r := s.Receipt
	if len(public) != ed25519.PublicKeySize || r.KeyID != KeyID(public) || !validRegistrationRecoveryCancellation(r) {
		return fmt.Errorf("invalid registration recovery cancellation receipt")
	}
	data, err := json.Marshal(r)
	if err != nil || !VerifyProof(public, append([]byte(RegistrationRecoveryTransferDomain+"cancel\n"), data...), s.Signature) {
		return fmt.Errorf("invalid registration recovery cancellation signature")
	}
	return nil
}

func validRegistrationRecoveryCancellation(r RegistrationRecoveryCancellationReceipt) bool {
	return r.Version == Version && ValidUUID(r.RecoveryID) && ValidUUID(r.OrganizationID) && ValidUUID(r.ManagedClusterID) &&
		ValidUUID(r.OldRegistrationID) && ValidUUID(r.NewRegistrationID) && r.OldRegistrationID != r.NewRegistrationID &&
		len(r.NewIdentityKeyID) == 64 && r.ClusterUID != "" && len(r.ClusterUID) <= 128 && r.ObservedHolderID == r.OldRegistrationID &&
		r.ExpectedLeaseResourceVersion != "" && len(r.ExpectedLeaseResourceVersion) <= 64 &&
		r.ObservedLeaseResourceVersion != "" && len(r.ObservedLeaseResourceVersion) <= 64 &&
		r.ExpectedFencingGeneration >= 0 && r.FencingGeneration == r.ExpectedFencingGeneration && validDigest(r.OperationDigest) &&
		!r.ObservedAt.IsZero() && len(r.KeyID) == 64
}

func validRegistrationRecoveryTransfer(r RegistrationRecoveryTransferReceipt) bool {
	return r.Version == Version && ValidUUID(r.RecoveryID) && ValidUUID(r.OrganizationID) && ValidUUID(r.ManagedClusterID) &&
		ValidUUID(r.OldRegistrationID) && ValidUUID(r.NewRegistrationID) && r.OldRegistrationID != r.NewRegistrationID &&
		len(r.NewIdentityKeyID) == 64 && r.ClusterUID != "" && len(r.ClusterUID) <= 128 &&
		r.ExpectedLeaseResourceVersion != "" && len(r.ExpectedLeaseResourceVersion) <= 64 &&
		r.LeaseResourceVersion != "" && len(r.LeaseResourceVersion) <= 64 && r.ExpectedLeaseResourceVersion != r.LeaseResourceVersion &&
		r.ExpectedFencingGeneration >= 0 && r.FencingGeneration == r.ExpectedFencingGeneration+1 && validDigest(r.OperationDigest) &&
		!r.TransferredAt.IsZero() && len(r.KeyID) == 64
}

func SignRegistrationRecovery(a RegistrationRecoveryAuthorization, key ed25519.PrivateKey) (SignedRegistrationRecoveryAuthorization, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRegistrationRecoveryAuthorization{}, fmt.Errorf("invalid recovery signing key")
	}
	a.Version = Version
	a.KeyID = KeyID(key.Public().(ed25519.PublicKey))
	data, err := json.Marshal(a)
	if err != nil {
		return SignedRegistrationRecoveryAuthorization{}, err
	}
	return SignedRegistrationRecoveryAuthorization{Authorization: string(data), Signature: Proof(key, append([]byte(RegistrationRecoveryDomain), data...))}, nil
}

func VerifyRegistrationRecovery(s SignedRegistrationRecoveryAuthorization, keys map[string]ed25519.PublicKey, now time.Time) (RegistrationRecoveryAuthorization, error) {
	var a RegistrationRecoveryAuthorization
	if len(s.Authorization) == 0 || len(s.Authorization) > 8192 {
		return a, fmt.Errorf("invalid recovery authorization")
	}
	d := json.NewDecoder(bytes.NewBufferString(s.Authorization))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil || d.Decode(new(any)) != io.EOF {
		return a, fmt.Errorf("invalid recovery authorization")
	}
	key := keys[a.KeyID]
	if len(key) != ed25519.PublicKeySize || !VerifyProof(key, append([]byte(RegistrationRecoveryDomain), []byte(s.Authorization)...), s.Signature) {
		return a, fmt.Errorf("invalid recovery signature")
	}
	policy := a.ApprovalPolicy
	if policy == "" {
		policy = "two_person" // Legacy signatures remain valid only with distinct actors.
	}
	validApproval := policy == "two_person" && a.Initiator != a.Approver ||
		policy == "single_owner" && (a.Initiator != a.Approver || a.Mode == RecoveryModeIndependent)
	if a.Version != Version || !validApproval || !ValidUUID(a.RecoveryID) || !ValidUUID(a.OrganizationID) || !ValidUUID(a.OldClusterID) || !ValidUUID(a.NewClusterID) || a.OldClusterID == a.NewClusterID || !ValidUUID(a.ManagedClusterID) || len(a.NewIdentityKeyID) != 64 ||
		strings.TrimSpace(a.ClusterUID) == "" || len(a.ClusterUID) > 128 || a.ExpectedLeaseVersion == "" || len(a.ExpectedLeaseVersion) > 64 ||
		a.ExpectedFencingGeneration < 0 || a.NewFencingGeneration <= a.ExpectedFencingGeneration || !validDigest(a.OperationDigest) ||
		strings.TrimSpace(a.Initiator) == "" || len(a.Initiator) > 255 || strings.TrimSpace(a.Approver) == "" || len(a.Approver) > 255 || (policy != "two_person" && policy != "single_owner") ||
		(a.Mode != RecoveryModeOldIdentity && a.Mode != RecoveryModeIndependent) ||
		a.IssuedAt.IsZero() || a.IssuedAt.After(now.Add(5*time.Second)) || !a.ExpiresAt.After(now) || a.ExpiresAt.Sub(a.IssuedAt) > 5*time.Minute {
		return a, fmt.Errorf("invalid recovery authorization constraints")
	}
	return a, nil
}

// ValidateRegistrationRecoveryDecision is the local fail-closed predicate. Hub
// approval alone cannot authorize takeover while local operation, acknowledgement,
// or reservation state remains unresolved.
func ValidateRegistrationRecoveryDecision(e RegistrationRecoveryEvidence, a RegistrationRecoveryAuthorization, now time.Time) error {
	if err := e.ValidateAt(now); err != nil {
		return err
	}
	if a.OldClusterID != e.OldClusterID || a.NewClusterID != e.NewClusterID || !ValidUUID(a.ManagedClusterID) || e.ManagedClusterID != "" && a.ManagedClusterID != e.ManagedClusterID || a.NewIdentityKeyID != e.NewIdentityKeyID || a.ClusterUID != e.ClusterUID ||
		a.ExpectedLeaseVersion != e.LeaseResourceVersion || a.ExpectedFencingGeneration != e.FencingGeneration ||
		a.OperationDigest != e.OperationDigest || a.NewFencingGeneration <= e.FencingGeneration ||
		(a.Initiator == a.Approver && (a.ApprovalPolicy != "single_owner" || a.Mode != RecoveryModeIndependent)) ||
		(a.ApprovalPolicy != "" && a.ApprovalPolicy != "two_person" && a.ApprovalPolicy != "single_owner") ||
		a.Initiator == "" || a.Approver == "" || !a.ExpiresAt.After(now) {
		return fmt.Errorf("recovery authorization does not match local evidence")
	}
	if a.Mode == RecoveryModeOldIdentity {
		if e.OldIdentityKeyID == "" || e.OldIdentitySignature == "" {
			return fmt.Errorf("old registration identity did not authenticate")
		}
	} else if a.Mode == RecoveryModeIndependent {
		if e.OldIdentityKeyID != "" || e.OldIdentitySignature != "" {
			return fmt.Errorf("independent recovery evidence conflicts with old identity proof")
		}
	} else {
		return fmt.Errorf("unsupported registration recovery mode")
	}
	if !VerifyRegistrationRecoveryNewIdentity(e) {
		return fmt.Errorf("replacement registration identity did not authenticate")
	}
	if e.ActiveOperationCount != 0 || e.PendingAcknowledgement != 0 || e.ActiveReservationCount != 0 {
		return fmt.Errorf("local operation or reservation state is unresolved")
	}
	return nil
}

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}
