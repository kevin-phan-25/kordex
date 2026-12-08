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
	OldClusterID           string                          `json:"oldClusterId"`
	NewClusterID           string                          `json:"newClusterId"`
	ClusterUID             string                          `json:"clusterUid"`
	LeaseResourceVersion   string                          `json:"leaseResourceVersion"`
	FencingGeneration      int64                           `json:"fencingGeneration"`
	NodeMaintenanceCount   int                             `json:"nodeMaintenanceCount"`
	ActiveOperationCount   int                             `json:"activeOperationCount"`
	PendingAcknowledgement int                             `json:"pendingAcknowledgementCount"`
	ActiveReservationCount int                             `json:"activeReservationCount"`
	OldIdentityKeyID       string                          `json:"oldIdentityKeyId,omitempty"`
	OldIdentitySignature   string                          `json:"oldIdentitySignature,omitempty"`
	Operations             []RegistrationRecoveryOperation `json:"operations"`
	OperationDigest        string                          `json:"operationDigest"`
	ObservedAt             time.Time                       `json:"observedAt"`
}

func (e RegistrationRecoveryEvidence) ValidateAt(now time.Time) error {
	if !ValidUUID(e.OldClusterID) || !ValidUUID(e.NewClusterID) || e.OldClusterID == e.NewClusterID ||
		strings.TrimSpace(e.ClusterUID) == "" || len(e.ClusterUID) > 128 ||
		e.LeaseResourceVersion == "" || len(e.LeaseResourceVersion) > 64 ||
		e.FencingGeneration < 0 || e.NodeMaintenanceCount < 0 || e.NodeMaintenanceCount > MaxRegistrationRecoveryOperations ||
		e.ActiveOperationCount < 0 || e.ActiveOperationCount > e.NodeMaintenanceCount ||
		e.PendingAcknowledgement < 0 || e.PendingAcknowledgement > e.NodeMaintenanceCount ||
		e.ActiveReservationCount < 0 || e.ActiveReservationCount > MaxRegistrationRecoveryOperations ||
		(e.OldIdentityKeyID == "") != (e.OldIdentitySignature == "") || len(e.OldIdentityKeyID) > 128 || len(e.OldIdentitySignature) > 128 ||
		len(e.Operations) != e.NodeMaintenanceCount ||
		!validDigest(e.OperationDigest) || e.ObservedAt.IsZero() || e.ObservedAt.After(now.Add(ClockSkew)) || now.Sub(e.ObservedAt) > 5*time.Minute {
		return fmt.Errorf("invalid registration recovery evidence")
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
	payload, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	e.OldIdentitySignature = Proof(key, append([]byte(RegistrationRecoveryDomain), payload...))
	return e, nil
}

// VerifyRegistrationRecoveryOldIdentity proves participation by the former
// registration. It verifies the canonical payload with proof fields blanked.
func VerifyRegistrationRecoveryOldIdentity(e RegistrationRecoveryEvidence, key ed25519.PublicKey) bool {
	if len(key) != ed25519.PublicKeySize || e.OldIdentityKeyID == "" || e.OldIdentitySignature == "" || KeyID(key) != e.OldIdentityKeyID {
		return false
	}
	signature := e.OldIdentitySignature
	e.OldIdentitySignature = ""
	payload, err := json.Marshal(e)
	return err == nil && VerifyProof(key, append([]byte(RegistrationRecoveryDomain), payload...), signature)
}

// RegistrationRecoveryAuthorization is signed by the management authority
// after independent organization approval and durable-state reconciliation.
// The exact old Lease version and generation make the local transfer a CAS.
type RegistrationRecoveryAuthorization struct {
	Version                   string    `json:"version"`
	RecoveryID                string    `json:"recoveryId"`
	OldClusterID              string    `json:"oldClusterId"`
	NewClusterID              string    `json:"newClusterId"`
	ClusterUID                string    `json:"clusterUid"`
	ExpectedLeaseVersion      string    `json:"expectedLeaseResourceVersion"`
	ExpectedFencingGeneration int64     `json:"expectedFencingGeneration"`
	NewFencingGeneration      int64     `json:"newFencingGeneration"`
	OperationDigest           string    `json:"operationDigest"`
	Initiator                 string    `json:"initiator"`
	Approver                  string    `json:"approver"`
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
	RecoveryID           string `json:"recoveryId"`
	NewClusterID         string `json:"newClusterId"`
	ClusterUID           string `json:"clusterUid"`
	LeaseResourceVersion string `json:"leaseResourceVersion"`
	FencingGeneration    int64  `json:"fencingGeneration"`
}

func (c RegistrationRecoveryCompletion) Validate() bool {
	return ValidUUID(c.RecoveryID) && ValidUUID(c.NewClusterID) && c.ClusterUID != "" && len(c.ClusterUID) <= 128 &&
		c.LeaseResourceVersion != "" && len(c.LeaseResourceVersion) <= 64 && c.FencingGeneration > 0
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
	if a.Version != Version || !ValidUUID(a.RecoveryID) || !ValidUUID(a.OldClusterID) || !ValidUUID(a.NewClusterID) || a.OldClusterID == a.NewClusterID ||
		strings.TrimSpace(a.ClusterUID) == "" || len(a.ClusterUID) > 128 || a.ExpectedLeaseVersion == "" || len(a.ExpectedLeaseVersion) > 64 ||
		a.ExpectedFencingGeneration < 0 || a.NewFencingGeneration <= a.ExpectedFencingGeneration || !validDigest(a.OperationDigest) ||
		strings.TrimSpace(a.Initiator) == "" || len(a.Initiator) > 255 || strings.TrimSpace(a.Approver) == "" || len(a.Approver) > 255 || a.Initiator == a.Approver ||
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
	if a.OldClusterID != e.OldClusterID || a.NewClusterID != e.NewClusterID || a.ClusterUID != e.ClusterUID ||
		a.ExpectedLeaseVersion != e.LeaseResourceVersion || a.ExpectedFencingGeneration != e.FencingGeneration ||
		a.OperationDigest != e.OperationDigest || a.NewFencingGeneration <= e.FencingGeneration ||
		a.Initiator == a.Approver || a.Initiator == "" || a.Approver == "" || !a.ExpiresAt.After(now) {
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
