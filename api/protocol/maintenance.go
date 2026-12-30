package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"kordex.local/api/lifecycle"
	"strings"
	"time"
	"unicode/utf8"
)

const ValidateOnly = "ValidateOnly"
const DrainAndVerify = "DrainAndVerify"
const UpgradePackages = "UpgradePackages"
const UpgradeNodePool = "UpgradeNodePool"
const UpgradeK3s = "UpgradeK3s"
const ConnectionLease = "kordex-hub-connection"
const ConnectionTTL = 45 * time.Second
const SlotNamespace = "kordex-operations-ledger"
const SlotLease = "kordex-maintenance-cluster-slot"
const OperationGroup = "operations.kordex.local"
const OperationVersion = "v1alpha1"
const OperationResource = "nodemaintenances"
const OperationFinalizer = OperationGroup + "/safe-recovery"
const AckAnnotation = OperationGroup + "/ack-sequence"
const RegistrationFencingGenerationAnnotation = OperationGroup + "/fencing-generation"
const RegistrationClusterUIDAnnotation = OperationGroup + "/cluster-uid"
const RegistrationRecoveryIDAnnotation = OperationGroup + "/registration-recovery-id"
const RegistrationTransferIDAnnotation = OperationGroup + "/registration-transfer-id"

type PolicyReference struct {
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
}
type MaintenanceRequest struct {
	OperationID   string                `json:"operationId"`
	NodeName      string                `json:"nodeName"`
	NodeUID       string                `json:"nodeUid"`
	Policy        PolicyReference       `json:"policy"`
	Action        string                `json:"action"`
	PlanDigest    string                `json:"planDigest,omitempty"`
	K3sTransition *K3sUpgradeTransition `json:"k3sTransition,omitempty"`
}

func (r MaintenanceRequest) Validate() error {
	if !ValidUUID(r.OperationID) || r.OperationID != strings.ToLower(r.OperationID) || !validName(r.NodeName, 253) || !validName(r.Policy.Name, 253) || r.NodeUID == "" || len(r.NodeUID) > 128 || r.Policy.UID == "" || len(r.Policy.UID) > 128 || r.Policy.Generation < 1 {
		return fmt.Errorf("invalid maintenance request")
	}
	switch r.Action {
	case ValidateOnly, DrainAndVerify:
		if r.PlanDigest != "" {
			return fmt.Errorf("plan digest is not valid for this action")
		}
	case UpgradePackages, UpgradeNodePool:
		if !ValidSHA256Digest(r.PlanDigest) {
			return fmt.Errorf("upgrade action requires a SHA-256 plan digest")
		}
		if r.K3sTransition != nil {
			return fmt.Errorf("K3s transition is valid only for K3s upgrades")
		}
	case UpgradeK3s:
		if !ValidSHA256Digest(r.PlanDigest) || r.K3sTransition == nil {
			return fmt.Errorf("K3s upgrade requires a SHA-256 plan digest and signed transition")
		}
		if err := lifecycle.ValidateK3sUpgradeTransition(*r.K3sTransition); err != nil {
			return fmt.Errorf("invalid signed K3s transition: %w", err)
		}
	default:
		if r.K3sTransition != nil {
			return fmt.Errorf("K3s transition is not valid for this action")
		}
		return fmt.Errorf("invalid maintenance action")
	}
	if r.Action == ValidateOnly || r.Action == DrainAndVerify {
		if r.K3sTransition != nil {
			return fmt.Errorf("K3s transition is not valid for this action")
		}
	}
	return nil
}

func ValidSHA256Digest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func validName(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && len(validation.IsDNS1123Subdomain(s)) == 0
}

// ValidDNS1123Subdomain validates a Kubernetes DNS subdomain identifier.
// It is used when a name is passed into a host-facing configuration field.
func ValidDNS1123Subdomain(s string) bool { return validName(s, 253) }

type MaintenancePermit struct {
	Version           string `json:"version"`
	OrganizationID    string `json:"organizationId"`
	ClusterID         string `json:"clusterId"`
	ClusterUID        string `json:"clusterUid"`
	FencingGeneration int64  `json:"fencingGeneration"`
	MaintenanceRequest
	CampaignID             string    `json:"campaignId,omitempty"`
	CampaignStage          int       `json:"campaignStage,omitempty"`
	CampaignPlanGeneration int64     `json:"campaignPlanGeneration,omitempty"`
	SnapshotDigest         string    `json:"snapshotDigest,omitempty"`
	Attempt                int       `json:"attempt,omitempty"`
	IssuedAt               time.Time `json:"issuedAt"`
	NotBefore              time.Time `json:"notBefore"`
	ExpiresAt              time.Time `json:"expiresAt"`
	KeyID                  string    `json:"keyId"`
}
type MaintenanceCommand struct {
	Authorization string `json:"authorization"`
	Signature     string `json:"signature"`
}

func SignMaintenance(p MaintenancePermit, key ed25519.PrivateKey) (MaintenanceCommand, error) {
	p.Version = Version
	p.KeyID = KeyID(key.Public().(ed25519.PublicKey))
	data, err := json.Marshal(p)
	if err != nil {
		return MaintenanceCommand{}, err
	}
	return MaintenanceCommand{Authorization: string(data), Signature: Proof(key, append([]byte("kordex.maintenance.v1\n"), data...))}, nil
}
func DecodeMaintenance(c MaintenanceCommand, keys map[string]ed25519.PublicKey) (MaintenancePermit, error) {
	var p MaintenancePermit
	if len(c.Authorization) > 8192 {
		return p, fmt.Errorf("authorization too large")
	}
	d := json.NewDecoder(bytes.NewBufferString(c.Authorization))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("invalid authorization")
	}
	if d.Decode(new(any)) != io.EOF {
		return p, fmt.Errorf("trailing authorization data")
	}
	key := keys[p.KeyID]
	if len(key) != ed25519.PublicKeySize || !VerifyProof(key, append([]byte("kordex.maintenance.v1\n"), []byte(c.Authorization)...), c.Signature) {
		return p, fmt.Errorf("invalid hub signature")
	}
	if p.Version != Version || !ValidUUID(p.OrganizationID) || !ValidUUID(p.ClusterID) || p.ClusterUID == "" || len(p.ClusterUID) > 128 || p.FencingGeneration < 0 || p.MaintenanceRequest.Validate() != nil || p.NotBefore.Before(p.IssuedAt) || !p.ExpiresAt.After(p.NotBefore) || p.ExpiresAt.Sub(p.IssuedAt) > 15*time.Minute {
		return p, fmt.Errorf("invalid permit constraints")
	}
	if p.CampaignID != "" {
		decoded, err := hex.DecodeString(p.SnapshotDigest)
		if !ValidUUID(p.CampaignID) || p.CampaignStage < 0 || p.CampaignStage > 3 || p.CampaignPlanGeneration < 1 || p.Attempt < 1 || err != nil || len(decoded) != 32 {
			return p, fmt.Errorf("invalid campaign provenance")
		}
	}
	return p, nil
}
func (p MaintenancePermit) Fresh(now time.Time) bool {
	return !now.Before(p.NotBefore) && now.Before(p.ExpiresAt) && !p.IssuedAt.After(now.Add(5*time.Second))
}
func (c MaintenanceCommand) Digest() string {
	h := sha256.Sum256([]byte(c.Authorization + "\n" + c.Signature))
	return hex.EncodeToString(h[:])
}

type PhaseEvent struct {
	Sequence    int64       `json:"sequence"`
	Phase       string      `json:"phase"`
	Reason      string      `json:"reason"`
	ResourceUID string      `json:"resourceUid,omitempty"`
	Time        metav1.Time `json:"time"`
}
type OperationReport struct {
	OperationID               string                     `json:"operationId"`
	Sequence                  int64                      `json:"sequence"`
	Phase                     string                     `json:"phase"`
	Reason                    string                     `json:"reason"`
	Events                    []PhaseEvent               `json:"events"`
	UpgradeCheckpoint         *UpgradeCheckpoint         `json:"upgradeCheckpoint,omitempty"`
	K3sUpgradeCheckpoint      *K3sUpgradeCheckpoint      `json:"k3sUpgradeCheckpoint,omitempty"`
	ProviderUpgradeCheckpoint *ProviderUpgradeCheckpoint `json:"providerUpgradeCheckpoint,omitempty"`
	SafetyEvidence            *OperationSafetyEvidence   `json:"safetyEvidence,omitempty"`
	// AgentAttestation is a durable Ed25519 signature over this report and the
	// digest of its exact signed maintenance permit. It authenticates the
	// Agent's attestation of the Operator's accepted host evidence; it is not a
	// host-held key or independent hardware attestation.
	AgentAttestation *OperationReportAttestation `json:"agentAttestation,omitempty"`
	// OperatorAttestation is a separate signature from the cluster-local
	// Operator. It is required before terminal success or cancellation can
	// release Hub reservations. It does not replace Agent authentication.
	OperatorAttestation *OperationReportAttestation `json:"operatorAttestation,omitempty"`
}

// OperationSafetyEvidence is signed by the local Operator, whose public key is
// pinned to the permanent cluster identity by the Hub. It binds the local
// safety decision to the exact signed permit and terminal report sequence.
// The evidence is an Operator assertion based on Kubernetes-local checks; it
// is not hardware attestation.
type OperationSafetyEvidence struct {
	Kind              string      `json:"kind"`
	OperationID       string      `json:"operationId"`
	ClusterID         string      `json:"clusterId"`
	ClusterUID        string      `json:"clusterUid"`
	TargetNodeName    string      `json:"targetNodeName"`
	TargetNodeUID     string      `json:"targetNodeUid"`
	Action            string      `json:"action"`
	FencingGeneration int64       `json:"fencingGeneration"`
	Attempt           int         `json:"attempt"`
	PermitDigest      string      `json:"permitDigest"`
	ReportSequence    int64       `json:"reportSequence"`
	VerifiedAt        metav1.Time `json:"verifiedAt"`
	Conditions        []string    `json:"conditions"`
}

func (in *OperationSafetyEvidence) DeepCopyInto(out *OperationSafetyEvidence) {
	*out = *in
	if in.Conditions != nil {
		out.Conditions = append([]string(nil), in.Conditions...)
	}
}

func (in *OperationSafetyEvidence) DeepCopy() *OperationSafetyEvidence {
	if in == nil {
		return nil
	}
	out := new(OperationSafetyEvidence)
	in.DeepCopyInto(out)
	return out
}

const (
	OperationSafetyNoMutation       = "NoMutation"
	OperationSafetyLocalRestored    = "LocalSafetyRestored"
	OperationSafetyProviderVerified = "ProviderStateVerified"
)

// ValidateOperationSafetyEvidence checks the structural bindings and the
// action-specific safety claims. The Hub separately verifies the Operator
// signature using the currently pinned cluster key.
func ValidateOperationSafetyEvidence(e OperationSafetyEvidence, report OperationReport, permit MaintenancePermit, permitDigest string) error {
	if e.OperationID != permit.OperationID || e.OperationID != report.OperationID ||
		e.ClusterID != permit.ClusterID || e.ClusterUID != permit.ClusterUID ||
		e.TargetNodeName != permit.NodeName || e.TargetNodeUID != permit.NodeUID ||
		e.Action != permit.Action || e.FencingGeneration != permit.FencingGeneration ||
		e.Attempt != operationAttempt(permit) || e.PermitDigest != permitDigest ||
		e.ReportSequence != report.Sequence || e.VerifiedAt.IsZero() {
		return fmt.Errorf("operation safety evidence binding mismatch")
	}
	switch e.Kind {
	case OperationSafetyNoMutation:
		if report.Phase != "Succeeded" && report.Phase != "Cancelled" && report.Phase != "Failed" {
			return fmt.Errorf("no-mutation evidence requires a terminal report")
		}
		if permit.Action != ValidateOnly && report.Phase != "Cancelled" && report.Phase != "Failed" {
			return fmt.Errorf("no-mutation evidence is not valid for this action outcome")
		}
		if len(e.Conditions) != 1 || e.Conditions[0] != "NoMutationObserved" {
			return fmt.Errorf("no-mutation evidence conditions are invalid")
		}
		for _, event := range report.Events {
			switch event.Phase {
			case "Cordoning", "Draining", "Executing", "Rebooting", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "RecoveryRequired":
				return fmt.Errorf("report contains a mutation or recovery phase")
			}
		}
	case OperationSafetyLocalRestored:
		if report.Phase != "Succeeded" && report.Phase != "Cancelled" && report.Phase != "Failed" {
			return fmt.Errorf("restoration evidence requires a terminal report")
		}
		if permit.Action == ValidateOnly || permit.Action == UpgradeNodePool {
			return fmt.Errorf("local restoration evidence is not valid for this action")
		}
		if !exactSafetyConditions(e.Conditions, "CordonRestored", "NodeReady", "WorkloadsRecovered", "StorageHealthy", "QuorumHealthy") {
			return fmt.Errorf("local restoration evidence is incomplete")
		}
		if (!reportContainsPhase(report, "Cordoning") && !report.preflightRecovery(permit)) || !reportContainsPhase(report, "Uncordoning") ||
			(!reportContainsPhase(report, "VerifyingWorkloads") && !reportContainsPhase(report, "RecoveryRequired")) {
			return fmt.Errorf("local restoration evidence lacks a mutation and recovery path")
		}
	case OperationSafetyProviderVerified:
		if report.Phase != "Succeeded" && report.Phase != "Cancelled" || permit.Action != UpgradeNodePool {
			return fmt.Errorf("provider evidence is not valid for this action outcome")
		}
		if !exactSafetyConditions(e.Conditions, "ProviderOperationTerminal", "ProviderVersionVerified", "WorkloadsRecovered") {
			return fmt.Errorf("provider evidence is incomplete")
		}
		if !report.ProviderSafetyVerified() {
			return fmt.Errorf("provider evidence lacks matching terminal checkpoint or verification phases")
		}
	default:
		return fmt.Errorf("unknown operation safety evidence kind")
	}
	return nil
}

// Host preflight persists the original scheduling state before cordon intent.
// Only the pre-mutation recovery path can substitute for that intent.
func (r OperationReport) preflightRecovery(p MaintenancePermit) bool {
	if (r.Phase != "Failed" && r.Phase != "Cancelled") || !r.ValidateForAction(p.Action) {
		return false
	}
	preflight, recovery := false, false
	for i, event := range r.Events {
		switch event.Phase {
		case "Pending", "Validating", "SafetyChecking", "Blocked":
		case "Preflighting":
			preflight = true
		case "RecoveryRequired":
			if !preflight {
				return false
			}
			recovery = true
		case "Uncordoning":
			if !recovery {
				return false
			}
		case "Failed", "Cancelled":
			if i != len(r.Events)-1 {
				return false
			}
		default:
			return false
		}
	}
	if !recovery {
		return false
	}
	switch p.Action {
	case UpgradePackages:
		cp := r.UpgradeCheckpoint
		return cp != nil && cp.NodeUID == p.NodeUID && cp.PlanDigest == p.PlanDigest &&
			(cp.Phase == UpgradePreflighting && cp.Outcome == "" || cp.Phase == UpgradeFailed && cp.Outcome == "Failed") &&
			!cp.RebootRequested && cp.InterruptedPhase == "" && cp.RecoveryReference == "" &&
			cp.RecoveryRetryToken == "" && len(cp.Receipts) == 0 && cp.MachineID == "" &&
			cp.ExecutionReference == "kordex-ee-"+strings.ReplaceAll(p.OperationID, "-", "")+"-preflight"
	case UpgradeK3s:
		cp := r.K3sUpgradeCheckpoint
		return r.Phase == "Failed" && cp != nil && cp.NodeUID == p.NodeUID && cp.PlanDigest == p.PlanDigest &&
			cp.Phase == K3sCheckpointFailed && !cp.MutationMayHaveStarted &&
			cp.PlanUID == "" && cp.JobUID == "" && cp.JobName == ""
	default:
		return false
	}
}

// ProviderSafetyVerified checks the provider path shared by the Operator and Hub.
// A submitted upgrade can finish successfully after cancellation was requested.
func (report OperationReport) ProviderSafetyVerified() bool {
	cp := report.ProviderUpgradeCheckpoint
	if cp == nil || cp.Validate() != nil || !reportContainsPhase(report, "VerifyingWorkloads") {
		return false
	}
	alreadyAtTarget := cp.InitialVersion == cp.TargetVersion && cp.OperationName == "" && reportContainsPhase(report, "VerifyingNode")
	if !reportContainsPhase(report, "Executing") && !alreadyAtTarget {
		return false
	}
	switch report.Phase {
	case "Succeeded":
		return cp.Phase == "Succeeded" && !cp.CancelRequested
	case "Cancelled":
		return cp.Phase == "Cancelled" || (cp.Phase == "Succeeded" && cp.CancelRequested)
	default:
		return false
	}
}

func reportContainsPhase(report OperationReport, phase string) bool {
	for _, event := range report.Events {
		if event.Phase == phase {
			return true
		}
	}
	return false
}

func exactSafetyConditions(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	seen := make(map[string]bool, len(got))
	for _, value := range got {
		if seen[value] {
			return false
		}
		seen[value] = true
	}
	for _, value := range want {
		if !seen[value] {
			return false
		}
	}
	return true
}

func operationAttempt(permit MaintenancePermit) int {
	if permit.Attempt > 0 {
		return permit.Attempt
	}
	return 1
}

func validMaintenanceAction(action string) bool {
	switch action {
	case ValidateOnly, DrainAndVerify, UpgradePackages, UpgradeNodePool, UpgradeK3s:
		return true
	default:
		return false
	}
}

// OperationReportAttestation makes a maintenance report independently
// verifiable after the request's transport signature and nonce have expired.
// AgentAttestation uses the Agent identity key; OperatorAttestation uses the
// separately domain-separated cluster-local Operator key.
type OperationReportAttestation struct {
	KeyID        string `json:"keyId"`
	PermitDigest string `json:"permitDigest"`
	Signature    string `json:"signature"`
}

const OperationReportAttestationDomain = "kordex.operation-report.v1\n"
const OperatorOperationReportAttestationDomain = "kordex.operation-report.operator.v1\n"

type operationReportSigningEnvelope struct {
	PermitDigest string          `json:"permitDigest"`
	KeyID        string          `json:"keyId"`
	Report       OperationReport `json:"report"`
}

// SignOperationReport adds a detached signature using the Agent identity that
// already authenticates management API requests.
func SignOperationReport(report OperationReport, permitDigest string, key ed25519.PrivateKey) (OperationReport, error) {
	if len(key) != ed25519.PrivateKeySize || !ValidSHA256Digest(permitDigest) {
		return report, fmt.Errorf("invalid operation report signer or identity")
	}
	public := key.Public().(ed25519.PublicKey)
	keyID := KeyID(public)
	payload, err := operationReportSigningBytes(report, permitDigest, keyID)
	if err != nil {
		return report, err
	}
	report.AgentAttestation = &OperationReportAttestation{KeyID: keyID, PermitDigest: permitDigest, Signature: Proof(key, append([]byte(OperationReportAttestationDomain), payload...))}
	return report, nil
}

// SignOperatorOperationReport adds the independent local Operator signature
// used to authorize terminal reservation release.
func SignOperatorOperationReport(report OperationReport, permitDigest string, key ed25519.PrivateKey) (OperationReport, error) {
	if len(key) != ed25519.PrivateKeySize || !ValidSHA256Digest(permitDigest) || report.SafetyEvidence == nil {
		return report, fmt.Errorf("invalid operation safety report signer or evidence")
	}
	public := key.Public().(ed25519.PublicKey)
	keyID := KeyID(public)
	payload, err := operationReportSigningBytes(report, permitDigest, keyID)
	if err != nil {
		return report, err
	}
	report.OperatorAttestation = &OperationReportAttestation{KeyID: keyID, PermitDigest: permitDigest, Signature: Proof(key, append([]byte(OperatorOperationReportAttestationDomain), payload...))}
	return report, nil
}

// VerifyOperationReportAttestation checks the detached report signature using
// the public key already registered for the authenticated Agent identity.
func VerifyOperationReportAttestation(report OperationReport, permitDigest string, public ed25519.PublicKey) bool {
	if report.AgentAttestation == nil || len(public) != ed25519.PublicKeySize || report.AgentAttestation.KeyID != KeyID(public) || report.AgentAttestation.PermitDigest != permitDigest {
		return false
	}
	payload, err := operationReportSigningBytes(report, permitDigest, report.AgentAttestation.KeyID)
	return err == nil && VerifyProof(public, append([]byte(OperationReportAttestationDomain), payload...), report.AgentAttestation.Signature)
}

func VerifyOperatorOperationReportAttestation(report OperationReport, permitDigest string, public ed25519.PublicKey) bool {
	if report.OperatorAttestation == nil || len(public) != ed25519.PublicKeySize || report.OperatorAttestation.KeyID != KeyID(public) || report.OperatorAttestation.PermitDigest != permitDigest {
		return false
	}
	payload, err := operationReportSigningBytes(report, permitDigest, report.OperatorAttestation.KeyID)
	return err == nil && VerifyProof(public, append([]byte(OperatorOperationReportAttestationDomain), payload...), report.OperatorAttestation.Signature)
}

func operationReportSigningBytes(report OperationReport, permitDigest, keyID string) ([]byte, error) {
	report.AgentAttestation = nil
	report.OperatorAttestation = nil
	return json.Marshal(operationReportSigningEnvelope{PermitDigest: permitDigest, KeyID: keyID, Report: report})
}

type OperationSync struct {
	Reports []OperationReport `json:"reports"`
}
type OperationSyncResult struct {
	Controls     []OperationControl   `json:"controls"`
	Commands     []MaintenanceCommand `json:"commands"`
	Acknowledged map[string]int64     `json:"acknowledged"`
	ServerTime   time.Time            `json:"serverTime"`
}

// PodLogSync is separate from maintenance synchronization so read-only log
// retrieval remains available while maintenance command delivery is disabled.
type PodLogSync struct {
	Results []PodLogResult `json:"results"`
}

type PodLogSyncResult struct {
	Requests   []PodLogRequest `json:"requests"`
	ServerTime time.Time       `json:"serverTime"`
}

// PodLogRequest is an explicitly authorized, short-lived request for one
// bounded Kubernetes pods/log response. It cannot express exec or API proxy
// operations. The spoke revalidates the Pod UID and container immediately
// before and after reading the log subresource.
type PodLogRequest struct {
	RequestID string    `json:"requestId"`
	Namespace string    `json:"namespace"`
	PodName   string    `json:"podName"`
	PodUID    string    `json:"podUid"`
	Container string    `json:"container"`
	Previous  bool      `json:"previous"`
	TailLines int64     `json:"tailLines"`
	MaxBytes  int64     `json:"maxBytes"`
	ExpiresAt time.Time `json:"expiresAt"`
}

const (
	MaxPodLogBytes = 256 << 10
	MaxPodLogLines = 2000
)

func (r PodLogRequest) ValidateAt(now time.Time) bool {
	return ValidUUID(r.RequestID) && validEvidenceText(r.Namespace, 253) && utf8.ValidString(r.Namespace) && validEvidenceText(r.PodName, 253) && utf8.ValidString(r.PodName) &&
		validEvidenceText(r.PodUID, 128) && utf8.ValidString(r.PodUID) && validEvidenceText(r.Container, 253) && utf8.ValidString(r.Container) && r.TailLines >= 1 && r.TailLines <= MaxPodLogLines &&
		r.MaxBytes >= 1 && r.MaxBytes <= MaxPodLogBytes && !r.ExpiresAt.IsZero() && r.ExpiresAt.After(now) && r.ExpiresAt.Before(now.Add(2*time.Minute))
}

// PodLogResult contains content only for a single explicit request. Content
// is excluded from audit metadata and is deleted by the hub after retrieval
// or short TTL expiry.
type PodLogResult struct {
	RequestID   string    `json:"requestId"`
	State       string    `json:"state"`
	Content     string    `json:"content,omitempty"`
	Truncated   bool      `json:"truncated,omitempty"`
	CompletedAt time.Time `json:"completedAt"`
}

func (r PodLogResult) ValidateAt(now time.Time) bool {
	return r.Validate() && !r.CompletedAt.After(now.Add(30*time.Second)) && !r.CompletedAt.Before(now.Add(-2*time.Minute))
}

func (r PodLogResult) Validate() bool {
	if !ValidUUID(r.RequestID) || r.CompletedAt.IsZero() {
		return false
	}
	if len(r.Content) > MaxPodLogBytes || !utf8.ValidString(r.Content) {
		return false
	}
	switch r.State {
	case "Succeeded":
		return true
	case "Denied", "Unavailable", "TimedOut", "StalePod", "InvalidContainer", "Failed":
		return r.Content == "" && !r.Truncated
	default:
		return false
	}
}

func TerminalPhase(phase string) bool {
	return phase == "Succeeded" || phase == "Failed" || phase == "Cancelled"
}
func ValidPhase(phase string) bool {
	switch phase {
	case "Pending", "Validating", "SafetyChecking", "Blocked", "Preflighting", "Cordoning", "Draining", "Executing", "Rebooting", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "RecoveryRequired", "Succeeded", "Failed", "Cancelled":
		return true
	}
	return false
}

// CanAdvanceMaintenancePhase checks the durable operation state machine. The
// resume phase is required only when leaving Blocked; callers that validate a
// signed report infer it from the most recent non-Blocked event.
func CanAdvanceMaintenancePhase(from, to, resume string) bool {
	if !ValidPhase(to) {
		return false
	}
	if from == "" {
		return to == "Pending" || to == "Failed" || to == "Cancelled" || to == "RecoveryRequired"
	}
	if !ValidPhase(from) {
		return false
	}
	if from == to {
		return true
	}
	if TerminalPhase(from) {
		// A terminal record that still owns a cordon must re-enter recovery.
		return to == "RecoveryRequired"
	}
	if from == "Blocked" {
		if !ValidPhase(resume) || resume == "Blocked" || TerminalPhase(resume) {
			return false
		}
		// A blocked operation resumes at the phase that was interrupted. That
		// phase may be re-entered after its safety condition clears (for example,
		// a PDB or workload-health blocker during Draining).
		if to == resume {
			return true
		}
		from = resume
	}
	if to == "Blocked" || to == "RecoveryRequired" {
		return true
	}
	edges := map[string]map[string]struct{}{
		"Pending":            {"Validating": {}, "Failed": {}, "Cancelled": {}},
		"Validating":         {"SafetyChecking": {}, "Failed": {}, "Cancelled": {}},
		"SafetyChecking":     {"Preflighting": {}, "Cordoning": {}, "Executing": {}, "VerifyingNode": {}, "Succeeded": {}, "Failed": {}, "Cancelled": {}},
		"Preflighting":       {"Cordoning": {}, "Failed": {}},
		"Cordoning":          {"Draining": {}, "Failed": {}},
		"Draining":           {"Executing": {}, "VerifyingNode": {}, "Failed": {}},
		"Executing":          {"Rebooting": {}, "VerifyingNode": {}},
		"Rebooting":          {"VerifyingNode": {}},
		"VerifyingNode":      {"VerifyingWorkloads": {}},
		"VerifyingWorkloads": {"Uncordoning": {}, "Succeeded": {}, "Cancelled": {}},
		"Uncordoning":        {"Succeeded": {}, "Failed": {}, "Cancelled": {}},
		"RecoveryRequired":   {"VerifyingNode": {}, "VerifyingWorkloads": {}, "Uncordoning": {}},
	}
	_, ok := edges[from][to]
	return ok
}

func (r OperationReport) Validate() bool {
	if !ValidUUID(r.OperationID) || r.OperationID != strings.ToLower(r.OperationID) || r.Sequence < 1 || !ValidPhase(r.Phase) || len(r.Reason) > 128 || len(r.Events) > 256 {
		return false
	}
	if r.AgentAttestation != nil {
		signature, err := base64.RawStdEncoding.DecodeString(r.AgentAttestation.Signature)
		if !ValidSHA256Digest(r.AgentAttestation.KeyID) || !ValidSHA256Digest(r.AgentAttestation.PermitDigest) || err != nil || len(signature) != ed25519.SignatureSize {
			return false
		}
	}
	if r.OperatorAttestation != nil {
		signature, err := base64.RawStdEncoding.DecodeString(r.OperatorAttestation.Signature)
		if !ValidSHA256Digest(r.OperatorAttestation.KeyID) || !ValidSHA256Digest(r.OperatorAttestation.PermitDigest) || err != nil || len(signature) != ed25519.SignatureSize {
			return false
		}
	}
	if r.SafetyEvidence != nil {
		e := r.SafetyEvidence
		if e.Kind == "" || !ValidUUID(e.OperationID) || !ValidUUID(e.ClusterID) || e.ClusterUID == "" || len(e.ClusterUID) > 128 ||
			!validName(e.TargetNodeName, 253) || e.TargetNodeUID == "" || len(e.TargetNodeUID) > 128 ||
			!validMaintenanceAction(e.Action) || e.FencingGeneration < 0 || e.Attempt < 1 || !ValidSHA256Digest(e.PermitDigest) ||
			e.ReportSequence < 1 || e.VerifiedAt.IsZero() || len(e.Conditions) > 8 {
			return false
		}
		for _, condition := range e.Conditions {
			if len(condition) == 0 || len(condition) > 64 {
				return false
			}
		}
	}
	last := int64(0)
	for i, e := range r.Events {
		if e.Sequence != last+1 || e.Sequence > r.Sequence || !ValidPhase(e.Phase) || len(e.Reason) > 128 || len(e.ResourceUID) > 128 || e.Time.IsZero() {
			return false
		}
		if i == 0 {
			if !CanAdvanceMaintenancePhase("", e.Phase, "") {
				return false
			}
		} else {
			// Event sequence is the durable ordering source, but timestamps must
			// not contradict that order. Equal timestamps are valid for clocks
			// with coarse resolution; backwards timestamps are not.
			if e.Time.Before(&r.Events[i-1].Time) {
				return false
			}
			previous := r.Events[i-1].Phase
			resume := ""
			if TerminalPhase(previous) && e.Phase == "RecoveryRequired" && e.Reason != "TerminalRecoveryIncomplete" {
				return false
			}
			if previous == "Blocked" {
				for j := i - 2; j >= 0; j-- {
					if r.Events[j].Phase != "Blocked" {
						resume = r.Events[j].Phase
						break
					}
				}
			}
			if !CanAdvanceMaintenancePhase(previous, e.Phase, resume) {
				return false
			}
		}
		last = e.Sequence
	}
	if r.UpgradeCheckpoint != nil && ValidateUpgradeCheckpoint(*r.UpgradeCheckpoint) != nil {
		return false
	}
	if r.K3sUpgradeCheckpoint != nil && r.K3sUpgradeCheckpoint.Validate() != nil {
		return false
	}
	if r.ProviderUpgradeCheckpoint != nil && r.ProviderUpgradeCheckpoint.Validate() != nil {
		return false
	}
	checkpoints := 0
	if r.UpgradeCheckpoint != nil {
		checkpoints++
	}
	if r.K3sUpgradeCheckpoint != nil {
		checkpoints++
	}
	if r.ProviderUpgradeCheckpoint != nil {
		checkpoints++
	}
	if checkpoints > 1 {
		return false
	}
	return len(r.Events) > 0 && last == r.Sequence && r.Events[len(r.Events)-1].Phase == r.Phase && r.Events[len(r.Events)-1].Reason == r.Reason
}

// ValidateAt applies a receiver-clock bound to timestamps that are otherwise
// structurally valid. Operation reports are signed by cluster agents, so a
// signature alone does not make their wall-clock timestamps trustworthy.
func (r OperationReport) ValidateAt(now time.Time, allowedFutureSkew time.Duration) bool {
	if now.IsZero() || allowedFutureSkew < 0 || !r.Validate() {
		return false
	}
	latest := now.Add(allowedFutureSkew)
	if r.SafetyEvidence != nil {
		if r.SafetyEvidence.VerifiedAt.After(latest) || len(r.Events) == 0 || r.SafetyEvidence.VerifiedAt.Before(&r.Events[len(r.Events)-1].Time) {
			return false
		}
	}
	for _, event := range r.Events {
		if event.Time.Time.After(latest) {
			return false
		}
	}
	if checkpoint := r.UpgradeCheckpoint; checkpoint != nil {
		if checkpoint.UpdatedAt.Time.After(latest) {
			return false
		}
		for _, receipt := range checkpoint.Receipts {
			if receipt.CompletedAt.Time.After(latest) {
				return false
			}
		}
	}
	if checkpoint := r.ProviderUpgradeCheckpoint; checkpoint != nil {
		if checkpoint.UpdatedAt.Time.After(latest) || !checkpoint.IntentAt.IsZero() && checkpoint.IntentAt.Time.After(latest) {
			return false
		}
	}
	if checkpoint := r.K3sUpgradeCheckpoint; checkpoint != nil && checkpoint.UpdatedAt.Time.After(latest) {
		return false
	}
	return true
}

// ValidateForAction prevents a signed agent report from attributing lifecycle
// phases to an operation that cannot perform them. Local operator checks stay
// authoritative; this is a second audit-ingestion consistency boundary.
func (r OperationReport) ValidateForAction(action string) bool {
	if !r.Validate() {
		return false
	}
	allowed := map[string]map[string]struct{}{
		ValidateOnly:    phaseSet("Pending", "Validating", "SafetyChecking", "Blocked", "Succeeded", "Failed", "Cancelled"),
		DrainAndVerify:  phaseSet("Pending", "Validating", "SafetyChecking", "Blocked", "Cordoning", "Draining", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "RecoveryRequired", "Succeeded", "Failed", "Cancelled"),
		UpgradePackages: phaseSet("Pending", "Validating", "SafetyChecking", "Blocked", "Preflighting", "Cordoning", "Draining", "Executing", "Rebooting", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "RecoveryRequired", "Succeeded", "Failed", "Cancelled"),
		UpgradeNodePool: phaseSet("Pending", "Validating", "SafetyChecking", "Blocked", "Executing", "VerifyingNode", "VerifyingWorkloads", "RecoveryRequired", "Succeeded", "Failed", "Cancelled"),
		UpgradeK3s:      phaseSet("Pending", "Validating", "SafetyChecking", "Blocked", "Preflighting", "Cordoning", "Draining", "Executing", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "RecoveryRequired", "Succeeded", "Failed", "Cancelled"),
	}
	phases, ok := allowed[action]
	if !ok {
		return false
	}
	for _, event := range r.Events {
		if _, ok := phases[event.Phase]; !ok {
			return false
		}
	}
	for i := 1; i < len(r.Events); i++ {
		from := r.Events[i-1].Phase
		if from == "Blocked" {
			from = ""
			for j := i - 2; j >= 0; j-- {
				if r.Events[j].Phase != "Blocked" {
					from = r.Events[j].Phase
					break
				}
			}
		}
		if !maintenanceActionEdge(action, from, r.Events[i].Phase) {
			return false
		}
	}
	if r.UpgradeCheckpoint != nil && action != UpgradePackages || r.K3sUpgradeCheckpoint != nil && action != UpgradeK3s || r.ProviderUpgradeCheckpoint != nil && action != UpgradeNodePool {
		return false
	}
	seen := make(map[string]struct{}, len(r.Events))
	for _, event := range r.Events {
		seen[event.Phase] = struct{}{}
	}
	if action == UpgradePackages {
		for _, phase := range []string{"Preflighting", "Cordoning", "Draining", "Executing", "Rebooting", "VerifyingNode", "VerifyingWorkloads", "Uncordoning"} {
			if _, exists := seen[phase]; exists && r.UpgradeCheckpoint == nil {
				return false
			}
		}
	}
	if action == UpgradeNodePool {
		for _, phase := range []string{"Executing", "VerifyingNode", "VerifyingWorkloads"} {
			if _, exists := seen[phase]; exists && r.ProviderUpgradeCheckpoint == nil {
				return false
			}
		}
	}
	if action == UpgradeK3s {
		for _, phase := range []string{"Preflighting", "Cordoning", "Draining", "Executing", "VerifyingNode", "VerifyingWorkloads", "Uncordoning"} {
			if _, exists := seen[phase]; exists && r.K3sUpgradeCheckpoint == nil {
				return false
			}
		}
	}
	if r.Phase == "Succeeded" {
		switch action {
		case ValidateOnly:
			if _, ok := seen["SafetyChecking"]; !ok {
				return false
			}
		case DrainAndVerify:
			for _, phase := range []string{"Cordoning", "Draining", "VerifyingNode", "VerifyingWorkloads", "Uncordoning"} {
				if _, ok := seen[phase]; !ok {
					return false
				}
			}
		case UpgradePackages:
			for _, phase := range []string{"Preflighting", "Cordoning", "Draining", "Executing", "VerifyingNode", "VerifyingWorkloads", "Uncordoning"} {
				if _, ok := seen[phase]; !ok {
					return false
				}
			}
			if r.UpgradeCheckpoint == nil || !successfulUpgradeCheckpointValid(*r.UpgradeCheckpoint, r.OperationID) {
				return false
			}
			if r.UpgradeCheckpoint.RebootRequested {
				if _, ok := seen["Rebooting"]; !ok {
					return false
				}
			} else if _, ok := seen["Rebooting"]; ok {
				return false
			}
		case UpgradeNodePool:
			if _, ok := seen["VerifyingWorkloads"]; !ok || r.ProviderUpgradeCheckpoint == nil || r.ProviderUpgradeCheckpoint.Phase != "Succeeded" {
				return false
			}
			if r.ProviderUpgradeCheckpoint.InitialVersion == "" || len(r.ProviderUpgradeCheckpoint.InitialNodeIdentityDigests) == 0 {
				return false
			}
			_, executed := seen["Executing"]
			if !executed && r.ProviderUpgradeCheckpoint.InitialVersion != r.ProviderUpgradeCheckpoint.TargetVersion {
				return false
			}
		case UpgradeK3s:
			for _, phase := range []string{"Preflighting", "Cordoning", "Draining", "Executing", "VerifyingNode", "VerifyingWorkloads", "Uncordoning"} {
				if _, ok := seen[phase]; !ok {
					return false
				}
			}
			if r.K3sUpgradeCheckpoint == nil || r.K3sUpgradeCheckpoint.Phase != K3sCheckpointCompleted || r.K3sUpgradeCheckpoint.RunningVersion != r.K3sUpgradeCheckpoint.TargetVersion || !r.K3sUpgradeCheckpoint.NodeReady || !r.K3sUpgradeCheckpoint.ControlPlaneHealthy || !r.K3sUpgradeCheckpoint.WorkloadsRecovered || !r.K3sUpgradeCheckpoint.CleanupCompleted {
				return false
			}
		}
	}
	return true
}

func maintenanceActionEdge(action, from, to string) bool {
	if from == to {
		return true
	}
	if to == "Blocked" {
		return !TerminalPhase(from)
	}
	if to == "RecoveryRequired" {
		return action != ValidateOnly
	}
	if TerminalPhase(from) {
		return to == "RecoveryRequired" && action != ValidateOnly
	}
	common := map[string]map[string]struct{}{
		"Pending":    {"Validating": {}, "Failed": {}, "Cancelled": {}},
		"Validating": {"SafetyChecking": {}, "Failed": {}, "Cancelled": {}},
	}
	if edges, ok := common[from]; ok {
		_, ok = edges[to]
		return ok
	}
	edges := map[string]map[string]map[string]struct{}{
		ValidateOnly: {
			"SafetyChecking": {"Succeeded": {}, "Failed": {}, "Cancelled": {}},
		},
		DrainAndVerify: {
			"SafetyChecking":     {"Cordoning": {}, "Failed": {}, "Cancelled": {}},
			"Cordoning":          {"Draining": {}},
			"Draining":           {"VerifyingNode": {}},
			"VerifyingNode":      {"VerifyingWorkloads": {}},
			"VerifyingWorkloads": {"Uncordoning": {}, "Cancelled": {}},
			"Uncordoning":        {"Succeeded": {}, "Failed": {}, "Cancelled": {}},
			"RecoveryRequired":   {"VerifyingNode": {}, "VerifyingWorkloads": {}, "Uncordoning": {}},
		},
		UpgradePackages: {
			"SafetyChecking":     {"Preflighting": {}, "Failed": {}, "Cancelled": {}},
			"Preflighting":       {"Cordoning": {}, "Failed": {}},
			"Cordoning":          {"Draining": {}, "Failed": {}},
			"Draining":           {"Executing": {}, "Failed": {}},
			"Executing":          {"Rebooting": {}, "VerifyingNode": {}},
			"Rebooting":          {"VerifyingNode": {}},
			"VerifyingNode":      {"VerifyingWorkloads": {}},
			"VerifyingWorkloads": {"Uncordoning": {}, "Cancelled": {}},
			"Uncordoning":        {"Succeeded": {}, "Failed": {}, "Cancelled": {}},
			"RecoveryRequired":   {"VerifyingNode": {}, "VerifyingWorkloads": {}, "Uncordoning": {}},
		},
		UpgradeNodePool: {
			"SafetyChecking":     {"Executing": {}, "VerifyingNode": {}, "Failed": {}, "Cancelled": {}},
			"Executing":          {"VerifyingNode": {}},
			"VerifyingNode":      {"VerifyingWorkloads": {}},
			"VerifyingWorkloads": {"Succeeded": {}, "Cancelled": {}},
			"RecoveryRequired":   {"VerifyingNode": {}, "VerifyingWorkloads": {}},
		},
		UpgradeK3s: {
			"SafetyChecking":     {"Preflighting": {}, "Failed": {}, "Cancelled": {}},
			"Preflighting":       {"Cordoning": {}, "Failed": {}},
			"Cordoning":          {"Draining": {}, "Failed": {}},
			"Draining":           {"Executing": {}, "Failed": {}},
			"Executing":          {"VerifyingNode": {}},
			"VerifyingNode":      {"VerifyingWorkloads": {}},
			"VerifyingWorkloads": {"Uncordoning": {}, "Cancelled": {}},
			"Uncordoning":        {"Succeeded": {}, "Failed": {}, "Cancelled": {}},
			"RecoveryRequired":   {"VerifyingNode": {}, "VerifyingWorkloads": {}, "Uncordoning": {}},
		},
	}
	byPhase, ok := edges[action]
	if !ok {
		return false
	}
	allowed, ok := byPhase[from]
	if !ok {
		return false
	}
	_, ok = allowed[to]
	return ok
}

func phaseSet(phases ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(phases))
	for _, phase := range phases {
		set[phase] = struct{}{}
	}
	return set
}

func successfulUpgradeCheckpointValid(checkpoint UpgradeCheckpoint, operationID string) bool {
	if checkpoint.Phase != UpgradeSucceeded || !machineIDToken.MatchString(checkpoint.MachineID) || !ValidUUID(checkpoint.BootID) {
		return false
	}
	var preflight, apply, reboot *UpgradeReceiptEvidence
	preflightIndex, applyIndex, rebootIndex := -1, -1, -1
	for i := range checkpoint.Receipts {
		receipt := &checkpoint.Receipts[i]
		switch receipt.Phase {
		case "preflight":
			preflight = receipt
			preflightIndex = i
		case "apply":
			apply = receipt
			applyIndex = i
		case "reboot":
			reboot = receipt
			rebootIndex = i
		}
	}
	if preflight == nil || apply == nil || preflightIndex >= applyIndex || reboot != nil && rebootIndex <= applyIndex || preflight.MachineID != checkpoint.MachineID || preflight.BootIDBefore != apply.BootIDBefore || preflight.BootIDAfter != apply.BootIDAfter {
		return false
	}
	applyMarker := apply.ActionMarker
	if apply.MachineID != checkpoint.MachineID || apply.BootIDBefore != apply.BootIDAfter || len(apply.Packages) == 0 || applyMarker == nil || applyMarker.Validate() != nil || applyMarker.OperationID != operationID || applyMarker.ActionDigest != checkpoint.PlanDigest || applyMarker.NodeUID != checkpoint.NodeUID || applyMarker.MachineID != checkpoint.MachineID || applyMarker.BootID != apply.BootIDBefore || applyMarker.Phase != "packages-verified" || applyMarker.Sequence != 2 {
		return false
	}
	if checkpoint.RebootRequested {
		if checkpoint.Outcome != "PackagesAndRebootVerified" || !apply.RebootRequired || reboot == nil || !reboot.RebootRequired || !reboot.Rebooted || reboot.MachineID != checkpoint.MachineID || reboot.BootIDBefore != apply.BootIDAfter || reboot.BootIDAfter != checkpoint.BootID || reboot.ExpectedKernelVersion != apply.ExpectedKernelVersion {
			return false
		}
		if len(reboot.Packages) != len(apply.Packages) {
			return false
		}
		for name, version := range apply.Packages {
			if reboot.Packages[name] != version {
				return false
			}
		}
		rebootMarker := reboot.ActionMarker
		if rebootMarker == nil || rebootMarker.Validate() != nil || rebootMarker.OperationID != operationID || rebootMarker.ActionDigest != checkpoint.PlanDigest || rebootMarker.NodeUID != checkpoint.NodeUID || rebootMarker.MachineID != checkpoint.MachineID || rebootMarker.BootID != reboot.BootIDAfter || rebootMarker.Phase != "reboot-verified" || rebootMarker.Sequence != 4 {
			return false
		}
		return checkpoint.BootID != apply.BootIDAfter
	}
	return checkpoint.Outcome == "PackagesVerified" && !apply.RebootRequired && reboot == nil && checkpoint.BootID == apply.BootIDAfter && (apply.ExpectedKernelVersion == "" || apply.KernelVersion == apply.ExpectedKernelVersion)
}

// DeepCopyInto allows CRD status snapshots to copy the shared event value safely.
func (in *PhaseEvent) DeepCopyInto(out *PhaseEvent) { *out = *in; in.Time.DeepCopyInto(&out.Time) }
