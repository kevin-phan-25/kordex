package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"kordex.local/api/lifecycle"
)

// K3sCheckpointPhase is the durable local SUC execution progression. The
// checkpoint is reported independently from the outer maintenance phases so
// a restart can distinguish a never-submitted Plan from a possibly-running
// privileged native upgrade.
type K3sCheckpointPhase string

const (
	K3sCheckpointReserved           K3sCheckpointPhase = "Reserved"
	K3sCheckpointPlanSubmission     K3sCheckpointPhase = "PlanSubmissionIntent"
	K3sCheckpointPlanSubmitted      K3sCheckpointPhase = "PlanSubmitted"
	K3sCheckpointJobAdmitted        K3sCheckpointPhase = "JobAdmitted"
	K3sCheckpointExecuting          K3sCheckpointPhase = "Executing"
	K3sCheckpointNodeReconnecting   K3sCheckpointPhase = "NodeReconnecting"
	K3sCheckpointVerifying          K3sCheckpointPhase = "Verifying"
	K3sCheckpointWorkloadRecovery   K3sCheckpointPhase = "WorkloadRecovery"
	K3sCheckpointCompleted          K3sCheckpointPhase = "Completed"
	K3sCheckpointFailed             K3sCheckpointPhase = "Failed"
	K3sCheckpointOutcomeUnknown     K3sCheckpointPhase = "OutcomeUnknown"
	K3sCheckpointRecoveryRequired   K3sCheckpointPhase = "RecoveryRequired"
	K3sCheckpointManualIntervention K3sCheckpointPhase = "ManualIntervention"
)

// K3sUpgradeCheckpoint preserves SUC resource identities and the outcome
// uncertainty boundary across operator/agent restarts. MutationMayHaveStarted
// becomes true before a Plan API request that could be acknowledged late; an
// ambiguous result therefore cannot be retried as a fresh upgrade.
type K3sUpgradeCheckpoint struct {
	// +kubebuilder:validation:Pattern="^[a-f0-9]{64}$"
	PlanDigest string `json:"planDigest"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	NodeUID string `json:"nodeUid"`
	// +kubebuilder:validation:Enum=Reserved;PlanSubmissionIntent;PlanSubmitted;JobAdmitted;Executing;NodeReconnecting;Verifying;WorkloadRecovery;Completed;Failed;OutcomeUnknown;RecoveryRequired;ManualIntervention
	Phase K3sCheckpointPhase `json:"phase"`
	// +kubebuilder:validation:Minimum=1
	Sequence  int64       `json:"sequence"`
	UpdatedAt metav1.Time `json:"updatedAt"`
	// +kubebuilder:validation:MaxLength=253
	PlanName string `json:"planName"`
	// +kubebuilder:validation:MaxLength=128
	PlanUID string `json:"planUid,omitempty"`
	// +kubebuilder:validation:MaxLength=253
	JobName string `json:"jobName,omitempty"`
	// +kubebuilder:validation:MaxLength=128
	JobUID string `json:"jobUid,omitempty"`
	// +kubebuilder:validation:Pattern="^v[0-9]+\\.[0-9]+\\.[0-9]+\\+k3s[0-9]+$"
	TargetVersion string `json:"targetVersion"`
	// +kubebuilder:validation:Pattern="^[a-f0-9]{64}$"
	ArtifactDigest string `json:"artifactDigest"`
	// +kubebuilder:validation:Pattern="^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
	SUCControllerUID       string `json:"sucControllerUid"`
	MutationMayHaveStarted bool   `json:"mutationMayHaveStarted,omitempty"`
	RunningVersion         string `json:"runningVersion,omitempty"`
	NodeReady              bool   `json:"nodeReady,omitempty"`
	ControlPlaneHealthy    bool   `json:"controlPlaneHealthy,omitempty"`
	WorkloadsRecovered     bool   `json:"workloadsRecovered,omitempty"`
	CleanupCompleted       bool   `json:"cleanupCompleted,omitempty"`
}

func (in *K3sUpgradeCheckpoint) DeepCopyInto(out *K3sUpgradeCheckpoint) {
	*out = *in
	in.UpdatedAt.DeepCopyInto(&out.UpdatedAt)
}

func (in *K3sUpgradeCheckpoint) DeepCopy() *K3sUpgradeCheckpoint {
	if in == nil {
		return nil
	}
	out := new(K3sUpgradeCheckpoint)
	in.DeepCopyInto(out)
	return out
}

var k3sTargetVersionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+\+k3s[0-9]+$`)

var k3sCheckpointEdges = map[K3sCheckpointPhase]map[K3sCheckpointPhase]struct{}{
	K3sCheckpointReserved:         {K3sCheckpointPlanSubmission: {}, K3sCheckpointFailed: {}},
	K3sCheckpointPlanSubmission:   {K3sCheckpointPlanSubmitted: {}, K3sCheckpointOutcomeUnknown: {}, K3sCheckpointFailed: {}},
	K3sCheckpointPlanSubmitted:    {K3sCheckpointJobAdmitted: {}, K3sCheckpointOutcomeUnknown: {}, K3sCheckpointRecoveryRequired: {}, K3sCheckpointFailed: {}},
	K3sCheckpointJobAdmitted:      {K3sCheckpointExecuting: {}, K3sCheckpointOutcomeUnknown: {}, K3sCheckpointRecoveryRequired: {}, K3sCheckpointFailed: {}},
	K3sCheckpointExecuting:        {K3sCheckpointNodeReconnecting: {}, K3sCheckpointVerifying: {}, K3sCheckpointOutcomeUnknown: {}, K3sCheckpointRecoveryRequired: {}},
	K3sCheckpointNodeReconnecting: {K3sCheckpointVerifying: {}, K3sCheckpointOutcomeUnknown: {}, K3sCheckpointRecoveryRequired: {}},
	K3sCheckpointVerifying:        {K3sCheckpointWorkloadRecovery: {}, K3sCheckpointCompleted: {}, K3sCheckpointOutcomeUnknown: {}, K3sCheckpointRecoveryRequired: {}, K3sCheckpointFailed: {}},
	K3sCheckpointWorkloadRecovery: {K3sCheckpointCompleted: {}, K3sCheckpointOutcomeUnknown: {}, K3sCheckpointRecoveryRequired: {}, K3sCheckpointFailed: {}},
	K3sCheckpointOutcomeUnknown:   {K3sCheckpointExecuting: {}, K3sCheckpointNodeReconnecting: {}, K3sCheckpointVerifying: {}, K3sCheckpointRecoveryRequired: {}, K3sCheckpointManualIntervention: {}},
	K3sCheckpointRecoveryRequired: {K3sCheckpointVerifying: {}, K3sCheckpointManualIntervention: {}},
}

func (c K3sUpgradeCheckpoint) Validate() error {
	if !ValidSHA256Digest(c.PlanDigest) || c.NodeUID == "" || len(c.NodeUID) > 128 || c.Sequence < 1 || c.UpdatedAt.IsZero() ||
		!validName(c.PlanName, 253) || !k3sTargetVersionPattern.MatchString(c.TargetVersion) ||
		!k3sControllerUID.MatchString(c.SUCControllerUID) || !ValidSHA256Digest(c.ArtifactDigest) {
		return errors.New("K3s execution checkpoint identity or artifact is invalid")
	}
	if c.PlanUID != "" && (len(c.PlanUID) > 128 || !validName(c.PlanUID, 128)) || c.JobUID != "" && (len(c.JobUID) > 128 || !validName(c.JobUID, 128)) || c.JobName != "" && !validName(c.JobName, 253) {
		return errors.New("K3s SUC resource identity is invalid")
	}
	if _, ok := k3sCheckpointEdges[c.Phase]; !ok {
		if c.Phase != K3sCheckpointCompleted && c.Phase != K3sCheckpointFailed && c.Phase != K3sCheckpointManualIntervention {
			return errors.New("K3s execution checkpoint phase is invalid")
		}
	}
	if c.Phase == K3sCheckpointReserved && c.MutationMayHaveStarted || c.Phase != K3sCheckpointReserved && c.Phase != K3sCheckpointFailed && !c.MutationMayHaveStarted {
		return errors.New("K3s mutation uncertainty flag conflicts with checkpoint phase")
	}
	if (c.Phase == K3sCheckpointPlanSubmitted || c.Phase == K3sCheckpointJobAdmitted || c.Phase == K3sCheckpointExecuting || c.Phase == K3sCheckpointNodeReconnecting || c.Phase == K3sCheckpointVerifying || c.Phase == K3sCheckpointWorkloadRecovery || c.Phase == K3sCheckpointCompleted) && c.PlanUID == "" {
		return errors.New("K3s checkpoint phase requires the persisted SUC Plan UID")
	}
	if (c.Phase == K3sCheckpointJobAdmitted || c.Phase == K3sCheckpointExecuting || c.Phase == K3sCheckpointNodeReconnecting || c.Phase == K3sCheckpointVerifying || c.Phase == K3sCheckpointWorkloadRecovery || c.Phase == K3sCheckpointCompleted) && (c.JobName == "" || c.JobUID == "") {
		return errors.New("K3s checkpoint phase requires the persisted SUC Job identity")
	}
	if c.RunningVersion != "" && !k3sTargetVersionPattern.MatchString(c.RunningVersion) {
		return errors.New("K3s checkpoint running version is invalid")
	}
	if c.Phase == K3sCheckpointCompleted && (!c.MutationMayHaveStarted || c.RunningVersion != c.TargetVersion || !c.NodeReady || !c.ControlPlaneHealthy || !c.WorkloadsRecovered || !c.CleanupCompleted) {
		return errors.New("completed K3s checkpoint lacks running-version, health, recovery, or cleanup proof")
	}
	return nil
}

func ValidateK3sUpgradeCheckpointAdvance(previous, next K3sUpgradeCheckpoint) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if previous.Sequence == 0 {
		if next.Sequence != 1 || next.Phase != K3sCheckpointReserved || next.MutationMayHaveStarted {
			return errors.New("invalid initial K3s execution checkpoint")
		}
		return nil
	}
	if err := previous.Validate(); err != nil {
		return err
	}
	if previous.PlanDigest != next.PlanDigest || previous.NodeUID != next.NodeUID || previous.PlanName != next.PlanName || previous.TargetVersion != next.TargetVersion || previous.ArtifactDigest != next.ArtifactDigest || previous.SUCControllerUID != next.SUCControllerUID {
		return errors.New("K3s execution checkpoint operation identity changed")
	}
	if next.Sequence != previous.Sequence+1 || !next.UpdatedAt.Rfc3339Copy().After(previous.UpdatedAt.Rfc3339Copy().Time) {
		return errors.New("K3s execution checkpoint sequence or timestamp did not advance")
	}
	if _, ok := k3sCheckpointEdges[previous.Phase][next.Phase]; !ok {
		return errors.New("invalid K3s execution checkpoint phase transition")
	}
	if previous.MutationMayHaveStarted && !next.MutationMayHaveStarted || previous.PlanUID != "" && previous.PlanUID != next.PlanUID || previous.JobName != "" && previous.JobName != next.JobName || previous.JobUID != "" && previous.JobUID != next.JobUID || previous.RunningVersion != "" && previous.RunningVersion != next.RunningVersion || previous.NodeReady && !next.NodeReady || previous.ControlPlaneHealthy && !next.ControlPlaneHealthy || previous.WorkloadsRecovered && !next.WorkloadsRecovered || previous.CleanupCompleted && !next.CleanupCompleted {
		return errors.New("K3s execution checkpoint evidence regressed or changed")
	}
	return nil
}

// K3sUpgradePolicy is the cluster-local, immutable execution contract for a
// K3s SUC Plan. The signed operation separately binds the observed node role,
// source version, target version, and control-plane versions.
type K3sUpgradePolicy struct {
	// +kubebuilder:validation:Enum=1;2;3
	SchemaVersion int `json:"schemaVersion"`
	// +kubebuilder:validation:Pattern="^v[0-9]+\\.[0-9]+\\.[0-9]+\\+k3s[0-9]+$"
	TargetVersion string `json:"targetVersion"`
	// +kubebuilder:validation:Pattern="^ghcr\\.io/k3s-io/k3s-upgrade:v[0-9]+\\.[0-9]+\\.[0-9]+-k3s[0-9]+@sha256:[a-f0-9]{64}$"
	UpstreamImage string `json:"upstreamImage,omitempty"`
	// +kubebuilder:validation:Pattern="^(?:[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/)?(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*k3s-upgrade:v[0-9]+\\.[0-9]+\\.[0-9]+-k3s[0-9]+@sha256:[a-f0-9]{64}$"
	UpgradeImage      string `json:"upgradeImage"`
	SUCNamespace      string `json:"sucNamespace"`
	SUCControllerName string `json:"sucControllerName"`
	// +kubebuilder:validation:Pattern="^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
	SUCControllerUID string `json:"sucControllerUid"`
	// +kubebuilder:validation:Pattern="^sha256:[a-f0-9]{64}$"
	SUCControllerImageDigest string `json:"sucControllerImageDigest"`
	// SUCControllerConfigDigest pins the image configuration object reported by
	// container runtimes that expose the config digest rather than the manifest
	// digest in Pod status. It is mandatory for schema version 3 and remains
	// separately signed with the local policy digest.
	// +kubebuilder:validation:Pattern="^sha256:[a-f0-9]{64}$"
	SUCControllerConfigDigest string        `json:"sucControllerConfigDigest,omitempty"`
	Timeout                   time.Duration `json:"timeout"`
}

// K3sUpgradeTransition is copied into and signed with each one-node permit.
type K3sUpgradeTransition = lifecycle.K3sUpgradeTransition

var k3sControllerDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var k3sControllerUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

func (p K3sUpgradePolicy) Validate() error {
	if (p.SchemaVersion != 1 && p.SchemaVersion != 2 && p.SchemaVersion != 3) || p.TargetVersion == "" || len(p.TargetVersion) > 64 || p.Timeout < time.Minute || p.Timeout > 2*time.Hour {
		return errors.New("invalid K3s upgrade policy bounds")
	}
	if p.SchemaVersion == 1 {
		if p.UpstreamImage != "" || lifecycle.ValidateK3sUpgradeImageReference(p.UpgradeImage, p.TargetVersion) != nil {
			return errors.New("K3s schema version 1 requires the immutable upstream upgrade image")
		}
	} else if err := lifecycle.ValidateK3sUpgradeArtifactReferences(p.UpstreamImage, p.UpgradeImage, p.TargetVersion); err != nil {
		return err
	}
	if len(validation.IsDNS1123Label(p.SUCNamespace)) != 0 || len(validation.IsDNS1123Subdomain(p.SUCControllerName)) != 0 ||
		!k3sControllerUID.MatchString(p.SUCControllerUID) || !k3sControllerDigest.MatchString(p.SUCControllerImageDigest) {
		return errors.New("K3s SUC controller identity and immutable image digest are required")
	}
	if p.SUCControllerConfigDigest != "" && !k3sControllerDigest.MatchString(p.SUCControllerConfigDigest) || p.SchemaVersion == 3 && p.SUCControllerConfigDigest == "" {
		return errors.New("K3s schema version 3 requires the pinned SUC controller image config digest")
	}
	return nil
}

func (p K3sUpgradePolicy) Digest() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("encode K3s upgrade policy: %w", err)
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

// ValidateK3sUpgradeTransitionInventory independently binds the signed
// transition to a complete, fresh node inventory supplied by the caller.
// Callers must enforce snapshot freshness/completeness before invoking it.
func ValidateK3sUpgradeTransitionInventory(transition K3sUpgradeTransition, target Node, nodes []Node) error {
	if err := lifecycle.ValidateK3sUpgradeTransition(transition); err != nil {
		return err
	}
	if target.UID == "" || target.Name == "" || !target.Ready || target.KubeletVersion != transition.CurrentNodeVersion {
		return errors.New("K3s target identity, readiness, or observed source version changed")
	}
	if transition.NodeRole == "server" && !target.ControlPlane || transition.NodeRole == "agent" && target.ControlPlane {
		return errors.New("K3s target role differs from observed node role")
	}
	if len(nodes) == 0 || len(nodes) > MaxNodes {
		return errors.New("K3s cluster node inventory is incomplete or outside bounds")
	}
	seenNames := make(map[string]struct{}, len(nodes))
	seenUIDs := make(map[string]struct{}, len(nodes))
	targetCount := 0
	controlPlaneVersions := make([]string, 0, len(transition.ControlPlaneVersions))
	for _, node := range nodes {
		if node.Name == "" || node.UID == "" {
			return errors.New("K3s cluster inventory contains an incomplete node identity")
		}
		if _, exists := seenNames[node.Name]; exists {
			return errors.New("K3s cluster inventory contains a duplicate node name")
		}
		if _, exists := seenUIDs[node.UID]; exists {
			return errors.New("K3s cluster inventory contains a duplicate node UID")
		}
		seenNames[node.Name] = struct{}{}
		seenUIDs[node.UID] = struct{}{}
		if node.Name == target.Name && node.UID == target.UID {
			targetCount++
		}
		if node.ControlPlane {
			if !node.Ready || node.KubeletVersion == "" {
				return errors.New("K3s control-plane inventory is not healthy or lacks version evidence")
			}
			controlPlaneVersions = append(controlPlaneVersions, node.KubeletVersion)
		}
	}
	if targetCount != 1 {
		return errors.New("K3s target is absent or ambiguous in cluster inventory")
	}
	requestedVersions := append([]string(nil), transition.ControlPlaneVersions...)
	sort.Strings(controlPlaneVersions)
	sort.Strings(requestedVersions)
	if len(controlPlaneVersions) != len(requestedVersions) {
		return errors.New("K3s control-plane inventory changed since authorization")
	}
	for i := range requestedVersions {
		if controlPlaneVersions[i] != requestedVersions[i] {
			return errors.New("K3s control-plane versions changed since authorization")
		}
	}
	return nil
}
