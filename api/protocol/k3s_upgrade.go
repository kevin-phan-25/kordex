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

	"k8s.io/apimachinery/pkg/util/validation"

	"kordex.local/api/lifecycle"
)

// K3sUpgradePolicy is the cluster-local, immutable execution contract for a
// K3s SUC Plan. The signed operation separately binds the observed node role,
// source version, target version, and control-plane versions.
type K3sUpgradePolicy struct {
	// +kubebuilder:validation:Enum=1;2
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
	SUCControllerImageDigest string        `json:"sucControllerImageDigest"`
	Timeout                  time.Duration `json:"timeout"`
}

// K3sUpgradeTransition is copied into and signed with each one-node permit.
type K3sUpgradeTransition = lifecycle.K3sUpgradeTransition

var k3sControllerDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var k3sControllerUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

func (p K3sUpgradePolicy) Validate() error {
	if (p.SchemaVersion != 1 && p.SchemaVersion != 2) || p.TargetVersion == "" || len(p.TargetVersion) > 64 || p.Timeout < time.Minute || p.Timeout > 2*time.Hour {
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
