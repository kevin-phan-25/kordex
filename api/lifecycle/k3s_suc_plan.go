package lifecycle

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

const K3sUpgradeOperationLabel = "kordex.io/upgrade-operation"
const K3sExecutionServiceAccount = "kordex-k3s-upgrade"

// K3sSUCPlanRequest contains the signed operation identity and exact target
// needed to construct one System Upgrade Controller Plan. Callers must first
// verify the target Node UID, reserve the operation, and apply the operation
// label to exactly one live Node. This constructor does not submit the Plan.
type K3sSUCPlanRequest struct {
	OperationID              string               `json:"operationId"`
	ClusterUID               string               `json:"clusterUid"`
	Namespace                string               `json:"namespace"`
	NodeName                 string               `json:"nodeName"`
	NodeUID                  string               `json:"nodeUid"`
	Transition               K3sUpgradeTransition `json:"transition"`
	UpstreamUpgradeImage     string               `json:"upstreamUpgradeImage,omitempty"`
	UpgradeImage             string               `json:"upgradeImage"`
	SUCControllerName        string               `json:"sucControllerName"`
	SUCControllerUID         string               `json:"sucControllerUid"`
	SUCControllerImageDigest string               `json:"sucControllerImageDigest"`
	RancherManaged           *bool                `json:"rancherManaged"`
}

type K3sSUCPlan struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Metadata   K3sSUCPlanMetadata `json:"metadata"`
	Spec       K3sSUCPlanSpec     `json:"spec"`
}

type K3sSUCPlanMetadata struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

type K3sSUCPlanSpec struct {
	Concurrency           int               `json:"concurrency"`
	JobActiveDeadlineSecs int               `json:"jobActiveDeadlineSecs"`
	NodeSelector          map[string]any    `json:"nodeSelector"`
	ServiceAccountName    string            `json:"serviceAccountName"`
	Exclusive             bool              `json:"exclusive"`
	Cordon                bool              `json:"cordon"`
	Version               string            `json:"version"`
	Upgrade               K3sSUCUpgradeSpec `json:"upgrade"`
}

type K3sSUCUpgradeSpec struct {
	Image string `json:"image"`
}

var uuidText = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
var k3sUpgradeImagePattern = regexp.MustCompile(`^ghcr\.io/k3s-io/k3s-upgrade:(v[0-9]+\.[0-9]+\.[0-9]+-k3s[0-9]+)@sha256:([a-f0-9]{64})$`)
var k3sMirrorImagePattern = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/)?(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*k3s-upgrade:(v[0-9]+\.[0-9]+\.[0-9]+-k3s[0-9]+)@sha256:([a-f0-9]{64})$`)
var sha256DigestText = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// BuildK3sSUCPlan emits an exact-version, single-node, single-concurrency SUC
// plan. No release channel, generic drain, or second cordon owner is emitted:
// Kordex owns authorization and node maintenance, while SUC performs only the
// native K3s binary replacement/restart. A deployment adapter must still
// verify the installed SUC controller identity, its privileged Job template,
// operation-label uniqueness, plan immutability, and observed SUC completion.
func BuildK3sSUCPlan(r K3sSUCPlanRequest) (K3sSUCPlan, error) {
	if !uuidText.MatchString(r.OperationID) || !uuidText.MatchString(r.ClusterUID) || !uuidText.MatchString(r.NodeUID) || !uuidText.MatchString(r.SUCControllerUID) {
		return K3sSUCPlan{}, errors.New("K3s operation, cluster, target Node, and SUC controller identities must be UUIDs")
	}
	if r.RancherManaged == nil || *r.RancherManaged {
		return K3sSUCPlan{}, errors.New("K3s upgrades require verified non-Rancher-managed cluster ownership")
	}
	if !sha256DigestText.MatchString(r.SUCControllerImageDigest) {
		return K3sSUCPlan{}, errors.New("K3s SUC controller image digest is required")
	}
	if len(validation.IsDNS1123Label(r.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(r.NodeName)) != 0 || r.SUCControllerName == "" || len(validation.IsDNS1123Subdomain(r.SUCControllerName)) != 0 {
		return K3sSUCPlan{}, errors.New("K3s Plan namespace, node name, or SUC controller name is invalid")
	}
	if err := ValidateK3sUpgradeTransition(r.Transition); err != nil {
		return K3sSUCPlan{}, err
	}
	if r.UpstreamUpgradeImage == "" {
		if err := ValidateK3sUpgradeImageReference(r.UpgradeImage, r.Transition.TargetVersion); err != nil {
			return K3sSUCPlan{}, errors.New("K3s upgrade image must be the immutable official image for the exact target version")
		}
	} else if err := ValidateK3sUpgradeArtifactReferences(r.UpstreamUpgradeImage, r.UpgradeImage, r.Transition.TargetVersion); err != nil {
		return K3sSUCPlan{}, err
	}
	operation := strings.ReplaceAll(strings.ToLower(r.OperationID), "-", "")
	name := "kordex-" + operation
	return K3sSUCPlan{
		APIVersion: "upgrade.cattle.io/v1",
		Kind:       "Plan",
		Metadata: K3sSUCPlanMetadata{
			Name:      name,
			Namespace: r.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "kordex",
				K3sUpgradeManagedLabel:         "true",
			},
			Annotations: map[string]string{
				"kordex.io/operation-id":                strings.ToLower(r.OperationID),
				"kordex.io/cluster-uid":                 strings.ToLower(r.ClusterUID),
				"kordex.io/target-node":                 r.NodeName,
				"kordex.io/target-node-uid":             strings.ToLower(r.NodeUID),
				"kordex.io/target-node-role":            r.Transition.NodeRole,
				"kordex.io/target-version":              r.Transition.TargetVersion,
				"kordex.io/upgrade-image":               r.UpgradeImage,
				"kordex.io/upstream-upgrade-image":      r.UpstreamUpgradeImage,
				"kordex.io/suc-controller-name":         r.SUCControllerName,
				"kordex.io/suc-controller-uid":          strings.ToLower(r.SUCControllerUID),
				"kordex.io/suc-controller-image-digest": r.SUCControllerImageDigest,
				"kordex.io/rancher-managed":             "false",
			},
		},
		Spec: K3sSUCPlanSpec{
			Concurrency:           1,
			JobActiveDeadlineSecs: 3600,
			NodeSelector: map[string]any{"matchLabels": map[string]string{
				K3sUpgradeOperationLabel: strings.ToLower(r.OperationID),
			}},
			ServiceAccountName: K3sExecutionServiceAccount,
			Exclusive:          true,
			Cordon:             false,
			Version:            r.Transition.TargetVersion,
			Upgrade:            K3sSUCUpgradeSpec{Image: r.UpgradeImage},
		},
	}, nil
}

// ValidateK3sUpgradeImageReference is exposed for catalog and policy parsers
// that need to reject a non-versioned or mutable K3s upgrade image early.
func ValidateK3sUpgradeImageReference(image, targetVersion string) error {
	parts := k3sUpgradeImagePattern.FindStringSubmatch(image)
	if len(parts) != 3 || parts[1] != strings.ReplaceAll(targetVersion, "+", "-") {
		return fmt.Errorf("K3s upgrade image is not digest-pinned for target %q", targetVersion)
	}
	return nil
}

// ValidateK3sUpgradeArtifactReferences binds a runtime registry image to the
// exact upstream K3s upgrade artifact. A mirror is accepted only when its
// immutable OCI manifest digest is byte-for-byte identical to the approved
// upstream digest and its image name and version remain recognizable.
func ValidateK3sUpgradeArtifactReferences(upstreamImage, runtimeImage, targetVersion string) error {
	upstream := k3sUpgradeImagePattern.FindStringSubmatch(upstreamImage)
	mirror := k3sMirrorImagePattern.FindStringSubmatch(runtimeImage)
	wantVersion := strings.ReplaceAll(targetVersion, "+", "-")
	if len(upstream) != 3 || len(mirror) != 3 || upstream[1] != wantVersion || mirror[1] != wantVersion {
		return errors.New("K3s source and runtime images must be immutable artifacts for the exact target version")
	}
	if upstream[2] != mirror[2] {
		return errors.New("K3s runtime mirror digest differs from the approved upstream artifact")
	}
	return nil
}
