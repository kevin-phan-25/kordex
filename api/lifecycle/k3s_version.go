package lifecycle

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
)

// K3sUpgradeTransition describes the version facts required to decide whether
// one K3s node can be advanced. It is advisory validation only: it does not
// authorize a Kubernetes mutation or replace a signed campaign plan.
type K3sUpgradeTransition struct {
	NodeRole             string   `json:"nodeRole"`
	CurrentNodeVersion   string   `json:"currentNodeVersion"`
	TargetVersion        string   `json:"targetVersion"`
	ControlPlaneVersions []string `json:"controlPlaneVersions"`
}

// ValidateK3sUpgradeTransition enforces K3s release syntax, forward-only
// upgrades, one-minor-at-a-time control-plane progression, and control-plane
// completion before agent progression. K3s' upstream upgrade controller does
// not enforce Kubernetes version-skew rules, so callers must not infer these
// checks from the existence of a Plan CRD.
func ValidateK3sUpgradeTransition(t K3sUpgradeTransition) error {
	current, err := parseK3sVersion(t.CurrentNodeVersion)
	if err != nil {
		return fmt.Errorf("invalid current K3s version: %w", err)
	}
	target, err := parseK3sVersion(t.TargetVersion)
	if err != nil {
		return fmt.Errorf("invalid target K3s version: %w", err)
	}
	if compareK3sVersion(target, current) <= 0 {
		return errors.New("K3s target must be newer than the node version")
	}
	if target.major != current.major || target.minor-current.minor > 1 {
		return errors.New("K3s upgrade cannot change major versions or skip a minor release")
	}
	if len(t.ControlPlaneVersions) == 0 || len(t.ControlPlaneVersions) > 1000 {
		return errors.New("K3s control-plane version inventory must contain one to 1000 servers")
	}
	controlPlane := make([]k3sVersion, 0, len(t.ControlPlaneVersions))
	for _, raw := range t.ControlPlaneVersions {
		version, parseErr := parseK3sVersion(raw)
		if parseErr != nil {
			return fmt.Errorf("invalid control-plane K3s version: %w", parseErr)
		}
		if version.major != current.major || version.major != target.major {
			return errors.New("K3s node and control-plane major versions disagree")
		}
		controlPlane = append(controlPlane, version)
	}
	minCP, maxCP := controlPlane[0], controlPlane[0]
	for _, version := range controlPlane[1:] {
		if compareK3sVersion(version, minCP) < 0 {
			minCP = version
		}
		if compareK3sVersion(version, maxCP) > 0 {
			maxCP = version
		}
	}
	if maxCP.minor-minCP.minor > 1 {
		return errors.New("K3s control-plane inventory already violates one-minor version skew")
	}
	switch t.NodeRole {
	case "server":
		present := false
		for _, version := range controlPlane {
			present = present || compareK3sVersion(version, current) == 0
		}
		if !present {
			return errors.New("K3s server node version is absent from control-plane inventory")
		}
		if compareK3sVersion(target, maxCP) < 0 {
			return errors.New("K3s server target would downgrade a control-plane node")
		}
		if target.minor-minCP.minor > 1 {
			return errors.New("K3s server target skips a control-plane minor release")
		}
	case "agent":
		for _, version := range controlPlane {
			if compareK3sVersion(version, target) != 0 {
				return errors.New("K3s agents may advance only after every server reaches the target version")
			}
		}
		if target.minor-current.minor > 1 {
			return errors.New("K3s agent target skips a minor release")
		}
	default:
		return errors.New("K3s node role must be server or agent")
	}
	return nil
}

type k3sVersion struct{ major, minor, patch, revision int }

var k3sVersionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\+k3s(0|[1-9][0-9]*)$`)

func parseK3sVersion(value string) (k3sVersion, error) {
	parts := k3sVersionPattern.FindStringSubmatch(value)
	if len(parts) != 5 {
		return k3sVersion{}, errors.New("expected exact vMAJOR.MINOR.PATCH+k3sREVISION version")
	}
	values := make([]int, 4)
	for i := range values {
		parsed, err := strconv.Atoi(parts[i+1])
		if err != nil {
			return k3sVersion{}, errors.New("K3s version component is outside supported bounds")
		}
		values[i] = parsed
	}
	return k3sVersion{major: values[0], minor: values[1], patch: values[2], revision: values[3]}, nil
}

func compareK3sVersion(a, b k3sVersion) int {
	left := [...]int{a.major, a.minor, a.patch, a.revision}
	right := [...]int{b.major, b.minor, b.patch, b.revision}
	for i := range left {
		if left[i] < right[i] {
			return -1
		}
		if left[i] > right[i] {
			return 1
		}
	}
	return 0
}
