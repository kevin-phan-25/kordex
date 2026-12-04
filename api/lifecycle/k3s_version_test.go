package lifecycle

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateK3sUpgradeTransition(t *testing.T) {
	tests := []struct {
		name string
		plan K3sUpgradeTransition
		want string
	}{
		{
			name: "server patch with serialized control plane",
			plan: K3sUpgradeTransition{NodeRole: "server", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.6+k3s1"}},
		},
		{
			name: "server minor after one prior server advanced",
			plan: K3sUpgradeTransition{NodeRole: "server", CurrentNodeVersion: "v1.35.9+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.7+k3s1", "v1.35.9+k3s1"}},
		},
		{
			name: "agents only after all servers reach target",
			plan: K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: "v1.35.9+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.7+k3s1", "v1.36.7+k3s1"}},
		},
		{
			name: "reject minor skip",
			plan: K3sUpgradeTransition{NodeRole: "server", CurrentNodeVersion: "v1.34.9+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.34.9+k3s1"}},
			want: "skip a minor",
		},
		{
			name: "reject downgrade",
			plan: K3sUpgradeTransition{NodeRole: "server", CurrentNodeVersion: "v1.36.7+k3s1", TargetVersion: "v1.36.6+k3s1", ControlPlaneVersions: []string{"v1.36.7+k3s1"}},
			want: "newer",
		},
		{
			name: "reject agent before server completion",
			plan: K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: "v1.35.9+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.6+k3s1", "v1.36.7+k3s1"}},
			want: "every server",
		},
		{
			name: "reject invalid role",
			plan: K3sUpgradeTransition{NodeRole: "worker", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.6+k3s1"}},
			want: "role",
		},
		{
			name: "reject malformed version",
			plan: K3sUpgradeTransition{NodeRole: "server", CurrentNodeVersion: "v1.36.6", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.6+k3s1"}},
			want: "exact",
		},
		{
			name: "reject whitespace around version",
			plan: K3sUpgradeTransition{NodeRole: "server", CurrentNodeVersion: " v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.6+k3s1"}},
			want: "exact",
		},
		{
			name: "reject skewed control plane",
			plan: K3sUpgradeTransition{NodeRole: "server", CurrentNodeVersion: "v1.34.9+k3s1", TargetVersion: "v1.35.1+k3s1", ControlPlaneVersions: []string{"v1.36.7+k3s1", "v1.34.9+k3s1"}},
			want: "already violates",
		},
		{
			name: "reject server absent from control-plane inventory",
			plan: K3sUpgradeTransition{NodeRole: "server", CurrentNodeVersion: "v1.36.5+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.6+k3s1"}},
			want: "absent from control-plane",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateK3sUpgradeTransition(tt.plan)
			if tt.want == "" && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("error=%v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestBuildK3sSUCPlanBindsOneTargetAndUsesNativeSafeDefaults(t *testing.T) {
	request := K3sSUCPlanRequest{
		OperationID:  "8e831f24-4567-46c8-8995-1e8b17ed473e",
		Namespace:    "system-upgrade",
		NodeName:     "worker-1.lab.example",
		NodeUID:      "c0e51398-4d7f-4e3e-8fcf-a3847eb5c2cb",
		Transition:   K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.7+k3s1"}},
		UpgradeImage: "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64),
	}
	plan, err := BuildK3sSUCPlan(request)
	if err != nil {
		t.Fatal(err)
	}
	if plan.APIVersion != "upgrade.cattle.io/v1" || plan.Kind != "Plan" || plan.Metadata.Namespace != request.Namespace || plan.Spec.Version != request.Transition.TargetVersion {
		t.Fatalf("unexpected SUC Plan identity: %+v", plan)
	}
	if plan.Metadata.Annotations["kordex.io/target-node"] != request.NodeName || plan.Metadata.Annotations["kordex.io/target-node-uid"] != request.NodeUID || plan.Metadata.Annotations["kordex.io/operation-id"] != request.OperationID {
		t.Fatalf("Plan annotations are not bound to the operation and target: %+v", plan.Metadata.Annotations)
	}
	if plan.Spec.Concurrency != 1 || plan.Spec.Cordon || plan.Spec.ServiceAccountName != "system-upgrade" || plan.Spec.Upgrade.Image != request.UpgradeImage {
		t.Fatalf("unsafe SUC Plan settings: %+v", plan.Spec)
	}
	selector, ok := plan.Spec.NodeSelector["matchLabels"].(map[string]string)
	if !ok || selector[K3sUpgradeOperationLabel] != request.OperationID {
		t.Fatalf("Plan selector is not unique to the Kordex operation: %#v", plan.Spec.NodeSelector)
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err = json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	spec := document["spec"].(map[string]any)
	if _, exists := spec["channel"]; exists {
		t.Fatal("SUC Plan must not follow a mutable release channel")
	}
	if _, exists := spec["drain"]; exists {
		t.Fatal("SUC must not bypass Kordex-owned workload draining")
	}
}

func TestBuildK3sSUCPlanRejectsMutableOrWrongTargetImage(t *testing.T) {
	base := K3sSUCPlanRequest{
		OperationID: "8e831f24-4567-46c8-8995-1e8b17ed473e", Namespace: "system-upgrade",
		NodeName: "worker-1", NodeUID: "c0e51398-4d7f-4e3e-8fcf-a3847eb5c2cb",
		Transition: K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.7+k3s1"}},
	}
	for name, image := range map[string]string{
		"mutable tag":      "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1",
		"wrong target":     "ghcr.io/k3s-io/k3s-upgrade:v1.36.6-k3s1@sha256:" + strings.Repeat("a", 64),
		"wrong repository": "example.com/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64),
		"malformed digest": "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("A", 64),
	} {
		t.Run(name, func(t *testing.T) {
			request := base
			request.UpgradeImage = image
			if _, err := BuildK3sSUCPlan(request); err == nil {
				t.Fatal("unsafe K3s SUC image reference accepted")
			}
		})
	}
}
