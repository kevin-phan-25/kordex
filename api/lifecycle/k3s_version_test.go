package lifecycle

import (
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
