package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func validK3sUpgradePolicy() K3sUpgradePolicy {
	return K3sUpgradePolicy{
		SchemaVersion: 2, TargetVersion: "v1.36.7+k3s1",
		UpstreamImage: "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64),
		UpgradeImage:  "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64),
		SUCNamespace:  "system-upgrade", SUCControllerName: "system-upgrade-controller",
		SUCControllerUID:         "11111111-1111-4111-8111-111111111111",
		SUCControllerImageDigest: "sha256:" + strings.Repeat("b", 64), Timeout: 30 * time.Minute,
	}
}

func TestK3sUpgradePolicyVersionOneRemainsUpstreamOnly(t *testing.T) {
	policy := validK3sUpgradePolicy()
	policy.SchemaVersion = 1
	policy.UpstreamImage = ""
	if err := policy.Validate(); err != nil {
		t.Fatalf("legacy version-one policy rejected: %v", err)
	}
}

func TestK3sUpgradePolicyAllowsDigestIdenticalPrivateRegistryMirror(t *testing.T) {
	policy := validK3sUpgradePolicy()
	policy.UpgradeImage = "registry.internal:5000/approved/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64)
	if err := policy.Validate(); err != nil {
		t.Fatalf("digest-identical private mirror rejected: %v", err)
	}
	policy.UpgradeImage = "registry.internal:5000/approved/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("c", 64)
	if err := policy.Validate(); err == nil {
		t.Fatal("private mirror with a different digest was accepted")
	}
}

func TestK3sUpgradePolicyDigestBindsImmutableExecutionInputs(t *testing.T) {
	policy := validK3sUpgradePolicy()
	digest, err := policy.Digest()
	if err != nil || !ValidSHA256Digest(digest) {
		t.Fatalf("valid K3s plan rejected: digest=%q err=%v", digest, err)
	}
	changed := policy
	changed.SUCControllerUID = "22222222-2222-4222-8222-222222222222"
	changedDigest, err := changed.Digest()
	if err != nil || changedDigest == digest {
		t.Fatalf("SUC controller identity was not bound by plan digest: digest=%q err=%v", changedDigest, err)
	}
	for name, mutate := range map[string]func(*K3sUpgradePolicy){
		"mutable image": func(p *K3sUpgradePolicy) { p.UpgradeImage = "ghcr.io/k3s-io/k3s-upgrade:latest" },
		"mirror digest substitution": func(p *K3sUpgradePolicy) {
			p.UpgradeImage = "registry.example.test/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("b", 64)
		},
		"mutable upstream": func(p *K3sUpgradePolicy) { p.UpstreamImage = "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1" },
		"wrong target image": func(p *K3sUpgradePolicy) {
			p.UpgradeImage = "ghcr.io/k3s-io/k3s-upgrade:v1.36.6-k3s1@sha256:" + strings.Repeat("a", 64)
		},
		"missing controller uid":    func(p *K3sUpgradePolicy) { p.SUCControllerUID = "" },
		"missing controller digest": func(p *K3sUpgradePolicy) { p.SUCControllerImageDigest = "latest" },
		"unbounded timeout":         func(p *K3sUpgradePolicy) { p.Timeout = 3 * time.Hour },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := validK3sUpgradePolicy()
			mutate(&invalid)
			if err := invalid.Validate(); err == nil {
				t.Fatal("invalid K3s execution policy was accepted")
			}
		})
	}
}

func TestK3sUpgradeTransitionIsBoundToSignedMaintenancePermit(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	transition := &K3sUpgradeTransition{
		NodeRole: "server", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1",
		ControlPlaneVersions: []string{"v1.36.6+k3s1"},
	}
	permit := MaintenancePermit{
		OrganizationID: "33333333-3333-4333-8333-333333333333", ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "cluster-uid",
		MaintenanceRequest: MaintenanceRequest{OperationID: "22222222-2222-4222-8222-222222222222", NodeName: "server-1", NodeUID: "node-uid",
			Policy: PolicyReference{Name: "k3s-upgrade", UID: "policy-uid", Generation: 1}, Action: UpgradeK3s, PlanDigest: strings.Repeat("c", 64), K3sTransition: transition},
		IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute),
	}
	command, err := SignMaintenance(permit, private)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{KeyID(public): public}
	decoded, err := DecodeMaintenance(command, keys)
	if err != nil || decoded.MaintenanceRequest.K3sTransition == nil || decoded.MaintenanceRequest.K3sTransition.TargetVersion != transition.TargetVersion {
		t.Fatalf("valid signed K3s transition failed decode: transition=%+v err=%v", decoded.MaintenanceRequest.K3sTransition, err)
	}
	tampered := command
	tampered.Authorization = strings.Replace(command.Authorization, "v1.36.6+k3s1", "v1.36.5+k3s1", 1)
	if _, err := DecodeMaintenance(tampered, keys); err == nil {
		t.Fatal("tampered K3s source version accepted")
	}
	invalid := permit
	invalid.K3sTransition = &K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1", ControlPlaneVersions: []string{"v1.36.6+k3s1"}}
	invalidCommand, err := SignMaintenance(invalid, private)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeMaintenance(invalidCommand, keys); err == nil {
		t.Fatal("worker upgrade before server transition completion accepted")
	}
}

func TestK3sUpgradeTransitionMustMatchLiveInventory(t *testing.T) {
	transition := K3sUpgradeTransition{
		NodeRole: "server", CurrentNodeVersion: "v1.36.6+k3s1", TargetVersion: "v1.36.7+k3s1",
		ControlPlaneVersions: []string{"v1.36.6+k3s1", "v1.36.6+k3s1"},
	}
	target := Node{UID: "server-1-uid", Name: "server-1", KubeletVersion: transition.CurrentNodeVersion, Ready: true, ControlPlane: true}
	nodes := []Node{
		target,
		{UID: "server-2-uid", Name: "server-2", KubeletVersion: transition.CurrentNodeVersion, Ready: true, ControlPlane: true},
		{UID: "agent-1-uid", Name: "agent-1", KubeletVersion: transition.CurrentNodeVersion, Ready: true},
	}
	if err := ValidateK3sUpgradeTransitionInventory(transition, target, nodes); err != nil {
		t.Fatalf("matching live K3s inventory rejected: %v", err)
	}
	for name, mutate := range map[string]func(*K3sUpgradeTransition, *Node, *[]Node){
		"source version drift": func(_ *K3sUpgradeTransition, n *Node, _ *[]Node) { n.KubeletVersion = "v1.36.5+k3s1" },
		"role drift":           func(tr *K3sUpgradeTransition, _ *Node, _ *[]Node) { tr.NodeRole = "agent" },
		"control-plane skew drift": func(tr *K3sUpgradeTransition, _ *Node, _ *[]Node) {
			tr.ControlPlaneVersions[1] = "v1.36.5+k3s1"
		},
		"target absent":    func(_ *K3sUpgradeTransition, _ *Node, inventory *[]Node) { (*inventory)[0].UID = "replacement-uid" },
		"unhealthy server": func(_ *K3sUpgradeTransition, _ *Node, inventory *[]Node) { (*inventory)[1].Ready = false },
		"duplicate node": func(_ *K3sUpgradeTransition, _ *Node, inventory *[]Node) {
			*inventory = append(*inventory, (*inventory)[0])
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidateTransition := transition
			candidateTransition.ControlPlaneVersions = append([]string(nil), transition.ControlPlaneVersions...)
			candidateTarget := target
			candidateNodes := append([]Node(nil), nodes...)
			mutate(&candidateTransition, &candidateTarget, &candidateNodes)
			if err := ValidateK3sUpgradeTransitionInventory(candidateTransition, candidateTarget, candidateNodes); err == nil {
				t.Fatal("changed K3s authorization/inventory state was accepted")
			}
		})
	}
}
