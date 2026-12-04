package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func validK3sUpgradePolicy() K3sUpgradePolicy {
	return K3sUpgradePolicy{
		SchemaVersion: 3, TargetVersion: "v1.36.7+k3s1",
		UpstreamImage: "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64),
		UpgradeImage:  "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64),
		SUCNamespace:  "system-upgrade", SUCControllerName: "system-upgrade-controller",
		SUCControllerUID:          "11111111-1111-4111-8111-111111111111",
		SUCControllerImageDigest:  "sha256:" + strings.Repeat("b", 64),
		SUCControllerConfigDigest: "sha256:" + strings.Repeat("c", 64), Timeout: 30 * time.Minute,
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
	changed = policy
	changed.SUCControllerConfigDigest = "sha256:" + strings.Repeat("d", 64)
	changedDigest, err = changed.Digest()
	if err != nil || changedDigest == digest {
		t.Fatalf("SUC runtime config digest was not bound by plan digest: digest=%q err=%v", changedDigest, err)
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
		"missing controller uid":         func(p *K3sUpgradePolicy) { p.SUCControllerUID = "" },
		"missing controller digest":      func(p *K3sUpgradePolicy) { p.SUCControllerImageDigest = "latest" },
		"schema 3 missing config digest": func(p *K3sUpgradePolicy) { p.SUCControllerConfigDigest = "" },
		"unbounded timeout":              func(p *K3sUpgradePolicy) { p.Timeout = 3 * time.Hour },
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

func validK3sCheckpoint() K3sUpgradeCheckpoint {
	return K3sUpgradeCheckpoint{
		PlanDigest: strings.Repeat("a", 64), NodeUID: "node-uid", Phase: K3sCheckpointReserved,
		Sequence: 1, UpdatedAt: metav1.NewTime(time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)),
		PlanName: "kordex-8e831f24456746c889951e8b17ed473e", TargetVersion: "v1.36.7+k3s1",
		ArtifactDigest: strings.Repeat("c", 64), SUCControllerUID: "51e36c72-061d-4f75-8191-8a12bcbd5d51",
	}
}

func TestK3sUpgradeCheckpointPersistsAmbiguousNativeExecutionWithoutResubmission(t *testing.T) {
	checkpoint := validK3sCheckpoint()
	advance := func(phase K3sCheckpointPhase, update func(*K3sUpgradeCheckpoint)) {
		t.Helper()
		next := checkpoint
		next.Sequence++
		next.Phase = phase
		next.UpdatedAt = metav1.NewTime(checkpoint.UpdatedAt.Add(time.Second))
		if update != nil {
			update(&next)
		}
		if err := ValidateK3sUpgradeCheckpointAdvance(checkpoint, next); err != nil {
			t.Fatalf("advance %s -> %s: %v", checkpoint.Phase, phase, err)
		}
		checkpoint = next
	}

	advance(K3sCheckpointPlanSubmission, func(next *K3sUpgradeCheckpoint) { next.MutationMayHaveStarted = true })
	advance(K3sCheckpointOutcomeUnknown, nil)
	resubmit := checkpoint
	resubmit.Sequence++
	resubmit.Phase = K3sCheckpointPlanSubmission
	resubmit.UpdatedAt = metav1.NewTime(checkpoint.UpdatedAt.Add(time.Second))
	if err := ValidateK3sUpgradeCheckpointAdvance(checkpoint, resubmit); err == nil {
		t.Fatal("ambiguous SUC outcome allowed a new Plan submission")
	}
	advance(K3sCheckpointVerifying, func(next *K3sUpgradeCheckpoint) {
		next.PlanUID = "c0ffee00-0000-4000-8000-000000000001"
		next.JobName = "apply-kordex-8e831f24-on-worker-1-with-approved"
		next.JobUID = "c0ffee00-0000-4000-8000-000000000002"
		next.RunningVersion = "v1.36.7+k3s1"
		next.NodeReady = true
		next.ControlPlaneHealthy = true
		next.WorkloadsRecovered = true
		next.CleanupCompleted = true
	})
	advance(K3sCheckpointCompleted, nil)
}

func TestK3sUpgradeCheckpointRejectsIdentityRegressionAndUnprovenCompletion(t *testing.T) {
	base := validK3sCheckpoint()
	planIntent := base
	planIntent.Sequence++
	planIntent.Phase = K3sCheckpointPlanSubmission
	planIntent.UpdatedAt = metav1.NewTime(base.UpdatedAt.Add(time.Second))
	planIntent.MutationMayHaveStarted = true
	if err := ValidateK3sUpgradeCheckpointAdvance(base, planIntent); err != nil {
		t.Fatal(err)
	}
	planSubmitted := planIntent
	planSubmitted.Sequence++
	planSubmitted.Phase = K3sCheckpointPlanSubmitted
	planSubmitted.UpdatedAt = metav1.NewTime(planIntent.UpdatedAt.Add(time.Second))
	planSubmitted.PlanUID = "c0ffee00-0000-4000-8000-000000000001"
	if err := ValidateK3sUpgradeCheckpointAdvance(planIntent, planSubmitted); err != nil {
		t.Fatal(err)
	}

	changed := planSubmitted
	changed.Sequence++
	changed.Phase = K3sCheckpointJobAdmitted
	changed.UpdatedAt = metav1.NewTime(planSubmitted.UpdatedAt.Add(time.Second))
	changed.JobName = "apply-kordex-on-worker-with-approved"
	changed.JobUID = "c0ffee00-0000-4000-8000-000000000002"
	changed.TargetVersion = "v1.36.8+k3s1"
	if err := ValidateK3sUpgradeCheckpointAdvance(planSubmitted, changed); err == nil {
		t.Fatal("checkpoint target version rewrite was accepted")
	}

	incomplete := validK3sCheckpoint()
	incomplete.Phase = K3sCheckpointCompleted
	incomplete.MutationMayHaveStarted = true
	incomplete.PlanUID = "c0ffee00-0000-4000-8000-000000000001"
	incomplete.JobName = "apply-kordex-on-worker-with-approved"
	incomplete.JobUID = "c0ffee00-0000-4000-8000-000000000002"
	if err := incomplete.Validate(); err == nil {
		t.Fatal("completed K3s operation without live version and recovery evidence was accepted")
	}
}

func TestK3sOperationReportRequiresCompleteNativeAndWorkloadEvidenceForSuccess(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	phases := []string{"Pending", "Validating", "SafetyChecking", "Preflighting", "Cordoning", "Draining", "Executing", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Succeeded"}
	report := OperationReport{OperationID: "123e4567-e89b-12d3-a456-426614174000", Sequence: int64(len(phases)), Phase: "Succeeded", Reason: "verified"}
	for i, phase := range phases {
		report.Events = append(report.Events, PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: "verified", Time: metav1.NewTime(now.Add(time.Duration(i) * time.Second))})
	}
	checkpoint := validK3sCheckpoint()
	checkpoint.Phase = K3sCheckpointCompleted
	checkpoint.PlanUID = "c0ffee00-0000-4000-8000-000000000001"
	checkpoint.JobName = "apply-kordex-on-worker-1-with-approved"
	checkpoint.JobUID = "c0ffee00-0000-4000-8000-000000000002"
	checkpoint.MutationMayHaveStarted = true
	checkpoint.RunningVersion = checkpoint.TargetVersion
	checkpoint.NodeReady = true
	checkpoint.ControlPlaneHealthy = true
	checkpoint.WorkloadsRecovered = true
	checkpoint.CleanupCompleted = true
	report.K3sUpgradeCheckpoint = &checkpoint
	if !report.ValidateForAction(UpgradeK3s) {
		t.Fatal("fully evidenced K3s operation was rejected")
	}

	for name, mutate := range map[string]func(*K3sUpgradeCheckpoint){
		"running version mismatch": func(c *K3sUpgradeCheckpoint) { c.RunningVersion = "v1.36.6+k3s1" },
		"node not ready":           func(c *K3sUpgradeCheckpoint) { c.NodeReady = false },
		"control plane unhealthy":  func(c *K3sUpgradeCheckpoint) { c.ControlPlaneHealthy = false },
		"workloads not recovered":  func(c *K3sUpgradeCheckpoint) { c.WorkloadsRecovered = false },
		"owned resources remain":   func(c *K3sUpgradeCheckpoint) { c.CleanupCompleted = false },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := report
			copy := *report.K3sUpgradeCheckpoint
			mutate(&copy)
			candidate.K3sUpgradeCheckpoint = &copy
			if candidate.ValidateForAction(UpgradeK3s) {
				t.Fatal("K3s success was accepted without complete verification evidence")
			}
		})
	}
}

func TestK3sActionAllowsTerminalFailureBeforeNativeExecutionOnly(t *testing.T) {
	for _, phase := range []string{"Preflighting", "Cordoning", "Draining"} {
		if !maintenanceActionEdge(UpgradeK3s, phase, "Failed") {
			t.Errorf("K3s %s must be able to report a terminal failure when no native execution can continue", phase)
		}
	}
	for _, phase := range []string{"Executing", "VerifyingNode", "VerifyingWorkloads"} {
		if maintenanceActionEdge(UpgradeK3s, phase, "Failed") {
			t.Errorf("K3s %s must remain in recovery handling instead of terminal failure", phase)
		}
	}
}
