package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"kordex.local/api/protocol"
)

func TestValidateOperationReportAttestationBindsUpgradeEvidence(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	op := NodeOperation{Request: protocol.MaintenanceRequest{Action: protocol.UpgradePackages}, Command: protocol.MaintenanceCommand{Authorization: "issued-permit", Signature: "hub-signature"}}
	report := protocol.OperationReport{
		OperationID: "123e4567-e89b-12d3-a456-426614174000", Sequence: 1, Phase: "Executing", Reason: "PackageUpdate",
		Events: []protocol.PhaseEvent{{Sequence: 1, Phase: "Executing", Reason: "PackageUpdate", Time: metav1.Now()}},
		UpgradeCheckpoint: &protocol.UpgradeCheckpoint{PlanDigest: strings.Repeat("a", 64), NodeUID: "node-a", Receipts: []protocol.UpgradeReceiptEvidence{{
			Phase: "apply", Reference: "receipt-apply", Digest: strings.Repeat("b", 64), MachineID: strings.Repeat("c", 32),
			BootIDBefore: "33333333-3333-4333-8333-333333333333", BootIDAfter: "33333333-3333-4333-8333-333333333333",
			Packages: map[string]string{"dbus-session-bus-common": "1.16.6-0+deb13u1"}, CompletedAt: metav1.Now(),
		}}},
	}
	signed, err := protocol.SignOperationReport(report, op.Command.Digest(), private)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, signed, public, nil); err != nil {
		t.Fatalf("valid upgrade evidence rejected: %v", err)
	}
	for name, mutate := range map[string]func(*protocol.OperationReport){
		"operation": func(r *protocol.OperationReport) { r.OperationID = "123e4567-e89b-12d3-a456-426614174001" },
		"node":      func(r *protocol.OperationReport) { r.UpgradeCheckpoint.NodeUID = "node-b" },
		"artifact":  func(r *protocol.OperationReport) { r.UpgradeCheckpoint.Receipts[0].Digest = strings.Repeat("d", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := signed
			checkpoint := *signed.UpgradeCheckpoint
			checkpoint.Receipts = append([]protocol.UpgradeReceiptEvidence(nil), signed.UpgradeCheckpoint.Receipts...)
			mutated.UpgradeCheckpoint = &checkpoint
			mutate(&mutated)
			if err := validateOperationReportAttestation(op, mutated, public, nil); err == nil {
				t.Fatal("tampered operation evidence was accepted")
			}
		})
	}
	if err = validateOperationReportAttestation(op, signed, otherPublic, nil); err == nil {
		t.Fatal("untrusted Agent signer was accepted")
	}
	wrongPermit := op
	wrongPermit.Command.Authorization = "permit-with-different-fence"
	if err = validateOperationReportAttestation(wrongPermit, signed, public, nil); err == nil {
		t.Fatal("evidence was accepted under a different signed permit")
	}
	missing := report
	if err = validateOperationReportAttestation(op, missing, public, nil); err == nil {
		t.Fatal("unsigned upgrade evidence was accepted")
	}
}

func TestTerminalOperationReportRequiresPinnedOperatorSafetyReceipt(t *testing.T) {
	_, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPublic, agentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operatorPublic, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := protocol.MaintenanceRequest{OperationID: "33333333-3333-4333-8333-333333333333", NodeName: "worker-1", NodeUID: "node-uid", Action: protocol.ValidateOnly, Policy: protocol.PolicyReference{Name: "safe", UID: "policy-uid", Generation: 1}}
	permit := protocol.MaintenancePermit{OrganizationID: "11111111-1111-4111-8111-111111111111", ClusterID: "22222222-2222-4222-8222-222222222222", ClusterUID: "cluster-uid", FencingGeneration: 7, MaintenanceRequest: request, IssuedAt: time.Now().UTC(), NotBefore: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(15 * time.Minute)}
	command, err := protocol.SignMaintenance(permit, hubPrivate)
	if err != nil {
		t.Fatal(err)
	}
	op := NodeOperation{ID: request.OperationID, ClusterID: permit.ClusterID, Request: request, Command: command}
	report := protocol.OperationReport{OperationID: request.OperationID, Sequence: 4, Phase: "Succeeded", Reason: "ValidationPassed", Events: []protocol.PhaseEvent{
		{Sequence: 1, Phase: "Pending", Reason: "Accepted", Time: metav1.Now()},
		{Sequence: 2, Phase: "Validating", Reason: "AuthorizationValidated", Time: metav1.Now()},
		{Sequence: 3, Phase: "SafetyChecking", Reason: "Preflight", Time: metav1.Now()},
		{Sequence: 4, Phase: "Succeeded", Reason: "ValidationPassed", Time: metav1.Now()},
	}}
	agentOnly, err := protocol.SignOperationReport(report, command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, agentOnly, agentPublic, operatorPublic); err == nil {
		t.Fatal("Agent-only terminal report was accepted for reservation release")
	}
	report.SafetyEvidence = &protocol.OperationSafetyEvidence{
		Kind: protocol.OperationSafetyNoMutation, OperationID: permit.OperationID, ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID,
		TargetNodeName: permit.NodeName, TargetNodeUID: permit.NodeUID, Action: permit.Action, FencingGeneration: permit.FencingGeneration,
		Attempt: 1, PermitDigest: command.Digest(), ReportSequence: report.Sequence, VerifiedAt: metav1.Now(), Conditions: []string{"NoMutationObserved"},
	}
	operatorSigned, err := protocol.SignOperatorOperationReport(report, command.Digest(), operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	fullySigned, err := protocol.SignOperationReport(operatorSigned, command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, fullySigned, agentPublic, operatorPublic); err != nil {
		t.Fatalf("valid independently attested terminal report rejected: %v", err)
	}
	wrongOperator, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, fullySigned, agentPublic, wrongOperator); err == nil {
		t.Fatal("terminal report signed by an unpinned Operator key was accepted")
	}
	persisted := op
	persisted.Status = &fullySigned
	if err = validateOperationReportAttestation(persisted, fullySigned, agentPublic, wrongOperator); err != nil {
		t.Fatalf("exact previously committed report was not retryable after Operator key rotation: %v", err)
	}
	changed := fullySigned
	changed.Reason = "Different terminal claim"
	changed, err = protocol.SignOperatorOperationReport(changed, command.Digest(), operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	changed, err = protocol.SignOperationReport(changed, command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(persisted, changed, agentPublic, wrongOperator); err == nil {
		t.Fatal("revoked Operator key advanced a previously committed terminal report")
	}
	wrongRequest := op
	wrongRequest.Request.NodeUID = "replacement-node"
	if err = validateOperationReportAttestation(wrongRequest, fullySigned, agentPublic, operatorPublic); err == nil {
		t.Fatal("terminal safety receipt was accepted for a different target node")
	}
	staleFence := *fullySigned.SafetyEvidence
	staleFence.FencingGeneration--
	if err = protocol.ValidateOperationSafetyEvidence(staleFence, fullySigned, permit, command.Digest()); err == nil {
		t.Fatal("terminal safety receipt with a stale fencing generation was accepted")
	}
}

func TestTerminalCancellationRequiresPreMutationOrRestorationReceipt(t *testing.T) {
	_, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPublic, agentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operatorPublic, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := protocol.MaintenanceRequest{OperationID: "44444444-4444-4444-8444-444444444444", NodeName: "worker-1", NodeUID: "node-uid", Action: protocol.DrainAndVerify, Policy: protocol.PolicyReference{Name: "safe", UID: "policy-uid", Generation: 1}}
	permit := protocol.MaintenancePermit{OrganizationID: "11111111-1111-4111-8111-111111111111", ClusterID: "22222222-2222-4222-8222-222222222222", ClusterUID: "cluster-uid", FencingGeneration: 8, MaintenanceRequest: request, IssuedAt: time.Now().UTC(), NotBefore: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(15 * time.Minute)}
	command, err := protocol.SignMaintenance(permit, hubPrivate)
	if err != nil {
		t.Fatal(err)
	}
	op := NodeOperation{ID: request.OperationID, ClusterID: permit.ClusterID, Request: request, Command: command}
	report := protocol.OperationReport{OperationID: request.OperationID, Sequence: 3, Phase: "Cancelled", Reason: "Cancelled", Events: []protocol.PhaseEvent{
		{Sequence: 1, Phase: "Pending", Reason: "Accepted", Time: metav1.Now()},
		{Sequence: 2, Phase: "Validating", Reason: "Authorized", Time: metav1.Now()},
		{Sequence: 3, Phase: "Cancelled", Reason: "Cancelled", Time: metav1.Now()},
	}}
	report.SafetyEvidence = &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyNoMutation, OperationID: permit.OperationID, ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID, TargetNodeName: permit.NodeName, TargetNodeUID: permit.NodeUID, Action: permit.Action, FencingGeneration: permit.FencingGeneration, Attempt: 1, PermitDigest: command.Digest(), ReportSequence: report.Sequence, VerifiedAt: metav1.Now(), Conditions: []string{"NoMutationObserved"}}
	agentOnly, err := protocol.SignOperationReport(report, command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, agentOnly, agentPublic, operatorPublic); err == nil {
		t.Fatal("unattested pre-mutation cancellation was accepted")
	}
	operatorSigned, err := protocol.SignOperatorOperationReport(report, command.Digest(), operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	fullySigned, err := protocol.SignOperationReport(operatorSigned, command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, fullySigned, agentPublic, operatorPublic); err != nil {
		t.Fatalf("valid pre-mutation cancellation did not pass: %v", err)
	}
	postMutation := report
	postMutation.Events = []protocol.PhaseEvent{}
	for i, phase := range []string{"Pending", "Validating", "SafetyChecking", "Cordoning", "Draining", "RecoveryRequired", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Cancelled"} {
		postMutation.Events = append(postMutation.Events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: "Verified", Time: metav1.Now()})
	}
	postMutation.Sequence = int64(len(postMutation.Events))
	postMutation.Reason = postMutation.Events[len(postMutation.Events)-1].Reason
	postMutation.SafetyEvidence = &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyNoMutation, OperationID: permit.OperationID, ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID, TargetNodeName: permit.NodeName, TargetNodeUID: permit.NodeUID, Action: permit.Action, FencingGeneration: permit.FencingGeneration, Attempt: 1, PermitDigest: command.Digest(), ReportSequence: postMutation.Sequence, VerifiedAt: metav1.Now(), Conditions: []string{"NoMutationObserved"}}
	postMutationOperator, err := protocol.SignOperatorOperationReport(postMutation, command.Digest(), operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	postMutationSigned, err := protocol.SignOperationReport(postMutationOperator, command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, postMutationSigned, agentPublic, operatorPublic); err == nil {
		t.Fatal("post-mutation cancellation was accepted without restoration evidence")
	}
}

func TestSameOperationReportAllowsReattestationAfterAgentKeyRotation(t *testing.T) {
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	op := NodeOperation{Request: protocol.MaintenanceRequest{Action: protocol.UpgradePackages}, Command: protocol.MaintenanceCommand{Authorization: "issued-permit", Signature: "hub-signature"}}
	base := protocol.OperationReport{OperationID: "123e4567-e89b-12d3-a456-426614174000", Sequence: 1, Phase: "Pending", Reason: "Accepted", Events: []protocol.PhaseEvent{{Sequence: 1, Phase: "Pending", Reason: "Accepted", Time: metav1.Now()}}}
	first, err := protocol.SignOperationReport(base, op.Command.Digest(), oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := protocol.SignOperationReport(base, op.Command.Digest(), newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, first, oldPublic, nil); err != nil {
		t.Fatal(err)
	}
	if err = validateOperationReportAttestation(op, rotated, newPublic, nil); err != nil {
		t.Fatal(err)
	}
	if !sameOperationReportContent(rotated, &first) {
		t.Fatal("same durable report was not idempotent after Agent key rotation")
	}
	rotated.Reason = "changed"
	if sameOperationReportContent(rotated, &first) {
		t.Fatal("report content change was hidden by attestation normalization")
	}
}

func TestValidateOperationReportBindsLocalUpgradeCheckpoint(t *testing.T) {
	request := protocol.MaintenanceRequest{Action: protocol.UpgradePackages, PlanDigest: strings.Repeat("a", 64), NodeUID: "node-uid"}
	checkpoint := protocol.UpgradeCheckpoint{
		PlanDigest: request.PlanDigest, NodeUID: request.NodeUID,
		BootID: "33333333-3333-4333-8333-333333333333", Phase: protocol.UpgradePending,
		Sequence: 1, UpdatedAt: metav1.NewTime(time.Now().UTC()),
	}
	report := validOperationReport(string(checkpoint.Phase), &checkpoint, nil)
	if err := validateOperationReport(nil, request, report); err != nil {
		t.Fatalf("valid local upgrade report rejected: %v", err)
	}
	wrongAction := request
	wrongAction.Action = protocol.DrainAndVerify
	if err := validateOperationReport(nil, wrongAction, report); err == nil {
		t.Fatal("local upgrade checkpoint accepted for a drain operation")
	}
	wrongPlan := checkpoint
	wrongPlan.PlanDigest = strings.Repeat("b", 64)
	if err := validateOperationReport(nil, request, validOperationReport(string(wrongPlan.Phase), &wrongPlan, nil)); err == nil {
		t.Fatal("checkpoint with a different signed plan digest was accepted")
	}

	nextCheckpoint := checkpoint
	nextCheckpoint.Phase, nextCheckpoint.Sequence = protocol.UpgradePreflighting, 2
	nextCheckpoint.UpdatedAt = metav1.NewTime(checkpoint.UpdatedAt.Add(time.Second))
	previous := validOperationReport("Pending", &checkpoint, nil)
	previous.Events = append(previous.Events,
		protocol.PhaseEvent{Sequence: 2, Phase: "Validating", Reason: "test", Time: metav1.NewTime(time.Now().UTC())},
		protocol.PhaseEvent{Sequence: 3, Phase: "SafetyChecking", Reason: "test", Time: metav1.NewTime(time.Now().UTC())},
	)
	previous.Sequence = 3
	previous.Phase = "SafetyChecking"
	previous.Reason = "test"
	next := validOperationReport("Preflighting", &nextCheckpoint, &previous)
	if err := validateOperationReport(&previous, request, next); err != nil {
		t.Fatalf("monotonic local checkpoint update rejected: %v", err)
	}
	regressed := nextCheckpoint
	regressed.Phase, regressed.Sequence = protocol.UpgradePending, 3
	regressed.UpdatedAt = metav1.NewTime(nextCheckpoint.UpdatedAt.Add(time.Second))
	if err := validateOperationReport(&next, request, validOperationReport(string(protocol.UpgradePreflighting), &regressed, &next)); err == nil {
		t.Fatal("checkpoint regression was accepted")
	}
}

func TestValidateOperationReportBindsK3sCheckpointAndAuditsIt(t *testing.T) {
	request := protocol.MaintenanceRequest{Action: protocol.UpgradeK3s, PlanDigest: strings.Repeat("a", 64), NodeUID: "node-uid"}
	checkpoint := protocol.K3sUpgradeCheckpoint{
		PlanDigest: request.PlanDigest, NodeUID: request.NodeUID, Phase: protocol.K3sCheckpointReserved,
		Sequence: 1, UpdatedAt: metav1.NewTime(time.Now().UTC()), PlanName: "kordex-123e4567e89b12d3a456426614174000",
		TargetVersion: "v1.36.7+k3s1", ArtifactDigest: strings.Repeat("c", 64),
		SUCControllerUID: "11111111-1111-4111-8111-111111111111",
	}
	report := validOperationReport("Pending", nil, nil)
	report.K3sUpgradeCheckpoint = &checkpoint
	if err := validateOperationReport(nil, request, report); err != nil {
		t.Fatalf("valid K3s execution checkpoint rejected: %v", err)
	}

	wrongAction := request
	wrongAction.Action = protocol.UpgradePackages
	if err := validateOperationReport(nil, wrongAction, report); err == nil {
		t.Fatal("K3s checkpoint accepted for a different action")
	}

	wrongTarget := checkpoint
	wrongTarget.NodeUID = "replacement-node-uid"
	replacement := validOperationReport("Pending", nil, nil)
	replacement.K3sUpgradeCheckpoint = &wrongTarget
	if err := validateOperationReport(nil, request, replacement); err == nil {
		t.Fatal("K3s checkpoint for a different target node was accepted")
	}

	action, metadata, changed, err := operationCheckpointAudit(report, nil)
	if err != nil || !changed || action != "maintenance.k3s_upgrade_checkpoint" {
		t.Fatalf("K3s checkpoint audit missing: action=%q changed=%t err=%v", action, changed, err)
	}
	var decoded map[string]json.RawMessage
	if err = json.Unmarshal(metadata, &decoded); err != nil || len(decoded["k3sUpgradeCheckpoint"]) == 0 {
		t.Fatalf("K3s execution evidence missing from audit metadata: %s err=%v", metadata, err)
	}
}

func TestTerminalRecoveryTransitionRequiresPriorSuccessfulIdentity(t *testing.T) {
	request := protocol.MaintenanceRequest{Action: protocol.ValidateOnly}
	status := protocol.OperationReport{OperationID: "123e4567-e89b-12d3-a456-426614174000", Sequence: 4, Phase: "Succeeded", Reason: "verified"}
	for i, phase := range []string{"Pending", "Validating", "SafetyChecking", "Succeeded"} {
		reason := "test-" + phase
		if phase == "Succeeded" {
			reason = status.Reason
		}
		status.Events = append(status.Events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: reason, Time: metav1.NewTime(time.Now().UTC().Add(time.Duration(i) * time.Second))})
	}
	recovery := protocol.OperationReport{OperationID: status.OperationID, Sequence: 5, Phase: "RecoveryRequired", Reason: "TerminalRecoveryIncomplete", Events: append([]protocol.PhaseEvent(nil), status.Events...)}
	recovery.Events = append(recovery.Events, protocol.PhaseEvent{Sequence: 5, Phase: recovery.Phase, Reason: recovery.Reason, Time: metav1.NewTime(time.Now().UTC().Add(5 * time.Second))})
	op := NodeOperation{ID: status.OperationID, Request: request, Phase: "Succeeded", Sequence: 4, Status: &status}
	if !terminalRecoveryTransition(op, recovery) {
		t.Fatal("protocol-defined Succeeded to RecoveryRequired transition was rejected")
	}

	cases := map[string]func(*NodeOperation, *protocol.OperationReport){
		"failed operation":    func(op *NodeOperation, _ *protocol.OperationReport) { op.Phase = "Failed" },
		"cancelled operation": func(op *NodeOperation, _ *protocol.OperationReport) { op.Phase = "Cancelled" },
		"wrong reason":        func(_ *NodeOperation, report *protocol.OperationReport) { report.Reason = "other" },
		"wrong operation identity": func(_ *NodeOperation, report *protocol.OperationReport) {
			report.OperationID = "223e4567-e89b-12d3-a456-426614174000"
		},
		"malformed prior identity": func(op *NodeOperation, _ *protocol.OperationReport) {
			op.Status.OperationID = "223e4567-e89b-12d3-a456-426614174000"
		},
		"missing prior status":  func(op *NodeOperation, _ *protocol.OperationReport) { op.Status = nil },
		"wrong terminal status": func(op *NodeOperation, _ *protocol.OperationReport) { op.Status.Phase = "Cancelled" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidateOp := op
			candidateStatus := status
			candidateOp.Status = &candidateStatus
			candidateReport := recovery
			candidateReport.Events = append([]protocol.PhaseEvent(nil), recovery.Events...)
			mutate(&candidateOp, &candidateReport)
			if terminalRecoveryTransition(candidateOp, candidateReport) {
				t.Fatal("accepted invalid terminal recovery identity or reason")
			}
		})
	}
}

func TestMaintenanceZoneUsesConsistentTopologyAndFailsClosedOnConflict(t *testing.T) {
	for _, test := range []struct {
		name string
		node protocol.Node
		want string
	}{
		{name: "reported zone", node: protocol.Node{Zone: "us-east-1a"}, want: "us-east-1a"},
		{name: "standard topology label", node: protocol.Node{Labels: map[string]string{"topology.kubernetes.io/zone": "us-east-1b"}}, want: "us-east-1b"},
		{name: "legacy topology label", node: protocol.Node{Labels: map[string]string{"failure-domain.beta.kubernetes.io/zone": "us-east-1c"}}, want: "us-east-1c"},
		{name: "matching evidence", node: protocol.Node{Zone: "us-east-1d", Labels: map[string]string{"topology.kubernetes.io/zone": "us-east-1d"}}, want: "us-east-1d"},
		{name: "conflicting evidence is unknown", node: protocol.Node{Zone: "us-east-1e", Labels: map[string]string{"topology.kubernetes.io/zone": "us-east-1f"}}},
		{name: "invalid label value is unknown", node: protocol.Node{Zone: "bad zone"}},
		{name: "missing evidence is unknown", node: protocol.Node{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := maintenanceZone(test.node); got != test.want {
				t.Fatalf("maintenanceZone()=%q, want %q", got, test.want)
			}
		})
	}
}

func TestValidateOperationReportBindsProviderUpgradeCheckpoint(t *testing.T) {
	request := protocol.MaintenanceRequest{Action: protocol.UpgradeNodePool, PlanDigest: strings.Repeat("a", 64)}
	checkpoint := protocol.ProviderUpgradeCheckpoint{
		PlanDigest: request.PlanDigest, Resource: "projects/p/locations/us-central1/clusters/c/nodePools/pool",
		TargetVersion: "1.37.1-gke.1", Phase: "Pending", Sequence: 1,
		UpdatedAt: metav1.NewTime(time.Now().UTC()),
	}
	report := validOperationReport("Pending", nil, nil)
	report.ProviderUpgradeCheckpoint = &checkpoint
	if err := validateOperationReport(nil, request, report); err != nil {
		t.Fatalf("valid provider upgrade report rejected: %v", err)
	}
	wrongAction := request
	wrongAction.Action = protocol.UpgradePackages
	if err := validateOperationReport(nil, wrongAction, report); err == nil {
		t.Fatal("provider checkpoint accepted for a package upgrade operation")
	}
	wrongDigest := checkpoint
	wrongDigest.PlanDigest = strings.Repeat("c", 64)
	report.ProviderUpgradeCheckpoint = &wrongDigest
	if err := validateOperationReport(nil, request, report); err == nil {
		t.Fatal("provider checkpoint with a different plan digest was accepted")
	}
}

func TestOperationCheckpointAuditCapturesOnlyCheckpointChanges(t *testing.T) {
	checkpoint := &protocol.UpgradeCheckpoint{
		PlanDigest: strings.Repeat("a", 64), NodeUID: "node-uid", Phase: protocol.UpgradePending,
		Sequence: 1, UpdatedAt: metav1.NewTime(time.Now().UTC()),
	}
	report := validOperationReport("Pending", checkpoint, nil)
	action, metadata, changed, err := operationCheckpointAudit(report, nil)
	if err != nil || !changed || action != "maintenance.upgrade_checkpoint" {
		t.Fatalf("initial checkpoint audit missing: action=%q changed=%t err=%v", action, changed, err)
	}
	var decoded map[string]json.RawMessage
	if err = json.Unmarshal(metadata, &decoded); err != nil || len(decoded["upgradeCheckpoint"]) == 0 {
		t.Fatalf("upgrade checkpoint evidence missing from audit metadata: %s err=%v", metadata, err)
	}
	if _, _, changed, err = operationCheckpointAudit(report, &report); err != nil || changed {
		t.Fatalf("unchanged checkpoint generated a duplicate audit record: changed=%t err=%v", changed, err)
	}
	provider := protocol.ProviderUpgradeCheckpoint{
		PlanDigest: strings.Repeat("b", 64), Resource: "projects/p/locations/us-central1/clusters/c/nodePools/pool",
		TargetVersion: "1.37.1-gke.1", Phase: "Pending", Sequence: 1, UpdatedAt: metav1.NewTime(time.Now().UTC()),
	}
	providerReport := validOperationReport("Pending", nil, nil)
	providerReport.ProviderUpgradeCheckpoint = &provider
	action, metadata, changed, err = operationCheckpointAudit(providerReport, nil)
	if err != nil || !changed || action != "maintenance.provider_upgrade_checkpoint" {
		t.Fatalf("provider checkpoint audit missing: action=%q changed=%t err=%v", action, changed, err)
	}
}

func TestTerminalPhaseAuditMetadataDurablyBindsSafetyReceipt(t *testing.T) {
	report := validOperationReport("Succeeded", nil, nil)
	report.AgentAttestation = &protocol.OperationReportAttestation{KeyID: "agent-key", Signature: "agent-signature"}
	report.OperatorAttestation = &protocol.OperationReportAttestation{KeyID: "operator-key", Signature: "operator-signature"}
	report.SafetyEvidence = &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyNoMutation, OperationID: report.OperationID, ReportSequence: report.Sequence}

	for _, event := range report.Events[:len(report.Events)-1] {
		metadata, err := operationPhaseAuditMetadata(event, report)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(metadata, &fields); err != nil {
			t.Fatal(err)
		}
		if _, exists := fields["safetyEvidence"]; exists {
			t.Fatal("nonterminal phase audit unexpectedly contains terminal safety receipt")
		}
	}
	metadata, err := operationPhaseAuditMetadata(report.Events[len(report.Events)-1], report)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(metadata, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"safetyEvidence", "operatorAttestation", "agentAttestation"} {
		if len(fields[key]) == 0 || string(fields[key]) == "null" {
			t.Fatalf("terminal audit record omitted %s: %s", key, metadata)
		}
	}
}

func validOperationReport(phase string, checkpoint *protocol.UpgradeCheckpoint, previous *protocol.OperationReport) protocol.OperationReport {
	report := protocol.OperationReport{OperationID: "123e4567-e89b-12d3-a456-426614174000", Sequence: 1, Phase: phase, Reason: "test"}
	if previous != nil {
		report.Events = append(report.Events, previous.Events...)
		report.Sequence = previous.Sequence + 1
	}
	report.Events = append(report.Events, protocol.PhaseEvent{Sequence: report.Sequence, Phase: phase, Reason: report.Reason, Time: metav1.NewTime(time.Now().UTC())})
	report.UpgradeCheckpoint = checkpoint
	return report
}
