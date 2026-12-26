package controller

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"kordex.local/api/protocol"
)

func TestLatestPhaseTimeUsesMostRecentDurablePhase(t *testing.T) {
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	second := first.Add(2 * time.Minute)
	events := []protocol.PhaseEvent{
		{Phase: "Draining", Time: metav1.NewTime(first)},
		{Phase: "Blocked", Time: metav1.NewTime(first.Add(time.Minute))},
		{Phase: "Draining", Time: metav1.NewTime(second)},
	}
	got, ok := latestPhaseTime(events, "Draining")
	if !ok || !got.Equal(second) {
		t.Fatalf("latest Draining event = %v, found=%t; want %v", got, ok, second)
	}
	if _, ok = latestPhaseTime(events, "Rebooting"); ok {
		t.Fatal("missing Rebooting phase reported as present")
	}
}

func TestPersistClearsTerminalReceiptWhenOperationReentersRecovery(t *testing.T) {
	f := newFixture(t, protocol.DrainAndVerify)
	m := f.get()
	m.Status.OperationID = testOperation
	m.Status.TargetNodeName = "worker1"
	m.Status.TargetNodeUID = "worker1-uid"
	m.Status.Phase = "Succeeded"
	m.Status.Reason = "verified"
	for i, phase := range []string{"Pending", "Validating", "SafetyChecking", "Cordoning", "Draining", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Succeeded"} {
		reason := "test-" + phase
		if phase == "Succeeded" {
			reason = m.Status.Reason
		}
		m.Status.Events = append(m.Status.Events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: reason, Time: metav1.NewTime(f.now.Add(time.Duration(i) * time.Second))})
	}
	m.Status.Sequence = int64(len(m.Status.Events))
	m.Status.SafetyEvidence = &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyLocalRestored, OperationID: testOperation, ReportSequence: m.Status.Sequence}
	m.Status.OperatorAttestation = &protocol.OperationReportAttestation{KeyID: "operator", Signature: "terminal-signature"}
	if err := f.r.persist(f.ctx, &m, "RecoveryRequired", "TerminalRecoveryIncomplete", "", false); err != nil {
		t.Fatalf("persist terminal recovery transition: %v", err)
	}
	got := f.get()
	if got.Status.Phase != "RecoveryRequired" || got.Status.SafetyEvidence != nil || got.Status.OperatorAttestation != nil {
		t.Fatalf("new nonterminal report retained stale terminal receipt: phase=%s safety=%+v operator=%+v", got.Status.Phase, got.Status.SafetyEvidence, got.Status.OperatorAttestation)
	}
}

func TestFailedOperationGetsOperatorEvidenceOnlyWhenNoMutationOccurred(t *testing.T) {
	f := newFixture(t, protocol.DrainAndVerify)
	m := f.get()
	m.Status.OperationID = testOperation
	m.Status.TargetNodeName = "worker1"
	m.Status.TargetNodeUID = "worker1-uid"
	m.Status.Phase = "Failed"
	m.Status.Reason = "PreflightFailed"
	for i, phase := range []string{"Pending", "Validating", "SafetyChecking", "Failed"} {
		reason := "test-" + phase
		if phase == "Failed" {
			reason = m.Status.Reason
		}
		m.Status.Events = append(m.Status.Events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: reason, Time: metav1.NewTime(f.now.Add(time.Duration(i) * time.Second))})
	}
	m.Status.Sequence = int64(len(m.Status.Events))
	command := m.Spec.Command()
	permit, err := protocol.DecodeMaintenance(command, f.r.Keys)
	if err != nil {
		t.Fatal(err)
	}
	report := reportFromMaintenance(&m)
	evidence, err := f.r.terminalSafetyEvidence(f.ctx, &m, permit, report)
	if err != nil {
		t.Fatalf("safe pre-mutation failure was not reconciled: %v", err)
	}
	if evidence.Kind != protocol.OperationSafetyNoMutation {
		t.Fatalf("pre-mutation failure evidence kind = %q, want no-mutation", evidence.Kind)
	}
	if f.r.OperatorSigner == nil {
		t.Fatal("fixture has no Operator signer")
	}
}
