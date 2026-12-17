package protocol

import (
	"testing"
	"time"
)

func TestAssessMaintenanceReadinessUnknownNeverBecomesEligible(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	report := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID:   "11111111-1111-4111-8111-111111111111",
		ClusterName: "prod-west",
		Connected:   false,
	}, now)
	if !report.AdvisoryOnly || report.MaintenanceModeRequired {
		t.Fatalf("readiness must be read-only advisory without requiring maintenance mode: %+v", report)
	}
	if report.OverallStatus == ReadinessEligible {
		t.Fatalf("disconnected cluster with missing inventory became Eligible: %+v", report)
	}
	if report.OverallStatus != ReadinessUnknown {
		t.Fatalf("expected Unknown overall status, got %s", report.OverallStatus)
	}
}

func TestAssessMaintenanceReadinessEvaluatesOperationsAndApplicationContracts(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	expires := now.Add(18 * time.Hour)
	report := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID:                  "11111111-1111-4111-8111-111111111111",
		ClusterName:                "prod-east",
		Connected:                  true,
		RegistrationLifecycleState: "Active",
		AgentIdentityStatus:        "Valid",
		AgentIdentityExpiresAt:     &expires,
		LastHeartbeatAt:            &now,
		InventoryObservedAt:        &now,
		InventoryFresh:             true,
		WorkloadInventoryObserved:  &now,
		WorkloadInventoryFresh:     true,
		PolicyCatalogObserved:      &now,
		PolicyCatalogFresh:         true,
		PolicyCatalog: &MaintenancePolicyCatalog{
			ObservedAt: now,
			Items: []MaintenancePolicyCatalogEntry{
				{
					Policy:         PolicyReference{Name: "stateless-drain", UID: "22222222-2222-4222-8222-222222222222", Generation: 1},
					AllowedActions: []string{"DrainAndVerify"},
				},
			},
		},
		Nodes: []Node{
			{Name: "cp-1", UID: "n-cp-1", ControlPlane: true, Ready: true},
			{Name: "worker-1", UID: "n-w-1", Ready: true, Capacity: map[string]string{"nvidia.com/gpu": "2"}},
			{Name: "worker-2", UID: "n-w-2", Ready: true},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now,
			State:      "Observed",
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "Observed", Summary: "Rook/Ceph cluster detected", Resources: []string{"cephcluster/rook-ceph/rook-ceph"}},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Summary: "Longhorn not installed"},
			},
			Workloads: []WorkloadControllerEvidence{
				{Kind: "StatefulSet", Namespace: "data", Name: "postgres-primary", Healthy: true},
				{Kind: "StatefulSet", Namespace: "data", Name: "mongodb-rs0", Healthy: true},
			},
			Nodes: []NodeSafetyEvidence{
				{
					NodeName: "worker-1",
					Blockers: []SafetyBlockerEvidence{
						{Code: "PDBBlocked", Category: "pdb", Resource: "pdb/app/api-pdb", Explanation: "PDB allows 0 disruptions"},
					},
					Pods: []NodePodEvidence{
						{Namespace: "vms", Name: "virt-launcher-vm1", OwnerKind: "VirtualMachineInstance"},
					},
				},
				{NodeName: "worker-2"},
			},
		},
	}, now)

	// DrainAndVerify should be Conditional (Rook/Ceph observed, worker-1 blocked by PDB+KubeVirt, cp-1 blocked by single-CP quorum, worker-2 conditional)
	var drainOp, pkgOp *OperationReadiness
	for i := range report.Operations {
		switch report.Operations[i].Operation {
		case OperationDrainAndVerify:
			drainOp = &report.Operations[i]
		case OperationUpgradePackages:
			pkgOp = &report.Operations[i]
		}
	}
	if drainOp == nil || pkgOp == nil {
		t.Fatalf("expected DrainAndVerify and UpgradePackages operations in report")
	}
	if drainOp.BlockedNodes != 2 { // cp-1 (single control-plane quorum) + worker-1 (PDB + KubeVirt)
		t.Fatalf("expected 2 blocked nodes for DrainAndVerify, got %d (nodes=%+v)", drainOp.BlockedNodes, drainOp.Nodes)
	}
	if pkgOp.Status != ReadinessUnsupported {
		t.Fatalf("UpgradePackages without policy authorization must be Unsupported, got %s", pkgOp.Status)
	}
	// Verify every finding has required actionable metadata
	for _, op := range report.Operations {
		for _, f := range op.ClusterFindings {
			if f.ReasonCode == "" || f.Explanation == "" || f.EvidenceSource == "" || f.EvidenceFreshness == "" || f.Remediation == "" {
				t.Fatalf("incomplete cluster finding: %+v", f)
			}
		}
		for _, n := range op.Nodes {
			for _, f := range n.Findings {
				if f.ReasonCode == "" || f.Explanation == "" || f.EvidenceSource == "" || f.EvidenceFreshness == "" || f.Remediation == "" || len(f.AffectedResources) == 0 {
					t.Fatalf("incomplete node finding: %+v", f)
				}
			}
		}
	}
	// Verify application signals detected rook-ceph, postgresql, mongodb, gpu-hardware
	byAdapter := map[string]ApplicationContractSignal{}
	for _, sig := range report.ApplicationSignals {
		byAdapter[sig.Adapter] = sig
	}
	for _, expected := range []string{"rook-ceph", "postgresql", "mongodb", "gpu-hardware"} {
		if byAdapter[expected].State != "Observed" {
			t.Fatalf("expected adapter %s Observed, got %+v", expected, byAdapter[expected])
		}
	}
}

func TestAssessMaintenanceReadinessCleanWorkerIsEligible(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	expires := now.Add(18 * time.Hour)
	report := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID:                  "11111111-1111-4111-8111-111111111111",
		Connected:                  true,
		RegistrationLifecycleState: "Active",
		AgentIdentityStatus:        "Valid",
		AgentIdentityExpiresAt:     &expires,
		LastHeartbeatAt:            &now,
		InventoryObservedAt:        &now,
		InventoryFresh:             true,
		WorkloadInventoryObserved:  &now,
		WorkloadInventoryFresh:     true,
		PolicyCatalogObserved:      &now,
		PolicyCatalogFresh:         true,
		PolicyCatalog: &MaintenancePolicyCatalog{
			ObservedAt: now,
			Items: []MaintenancePolicyCatalogEntry{
				{
					Policy:         PolicyReference{Name: "stateless-drain", UID: "22222222-2222-4222-8222-222222222222", Generation: 1},
					AllowedActions: []string{"DrainAndVerify"},
				},
			},
		},
		Nodes: []Node{
			{Name: "worker-1", UID: "n-w-1", Ready: true},
			{Name: "worker-2", UID: "n-w-2", Ready: true},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now,
			State:      "Observed",
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
		OperationsFilter: []ReadinessOperation{OperationDrainAndVerify},
	}, now)

	if report.OverallStatus != ReadinessEligible {
		t.Fatalf("expected Eligible overall status, got %s (ops=%+v)", report.OverallStatus, report.Operations)
	}
	if report.Operations[0].EligibleNodes != 2 {
		t.Fatalf("expected 2 eligible nodes, got %d", report.Operations[0].EligibleNodes)
	}
}
