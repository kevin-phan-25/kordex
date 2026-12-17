package protocol

import (
	"testing"
	"time"
)

func TestReadinessModelValidationRejectsContradictoryApplicationStates(t *testing.T) {
	bad := ApplicationContractSignal{
		Adapter:        "rook-ceph",
		Detected:       false,
		HealthVerified: true,
		ContractStatus: "HealthVerified",
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error when HealthVerified=true with Detected=false")
	}
	bad2 := ApplicationContractSignal{
		Adapter:           "postgresql",
		Detected:          true,
		HealthObservable:  true,
		HealthVerified:    false,
		ContractAvailable: true,
		ContractSatisfied: true,
		ContractStatus:    "ContractSatisfied",
	}
	if err := bad2.Validate(); err == nil {
		t.Fatal("expected error when ContractSatisfied=true with HealthVerified=false")
	}
}

func TestPlanFleetMaintenanceCanaryWavesCumulativeDisruptionAndExclusions(t *testing.T) {
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	inputs := []ReadinessAssessmentInput{
		{
			ClusterID:                  "11111111-1111-4111-8111-111111111111",
			ClusterName:                "prod-us",
			Connected:                  true,
			RegistrationLifecycleState: "Active",
			InventoryObservedAt:        &now,
			InventoryFresh:             true,
			WorkloadInventoryObserved:  &now,
			WorkloadInventoryFresh:     true,
			PolicyCatalogObserved:      &now,
			PolicyCatalogFresh:         true,
			PolicyCatalog: &MaintenancePolicyCatalog{
				ObservedAt:   now,
				Capabilities: &OperatorCapabilities{ObservedAt: now, NodeMaintenance: true},
				Items:        []MaintenancePolicyCatalogEntry{{Policy: PolicyReference{Name: "default", UID: "p1", Generation: 1}, AllowedActions: []string{"DrainAndVerify"}}},
			},
			Nodes: []Node{
				{Name: "w1", UID: "u1", Ready: true, Zone: "us-east1-b"},
				{Name: "w2", UID: "u2", Ready: true, Zone: "us-east1-c"},
				{Name: "w3", UID: "u3", Ready: true, Zone: "us-east1-d"},
				{Name: "w4-blocked", UID: "u4", Ready: true, Zone: "us-east1-b"},
				{Name: "w5-gpu-cond", UID: "u5", Ready: true, Zone: "us-east1-c", Capacity: map[string]string{"nvidia.com/gpu": "1"}},
			},
			WorkloadInventory: &ClusterWorkloadInventory{
				ObservedAt: now, State: "Observed",
				StorageSystems: ClusterStorageSystems{
					RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
					Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
				},
				Nodes: []NodeSafetyEvidence{
					{NodeName: "w4-blocked", Blockers: []SafetyBlockerEvidence{{Code: "PDBBlocked", Category: "pdb", Resource: "pdb/app/api", Explanation: "0 disruptions"}}},
				},
			},
		},
	}

	plan, err := PlanFleetMaintenance("org-1", inputs, MaintenancePlanRequest{
		Operation:               OperationDrainAndVerify,
		MaxConcurrentPerCluster: 2,
		CanaryCount:             1,
	}, now)
	if err != nil {
		t.Fatalf("PlanFleetMaintenance failed: %v", err)
	}
	if !plan.AdvisoryOnly || plan.AuthorizationGranted || !plan.LocalOperatorVetoRetained || !plan.ReassessmentRequiredBeforeExecution {
		t.Fatalf("advisory safety invariants violated: %+v", plan)
	}
	if plan.PlannedNodes != 3 || plan.DeferredCount != 1 || plan.ExcludedCount != 1 {
		t.Fatalf("unexpected counts planned=%d deferred=%d excluded=%d", plan.PlannedNodes, plan.DeferredCount, plan.ExcludedCount)
	}
	if len(plan.Waves) < 2 || plan.Waves[0].Kind != "canary" || len(plan.Waves[0].Targets) != 1 {
		t.Fatalf("expected canary wave first with 1 node, got %+v", plan.Waves)
	}
	if plan.Waves[0].DurationEstimateSource != "DefaultHeuristicUncertain" {
		t.Fatalf("expected explicit uncertainty in duration estimate, got %s", plan.Waves[0].DurationEstimateSource)
	}
}
