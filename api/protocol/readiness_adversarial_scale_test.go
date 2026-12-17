package protocol

import (
	"fmt"
	"testing"
	"time"
)

func TestObserverModeSeparatesTechnicalReadinessFromExecutionAuthorization(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	expires := now.Add(18 * time.Hour)
	// Read-only Observer cluster: no MaintenancePolicy, maintenance capability disabled
	report := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID:                  "11111111-1111-4111-8111-111111111111",
		ClusterName:                "observer-only",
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
			ObservedAt:   now,
			Capabilities: &OperatorCapabilities{ObservedAt: now, NodeMaintenance: false, HostUpgrades: false, K3sUpgrade: false},
			Items:        []MaintenancePolicyCatalogEntry{},
		},
		Nodes: []Node{
			{Name: "worker-1", UID: "w1", Ready: true, Allocatable: map[string]string{"cpu": "4", "memory": "16Gi"}},
			{Name: "worker-2", UID: "w2", Ready: true, Allocatable: map[string]string{"cpu": "4", "memory": "16Gi"}},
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

	op := report.Operations[0]
	if op.TechnicalReadiness != ReadinessEligible {
		t.Fatalf("expected TechnicalReadiness=Eligible in Observer mode, got %s", op.TechnicalReadiness)
	}
	if op.ExecutionConfiguration != "Disabled" || op.ExecutionAuthorization != "NotAuthorized" || op.ApprovalRequirement != "NotExecutable" {
		t.Fatalf("expected disabled/not-authorized/not-executable separation, got config=%s auth=%s approval=%s", op.ExecutionConfiguration, op.ExecutionAuthorization, op.ApprovalRequirement)
	}
	if op.Status == ReadinessEligible {
		t.Fatalf("advisory technical eligibility must not mark unauthorized operation Status=Eligible")
	}
}

func TestAdversarialSchedulingAndApplicationContractScenarios(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	report := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID:                  "11111111-1111-4111-8111-111111111111",
		Connected:                  true,
		RegistrationLifecycleState: "Active",
		InventoryObservedAt:        &now,
		InventoryFresh:             true,
		WorkloadInventoryObserved:  &now,
		WorkloadInventoryFresh:     true,
		Nodes: []Node{
			{
				Name: "gpu-gen1", UID: "n1", Ready: true, Architecture: "amd64",
				Labels:      map[string]string{"node.kubernetes.io/instance-type": "g2-standard-8"},
				Capacity:    map[string]string{"nvidia.com/gpu": "1"},
				Allocatable: map[string]string{"cpu": "8", "memory": "32Gi"},
				Taints:      []NodeTaint{{Key: "dedicated", Value: "gpu", Effect: "NoExecute"}},
			},
			{
				Name: "small-peer", UID: "n2", Ready: true, Architecture: "arm64",
				Labels:      map[string]string{"node.kubernetes.io/instance-type": "c3-standard-2"},
				Allocatable: map[string]string{"cpu": "2", "memory": "4Gi"},
			},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now,
			State:      "Observed",
			PodObservations: []PodObservation{
				{
					UID: "p1", Namespace: "ml", Name: "trainer-0", NodeName: "gpu-gen1", OwnerKind: "Deployment",
					Containers: []PodContainerEvidence{{Kind: "container", Name: "train", Requests: map[string]string{"cpu": "6", "memory": "16Gi"}}},
				},
			},
			Nodes: []NodeSafetyEvidence{
				{
					NodeName: "gpu-gen1",
					Blockers: []SafetyBlockerEvidence{
						{Code: "OverlappingPDBs", Category: "pdb", Resource: "pod/ml/trainer-0", Explanation: "Multiple PDBs match pod"},
						{Code: "TopologySpreadConstraintRequiresManualReview", Category: "scheduling", Resource: "pod/ml/trainer-0", Explanation: "Hard topology spread"},
						{Code: "NodeLocalPersistentVolumePresent", Category: "storage", Resource: "pv/local-nvme-0", Explanation: "Local PV pinned"},
						{Code: "HostNetworkWorkloadOnTarget", Category: "workload", Resource: "pod/net/ingress-0", Explanation: "hostNetwork pod"},
					},
					Pods: []NodePodEvidence{
						{Namespace: "ml", Name: "trainer-0", RequiredNodeAffinity: "instance-type=g2-standard-8"},
					},
				},
			},
		},
		OperationsFilter: []ReadinessOperation{OperationDrainAndVerify},
	}, now)

	gpuNode := report.Operations[0].Nodes[0]
	codes := map[string]bool{}
	for _, f := range gpuNode.Findings {
		codes[f.ReasonCode] = true
	}
	for _, want := range []string{
		"InsufficientPeerResourceCapacity",
		"GPUReplacementCapacityUnavailable",
		"HardwareGenerationReplacementUnavailable",
		"ArchitectureReplacementUnavailable",
		"NodeNoExecuteTaintPresent",
		"OverlappingPDBs",
		"TopologySpreadConstraintRequiresManualReview",
		"NodeLocalPersistentVolumePresent",
		"HostNetworkWorkloadOnTarget",
	} {
		if !codes[want] {
			t.Fatalf("expected adversarial finding %q on gpu-gen1, got codes=%v", want, codes)
		}
	}
}

func TestSyntheticFleetScaleReadinessAssessment(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	tiers := []struct {
		name     string
		clusters int
		nodesPer int
	}{
		{name: "100_nodes_5_clusters", clusters: 5, nodesPer: 20},
		{name: "500_nodes_20_clusters", clusters: 20, nodesPer: 25},
		{name: "1000_nodes_50_clusters", clusters: 50, nodesPer: 20},
	}
	for _, tier := range tiers {
		t.Run(tier.name, func(t *testing.T) {
			inputs := make([]ReadinessAssessmentInput, 0, tier.clusters)
			for c := 0; c < tier.clusters; c++ {
				nodes := make([]Node, 0, tier.nodesPer)
				nodeSafety := make([]NodeSafetyEvidence, 0, tier.nodesPer)
				for n := 0; n < tier.nodesPer; n++ {
					name := fmt.Sprintf("c%02d-node-%03d", c, n)
					nodes = append(nodes, Node{
						Name: name, UID: fmt.Sprintf("uid-%d-%d", c, n),
						ControlPlane: n == 0, Ready: true,
						Allocatable: map[string]string{"cpu": "8", "memory": "32Gi"},
					})
					var blockers []SafetyBlockerEvidence
					if n%7 == 0 && n > 0 {
						blockers = []SafetyBlockerEvidence{{Code: "PDBBlocked", Category: "pdb", Resource: "pdb/app/web", Explanation: "0 disruptions allowed"}}
					}
					nodeSafety = append(nodeSafety, NodeSafetyEvidence{NodeName: name, Blockers: blockers})
				}
				inputs = append(inputs, ReadinessAssessmentInput{
					ClusterID:                  fmt.Sprintf("11111111-1111-4111-8111-%012d", c+1),
					ClusterName:                fmt.Sprintf("synthetic-cluster-%02d", c+1),
					Connected:                  c%10 != 9,
					RegistrationLifecycleState: "Active",
					InventoryObservedAt:        &now,
					InventoryFresh:             c%10 != 9,
					WorkloadInventoryObserved:  &now,
					WorkloadInventoryFresh:     c%10 != 9,
					PolicyCatalogObserved:      &now,
					PolicyCatalogFresh:         true,
					PolicyCatalog: &MaintenancePolicyCatalog{
						ObservedAt:   now,
						Capabilities: &OperatorCapabilities{ObservedAt: now, NodeMaintenance: true},
						Items:        []MaintenancePolicyCatalogEntry{{Policy: PolicyReference{Name: "default", UID: "p1", Generation: 1}, AllowedActions: []string{"DrainAndVerify"}}},
					},
					Nodes: nodes,
					WorkloadInventory: &ClusterWorkloadInventory{
						ObservedAt: now, State: "Observed", Nodes: nodeSafety,
						StorageSystems: ClusterStorageSystems{
							RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
							Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
						},
					},
				})
			}
			start := time.Now()
			summary := AssessFleetMaintenanceReadiness("org-scale-test", inputs, OperationDrainAndVerify, now)
			elapsed := time.Since(start)
			if summary.TotalClusters != tier.clusters || summary.TotalNodes != tier.clusters*tier.nodesPer {
				t.Fatalf("unexpected totals: %+v", summary)
			}
			if len(summary.TopBlockers) == 0 {
				t.Fatalf("expected realistic blockers in synthetic fleet")
			}
			t.Logf("SYNTHETIC_SCALE tier=%s clusters=%d nodes=%d eligible=%d blocked=%d unknown=%d elapsed=%s",
				tier.name, summary.TotalClusters, summary.TotalNodes, summary.EligibleNodes, summary.BlockedNodes, summary.UnknownNodes, elapsed)
		})
	}
}
