package protocol

import (
	"testing"
	"time"

	"kordex.local/api/lifecycle"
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

func TestPlanFleetMaintenanceCallerSuppliedDurationNeverLabeledMeasured(t *testing.T) {
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	inputs := []ReadinessAssessmentInput{{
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
		Nodes: []Node{
			{Name: "w1", UID: "u1", Ready: true, Zone: "z1"},
			{Name: "w2", UID: "u2", Ready: true, Zone: "z2"},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed",
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}}
	plan, err := PlanFleetMaintenance("org-1", inputs, MaintenancePlanRequest{
		Operation:               OperationDrainAndVerify,
		CanaryCount:             1,
		EstimatedNodeMinutesMin: 3,
		EstimatedNodeMinutesMax: 8,
	}, now)
	if err != nil {
		t.Fatalf("PlanFleetMaintenance failed: %v", err)
	}
	if len(plan.Waves) == 0 {
		t.Fatal("expected at least 1 wave")
	}
	for _, w := range plan.Waves {
		if w.DurationEstimateSource != "CallerSuppliedEstimate" {
			t.Fatalf("expected CallerSuppliedEstimate, got %q", w.DurationEstimateSource)
		}
	}
}

func TestK3sDistributionEvidenceMatrix(t *testing.T) {
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	cases := []struct {
		name           string
		distribution   string
		kubeletVersion string
		fresh          bool
		wantStatus     ReadinessStatus
		wantCode       string
	}{
		{"verified-k3s", "k3s", "v1.31.4+k3s1", true, ReadinessEligible, ""},
		{"verified-k3s-prerelease-rc", "k3s", "v1.37.4-rc3+k3s1", true, ReadinessEligible, ""},
		{"malformed-k3s-empty-prerelease", "k3s", "v1.37.4-+k3s1", true, ReadinessUnknown, "MalformedK3sVersionEvidence"},
		{"malformed-k3s-zero-build", "k3s", "v1.37.4+k3s0", true, ReadinessUnknown, "MalformedK3sVersionEvidence"},
		{"missing-distribution", "", "v1.31.4+k3s1", true, ReadinessUnknown, "K3sDistributionEvidenceMissing"},
		{"stale-distribution", "k3s", "v1.31.4+k3s1", false, ReadinessUnknown, "NodeInventoryStaleOrMissing"},
		{"generic-kubernetes", "kubernetes", "v1.31.4", true, ReadinessUnsupported, "NonK3sDistribution"},
		{"rke2", "rke2", "v1.31.4+rke2r1", true, ReadinessUnsupported, "NonK3sDistribution"},
		{"managed-gke", "gke", "v1.31.4-gke.100", true, ReadinessUnsupported, "NonK3sDistribution"},
		{"contradictory-k3s-without-suffix", "k3s", "v1.31.4", true, ReadinessUnknown, "K3sVersionContradictsDistribution"},
		{"contradictory-nonk3s-with-k3s-suffix", "rke2", "v1.31.4+k3s1", true, ReadinessUnsupported, "K3sVersionContradictsDistribution"},
		{"malformed-k3s-garbage-prefix", "k3s", "vgarbage+k3s1", true, ReadinessUnknown, "MalformedK3sVersionEvidence"},
		{"malformed-k3s-missing-build-num", "k3s", "v1.31.4+k3s", true, ReadinessUnknown, "MalformedK3sVersionEvidence"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mkNode := func(name, uid string) Node {
				var lc *lifecycle.Inventory
				if tc.distribution != "" {
					lc = &lifecycle.Inventory{Kubernetes: lifecycle.Kubernetes{Distribution: tc.distribution}}
				}
				return Node{
					Name: name, UID: uid, Ready: true, KubeletVersion: tc.kubeletVersion,
					Lifecycle: lc,
				}
			}
			report := AssessMaintenanceReadiness(ReadinessAssessmentInput{
				ClusterID:                  "11111111-1111-4111-8111-111111111111",
				ClusterName:                "edge-k3s",
				Connected:                  true,
				RegistrationLifecycleState: "Active",
				InventoryObservedAt:        &now,
				InventoryFresh:             tc.fresh,
				WorkloadInventoryObserved:  &now,
				WorkloadInventoryFresh:     tc.fresh,
				PolicyCatalogObserved:      &now,
				PolicyCatalogFresh:         tc.fresh,
				OperationsFilter:           []ReadinessOperation{OperationUpgradeK3s},
				Nodes:                      []Node{mkNode("w1", "u1"), mkNode("w2", "u2")},
				WorkloadInventory: &ClusterWorkloadInventory{
					ObservedAt: now, State: "Observed",
					StorageSystems: ClusterStorageSystems{
						RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
						Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
					},
				},
			}, now)
			if err := report.Validate(); err != nil {
				t.Fatalf("report.Validate failed: %v", err)
			}
			op := report.Operations[0]
			nr := op.Nodes[0]
			if nr.TechnicalReadiness != tc.wantStatus {
				t.Fatalf("case %s: got TechnicalReadiness=%s, want %s (findings=%+v)", tc.name, nr.TechnicalReadiness, tc.wantStatus, nr.Findings)
			}
			if tc.wantCode != "" {
				found := false
				for _, f := range append(op.ClusterFindings, nr.Findings...) {
					if f.ReasonCode == tc.wantCode {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("case %s: expected reason code %q in cluster/node findings (cluster=%+v node=%+v)", tc.name, tc.wantCode, op.ClusterFindings, nr.Findings)
				}
			}
		})
	}
}

func TestResourceCapacityAccountingInitContainersPeerAllocatedAndInvalidQuantities(t *testing.T) {
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	baseInput := func(nodes []Node, pods []PodObservation, complete bool) ReadinessAssessmentInput {
		return ReadinessAssessmentInput{
			ClusterID:                  "11111111-1111-4111-8111-111111111111",
			ClusterName:                "cap-test",
			Connected:                  true,
			RegistrationLifecycleState: "Active",
			InventoryObservedAt:        &now,
			InventoryFresh:             true,
			WorkloadInventoryObserved:  &now,
			WorkloadInventoryFresh:     true,
			PolicyCatalogObserved:      &now,
			PolicyCatalogFresh:         true,
			OperationsFilter:           []ReadinessOperation{OperationDrainAndVerify},
			Nodes:                      nodes,
			WorkloadInventory: &ClusterWorkloadInventory{
				ObservedAt:              now,
				State:                   "Observed",
				PodObservations:         pods,
				PodObservationsComplete: complete,
				StorageSystems: ClusterStorageSystems{
					RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
					Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
				},
			},
		}
	}

	// 1. Init-container request (3500m) exceeds peer free CPU (2000m) even though regular container is 500m.
	r1 := AssessMaintenanceReadiness(baseInput(
		[]Node{
			{Name: "w1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "2000m", "memory": "8Gi"}},
		},
		[]PodObservation{
			{
				Namespace: "app", Name: "migrator", NodeName: "w1",
				Containers: []PodContainerEvidence{
					{Name: "web", Kind: "container", Requests: map[string]string{"cpu": "500m", "memory": "512Mi"}},
					{Name: "init-heavy", Kind: "init", Requests: map[string]string{"cpu": "3500m", "memory": "512Mi"}},
				},
			},
		},
		true,
	), now)
	if r1.Operations[0].Nodes[0].TechnicalReadiness != ReadinessBlocked {
		t.Fatalf("expected w1 Blocked due to init-container CPU exceeding peer free capacity, got %s", r1.Operations[0].Nodes[0].TechnicalReadiness)
	}

	// 2. Peer already-allocated requests reduce free capacity: w2 has 4000m allocatable, 3000m already used -> only 1000m free; cannot absorb w1's 2000m.
	r2 := AssessMaintenanceReadiness(baseInput(
		[]Node{
			{Name: "w1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
		},
		[]PodObservation{
			{Namespace: "app", Name: "p1", NodeName: "w1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "2000m", "memory": "1Gi"}}}},
			{Namespace: "app", Name: "p2", NodeName: "w2", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "3000m", "memory": "1Gi"}}}},
		},
		true,
	), now)
	if r2.Operations[0].Nodes[0].TechnicalReadiness != ReadinessBlocked {
		t.Fatalf("expected w1 Blocked because peer w2 only has 1000m free, got %s", r2.Operations[0].Nodes[0].TechnicalReadiness)
	}

	// 3. Invalid resource quantity -> Unknown (InvalidResourceQuantityEvidence), never silently ignored.
	r3 := AssessMaintenanceReadiness(baseInput(
		[]Node{
			{Name: "w1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "not-a-cpu", "memory": "8Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
		},
		nil,
		true,
	), now)
	if r3.Operations[0].Nodes[0].TechnicalReadiness != ReadinessUnknown {
		t.Fatalf("expected w1 Unknown on malformed allocatable CPU, got %s", r3.Operations[0].Nodes[0].TechnicalReadiness)
	}

	// 4. Incomplete pod coverage -> Conditional (PodResourceCoverageIncomplete).
	r4 := AssessMaintenanceReadiness(baseInput(
		[]Node{
			{Name: "w1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
		},
		[]PodObservation{
			{Namespace: "app", Name: "p1", NodeName: "w1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "500m"}}}},
		},
		false,
	), now)
	if r4.Operations[0].Nodes[0].TechnicalReadiness != ReadinessConditional {
		t.Fatalf("expected w1 Conditional when pod observations incomplete, got %s", r4.Operations[0].Nodes[0].TechnicalReadiness)
	}
}

func TestPlanFleetMaintenanceCumulativeWaveCapacitySplitsIndividuallyEligibleNodes(t *testing.T) {
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	// 3 workers in 3 zones, each 4000m allocatable with 2000m used (2000m free each).
	// Draining 1 node (2000m) fits on remaining 2 peers (4000m free) => all 3 individually Eligible.
	// Draining 2 nodes concurrently (4000m) exceeds remaining 1 peer's free capacity (2000m) => MUST split into separate waves!
	input := ReadinessAssessmentInput{
		ClusterID:                  "11111111-1111-4111-8111-111111111111",
		ClusterName:                "tight-cap",
		Connected:                  true,
		RegistrationLifecycleState: "Active",
		InventoryObservedAt:        &now,
		InventoryFresh:             true,
		WorkloadInventoryObserved:  &now,
		WorkloadInventoryFresh:     true,
		PolicyCatalogObserved:      &now,
		PolicyCatalogFresh:         true,
		Nodes: []Node{
			{Name: "w1", UID: "u1", Ready: true, Zone: "zone-a", Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Zone: "zone-b", Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w3", UID: "u3", Ready: true, Zone: "zone-c", Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt:              now,
			State:                   "Observed",
			PodObservationsComplete: true,
			PodObservations: []PodObservation{
				{Namespace: "app", Name: "p1", NodeName: "w1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "2000m", "memory": "2Gi"}}}},
				{Namespace: "app", Name: "p2", NodeName: "w2", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "2000m", "memory": "2Gi"}}}},
				{Namespace: "app", Name: "p3", NodeName: "w3", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "2000m", "memory": "2Gi"}}}},
			},
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}

	plan, err := PlanFleetMaintenance("org-1", []ReadinessAssessmentInput{input}, MaintenancePlanRequest{
		Operation:               OperationDrainAndVerify,
		MaxConcurrentPerCluster: 2,
		CanaryCount:             1,
	}, now)
	if err != nil {
		t.Fatalf("PlanFleetMaintenance failed: %v", err)
	}
	if plan.PlannedNodes != 3 {
		t.Fatalf("expected all 3 individually eligible nodes planned, got %d", plan.PlannedNodes)
	}
	for _, w := range plan.Waves {
		if len(w.Targets) > 1 {
			t.Fatalf("expected cumulative capacity guard to limit wave %d to 1 target, got %d targets", w.WaveNumber, len(w.Targets))
		}
	}
}

func TestApplicationContractSignalAllSevenCanonicalStates(t *testing.T) {
	valid := []ApplicationContractSignal{
		{Adapter: "a", ContractStatus: "NotDetected"},
		{Adapter: "a", Detected: true, ContractStatus: "DetectedHealthUnverified"},
		{Adapter: "a", Detected: true, HealthObservable: true, HealthVerified: true, ContractStatus: "HealthVerified"},
		{Adapter: "a", Detected: true, ContractAvailable: true, ContractStatus: "ContractAvailable"},
		{Adapter: "a", Detected: true, HealthObservable: true, HealthVerified: true, ContractAvailable: true, ContractSatisfied: true, ContractStatus: "ContractSatisfied"},
		{Adapter: "a", Detected: true, ContractStatus: "Unsupported"},
		{Adapter: "a", ContractStatus: "Unknown"},
	}
	for _, s := range valid {
		if err := s.Validate(); err != nil {
			t.Fatalf("expected valid signal for %s, got err: %v", s.ContractStatus, err)
		}
	}
	invalid := []ApplicationContractSignal{
		{Adapter: "a", Detected: true, ContractStatus: "NotDetected"},
		{Adapter: "a", Detected: false, ContractStatus: "DetectedHealthUnverified"},
		{Adapter: "a", Detected: true, HealthVerified: true, ContractStatus: "DetectedHealthUnverified"},
		{Adapter: "a", Detected: true, HealthObservable: false, HealthVerified: true, ContractStatus: "HealthVerified"},
		{Adapter: "a", Detected: true, ContractAvailable: false, ContractStatus: "ContractAvailable"},
		{Adapter: "a", Detected: true, HealthObservable: true, HealthVerified: true, ContractAvailable: false, ContractSatisfied: true, ContractStatus: "ContractSatisfied"},
		{Adapter: "a", Detected: true, ContractSatisfied: true, ContractStatus: "Unsupported"},
		{Adapter: "a", Detected: true, HealthVerified: true, ContractStatus: "Unknown"},
		{Adapter: "a", ContractStatus: "BogusState"},
	}
	for i, s := range invalid {
		if err := s.Validate(); err == nil {
			t.Fatalf("invalid case %d (%s) unexpectedly passed Validate()", i, s.ContractStatus)
		}
	}
}

func TestFragmentedCapacityNativeSidecarsExtendedResourcesAndReservations(t *testing.T) {
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	// 1. Fragmented capacity: w1 has one 3000m pod; w2 and w3 each have 2000m free (aggregate 4000m > 3000m),
	//    but NO single peer can fit a 3000m pod => MUST be Blocked (FragmentedReplacementCapacity)!
	rFrag := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterName: "frag",
		Connected: true, RegistrationLifecycleState: "Active",
		InventoryObservedAt: &now, InventoryFresh: true,
		WorkloadInventoryObserved: &now, WorkloadInventoryFresh: true,
		PolicyCatalogObserved: &now, PolicyCatalogFresh: true,
		OperationsFilter: []ReadinessOperation{OperationDrainAndVerify},
		Nodes: []Node{
			{Name: "w1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w3", UID: "u3", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			PodObservations: []PodObservation{
				{Namespace: "app", Name: "big-pod", NodeName: "w1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "3000m", "memory": "1Gi"}}}},
				{Namespace: "app", Name: "p2", NodeName: "w2", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "2000m", "memory": "1Gi"}}}},
				{Namespace: "app", Name: "p3", NodeName: "w3", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "2000m", "memory": "1Gi"}}}},
			},
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}, now)
	if rFrag.Operations[0].Nodes[0].TechnicalReadiness != ReadinessBlocked {
		t.Fatalf("expected w1 Blocked due to fragmented peer capacity, got %s", rFrag.Operations[0].Nodes[0].TechnicalReadiness)
	}

	// 2. Native sidecar (restartable-init) + conventional init + extended GPU/hugepages/ephemeral-storage:
	//    sidecar 1500m + regular 1000m = 2500m > peer 2000m free => Blocked!
	cpu, mem, other, invalid := effectivePodResourceRequests(PodObservation{
		Namespace: "app", Name: "sidecar-pod", NodeName: "w1",
		Containers: []PodContainerEvidence{
			{Name: "envoy", Kind: "restartable-init", Requests: map[string]string{"cpu": "1500m", "memory": "512Mi", "ephemeral-storage": "2Gi"}},
			{Name: "init-db", Kind: "init", Requests: map[string]string{"cpu": "500m", "memory": "256Mi"}},
			{Name: "app", Kind: "container", Requests: map[string]string{"cpu": "1000m", "memory": "1Gi", "nvidia.com/gpu": "1", "hugepages-2Mi": "1Gi"}},
		},
	})
	if invalid || cpu != 2500 || mem != (1536<<20) || other["nvidia.com/gpu"] != 1 || other["ephemeral-storage"] != (2<<30) || other["hugepages-2Mi"] != (1<<30) {
		t.Fatalf("unexpected effectivePodResourceRequests: cpu=%d mem=%d other=%v invalid=%v", cpu, mem, other, invalid)
	}

	// 3. Existing maintenance reservation excludes w2 from replacement pool AND blocks w2 itself!
	rRes := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterName: "reserved",
		Connected: true, RegistrationLifecycleState: "Active",
		InventoryObservedAt: &now, InventoryFresh: true,
		WorkloadInventoryObserved: &now, WorkloadInventoryFresh: true,
		PolicyCatalogObserved: &now, PolicyCatalogFresh: true,
		ReservedNodes:    []string{"w2"},
		OperationsFilter: []ReadinessOperation{OperationDrainAndVerify},
		Nodes: []Node{
			{Name: "w1", UID: "u1", Ready: true},
			{Name: "w2", UID: "u2", Ready: true},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}, now)
	if rRes.Operations[0].Nodes[0].TechnicalReadiness != ReadinessBlocked || rRes.Operations[0].Nodes[1].TechnicalReadiness != ReadinessBlocked {
		t.Fatalf("expected both w1 (no unreserved spare) and w2 (reserved) Blocked, got w1=%s w2=%s", rRes.Operations[0].Nodes[0].TechnicalReadiness, rRes.Operations[0].Nodes[1].TechnicalReadiness)
	}
}

func TestCodexReviewR1R2R6MultiPodPackingDaemonSetPeerOverheadInvalidPeerAndGPUWave(t *testing.T) {
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	// R2: Three 6-CPU pods on w1, two peers w2/w3 each with 10 CPU free.
	// Aggregate demand (18) < aggregate free (20) and each pod (6) < 10, yet NO feasible assignment exists!
	rPack := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterName: "pack",
		Connected: true, RegistrationLifecycleState: "Active",
		InventoryObservedAt: &now, InventoryFresh: true,
		WorkloadInventoryObserved: &now, WorkloadInventoryFresh: true,
		PolicyCatalogObserved: &now, PolicyCatalogFresh: true,
		OperationsFilter: []ReadinessOperation{OperationDrainAndVerify},
		Nodes: []Node{
			{Name: "w1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "20", "memory": "32Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "10", "memory": "32Gi"}},
			{Name: "w3", UID: "u3", Ready: true, Allocatable: map[string]string{"cpu": "10", "memory": "32Gi"}},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			PodObservations: []PodObservation{
				{Namespace: "app", Name: "p1", NodeName: "w1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "6", "memory": "1Gi"}}}},
				{Namespace: "app", Name: "p2", NodeName: "w1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "6", "memory": "1Gi"}}}},
				{Namespace: "app", Name: "p3", NodeName: "w1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "6", "memory": "1Gi"}}}},
			},
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}, now)
	if rPack.Operations[0].Nodes[0].TechnicalReadiness != ReadinessBlocked {
		t.Fatalf("R2: expected w1 Blocked for 3x6-CPU pods onto 2x10-CPU peers, got %s", rPack.Operations[0].Nodes[0].TechnicalReadiness)
	}

	// R1 (DaemonSet peer occupancy + cross-node invalid peer propagation):
	// w2 has 4000m allocatable, 3000m occupied by a DaemonSet -> only 1000m free -> cannot host w1's 2000m pod!
	rDS := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterName: "ds-occ",
		Connected: true, RegistrationLifecycleState: "Active",
		InventoryObservedAt: &now, InventoryFresh: true,
		WorkloadInventoryObserved: &now, WorkloadInventoryFresh: true,
		PolicyCatalogObserved: &now, PolicyCatalogFresh: true,
		OperationsFilter: []ReadinessOperation{OperationDrainAndVerify},
		Nodes: []Node{
			{Name: "w1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			PodObservations: []PodObservation{
				{Namespace: "app", Name: "web", NodeName: "w1", OwnerKind: "ReplicaSet", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "2000m"}}}},
				{Namespace: "kube-system", Name: "agent-ds", NodeName: "w2", OwnerKind: "DaemonSet", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "3000m"}}}},
			},
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}, now)
	if rDS.Operations[0].Nodes[0].TechnicalReadiness != ReadinessBlocked {
		t.Fatalf("R1: expected w1 Blocked because peer w2 DaemonSet leaves only 1000m free, got %s", rDS.Operations[0].Nodes[0].TechnicalReadiness)
	}

	// R1 (Cross-node invalid peer quantity): invalid quantity on peer w2 makes w1 Unknown!
	rInvPeer := AssessMaintenanceReadiness(ReadinessAssessmentInput{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterName: "inv-peer",
		Connected: true, RegistrationLifecycleState: "Active",
		InventoryObservedAt: &now, InventoryFresh: true,
		WorkloadInventoryObserved: &now, WorkloadInventoryFresh: true,
		PolicyCatalogObserved: &now, PolicyCatalogFresh: true,
		OperationsFilter: []ReadinessOperation{OperationDrainAndVerify},
		Nodes: []Node{
			{Name: "w1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "w2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			PodObservations: []PodObservation{
				{Namespace: "app", Name: "web", NodeName: "w1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "500m"}}}},
				{Namespace: "app", Name: "bad-peer-pod", NodeName: "w2", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "corrupt"}}}},
			},
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}, now)
	if rInvPeer.Operations[0].Nodes[0].TechnicalReadiness != ReadinessUnknown {
		t.Fatalf("R1: expected w1 Unknown due to invalid resource quantity on peer w2, got %s", rInvPeer.Operations[0].Nodes[0].TechnicalReadiness)
	}

	// R6: Two individually eligible GPU workers (w1, w2 each using 1 GPU) + 1 spare GPU peer (w3 with 1 free GPU)
	// MUST be split into separate waves (max 1 GPU worker per wave)!
	gpuPlan, err := PlanFleetMaintenance("org-1", []ReadinessAssessmentInput{{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterName: "gpu-wave",
		Connected: true, RegistrationLifecycleState: "Active",
		InventoryObservedAt: &now, InventoryFresh: true,
		WorkloadInventoryObserved: &now, WorkloadInventoryFresh: true,
		PolicyCatalogObserved: &now, PolicyCatalogFresh: true,
		Nodes: []Node{
			{Name: "g1", UID: "u1", Ready: true, Zone: "z1", Capacity: map[string]string{"nvidia.com/gpu": "1"}, Allocatable: map[string]string{"cpu": "8", "memory": "32Gi", "nvidia.com/gpu": "1"}},
			{Name: "g2", UID: "u2", Ready: true, Zone: "z2", Capacity: map[string]string{"nvidia.com/gpu": "1"}, Allocatable: map[string]string{"cpu": "8", "memory": "32Gi", "nvidia.com/gpu": "1"}},
			{Name: "g3", UID: "u3", Ready: true, Zone: "z3", Capacity: map[string]string{"nvidia.com/gpu": "1"}, Allocatable: map[string]string{"cpu": "8", "memory": "32Gi", "nvidia.com/gpu": "1"}},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			PodObservations: []PodObservation{
				{Namespace: "ml", Name: "train-1", NodeName: "g1", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "1", "nvidia.com/gpu": "1"}}}},
				{Namespace: "ml", Name: "train-2", NodeName: "g2", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "1", "nvidia.com/gpu": "1"}}}},
			},
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}}, MaintenancePlanRequest{Operation: OperationDrainAndVerify, MaxConcurrentPerCluster: 2, CanaryCount: 0}, now)
	if err != nil {
		t.Fatalf("R6 gpuPlan failed: %v", err)
	}
	for _, w := range gpuPlan.Waves {
		if len(w.Targets) > 1 {
			// Check whether both g1 and g2 (GPU-consuming nodes) landed in the same wave
			gpuActive := 0
			for _, tgt := range w.Targets {
				if tgt.NodeName == "g1" || tgt.NodeName == "g2" {
					gpuActive++
				}
			}
			if gpuActive > 1 {
				t.Fatalf("R6: expected g1 and g2 split across waves due to shared 1-GPU spare pool, got wave %+v", w)
			}
		}
	}

	// R5+R6: 4 workers (w1 free spare, w2 actively reserved, w3 & w4 each using 1 GPU / 4 CPU).
	// Canary wave takes w1 (1 node); remaining worker wave considers w3 and w4 concurrently
	// with MaxConcurrentPerCluster=2. Because w2 is actively reserved, it MUST NOT contribute
	// its free CPU/GPU to peer capacity — so w3 and w4 (needing 2 GPUs / 8 CPU together)
	// exceed w1's remaining 1 GPU / 4 CPU and MUST be split into separate waves!
	resvPlan, err := PlanFleetMaintenance("org-1", []ReadinessAssessmentInput{{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterName: "resv-wave",
		Connected: true, RegistrationLifecycleState: "Active",
		InventoryObservedAt: &now, InventoryFresh: true,
		WorkloadInventoryObserved: &now, WorkloadInventoryFresh: true,
		PolicyCatalogObserved: &now, PolicyCatalogFresh: true,
		ReservedNodes: []string{"u2"},
		Nodes: []Node{
			{Name: "w1", UID: "u1", Ready: true, Zone: "z1", Capacity: map[string]string{"nvidia.com/gpu": "1"}, Allocatable: map[string]string{"cpu": "4", "memory": "16Gi", "nvidia.com/gpu": "1"}},
			{Name: "w2", UID: "u2", Ready: true, Zone: "z2", Capacity: map[string]string{"nvidia.com/gpu": "1"}, Allocatable: map[string]string{"cpu": "4", "memory": "16Gi", "nvidia.com/gpu": "1"}},
			{Name: "w3", UID: "u3", Ready: true, Zone: "z3", Capacity: map[string]string{"nvidia.com/gpu": "1"}, Allocatable: map[string]string{"cpu": "4", "memory": "16Gi", "nvidia.com/gpu": "1"}},
			{Name: "w4", UID: "u4", Ready: true, Zone: "z4", Capacity: map[string]string{"nvidia.com/gpu": "1"}, Allocatable: map[string]string{"cpu": "4", "memory": "16Gi", "nvidia.com/gpu": "1"}},
		},
		WorkloadInventory: &ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			PodObservations: []PodObservation{
				{Namespace: "ml", Name: "job-w3", NodeName: "w3", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "3", "nvidia.com/gpu": "1"}}}},
				{Namespace: "ml", Name: "job-w4", NodeName: "w4", Containers: []PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "3", "nvidia.com/gpu": "1"}}}},
			},
			StorageSystems: ClusterStorageSystems{
				RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}}, MaintenancePlanRequest{Operation: OperationDrainAndVerify, MaxConcurrentPerCluster: 2, CanaryCount: 1}, now)
	if err != nil {
		t.Fatalf("R5 resvPlan failed: %v", err)
	}
	if resvPlan.PlannedNodes != 3 || resvPlan.ExcludedCount != 1 {
		t.Fatalf("R5: expected planned=3 excluded=1, got planned=%d excluded=%d", resvPlan.PlannedNodes, resvPlan.ExcludedCount)
	}
	for _, w := range resvPlan.Waves {
		if len(w.Targets) > 1 {
			t.Fatalf("R5: reserved node w2 must not contribute free CPU/GPU to justify concurrent wave of 2 workers, got wave %+v", w)
		}
	}
}
