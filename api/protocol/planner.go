package protocol

import (
	"fmt"
	"slices"
	"sort"
	"time"
)

// MaintenancePlanRequest specifies parameters for an advisory, read-only
// dry-run maintenance wave recommendation.
type MaintenancePlanRequest struct {
	Operation               ReadinessOperation `json:"operation"`
	ClusterIDs              []string           `json:"clusterIds,omitempty"`
	MaxConcurrentPerCluster int                `json:"maxConcurrentPerCluster,omitempty"`
	MaxNodesPerWave         int                `json:"maxNodesPerWave,omitempty"`
	CanaryCount             int                `json:"canaryCount,omitempty"`
	FailureDomainLabel      string             `json:"failureDomainLabel,omitempty"`
	EstimatedNodeMinutesMin int                `json:"estimatedNodeMinutesMin,omitempty"`
	EstimatedNodeMinutesMax int                `json:"estimatedNodeMinutesMax,omitempty"`
}

// Validate normalizes and bounds dry-run planning parameters.
func (r *MaintenancePlanRequest) Validate() error {
	if r.Operation == "" {
		r.Operation = OperationDrainAndVerify
	}
	if !slices.Contains(SupportedReadinessOperations, r.Operation) {
		return fmt.Errorf("unsupported planning operation %q", r.Operation)
	}
	if r.MaxConcurrentPerCluster == 0 {
		r.MaxConcurrentPerCluster = 1
	}
	if r.MaxConcurrentPerCluster < 1 || r.MaxConcurrentPerCluster > 10 {
		return fmt.Errorf("maxConcurrentPerCluster must be between 1 and 10")
	}
	if r.MaxNodesPerWave == 0 {
		r.MaxNodesPerWave = 5
	}
	if r.MaxNodesPerWave < 1 || r.MaxNodesPerWave > 50 {
		return fmt.Errorf("maxNodesPerWave must be between 1 and 50")
	}
	if r.CanaryCount == 0 {
		r.CanaryCount = 1
	}
	if r.CanaryCount < 0 || r.CanaryCount > 3 {
		return fmt.Errorf("canaryCount must be between 0 and 3")
	}
	if r.FailureDomainLabel == "" {
		r.FailureDomainLabel = "topology.kubernetes.io/zone"
	}
	if r.EstimatedNodeMinutesMin < 0 || r.EstimatedNodeMinutesMax < 0 || (r.EstimatedNodeMinutesMax > 0 && r.EstimatedNodeMinutesMin > r.EstimatedNodeMinutesMax) {
		return fmt.Errorf("invalid estimated duration range")
	}
	return nil
}

// PlannedNodeTarget represents one advisory node target inside a wave.
type PlannedNodeTarget struct {
	ClusterID              string          `json:"clusterId"`
	ClusterName            string          `json:"clusterName,omitempty"`
	NodeName               string          `json:"nodeName"`
	NodeUID                string          `json:"nodeUid"`
	ControlPlane           bool            `json:"controlPlane"`
	FailureDomain          string          `json:"failureDomain"`
	TechnicalReadiness     ReadinessStatus `json:"technicalReadiness"`
	ExecutionAuthorization string          `json:"executionAuthorization"`
	ReassessmentRequired   bool            `json:"reassessmentRequired"`
}

// PlannedWave groups advisory targets with explicit concurrency and safety constraints.
type PlannedWave struct {
	WaveNumber              int                 `json:"waveNumber"`
	Kind                    string              `json:"kind"` // control-plane | canary | worker
	MaxConcurrentPerCluster int                 `json:"maxConcurrentPerCluster"`
	FailureDomains          []string            `json:"failureDomains"`
	EstimatedMinMinutes     int                 `json:"estimatedMinMinutes"`
	EstimatedMaxMinutes     int                 `json:"estimatedMaxMinutes"`
	DurationEstimateSource  string              `json:"durationEstimateSource"` // CallerSuppliedEstimate | DefaultHeuristicUncertain
	Constraints             []string            `json:"constraints"`
	Targets                 []PlannedNodeTarget `json:"targets"`
}

// ExcludedNodePlan explains why a node was deferred or excluded from waves.
type ExcludedNodePlan struct {
	ClusterID   string          `json:"clusterId"`
	ClusterName string          `json:"clusterName,omitempty"`
	NodeName    string          `json:"nodeName"`
	NodeUID     string          `json:"nodeUid"`
	Disposition string          `json:"disposition"` // Deferred | Excluded
	Status      ReadinessStatus `json:"status"`
	ReasonCodes []string        `json:"reasonCodes"`
	Remediation []string        `json:"remediation"`
}

// AdvisoryMaintenancePlan is a deterministic, dry-run recommendation. It never
// grants execution permission, never mutates clusters, and never overrides the
// local Operator's live safety veto.
type AdvisoryMaintenancePlan struct {
	SchemaVersion                       int                `json:"schemaVersion"`
	OrganizationID                      string             `json:"organizationId"`
	GeneratedAt                         time.Time          `json:"generatedAt"`
	Operation                           ReadinessOperation `json:"operation"`
	AdvisoryOnly                        bool               `json:"advisoryOnly"`
	AuthorizationGranted                bool               `json:"authorizationGranted"`
	LocalOperatorVetoRetained           bool               `json:"localOperatorVetoRetained"`
	ReassessmentRequiredBeforeExecution bool               `json:"reassessmentRequiredBeforeExecution"`
	Notice                              string             `json:"notice"`
	TotalCandidateNodes                 int                `json:"totalCandidateNodes"`
	PlannedNodes                        int                `json:"plannedNodes"`
	DeferredCount                       int                `json:"deferredCount"`
	ExcludedCount                       int                `json:"excludedCount"`
	Waves                               []PlannedWave      `json:"waves"`
	DeferredNodes                       []ExcludedNodePlan `json:"deferredNodes"`
	ExcludedNodes                       []ExcludedNodePlan `json:"excludedNodes"`
	RecoveryPrerequisites               []string           `json:"recoveryPrerequisites"`
}

// PlanFleetMaintenance deterministically builds canary, control-plane (for
// server-first K3s upgrades), and failure-domain-aware worker maintenance waves
// while enforcing cumulative disruption bounds and explicit exclusions.
func PlanFleetMaintenance(orgID string, inputs []ReadinessAssessmentInput, req MaintenancePlanRequest, now time.Time) (AdvisoryMaintenancePlan, error) {
	if err := req.Validate(); err != nil {
		return AdvisoryMaintenancePlan{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	clusterFilter := map[string]bool{}
	for _, cid := range req.ClusterIDs {
		clusterFilter[cid] = true
	}

	plan := AdvisoryMaintenancePlan{
		SchemaVersion:                       1,
		OrganizationID:                      orgID,
		GeneratedAt:                         now,
		Operation:                           req.Operation,
		AdvisoryOnly:                        true,
		AuthorizationGranted:                false,
		LocalOperatorVetoRetained:           true,
		ReassessmentRequiredBeforeExecution: true,
		Notice:                              "Advisory dry-run plan only: wave membership does not authorize simultaneous execution. Each operation requires explicit approval, fresh reassessment, and local Operator safety validation.",
		Waves:                               []PlannedWave{},
		DeferredNodes:                       []ExcludedNodePlan{},
		ExcludedNodes:                       []ExcludedNodePlan{},
		RecoveryPrerequisites: []string{
			"Verify fresh cluster inventory and Agent identity validity before each wave.",
			"Confirm datastore/etcd snapshot exists before any control-plane or Kubernetes upgrade wave.",
			"Confirm workload and PDB health recover between waves before advancing.",
		},
	}

	sortedInputs := make([]ReadinessAssessmentInput, 0, len(inputs))
	for _, in := range inputs {
		if len(clusterFilter) > 0 && !clusterFilter[in.ClusterID] {
			continue
		}
		sortedInputs = append(sortedInputs, in)
	}
	sort.Slice(sortedInputs, func(i, j int) bool {
		if sortedInputs[i].ClusterName != sortedInputs[j].ClusterName {
			return sortedInputs[i].ClusterName < sortedInputs[j].ClusterName
		}
		return sortedInputs[i].ClusterID < sortedInputs[j].ClusterID
	})

	var cpTargets []PlannedNodeTarget
	var workerTargets []PlannedNodeTarget
	readyWorkersByCluster := map[string]int{}
	type nodeCapacity struct {
		reqCPU    int64
		reqMem    int64
		reqOther  map[string]int64
		freeCPU   int64
		freeMem   int64
		freeOther map[string]int64
		hasAlloc  bool
	}
	clusterNodeCap := map[string]map[string]nodeCapacity{}
	clusterTotalFreeCPU := map[string]int64{}
	clusterTotalFreeMem := map[string]int64{}
	clusterTotalFreeOther := map[string]map[string]int64{}
	clusterAllocKnown := map[string]bool{}

	for _, in := range sortedInputs {
		in.OperationsFilter = []ReadinessOperation{req.Operation}
		report := AssessMaintenanceReadiness(in, now)
		opRes := report.Operations[0]

		podsByNode := map[string][]PodObservation{}
		if in.WorkloadInventory != nil {
			for _, p := range in.WorkloadInventory.PodObservations {
				podsByNode[p.NodeName] = append(podsByNode[p.NodeName], p)
			}
		}

		reservedSet := map[string]bool{}
		for _, rn := range in.ReservedNodes {
			if rn != "" {
				reservedSet[rn] = true
			}
		}
		isReserved := func(n Node) bool {
			return reservedSet[n.Name] || (n.UID != "" && reservedSet[n.UID])
		}

		nodeByName := map[string]Node{}
		clusterNodeCap[in.ClusterID] = map[string]nodeCapacity{}
		clusterTotalFreeOther[in.ClusterID] = map[string]int64{}
		for _, n := range in.Nodes {
			nodeByName[n.Name] = n
			if !n.ControlPlane && n.Ready && !n.Unschedulable && !isReserved(n) {
				readyWorkersByCluster[in.ClusterID]++
				var drainCPU, drainMem, occCPU, occMem int64
				var drainOther, occOther map[string]int64
				for _, p := range podsByNode[n.Name] {
					c, m, o, _ := effectivePodResourceRequests(p)
					occCPU += c
					occMem += m
					if len(o) > 0 {
						if occOther == nil {
							occOther = map[string]int64{}
						}
						for k, v := range o {
							occOther[k] += v
						}
					}
					if p.OwnerKind != "DaemonSet" {
						drainCPU += c
						drainMem += m
						if len(o) > 0 {
							if drainOther == nil {
								drainOther = map[string]int64{}
							}
							for k, v := range o {
								drainOther[k] += v
							}
						}
					}
				}
				allocCPU, allocMem, allocOther, invalidAlloc := parseNodeAllocatableAll(n)
				hasAlloc := !invalidAlloc && (allocCPU > 0 || allocMem > 0 || len(allocOther) > 0)
				freeCPU := max(int64(0), allocCPU-occCPU)
				freeMem := max(int64(0), allocMem-occMem)
				var freeOther map[string]int64
				if len(allocOther) > 0 {
					freeOther = map[string]int64{}
					for k, a := range allocOther {
						f := max(int64(0), a-occOther[k])
						freeOther[k] = f
						if hasAlloc {
							clusterTotalFreeOther[in.ClusterID][k] += f
						}
					}
				}
				clusterNodeCap[in.ClusterID][n.Name] = nodeCapacity{
					reqCPU:    drainCPU,
					reqMem:    drainMem,
					reqOther:  drainOther,
					freeCPU:   freeCPU,
					freeMem:   freeMem,
					freeOther: freeOther,
					hasAlloc:  hasAlloc,
				}
				if hasAlloc {
					clusterAllocKnown[in.ClusterID] = true
					clusterTotalFreeCPU[in.ClusterID] += freeCPU
					clusterTotalFreeMem[in.ClusterID] += freeMem
				}
			}
		}

		for _, nr := range opRes.Nodes {
			plan.TotalCandidateNodes++
			rawNode := nodeByName[nr.NodeName]
			fd := rawNode.Zone
			if fd == "" && rawNode.Labels != nil {
				fd = rawNode.Labels[req.FailureDomainLabel]
			}
			if fd == "" {
				fd = "unknown-zone"
			}

			// Collect reason codes and remediations
			reasons := []string{}
			remediations := []string{}
			seenR, seenRem := map[string]bool{}, map[string]bool{}
			for _, f := range append(append([]ReadinessFinding{}, opRes.ClusterFindings...), nr.Findings...) {
				if f.ReasonCode != "" && !seenR[f.ReasonCode] {
					seenR[f.ReasonCode] = true
					reasons = append(reasons, f.ReasonCode)
				}
				if f.Remediation != "" && !seenRem[f.Remediation] {
					seenRem[f.Remediation] = true
					remediations = append(remediations, f.Remediation)
				}
			}

			// Only technically eligible nodes may enter advisory waves.
			// Conditional nodes are Deferred; Blocked/Unknown/Unsupported are Excluded.
			if nr.TechnicalReadiness == ReadinessEligible {
				target := PlannedNodeTarget{
					ClusterID:              in.ClusterID,
					ClusterName:            in.ClusterName,
					NodeName:               nr.NodeName,
					NodeUID:                nr.NodeUID,
					ControlPlane:           nr.ControlPlane,
					FailureDomain:          fd,
					TechnicalReadiness:     nr.TechnicalReadiness,
					ExecutionAuthorization: opRes.ExecutionAuthorization,
					ReassessmentRequired:   true,
				}
				if nr.ControlPlane {
					cpTargets = append(cpTargets, target)
				} else {
					workerTargets = append(workerTargets, target)
				}
			} else if nr.TechnicalReadiness == ReadinessConditional {
				plan.DeferredNodes = append(plan.DeferredNodes, ExcludedNodePlan{
					ClusterID:   in.ClusterID,
					ClusterName: in.ClusterName,
					NodeName:    nr.NodeName,
					NodeUID:     nr.NodeUID,
					Disposition: "Deferred",
					Status:      nr.TechnicalReadiness,
					ReasonCodes: reasons,
					Remediation: remediations,
				})
			} else {
				plan.ExcludedNodes = append(plan.ExcludedNodes, ExcludedNodePlan{
					ClusterID:   in.ClusterID,
					ClusterName: in.ClusterName,
					NodeName:    nr.NodeName,
					NodeUID:     nr.NodeUID,
					Disposition: "Excluded",
					Status:      nr.TechnicalReadiness,
					ReasonCodes: reasons,
					Remediation: remediations,
				})
			}
		}
	}

	minPerNode, maxPerNode, durSource := 5, 15, "DefaultHeuristicUncertain"
	if req.EstimatedNodeMinutesMin > 0 && req.EstimatedNodeMinutesMax > 0 {
		minPerNode, maxPerNode, durSource = req.EstimatedNodeMinutesMin, req.EstimatedNodeMinutesMax, "CallerSuppliedEstimate"
	}

	waveNum := 0
	// 1. Server-first control-plane wave for UpgradeK3s (strict concurrency=1)
	if len(cpTargets) > 0 {
		waveNum++
		plan.Waves = append(plan.Waves, PlannedWave{
			WaveNumber:              waveNum,
			Kind:                    "control-plane",
			MaxConcurrentPerCluster: 1,
			FailureDomains:          uniqueFailureDomains(cpTargets),
			EstimatedMinMinutes:     len(cpTargets) * minPerNode,
			EstimatedMaxMinutes:     len(cpTargets) * maxPerNode,
			DurationEstimateSource:  durSource,
			Constraints: []string{
				"Server-first ordering: complete and verify control-plane API/quorum health before any worker wave.",
				"Strict single-server concurrency (max 1 control-plane node at a time).",
			},
			Targets: cpTargets,
		})
	}

	// 2. Canary wave (first N eligible workers, maxConcurrentPerCluster=1)
	if len(workerTargets) > 0 && req.CanaryCount > 0 {
		n := min(req.CanaryCount, len(workerTargets))
		canary := workerTargets[:n]
		workerTargets = workerTargets[n:]
		waveNum++
		plan.Waves = append(plan.Waves, PlannedWave{
			WaveNumber:              waveNum,
			Kind:                    "canary",
			MaxConcurrentPerCluster: 1,
			FailureDomains:          uniqueFailureDomains(canary),
			EstimatedMinMinutes:     len(canary) * minPerNode,
			EstimatedMaxMinutes:     len(canary) * maxPerNode,
			DurationEstimateSource:  durSource,
			Constraints: []string{
				"Canary wave: verify node readiness, workload recovery, and zero PDB/audit regressions before advancing.",
				"Cumulative disruption guard: at least one ready spare worker must remain schedulable per cluster.",
			},
			Targets: canary,
		})
	}

	// 3. Remaining worker waves respecting cumulative disruption per cluster & failure-domain spread
	remaining := append([]PlannedNodeTarget(nil), workerTargets...)
	for len(remaining) > 0 {
		waveTargets := []PlannedNodeTarget{}
		nextRemaining := []PlannedNodeTarget{}
		clusterWaveCount := map[string]int{}
		clusterZoneUsed := map[string]map[string]bool{}
		clusterWaveDrainCPU := map[string]int64{}
		clusterWaveDrainMem := map[string]int64{}
		clusterWaveLostFreeCPU := map[string]int64{}
		clusterWaveLostFreeMem := map[string]int64{}
		clusterWaveDrainOther := map[string]map[string]int64{}
		clusterWaveLostFreeOther := map[string]map[string]int64{}

		for _, t := range remaining {
			// Cumulative disruption cap: never exceed MaxConcurrentPerCluster OR leave <1 spare worker
			maxClusterSafe := req.MaxConcurrentPerCluster
			if spareBound := readyWorkersByCluster[t.ClusterID] - 1; spareBound < maxClusterSafe {
				maxClusterSafe = max(1, spareBound)
			}
			if len(waveTargets) >= req.MaxNodesPerWave || clusterWaveCount[t.ClusterID] >= maxClusterSafe {
				nextRemaining = append(nextRemaining, t)
				continue
			}
			// Prefer spreading across distinct failure domains within the same cluster wave
			if clusterZoneUsed[t.ClusterID] == nil {
				clusterZoneUsed[t.ClusterID] = map[string]bool{}
			}
			if clusterWaveCount[t.ClusterID] > 0 && clusterZoneUsed[t.ClusterID][t.FailureDomain] && t.FailureDomain != "unknown-zone" {
				nextRemaining = append(nextRemaining, t)
				continue
			}
			// Cumulative capacity guard: multiple individually eligible nodes must not
			// collectively exceed the remaining peer free CPU, memory, or extended/GPU/storage
			// resources in the same wave.
			nc := clusterNodeCap[t.ClusterID][t.NodeName]
			if clusterWaveCount[t.ClusterID] > 0 && clusterAllocKnown[t.ClusterID] {
				combinedDrainCPU := clusterWaveDrainCPU[t.ClusterID] + nc.reqCPU
				combinedDrainMem := clusterWaveDrainMem[t.ClusterID] + nc.reqMem
				remFreeCPU := clusterTotalFreeCPU[t.ClusterID] - clusterWaveLostFreeCPU[t.ClusterID] - nc.freeCPU
				remFreeMem := clusterTotalFreeMem[t.ClusterID] - clusterWaveLostFreeMem[t.ClusterID] - nc.freeMem
				if combinedDrainCPU > remFreeCPU || combinedDrainMem > remFreeMem {
					nextRemaining = append(nextRemaining, t)
					continue
				}
				otherKeys := map[string]bool{}
				for k := range clusterWaveDrainOther[t.ClusterID] {
					otherKeys[k] = true
				}
				for k := range nc.reqOther {
					otherKeys[k] = true
				}
				otherExceeded := false
				for k := range otherKeys {
					combinedOther := clusterWaveDrainOther[t.ClusterID][k] + nc.reqOther[k]
					remFreeOther := clusterTotalFreeOther[t.ClusterID][k] - clusterWaveLostFreeOther[t.ClusterID][k] - nc.freeOther[k]
					if combinedOther > remFreeOther {
						otherExceeded = true
						break
					}
				}
				if otherExceeded {
					nextRemaining = append(nextRemaining, t)
					continue
				}
			}
			waveTargets = append(waveTargets, t)
			clusterWaveCount[t.ClusterID]++
			clusterZoneUsed[t.ClusterID][t.FailureDomain] = true
			clusterWaveDrainCPU[t.ClusterID] += nc.reqCPU
			clusterWaveDrainMem[t.ClusterID] += nc.reqMem
			clusterWaveLostFreeCPU[t.ClusterID] += nc.freeCPU
			clusterWaveLostFreeMem[t.ClusterID] += nc.freeMem
			if len(nc.reqOther) > 0 {
				if clusterWaveDrainOther[t.ClusterID] == nil {
					clusterWaveDrainOther[t.ClusterID] = map[string]int64{}
				}
				for k, v := range nc.reqOther {
					clusterWaveDrainOther[t.ClusterID][k] += v
				}
			}
			if len(nc.freeOther) > 0 {
				if clusterWaveLostFreeOther[t.ClusterID] == nil {
					clusterWaveLostFreeOther[t.ClusterID] = map[string]int64{}
				}
				for k, v := range nc.freeOther {
					clusterWaveLostFreeOther[t.ClusterID][k] += v
				}
			}
		}

		// Guarantee forward progress if all remaining nodes share one zone
		if len(waveTargets) == 0 && len(nextRemaining) > 0 {
			waveTargets = append(waveTargets, nextRemaining[0])
			nextRemaining = nextRemaining[1:]
		}

		waveNum++
		plan.Waves = append(plan.Waves, PlannedWave{
			WaveNumber:              waveNum,
			Kind:                    "worker",
			MaxConcurrentPerCluster: req.MaxConcurrentPerCluster,
			FailureDomains:          uniqueFailureDomains(waveTargets),
			EstimatedMinMinutes:     len(waveTargets) * minPerNode,
			EstimatedMaxMinutes:     len(waveTargets) * maxPerNode,
			DurationEstimateSource:  durSource,
			Constraints: []string{
				"Reassess cluster readiness and PDB budgets before executing each node in this wave.",
				"Cumulative disruption guard preserves spare worker capacity and spreads across failure domains.",
			},
			Targets: waveTargets,
		})
		remaining = nextRemaining
	}

	for _, w := range plan.Waves {
		plan.PlannedNodes += len(w.Targets)
	}
	plan.DeferredCount = len(plan.DeferredNodes)
	plan.ExcludedCount = len(plan.ExcludedNodes)
	return plan, nil
}

func uniqueFailureDomains(targets []PlannedNodeTarget) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range targets {
		if !seen[t.FailureDomain] {
			seen[t.FailureDomain] = true
			out = append(out, t.FailureDomain)
		}
	}
	sort.Strings(out)
	return out
}
