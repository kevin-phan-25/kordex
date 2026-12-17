package protocol

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// ReadinessStatus classifies maintenance readiness without ever promoting
// unknown or unqualified states into Eligible.
type ReadinessStatus string

const (
	ReadinessEligible    ReadinessStatus = "Eligible"
	ReadinessConditional ReadinessStatus = "Conditional"
	ReadinessBlocked     ReadinessStatus = "Blocked"
	ReadinessUnknown     ReadinessStatus = "Unknown"
	ReadinessUnsupported ReadinessStatus = "Unsupported"
)

// ReadinessOperation identifies the operation-specific readiness track.
type ReadinessOperation string

const (
	OperationDrainAndVerify  ReadinessOperation = "DrainAndVerify"
	OperationNodeReboot      ReadinessOperation = "NodeReboot"
	OperationUpgradePackages ReadinessOperation = "UpgradePackages"
	OperationUpgradeKernel   ReadinessOperation = "UpgradeKernel"
	OperationUpgradeK3s      ReadinessOperation = "UpgradeK3s"
)

// SupportedReadinessOperations lists all evaluated operations in deterministic order.
var SupportedReadinessOperations = []ReadinessOperation{
	OperationDrainAndVerify,
	OperationNodeReboot,
	OperationUpgradePackages,
	OperationUpgradeKernel,
	OperationUpgradeK3s,
}

// ParseReadinessOperation validates an optional operation filter.
func ParseReadinessOperation(raw string) (ReadinessOperation, bool) {
	op := ReadinessOperation(strings.TrimSpace(raw))
	return op, slices.Contains(SupportedReadinessOperations, op)
}

// ReadinessFinding describes one deterministic blocker, condition, or
// unsupported/unknown signal with actionable remediation metadata.
type ReadinessFinding struct {
	ReasonCode                string     `json:"reasonCode"`
	Category                  string     `json:"category"` // connectivity | credential | inventory | policy | node | workload | pdb | storage | application | capacity | hardware | quorum | capability
	Severity                  string     `json:"severity"` // Critical | Warning | Info
	Impact                    string     `json:"impact"`   // Blocked | Conditional | Unknown | Unsupported
	Explanation               string     `json:"explanation"`
	AffectedResources         []string   `json:"affectedResources"`
	EvidenceSource            string     `json:"evidenceSource"`
	EvidenceFreshness         string     `json:"evidenceFreshness"` // Fresh | Stale | Unknown
	ObservedAt                *time.Time `json:"observedAt,omitempty"`
	Remediation               string     `json:"remediation"`
	HumanInterventionRequired bool       `json:"humanInterventionRequired"`
	AutoReassessable          bool       `json:"autoReassessable"`
}

// ApplicationContractSignal summarizes read-only application-aware maintenance
// detection without mutating application topology or storage.
type ApplicationContractSignal struct {
	Adapter                   string     `json:"adapter"` // local-pv | rook-ceph | longhorn | mongodb | postgresql | statefulset | host-network | kubevirt | gpu-hardware
	State                     string     `json:"state"`   // Observed | NotDetected | Unknown
	Health                    string     `json:"health"`  // Healthy | Degraded | Unknown | NotApplicable
	EvidenceFreshness         string     `json:"evidenceFreshness"`
	ObservedAt                *time.Time `json:"observedAt,omitempty"`
	AffectedResources         []string   `json:"affectedResources"`
	Summary                   string     `json:"summary"`
	HumanInterventionRequired bool       `json:"humanInterventionRequired"`
}

// NodeOperationReadiness evaluates one node for one specific operation.
type NodeOperationReadiness struct {
	NodeName       string             `json:"nodeName"`
	NodeUID        string             `json:"nodeUid"`
	ControlPlane   bool               `json:"controlPlane"`
	Ready          bool               `json:"ready"`
	Unschedulable  bool               `json:"unschedulable"`
	Status         ReadinessStatus    `json:"status"`
	BlockerCount   int                `json:"blockerCount"`
	ConditionCount int                `json:"conditionCount"`
	Findings       []ReadinessFinding `json:"findings"`
}

// OperationReadiness summarizes cluster- and node-level readiness for a single operation.
type OperationReadiness struct {
	Operation        ReadinessOperation       `json:"operation"`
	Status           ReadinessStatus          `json:"status"`
	ExecutionSupport string                   `json:"executionSupport"` // Supported | PolicyRequired | Unqualified
	EligibleNodes    int                      `json:"eligibleNodes"`
	ConditionalNodes int                      `json:"conditionalNodes"`
	BlockedNodes     int                      `json:"blockedNodes"`
	UnknownNodes     int                      `json:"unknownNodes"`
	UnsupportedNodes int                      `json:"unsupportedNodes"`
	ClusterFindings  []ReadinessFinding       `json:"clusterFindings"`
	Nodes            []NodeOperationReadiness `json:"nodes"`
}

// MaintenanceReadinessReport is the read-only, advisory operation-specific
// readiness report for a cluster. It works even when maintenance execution is
// disabled and never substitutes for the local Operator's live safety veto.
type MaintenanceReadinessReport struct {
	SchemaVersion           int                         `json:"schemaVersion"`
	ClusterID               string                      `json:"clusterId"`
	ClusterName             string                      `json:"clusterName,omitempty"`
	EvaluatedAt             time.Time                   `json:"evaluatedAt"`
	AdvisoryOnly            bool                        `json:"advisoryOnly"`
	MaintenanceModeRequired bool                        `json:"maintenanceModeRequired"`
	Notice                  string                      `json:"notice"`
	OverallStatus           ReadinessStatus             `json:"overallStatus"`
	ApplicationSignals      []ApplicationContractSignal `json:"applicationSignals"`
	Operations              []OperationReadiness        `json:"operations"`
}

// ReadinessAssessmentInput gathers existing persisted cluster, node, workload,
// and policy signals without requiring any parallel inventory store.
type ReadinessAssessmentInput struct {
	ClusterID                  string
	ClusterName                string
	Connected                  bool
	RegistrationLifecycleState string
	AgentIdentityStatus        string
	AgentIdentityExpiresAt     *time.Time
	LastHeartbeatAt            *time.Time
	InventoryObservedAt        *time.Time
	InventoryFresh             bool
	Nodes                      []Node
	WorkloadInventory          *ClusterWorkloadInventory
	WorkloadInventoryObserved  *time.Time
	WorkloadInventoryFresh     bool
	PolicyCatalog              *MaintenancePolicyCatalog
	PolicyCatalogObserved      *time.Time
	PolicyCatalogFresh         bool
	OperationsFilter           []ReadinessOperation
}

// AssessMaintenanceReadiness deterministically evaluates operation-specific
// maintenance readiness and application-aware signals from existing inventory.
func AssessMaintenanceReadiness(in ReadinessAssessmentInput, now time.Time) MaintenanceReadinessReport {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	ops := in.OperationsFilter
	if len(ops) == 0 {
		ops = SupportedReadinessOperations
	}

	appSignals := detectApplicationSignals(in, now)
	report := MaintenanceReadinessReport{
		SchemaVersion:           1,
		ClusterID:               in.ClusterID,
		ClusterName:             in.ClusterName,
		EvaluatedAt:             now,
		AdvisoryOnly:            true,
		MaintenanceModeRequired: false,
		Notice:                  "Read-only readiness assessment is advisory visibility; the local Kordex Operator retains final execution veto against live Kubernetes API state.",
		OverallStatus:           ReadinessUnknown,
		ApplicationSignals:      appSignals,
		Operations:              make([]OperationReadiness, 0, len(ops)),
	}

	for _, op := range ops {
		report.Operations = append(report.Operations, assessOperation(in, op, appSignals, now))
	}
	report.OverallStatus = aggregateOperationStatuses(report.Operations)
	return report
}

func assessOperation(in ReadinessAssessmentInput, op ReadinessOperation, appSignals []ApplicationContractSignal, now time.Time) OperationReadiness {
	res := OperationReadiness{
		Operation:        op,
		ExecutionSupport: operationExecutionSupport(op, in.PolicyCatalog, in.PolicyCatalogFresh),
		ClusterFindings:  []ReadinessFinding{},
		Nodes:            make([]NodeOperationReadiness, 0, len(in.Nodes)),
	}

	// 1. Credential & registration lifecycle checks
	switch in.RegistrationLifecycleState {
	case "Retired", "Abandoned", "Revoked":
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "ClusterRegistrationNotActive",
			Category:                  "credential",
			Severity:                  "Critical",
			Impact:                    string(ReadinessBlocked),
			Explanation:               fmt.Sprintf("Cluster registration lifecycle state is %s; maintenance cannot be authorized.", in.RegistrationLifecycleState),
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "cluster.registration",
			EvidenceFreshness:         "Fresh",
			ObservedAt:                &now,
			Remediation:               "Use the supported two-person registration recovery workflow or register a replacement cluster.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	}
	if in.AgentIdentityStatus == "Expired" || in.AgentIdentityStatus == "Revoked" || in.AgentIdentityStatus == "NotEnrolled" {
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "AgentIdentity" + in.AgentIdentityStatus,
			Category:                  "credential",
			Severity:                  "Critical",
			Impact:                    string(ReadinessBlocked),
			Explanation:               fmt.Sprintf("Agent management identity status is %s; signed control-plane communication cannot authenticate.", in.AgentIdentityStatus),
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "cluster.agent_identity",
			EvidenceFreshness:         "Fresh",
			ObservedAt:                in.AgentIdentityExpiresAt,
			Remediation:               "Restore Hub/relay connectivity and complete the authorized registration recovery workflow; do not reuse expired credentials.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	} else if in.AgentIdentityExpiresAt != nil && in.AgentIdentityExpiresAt.Sub(now) > 0 && in.AgentIdentityExpiresAt.Sub(now) < 2*time.Hour {
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "AgentIdentityRenewalSoon",
			Category:                  "credential",
			Severity:                  "Warning",
			Impact:                    string(ReadinessConditional),
			Explanation:               "Agent management identity expires within 2 hours; verify proactive identity rotation before starting maintenance.",
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "cluster.agent_identity",
			EvidenceFreshness:         "Fresh",
			ObservedAt:                in.AgentIdentityExpiresAt,
			Remediation:               "Verify proactive Agent identity renewal completes before initiating a campaign.",
			HumanInterventionRequired: false,
			AutoReassessable:          true,
		})
	}

	// 2. Agent connectivity & inventory freshness
	if !in.Connected {
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "AgentDisconnected",
			Category:                  "connectivity",
			Severity:                  "Critical",
			Impact:                    string(ReadinessUnknown),
			Explanation:               "No fresh Agent heartbeat has been received; live cluster readiness cannot be assumed.",
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "cluster.heartbeat",
			EvidenceFreshness:         freshnessLabel(false, in.LastHeartbeatAt != nil),
			ObservedAt:                in.LastHeartbeatAt,
			Remediation:               "Verify Agent pod readiness, relay connectivity, and network egress before reassessing.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	}
	if !in.InventoryFresh || len(in.Nodes) == 0 {
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "NodeInventoryStaleOrMissing",
			Category:                  "inventory",
			Severity:                  "Critical",
			Impact:                    string(ReadinessUnknown),
			Explanation:               "Node inventory is stale or absent; eligibility cannot be established from outdated observations.",
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "node.inventory",
			EvidenceFreshness:         freshnessLabel(in.InventoryFresh, in.InventoryObservedAt != nil),
			ObservedAt:                in.InventoryObservedAt,
			Remediation:               "Wait for a fresh signed Agent inventory report or inspect Agent health.",
			HumanInterventionRequired: false,
			AutoReassessable:          true,
		})
	}
	if in.WorkloadInventory == nil || !in.WorkloadInventoryFresh || in.WorkloadInventory.State != "Observed" {
		stateDesc := "missing"
		if in.WorkloadInventory != nil && in.WorkloadInventory.State != "" {
			stateDesc = in.WorkloadInventory.State
		}
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "WorkloadInventoryIncomplete",
			Category:                  "inventory",
			Severity:                  "Warning",
			Impact:                    string(ReadinessUnknown),
			Explanation:               fmt.Sprintf("Workload safety inventory is %s or stale; unknown workload dependencies cannot be treated as eligible.", stateDesc),
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "workload.inventory",
			EvidenceFreshness:         freshnessLabel(in.WorkloadInventoryFresh, in.WorkloadInventoryObserved != nil),
			ObservedAt:                in.WorkloadInventoryObserved,
			Remediation:               "Ensure read-only Agent workload inventory collection is complete and fresh.",
			HumanInterventionRequired: false,
			AutoReassessable:          true,
		})
	}

	// 3. Maintenance capability & policy configuration (honest support boundaries)
	policySupportsOp, policyKnown := policyCatalogSupportsOperation(in.PolicyCatalog, in.PolicyCatalogFresh, op)
	if !policyKnown {
		impact := string(ReadinessConditional)
		explanation := "No fresh MaintenancePolicy catalog is observed; read-only readiness can still evaluate node and workload blockers, but execution requires a local MaintenancePolicy."
		if op != OperationDrainAndVerify {
			impact = string(ReadinessUnsupported)
			explanation = fmt.Sprintf("Operation %s is not configured or qualified on this cluster (no fresh MaintenancePolicy authorizing %s).", op, op)
		}
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "MaintenancePolicyUnavailable",
			Category:                  "capability",
			Severity:                  "Warning",
			Impact:                    impact,
			Explanation:               explanation,
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "policy.catalog",
			EvidenceFreshness:         freshnessLabel(in.PolicyCatalogFresh, in.PolicyCatalogObserved != nil),
			ObservedAt:                in.PolicyCatalogObserved,
			Remediation:               "Install and configure a local MaintenancePolicy permitting the target action before creating a campaign.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	} else if !policySupportsOp {
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "OperationNotAuthorizedByPolicy",
			Category:                  "policy",
			Severity:                  "Warning",
			Impact:                    string(ReadinessUnsupported),
			Explanation:               fmt.Sprintf("No active, unsuspended local MaintenancePolicy permits %s on this cluster.", op),
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "policy.catalog",
			EvidenceFreshness:         "Fresh",
			ObservedAt:                in.PolicyCatalogObserved,
			Remediation:               fmt.Sprintf("Update the cluster's local MaintenancePolicy to explicitly allow %s if qualified and approved.", op),
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	}

	// 4. Cluster-wide workload health & storage systems
	if in.WorkloadInventory != nil {
		inv := in.WorkloadInventory
		invFresh := freshnessLabel(in.WorkloadInventoryFresh, in.WorkloadInventoryObserved != nil)
		if inv.Summary.DegradedDeployments > 0 {
			res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
				ReasonCode:                "ClusterDeploymentDegraded",
				Category:                  "workload",
				Severity:                  "Critical",
				Impact:                    string(ReadinessBlocked),
				Explanation:               fmt.Sprintf("%d Deployment(s) are currently degraded; cluster workload availability must recover before maintenance.", inv.Summary.DegradedDeployments),
				AffectedResources:         degradedDeploymentRefs(inv.Workloads),
				EvidenceSource:            "workload.inventory",
				EvidenceFreshness:         invFresh,
				ObservedAt:                in.WorkloadInventoryObserved,
				Remediation:               "Resolve degraded Deployments so desired and ready replicas match before scheduling maintenance.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
		if inv.Summary.ZeroDisruptionPDBs > 0 {
			res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
				ReasonCode:                "ClusterZeroDisruptionPDB",
				Category:                  "pdb",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("%d PodDisruptionBudget(s) currently allow 0 disruptions; nodes hosting those pods will be blocked.", inv.Summary.ZeroDisruptionPDBs),
				AffectedResources:         blockingPDBRefs(inv.PodDisruptionBudgets),
				EvidenceSource:            "workload.pdb",
				EvidenceFreshness:         invFresh,
				ObservedAt:                in.WorkloadInventoryObserved,
				Remediation:               "Restore replica health or scale workloads above PDB minAvailable before draining affected nodes.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	}

	// 5. Application-aware cluster-level signals (Rook/Ceph, Longhorn)
	for _, sig := range appSignals {
		if sig.State == "Unknown" && (sig.Adapter == "rook-ceph" || sig.Adapter == "longhorn") {
			res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
				ReasonCode:                "StorageAdapterStateUnknown",
				Category:                  "storage",
				Severity:                  "Warning",
				Impact:                    string(ReadinessUnknown),
				Explanation:               fmt.Sprintf("Storage system %s status is unknown; automated disruption is unsafe until storage health is observed.", sig.Adapter),
				AffectedResources:         sig.AffectedResources,
				EvidenceSource:            "storage." + sig.Adapter,
				EvidenceFreshness:         sig.EvidenceFreshness,
				ObservedAt:                sig.ObservedAt,
				Remediation:               "Verify storage operator RBAC and read-only storage health visibility before maintenance.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		} else if sig.State == "Observed" && (sig.Adapter == "rook-ceph" || sig.Adapter == "longhorn") {
			res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
				ReasonCode:                strings.ReplaceAll(sig.Adapter, "-", "_") + "_storage_detected",
				Category:                  "storage",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               sig.Summary,
				AffectedResources:         sig.AffectedResources,
				EvidenceSource:            "storage." + sig.Adapter,
				EvidenceFreshness:         sig.EvidenceFreshness,
				ObservedAt:                sig.ObservedAt,
				Remediation:               "Confirm storage cluster quorum/PG/volume health and set maintenance windows with single-node concurrency before draining storage nodes.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	}

	// 6. Control-plane quorum & replacement capacity metrics
	readyControlPlanes := 0
	totalControlPlanes := 0
	readySchedulableWorkers := 0
	gpuPeers := map[string]int{}
	for _, n := range in.Nodes {
		if n.ControlPlane {
			totalControlPlanes++
			if n.Ready {
				readyControlPlanes++
			}
		} else if n.Ready && !n.Unschedulable {
			readySchedulableWorkers++
			for resourceName := range nodeGPUResources(n) {
				gpuPeers[resourceName]++
			}
		}
	}

	nodeSafetyByName := map[string]NodeSafetyEvidence{}
	if in.WorkloadInventory != nil {
		for _, ns := range in.WorkloadInventory.Nodes {
			nodeSafetyByName[ns.NodeName] = ns
		}
	}

	// 7. Per-node evaluation
	sortedNodes := make([]Node, len(in.Nodes))
	copy(sortedNodes, in.Nodes)
	sort.Slice(sortedNodes, func(i, j int) bool { return sortedNodes[i].Name < sortedNodes[j].Name })

	for _, node := range sortedNodes {
		nodeRes := assessNodeForOperation(in, node, op, nodeSafetyByName[node.Name], totalControlPlanes, readyControlPlanes, readySchedulableWorkers, gpuPeers, res.ClusterFindings)
		res.Nodes = append(res.Nodes, nodeRes)
		switch nodeRes.Status {
		case ReadinessEligible:
			res.EligibleNodes++
		case ReadinessConditional:
			res.ConditionalNodes++
		case ReadinessBlocked:
			res.BlockedNodes++
		case ReadinessUnknown:
			res.UnknownNodes++
		case ReadinessUnsupported:
			res.UnsupportedNodes++
		}
	}

	res.Status = combineClusterAndNodeStatus(res.ClusterFindings, res.Nodes)
	return res
}

func assessNodeForOperation(
	in ReadinessAssessmentInput,
	node Node,
	op ReadinessOperation,
	safety NodeSafetyEvidence,
	totalControlPlanes, readyControlPlanes, readySchedulableWorkers int,
	gpuPeers map[string]int,
	clusterFindings []ReadinessFinding,
) NodeOperationReadiness {
	out := NodeOperationReadiness{
		NodeName:      node.Name,
		NodeUID:       node.UID,
		ControlPlane:  node.ControlPlane,
		Ready:         node.Ready,
		Unschedulable: node.Unschedulable,
		Findings:      []ReadinessFinding{},
	}
	nodeRef := "node/" + node.Name
	nodeFresh := freshnessLabel(in.InventoryFresh, in.InventoryObservedAt != nil)
	invFresh := freshnessLabel(in.WorkloadInventoryFresh, in.WorkloadInventoryObserved != nil)

	// Node health & cordon state
	if !node.Ready {
		out.Findings = append(out.Findings, ReadinessFinding{
			ReasonCode:                "NodeNotReady",
			Category:                  "node",
			Severity:                  "Critical",
			Impact:                    string(ReadinessBlocked),
			Explanation:               fmt.Sprintf("Node %s is not Ready; maintenance cannot safely start on an unhealthy node.", node.Name),
			AffectedResources:         []string{nodeRef},
			EvidenceSource:            "node.inventory",
			EvidenceFreshness:         nodeFresh,
			ObservedAt:                in.InventoryObservedAt,
			Remediation:               "Inspect kubelet, container runtime, and node conditions until Ready=True.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	}
	if node.Unschedulable {
		out.Findings = append(out.Findings, ReadinessFinding{
			ReasonCode:                "NodeAlreadyCordoned",
			Category:                  "node",
			Severity:                  "Warning",
			Impact:                    string(ReadinessBlocked),
			Explanation:               fmt.Sprintf("Node %s is already unschedulable/cordoned; concurrent or unfinished maintenance must be resolved first.", node.Name),
			AffectedResources:         []string{nodeRef},
			EvidenceSource:            "node.inventory",
			EvidenceFreshness:         nodeFresh,
			ObservedAt:                in.InventoryObservedAt,
			Remediation:               "Verify whether an existing maintenance operation is in progress before uncordoning.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	}

	// Control-plane quorum check
	if node.ControlPlane {
		if totalControlPlanes < 3 || readyControlPlanes <= (totalControlPlanes/2)+1 {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "ControlPlaneQuorumAtRisk",
				Category:                  "quorum",
				Severity:                  "Critical",
				Impact:                    string(ReadinessBlocked),
				Explanation:               fmt.Sprintf("Control-plane node %s cannot be disrupted safely with %d/%d ready control-plane nodes.", node.Name, readyControlPlanes, totalControlPlanes),
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.inventory",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Ensure a healthy HA control-plane quorum (3+ ready servers) or schedule an explicit single-server maintenance window with datastore backup.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		} else if op != OperationUpgradeK3s {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "ControlPlaneRequiresQuorumAdapter",
				Category:                  "quorum",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               "Control-plane maintenance requires etcd/datastore health verification and server-first sequencing.",
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.inventory",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Verify datastore snapshot and quorum health before authorizing control-plane maintenance.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	} else {
		// Worker replacement capacity
		if node.Ready && !node.Unschedulable && readySchedulableWorkers <= 1 {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "InsufficientReplacementCapacity",
				Category:                  "capacity",
				Severity:                  "Critical",
				Impact:                    string(ReadinessBlocked),
				Explanation:               "No peer ready, schedulable worker node is available to absorb evicted workloads.",
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.inventory",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Add or restore at least one healthy, schedulable worker node before draining.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	}

	// GPU & specialized hardware replacement capacity
	for gpuRes := range nodeGPUResources(node) {
		if gpuPeers[gpuRes] <= 1 {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "GPUReplacementCapacityUnavailable",
				Category:                  "hardware",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("Node %s provides specialized hardware (%s) with no alternate ready peer offering the same accelerator.", node.Name, gpuRes),
				AffectedResources:         []string{nodeRef, "resource/" + gpuRes},
				EvidenceSource:            "node.capacity",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Confirm GPU workloads on this node can tolerate downtime or provision a peer GPU node before draining.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	}

	// Non-standard taints check
	for _, t := range node.Taints {
		if t.Key == "node.kubernetes.io/unschedulable" {
			continue
		}
		if t.Effect == "NoExecute" {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "NodeNoExecuteTaintPresent",
				Category:                  "node",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("Node %s carries NoExecute taint %s; verify workload tolerations and peer placement.", node.Name, t.Key),
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.inventory",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Review node taints and confirm replacement nodes accept affected workloads.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
			break
		}
	}

	// Existing preflight safety blockers from Agent workload inventory
	for _, blocker := range safety.Blockers {
		res := []string{nodeRef}
		if blocker.Resource != "" {
			res = append(res, blocker.Resource)
		}
		out.Findings = append(out.Findings, ReadinessFinding{
			ReasonCode:                blocker.Code,
			Category:                  blocker.Category,
			Severity:                  "Critical",
			Impact:                    string(ReadinessBlocked),
			Explanation:               blocker.Explanation,
			AffectedResources:         res,
			EvidenceSource:            "workload.inventory",
			EvidenceFreshness:         invFresh,
			ObservedAt:                in.WorkloadInventoryObserved,
			Remediation:               remediationForBlocker(blocker.Code),
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	}

	// Application-aware per-node pod checks (KubeVirt, MongoDB, PostgreSQL, HostNetwork)
	for _, pod := range safety.Pods {
		podRef := fmt.Sprintf("pod/%s/%s", pod.Namespace, pod.Name)
		lowerName := strings.ToLower(pod.Name + " " + pod.OwnerName)
		if strings.Contains(lowerName, "virt-launcher") || strings.Contains(lowerName, "kubevirt") {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "KubeVirtWorkloadDetected",
				Category:                  "application",
				Severity:                  "Critical",
				Impact:                    string(ReadinessBlocked),
				Explanation:               fmt.Sprintf("KubeVirt VM pod %s/%s requires live-migration or explicit VM eviction contract before node drain.", pod.Namespace, pod.Name),
				AffectedResources:         []string{nodeRef, podRef},
				EvidenceSource:            "workload.kubevirt",
				EvidenceFreshness:         invFresh,
				ObservedAt:                in.WorkloadInventoryObserved,
				Remediation:               "Verify KubeVirt live-migration policy or gracefully stop/migrate the VirtualMachineInstance before draining.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		} else if isMongoDBWorkload(lowerName) {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "MongoDBWorkloadDetected",
				Category:                  "application",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("MongoDB pod %s/%s detected; verify replica-set primary/secondary quorum before disruption.", pod.Namespace, pod.Name),
				AffectedResources:         []string{nodeRef, podRef},
				EvidenceSource:            "workload.mongodb",
				EvidenceFreshness:         invFresh,
				ObservedAt:                in.WorkloadInventoryObserved,
				Remediation:               "Verify MongoDB replica-set health and step down primary cleanly if required before draining.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		} else if isPostgreSQLWorkload(lowerName) {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "PostgreSQLWorkloadDetected",
				Category:                  "application",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("PostgreSQL pod %s/%s detected; verify streaming replication lag and failover readiness before disruption.", pod.Namespace, pod.Name),
				AffectedResources:         []string{nodeRef, podRef},
				EvidenceSource:            "workload.postgresql",
				EvidenceFreshness:         invFresh,
				ObservedAt:                in.WorkloadInventoryObserved,
				Remediation:               "Confirm PostgreSQL standby synchronization and planned switchover readiness before draining.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	}

	// Operation-specific host / K3s checks
	if op == OperationUpgradeK3s && node.Lifecycle != nil {
		if dist := strings.ToLower(node.Lifecycle.Kubernetes.Distribution); dist != "" && dist != "k3s" {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "NonK3sDistribution",
				Category:                  "capability",
				Severity:                  "Critical",
				Impact:                    string(ReadinessUnsupported),
				Explanation:               fmt.Sprintf("Node %s reports Kubernetes distribution %q; UpgradeK3s applies only to K3s nodes.", node.Name, node.Lifecycle.Kubernetes.Distribution),
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.lifecycle",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Use the provider- or distribution-specific upgrade workflow for this node.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	}

	out.Status = deriveNodeStatus(clusterFindings, out.Findings)
	for _, f := range out.Findings {
		if f.Impact == string(ReadinessBlocked) || f.Impact == string(ReadinessUnsupported) {
			out.BlockerCount++
		} else if f.Impact == string(ReadinessConditional) || f.Impact == string(ReadinessUnknown) {
			out.ConditionCount++
		}
	}
	return out
}

func detectApplicationSignals(in ReadinessAssessmentInput, now time.Time) []ApplicationContractSignal {
	invFresh := freshnessLabel(in.WorkloadInventoryFresh, in.WorkloadInventoryObserved != nil)
	nodeFresh := freshnessLabel(in.InventoryFresh, in.InventoryObservedAt != nil)
	signals := []ApplicationContractSignal{}

	// Storage systems (Rook/Ceph, Longhorn)
	if in.WorkloadInventory != nil {
		inv := in.WorkloadInventory
		for _, sys := range []StorageSystemEvidence{inv.StorageSystems.RookCeph, inv.StorageSystems.Longhorn} {
			if sys.System == "" {
				continue
			}
			state := "NotDetected"
			health := "NotApplicable"
			if sys.State == "Observed" {
				state = "Observed"
				health = "Unknown"
			} else if sys.State == "Unknown" {
				state = "Unknown"
				health = "Unknown"
			}
			refs := append([]string(nil), sys.Resources...)
			if refs == nil {
				refs = []string{}
			}
			signals = append(signals, ApplicationContractSignal{
				Adapter:                   sys.System,
				State:                     state,
				Health:                    health,
				EvidenceFreshness:         invFresh,
				ObservedAt:                in.WorkloadInventoryObserved,
				AffectedResources:         refs,
				Summary:                   sys.Summary,
				HumanInterventionRequired: state != "NotDetected",
			})
		}

		// Local PVs
		localPVRefs := []string{}
		for _, pv := range inv.PersistentVolumes {
			if pv.Local {
				localPVRefs = append(localPVRefs, "pv/"+pv.Name)
			}
		}
		signals = append(signals, ApplicationContractSignal{
			Adapter:                   "local-pv",
			State:                     observedOrNotDetected(len(localPVRefs) > 0),
			Health:                    healthIfObserved(len(localPVRefs) > 0, "Healthy"),
			EvidenceFreshness:         invFresh,
			ObservedAt:                in.WorkloadInventoryObserved,
			AffectedResources:         localPVRefs,
			Summary:                   fmt.Sprintf("%d local PersistentVolume(s) observed.", len(localPVRefs)),
			HumanInterventionRequired: len(localPVRefs) > 0,
		})

		// StatefulSets, MongoDB, PostgreSQL, HostNetwork, KubeVirt
		stsRefs, mongoRefs, pgRefs, hostNetRefs, kvRefs := []string{}, []string{}, []string{}, []string{}, []string{}
		for _, wl := range inv.Workloads {
			ref := fmt.Sprintf("%s/%s/%s", strings.ToLower(wl.Kind), wl.Namespace, wl.Name)
			lower := strings.ToLower(wl.Name)
			if wl.Kind == "StatefulSet" {
				stsRefs = append(stsRefs, ref)
			}
			if wl.HasHostNetwork {
				hostNetRefs = append(hostNetRefs, ref)
			}
			if isMongoDBWorkload(lower) {
				mongoRefs = append(mongoRefs, ref)
			}
			if isPostgreSQLWorkload(lower) {
				pgRefs = append(pgRefs, ref)
			}
			if strings.Contains(lower, "kubevirt") || strings.Contains(lower, "virt-") {
				kvRefs = append(kvRefs, ref)
			}
		}
		signals = append(signals,
			ApplicationContractSignal{Adapter: "statefulset", State: observedOrNotDetected(len(stsRefs) > 0), Health: healthIfObserved(len(stsRefs) > 0, "Unknown"), EvidenceFreshness: invFresh, ObservedAt: in.WorkloadInventoryObserved, AffectedResources: stsRefs, Summary: fmt.Sprintf("%d StatefulSet(s) observed.", len(stsRefs)), HumanInterventionRequired: len(stsRefs) > 0},
			ApplicationContractSignal{Adapter: "mongodb", State: observedOrNotDetected(len(mongoRefs) > 0), Health: healthIfObserved(len(mongoRefs) > 0, "Unknown"), EvidenceFreshness: invFresh, ObservedAt: in.WorkloadInventoryObserved, AffectedResources: mongoRefs, Summary: fmt.Sprintf("%d MongoDB workload(s) detected via read-only inventory.", len(mongoRefs)), HumanInterventionRequired: len(mongoRefs) > 0},
			ApplicationContractSignal{Adapter: "postgresql", State: observedOrNotDetected(len(pgRefs) > 0), Health: healthIfObserved(len(pgRefs) > 0, "Unknown"), EvidenceFreshness: invFresh, ObservedAt: in.WorkloadInventoryObserved, AffectedResources: pgRefs, Summary: fmt.Sprintf("%d PostgreSQL workload(s) detected via read-only inventory.", len(pgRefs)), HumanInterventionRequired: len(pgRefs) > 0},
			ApplicationContractSignal{Adapter: "host-network", State: observedOrNotDetected(len(hostNetRefs) > 0), Health: healthIfObserved(len(hostNetRefs) > 0, "Healthy"), EvidenceFreshness: invFresh, ObservedAt: in.WorkloadInventoryObserved, AffectedResources: hostNetRefs, Summary: fmt.Sprintf("%d hostNetwork workload(s) observed.", len(hostNetRefs)), HumanInterventionRequired: len(hostNetRefs) > 0},
			ApplicationContractSignal{Adapter: "kubevirt", State: observedOrNotDetected(len(kvRefs) > 0), Health: healthIfObserved(len(kvRefs) > 0, "Unknown"), EvidenceFreshness: invFresh, ObservedAt: in.WorkloadInventoryObserved, AffectedResources: kvRefs, Summary: fmt.Sprintf("%d KubeVirt workload(s) detected via read-only inventory.", len(kvRefs)), HumanInterventionRequired: len(kvRefs) > 0},
		)
	} else {
		for _, adapter := range []string{"rook-ceph", "longhorn", "local-pv", "statefulset", "mongodb", "postgresql", "host-network", "kubevirt"} {
			signals = append(signals, ApplicationContractSignal{
				Adapter:                   adapter,
				State:                     "Unknown",
				Health:                    "Unknown",
				EvidenceFreshness:         "Unknown",
				ObservedAt:                &now,
				AffectedResources:         []string{},
				Summary:                   "Workload inventory unavailable; application dependencies are unknown.",
				HumanInterventionRequired: true,
			})
		}
	}

	// GPU / specialized hardware across nodes
	gpuNodes := []string{}
	for _, n := range in.Nodes {
		if len(nodeGPUResources(n)) > 0 {
			gpuNodes = append(gpuNodes, "node/"+n.Name)
		}
	}
	signals = append(signals, ApplicationContractSignal{
		Adapter:                   "gpu-hardware",
		State:                     observedOrNotDetected(len(gpuNodes) > 0),
		Health:                    healthIfObserved(len(gpuNodes) > 0, "Healthy"),
		EvidenceFreshness:         nodeFresh,
		ObservedAt:                in.InventoryObservedAt,
		AffectedResources:         gpuNodes,
		Summary:                   fmt.Sprintf("%d node(s) advertise GPU or accelerator resources.", len(gpuNodes)),
		HumanInterventionRequired: len(gpuNodes) > 0,
	})
	return signals
}

func operationExecutionSupport(op ReadinessOperation, catalog *MaintenancePolicyCatalog, fresh bool) string {
	supported, known := policyCatalogSupportsOperation(catalog, fresh, op)
	if !known {
		if op == OperationDrainAndVerify {
			return "PolicyRequired"
		}
		return "Unqualified"
	}
	if supported {
		return "Supported"
	}
	return "PolicyRequired"
}

func policyCatalogSupportsOperation(catalog *MaintenancePolicyCatalog, fresh bool, op ReadinessOperation) (bool, bool) {
	if catalog == nil || !fresh {
		return false, false
	}
	action := string(op)
	for _, entry := range catalog.Items {
		if entry.Suspended {
			continue
		}
		if slices.Contains(entry.AllowedActions, action) {
			return true, true
		}
	}
	return false, true
}

func deriveNodeStatus(clusterFindings, nodeFindings []ReadinessFinding) ReadinessStatus {
	all := make([]ReadinessFinding, 0, len(clusterFindings)+len(nodeFindings))
	all = append(all, clusterFindings...)
	all = append(all, nodeFindings...)
	hasUnsupported, hasBlocked, hasUnknown, hasConditional := false, false, false, false
	for _, f := range all {
		switch ReadinessStatus(f.Impact) {
		case ReadinessUnsupported:
			hasUnsupported = true
		case ReadinessBlocked:
			hasBlocked = true
		case ReadinessUnknown:
			hasUnknown = true
		case ReadinessConditional:
			hasConditional = true
		}
	}
	switch {
	case hasUnsupported:
		return ReadinessUnsupported
	case hasBlocked:
		return ReadinessBlocked
	case hasUnknown:
		return ReadinessUnknown
	case hasConditional:
		return ReadinessConditional
	default:
		return ReadinessEligible
	}
}

func combineClusterAndNodeStatus(clusterFindings []ReadinessFinding, nodes []NodeOperationReadiness) ReadinessStatus {
	clusterStatus := deriveNodeStatus(clusterFindings, nil)
	if clusterStatus == ReadinessUnsupported || clusterStatus == ReadinessUnknown {
		return clusterStatus
	}
	if len(nodes) == 0 {
		return ReadinessUnknown
	}
	eligible, conditional, blocked, unknown, unsupported := 0, 0, 0, 0, 0
	for _, n := range nodes {
		switch n.Status {
		case ReadinessEligible:
			eligible++
		case ReadinessConditional:
			conditional++
		case ReadinessBlocked:
			blocked++
		case ReadinessUnknown:
			unknown++
		case ReadinessUnsupported:
			unsupported++
		}
	}
	if unsupported == len(nodes) {
		return ReadinessUnsupported
	}
	if unknown == len(nodes) {
		return ReadinessUnknown
	}
	if eligible > 0 && blocked == 0 && unknown == 0 && conditional == 0 {
		return ReadinessEligible
	}
	if eligible > 0 || conditional > 0 {
		return ReadinessConditional
	}
	if blocked > 0 {
		return ReadinessBlocked
	}
	return ReadinessUnknown
}

func aggregateOperationStatuses(ops []OperationReadiness) ReadinessStatus {
	if len(ops) == 0 {
		return ReadinessUnknown
	}
	for _, op := range ops {
		if op.Operation == OperationDrainAndVerify {
			return op.Status
		}
	}
	return ops[0].Status
}

func nodeGPUResources(n Node) map[string]string {
	out := map[string]string{}
	for k, v := range n.Capacity {
		lk := strings.ToLower(k)
		if (strings.Contains(lk, "gpu") || strings.Contains(lk, "gaudi") || strings.Contains(lk, "tpu")) && v != "" && v != "0" {
			out[k] = v
		}
	}
	return out
}

func isMongoDBWorkload(lower string) bool {
	return strings.Contains(lower, "mongo") || strings.Contains(lower, "mongod") || strings.Contains(lower, "mongos")
}

func isPostgreSQLWorkload(lower string) bool {
	return strings.Contains(lower, "postgres") || strings.Contains(lower, "patroni") || strings.Contains(lower, "cnpg")
}

func freshnessLabel(fresh, hasTimestamp bool) string {
	if fresh {
		return "Fresh"
	}
	if hasTimestamp {
		return "Stale"
	}
	return "Unknown"
}

func observedOrNotDetected(found bool) string {
	if found {
		return "Observed"
	}
	return "NotDetected"
}

func healthIfObserved(found bool, health string) string {
	if !found {
		return "NotApplicable"
	}
	return health
}

func degradedDeploymentRefs(workloads []WorkloadControllerEvidence) []string {
	refs := []string{}
	for _, w := range workloads {
		if w.Kind == "Deployment" && !w.Healthy {
			refs = append(refs, fmt.Sprintf("deployment/%s/%s", w.Namespace, w.Name))
		}
	}
	if len(refs) == 0 {
		return []string{"cluster/deployments"}
	}
	return refs
}

func blockingPDBRefs(pdbs []PDBEvidence) []string {
	refs := []string{}
	for _, p := range pdbs {
		if p.Blocking || p.DisruptionsAllowed == 0 {
			refs = append(refs, fmt.Sprintf("pdb/%s/%s", p.Namespace, p.Name))
		}
	}
	if len(refs) == 0 {
		return []string{"cluster/pdbs"}
	}
	return refs
}

func remediationForBlocker(code string) string {
	switch code {
	case "PDBBlocked":
		return "Restore pod readiness or scale replicas above PDB minAvailable so disruptionsAllowed >= 1."
	case "PDBRequired":
		return "Define a PodDisruptionBudget for the non-DaemonSet workload before automated eviction."
	case "NodeLocalPersistentVolumePresent", "LocalPVPlacementUnknown":
		return "Back up and migrate local PV data or schedule an explicit operator-approved maintenance window."
	case "HostNetworkWorkloadOnTarget":
		return "Confirm host-port failover or drain manually during an approved maintenance window."
	case "NoEligibleDestinationNode", "RequiredNodeAffinityBlocksDrain":
		return "Provision or uncordon a compatible peer worker node satisfying affinity, selector, and taint constraints."
	default:
		return "Review the affected resource and resolve the safety blocker before authorizing maintenance."
	}
}
