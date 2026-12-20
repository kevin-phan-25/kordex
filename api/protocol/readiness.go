package protocol

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
)

var strictK3sVersionPattern = regexp.MustCompile(`^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-(rc|alpha|beta)\.?[0-9]+)?\+k3s[1-9]\d*$`)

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

// ApplicationContractSignal distinguishes application presence from verified
// health and contract satisfaction without mutating application topology.
// Canonical 7-state ContractStatus values:
// NotDetected | DetectedHealthUnverified | HealthVerified | ContractAvailable |
// ContractSatisfied | Unsupported | Unknown.
type ApplicationContractSignal struct {
	Adapter                   string     `json:"adapter"` // local-pv | rook-ceph | longhorn | mongodb | postgresql | statefulset | host-network | kubevirt | gpu-hardware
	State                     string     `json:"state"`   // Observed | NotDetected | Unknown
	Health                    string     `json:"health"`  // Healthy | Degraded | Unknown | NotApplicable
	Detected                  bool       `json:"detected"`
	HealthObservable          bool       `json:"healthObservable"`
	HealthVerified            bool       `json:"healthVerified"`
	ContractAvailable         bool       `json:"contractAvailable"`
	ContractSatisfied         bool       `json:"contractSatisfied"`
	ContractStatus            string     `json:"contractStatus"` // NotDetected | DetectedHealthUnverified | HealthVerified | ContractAvailable | ContractSatisfied | Unsupported | Unknown
	EvidenceFreshness         string     `json:"evidenceFreshness"`
	ObservedAt                *time.Time `json:"observedAt,omitempty"`
	AffectedResources         []string   `json:"affectedResources"`
	Summary                   string     `json:"summary"`
	HumanInterventionRequired bool       `json:"humanInterventionRequired"`
}

// Validate enforces strict 1-to-1 consistency across all 7 canonical
// application contract states so contradictory combinations cannot claim
// verified health or satisfied contracts.
func (s ApplicationContractSignal) Validate() error {
	if s.HealthVerified && (!s.Detected || !s.HealthObservable) {
		return fmt.Errorf("adapter %s cannot claim healthVerified without detected and observable health", s.Adapter)
	}
	if s.ContractSatisfied && (!s.ContractAvailable || !s.HealthVerified) {
		return fmt.Errorf("adapter %s cannot claim contractSatisfied without available contract and verified health", s.Adapter)
	}
	switch s.ContractStatus {
	case "NotDetected":
		if s.Detected || s.HealthVerified || s.ContractSatisfied {
			return fmt.Errorf("adapter %s ContractStatus=NotDetected contradicts boolean fields", s.Adapter)
		}
	case "DetectedHealthUnverified":
		if !s.Detected || s.HealthVerified || s.ContractSatisfied {
			return fmt.Errorf("adapter %s ContractStatus=DetectedHealthUnverified contradicts boolean fields", s.Adapter)
		}
	case "HealthVerified":
		if !s.Detected || !s.HealthObservable || !s.HealthVerified || s.ContractSatisfied {
			return fmt.Errorf("adapter %s ContractStatus=HealthVerified contradicts boolean fields", s.Adapter)
		}
	case "ContractAvailable":
		if !s.Detected || !s.ContractAvailable || s.ContractSatisfied {
			return fmt.Errorf("adapter %s ContractStatus=ContractAvailable contradicts boolean fields", s.Adapter)
		}
	case "ContractSatisfied":
		if !s.Detected || !s.HealthObservable || !s.HealthVerified || !s.ContractAvailable || !s.ContractSatisfied {
			return fmt.Errorf("adapter %s ContractStatus=ContractSatisfied contradicts boolean fields", s.Adapter)
		}
	case "Unsupported":
		if !s.Detected || s.ContractSatisfied {
			return fmt.Errorf("adapter %s ContractStatus=Unsupported contradicts boolean fields", s.Adapter)
		}
	case "Unknown":
		if s.HealthVerified || s.ContractSatisfied {
			return fmt.Errorf("adapter %s ContractStatus=Unknown contradicts boolean fields", s.Adapter)
		}
	default:
		return fmt.Errorf("invalid application contract status %q", s.ContractStatus)
	}
	return nil
}

// Validate checks internal reconciliation of node counts and application signals.
func (r MaintenanceReadinessReport) Validate() error {
	if !r.AdvisoryOnly {
		return fmt.Errorf("maintenance readiness report must be advisoryOnly")
	}
	for _, sig := range r.ApplicationSignals {
		if err := sig.Validate(); err != nil {
			return err
		}
	}
	for _, op := range r.Operations {
		sum := op.EligibleNodes + op.ConditionalNodes + op.BlockedNodes + op.UnknownNodes + op.UnsupportedNodes
		if sum != len(op.Nodes) {
			return fmt.Errorf("operation %s node counts (%d) do not reconcile with nodes slice (%d)", op.Operation, sum, len(op.Nodes))
		}
	}
	return nil
}

// Validate checks fleet totals reconcile exactly with per-cluster summaries.
func (f FleetMaintenanceReadinessSummary) Validate() error {
	if !f.AdvisoryOnly {
		return fmt.Errorf("fleet readiness summary must be advisoryOnly")
	}
	var totalNodes, eligible, conditional, blocked, unknown int
	for _, c := range f.Clusters {
		totalNodes += c.TotalNodes
		eligible += c.EligibleNodes
		conditional += c.ConditionalNodes
		blocked += c.BlockedNodes
		unknown += c.UnknownNodes
	}
	if f.TotalClusters != len(f.Clusters) || f.TotalNodes != totalNodes || f.EligibleNodes != eligible || f.ConditionalNodes != conditional || f.BlockedNodes != blocked || f.UnknownNodes != unknown {
		return fmt.Errorf("fleet readiness summary totals do not reconcile with per-cluster breakdown")
	}
	return nil
}

// NodeOperationReadiness evaluates one node for one specific operation.
type NodeOperationReadiness struct {
	NodeName           string             `json:"nodeName"`
	NodeUID            string             `json:"nodeUid"`
	ControlPlane       bool               `json:"controlPlane"`
	Ready              bool               `json:"ready"`
	Unschedulable      bool               `json:"unschedulable"`
	TechnicalReadiness ReadinessStatus    `json:"technicalReadiness"`
	Status             ReadinessStatus    `json:"status"`
	BlockerCount       int                `json:"blockerCount"`
	ConditionCount     int                `json:"conditionCount"`
	Findings           []ReadinessFinding `json:"findings"`
}

// OperationReadiness separates technical readiness from execution capability,
// configuration, policy authorization, and approval requirements.
type OperationReadiness struct {
	Operation              ReadinessOperation       `json:"operation"`
	Status                 ReadinessStatus          `json:"status"`
	TechnicalReadiness     ReadinessStatus          `json:"technicalReadiness"`
	ExecutionSupport       string                   `json:"executionSupport"`       // Supported | PolicyRequired | Unqualified
	ExecutionConfiguration string                   `json:"executionConfiguration"` // Enabled | Disabled | Unknown
	ExecutionAuthorization string                   `json:"executionAuthorization"` // PolicyAuthorized | PolicyRequired | NotAuthorized | Unknown
	ApprovalRequirement    string                   `json:"approvalRequirement"`    // TwoPersonApprovalRequired | ApprovalRequired | NotExecutable
	EligibleNodes          int                      `json:"eligibleNodes"`
	ConditionalNodes       int                      `json:"conditionalNodes"`
	BlockedNodes           int                      `json:"blockedNodes"`
	UnknownNodes           int                      `json:"unknownNodes"`
	UnsupportedNodes       int                      `json:"unsupportedNodes"`
	ClusterFindings        []ReadinessFinding       `json:"clusterFindings"`
	Nodes                  []NodeOperationReadiness `json:"nodes"`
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
	TechnicalReadiness      ReadinessStatus             `json:"technicalReadiness"`
	ApplicationSignals      []ApplicationContractSignal `json:"applicationSignals"`
	Operations              []OperationReadiness        `json:"operations"`
}

// FleetBlockerSummary aggregates top blockers across clusters without hiding scope.
type FleetBlockerSummary struct {
	ReasonCode                string `json:"reasonCode"`
	Category                  string `json:"category"`
	Severity                  string `json:"severity"`
	AffectedClusters          int    `json:"affectedClusters"`
	AffectedNodes             int    `json:"affectedNodes"`
	Remediation               string `json:"remediation"`
	HumanInterventionRequired bool   `json:"humanInterventionRequired"`
}

// FleetClusterReadinessSummary provides per-cluster drill-down in fleet summary.
type FleetClusterReadinessSummary struct {
	ClusterID              string          `json:"clusterId"`
	ClusterName            string          `json:"clusterName,omitempty"`
	Connected              bool            `json:"connected"`
	InventoryFresh         bool            `json:"inventoryFresh"`
	ObservedAt             *time.Time      `json:"observedAt,omitempty"`
	OverallStatus          ReadinessStatus `json:"overallStatus"`
	TechnicalReadiness     ReadinessStatus `json:"technicalReadiness"`
	ExecutionAuthorization string          `json:"executionAuthorization"`
	TotalNodes             int             `json:"totalNodes"`
	EligibleNodes          int             `json:"eligibleNodes"`
	ConditionalNodes       int             `json:"conditionalNodes"`
	BlockedNodes           int             `json:"blockedNodes"`
	UnknownNodes           int             `json:"unknownNodes"`
	UnsupportedNodes       int             `json:"unsupportedNodes"`
}

// FleetMaintenanceReadinessSummary aggregates readiness across an organization
// while preserving operation context, evidence freshness, and advisory boundaries.
type FleetMaintenanceReadinessSummary struct {
	SchemaVersion           int                            `json:"schemaVersion"`
	OrganizationID          string                         `json:"organizationId"`
	EvaluatedAt             time.Time                      `json:"evaluatedAt"`
	Operation               ReadinessOperation             `json:"operation"`
	AdvisoryOnly            bool                           `json:"advisoryOnly"`
	MaintenanceModeRequired bool                           `json:"maintenanceModeRequired"`
	Notice                  string                         `json:"notice"`
	TotalClusters           int                            `json:"totalClusters"`
	TotalNodes              int                            `json:"totalNodes"`
	EligibleNodes           int                            `json:"eligibleNodes"`
	ConditionalNodes        int                            `json:"conditionalNodes"`
	BlockedNodes            int                            `json:"blockedNodes"`
	UnknownNodes            int                            `json:"unknownNodes"`
	UnsupportedOperations   int                            `json:"unsupportedOperations"`
	DisconnectedClusters    int                            `json:"disconnectedClusters"`
	StaleInventoryClusters  int                            `json:"staleInventoryClusters"`
	TopBlockers             []FleetBlockerSummary          `json:"topBlockers"`
	AffectedWorkloads       []string                       `json:"affectedWorkloads"`
	Clusters                []FleetClusterReadinessSummary `json:"clusters"`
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
	ReservedNodes              []string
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
		Notice:                  "Read-only readiness assessment is advisory visibility; technical eligibility is not execution authorization. The local Kordex Operator retains final execution veto against live Kubernetes API state.",
		OverallStatus:           ReadinessUnknown,
		TechnicalReadiness:      ReadinessUnknown,
		ApplicationSignals:      appSignals,
		Operations:              make([]OperationReadiness, 0, len(ops)),
	}

	for _, op := range ops {
		report.Operations = append(report.Operations, assessOperation(in, op, appSignals, now))
	}
	report.OverallStatus = aggregateOperationStatuses(report.Operations, false)
	report.TechnicalReadiness = aggregateOperationStatuses(report.Operations, true)
	return report
}

// AssessFleetMaintenanceReadiness computes a bounded fleet-wide readiness
// summary for one selected operation (default DrainAndVerify).
func AssessFleetMaintenanceReadiness(orgID string, inputs []ReadinessAssessmentInput, op ReadinessOperation, now time.Time) FleetMaintenanceReadinessSummary {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if op == "" {
		op = OperationDrainAndVerify
	}
	summary := FleetMaintenanceReadinessSummary{
		SchemaVersion:           1,
		OrganizationID:          orgID,
		EvaluatedAt:             now,
		Operation:               op,
		AdvisoryOnly:            true,
		MaintenanceModeRequired: false,
		Notice:                  "Fleet readiness summary is advisory read-only visibility for the selected operation. A healthy node is not necessarily ready for maintenance, and an eligible node is not automatically authorized for execution.",
		TopBlockers:             []FleetBlockerSummary{},
		AffectedWorkloads:       []string{},
		Clusters:                make([]FleetClusterReadinessSummary, 0, len(inputs)),
	}

	type blockerAgg struct {
		summary  FleetBlockerSummary
		clusters map[string]struct{}
		nodes    map[string]struct{}
	}
	blockers := map[string]*blockerAgg{}
	workloads := map[string]struct{}{}

	sortedInputs := make([]ReadinessAssessmentInput, len(inputs))
	copy(sortedInputs, inputs)
	sort.Slice(sortedInputs, func(i, j int) bool {
		if sortedInputs[i].ClusterName != sortedInputs[j].ClusterName {
			return sortedInputs[i].ClusterName < sortedInputs[j].ClusterName
		}
		return sortedInputs[i].ClusterID < sortedInputs[j].ClusterID
	})

	for _, in := range sortedInputs {
		in.OperationsFilter = []ReadinessOperation{op}
		report := AssessMaintenanceReadiness(in, now)
		opRes := report.Operations[0]

		summary.TotalClusters++
		summary.TotalNodes += len(opRes.Nodes)
		summary.EligibleNodes += opRes.EligibleNodes
		summary.ConditionalNodes += opRes.ConditionalNodes
		summary.BlockedNodes += opRes.BlockedNodes
		summary.UnknownNodes += opRes.UnknownNodes
		if !in.Connected {
			summary.DisconnectedClusters++
		}
		if !in.InventoryFresh {
			summary.StaleInventoryClusters++
		}
		if opRes.Status == ReadinessUnsupported {
			summary.UnsupportedOperations++
		}

		recordFinding := func(f ReadinessFinding, nodeKey string) {
			if f.Impact != string(ReadinessBlocked) && f.Impact != string(ReadinessConditional) && f.Impact != string(ReadinessUnknown) {
				return
			}
			agg, ok := blockers[f.ReasonCode]
			if !ok {
				agg = &blockerAgg{
					summary: FleetBlockerSummary{
						ReasonCode:                f.ReasonCode,
						Category:                  f.Category,
						Severity:                  f.Severity,
						Remediation:               f.Remediation,
						HumanInterventionRequired: f.HumanInterventionRequired,
					},
					clusters: map[string]struct{}{},
					nodes:    map[string]struct{}{},
				}
				blockers[f.ReasonCode] = agg
			}
			agg.clusters[in.ClusterID] = struct{}{}
			if nodeKey != "" {
				agg.nodes[in.ClusterID+"/"+nodeKey] = struct{}{}
			}
			for _, ref := range f.AffectedResources {
				if strings.HasPrefix(ref, "pod/") || strings.HasPrefix(ref, "deployment/") || strings.HasPrefix(ref, "statefulset/") || strings.HasPrefix(ref, "pdb/") {
					workloads[in.ClusterID+":"+ref] = struct{}{}
				}
			}
		}

		for _, f := range opRes.ClusterFindings {
			recordFinding(f, "")
		}
		for _, n := range opRes.Nodes {
			for _, f := range n.Findings {
				recordFinding(f, n.NodeName)
			}
		}

		summary.Clusters = append(summary.Clusters, FleetClusterReadinessSummary{
			ClusterID:              in.ClusterID,
			ClusterName:            in.ClusterName,
			Connected:              in.Connected,
			InventoryFresh:         in.InventoryFresh,
			ObservedAt:             in.InventoryObservedAt,
			OverallStatus:          opRes.Status,
			TechnicalReadiness:     opRes.TechnicalReadiness,
			ExecutionAuthorization: opRes.ExecutionAuthorization,
			TotalNodes:             len(opRes.Nodes),
			EligibleNodes:          opRes.EligibleNodes,
			ConditionalNodes:       opRes.ConditionalNodes,
			BlockedNodes:           opRes.BlockedNodes,
			UnknownNodes:           opRes.UnknownNodes,
			UnsupportedNodes:       opRes.UnsupportedNodes,
		})
	}

	for _, agg := range blockers {
		agg.summary.AffectedClusters = len(agg.clusters)
		agg.summary.AffectedNodes = len(agg.nodes)
		summary.TopBlockers = append(summary.TopBlockers, agg.summary)
	}
	severityRank := func(s string) int {
		if s == "Critical" {
			return 0
		}
		if s == "Warning" {
			return 1
		}
		return 2
	}
	sort.Slice(summary.TopBlockers, func(i, j int) bool {
		if summary.TopBlockers[i].AffectedNodes != summary.TopBlockers[j].AffectedNodes {
			return summary.TopBlockers[i].AffectedNodes > summary.TopBlockers[j].AffectedNodes
		}
		if summary.TopBlockers[i].AffectedClusters != summary.TopBlockers[j].AffectedClusters {
			return summary.TopBlockers[i].AffectedClusters > summary.TopBlockers[j].AffectedClusters
		}
		if severityRank(summary.TopBlockers[i].Severity) != severityRank(summary.TopBlockers[j].Severity) {
			return severityRank(summary.TopBlockers[i].Severity) < severityRank(summary.TopBlockers[j].Severity)
		}
		return summary.TopBlockers[i].ReasonCode < summary.TopBlockers[j].ReasonCode
	})
	if len(summary.TopBlockers) > 25 {
		summary.TopBlockers = summary.TopBlockers[:25]
	}

	for ref := range workloads {
		summary.AffectedWorkloads = append(summary.AffectedWorkloads, ref)
	}
	sort.Strings(summary.AffectedWorkloads)
	if len(summary.AffectedWorkloads) > 50 {
		summary.AffectedWorkloads = summary.AffectedWorkloads[:50]
	}

	return summary
}

func assessOperation(in ReadinessAssessmentInput, op ReadinessOperation, appSignals []ApplicationContractSignal, now time.Time) OperationReadiness {
	execSupport := operationExecutionSupport(op, in.PolicyCatalog, in.PolicyCatalogFresh)
	execConfig := operationExecutionConfiguration(op, in.PolicyCatalog, in.PolicyCatalogFresh)
	execAuth, authKnown := operationExecutionAuthorization(op, in.PolicyCatalog, in.PolicyCatalogFresh)
	approvalReq := "NotExecutable"
	if execAuth == "PolicyAuthorized" && execConfig == "Enabled" {
		if op == OperationUpgradePackages || op == OperationUpgradeKernel || op == OperationUpgradeK3s || op == OperationNodeReboot {
			approvalReq = "TwoPersonApprovalRequired"
		} else {
			approvalReq = "ApprovalRequired"
		}
	}

	res := OperationReadiness{
		Operation:              op,
		ExecutionSupport:       execSupport,
		ExecutionConfiguration: execConfig,
		ExecutionAuthorization: execAuth,
		ApprovalRequirement:    approvalReq,
		ClusterFindings:        []ReadinessFinding{},
		Nodes:                  make([]NodeOperationReadiness, 0, len(in.Nodes)),
	}
	techClusterFindings := []ReadinessFinding{}

	// 1. Credential & registration lifecycle checks
	switch in.RegistrationLifecycleState {
	case "Retired", "Abandoned", "Revoked":
		f := ReadinessFinding{
			ReasonCode:                "ClusterRegistrationNotActive",
			Category:                  "credential",
			Severity:                  "Critical",
			Impact:                    string(ReadinessBlocked),
			Explanation:               fmt.Sprintf("Cluster registration lifecycle state is %s; maintenance cannot be authorized.", in.RegistrationLifecycleState),
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "cluster.registration",
			EvidenceFreshness:         "Fresh",
			ObservedAt:                &now,
			Remediation:               "Use the supported recovery workflow for the organization's configured governance policy, or register a replacement cluster.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		}
		res.ClusterFindings = append(res.ClusterFindings, f)
		techClusterFindings = append(techClusterFindings, f)
	}
	if in.AgentIdentityStatus == "Expired" || in.AgentIdentityStatus == "Revoked" || in.AgentIdentityStatus == "NotEnrolled" {
		f := ReadinessFinding{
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
		}
		res.ClusterFindings = append(res.ClusterFindings, f)
		techClusterFindings = append(techClusterFindings, f)
	} else if in.AgentIdentityExpiresAt != nil && in.AgentIdentityExpiresAt.Sub(now) > 0 && in.AgentIdentityExpiresAt.Sub(now) < 2*time.Hour {
		f := ReadinessFinding{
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
		}
		res.ClusterFindings = append(res.ClusterFindings, f)
		techClusterFindings = append(techClusterFindings, f)
	}

	// 2. Agent connectivity & inventory freshness
	if !in.Connected {
		f := ReadinessFinding{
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
		}
		res.ClusterFindings = append(res.ClusterFindings, f)
		techClusterFindings = append(techClusterFindings, f)
	}
	if !in.InventoryFresh || len(in.Nodes) == 0 {
		f := ReadinessFinding{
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
		}
		res.ClusterFindings = append(res.ClusterFindings, f)
		techClusterFindings = append(techClusterFindings, f)
	}
	if in.WorkloadInventory == nil || !in.WorkloadInventoryFresh || in.WorkloadInventory.State != "Observed" {
		stateDesc := "missing"
		if in.WorkloadInventory != nil && in.WorkloadInventory.State != "" {
			stateDesc = in.WorkloadInventory.State
		}
		f := ReadinessFinding{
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
		}
		res.ClusterFindings = append(res.ClusterFindings, f)
		techClusterFindings = append(techClusterFindings, f)
	}

	// 3. Execution authorization & capability gating (separated from technical readiness!)
	if !authKnown {
		impact := string(ReadinessConditional)
		explanation := "No fresh MaintenancePolicy catalog is observed; technical readiness is evaluated in read-only mode, but execution requires a local MaintenancePolicy."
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
	} else if execAuth != "PolicyAuthorized" {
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
	if execConfig == "Disabled" {
		res.ClusterFindings = append(res.ClusterFindings, ReadinessFinding{
			ReasonCode:                "ExecutionCapabilityDisabled",
			Category:                  "capability",
			Severity:                  "Info",
			Impact:                    string(ReadinessConditional),
			Explanation:               fmt.Sprintf("Local Operator capability for %s is currently disabled (read-only Observer posture); technical readiness can still be reviewed.", op),
			AffectedResources:         []string{"cluster/" + in.ClusterID},
			EvidenceSource:            "policy.capabilities",
			EvidenceFreshness:         freshnessLabel(in.PolicyCatalogFresh, in.PolicyCatalogObserved != nil),
			ObservedAt:                in.PolicyCatalogObserved,
			Remediation:               "Enable the corresponding Operator execution capability through the approved deployment workflow when ready to execute.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
	}

	// 4. Cluster-wide workload health & storage systems
	if in.WorkloadInventory != nil {
		inv := in.WorkloadInventory
		invFresh := freshnessLabel(in.WorkloadInventoryFresh, in.WorkloadInventoryObserved != nil)
		if inv.Summary.DegradedDeployments > 0 {
			f := ReadinessFinding{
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
			}
			res.ClusterFindings = append(res.ClusterFindings, f)
			techClusterFindings = append(techClusterFindings, f)
		}
		if inv.Summary.ZeroDisruptionPDBs > 0 {
			f := ReadinessFinding{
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
			}
			res.ClusterFindings = append(res.ClusterFindings, f)
			techClusterFindings = append(techClusterFindings, f)
		}
	}

	// 5. Application-aware cluster-level signals (Rook/Ceph, Longhorn)
	for _, sig := range appSignals {
		if sig.State == "Unknown" && (sig.Adapter == "rook-ceph" || sig.Adapter == "longhorn") {
			f := ReadinessFinding{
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
			}
			res.ClusterFindings = append(res.ClusterFindings, f)
			techClusterFindings = append(techClusterFindings, f)
		} else if sig.Detected && !sig.HealthVerified && (sig.Adapter == "rook-ceph" || sig.Adapter == "longhorn") {
			f := ReadinessFinding{
				ReasonCode:                strings.ReplaceAll(sig.Adapter, "-", "_") + "_health_unverified",
				Category:                  "storage",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("%s detected (%s), but live storage quorum/replication health is not yet verified by an application adapter.", sig.Adapter, sig.Summary),
				AffectedResources:         sig.AffectedResources,
				EvidenceSource:            "storage." + sig.Adapter,
				EvidenceFreshness:         sig.EvidenceFreshness,
				ObservedAt:                sig.ObservedAt,
				Remediation:               "Confirm storage cluster quorum/PG/volume health and enforce single-node concurrency before draining storage nodes.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			}
			res.ClusterFindings = append(res.ClusterFindings, f)
			techClusterFindings = append(techClusterFindings, f)
		}
	}

	// 6. Control-plane quorum, replacement capacity, CPU/memory, GPU, and hardware generation metrics
	reservedNodeSet := map[string]bool{}
	for _, rn := range in.ReservedNodes {
		if rn != "" {
			reservedNodeSet[rn] = true
		}
	}
	isReserved := func(n Node) bool {
		return reservedNodeSet[n.Name] || (n.UID != "" && reservedNodeSet[n.UID])
	}
	readyControlPlanes := 0
	totalControlPlanes := 0
	readySchedulableWorkers := 0
	gpuPeers := map[string]int{}
	archPeers := map[string]int{}
	instanceTypePeers := map[string]int{}
	var totalWorkerAllocCPU, totalWorkerAllocMem int64
	nodeAllocCPU := map[string]int64{}
	nodeAllocMem := map[string]int64{}
	nodeAllocOther := map[string]map[string]int64{}
	invalidResourceNodes := map[string]bool{}
	for _, n := range in.Nodes {
		if n.ControlPlane {
			totalControlPlanes++
			if n.Ready {
				readyControlPlanes++
			}
		} else if n.Ready && !n.Unschedulable && !isReserved(n) {
			readySchedulableWorkers++
			for resourceName := range nodeGPUResources(n) {
				gpuPeers[resourceName]++
			}
			if n.Architecture != "" {
				archPeers[n.Architecture]++
			}
			if it := n.Labels["node.kubernetes.io/instance-type"]; it != "" {
				instanceTypePeers[it]++
			}
			cpuMilli, memBytes, otherAlloc, invalid := parseNodeAllocatableAll(n)
			if invalid {
				invalidResourceNodes[n.Name] = true
			}
			nodeAllocCPU[n.Name] = cpuMilli
			nodeAllocMem[n.Name] = memBytes
			nodeAllocOther[n.Name] = otherAlloc
			totalWorkerAllocCPU += cpuMilli
			totalWorkerAllocMem += memBytes
		}
	}

	// Track BOTH:
	// - nodeDrainReq* (non-DaemonSet pods that must be evacuated & rescheduled)
	// - nodeOccupied* (ALL pods including DaemonSets that continue consuming capacity on peers)
	nodeDrainReqCPU := map[string]int64{}
	nodeDrainReqMem := map[string]int64{}
	nodeOccupiedCPU := map[string]int64{}
	nodeOccupiedMem := map[string]int64{}
	nodeOccupiedOther := map[string]map[string]int64{}
	type podReqEntry struct {
		ref   string
		cpu   int64
		mem   int64
		other map[string]int64
	}
	podsByNodeReqs := map[string][]podReqEntry{}
	var totalWorkerOccupiedCPU, totalWorkerOccupiedMem int64
	readyWorkerSet := map[string]bool{}
	for _, n := range in.Nodes {
		if !n.ControlPlane && n.Ready && !n.Unschedulable && !isReserved(n) {
			readyWorkerSet[n.Name] = true
		}
	}
	if in.WorkloadInventory != nil {
		if len(in.WorkloadInventory.PodObservations) > 0 && !in.WorkloadInventory.PodObservationsComplete {
			f := ReadinessFinding{
				ReasonCode:                "PodResourceCoverageIncomplete",
				Category:                  "capacity",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               "Pod observation coverage is incomplete; exact replacement resource capacity cannot be fully verified.",
				AffectedResources:         []string{"cluster/" + in.ClusterID},
				EvidenceSource:            "workload.inventory",
				EvidenceFreshness:         freshnessLabel(in.WorkloadInventoryFresh, in.WorkloadInventoryObserved != nil),
				ObservedAt:                in.WorkloadInventoryObserved,
				Remediation:               "Verify complete pod observation coverage before relying on capacity feasibility.",
				HumanInterventionRequired: false,
				AutoReassessable:          true,
			}
			res.ClusterFindings = append(res.ClusterFindings, f)
			techClusterFindings = append(techClusterFindings, f)
		}
		for _, pod := range in.WorkloadInventory.PodObservations {
			if pod.NodeName == "" {
				continue
			}
			cpuMilli, memBytes, otherReq, invalid := effectivePodResourceRequests(pod)
			if invalid {
				invalidResourceNodes[pod.NodeName] = true
			}
			// ALL pods (including DaemonSets) consume capacity on their host/peer node.
			nodeOccupiedCPU[pod.NodeName] += cpuMilli
			nodeOccupiedMem[pod.NodeName] += memBytes
			if len(otherReq) > 0 {
				if nodeOccupiedOther[pod.NodeName] == nil {
					nodeOccupiedOther[pod.NodeName] = map[string]int64{}
				}
				for k, v := range otherReq {
					nodeOccupiedOther[pod.NodeName][k] += v
				}
			}
			if readyWorkerSet[pod.NodeName] {
				totalWorkerOccupiedCPU += cpuMilli
				totalWorkerOccupiedMem += memBytes
			}
			// Only non-DaemonSet pods are displaced and require peer replacement capacity.
			if pod.OwnerKind == "DaemonSet" {
				continue
			}
			nodeDrainReqCPU[pod.NodeName] += cpuMilli
			nodeDrainReqMem[pod.NodeName] += memBytes
			podsByNodeReqs[pod.NodeName] = append(podsByNodeReqs[pod.NodeName], podReqEntry{
				ref:   fmt.Sprintf("pod/%s/%s", pod.Namespace, pod.Name),
				cpu:   cpuMilli,
				mem:   memBytes,
				other: otherReq,
			})
		}
	}

	// Precompute per-worker free capacity (allocatable minus ALL occupied pods including DaemonSets)
	// and track whether any peer worker has invalid resource evidence.
	workerFreeCPU := map[string]int64{}
	workerFreeMem := map[string]int64{}
	workerFreeOther := map[string]map[string]int64{}
	readyWorkerNames := make([]string, 0, len(readyWorkerSet))
	invalidPeerCount := 0
	for name := range readyWorkerSet {
		readyWorkerNames = append(readyWorkerNames, name)
		if invalidResourceNodes[name] {
			invalidPeerCount++
		}
		workerFreeCPU[name] = max(int64(0), nodeAllocCPU[name]-nodeOccupiedCPU[name])
		workerFreeMem[name] = max(int64(0), nodeAllocMem[name]-nodeOccupiedMem[name])
		if len(nodeAllocOther[name]) > 0 {
			m := map[string]int64{}
			for k, alloc := range nodeAllocOther[name] {
				m[k] = max(int64(0), alloc-nodeOccupiedOther[name][k])
			}
			workerFreeOther[name] = m
		}
	}
	sort.Strings(readyWorkerNames)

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
		peerAllocCPU := totalWorkerAllocCPU - nodeAllocCPU[node.Name]
		peerAllocMem := totalWorkerAllocMem - nodeAllocMem[node.Name]
		peerOccupiedCPU := totalWorkerOccupiedCPU - nodeOccupiedCPU[node.Name]
		peerOccupiedMem := totalWorkerOccupiedMem - nodeOccupiedMem[node.Name]
		peerFreeCPU := peerAllocCPU - peerOccupiedCPU
		peerFreeMem := peerAllocMem - peerOccupiedMem

		// Propagate invalid resource evidence from ANY peer worker whose free capacity
		// is relied upon for placement (fail closed -> Unknown).
		hasInvalidPeer := invalidPeerCount > 0
		if invalidPeerCount == 1 && invalidResourceNodes[node.Name] {
			hasInvalidPeer = false
		}
		nodeOrPeerInvalid := invalidResourceNodes[node.Name] || (hasInvalidPeer && len(podsByNodeReqs[node.Name]) > 0)

		// Deterministic bounded First-Fit Decreasing (FFD) whole-workload placement simulation:
		// reserves peer capacity as each displaced pod is assigned, catching multi-pod packing
		// infeasibility (e.g., three 6-CPU pods onto two 10-CPU-free peers) across CPU, memory,
		// and extended/GPU/hugepages/ephemeral-storage resources.
		var unplaceablePodRef string
		if !node.ControlPlane && (peerAllocCPU > 0 || peerAllocMem > 0) && len(podsByNodeReqs[node.Name]) > 0 {
			remCPU := make(map[string]int64, len(readyWorkerNames))
			remMem := make(map[string]int64, len(readyWorkerNames))
			remOther := make(map[string]map[string]int64, len(readyWorkerNames))
			for _, peerName := range readyWorkerNames {
				if peerName == node.Name {
					continue
				}
				remCPU[peerName] = workerFreeCPU[peerName]
				remMem[peerName] = workerFreeMem[peerName]
				if len(workerFreeOther[peerName]) > 0 {
					cp := make(map[string]int64, len(workerFreeOther[peerName]))
					for k, v := range workerFreeOther[peerName] {
						cp[k] = v
					}
					remOther[peerName] = cp
				}
			}
			displaced := append([]podReqEntry(nil), podsByNodeReqs[node.Name]...)
			sort.Slice(displaced, func(i, j int) bool {
				if (len(displaced[i].other) > 0) != (len(displaced[j].other) > 0) {
					return len(displaced[i].other) > 0
				}
				if displaced[i].cpu != displaced[j].cpu {
					return displaced[i].cpu > displaced[j].cpu
				}
				if displaced[i].mem != displaced[j].mem {
					return displaced[i].mem > displaced[j].mem
				}
				return displaced[i].ref < displaced[j].ref
			})
			for _, pr := range displaced {
				if pr.cpu == 0 && pr.mem == 0 && len(pr.other) == 0 {
					continue
				}
				placed := false
				for _, peerName := range readyWorkerNames {
					if peerName == node.Name {
						continue
					}
					if remCPU[peerName] < pr.cpu || remMem[peerName] < pr.mem {
						continue
					}
					otherOK := true
					for resName, need := range pr.other {
						if remOther[peerName][resName] < need {
							otherOK = false
							break
						}
					}
					if otherOK {
						remCPU[peerName] -= pr.cpu
						remMem[peerName] -= pr.mem
						for resName, need := range pr.other {
							remOther[peerName][resName] -= need
						}
						placed = true
						break
					}
				}
				if !placed {
					unplaceablePodRef = pr.ref
					break
				}
			}
		}

		nodeRes := assessNodeForOperation(
			in, node, op, nodeSafetyByName[node.Name],
			totalControlPlanes, readyControlPlanes, readySchedulableWorkers,
			gpuPeers, archPeers, instanceTypePeers,
			nodeDrainReqCPU[node.Name], nodeDrainReqMem[node.Name], peerAllocCPU, peerAllocMem, peerFreeCPU, peerFreeMem,
			nodeOrPeerInvalid, isReserved(node), unplaceablePodRef,
			res.ClusterFindings, techClusterFindings,
		)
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

	res.Status = combineClusterAndNodeStatus(res.ClusterFindings, res.Nodes, false)
	res.TechnicalReadiness = combineClusterAndNodeStatus(techClusterFindings, res.Nodes, true)
	return res
}

func assessNodeForOperation(
	in ReadinessAssessmentInput,
	node Node,
	op ReadinessOperation,
	safety NodeSafetyEvidence,
	totalControlPlanes, readyControlPlanes, readySchedulableWorkers int,
	gpuPeers, archPeers, instanceTypePeers map[string]int,
	reqCPU, reqMem, peerAllocCPU, peerAllocMem, peerFreeCPU, peerFreeMem int64,
	invalidResourceEvidence, reservedByActiveMaintenance bool, unplaceablePodRef string,
	clusterFindings, techClusterFindings []ReadinessFinding,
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
		} else if invalidResourceEvidence {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "InvalidResourceQuantityEvidence",
				Category:                  "capacity",
				Severity:                  "Warning",
				Impact:                    string(ReadinessUnknown),
				Explanation:               fmt.Sprintf("Node %s or its hosted pods contain malformed Kubernetes resource quantity values; replacement capacity cannot be verified.", node.Name),
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "workload.inventory",
				EvidenceFreshness:         invFresh,
				ObservedAt:                in.WorkloadInventoryObserved,
				Remediation:               "Inspect pod container/init-container requests and node allocatable quantities for valid Kubernetes resource formats.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		} else if (reqCPU > 0 && peerAllocCPU > 0 && reqCPU > peerFreeCPU) || (reqMem > 0 && peerAllocMem > 0 && reqMem > peerFreeMem) {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "InsufficientPeerResourceCapacity",
				Category:                  "capacity",
				Severity:                  "Critical",
				Impact:                    string(ReadinessBlocked),
				Explanation:               fmt.Sprintf("Effective non-DaemonSet pod CPU/memory requests on %s exceed remaining unallocated peer worker capacity.", node.Name),
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "workload.inventory",
				EvidenceFreshness:         invFresh,
				ObservedAt:                in.WorkloadInventoryObserved,
				Remediation:               "Scale out compatible worker capacity or reduce workload resource requests before draining.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	}

	if reservedByActiveMaintenance {
		out.Findings = append(out.Findings, ReadinessFinding{
			ReasonCode:                "NodeReservedByActiveMaintenance",
			Category:                  "capacity",
			Severity:                  "Critical",
			Impact:                    string(ReadinessBlocked),
			Explanation:               fmt.Sprintf("Node %s is currently reserved by an active maintenance operation and cannot enter another concurrent maintenance wave.", node.Name),
			AffectedResources:         []string{nodeRef},
			EvidenceSource:            "maintenance.reservations",
			EvidenceFreshness:         nodeFresh,
			ObservedAt:                in.InventoryObservedAt,
			Remediation:               "Wait for the active maintenance reservation on this node to complete and reassess.",
			HumanInterventionRequired: false,
			AutoReassessable:          true,
		})
	}
	if unplaceablePodRef != "" {
		out.Findings = append(out.Findings, ReadinessFinding{
			ReasonCode:                "FragmentedReplacementCapacity",
			Category:                  "capacity",
			Severity:                  "Critical",
			Impact:                    string(ReadinessBlocked),
			Explanation:               fmt.Sprintf("Pod %s on %s cannot fit on any single unreserved ready peer worker (fragmented CPU/memory or extended/GPU/hugepages/ephemeral-storage deficit).", unplaceablePodRef, node.Name),
			AffectedResources:         []string{nodeRef, unplaceablePodRef},
			EvidenceSource:            "workload.inventory",
			EvidenceFreshness:         invFresh,
			ObservedAt:                in.WorkloadInventoryObserved,
			Remediation:               "Provision a peer worker with sufficient contiguous free capacity or matching extended/GPU/storage resources before draining.",
			HumanInterventionRequired: true,
			AutoReassessable:          true,
		})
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

	// Hardware generation / instance-type / architecture peer check
	if !node.ControlPlane && node.Ready && !node.Unschedulable {
		if it := node.Labels["node.kubernetes.io/instance-type"]; it != "" && instanceTypePeers[it] <= 1 && hasPlacementConstrainedPod(safety.Pods) {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "HardwareGenerationReplacementUnavailable",
				Category:                  "hardware",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("Node %s is the sole ready worker with hardware instance-type %q while hosting placement-constrained pods.", node.Name, it),
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.inventory",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Provision a matching hardware-generation peer or relax placement constraints before draining.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
		if node.Architecture != "" && archPeers[node.Architecture] <= 1 && len(safety.Pods) > 0 {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "ArchitectureReplacementUnavailable",
				Category:                  "hardware",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("Node %s is the only ready worker with CPU architecture %q.", node.Name, node.Architecture),
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.inventory",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Verify multi-arch workload compatibility or add a matching-architecture peer worker.",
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

	// Application-aware per-node pod checks (KubeVirt, MongoDB, PostgreSQL)
	for _, pod := range safety.Pods {
		podRef := fmt.Sprintf("pod/%s/%s", pod.Namespace, pod.Name)
		lowerName := strings.ToLower(pod.Name + " " + pod.OwnerName)
		if strings.Contains(lowerName, "virt-launcher") || strings.Contains(lowerName, "kubevirt") {
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "KubeVirtWorkloadDetected",
				Category:                  "application",
				Severity:                  "Critical",
				Impact:                    string(ReadinessBlocked),
				Explanation:               fmt.Sprintf("KubeVirt VM pod %s/%s detected; live-migration health is unverified and requires an explicit VM eviction contract before drain.", pod.Namespace, pod.Name),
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
				ReasonCode:                "MongoDBHealthUnverified",
				Category:                  "application",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("MongoDB pod %s/%s detected, but replica-set primary/secondary quorum health is not verified by an active adapter.", pod.Namespace, pod.Name),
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
				ReasonCode:                "PostgreSQLHealthUnverified",
				Category:                  "application",
				Severity:                  "Warning",
				Impact:                    string(ReadinessConditional),
				Explanation:               fmt.Sprintf("PostgreSQL pod %s/%s detected, but streaming replication lag and switchover health are not verified by an active adapter.", pod.Namespace, pod.Name),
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

	// Operation-specific K3s distribution & version verification (fail-closed on missing or contradictory evidence)
	if op == OperationUpgradeK3s {
		dist := ""
		if node.Lifecycle != nil {
			dist = strings.ToLower(strings.TrimSpace(node.Lifecycle.Kubernetes.Distribution))
		}
		kv := strings.TrimSpace(node.KubeletVersion)
		kvHasK3s := strings.Contains(strings.ToLower(kv), "+k3s")
		switch {
		case dist == "":
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                "K3sDistributionEvidenceMissing",
				Category:                  "capability",
				Severity:                  "Critical",
				Impact:                    string(ReadinessUnknown),
				Explanation:               fmt.Sprintf("Node %s lacks verified Kubernetes distribution lifecycle evidence; UpgradeK3s cannot be assumed eligible from version strings alone.", node.Name),
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.lifecycle",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Collect fresh node lifecycle distribution evidence confirming K3s before assessing UpgradeK3s.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		case dist != "k3s":
			code := "NonK3sDistribution"
			expl := fmt.Sprintf("Node %s reports Kubernetes distribution %q; UpgradeK3s applies only to K3s nodes.", node.Name, node.Lifecycle.Kubernetes.Distribution)
			if kvHasK3s {
				code = "K3sVersionContradictsDistribution"
				expl = fmt.Sprintf("Node %s reports distribution %q contradicting kubeletVersion %q.", node.Name, node.Lifecycle.Kubernetes.Distribution, kv)
			}
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                code,
				Category:                  "capability",
				Severity:                  "Critical",
				Impact:                    string(ReadinessUnsupported),
				Explanation:               expl,
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.lifecycle",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Use the provider- or distribution-specific upgrade workflow for this node.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		case kv == "" || !strictK3sVersionPattern.MatchString(kv):
			code := "K3sVersionContradictsDistribution"
			expl := fmt.Sprintf("Node %s reports K3s distribution but kubeletVersion %q is missing or not a valid semantic K3s version (expected vMAJOR.MINOR.PATCH+k3sN).", node.Name, kv)
			if kvHasK3s {
				code = "MalformedK3sVersionEvidence"
			}
			out.Findings = append(out.Findings, ReadinessFinding{
				ReasonCode:                code,
				Category:                  "capability",
				Severity:                  "Critical",
				Impact:                    string(ReadinessUnknown),
				Explanation:               expl,
				AffectedResources:         []string{nodeRef},
				EvidenceSource:            "node.lifecycle",
				EvidenceFreshness:         nodeFresh,
				ObservedAt:                in.InventoryObservedAt,
				Remediation:               "Verify kubelet semantic version and K3s distribution metadata before planning a K3s upgrade.",
				HumanInterventionRequired: true,
				AutoReassessable:          true,
			})
		}
	}

	out.Status = deriveNodeStatus(clusterFindings, out.Findings)
	out.TechnicalReadiness = deriveNodeStatus(techClusterFindings, out.Findings)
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

	makeSignal := func(adapter string, detected bool, stateOverride string, healthObservable, healthVerified, contractAvailable, contractSatisfied bool, contractStatus, health, freshness string, obs *time.Time, refs []string, summary string) ApplicationContractSignal {
		state := stateOverride
		if state == "" {
			state = observedOrNotDetected(detected)
		}
		if refs == nil {
			refs = []string{}
		}
		return ApplicationContractSignal{
			Adapter:                   adapter,
			State:                     state,
			Health:                    health,
			Detected:                  detected,
			HealthObservable:          healthObservable,
			HealthVerified:            healthVerified,
			ContractAvailable:         contractAvailable,
			ContractSatisfied:         contractSatisfied,
			ContractStatus:            contractStatus,
			EvidenceFreshness:         freshness,
			ObservedAt:                obs,
			AffectedResources:         refs,
			Summary:                   summary,
			HumanInterventionRequired: detected || state == "Unknown",
		}
	}

	if in.WorkloadInventory != nil {
		inv := in.WorkloadInventory
		for _, sys := range []StorageSystemEvidence{inv.StorageSystems.RookCeph, inv.StorageSystems.Longhorn} {
			if sys.System == "" {
				continue
			}
			switch sys.State {
			case "Observed":
				signals = append(signals, makeSignal(sys.System, true, "Observed", false, false, false, false, "DetectedHealthUnverified", "Unknown", invFresh, in.WorkloadInventoryObserved, append([]string(nil), sys.Resources...), sys.Summary))
			case "Unknown":
				signals = append(signals, makeSignal(sys.System, false, "Unknown", false, false, false, false, "Unknown", "Unknown", invFresh, in.WorkloadInventoryObserved, append([]string(nil), sys.Resources...), sys.Summary))
			default:
				signals = append(signals, makeSignal(sys.System, false, "NotDetected", false, false, false, false, "NotDetected", "NotApplicable", invFresh, in.WorkloadInventoryObserved, []string{}, sys.Summary))
			}
		}

		localPVRefs := []string{}
		for _, pv := range inv.PersistentVolumes {
			if pv.Local {
				localPVRefs = append(localPVRefs, "pv/"+pv.Name)
			}
		}
		if len(localPVRefs) > 0 {
			signals = append(signals, makeSignal("local-pv", true, "Observed", true, false, false, false, "Unsupported", "Unknown", invFresh, in.WorkloadInventoryObserved, localPVRefs, fmt.Sprintf("%d local PersistentVolume(s) detected; automated drain is unsupported without manual migration.", len(localPVRefs))))
		} else {
			signals = append(signals, makeSignal("local-pv", false, "NotDetected", true, false, false, false, "NotDetected", "NotApplicable", invFresh, in.WorkloadInventoryObserved, []string{}, "0 local PersistentVolume(s) observed."))
		}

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
		appendApp := func(adapter string, refs []string, statusIfFound, desc string) {
			if len(refs) > 0 {
				signals = append(signals, makeSignal(adapter, true, "Observed", false, false, false, false, statusIfFound, "Unknown", invFresh, in.WorkloadInventoryObserved, refs, fmt.Sprintf("%d %s detected via read-only inventory; application health unverified.", len(refs), desc)))
			} else {
				signals = append(signals, makeSignal(adapter, false, "NotDetected", false, false, false, false, "NotDetected", "NotApplicable", invFresh, in.WorkloadInventoryObserved, []string{}, fmt.Sprintf("0 %s detected.", desc)))
			}
		}
		appendApp("statefulset", stsRefs, "DetectedHealthUnverified", "StatefulSet(s)")
		appendApp("mongodb", mongoRefs, "DetectedHealthUnverified", "MongoDB workload(s)")
		appendApp("postgresql", pgRefs, "DetectedHealthUnverified", "PostgreSQL workload(s)")
		appendApp("host-network", hostNetRefs, "Unsupported", "hostNetwork workload(s)")
		appendApp("kubevirt", kvRefs, "Unsupported", "KubeVirt workload(s)")
	} else {
		for _, adapter := range []string{"rook-ceph", "longhorn", "local-pv", "statefulset", "mongodb", "postgresql", "host-network", "kubevirt"} {
			signals = append(signals, makeSignal(adapter, false, "Unknown", false, false, false, false, "Unknown", "Unknown", "Unknown", &now, []string{}, "Workload inventory unavailable; application dependencies are unknown."))
		}
	}

	gpuNodes := []string{}
	for _, n := range in.Nodes {
		if len(nodeGPUResources(n)) > 0 {
			gpuNodes = append(gpuNodes, "node/"+n.Name)
		}
	}
	if len(gpuNodes) > 0 {
		signals = append(signals, makeSignal("gpu-hardware", true, "Observed", true, false, false, false, "DetectedHealthUnverified", "Unknown", nodeFresh, in.InventoryObservedAt, gpuNodes, fmt.Sprintf("%d node(s) advertise GPU or accelerator resources.", len(gpuNodes))))
	} else {
		signals = append(signals, makeSignal("gpu-hardware", false, "NotDetected", true, false, false, false, "NotDetected", "NotApplicable", nodeFresh, in.InventoryObservedAt, []string{}, "0 node(s) advertise GPU or accelerator resources."))
	}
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

func operationExecutionConfiguration(op ReadinessOperation, catalog *MaintenancePolicyCatalog, fresh bool) string {
	if catalog == nil || !fresh || catalog.Capabilities == nil {
		return "Unknown"
	}
	caps := catalog.Capabilities
	switch op {
	case OperationDrainAndVerify:
		if caps.NodeMaintenance {
			return "Enabled"
		}
		return "Disabled"
	case OperationNodeReboot, OperationUpgradePackages, OperationUpgradeKernel:
		if caps.HostUpgrades {
			return "Enabled"
		}
		return "Disabled"
	case OperationUpgradeK3s:
		if caps.K3sUpgrade {
			return "Enabled"
		}
		return "Disabled"
	default:
		return "Unknown"
	}
}

func operationExecutionAuthorization(op ReadinessOperation, catalog *MaintenancePolicyCatalog, fresh bool) (string, bool) {
	supported, known := policyCatalogSupportsOperation(catalog, fresh, op)
	if !known {
		return "PolicyRequired", false
	}
	if supported {
		return "PolicyAuthorized", true
	}
	return "NotAuthorized", true
}

func policyCatalogSupportsOperation(catalog *MaintenancePolicyCatalog, fresh bool, op ReadinessOperation) (bool, bool) {
	if catalog == nil || !fresh {
		return false, false
	}
	if op == OperationUpgradeKernel || op == OperationNodeReboot {
		for _, entry := range catalog.Items {
			if entry.Suspended || !slices.Contains(entry.AllowedActions, UpgradePackages) || entry.Upgrade == nil || entry.Upgrade.Validate() != nil {
				continue
			}
			digest, err := entry.Upgrade.Digest()
			if err != nil || digest != entry.UpgradePlanDigest || entry.Upgrade.Reboot == RebootNever {
				continue
			}
			if op == OperationUpgradeKernel {
				if entry.Upgrade.SchemaVersion != 2 || entry.Upgrade.ArtifactMode != "OfflineArtifacts" || entry.Upgrade.ExpectedKernelVersion == "" || !slices.ContainsFunc(entry.Upgrade.Packages, func(pin PackagePin) bool { return isKernelPackage(pin.Name) }) {
					continue
				}
			}
			// Kernel installation and reboot are one signed UpgradePackages
			// lifecycle. These readiness rows describe the relevant policy
			// capability; they do not create a standalone reboot action.
			return true, true
		}
		return false, true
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

func combineClusterAndNodeStatus(clusterFindings []ReadinessFinding, nodes []NodeOperationReadiness, technical bool) ReadinessStatus {
	clusterStatus := deriveNodeStatus(clusterFindings, nil)
	if clusterStatus == ReadinessUnsupported || clusterStatus == ReadinessUnknown {
		return clusterStatus
	}
	if len(nodes) == 0 {
		return ReadinessUnknown
	}
	eligible, conditional, blocked, unknown, unsupported := 0, 0, 0, 0, 0
	for _, n := range nodes {
		st := n.Status
		if technical {
			st = n.TechnicalReadiness
		}
		switch st {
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

func aggregateOperationStatuses(ops []OperationReadiness, technical bool) ReadinessStatus {
	if len(ops) == 0 {
		return ReadinessUnknown
	}
	for _, op := range ops {
		if op.Operation == OperationDrainAndVerify {
			if technical {
				return op.TechnicalReadiness
			}
			return op.Status
		}
	}
	if technical {
		return ops[0].TechnicalReadiness
	}
	return ops[0].Status
}

func parseNodeAllocatable(n Node) (int64, int64, bool) {
	var cpuMilli, memBytes int64
	invalid := false
	if raw, ok := n.Allocatable["cpu"]; ok && raw != "" {
		q, err := resource.ParseQuantity(raw)
		if err != nil || q.Sign() < 0 {
			invalid = true
		} else {
			cpuMilli = q.MilliValue()
		}
	}
	if raw, ok := n.Allocatable["memory"]; ok && raw != "" {
		q, err := resource.ParseQuantity(raw)
		if err != nil || q.Sign() < 0 {
			invalid = true
		} else {
			memBytes = q.Value()
		}
	}
	return cpuMilli, memBytes, invalid
}

func parseNodeAllocatableAll(n Node) (int64, int64, map[string]int64, bool) {
	var cpuMilli, memBytes int64
	var other map[string]int64
	invalid := false
	for k, raw := range n.Allocatable {
		if raw == "" {
			continue
		}
		q, err := resource.ParseQuantity(raw)
		if err != nil || q.Sign() < 0 {
			invalid = true
			continue
		}
		switch k {
		case "cpu":
			cpuMilli = q.MilliValue()
		case "memory":
			memBytes = q.Value()
		default:
			if other == nil {
				other = map[string]int64{}
			}
			other[k] = q.Value()
		}
	}
	return cpuMilli, memBytes, other, invalid
}

// effectivePodRequests computes Kubernetes Pod effective CPU and memory requests.
func effectivePodRequests(pod PodObservation) (int64, int64, bool) {
	cpu, mem, _, invalid := effectivePodResourceRequests(pod)
	return cpu, mem, invalid
}

// effectivePodResourceRequests computes Kubernetes Pod effective requests using
// KEP-753 ordered init/sidecar accounting plus Pod spec.overhead:
//   - Init containers execute in order; restartable init containers (RestartPolicy=="Always"
//     or legacy Kind=="sidecar"|"restartable-init") remain running once started.
//   - initPeak[r] = max over init containers i of (runningSidecars[r] + init[i][r])
//   - steadyState[r] = sum(regular[r]) + sum(allSidecars[r])
//   - effective[r] = max(steadyState[r], initPeak[r]) + overhead[r]
//
// covering CPU, memory, ephemeral-storage, hugepages-*, GPU, and extended resources,
// failing closed (invalid=true) on any unparseable or negative quantity.
func effectivePodResourceRequests(pod PodObservation) (int64, int64, map[string]int64, bool) {
	var regCPU, regMem int64
	var runSidecarCPU, runSidecarMem int64
	var initPeakCPU, initPeakMem int64
	var regOther, runSidecarOther, initPeakOther map[string]int64
	invalid := false

	parseContainerReqs := func(reqs map[string]string) (int64, int64, map[string]int64) {
		var cCPU, cMem int64
		var cOther map[string]int64
		for resName, raw := range reqs {
			if raw == "" {
				continue
			}
			q, err := resource.ParseQuantity(raw)
			if err != nil || q.Sign() < 0 {
				invalid = true
				continue
			}
			switch resName {
			case "cpu":
				cCPU = q.MilliValue()
			case "memory":
				cMem = q.Value()
			default:
				if cOther == nil {
					cOther = map[string]int64{}
				}
				cOther[resName] = q.Value()
			}
		}
		return cCPU, cMem, cOther
	}

	// Pass 1: ordered init containers & native sidecars (KEP-753)
	for _, c := range pod.Containers {
		isSidecar := c.Kind == "sidecar" || c.Kind == "restartable-init" || (c.Kind == "init" && strings.EqualFold(c.RestartPolicy, "Always"))
		isConventionalInit := c.Kind == "init" && !isSidecar
		if !isSidecar && !isConventionalInit {
			continue
		}
		cCPU, cMem, cOther := parseContainerReqs(c.Requests)
		if isSidecar {
			runSidecarCPU += cCPU
			runSidecarMem += cMem
			if runSidecarCPU > initPeakCPU {
				initPeakCPU = runSidecarCPU
			}
			if runSidecarMem > initPeakMem {
				initPeakMem = runSidecarMem
			}
			for k, v := range cOther {
				if runSidecarOther == nil {
					runSidecarOther = map[string]int64{}
				}
				runSidecarOther[k] += v
				if initPeakOther == nil {
					initPeakOther = map[string]int64{}
				}
				if runSidecarOther[k] > initPeakOther[k] {
					initPeakOther[k] = runSidecarOther[k]
				}
			}
		} else {
			if runSidecarCPU+cCPU > initPeakCPU {
				initPeakCPU = runSidecarCPU + cCPU
			}
			if runSidecarMem+cMem > initPeakMem {
				initPeakMem = runSidecarMem + cMem
			}
			for k, v := range cOther {
				if initPeakOther == nil {
					initPeakOther = map[string]int64{}
				}
				if runSidecarOther[k]+v > initPeakOther[k] {
					initPeakOther[k] = runSidecarOther[k] + v
				}
			}
		}
	}

	// Pass 2: regular containers
	for _, c := range pod.Containers {
		if c.Kind != "container" {
			continue
		}
		cCPU, cMem, cOther := parseContainerReqs(c.Requests)
		regCPU += cCPU
		regMem += cMem
		for k, v := range cOther {
			if regOther == nil {
				regOther = map[string]int64{}
			}
			regOther[k] += v
		}
	}

	// Pass 3: Pod spec.overhead (RuntimeClass overhead)
	ovCPU, ovMem, ovOther := parseContainerReqs(pod.Overhead)

	effCPU := max(regCPU+runSidecarCPU, initPeakCPU) + ovCPU
	effMem := max(regMem+runSidecarMem, initPeakMem) + ovMem

	var other map[string]int64
	if len(regOther) > 0 || len(runSidecarOther) > 0 || len(initPeakOther) > 0 || len(ovOther) > 0 {
		other = map[string]int64{}
		keys := map[string]bool{}
		for k := range regOther {
			keys[k] = true
		}
		for k := range runSidecarOther {
			keys[k] = true
		}
		for k := range initPeakOther {
			keys[k] = true
		}
		for k := range ovOther {
			keys[k] = true
		}
		for k := range keys {
			other[k] = max(regOther[k]+runSidecarOther[k], initPeakOther[k]) + ovOther[k]
		}
	}
	return effCPU, effMem, other, invalid
}

func hasPlacementConstrainedPod(pods []NodePodEvidence) bool {
	for _, p := range pods {
		if p.RequiredNodeAffinity != "" || p.NodeSelector != "" || p.PodAntiAffinity != "" {
			return true
		}
	}
	return false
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
	case "OverlappingPDBs":
		return "Remove overlapping PodDisruptionBudget selectors so each pod matches at most one PDB."
	case "NodeLocalPersistentVolumePresent", "LocalPVPlacementUnknown":
		return "Back up and migrate local PV data or schedule an explicit operator-approved maintenance window."
	case "HostNetworkWorkloadOnTarget":
		return "Confirm host-port failover or drain manually during an approved maintenance window."
	case "NoEligibleDestinationNode", "RequiredNodeAffinityBlocksDrain", "TopologySpreadConstraintRequiresManualReview":
		return "Provision or uncordon a compatible peer worker node satisfying affinity, selector, topology-spread, and taint constraints."
	default:
		return "Review the affected resource and resolve the safety blocker before authorizing maintenance."
	}
}
