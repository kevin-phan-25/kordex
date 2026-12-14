package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// maxRejectionFindings bounds the response and audit payload for large fleets.
const maxRejectionFindings = 20

// rejectedStartAuditWindow suppresses byte-identical rejected-start audit events
// from the same actor, campaign and decision within this period so retry loops
// cannot grow the audit chain without bound. A different actor, campaign
// revision, or set of reasons always produces a new event.
const rejectedStartAuditWindow = "30 seconds"

// SafetyFinding is one actionable reason a campaign start was refused. Code is
// the same machine-readable reason reported by campaign preview.
type SafetyFinding struct {
	Code        string `json:"code"`
	ClusterID   string `json:"clusterId,omitempty"`
	ClusterName string `json:"clusterName,omitempty"`
	NodeName    string `json:"nodeName,omitempty"`
	Explanation string `json:"explanation"`
	Remediation string `json:"remediation"`
}

// CampaignRejection is returned when Hub-side safety evaluation refuses to
// snapshot or start a campaign. It wraps the pre-existing sentinel (ErrInvalid or
// ErrStale) so status-code mapping and errors.Is callers are unchanged.
type CampaignRejection struct {
	cause         error
	action        string
	phase         string
	revision      int64
	Findings      []SafetyFinding
	Omitted       int
	AuditRecorded bool
}

func (e *CampaignRejection) Error() string { return "campaign start rejected by safety evaluation" }
func (e *CampaignRejection) Unwrap() error { return e.cause }

type reasonGuidance struct{ explanation, remediation string }

// Hub-side campaign preflight reasons. These are the codes assessCampaignTargets
// already emits; no new safety state is introduced here.
var campaignReasonGuidance = map[string]reasonGuidance{
	"ClusterInventoryStale":                {"The Hub has no fresh inventory for this cluster, which means the Agent is disconnected or has stopped reporting. The Hub will not plan destructive work from stale data.", "Restore the Agent's outbound relay connection and wait for a fresh inventory report, then preview and start again."},
	"PolicyCatalogStale":                   {"The cluster's maintenance policy catalog is not fresh, so the Hub cannot confirm the policy that governs this node.", "Confirm the Agent and Operator are connected and reporting; the catalog refreshes automatically once they reconnect."},
	"OperatorCapabilitiesStale":            {"The local Operator has not recently reported its capabilities, so the Hub cannot confirm it can enforce node maintenance safely.", "Check that the Operator pod is Ready and connected, then retry after it reports."},
	"ClusterIdentityUnknown":               {"The cluster has not reported a verified identity.", "Complete or repair cluster enrollment before starting a campaign."},
	"NoNodesReported":                      {"The cluster has not reported any nodes.", "Wait for the first inventory report or check the Agent's connection."},
	"NodeLabelsUnknown":                    {"The Agent has not reported node labels, so the node selector cannot be evaluated.", "Wait for a complete inventory report or upgrade the Agent."},
	"NodeNotReady":                         {"The target node is not Ready.", "Recover the node before maintenance; Kordex does not drain nodes that are already unhealthy."},
	"NodeSelectorMismatch":                 {"The node does not match the campaign node selector.", "Adjust the campaign selector or choose a different node."},
	"ControlPlaneExcluded":                 {"Control-plane nodes are excluded from this action.", "Select worker nodes, or use an action that supports control-plane nodes."},
	"PolicyBindingMissing":                 {"No maintenance policy is bound to this cluster for the selected action.", "Bind a MaintenancePolicy to the cluster and update the campaign policy reference."},
	"PolicySuspended":                      {"The referenced maintenance policy is suspended.", "Resume the policy on the cluster or reference a different policy."},
	"PolicyIdentityMismatch":               {"The policy UID or generation in the campaign no longer matches the cluster policy.", "Re-select the policy in the draft so it references the current generation."},
	"PolicySelectorInvalid":                {"The policy node selector is invalid.", "Correct the MaintenancePolicy node selector on the cluster."},
	"PolicySelectorMismatch":               {"The node is not selected by the maintenance policy.", "Choose a node the policy covers, or update the policy through the cluster owner."},
	"LocalOperatorRBACIncomplete":          {"The local Operator reports it lacks permissions required for this action.", "Grant the documented Operator permissions on the cluster and retry."},
	"LocalUpgradeExecutorUnavailable":      {"The local upgrade executor is not available on this cluster.", "Enable the required local executor or choose a supported action."},
	"LocalGKENodePoolAdapterUnavailable":   {"The local GKE node-pool adapter is not available.", "Enable the adapter on the cluster or choose another action."},
	"ProviderAdapterUnavailable":           {"The provider adapter required by this plan is not available.", "Enable the provider adapter or choose another action."},
	"ProviderPlanInvalid":                  {"The provider upgrade plan is invalid.", "Regenerate the plan and update the draft."},
	"ProviderPlanDigestMismatch":           {"The provider plan changed since it was reviewed.", "Review the current plan and update the draft."},
	"ProviderTargetIdentityMismatch":       {"The provider target identity does not match the cluster.", "Verify the plan targets this cluster and regenerate it."},
	"UpgradePlanInvalid":                   {"The upgrade plan is invalid.", "Regenerate the plan and update the draft."},
	"UpgradePlanDigestMismatch":            {"The upgrade plan changed since it was reviewed.", "Review the current plan and update the draft."},
	"UpgradePlanOSIdentityMismatch":        {"The node operating system differs from the plan.", "Regenerate the plan for the node's current OS."},
	"CoveredByGKENodePoolTarget":           {"This node is covered by a GKE node-pool target in the same campaign.", "Remove the duplicate host target."},
	"GKENodePoolSelectorMustCoverAllNodes": {"A GKE node-pool upgrade must select every node in the pool.", "Widen the selector to cover the whole pool."},
}

const (
	defaultRejectionExplanation = "The Hub safety evaluation blocked this campaign start."
	defaultRejectionRemediation = "Run a campaign preview to review the blocking reasons, resolve them, and start again."
)

func newSafetyFinding(n CampaignPreviewNode) SafetyFinding {
	g, ok := campaignReasonGuidance[n.Reason]
	if !ok {
		g = reasonGuidance{defaultRejectionExplanation, defaultRejectionRemediation}
	}
	f := SafetyFinding{Code: n.Reason, ClusterID: n.ClusterID, ClusterName: n.ClusterName, Explanation: g.explanation, Remediation: g.remediation}
	if n.Node != nil {
		f.NodeName = n.Node.Name
	}
	return f
}

// newCampaignRejection builds a bounded, de-duplicated rejection from the
// assessed nodes. Only reasons already produced by preview are included.
func newCampaignRejection(cause error, nodes []CampaignPreviewNode, includeNonBlocking bool) *CampaignRejection {
	seen := map[string]bool{}
	rej := &CampaignRejection{cause: cause, Findings: make([]SafetyFinding, 0, len(nodes))}
	ordered := make([]CampaignPreviewNode, 0, len(nodes))
	for _, n := range nodes {
		if n.Blocking {
			ordered = append(ordered, n)
		}
	}
	if includeNonBlocking {
		for _, n := range nodes {
			if !n.Blocking {
				ordered = append(ordered, n)
			}
		}
	}
	for _, n := range ordered {
		if n.Reason == "" {
			continue
		}
		f := newSafetyFinding(n)
		key := f.Code + "|" + f.ClusterID + "|" + f.NodeName
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(rej.Findings) >= maxRejectionFindings {
			rej.Omitted++
			continue
		}
		rej.Findings = append(rej.Findings, f)
	}
	return rej
}

func (e *CampaignRejection) digest() string {
	codes := make([]string, 0, len(e.Findings))
	for _, f := range e.Findings {
		codes = append(codes, f.Code+"|"+f.ClusterID+"|"+f.NodeName)
	}
	sort.Strings(codes)
	sum := sha256.Sum256([]byte(strings.Join(codes, "\n")))
	return hex.EncodeToString(sum[:])
}

// auditRejectedStart records an authenticated, safety-rejected start attempt in
// its own transaction (the start transaction is rolled back, so nothing started).
// It never changes campaign state, creates operations, or alters the rejection;
// failures are reported through AuditRecorded.
func (s *Store) auditRejectedStart(ctx context.Context, org, id, actor, request string, rej *CampaignRejection) {
	if rej.revision <= 0 || rej.phase == "" || rej.action == "" {
		return
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return
	}
	clusters := map[string]bool{}
	evidence := map[string][]string{}
	reasons := make([]map[string]string, 0, len(rej.Findings))
	for _, f := range rej.Findings {
		r := map[string]string{"code": f.Code}
		if f.ClusterID != "" {
			r["clusterId"] = f.ClusterID
			clusters[f.ClusterID] = true
		}
		if f.NodeName != "" {
			r["nodeName"] = f.NodeName
		}
		reasons = append(reasons, r)
		switch f.Code {
		case "ClusterInventoryStale":
			evidence["inventoryStaleClusterIds"] = append(evidence["inventoryStaleClusterIds"], f.ClusterID)
		case "PolicyCatalogStale":
			evidence["policyCatalogStaleClusterIds"] = append(evidence["policyCatalogStaleClusterIds"], f.ClusterID)
		case "OperatorCapabilitiesStale":
			evidence["operatorCapabilitiesStaleClusterIds"] = append(evidence["operatorCapabilitiesStaleClusterIds"], f.ClusterID)
		}
	}
	clusterIDs := make([]string, 0, len(clusters))
	for id := range clusters {
		clusterIDs = append(clusterIDs, id)
	}
	sort.Strings(clusterIDs)
	cause := "invalid_campaign"
	if errors.Is(rej.cause, ErrStale) {
		cause = "stale_report"
	}
	digest := rej.digest()
	var duplicate bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE organization_id=$1 AND action='campaign.start_rejected' AND resource_id=$2 AND actor=$3 AND occurred_at > now()-$4::interval AND metadata->>'decisionDigest'=$5 AND (metadata->>'campaignRevision')::bigint=$6)`, org, id, actor, rejectedStartAuditWindow, digest, rej.revision).Scan(&duplicate); err != nil {
		return
	}
	if duplicate {
		rej.AuditRecorded = true
		return
	}
	metadata, err := json.Marshal(map[string]any{
		"lifecycle":        "Rejected",
		"decision":         "Rejected",
		"requested":        true,
		"authorized":       false,
		"started":          false,
		"executed":         false,
		"requestedAction":  rej.action,
		"campaignRevision": rej.revision,
		"campaignPhase":    rej.phase,
		"reasons":          reasons,
		"omittedReasons":   rej.Omitted,
		"clusterIds":       clusterIDs,
		"evidence":         evidence,
		"responseError":    cause,
		"decisionDigest":   digest,
		"correlationId":    request,
	})
	if err != nil {
		return
	}
	if err = audit(ctx, tx, org, actor, "campaign.start_rejected", id, request, json.RawMessage(metadata)); err != nil {
		return
	}
	if err = tx.Commit(ctx); err == nil {
		rej.AuditRecorded = true
	}
}
