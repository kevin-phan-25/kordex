package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"k8s.io/apimachinery/pkg/labels"

	"kordex.local/api/campaign"
	"kordex.local/api/protocol"
)

type Campaign struct {
	ID                           string        `json:"id"`
	OrganizationID               string        `json:"organizationId"`
	Spec                         campaign.Spec `json:"spec"`
	Phase                        string        `json:"phase"`
	Reason                       string        `json:"reason"`
	Revision                     int64         `json:"revision"`
	PlanGeneration               int64         `json:"planGeneration"`
	Stage                        int           `json:"stage"`
	ApprovalEpoch                int64         `json:"approvalEpoch"`
	ApprovalRevalidationRequired bool          `json:"approvalRevalidationRequired"`
	SnapshotDigest               string        `json:"snapshotDigest"`
	CreatedBy                    string        `json:"createdBy"`
	FailedBaseline               int           `json:"failedBaseline"`
	CompletedBaseline            int           `json:"completedBaseline"`
	TerminalAfterStop            string        `json:"terminalAfterStop"`
	CreatedAt                    time.Time     `json:"createdAt"`
	UpdatedAt                    time.Time     `json:"updatedAt"`
	Progress                     Progress      `json:"progress"`
}
type Progress struct {
	Total               int `json:"total"`
	Pending             int `json:"pending"`
	Active              int `json:"active"`
	RetryWaiting        int `json:"retryWaiting"`
	Succeeded           int `json:"succeeded"`
	Failed              int `json:"failed"`
	Cancelled           int `json:"cancelled"`
	CompletedAttempts   int `json:"completedAttempts"`
	FailedAttempts      int `json:"failedAttempts"`
	ConsecutiveFailures int `json:"consecutiveFailures"`
}
type CampaignTarget struct {
	ID            string          `json:"id"`
	Snapshot      campaign.Target `json:"snapshot"`
	State         string          `json:"state"`
	Reason        string          `json:"reason"`
	Attempts      int             `json:"attempts"`
	Failures      int             `json:"failures"`
	NextAttemptAt time.Time       `json:"nextAttemptAt"`
}
type CampaignPreview struct {
	Targets        []campaign.Target     `json:"targets"`
	Nodes          []CampaignPreviewNode `json:"nodes"`
	SnapshotDigest string                `json:"snapshotDigest,omitempty"`
	StageCounts    [4]int                `json:"stageCounts"`
	BlockedCount   int                   `json:"blockedCount"`
	StartAllowed   bool                  `json:"startAllowed"`
	ObservedAt     time.Time             `json:"observedAt"`
}
type CampaignEvent struct {
	ID        int64           `json:"id"`
	Revision  int64           `json:"revision"`
	Actor     string          `json:"actor"`
	Kind      string          `json:"kind"`
	Details   json.RawMessage `json:"details"`
	CreatedAt time.Time       `json:"createdAt"`
}
type Approval struct {
	ID               string     `json:"id"`
	Stage            int        `json:"stage"`
	PlanGeneration   int64      `json:"planGeneration"`
	Epoch            int64      `json:"epoch"`
	Digest           string     `json:"digest"`
	Actor            string     `json:"actor"`
	Decision         string     `json:"decision"`
	CreatedAt        time.Time  `json:"createdAt"`
	ExpiresAt        time.Time  `json:"expiresAt"`
	Status           string     `json:"status"`
	RevokedAt        *time.Time `json:"revokedAt,omitempty"`
	RevokedBy        string     `json:"revokedBy,omitempty"`
	RevocationReason string     `json:"revocationReason,omitempty"`
}

const campaignColumns = "id,organization_id,spec,phase,reason,revision,plan_generation,stage,approval_epoch,approval_revalidation_required,snapshot_digest,created_by,failed_baseline,completed_baseline,terminal_after_stop,created_at,updated_at"

func scanCampaign(row pgx.Row) (Campaign, error) {
	var c Campaign
	var spec []byte
	err := row.Scan(&c.ID, &c.OrganizationID, &spec, &c.Phase, &c.Reason, &c.Revision, &c.PlanGeneration, &c.Stage, &c.ApprovalEpoch, &c.ApprovalRevalidationRequired, &c.SnapshotDigest, &c.CreatedBy, &c.FailedBaseline, &c.CompletedBaseline, &c.TerminalAfterStop, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(spec, &c.Spec); err != nil {
		return c, err
	}
	c.Spec.Limits = c.Spec.Limits.WithDefaults()
	return c, nil
}
func getCampaignTx(ctx context.Context, tx pgx.Tx, org, id string) (Campaign, error) {
	c, err := scanCampaign(tx.QueryRow(ctx, "SELECT "+campaignColumns+" FROM campaigns WHERE organization_id=$1 AND id=$2 FOR UPDATE", org, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}
func campaignEvent(ctx context.Context, tx pgx.Tx, c *Campaign, actor, kind, request string, details any) error {
	data, err := json.Marshal(details)
	if err != nil {
		return err
	}
	spec, err := json.Marshal(c.Spec)
	if err != nil {
		return err
	}
	c.Revision++
	err = tx.QueryRow(ctx, `UPDATE campaigns SET spec=$3,phase=$4,reason=$5,revision=$6,plan_generation=$7,stage=$8,approval_epoch=$9,approval_revalidation_required=$10,snapshot_digest=$11,failed_baseline=$12,completed_baseline=$13,terminal_after_stop=$14,updated_at=now() WHERE organization_id=$1 AND id=$2 RETURNING updated_at`, c.OrganizationID, c.ID, string(spec), c.Phase, c.Reason, c.Revision, c.PlanGeneration, c.Stage, c.ApprovalEpoch, c.ApprovalRevalidationRequired, c.SnapshotDigest, c.FailedBaseline, c.CompletedBaseline, c.TerminalAfterStop).Scan(&c.UpdatedAt)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO campaign_events(campaign_id,organization_id,revision,actor,kind,details,request_id) VALUES ($1,$2,$3,$4,$5,$6,$7)", c.ID, c.OrganizationID, c.Revision, actor, kind, string(data), request); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE organization_limits SET next_tick_at=now() WHERE organization_id=$1", c.OrganizationID); err != nil {
		return err
	}
	if strings.HasPrefix(kind, "approval_") || kind == "approve" || kind == "reject" {
		return audit(ctx, tx, c.OrganizationID, actor, "campaign."+kind, c.ID, request, json.RawMessage(data))
	}
	return audit(ctx, tx, c.OrganizationID, actor, "campaign."+kind, c.ID, request)
}
func (s *Store) CreateCampaign(ctx context.Context, org, id string, spec campaign.Spec, actor, request string) (Campaign, error) {
	normalized, err := spec.Normalize()
	if err != nil || !protocol.ValidUUID(id) {
		return Campaign{}, ErrInvalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return Campaign{}, err
	}
	existing, err := getCampaignTx(ctx, tx, org, id)
	if err == nil {
		a, err := json.Marshal(existing.Spec)
		if err != nil {
			return existing, err
		}
		b, err := json.Marshal(normalized)
		if err != nil {
			return existing, err
		}
		if string(a) != string(b) {
			return existing, ErrConflict
		}
		return existing, tx.Commit(ctx)
	}
	if !errors.Is(err, ErrNotFound) {
		return Campaign{}, err
	}
	data, err := json.Marshal(normalized)
	if err != nil {
		return Campaign{}, err
	}
	c, err := scanCampaign(tx.QueryRow(ctx, "INSERT INTO campaigns(id,organization_id,spec,created_by,revision) VALUES ($1,$2,$3,$4,0) RETURNING "+campaignColumns, id, org, string(data), actor))
	if err != nil {
		return c, classify(err)
	}
	if err = campaignEvent(ctx, tx, &c, actor, "created", request, map[string]any{"planGeneration": c.PlanGeneration}); err != nil {
		return c, err
	}
	return c, tx.Commit(ctx)
}
func (s *Store) UpdateCampaign(ctx context.Context, org, id string, revision int64, spec campaign.Spec, actor, request string) (Campaign, error) {
	normalized, err := spec.Normalize()
	if err != nil {
		return Campaign{}, ErrInvalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return Campaign{}, err
	}
	c, err := getCampaignTx(ctx, tx, org, id)
	if err != nil {
		return c, err
	}
	if c.Revision != revision || c.Phase != "Draft" {
		return c, ErrConflict
	}
	c.Spec = normalized
	c.PlanGeneration++
	if err = campaignEvent(ctx, tx, &c, actor, "plan_updated", request, map[string]any{"planGeneration": c.PlanGeneration}); err != nil {
		return c, err
	}
	return c, tx.Commit(ctx)
}

type CampaignPreviewNode struct {
	ClusterID   string         `json:"clusterId"`
	ClusterName string         `json:"clusterName"`
	Node        *protocol.Node `json:"node,omitempty"`
	Selected    bool           `json:"selected"`
	Blocking    bool           `json:"blocking"`
	Reason      string         `json:"reason"`
	Action      string         `json:"action,omitempty"`
	Stage       *int           `json:"stage,omitempty"`
}

type campaignAssessment struct {
	nodes   []CampaignPreviewNode
	targets []campaign.Target
	digest  string
}

func assessCampaignTargets(ctx context.Context, tx pgx.Tx, org string, spec campaign.Spec) (campaignAssessment, error) {
	for _, scope := range []struct {
		table string
		ids   []string
	}{{"clusters", spec.Selection.ClusterIDs}, {"fleets", spec.Selection.FleetIDs}, {"sites", spec.Selection.SiteIDs}} {
		if len(scope.ids) == 0 {
			continue
		}
		var count int
		activePredicate := ""
		if scope.table == "clusters" {
			activePredicate = " AND registration_retired_at IS NULL"
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+scope.table+" WHERE organization_id=$1 AND id=ANY($2::uuid[])"+activePredicate, org, scope.ids).Scan(&count); err != nil {
			return campaignAssessment{}, err
		}
		if count != len(scope.ids) {
			return campaignAssessment{}, ErrNotFound
		}
	}
	rows, err := tx.Query(ctx, `SELECT c.id,c.name,c.provider,c.cluster_uid,c.fleet_id,c.site_id,n.uid,n.inventory,c.maintenance_policy_catalog,c.workload_inventory,
 coalesce(c.maintenance_policy_catalog_observed_at>now()-interval '90 seconds',false),
 coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false),
 coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND c.observed_at>now()-interval '90 seconds',false)
 FROM clusters c LEFT JOIN nodes n ON n.cluster_id=c.id AND n.present WHERE c.organization_id=$1 AND c.registration_retired_at IS NULL AND ($2::uuid[] IS NULL OR c.id=ANY($2)) AND ($3::uuid[] IS NULL OR c.fleet_id=ANY($3)) AND ($4::uuid[] IS NULL OR c.site_id=ANY($4)) ORDER BY c.site_id,c.id,n.uid LIMIT 20001`, org, nilIfEmpty(spec.Selection.ClusterIDs), nilIfEmpty(spec.Selection.FleetIDs), nilIfEmpty(spec.Selection.SiteIDs))
	if err != nil {
		return campaignAssessment{}, err
	}
	defer rows.Close()
	bindings := map[string]campaign.PolicyBinding{}
	for _, binding := range spec.Policies {
		bindings[binding.ClusterID] = binding
	}
	type policyCatalogState struct {
		entries      map[string]protocol.MaintenancePolicyCatalogEntry
		capabilities *protocol.OperatorCapabilities
		reason       string
	}
	catalogs := map[string]policyCatalogState{}
	workloadInventories := map[string]campaignWorkloadInventoryState{}
	observedAt := time.Now().UTC()
	providerTargets := map[string]struct{}{}
	type providerPoolCoverage struct {
		clusterID, nodePool string
		selectedNodes       int
		totalNodes          int
		representativeUID   string
	}
	providerPools := map[string]*providerPoolCoverage{}
	nodeSelector, err := labels.Parse(spec.Selection.NodeSelector)
	if err != nil {
		return campaignAssessment{}, ErrInvalid
	}
	assessment := campaignAssessment{nodes: []CampaignPreviewNode{}, targets: []campaign.Target{}}
	scanned := 0
	for rows.Next() {
		scanned++
		if scanned > 20000 {
			return campaignAssessment{}, ErrInvalid
		}
		var target campaign.Target
		var finding CampaignPreviewNode
		var uid, nodeUID *string
		var clusterProvider string
		var data, catalogData, workloadData []byte
		var catalogFresh, workloadFresh, fresh bool
		if err = rows.Scan(&target.ClusterID, &finding.ClusterName, &clusterProvider, &uid, &target.FleetID, &target.SiteID, &nodeUID, &data, &catalogData, &workloadData, &catalogFresh, &workloadFresh, &fresh); err != nil {
			return campaignAssessment{}, err
		}
		finding.ClusterID = target.ClusterID
		if nodeUID == nil {
			finding.Blocking = true
			finding.Reason = "NoNodesReported"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		if err = json.Unmarshal(data, &target.Node); err != nil {
			return campaignAssessment{}, ErrStale
		}
		node := target.Node
		finding.Node = &node
		if target.Node.ControlPlane && spec.Action != protocol.UpgradeK3s {
			finding.Reason = "ControlPlaneExcluded"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		if spec.Selection.NodeSelector != "" && target.Node.Labels == nil {
			finding.Blocking = true
			finding.Reason = "NodeLabelsUnknown"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		if !nodeSelector.Matches(labels.Set(target.Node.Labels)) {
			finding.Reason = "NodeSelectorMismatch"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		finding.Selected = true
		if !fresh {
			finding.Blocking = true
			finding.Reason = "ClusterInventoryStale"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		if uid == nil {
			finding.Blocking = true
			finding.Reason = "ClusterIdentityUnknown"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		if !target.Node.Ready {
			finding.Blocking = true
			finding.Reason = "NodeNotReady"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		if spec.Action == protocol.UpgradeK3s && target.Node.Unschedulable {
			finding.Blocking = true
			finding.Reason = "K3sTargetAlreadyCordoned"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		binding, ok := bindings[target.ClusterID]
		if !ok {
			finding.Blocking = true
			finding.Reason = "PolicyBindingMissing"
			assessment.nodes = append(assessment.nodes, finding)
			continue
		}
		target.ClusterUID = *uid
		target.Policy = binding.Policy
		if spec.Action != campaign.UpgradeFleet {
			target.PlanDigest = binding.PlanDigest
		}
		{
			if !catalogFresh || len(catalogData) == 0 {
				finding.Blocking = true
				finding.Reason = "PolicyCatalogStale"
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			state, loaded := catalogs[target.ClusterID]
			if !loaded {
				var catalog protocol.MaintenancePolicyCatalog
				if err = json.Unmarshal(catalogData, &catalog); err != nil || catalog.Items == nil {
					state.reason = "PolicyCatalogInvalid"
				} else {
					state.entries = make(map[string]protocol.MaintenancePolicyCatalogEntry, len(catalog.Items))
					state.capabilities = catalog.Capabilities
					for _, item := range catalog.Items {
						if _, duplicate := state.entries[item.Policy.Name]; duplicate {
							state.reason = "PolicyCatalogInvalid"
							break
						}
						state.entries[item.Policy.Name] = item
					}
				}
				catalogs[target.ClusterID] = state
			}
			if state.reason != "" {
				finding.Blocking = true
				finding.Reason = state.reason
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			upgradeAction := spec.Action == protocol.UpgradePackages || spec.Action == protocol.UpgradeNodePool || spec.Action == protocol.UpgradeK3s || spec.Action == campaign.UpgradeFleet
			maintenanceCapabilityRequired := upgradeAction || spec.Action == protocol.DrainAndVerify
			if maintenanceCapabilityRequired && (state.capabilities == nil || !state.capabilities.Fresh(time.Now().UTC())) {
				finding.Blocking = true
				finding.Reason = "OperatorCapabilitiesStale"
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			if spec.Action == protocol.UpgradePackages && !state.capabilities.HostUpgrades || spec.Action == protocol.UpgradeNodePool && !state.capabilities.GKENodePoolUpgrade || spec.Action == protocol.UpgradeK3s && !state.capabilities.K3sUpgrade {
				finding.Blocking = true
				if spec.Action == protocol.UpgradePackages {
					finding.Reason = "LocalUpgradeExecutorUnavailable"
				} else if spec.Action == protocol.UpgradeNodePool {
					finding.Reason = "LocalGKENodePoolAdapterUnavailable"
				} else {
					finding.Reason = "LocalK3sExecutorUnavailable"
				}
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			if (spec.Action == protocol.DrainAndVerify || spec.Action == protocol.UpgradePackages || spec.Action == protocol.UpgradeK3s) && !state.capabilities.NodeMaintenance {
				finding.Blocking = true
				finding.Reason = "LocalOperatorRBACIncomplete"
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			entry, found := state.entries[binding.Policy.Name]
			if !found || entry.Policy != binding.Policy {
				finding.Blocking = true
				finding.Reason = "PolicyIdentityMismatch"
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			if entry.Suspended {
				finding.Blocking = true
				finding.Reason = "PolicySuspended"
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			targetAction := spec.Action
			if spec.Action == campaign.UpgradeFleet {
				var reason string
				targetAction, target.PlanDigest, reason = resolveFleetUpgrade(entry, clusterProvider, finding.ClusterName, target.Node, *state.capabilities, binding.PlanDigest)
				if reason != "" {
					finding.Blocking = true
					finding.Reason = reason
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				target.Action = targetAction
			}
			if campaignActionNeedsWorkloadSafety(targetAction) {
				state, loaded := workloadInventories[target.ClusterID]
				if !loaded {
					state = loadCampaignWorkloadInventory(workloadData, workloadFresh, observedAt)
					workloadInventories[target.ClusterID] = state
				}
				reason := state.reason
				if reason == "" {
					reason = campaignWorkloadSafetyBlocker(state, target.Node)
				}
				if reason != "" {
					finding.Blocking = true
					finding.Reason = reason
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
			}
			policyTarget := protocol.EvaluateMaintenanceTarget(entry.NodeSelector, target.Node.Labels)
			if policyTarget.ReasonCode == "InvalidNodeSelector" {
				finding.Blocking = true
				finding.Reason = "PolicySelectorInvalid"
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			if !policyTarget.Allowed {
				finding.Selected = false
				finding.Blocking = spec.Action == protocol.UpgradeK3s
				finding.Reason = "PolicySelectorMismatch"
				if spec.Action == protocol.UpgradeK3s {
					finding.Reason = "K3sPolicyDoesNotCoverWholeCluster"
				}
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			protection := protocol.EvaluateProtectedNode(entry.ProtectedNodeSelector, target.Node.Labels)
			if !protection.Allowed {
				finding.Blocking = true
				finding.Reason = protection.ReasonCode
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			actionDecision := protocol.EvaluateMaintenanceAction(entry.Policy.Generation, entry.AllowedActions, targetAction)
			if !actionDecision.Allowed {
				finding.Blocking = true
				finding.Reason = actionDecision.ReasonCode
				assessment.nodes = append(assessment.nodes, finding)
				continue
			}
			if targetAction == protocol.UpgradePackages {
				if entry.Upgrade == nil || entry.UpgradePlanInvalid {
					finding.Blocking = true
					finding.Reason = "UpgradePlanInvalid"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				if entry.UpgradePlanDigest != target.PlanDigest {
					finding.Blocking = true
					finding.Reason = "UpgradePlanDigestMismatch"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				digest, digestErr := entry.Upgrade.Digest()
				if digestErr != nil || digest != entry.UpgradePlanDigest {
					finding.Blocking = true
					finding.Reason = "UpgradePlanInvalid"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				if !entry.Upgrade.MatchesNodeOS(target.Node) {
					finding.Blocking = true
					finding.Reason = "UpgradePlanOSIdentityMismatch"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				finding.Action = targetAction
			} else if targetAction == protocol.UpgradeNodePool {
				if entry.ProviderUpgrade == nil || entry.ProviderPlanInvalid {
					finding.Blocking = true
					finding.Reason = "ProviderPlanInvalid"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				if entry.ProviderPlanDigest != target.PlanDigest {
					finding.Blocking = true
					finding.Reason = "ProviderPlanDigestMismatch"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				digest, digestErr := entry.ProviderUpgrade.Digest()
				if digestErr != nil || digest != entry.ProviderPlanDigest {
					finding.Blocking = true
					finding.Reason = "ProviderPlanInvalid"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				if entry.ProviderUpgrade.Provider != "gke" {
					finding.Blocking = true
					finding.Reason = "ProviderAdapterUnavailable"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				if !entry.ProviderUpgrade.MatchesInventory(clusterProvider, finding.ClusterName, target.Node) {
					finding.Blocking = true
					finding.Reason = "ProviderTargetIdentityMismatch"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				finding.Action = targetAction
				poolReference, _ := entry.ProviderUpgrade.GKENodePool()
				providerKey := target.ClusterID + "/" + entry.ProviderUpgrade.Resource
				coverage := providerPools[providerKey]
				if coverage == nil {
					coverage = &providerPoolCoverage{clusterID: target.ClusterID, nodePool: poolReference.NodePool}
					providerPools[providerKey] = coverage
				}
				coverage.selectedNodes++
				if _, exists := providerTargets[providerKey]; exists {
					finding.Reason = "CoveredByGKENodePoolTarget"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				providerTargets[providerKey] = struct{}{}
				coverage.representativeUID = target.Node.UID
			} else if targetAction == protocol.UpgradeK3s {
				if entry.K3sUpgrade == nil || entry.K3sUpgradePlanInvalid || entry.K3sUpgradePlanDigest == "" {
					finding.Blocking = true
					finding.Reason = "K3sPlanInvalid"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				digest, digestErr := entry.K3sUpgrade.Digest()
				if digestErr != nil || digest != entry.K3sUpgradePlanDigest || digest != target.PlanDigest {
					finding.Blocking = true
					finding.Reason = "K3sPlanDigestMismatch"
					assessment.nodes = append(assessment.nodes, finding)
					continue
				}
				// A full cluster inventory is attached to every target in the signed
				// snapshot. The scheduler refreshes these values before each issued
				// operation because completed server upgrades intentionally change
				// the control-plane version set before worker operations are signed.
				target.K3sTransition = &protocol.K3sUpgradeTransition{
					NodeRole: roleForK3sNode(target.Node), CurrentNodeVersion: target.Node.KubeletVersion,
					TargetVersion: entry.K3sUpgrade.TargetVersion,
				}
				finding.Action = targetAction
			} else {
				finding.Action = targetAction
			}
		}
		assessment.targets = append(assessment.targets, target)
		assessment.nodes = append(assessment.nodes, finding)
		if len(assessment.targets) > campaign.MaxTargets {
			return campaignAssessment{}, ErrInvalid
		}
	}
	if err = rows.Err(); err != nil {
		return campaignAssessment{}, err
	}
	// A pgx transaction has one connection: finish streaming inventory before
	// issuing coverage reads, retaining the same transactional snapshot.
	rows.Close()
	for _, coverage := range providerPools {
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM nodes WHERE cluster_id=$1 AND present AND inventory->'labels'->>'cloud.google.com/gke-nodepool'=$2`, coverage.clusterID, coverage.nodePool).Scan(&coverage.totalNodes); err != nil {
			return campaignAssessment{}, err
		}
		if coverage.totalNodes == 0 || coverage.selectedNodes != coverage.totalNodes {
			for i := range assessment.nodes {
				finding := &assessment.nodes[i]
				if finding.Node != nil && finding.Node.UID == coverage.representativeUID {
					finding.Blocking = true
					finding.Reason = "GKENodePoolSelectorMustCoverAllNodes"
				}
			}
		}
	}
	if spec.Action == protocol.UpgradeK3s {
		inventories := map[string][]protocol.Node{}
		expectedByCluster := map[string]map[string]campaign.Target{}
		for _, target := range assessment.targets {
			if expectedByCluster[target.ClusterID] == nil {
				expectedByCluster[target.ClusterID] = map[string]campaign.Target{}
			}
			expectedByCluster[target.ClusterID][target.Node.UID] = target
		}
		for clusterID := range expectedByCluster {
			live, inventoryErr := freshK3sNodeInventory(ctx, tx, clusterID)
			if inventoryErr != nil {
				return campaignAssessment{}, inventoryErr
			}
			if len(live) != len(expectedByCluster[clusterID]) {
				return campaignAssessment{}, ErrStale
			}
			inventories[clusterID] = live
			for _, node := range live {
				planned, ok := expectedByCluster[clusterID][node.UID]
				if !ok || planned.Node.Name != node.Name || planned.Node.ControlPlane != node.ControlPlane || planned.Node.Ready != node.Ready || planned.Node.Unschedulable != node.Unschedulable || planned.Node.KubeletVersion != node.KubeletVersion {
					return campaignAssessment{}, ErrStale
				}
			}
		}
		for i := range assessment.targets {
			target := &assessment.targets[i]
			live := inventories[target.ClusterID]
			transition := target.K3sTransition
			if transition == nil {
				return campaignAssessment{}, ErrInvalid
			}
			for _, node := range live {
				if node.ControlPlane {
					transition.ControlPlaneVersions = append(transition.ControlPlaneVersions, node.KubeletVersion)
				}
			}
			if len(transition.ControlPlaneVersions) == 0 {
				return campaignAssessment{}, ErrStale
			}
			if transition.NodeRole == "server" {
				if protocol.ValidateK3sUpgradeTransitionInventory(*transition, target.Node, live) != nil {
					return campaignAssessment{}, ErrStale
				}
			} else {
				// The immutable preview records the actual server versions, which can
				// precede the target until the server targets in this same snapshot
				// complete. Validate the worker's forward version path here; the
				// scheduler and API admission revalidate server completion at issue.
				workerTransition := *transition
				for j := range workerTransition.ControlPlaneVersions {
					workerTransition.ControlPlaneVersions[j] = workerTransition.TargetVersion
				}
				request := protocol.MaintenanceRequest{OperationID: NewID(), NodeName: target.Node.Name, NodeUID: target.Node.UID, Policy: target.Policy, Action: protocol.UpgradeK3s, PlanDigest: target.PlanDigest, K3sTransition: &workerTransition}
				if request.Validate() != nil {
					return campaignAssessment{}, ErrStale
				}
			}
		}
	}
	if len(assessment.targets) > 0 {
		planned, digest, planErr := campaign.Plan(assessment.targets, spec)
		if planErr != nil {
			return campaignAssessment{}, ErrInvalid
		}
		assessment.targets, assessment.digest = planned, digest
		stages := make(map[string]int, len(planned))
		for _, target := range planned {
			stages[target.ClusterID+"/"+target.Node.UID] = target.Stage
		}
		for i := range assessment.nodes {
			if !assessment.nodes[i].Selected || assessment.nodes[i].Blocking || assessment.nodes[i].Node == nil {
				continue
			}
			if stage, exists := stages[assessment.nodes[i].ClusterID+"/"+assessment.nodes[i].Node.UID]; exists {
				assessment.nodes[i].Stage = &stage
			}
		}
	}
	return assessment, nil
}

func campaignActionNeedsWorkloadSafety(action string) bool {
	switch action {
	case protocol.DrainAndVerify, protocol.UpgradePackages, protocol.UpgradeNodePool, protocol.UpgradeK3s:
		return true
	default:
		return false
	}
}

// campaignWorkloadSafetyBlocker mirrors safety-critical findings from the
// spoke's latest workload inventory into the hub preview. The operator remains
// authoritative and repeats every check against live Kubernetes state before
// mutation; the hub must not advertise a target as unblocked when its last
// synchronized evidence already contains a local veto.
type campaignWorkloadInventoryState struct {
	inventory              *protocol.ClusterWorkloadInventory
	nodesByName            map[string]*protocol.NodeSafetyEvidence
	nodesByUID             map[string]*protocol.NodeSafetyEvidence
	workloadBlockersByNode map[string]string
	reason                 string
}

func loadCampaignWorkloadInventory(data []byte, fresh bool, now time.Time) campaignWorkloadInventoryState {
	state := campaignWorkloadInventoryState{}
	if !fresh || len(data) == 0 {
		state.reason = "WorkloadInventoryStale"
		return state
	}
	var inventory protocol.ClusterWorkloadInventory
	if err := json.Unmarshal(data, &inventory); err != nil || inventory.Validate(now) != nil || inventory.State != "Observed" || inventory.ReasonCode != "" {
		state.reason = "WorkloadInventoryUnknown"
		return state
	}
	state.inventory = &inventory
	state.nodesByName = make(map[string]*protocol.NodeSafetyEvidence, len(inventory.Nodes))
	state.nodesByUID = make(map[string]*protocol.NodeSafetyEvidence, len(inventory.Nodes))
	state.workloadBlockersByNode = map[string]string{}
	for i := range inventory.Nodes {
		evidence := &inventory.Nodes[i]
		if state.nodesByName[evidence.NodeName] != nil || state.nodesByUID[evidence.NodeUID] != nil {
			state.reason = "WorkloadNodeIdentityAmbiguous"
			return state
		}
		state.nodesByName[evidence.NodeName] = evidence
		state.nodesByUID[evidence.NodeUID] = evidence
	}
	for _, workload := range inventory.Workloads {
		for _, name := range workload.Nodes {
			if state.workloadBlockersByNode[name] != "" {
				continue
			}
			for _, blocker := range workload.Blockers {
				if reason := safeCampaignWorkloadReason(blocker); reason != "" {
					state.workloadBlockersByNode[name] = reason
					break
				}
			}
		}
	}
	return state
}

func campaignWorkloadSafetyBlocker(state campaignWorkloadInventoryState, node protocol.Node) string {
	if state.inventory == nil {
		return "WorkloadInventoryUnknown"
	}
	byName := state.nodesByName[node.Name]
	byUID := state.nodesByUID[node.UID]
	if byName == nil && byUID == nil {
		return "WorkloadNodeInventoryMissing"
	}
	if byName == nil || byUID == nil || byName != byUID {
		return "WorkloadNodeIdentityMismatch"
	}
	target := byName
	if !target.Ready {
		return "WorkloadNodeNotReady"
	}
	if len(target.LocalPVNames) > 0 {
		return "NodeLocalPersistentVolumePresent"
	}
	for _, blocker := range target.Blockers {
		if reason := safeCampaignWorkloadReason(blocker.Code); reason != "" {
			return reason
		}
	}
	for _, pod := range target.Pods {
		if pod.MinPDBDisruptions != nil && *pod.MinPDBDisruptions < 1 {
			return "PDBBlocked"
		}
		for _, blocker := range pod.Blockers {
			if reason := safeCampaignWorkloadReason(blocker); reason != "" {
				return reason
			}
		}
	}
	if reason := state.workloadBlockersByNode[node.Name]; reason != "" {
		return reason
	}
	if state.inventory.StorageSystems.RookCeph.State == "Unknown" || state.inventory.StorageSystems.Longhorn.State == "Unknown" {
		return "StorageHealthUnknown"
	}
	if state.inventory.Summary.DegradedDeployments > 0 || state.inventory.Summary.UnhealthyPods > 0 {
		return "ClusterWorkloadDegraded"
	}
	return ""
}

func safeCampaignWorkloadReason(code string) string {
	if len(code) == 0 || len(code) > 128 {
		return "WorkloadSafetyBlocked"
	}
	for _, r := range code {
		if r < 'A' || r > 'Z' {
			if r < 'a' || r > 'z' {
				if r < '0' || r > '9' {
					return "WorkloadSafetyBlocked"
				}
			}
		}
	}
	return code
}

func snapshotTargets(ctx context.Context, tx pgx.Tx, org string, spec campaign.Spec) ([]campaign.Target, string, error) {
	assessment, err := assessCampaignTargets(ctx, tx, org, spec)
	if err != nil {
		return nil, "", err
	}
	if len(assessment.targets) == 0 {
		return nil, "", newCampaignRejection(campaignStartRejectionCause(assessment.nodes), assessment.nodes, true)
	}
	for _, node := range assessment.nodes {
		if !node.Blocking {
			continue
		}
		return nil, "", newCampaignRejection(campaignStartRejectionCause([]CampaignPreviewNode{node}), assessment.nodes, false)
	}
	return assessment.targets, assessment.digest, nil
}

func campaignStartRejectionCause(nodes []CampaignPreviewNode) error {
	for _, node := range nodes {
		if !node.Blocking {
			continue
		}
		switch node.Reason {
		case "PolicyBindingMissing", "PolicySuspended":
			return ErrInvalid
		default:
			return ErrStale
		}
	}
	return ErrInvalid
}

// PreviewCampaign resolves the same immutable candidate plan that campaign
// start will snapshot, without writing campaign or operation state. It uses a
// read-only transaction so previews cannot reserve capacity or advance stages.
func (s *Store) PreviewCampaign(ctx context.Context, org string, spec campaign.Spec) (CampaignPreview, error) {
	normalized, err := spec.Normalize()
	if err != nil {
		return CampaignPreview{}, ErrInvalid
	}
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return CampaignPreview{}, err
	}
	defer tx.Rollback(ctx)
	assessment, err := assessCampaignTargets(ctx, tx, org, normalized)
	if err != nil {
		return CampaignPreview{}, err
	}
	preview := CampaignPreview{Targets: assessment.targets, Nodes: assessment.nodes, SnapshotDigest: assessment.digest, ObservedAt: time.Now().UTC()}
	for _, finding := range preview.Nodes {
		if finding.Blocking {
			preview.BlockedCount++
		}
	}
	preview.StartAllowed = len(preview.Targets) > 0 && preview.BlockedCount == 0
	if !preview.StartAllowed {
		preview.SnapshotDigest = ""
	}
	for _, target := range preview.Targets {
		if target.Stage < 0 || target.Stage >= len(preview.StageCounts) {
			return CampaignPreview{}, ErrInvalid
		}
		preview.StageCounts[target.Stage]++
	}
	if err = tx.Commit(ctx); err != nil {
		return CampaignPreview{}, err
	}
	return preview, nil
}

func nilIfEmpty(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return values
}
func (s *Store) StartCampaign(ctx context.Context, org, id string, revision int64, actor, request string) (Campaign, error) {
	c, err := s.startCampaign(ctx, org, id, revision, actor, request)
	var rejection *CampaignRejection
	if errors.As(err, &rejection) {
		// The start transaction is already rolled back; record the refusal
		// separately so a rejected request is never mistaken for a started one.
		s.auditRejectedStart(ctx, org, id, actor, request, rejection)
	}
	return c, err
}

func (s *Store) startCampaign(ctx context.Context, org, id string, revision int64, actor, request string) (Campaign, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = lockOrganization(ctx, tx, org); err != nil {
		return Campaign{}, err
	}
	c, err := getCampaignTx(ctx, tx, org, id)
	if err != nil {
		return c, err
	}
	if c.Revision != revision || c.Phase != "Draft" {
		return c, ErrConflict
	}
	targets, digest, err := snapshotTargets(ctx, tx, org, c.Spec)
	if err != nil {
		var rejection *CampaignRejection
		if errors.As(err, &rejection) {
			// Preserve the exact campaign version evaluated under the start
			// transaction. The rejection audit is written after rollback and must
			// not describe a newer draft changed by a concurrent request.
			rejection.action = string(c.Spec.Action)
			rejection.phase = c.Phase
			rejection.revision = c.Revision
		}
		return c, err
	}
	rows := make([][]any, 0, len(targets))
	for _, target := range targets {
		data, err := json.Marshal(target)
		if err != nil {
			return c, err
		}
		rows = append(rows, []any{NewID(), id, org, target.ClusterID, target.FleetID, target.SiteID, target.Node.UID, target.Node.Name, string(data), target.Ordinal, target.Stage})
	}
	if _, err = tx.CopyFrom(ctx, pgx.Identifier{"campaign_targets"}, []string{"id", "campaign_id", "organization_id", "cluster_id", "fleet_id", "site_id", "node_uid", "node_name", "snapshot", "ordinal", "stage"}, pgx.CopyFromRows(rows)); err != nil {
		return c, err
	}
	for i, window := range c.Spec.Windows {
		if _, err = tx.Exec(ctx, "INSERT INTO campaign_windows(campaign_id,ordinal,start_at,end_at,time_zone) VALUES ($1,$2,$3,$4,$5)", id, i, window.Start.UTC(), window.End.UTC(), window.TimeZone); err != nil {
			return c, err
		}
	}
	c.SnapshotDigest = digest
	c.Phase = "Scheduled"
	c.Reason = "TargetsSnapshotted"
	if c.Spec.NeedsApproval(0) {
		c.Phase = "AwaitingApproval"
		c.Reason = "IndependentApprovalRequired"
	}
	if err = campaignEvent(ctx, tx, &c, actor, "started", request, map[string]any{"snapshotDigest": digest, "targets": len(targets), "planGeneration": c.PlanGeneration}); err != nil {
		return c, err
	}
	c.Progress, err = campaignProgress(ctx, tx, id)
	if err != nil {
		return c, err
	}
	return c, tx.Commit(ctx)
}

type progressReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func progressBatch(ctx context.Context, db progressReader, ids []string) (map[string]Progress, error) {
	rows, err := db.Query(ctx, `WITH target_counts AS (
 SELECT campaign_id,count(*) total,count(*) FILTER(WHERE state='Pending') pending,count(*) FILTER(WHERE state='Active') active,count(*) FILTER(WHERE state='RetryWaiting') retry,count(*) FILTER(WHERE state='Succeeded') succeeded,count(*) FILTER(WHERE state='Failed') failed,count(*) FILTER(WHERE state='Cancelled') cancelled
 FROM campaign_targets WHERE campaign_id=ANY($1::uuid[]) GROUP BY campaign_id), ranked AS (
 SELECT campaign_id,phase,row_number() OVER(PARTITION BY campaign_id ORDER BY finished_at DESC,operation_id DESC) rn FROM campaign_attempts WHERE campaign_id=ANY($1::uuid[]) AND finished_at IS NOT NULL), attempt_counts AS (
 SELECT campaign_id,count(*) completed,count(*) FILTER(WHERE phase='Failed') failed,coalesce(min(rn) FILTER(WHERE phase='Succeeded')-1,count(*)) consecutive FROM ranked GROUP BY campaign_id)
 SELECT t.campaign_id,t.total,t.pending,t.active,t.retry,t.succeeded,t.failed,t.cancelled,coalesce(a.completed,0),coalesce(a.failed,0),coalesce(a.consecutive,0) FROM target_counts t LEFT JOIN attempt_counts a USING(campaign_id)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]Progress{}
	for rows.Next() {
		var id string
		var p Progress
		if err = rows.Scan(&id, &p.Total, &p.Pending, &p.Active, &p.RetryWaiting, &p.Succeeded, &p.Failed, &p.Cancelled, &p.CompletedAttempts, &p.FailedAttempts, &p.ConsecutiveFailures); err != nil {
			return nil, err
		}
		result[id] = p
	}
	return result, rows.Err()
}
func campaignProgress(ctx context.Context, tx pgx.Tx, id string) (Progress, error) {
	result, err := progressBatch(ctx, tx, []string{id})
	return result[id], err
}
func (s *Store) GetCampaign(ctx context.Context, org, id string) (Campaign, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback(ctx)
	c, err := scanCampaign(tx.QueryRow(ctx, "SELECT "+campaignColumns+" FROM campaigns WHERE organization_id=$1 AND id=$2", org, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	c.Progress, err = campaignProgress(ctx, tx, id)
	if err != nil {
		return c, err
	}
	return c, tx.Commit(ctx)
}
func (s *Store) ListCampaigns(ctx context.Context, org string, limit, offset int) ([]Campaign, error) {
	rows, err := s.Pool.Query(ctx, "SELECT "+campaignColumns+" FROM campaigns WHERE organization_id=$1 ORDER BY created_at,id LIMIT $2 OFFSET $3", org, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Campaign{}
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	ids := make([]string, len(items))
	for i := range items {
		ids[i] = items[i].ID
	}
	if len(ids) > 0 {
		progress, err := progressBatch(ctx, s.Pool, ids)
		if err != nil {
			return nil, err
		}
		for i := range items {
			items[i].Progress = progress[items[i].ID]
		}
	}
	return items, nil
}
func (s *Store) ListCampaignTargets(ctx context.Context, org, id string, limit, offset int) ([]CampaignTarget, error) {
	if _, err := s.GetCampaign(ctx, org, id); err != nil {
		return nil, err
	}
	rows, err := s.Pool.Query(ctx, "SELECT id,snapshot,state,reason,attempts,failures,next_attempt_at FROM campaign_targets WHERE campaign_id=$1 ORDER BY ordinal LIMIT $2 OFFSET $3", id, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []CampaignTarget{}
	for rows.Next() {
		var item CampaignTarget
		var data []byte
		if err = rows.Scan(&item.ID, &data, &item.State, &item.Reason, &item.Attempts, &item.Failures, &item.NextAttemptAt); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(data, &item.Snapshot); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ListCampaignOperations returns signed operation records through the campaign
// relation directly. This supports campaigns selected by fleet/site and avoids
// dashboard fan-out across every cluster in a large fleet.
func (s *Store) ListCampaignOperations(ctx context.Context, org, id string, limit, offset int) ([]NodeOperation, error) {
	if _, err := s.GetCampaign(ctx, org, id); err != nil {
		return nil, err
	}
	qualifiedColumns := "o." + strings.ReplaceAll(operationColumns, ",", ",o.")
	rows, err := s.Pool.Query(ctx, `SELECT `+qualifiedColumns+`,c.observed_at,c.last_heartbeat_at,
coalesce(c.registration_retired_at IS NULL AND c.observed_at>now()-interval '90 seconds' AND c.observed_at<=now()+interval '5 seconds',false),
coalesce(c.registration_retired_at IS NULL AND c.last_heartbeat_at>now()-interval '90 seconds' AND c.observed_at>now()-interval '90 seconds' AND c.observed_at<=now()+interval '5 seconds',false)
FROM node_operations o JOIN clusters c ON c.id=o.cluster_id
WHERE o.organization_id=$1 AND o.campaign_id=$2 ORDER BY o.created_at DESC,o.id DESC LIMIT $3 OFFSET $4`, org, id, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []NodeOperation{}
	for rows.Next() {
		op, scanErr := scanCampaignOperation(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, op)
	}
	return items, rows.Err()
}

// ListOrganizationOperations returns a bounded, organization-scoped queue for
// blocked, failed, and recovery-required operations. It includes fresh cluster
// and agent evidence as context, not as proof that the local operation is safe
// to resume or release.
func (s *Store) ListOrganizationOperations(ctx context.Context, org, phase string, limit, offset int) ([]NodeOperation, error) {
	if !validOperationQueuePhase(phase) || !protocol.ValidUUID(org) || limit < 1 || limit > 500 || offset < 0 || offset > 100000 {
		return nil, ErrInvalid
	}
	qualifiedColumns := "o." + strings.ReplaceAll(operationColumns, ",", ",o.")
	rows, err := s.Pool.Query(ctx, `SELECT `+qualifiedColumns+`,c.observed_at,c.last_heartbeat_at,
coalesce(c.registration_retired_at IS NULL AND c.observed_at>now()-interval '90 seconds' AND c.observed_at<=now()+interval '5 seconds',false),
coalesce(c.registration_retired_at IS NULL AND c.last_heartbeat_at>now()-interval '90 seconds' AND c.observed_at>now()-interval '90 seconds' AND c.observed_at<=now()+interval '5 seconds',false)
FROM node_operations o JOIN clusters c ON c.id=o.cluster_id
WHERE o.organization_id=$1 AND o.phase=$2
ORDER BY o.created_at DESC,o.id DESC LIMIT $3 OFFSET $4`, org, phase, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []NodeOperation{}
	for rows.Next() {
		item, scanErr := scanCampaignOperation(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func validOperationQueuePhase(phase string) bool {
	switch phase {
	case "Blocked", "RecoveryRequired", "Failed":
		return true
	default:
		return false
	}
}

func (s *Store) ListCampaignEvents(ctx context.Context, org, id string, limit, offset int) ([]CampaignEvent, error) {
	if _, err := s.GetCampaign(ctx, org, id); err != nil {
		return nil, err
	}
	rows, err := s.Pool.Query(ctx, "SELECT id,revision,actor,kind,details,created_at FROM campaign_events WHERE campaign_id=$1 ORDER BY id LIMIT $2 OFFSET $3", id, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []CampaignEvent{}
	for rows.Next() {
		var item CampaignEvent
		if err = rows.Scan(&item.ID, &item.Revision, &item.Actor, &item.Kind, &item.Details, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (s *Store) ListCampaignApprovals(ctx context.Context, org, id string, limit, offset int) ([]Approval, error) {
	if _, err := s.GetCampaign(ctx, org, id); err != nil {
		return nil, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id,stage,plan_generation,approval_epoch,snapshot_digest,actor,decision,created_at,expires_at,
 CASE WHEN revoked_at IS NOT NULL THEN 'Revoked'
      WHEN decision IN ('Approved','FailureResume') AND expires_at<=clock_timestamp() THEN 'Expired'
      WHEN decision IN ('Approved','FailureResume') THEN 'Active'
      ELSE decision END,
 revoked_at,coalesce(revoked_by,''),coalesce(revocation_reason,'')
 FROM campaign_approvals WHERE campaign_id=$1 ORDER BY created_at,id LIMIT $2 OFFSET $3`, id, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Approval{}
	for rows.Next() {
		var item Approval
		if err = rows.Scan(&item.ID, &item.Stage, &item.PlanGeneration, &item.Epoch, &item.Digest, &item.Actor, &item.Decision, &item.CreatedAt, &item.ExpiresAt, &item.Status, &item.RevokedAt, &item.RevokedBy, &item.RevocationReason); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
