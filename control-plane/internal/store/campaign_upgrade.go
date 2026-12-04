package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"kordex.local/api/campaign"
	"kordex.local/api/protocol"
)

func roleForK3sNode(node protocol.Node) string {
	if node.ControlPlane {
		return "server"
	}
	return "agent"
}

// campaignK3sTransitionAtIssue refreshes the signed per-node transition from
// live inventory. The campaign snapshot remains immutable: nodes may advance
// only from their snapshotted source to the policy's exact target after that
// node's own campaign target reached Succeeded. A server therefore cannot be
// skipped and a worker cannot be issued until every server is at target.
func campaignK3sTransitionAtIssue(ctx context.Context, tx pgx.Tx, campaignID string, target campaign.Target) (*protocol.K3sUpgradeTransition, error) {
	if target.K3sTransition == nil || target.K3sTransition.TargetVersion == "" {
		return nil, upgradeAdmissionFailure("K3sCampaignTransitionMissing")
	}
	rows, err := tx.Query(ctx, `SELECT snapshot,state FROM campaign_targets WHERE campaign_id=$1 AND cluster_id=$2 ORDER BY ordinal`, campaignID, target.ClusterID)
	if err != nil {
		return nil, err
	}
	expected := make(map[string]campaign.Target)
	states := make(map[string]string)
	for rows.Next() {
		var raw []byte
		var state string
		var snapshot campaign.Target
		if err = rows.Scan(&raw, &state); err != nil {
			rows.Close()
			return nil, err
		}
		if err = json.Unmarshal(raw, &snapshot); err != nil || snapshot.Node.UID == "" {
			rows.Close()
			return nil, upgradeAdmissionFailure("K3sCampaignSnapshotInvalid")
		}
		if _, duplicate := expected[snapshot.Node.UID]; duplicate {
			rows.Close()
			return nil, upgradeAdmissionFailure("K3sCampaignSnapshotDuplicateNode")
		}
		expected[snapshot.Node.UID] = snapshot
		states[snapshot.Node.UID] = state
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	live, err := freshK3sNodeInventory(ctx, tx, target.ClusterID)
	if err != nil {
		return nil, err
	}
	if len(expected) == 0 || len(live) != len(expected) {
		return nil, upgradeAdmissionFailure("K3sClusterInventoryChangedSinceCampaign")
	}
	current := make(map[string]protocol.Node, len(live))
	controlPlaneVersions := make([]string, 0, len(live))
	for _, node := range live {
		planned, ok := expected[node.UID]
		if !ok || planned.Node.Name != node.Name || planned.Node.ControlPlane != node.ControlPlane || planned.Node.Ready != node.Ready || planned.Node.Unschedulable != node.Unschedulable {
			return nil, upgradeAdmissionFailure("K3sNodeIdentityChangedSinceCampaign")
		}
		if !node.Ready {
			return nil, upgradeAdmissionFailure("K3sNodeUnhealthyAtIssue")
		}
		initialVersion := planned.Node.KubeletVersion
		targetVersion := planned.K3sTransition.TargetVersion
		state := states[node.UID]
		switch {
		case node.KubeletVersion == initialVersion && state != "Succeeded":
		case node.KubeletVersion == initialVersion && state == "Succeeded":
			// Operation completion is accepted only with a durable native
			// checkpoint proving the exact target version. Inventory arrives on a
			// separate report path, so briefly tolerate the old heartbeat while
			// waiting for that node's inventory refresh. Do not pause a healthy
			// campaign for this expected reporting delay.
			return nil, ErrStale
		case node.KubeletVersion == targetVersion && state == "Succeeded":
		default:
			return nil, upgradeAdmissionFailure("K3sNodeVersionChangedOutsideCampaign")
		}
		current[node.UID] = node
		if node.ControlPlane {
			if !node.Ready || node.KubeletVersion == "" {
				return nil, upgradeAdmissionFailure("K3sControlPlaneUnhealthyAtIssue")
			}
			controlPlaneVersions = append(controlPlaneVersions, node.KubeletVersion)
		}
	}
	if len(controlPlaneVersions) == 0 {
		return nil, upgradeAdmissionFailure("K3sControlPlaneInventoryMissing")
	}
	observed, ok := current[target.Node.UID]
	if !ok || !observed.Ready {
		return nil, upgradeAdmissionFailure("K3sTargetNotReadyAtIssue")
	}
	transition := &protocol.K3sUpgradeTransition{
		NodeRole:             roleForK3sNode(observed),
		CurrentNodeVersion:   observed.KubeletVersion,
		TargetVersion:        target.K3sTransition.TargetVersion,
		ControlPlaneVersions: controlPlaneVersions,
	}
	if err = protocol.ValidateK3sUpgradeTransitionInventory(*transition, observed, live); err != nil {
		return nil, upgradeAdmissionFailure(fmt.Sprintf("K3sTransitionChangedAtIssue: %v", err))
	}
	return transition, nil
}

// resolveFleetUpgrade selects a concrete, digest-bound executor for one node
// from an agent-reported policy catalog. The empty boundDigest mode is used by
// UpgradeFleet campaigns: the central resolver binds the chosen digest into
// each immutable target snapshot before any operation can be issued.
func resolveFleetUpgrade(
	entry protocol.MaintenancePolicyCatalogEntry,
	clusterProvider, clusterName string,
	node protocol.Node,
	capabilities protocol.OperatorCapabilities,
	boundDigest string,
) (action, digest, reason string) {
	hostPlanDigestMatches := false
	hostPlanMatches := false
	hostDigest := ""
	if entry.Upgrade != nil && !entry.UpgradePlanInvalid {
		candidate, err := entry.Upgrade.Digest()
		hostPlanDigestMatches = err == nil && candidate == entry.UpgradePlanDigest && (boundDigest == "" || candidate == boundDigest)
		hostPlanMatches = hostPlanDigestMatches && entry.Upgrade.MatchesNodeOS(node)
		if hostPlanDigestMatches {
			hostDigest = candidate
		}
	}

	providerPlanMatches := false
	providerPlanDigestMatches := false
	providerDigest := ""
	if entry.ProviderUpgrade != nil && !entry.ProviderPlanInvalid && entry.ProviderUpgrade.Provider == clusterProvider && clusterProvider == "gke" {
		candidate, err := entry.ProviderUpgrade.Digest()
		providerPlanDigestMatches = err == nil && candidate == entry.ProviderPlanDigest && (boundDigest == "" || candidate == boundDigest)
		providerPlanMatches = providerPlanDigestMatches && entry.ProviderUpgrade.MatchesInventory(clusterProvider, clusterName, node)
		if providerPlanMatches {
			providerDigest = candidate
		}
	}

	// Prefer the provider-neutral host action whenever its plan matches this
	// node, the local host executor is enabled, and ordinary node maintenance
	// permissions are ready. The managed-cluster adapter is an optional fallback
	// for nodes such as GKE COS that cannot take APT/DNF.
	switch {
	case hostPlanMatches && capabilities.HostUpgrades && capabilities.NodeMaintenance:
		return protocol.UpgradePackages, hostDigest, ""
	case providerPlanMatches && capabilities.GKENodePoolUpgrade:
		return protocol.UpgradeNodePool, providerDigest, ""
	case hostPlanMatches && capabilities.HostUpgrades && !capabilities.NodeMaintenance:
		return "", "", "LocalOperatorRBACIncomplete"
	case hostPlanMatches:
		return "", "", "LocalUpgradeExecutorUnavailable"
	case providerPlanMatches:
		return "", "", "LocalGKENodePoolAdapterUnavailable"
	case hostPlanDigestMatches:
		return "", "", "UpgradePlanOSIdentityMismatch"
	case providerPlanDigestMatches:
		return "", "", "ProviderTargetIdentityMismatch"
	default:
		return "", "", "UpgradePlanInvalid"
	}
}
