package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"kordex.local/api/protocol"
)

// UpgradeAdmissionError identifies the evidence that changed between campaign
// approval and command issuance. It is intentionally safe to expose as a
// bounded campaign reason and never contains request payloads or credentials.
type UpgradeAdmissionError struct {
	Reason string
}

func (e *UpgradeAdmissionError) Error() string        { return e.Reason }
func (e *UpgradeAdmissionError) Is(target error) bool { return target == ErrUpgradeAdmission }

func (s *Store) validatePolicyAdmission(ctx context.Context, tx pgx.Tx, clusterID string, request protocol.MaintenanceRequest, now time.Time) error {
	var provider, clusterName string
	var data []byte
	var observedAt *time.Time
	if err := tx.QueryRow(ctx, `SELECT provider,name,maintenance_policy_catalog,maintenance_policy_catalog_observed_at FROM clusters WHERE id=$1`, clusterID).Scan(&provider, &clusterName, &data, &observedAt); err != nil {
		return err
	}
	if len(data) == 0 || observedAt == nil || observedAt.After(now.Add(protocol.ClockSkew)) || now.Sub(*observedAt) > 90*time.Second {
		return upgradeAdmissionFailure("PolicyCatalogStaleAtAdmission")
	}
	var catalog protocol.MaintenancePolicyCatalog
	if err := json.Unmarshal(data, &catalog); err != nil || catalog.Items == nil || catalog.Validate(catalog.ObservedAt) != nil {
		return upgradeAdmissionFailure("PolicyCatalogInvalidAtAdmission")
	}
	if catalog.ObservedAt.IsZero() || catalog.ObservedAt.After(now.Add(protocol.ClockSkew)) || now.Sub(catalog.ObservedAt) > 90*time.Second || absDuration(catalog.ObservedAt.Sub(*observedAt)) > 5*time.Second {
		return upgradeAdmissionFailure("PolicyCatalogStaleAtAdmission")
	}
	capabilityRequired := request.Action == protocol.DrainAndVerify || request.Action == protocol.UpgradePackages || request.Action == protocol.UpgradeNodePool || request.Action == protocol.UpgradeK3s
	if capabilityRequired {
		if catalog.Capabilities == nil || !catalog.Capabilities.Fresh(now) {
			return upgradeAdmissionFailure("OperatorCapabilitiesStaleAtAdmission")
		}
	}
	if catalog.Capabilities != nil {
		if reason := missingLocalExecutorCapability(request.Action, *catalog.Capabilities); reason != "" {
			return upgradeAdmissionFailure(reason)
		}
	}

	var selected *protocol.MaintenancePolicyCatalogEntry
	for i := range catalog.Items {
		if catalog.Items[i].Policy.Name == request.Policy.Name {
			if selected != nil {
				return upgradeAdmissionFailure("PolicyCatalogDuplicateAtAdmission")
			}
			selected = &catalog.Items[i]
		}
	}
	if selected == nil || selected.Policy != request.Policy {
		return upgradeAdmissionFailure("UpgradePolicyIdentityChangedAtAdmission")
	}
	if selected.Suspended {
		return upgradeAdmissionFailure("UpgradePolicySuspendedAtAdmission")
	}
	actionDecision := protocol.EvaluateMaintenanceAction(selected.Policy.Generation, selected.AllowedActions, request.Action)
	if !actionDecision.Allowed {
		return upgradeAdmissionFailure("PolicyActionNotAllowedAtAdmission")
	}
	policyTarget := protocol.EvaluateMaintenanceTarget(selected.NodeSelector, nil)
	if policyTarget.ReasonCode == "InvalidNodeSelector" {
		return upgradeAdmissionFailure("UpgradePolicySelectorInvalidAtAdmission")
	}
	var inventoryData []byte
	if err := tx.QueryRow(ctx, `SELECT inventory FROM nodes WHERE cluster_id=$1 AND uid=$2 AND name=$3 AND present AND last_seen_at>now()-interval '90 seconds'`, clusterID, request.NodeUID, request.NodeName).Scan(&inventoryData); err != nil {
		return ErrSnapshotChanged
	}
	var node protocol.Node
	if err := json.Unmarshal(inventoryData, &node); err != nil || node.UID != request.NodeUID || node.Name != request.NodeName {
		return upgradeAdmissionFailure("UpgradeTargetPolicyMismatchAtAdmission")
	}
	policyTarget = protocol.EvaluateMaintenanceTarget(selected.NodeSelector, node.Labels)
	if !policyTarget.Allowed {
		return upgradeAdmissionFailure("UpgradeTargetPolicyMismatchAtAdmission")
	}
	protection := protocol.EvaluateProtectedNode(selected.ProtectedNodeSelector, node.Labels)
	if !protection.Allowed {
		return upgradeAdmissionFailure(protection.ReasonCode + "AtAdmission")
	}
	if !node.Ready {
		return upgradeAdmissionFailure("UpgradeTargetNotReadyAtAdmission")
	}

	switch request.Action {
	case protocol.ValidateOnly, protocol.DrainAndVerify:
		return nil
	case protocol.UpgradePackages:
		if selected.Upgrade == nil || selected.UpgradePlanInvalid {
			return upgradeAdmissionFailure("UpgradePlanUnavailableAtAdmission")
		}
		digest, err := selected.Upgrade.Digest()
		if err != nil || digest != selected.UpgradePlanDigest || digest != request.PlanDigest {
			return upgradeAdmissionFailure("UpgradePlanChangedAtAdmission")
		}
		if !selected.Upgrade.MatchesNodeOS(node) {
			return upgradeAdmissionFailure("UpgradePlanOSIdentityMismatchAtAdmission")
		}
	case protocol.UpgradeNodePool:
		if selected.ProviderUpgrade == nil || selected.ProviderPlanInvalid {
			return upgradeAdmissionFailure("ProviderPlanUnavailableAtAdmission")
		}
		digest, err := selected.ProviderUpgrade.Digest()
		if err != nil || digest != selected.ProviderPlanDigest || digest != request.PlanDigest || selected.ProviderUpgrade.Provider != provider || !selected.ProviderUpgrade.MatchesInventory(provider, clusterName, node) {
			return upgradeAdmissionFailure("ProviderPlanChangedAtAdmission")
		}
	case protocol.UpgradeK3s:
		if selected.K3sUpgrade == nil || selected.K3sUpgradePlanInvalid {
			return upgradeAdmissionFailure("K3sPlanUnavailableAtAdmission")
		}
		digest, err := selected.K3sUpgrade.Digest()
		if err != nil || digest != selected.K3sUpgradePlanDigest || digest != request.PlanDigest || selected.K3sUpgrade.TargetVersion != request.K3sTransition.TargetVersion {
			return upgradeAdmissionFailure("K3sPlanChangedAtAdmission")
		}
		nodes, inventoryErr := freshK3sNodeInventory(ctx, tx, clusterID)
		if inventoryErr != nil {
			return inventoryErr
		}
		if err := protocol.ValidateK3sUpgradeTransitionInventory(*request.K3sTransition, node, nodes); err != nil {
			return upgradeAdmissionFailure("K3sTransitionChangedAtAdmission")
		}
	}
	return nil
}

func freshK3sNodeInventory(ctx context.Context, tx pgx.Tx, clusterID string) ([]protocol.Node, error) {
	rows, err := tx.Query(ctx, `SELECT uid,name,inventory,(last_seen_at>now()-interval '90 seconds') FROM nodes WHERE cluster_id=$1 AND present ORDER BY name LIMIT $2`, clusterID, protocol.MaxNodes+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes := make([]protocol.Node, 0)
	for rows.Next() {
		var uid, name string
		var raw []byte
		var fresh bool
		if err := rows.Scan(&uid, &name, &raw, &fresh); err != nil {
			return nil, err
		}
		if !fresh {
			return nil, upgradeAdmissionFailure("K3sNodeInventoryStaleAtAdmission")
		}
		var node protocol.Node
		if err := json.Unmarshal(raw, &node); err != nil || node.UID != uid || node.Name != name {
			return nil, upgradeAdmissionFailure("K3sNodeInventoryInvalidAtAdmission")
		}
		nodes = append(nodes, node)
		if len(nodes) > protocol.MaxNodes {
			return nil, upgradeAdmissionFailure("K3sNodeInventoryIncompleteAtAdmission")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, upgradeAdmissionFailure("K3sNodeInventoryIncompleteAtAdmission")
	}
	return nodes, nil
}

func missingLocalExecutorCapability(action string, capabilities protocol.OperatorCapabilities) string {
	switch action {
	case protocol.DrainAndVerify:
		if !capabilities.NodeMaintenance {
			return "LocalOperatorRBACIncompleteAtAdmission"
		}
	case protocol.UpgradePackages:
		if !capabilities.NodeMaintenance {
			return "LocalOperatorRBACIncompleteAtAdmission"
		}
		if !capabilities.HostUpgrades {
			return "UpgradeExecutorUnavailableAtAdmission"
		}
	case protocol.UpgradeNodePool:
		if !capabilities.GKENodePoolUpgrade {
			return "UpgradeExecutorUnavailableAtAdmission"
		}
	case protocol.UpgradeK3s:
		if !capabilities.NodeMaintenance {
			return "LocalOperatorRBACIncompleteAtAdmission"
		}
		if !capabilities.K3sUpgrade {
			return "LocalK3sAdapterUnavailableAtAdmission"
		}
	}
	return ""
}

func upgradeAdmissionFailure(reason string) error {
	return &UpgradeAdmissionError{Reason: reason}
}

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}
