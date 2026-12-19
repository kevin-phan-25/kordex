package store

import (
	"context"
	"encoding/json"
	"time"

	"kordex.local/api/protocol"
)

// FleetPodFilter is always scoped to one organization by the caller and again
// in SQL. Empty optional fields do not restrict the result.
type FleetPodFilter struct {
	ClusterID  string
	PodUID     string
	SiteID     string
	FleetID    string
	Namespace  string
	Node       string
	OwnerKind  string
	OwnerName  string
	Issue      string
	IssueState string
	Health     string
	Freshness  string
	Search     string
	Limit      int
	Offset     int
}

type FleetPodObservation struct {
	ClusterID          string                               `json:"clusterId"`
	ClusterName        string                               `json:"clusterName"`
	SiteID             string                               `json:"siteId"`
	SiteName           string                               `json:"siteName"`
	FleetID            string                               `json:"fleetId"`
	FleetName          string                               `json:"fleetName"`
	Provider           string                               `json:"provider"`
	ObservedAt         *time.Time                           `json:"observedAt"`
	Fresh              bool                                 `json:"fresh"`
	Connected          bool                                 `json:"connected"`
	State              string                               `json:"state"`
	Complete           bool                                 `json:"complete"`
	WorkloadController *protocol.WorkloadControllerEvidence `json:"workloadController,omitempty"`
	protocol.PodObservation
}

type FleetWorkloadSummary struct {
	ObservedPods                   int `json:"observedPods"`
	HealthyPods                    int `json:"healthyPods"`
	UnhealthyPods                  int `json:"unhealthyPods"`
	PendingPods                    int `json:"pendingPods"`
	CriticalIssues                 int `json:"criticalIssues"`
	WarningIssues                  int `json:"warningIssues"`
	AffectedPods                   int `json:"affectedPods"`
	AffectedWorkloads              int `json:"affectedWorkloads"`
	WorkloadIdentityIncompletePods int `json:"workloadIdentityIncompletePods"`
	UnknownPods                    int `json:"unknownPods"`
	StaleClusters                  int `json:"staleClusters"`
	IncompleteClusters             int `json:"incompleteClusters"`
}

type FleetWorkloadPage struct {
	Items       []FleetPodObservation `json:"items"`
	Total       int                   `json:"total"`
	IssueCounts map[string]int        `json:"issueCounts"`
	Summary     FleetWorkloadSummary  `json:"summary"`
	Limit       int                   `json:"limit"`
	Offset      int                   `json:"offset"`
}

const fleetPodBase = `
FROM workload_pod_observations p
JOIN clusters c ON c.id=p.cluster_id AND c.organization_id=p.organization_id
LEFT JOIN agent_identities a ON a.cluster_id=c.id
JOIN sites s ON s.id=c.site_id AND s.organization_id=c.organization_id
JOIN fleets f ON f.id=c.fleet_id AND f.organization_id=c.organization_id
`

const fleetPodFilterSQL = `
WHERE p.organization_id=$1
 AND ($2='' OR c.id::text=$2)
 AND ($3='' OR c.site_id::text=$3)
 AND ($4='' OR c.fleet_id::text=$4)
 AND ($5='' OR p.namespace=$5)
 AND ($6='' OR p.node_name=$6)
 AND ($7='' OR p.owner_kind=$7)
 AND ($8='' OR p.owner_name=$8)
 AND ($9='' OR CASE $10 WHEN 'Historical' THEN p.historical_issue_codes @> ARRAY[$9]::text[] WHEN 'All' THEN (p.active_issue_codes @> ARRAY[$9]::text[] OR p.historical_issue_codes @> ARRAY[$9]::text[]) ELSE p.active_issue_codes @> ARRAY[$9]::text[] END)
 AND ($10='All' OR ($10='Active' AND cardinality(p.active_issue_codes)>0) OR ($10='Historical' AND cardinality(p.historical_issue_codes)>0))
 AND ($11='' OR CASE $11
       WHEN 'Healthy' THEN coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false) AND coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false) AND coalesce((c.workload_inventory->>'podObservationsComplete')::boolean,false) AND c.workload_inventory->>'state'='Observed' AND p.phase='Running' AND p.ready AND cardinality(p.active_issue_codes)=0
       WHEN 'Unhealthy' THEN cardinality(p.active_issue_codes)>0 OR p.phase='Failed' OR (p.phase='Running' AND NOT p.ready)
       WHEN 'Pending' THEN p.phase='Pending'
       WHEN 'Unknown' THEN NOT coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false) OR NOT coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false) OR NOT coalesce((c.workload_inventory->>'podObservationsComplete')::boolean,false) OR coalesce(c.workload_inventory->>'state','Unknown')<>'Observed'
       ELSE true END)
 AND ($12='' OR CASE $12 WHEN 'Fresh' THEN coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false) WHEN 'Stale' THEN NOT coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false) ELSE true END)
 AND ($13='' OR p.search_vector @@ plainto_tsquery('simple',$13))
 AND ($14='' OR p.pod_uid=$14)
`

// FleetWorkloadPods queries the normalized current-pod projection. It never
// unmarshals every cluster JSON snapshot into the API process. Snapshot
// freshness and completeness are read from the authoritative cluster report.
func (s *Store) FleetWorkloadPods(ctx context.Context, org string, filter FleetPodFilter) (FleetWorkloadPage, error) {
	result := FleetWorkloadPage{Items: []FleetPodObservation{}, IssueCounts: map[string]int{}, Limit: filter.Limit, Offset: filter.Offset}
	args := []any{org, filter.ClusterID, filter.SiteID, filter.FleetID, filter.Namespace, filter.Node, filter.OwnerKind, filter.OwnerName, filter.Issue, filter.IssueState, filter.Health, filter.Freshness, filter.Search, filter.PodUID}
	query := `SELECT count(*) ` + fleetPodBase + fleetPodFilterSQL
	if err := s.Pool.QueryRow(ctx, query, args...).Scan(&result.Total); err != nil {
		return result, err
	}
	query = `WITH page AS MATERIALIZED (
	 SELECT p.* ` + fleetPodBase + fleetPodFilterSQL + ` ORDER BY c.name,p.namespace,p.pod_name,p.pod_uid LIMIT $15 OFFSET $16
	)
	SELECT p.cluster_id::text,c.name,c.site_id::text,s.name,c.fleet_id::text,f.name,c.provider,
 c.workload_inventory_observed_at,
 coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false),
 coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false),
 coalesce(c.workload_inventory->>'state','Unknown'),
 coalesce((c.workload_inventory->>'podObservationsComplete')::boolean,false),p.pod,controller.evidence
	 FROM page p
	 JOIN clusters c ON c.id=p.cluster_id AND c.organization_id=p.organization_id
	 LEFT JOIN agent_identities a ON a.cluster_id=c.id
	 JOIN sites s ON s.id=c.site_id AND s.organization_id=c.organization_id
	 JOIN fleets f ON f.id=c.fleet_id AND f.organization_id=c.organization_id
	 LEFT JOIN LATERAL (
  SELECT item AS evidence
  FROM jsonb_array_elements(coalesce(c.workload_inventory->'workloads','[]'::jsonb)) AS workload(item)
  WHERE nullif(p.pod->>'ownerUid','') IS NOT NULL
    AND item->>'uid'=p.pod->>'ownerUid'
    AND item->>'kind'=p.pod->>'ownerKind'
    AND item->>'namespace'=p.namespace
    AND item->>'name'=p.pod->>'ownerName'
  LIMIT 1
	 ) controller ON true ORDER BY c.name,p.namespace,p.pod_name,p.pod_uid`
	args = append(args, filter.Limit, filter.Offset)
	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var item FleetPodObservation
		var pod, controller []byte
		if err = rows.Scan(&item.ClusterID, &item.ClusterName, &item.SiteID, &item.SiteName, &item.FleetID, &item.FleetName, &item.Provider, &item.ObservedAt, &item.Fresh, &item.Connected, &item.State, &item.Complete, &pod, &controller); err != nil {
			rows.Close()
			return result, err
		}
		if err = json.Unmarshal(pod, &item.PodObservation); err != nil {
			rows.Close()
			return result, err
		}
		if len(controller) > 0 {
			if err = json.Unmarshal(controller, &item.WorkloadController); err != nil {
				rows.Close()
				return result, err
			}
		}
		result.Items = append(result.Items, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return result, err
	}
	rows.Close()

	// Category counts aggregate within cluster/site/fleet scope and remain
	// server-side. Search and page offsets do not change the fleet summary.
	countArgs := []any{org, filter.ClusterID, filter.SiteID, filter.FleetID}
	countQuery := `SELECT issue_code,count(*)::int FROM workload_pod_observations p JOIN clusters c ON c.id=p.cluster_id AND c.organization_id=p.organization_id LEFT JOIN agent_identities a ON a.cluster_id=c.id
 CROSS JOIN LATERAL unnest(p.active_issue_codes) issue_code
	WHERE p.organization_id=$1 AND ($2='' OR c.id::text=$2) AND ($3='' OR c.site_id::text=$3) AND ($4='' OR c.fleet_id::text=$4)
	AND coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false)
	AND coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false)
	AND coalesce((c.workload_inventory->>'podObservationsComplete')::boolean,false) AND c.workload_inventory->>'state'='Observed'
 GROUP BY issue_code`
	counts, err := s.Pool.Query(ctx, countQuery, countArgs...)
	if err != nil {
		return result, err
	}
	for counts.Next() {
		var code string
		var count int
		if err = counts.Scan(&code, &count); err != nil {
			counts.Close()
			return result, err
		}
		result.IssueCounts[code] = count
	}
	if err = counts.Err(); err != nil {
		counts.Close()
		return result, err
	}
	counts.Close()

	summaryQuery := `WITH scoped AS (
 SELECT p.*,coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false) AS connected,
 coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false) AS fresh,
 coalesce((c.workload_inventory->>'podObservationsComplete')::boolean,false) AS complete,
 coalesce(c.workload_inventory->>'state','Unknown') AS inventory_state
 ` + fleetPodBase + ` WHERE p.organization_id=$1 AND ($2='' OR c.id::text=$2) AND ($3='' OR c.site_id::text=$3) AND ($4='' OR c.fleet_id::text=$4)
 ) SELECT count(*),
 count(*) FILTER (WHERE connected AND fresh AND complete AND inventory_state='Observed' AND phase='Running' AND ready AND cardinality(active_issue_codes)=0),
 count(*) FILTER (WHERE connected AND fresh AND complete AND inventory_state='Observed' AND (cardinality(active_issue_codes)>0 OR phase='Failed' OR (phase='Running' AND NOT ready))),
 count(*) FILTER (WHERE connected AND fresh AND complete AND inventory_state='Observed' AND phase='Pending'),
 count(*) FILTER (WHERE NOT connected OR NOT fresh OR NOT complete OR inventory_state<>'Observed'),
 count(*) FILTER (WHERE connected AND fresh AND complete AND inventory_state='Observed' AND has_active_critical_issue),
 count(*) FILTER (WHERE connected AND fresh AND complete AND inventory_state='Observed' AND has_active_warning_issue),
	count(*) FILTER (WHERE connected AND fresh AND complete AND inventory_state='Observed' AND cardinality(active_issue_codes)>0),
	count(DISTINCT (cluster_id,namespace,coalesce(nullif(pod->>'ownerKind',''),'Pod'),coalesce(nullif(pod->>'ownerUid',''),'name:'||nullif(pod->>'ownerName',''),'pod:'||pod_uid))) FILTER (WHERE connected AND fresh AND complete AND inventory_state='Observed' AND cardinality(active_issue_codes)>0),
	count(*) FILTER (WHERE connected AND fresh AND complete AND inventory_state='Observed' AND cardinality(active_issue_codes)>0 AND nullif(pod->>'ownerUid','') IS NULL AND nullif(pod->>'ownerName','') IS NOT NULL AND coalesce(pod->>'ownerKind','') NOT IN ('','Pod','Standalone'))
 FROM scoped`
	if err = s.Pool.QueryRow(ctx, summaryQuery, countArgs...).Scan(&result.Summary.ObservedPods, &result.Summary.HealthyPods, &result.Summary.UnhealthyPods, &result.Summary.PendingPods, &result.Summary.UnknownPods, &result.Summary.CriticalIssues, &result.Summary.WarningIssues, &result.Summary.AffectedPods, &result.Summary.AffectedWorkloads, &result.Summary.WorkloadIdentityIncompletePods); err != nil {
		return result, err
	}
	clusterQuery := `SELECT count(*) FILTER (WHERE workload_inventory_observed_at IS NULL OR workload_inventory_observed_at<=now()-interval '90 seconds' OR NOT coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false)),
 count(*) FILTER (WHERE workload_inventory IS NULL OR coalesce((workload_inventory->>'podObservationsComplete')::boolean,false)=false OR coalesce(workload_inventory->>'state','Unknown')<>'Observed')
	FROM clusters c LEFT JOIN agent_identities a ON a.cluster_id=c.id WHERE c.organization_id=$1 AND ($2='' OR c.id::text=$2) AND ($3='' OR c.site_id::text=$3) AND ($4='' OR c.fleet_id::text=$4)`
	if err = s.Pool.QueryRow(ctx, clusterQuery, countArgs...).Scan(&result.Summary.StaleClusters, &result.Summary.IncompleteClusters); err != nil {
		return result, err
	}
	return result, nil
}
