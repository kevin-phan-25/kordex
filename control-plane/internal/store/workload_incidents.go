package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"kordex.local/api/protocol"
)

// FleetIssueIncident is a retained episode derived from signed, bounded pod
// observations. firstObservedAt is when Kordex first observed the issue, not
// necessarily when the workload originally failed.
type FleetIssueIncident struct {
	IncidentID      string          `json:"incidentId"`
	ClusterID       string          `json:"clusterId"`
	ClusterName     string          `json:"clusterName"`
	SiteID          string          `json:"siteId"`
	SiteName        string          `json:"siteName"`
	FleetID         string          `json:"fleetId"`
	FleetName       string          `json:"fleetName"`
	Namespace       string          `json:"namespace"`
	PodUID          string          `json:"podUid"`
	PodName         string          `json:"podName"`
	NodeName        string          `json:"nodeName"`
	OwnerKind       string          `json:"ownerKind"`
	OwnerName       string          `json:"ownerName"`
	IssueCode       string          `json:"issueCode"`
	Severity        string          `json:"severity"`
	State           string          `json:"state"`
	Recurrence      int             `json:"recurrence"`
	FirstObservedAt time.Time       `json:"firstObservedAt"`
	LastObservedAt  time.Time       `json:"lastObservedAt"`
	LastReportedAt  time.Time       `json:"lastReportedAt"`
	ResolvedAt      *time.Time      `json:"resolvedAt,omitempty"`
	Resolution      string          `json:"resolution,omitempty"`
	Evidence        json.RawMessage `json:"evidence"`
	Connected       bool            `json:"connected"`
	Fresh           bool            `json:"fresh"`
}

type FleetIssueIncidentFilter struct {
	ClusterID string
	PodUID    string
	SiteID    string
	FleetID   string
	Namespace string
	Node      string
	Issue     string
	State     string
	Search    string
	Limit     int
	Offset    int
}

type FleetIssueIncidentSummary struct {
	Active               int `json:"active"`
	Resolved             int `json:"resolved"`
	ResourceDeleted      int `json:"resourceDeleted"`
	Historical           int `json:"historical"`
	StaleClusters        int `json:"staleClusters"`
	DisconnectedClusters int `json:"disconnectedClusters"`
}

type FleetIssueIncidentPage struct {
	Items   []FleetIssueIncident      `json:"items"`
	Total   int                       `json:"total"`
	Summary FleetIssueIncidentSummary `json:"summary"`
	Limit   int                       `json:"limit"`
	Offset  int                       `json:"offset"`
}

// syncWorkloadIssueIncidents runs in the same transaction as snapshot
// acceptance. Partial pod snapshots may add directly observed issues, but
// only a complete pod snapshot can resolve or mark a resource deleted.
func syncWorkloadIssueIncidents(ctx context.Context, tx pgx.Tx, organizationID, clusterID string, inventory *protocol.ClusterWorkloadInventory) error {
	if inventory == nil {
		return nil
	}
	podObservations := inventory.PodObservations
	if podObservations == nil {
		podObservations = []protocol.PodObservation{}
	}
	podsJSON, err := json.Marshal(podObservations)
	if err != nil {
		return err
	}
	const upsertActive = `
WITH pods AS (SELECT p FROM jsonb_array_elements($3::jsonb) p),
issues AS (
 SELECT pod.p, i AS issue FROM pods AS pod
 CROSS JOIN LATERAL jsonb_array_elements(coalesce(pod.p->'issues','[]'::jsonb)) i
 WHERE i->>'state'='Active' AND nullif(i->>'code','') IS NOT NULL
   AND nullif(pod.p->>'namespace','') IS NOT NULL AND nullif(pod.p->>'uid','') IS NOT NULL AND nullif(pod.p->>'name','') IS NOT NULL
), unique_issues AS (
 SELECT DISTINCT ON (p->>'namespace',p->>'uid',issue->>'code') p,issue
 FROM issues ORDER BY p->>'namespace',p->>'uid',issue->>'code'
)
INSERT INTO workload_issue_incidents (
 organization_id,cluster_id,namespace,pod_uid,pod_name,node_name,owner_kind,owner_name,
 issue_code,severity,state,recurrence,first_observed_at,last_observed_at,last_reported_at,evidence
)
SELECT $1,$2,p->>'namespace',p->>'uid',p->>'name',coalesce(p->>'nodeName',''),coalesce(p->>'ownerKind',''),coalesce(p->>'ownerName',''),
 issue->>'code',issue->>'severity','Active',
 coalesce((SELECT max(old.recurrence)+1 FROM workload_issue_incidents old WHERE old.cluster_id=$2 AND old.namespace=p->>'namespace' AND old.pod_uid=p->>'uid' AND old.issue_code=issue->>'code'),1),
 $4,$4,$4,jsonb_build_object('issue',issue,'phase',coalesce(p->>'phase',''),'ready',coalesce((p->>'ready')::boolean,false),'containers',coalesce(p->'containers','[]'::jsonb),'conditions',coalesce(p->'conditions','[]'::jsonb))
FROM unique_issues
ON CONFLICT (cluster_id,namespace,pod_uid,issue_code) WHERE state='Active'
DO UPDATE SET pod_name=excluded.pod_name,node_name=excluded.node_name,owner_kind=excluded.owner_kind,owner_name=excluded.owner_name,
 severity=CASE WHEN excluded.last_reported_at>=workload_issue_incidents.last_reported_at THEN excluded.severity ELSE workload_issue_incidents.severity END,
 last_observed_at=greatest(workload_issue_incidents.last_observed_at,excluded.last_observed_at),
 last_reported_at=greatest(workload_issue_incidents.last_reported_at,excluded.last_reported_at),
 evidence=CASE WHEN excluded.last_reported_at>=workload_issue_incidents.last_reported_at THEN excluded.evidence ELSE workload_issue_incidents.evidence END`
	if _, err = tx.Exec(ctx, upsertActive, organizationID, clusterID, podsJSON, inventory.ObservedAt); err != nil {
		return err
	}
	if !inventory.PodObservationsComplete {
		return nil
	}

	const resolvePresent = `
WITH pods AS (SELECT p FROM jsonb_array_elements($2::jsonb) p)
UPDATE workload_issue_incidents incident
SET state='Resolved',resolved_at=$3,
 resolution=CASE WHEN EXISTS (
   SELECT 1 FROM pods JOIN LATERAL jsonb_array_elements(coalesce(p->'issues','[]'::jsonb)) issue ON true
   WHERE p->>'namespace'=incident.namespace AND p->>'uid'=incident.pod_uid
     AND issue->>'code'=incident.issue_code AND issue->>'state'='Historical'
 ) THEN 'ObservedHistorical' ELSE 'AbsentFromCompletePodObservation' END,
 last_reported_at=greatest(incident.last_reported_at,$3),
 evidence=incident.evidence || jsonb_build_object('resolutionObservedAt',$3)
WHERE incident.cluster_id=$1 AND incident.state='Active'
 AND EXISTS (SELECT 1 FROM pods WHERE p->>'namespace'=incident.namespace AND p->>'uid'=incident.pod_uid)
 AND NOT EXISTS (
   SELECT 1 FROM pods JOIN LATERAL jsonb_array_elements(coalesce(p->'issues','[]'::jsonb)) issue ON true
   WHERE p->>'namespace'=incident.namespace AND p->>'uid'=incident.pod_uid
     AND issue->>'code'=incident.issue_code AND issue->>'state'='Active'
 )`
	if _, err = tx.Exec(ctx, resolvePresent, clusterID, podsJSON, inventory.ObservedAt); err != nil {
		return err
	}
	const markDeleted = `
WITH pods AS (SELECT p FROM jsonb_array_elements($2::jsonb) p)
UPDATE workload_issue_incidents incident
SET state='ResourceDeleted',resolved_at=$3,resolution='PodUIDAbsentFromCompleteSnapshot',
 last_reported_at=greatest(incident.last_reported_at,$3),
 evidence=incident.evidence || jsonb_build_object('deletionObservedAt',$3)
WHERE incident.cluster_id=$1 AND incident.state='Active'
 AND NOT EXISTS (SELECT 1 FROM pods WHERE p->>'namespace'=incident.namespace AND p->>'uid'=incident.pod_uid)`
	if _, err = tx.Exec(ctx, markDeleted, clusterID, podsJSON, inventory.ObservedAt); err != nil {
		return err
	}

	const insertHistorical = `
WITH pods AS (SELECT p FROM jsonb_array_elements($3::jsonb) p),
issues AS (
 SELECT pod.p,i AS issue FROM pods AS pod
 CROSS JOIN LATERAL jsonb_array_elements(coalesce(pod.p->'issues','[]'::jsonb)) i
 WHERE i->>'state'='Historical' AND nullif(i->>'code','') IS NOT NULL
   AND nullif(pod.p->>'namespace','') IS NOT NULL AND nullif(pod.p->>'uid','') IS NOT NULL AND nullif(pod.p->>'name','') IS NOT NULL
), unique_issues AS (
 SELECT DISTINCT ON (p->>'namespace',p->>'uid',issue->>'code') p,issue
 FROM issues ORDER BY p->>'namespace',p->>'uid',issue->>'code'
)
INSERT INTO workload_issue_incidents (
 organization_id,cluster_id,namespace,pod_uid,pod_name,node_name,owner_kind,owner_name,
 issue_code,severity,state,recurrence,first_observed_at,last_observed_at,last_reported_at,evidence
)
SELECT $1,$2,p->>'namespace',p->>'uid',p->>'name',coalesce(p->>'nodeName',''),coalesce(p->>'ownerKind',''),coalesce(p->>'ownerName',''),
 issue->>'code',issue->>'severity','Historical',1,$4,$4,$4,
 jsonb_build_object('issue',issue,'phase',coalesce(p->>'phase',''),'ready',coalesce((p->>'ready')::boolean,false),'containers',coalesce(p->'containers','[]'::jsonb),'conditions',coalesce(p->'conditions','[]'::jsonb))
FROM unique_issues
WHERE NOT EXISTS (
 SELECT 1 FROM workload_issue_incidents prior
 WHERE prior.cluster_id=$2 AND prior.namespace=p->>'namespace' AND prior.pod_uid=p->>'uid' AND prior.issue_code=issue->>'code'
)
ON CONFLICT (cluster_id,namespace,pod_uid,issue_code) WHERE state='Historical'
DO NOTHING`
	if _, err = tx.Exec(ctx, insertHistorical, organizationID, clusterID, podsJSON, inventory.ObservedAt); err != nil {
		return err
	}
	// Keep at most 50,000 non-active episodes for a cluster and retain no
	// non-active history older than 90 days. Current active issues are never
	// evicted by this retention policy.
	_, err = tx.Exec(ctx, `DELETE FROM workload_issue_incidents i WHERE i.cluster_id=$1 AND i.state<>'Active' AND (
 i.last_observed_at<now()-interval '90 days' OR i.incident_id IN (
  SELECT incident_id FROM workload_issue_incidents WHERE cluster_id=$1 AND state<>'Active'
  ORDER BY last_observed_at DESC,incident_id DESC OFFSET 50000
 ))`, clusterID)
	return err
}

func (s *Store) FleetWorkloadIncidents(ctx context.Context, organizationID string, filter FleetIssueIncidentFilter) (FleetIssueIncidentPage, error) {
	page := FleetIssueIncidentPage{Items: []FleetIssueIncident{}, Limit: filter.Limit, Offset: filter.Offset}
	args := []any{organizationID, filter.ClusterID, filter.SiteID, filter.FleetID, filter.Namespace, filter.Node, filter.Issue, filter.State, filter.Search, filter.PodUID}
	base := ` FROM workload_issue_incidents i
 JOIN clusters c ON c.id=i.cluster_id AND c.organization_id=i.organization_id
 JOIN sites s ON s.id=c.site_id AND s.organization_id=c.organization_id
 JOIN fleets f ON f.id=c.fleet_id AND f.organization_id=c.organization_id
 LEFT JOIN agent_identities a ON a.cluster_id=c.id `
	where := ` WHERE i.organization_id=$1 AND ($2='' OR i.cluster_id::text=$2) AND ($3='' OR c.site_id::text=$3)
 AND ($4='' OR c.fleet_id::text=$4) AND ($5='' OR i.namespace=$5) AND ($6='' OR i.node_name=$6)
 AND ($7='' OR i.issue_code=$7) AND ($8='All' OR i.state=$8)
 AND ($9='' OR to_tsvector('simple',i.pod_name || ' ' || i.namespace || ' ' || i.issue_code || ' ' || i.owner_name) @@ plainto_tsquery('simple',$9))
 AND ($10='' OR i.pod_uid=$10)`
	if err := s.Pool.QueryRow(ctx, `SELECT count(*)`+base+where, args...).Scan(&page.Total); err != nil {
		return page, err
	}
	query := `SELECT i.incident_id::text,i.cluster_id::text,c.name,c.site_id::text,s.name,c.fleet_id::text,f.name,
 i.namespace,i.pod_uid,i.pod_name,i.node_name,i.owner_kind,i.owner_name,i.issue_code,i.severity,i.state,i.recurrence,
 i.first_observed_at,i.last_observed_at,i.last_reported_at,i.resolved_at,i.resolution,i.evidence::text,
 coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false),
		coalesce(i.last_reported_at>now()-interval '90 seconds',false)` + base + where + ` ORDER BY i.last_observed_at DESC,i.incident_id DESC LIMIT $11 OFFSET $12`
	rows, err := s.Pool.Query(ctx, query, append(args, filter.Limit, filter.Offset)...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var item FleetIssueIncident
		var evidence string
		if err = rows.Scan(&item.IncidentID, &item.ClusterID, &item.ClusterName, &item.SiteID, &item.SiteName, &item.FleetID, &item.FleetName,
			&item.Namespace, &item.PodUID, &item.PodName, &item.NodeName, &item.OwnerKind, &item.OwnerName, &item.IssueCode, &item.Severity, &item.State, &item.Recurrence,
			&item.FirstObservedAt, &item.LastObservedAt, &item.LastReportedAt, &item.ResolvedAt, &item.Resolution, &evidence, &item.Connected, &item.Fresh); err != nil {
			return page, err
		}
		item.Evidence = json.RawMessage(evidence)
		page.Items = append(page.Items, item)
	}
	if err = rows.Err(); err != nil {
		return page, err
	}
	summaryArgs := []any{organizationID, filter.ClusterID, filter.SiteID, filter.FleetID}
	summaryQuery := `SELECT
 count(*) FILTER (WHERE i.state='Active'),count(*) FILTER (WHERE i.state='Resolved'),
 count(*) FILTER (WHERE i.state='ResourceDeleted'),count(*) FILTER (WHERE i.state='Historical'),
 count(DISTINCT i.cluster_id) FILTER (WHERE i.last_reported_at<=now()-interval '90 seconds'),
 count(DISTINCT i.cluster_id) FILTER (WHERE NOT coalesce(c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false))` + base + ` WHERE i.organization_id=$1 AND ($2='' OR i.cluster_id::text=$2) AND ($3='' OR c.site_id::text=$3) AND ($4='' OR c.fleet_id::text=$4)`
	if err = s.Pool.QueryRow(ctx, summaryQuery, summaryArgs...).Scan(&page.Summary.Active, &page.Summary.Resolved, &page.Summary.ResourceDeleted, &page.Summary.Historical, &page.Summary.StaleClusters, &page.Summary.DisconnectedClusters); err != nil {
		return page, err
	}
	return page, nil
}
