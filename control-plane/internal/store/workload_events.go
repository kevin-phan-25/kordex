package store

import (
	"context"
	"time"
)

// FleetEventFilter bounds tenant-scoped event history queries.
type FleetEventFilter struct {
	ClusterID string
	SiteID    string
	FleetID   string
	Namespace string
	Resource  string
	Reason    string
	Type      string
	Search    string
	Limit     int
	Offset    int
}

type FleetEventObservation struct {
	ClusterID           string     `json:"clusterId"`
	ClusterName         string     `json:"clusterName"`
	SiteID              string     `json:"siteId"`
	SiteName            string     `json:"siteName"`
	FleetID             string     `json:"fleetId"`
	FleetName           string     `json:"fleetName"`
	Fresh               bool       `json:"fresh"`
	ObservationState    string     `json:"observationState"`
	ObservationComplete bool       `json:"observationComplete"`
	EventUID            string     `json:"eventUid"`
	Namespace           string     `json:"namespace,omitempty"`
	Name                string     `json:"name"`
	ResourceUID         string     `json:"resourceUid,omitempty"`
	ResourceKind        string     `json:"resourceKind,omitempty"`
	ResourceName        string     `json:"resourceName,omitempty"`
	Type                string     `json:"type,omitempty"`
	Reason              string     `json:"reason,omitempty"`
	Message             string     `json:"message,omitempty"`
	ReportingController string     `json:"reportingController,omitempty"`
	Count               int32      `json:"count"`
	FirstObservedAt     *time.Time `json:"firstObservedAt,omitempty"`
	LastObservedAt      *time.Time `json:"lastObservedAt,omitempty"`
	LastReportedAt      time.Time  `json:"lastReportedAt"`
}

type FleetEventPage struct {
	Items   []FleetEventObservation `json:"items"`
	Total   int                     `json:"total"`
	Summary FleetEventSummary       `json:"summary"`
	Limit   int                     `json:"limit"`
	Offset  int                     `json:"offset"`
}

type FleetEventSummary struct {
	Clusters             int `json:"clusters"`
	IncompleteClusters   int `json:"incompleteClusters"`
	StaleClusters        int `json:"staleClusters"`
	DisconnectedClusters int `json:"disconnectedClusters"`
}

func (s *Store) FleetWorkloadEvents(ctx context.Context, org string, filter FleetEventFilter) (FleetEventPage, error) {
	page := FleetEventPage{Items: []FleetEventObservation{}, Limit: filter.Limit, Offset: filter.Offset}
	where := ` WHERE e.organization_id=$1
 AND ($2='' OR e.cluster_id=NULLIF($2,'')::uuid) AND ($3='' OR c.site_id=NULLIF($3,'')::uuid) AND ($4='' OR c.fleet_id=NULLIF($4,'')::uuid)
 AND ($5='' OR e.namespace=$5) AND ($6='' OR e.resource_uid=$6) AND ($7='' OR e.reason=$7) AND ($8='' OR e.event_type=$8)
 AND ($9='' OR e.search_vector @@ plainto_tsquery('simple',$9))`
	args := []any{org, filter.ClusterID, filter.SiteID, filter.FleetID, filter.Namespace, filter.Resource, filter.Reason, filter.Type, filter.Search}
	if err := s.Pool.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE c.workload_events_state<>'Observed' OR NOT c.workload_events_complete),
 count(*) FILTER (WHERE c.workload_events_observed_at IS NULL OR c.workload_events_observed_at<=now()-interval '90 seconds'),
 count(*) FILTER (WHERE c.last_heartbeat_at IS NULL OR c.last_heartbeat_at<=now()-interval '90 seconds' OR a.revoked_at IS NOT NULL OR a.expires_at<=now())
 FROM clusters c LEFT JOIN agent_identities a ON a.cluster_id=c.id
 WHERE c.organization_id=$1 AND ($2='' OR c.id=NULLIF($2,'')::uuid) AND ($3='' OR c.site_id=NULLIF($3,'')::uuid) AND ($4='' OR c.fleet_id=NULLIF($4,'')::uuid)`, org, filter.ClusterID, filter.SiteID, filter.FleetID).Scan(&page.Summary.Clusters, &page.Summary.IncompleteClusters, &page.Summary.StaleClusters, &page.Summary.DisconnectedClusters); err != nil {
		return page, err
	}
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM workload_event_observations e JOIN clusters c ON c.id=e.cluster_id AND c.organization_id=e.organization_id`+where, args...).Scan(&page.Total); err != nil {
		return page, err
	}
	query := `SELECT e.cluster_id,c.name,coalesce(c.site_id::text,''),coalesce(si.name,''),coalesce(c.fleet_id::text,''),coalesce(f.name,''),
	 coalesce(c.workload_events_observed_at>now()-interval '90 seconds',false),c.workload_events_state,c.workload_events_complete,e.event_uid,e.namespace,e.event_name,e.resource_uid,e.resource_kind,e.resource_name,e.event_type,e.reason,e.message,e.reporting_controller,e.occurrence_count,e.first_observed_at,e.last_observed_at,e.last_reported_at
 FROM workload_event_observations e JOIN clusters c ON c.id=e.cluster_id AND c.organization_id=e.organization_id
 LEFT JOIN sites si ON si.id=c.site_id AND si.organization_id=c.organization_id
 LEFT JOIN fleets f ON f.id=c.fleet_id AND f.organization_id=c.organization_id` + where + ` ORDER BY e.last_observed_at DESC NULLS LAST,e.last_reported_at DESC,e.event_uid LIMIT $10 OFFSET $11`
	args = append(args, filter.Limit, filter.Offset)
	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var item FleetEventObservation
		if err = rows.Scan(&item.ClusterID, &item.ClusterName, &item.SiteID, &item.SiteName, &item.FleetID, &item.FleetName, &item.Fresh, &item.ObservationState, &item.ObservationComplete,
			&item.EventUID, &item.Namespace, &item.Name, &item.ResourceUID, &item.ResourceKind, &item.ResourceName, &item.Type, &item.Reason, &item.Message,
			&item.ReportingController, &item.Count, &item.FirstObservedAt, &item.LastObservedAt, &item.LastReportedAt); err != nil {
			return page, err
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}
