ALTER TABLE clusters
    ADD COLUMN workload_events_state text NOT NULL DEFAULT 'Unknown',
    ADD COLUMN workload_events_complete boolean NOT NULL DEFAULT false,
    ADD COLUMN workload_events_observed_at timestamptz,
    ADD COLUMN workload_events_resource_version text;

CREATE TABLE workload_event_observations (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    cluster_id uuid NOT NULL REFERENCES clusters(id),
    event_uid text NOT NULL,
    namespace text NOT NULL DEFAULT '',
    event_name text NOT NULL,
    resource_uid text NOT NULL DEFAULT '',
    resource_kind text NOT NULL DEFAULT '',
    resource_name text NOT NULL DEFAULT '',
    event_type text NOT NULL DEFAULT '',
    reason text NOT NULL DEFAULT '',
    message text NOT NULL DEFAULT '',
    reporting_controller text NOT NULL DEFAULT '',
    occurrence_count integer NOT NULL DEFAULT 1 CHECK (occurrence_count >= 0),
    first_observed_at timestamptz,
    last_observed_at timestamptz,
    last_reported_at timestamptz NOT NULL,
    search_vector tsvector GENERATED ALWAYS AS (
        to_tsvector('simple', coalesce(event_name,'') || ' ' || coalesce(namespace,'') || ' ' ||
            coalesce(resource_name,'') || ' ' || coalesce(reason,'') || ' ' || coalesce(message,''))
    ) STORED,
    PRIMARY KEY (cluster_id, event_uid),
    FOREIGN KEY (organization_id, cluster_id) REFERENCES clusters(organization_id, id)
);
CREATE INDEX workload_events_org_time ON workload_event_observations(organization_id, last_observed_at DESC, cluster_id);
CREATE INDEX workload_events_cluster_namespace_time ON workload_event_observations(cluster_id, namespace, last_observed_at DESC);
CREATE INDEX workload_events_resource ON workload_event_observations(organization_id, resource_uid, last_observed_at DESC) WHERE resource_uid <> '';
CREATE INDEX workload_events_reason ON workload_event_observations(organization_id, reason, last_observed_at DESC);
CREATE INDEX workload_events_type ON workload_event_observations(organization_id, event_type, last_observed_at DESC);
CREATE INDEX workload_events_search ON workload_event_observations USING gin(search_vector);
