-- Retain bounded workload issue episodes independently from the current pod
-- projection. These are operational observations, not security audit records.
CREATE TABLE workload_issue_incidents (
    incident_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id),
    cluster_id uuid NOT NULL,
    namespace text NOT NULL,
    pod_uid text NOT NULL,
    pod_name text NOT NULL,
    node_name text NOT NULL DEFAULT '',
    owner_kind text NOT NULL DEFAULT '',
    owner_name text NOT NULL DEFAULT '',
    issue_code text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('Info','Warning','Critical')),
    state text NOT NULL CHECK (state IN ('Active','Resolved','ResourceDeleted','Historical')),
    recurrence integer NOT NULL CHECK (recurrence > 0),
    first_observed_at timestamptz NOT NULL,
    last_observed_at timestamptz NOT NULL,
    last_reported_at timestamptz NOT NULL,
    resolved_at timestamptz,
    resolution text NOT NULL DEFAULT '',
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    FOREIGN KEY (organization_id, cluster_id) REFERENCES clusters(organization_id, id),
    CHECK ((state IN ('Resolved','ResourceDeleted') AND resolved_at IS NOT NULL AND resolution <> '') OR
           (state IN ('Active','Historical') AND resolved_at IS NULL AND resolution = ''))
);
CREATE UNIQUE INDEX workload_issue_active_unique
    ON workload_issue_incidents(cluster_id, namespace, pod_uid, issue_code)
    WHERE state = 'Active';
CREATE UNIQUE INDEX workload_issue_historical_unique
    ON workload_issue_incidents(cluster_id, namespace, pod_uid, issue_code)
    WHERE state = 'Historical';
CREATE INDEX workload_issue_org_last_seen
    ON workload_issue_incidents(organization_id, last_observed_at DESC, incident_id DESC);
CREATE INDEX workload_issue_org_state_last_seen
    ON workload_issue_incidents(organization_id, state, last_observed_at DESC, incident_id DESC);
CREATE INDEX workload_issue_resource
    ON workload_issue_incidents(organization_id, cluster_id, namespace, pod_uid, last_observed_at DESC);
CREATE INDEX workload_issue_search
    ON workload_issue_incidents USING gin(to_tsvector('simple', pod_name || ' ' || namespace || ' ' || issue_code || ' ' || owner_name));
