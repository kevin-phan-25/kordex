-- Maintain a tenant-scoped, indexed current-pod projection for fleet queries.
-- The original JSON inventory remains the authoritative signed report snapshot.
CREATE TABLE workload_pod_observations (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    cluster_id uuid NOT NULL REFERENCES clusters(id),
    namespace text NOT NULL,
    pod_uid text NOT NULL,
    pod_name text NOT NULL,
    node_name text NOT NULL DEFAULT '',
    owner_kind text NOT NULL DEFAULT '',
    owner_name text NOT NULL DEFAULT '',
    phase text NOT NULL DEFAULT '',
    ready boolean NOT NULL DEFAULT false,
    observed_at timestamptz NOT NULL,
    pod jsonb NOT NULL CHECK (jsonb_typeof(pod) = 'object'),
    active_issue_codes text[] NOT NULL DEFAULT '{}',
    historical_issue_codes text[] NOT NULL DEFAULT '{}',
    has_active_critical_issue boolean NOT NULL DEFAULT false,
    has_active_warning_issue boolean NOT NULL DEFAULT false,
    search_vector tsvector GENERATED ALWAYS AS (
        to_tsvector('simple', coalesce(pod_name,'') || ' ' || coalesce(namespace,'') || ' ' ||
            coalesce(node_name,'') || ' ' || coalesce(owner_kind,'') || ' ' || coalesce(owner_name,''))
    ) STORED,
    PRIMARY KEY (cluster_id, namespace, pod_uid),
    FOREIGN KEY (organization_id, cluster_id) REFERENCES clusters(organization_id, id)
);
CREATE INDEX workload_pods_org_order ON workload_pod_observations(organization_id, cluster_id, namespace, pod_name, pod_uid);
CREATE INDEX workload_pods_namespace_order ON workload_pod_observations(organization_id, namespace, cluster_id, pod_name, pod_uid);
CREATE INDEX workload_pods_org_node ON workload_pod_observations(organization_id, node_name, cluster_id);
CREATE INDEX workload_pods_org_owner ON workload_pod_observations(organization_id, owner_kind, owner_name, cluster_id);
CREATE INDEX clusters_org_site ON clusters(organization_id, site_id, id);
CREATE INDEX clusters_org_fleet ON clusters(organization_id, fleet_id, id);
CREATE INDEX workload_pods_active_issues ON workload_pod_observations USING gin(active_issue_codes);
CREATE INDEX workload_pods_historical_issues ON workload_pod_observations USING gin(historical_issue_codes);
CREATE INDEX workload_pods_critical ON workload_pod_observations(organization_id,cluster_id) WHERE has_active_critical_issue;
CREATE INDEX workload_pods_warning ON workload_pod_observations(organization_id,cluster_id) WHERE has_active_warning_issue;
CREATE INDEX workload_pods_search ON workload_pod_observations USING gin(search_vector);

-- Backfill from the already-persisted authenticated inventory. An incomplete
-- snapshot is still indexed for inspection, with its freshness/completeness
-- kept on the parent cluster record and returned separately by queries.
INSERT INTO workload_pod_observations (
    organization_id, cluster_id, namespace, pod_uid, pod_name, node_name,
    owner_kind, owner_name, phase, ready, observed_at, pod,
    active_issue_codes, historical_issue_codes, has_active_critical_issue, has_active_warning_issue
)
SELECT c.organization_id, c.id, p.value->>'namespace', p.value->>'uid', p.value->>'name',
       coalesce(p.value->>'nodeName',''), coalesce(p.value->>'ownerKind',''),
       coalesce(p.value->>'ownerName',''), coalesce(p.value->>'phase',''),
       coalesce((p.value->>'ready')::boolean,false),
       coalesce(c.workload_inventory_observed_at, now()), p.value,
       coalesce((SELECT array_agg(DISTINCT i.value->>'code') FROM jsonb_array_elements(coalesce(p.value->'issues','[]'::jsonb)) i(value) WHERE i.value->>'state'='Active' AND nullif(i.value->>'code','') IS NOT NULL), '{}'::text[]),
       coalesce((SELECT array_agg(DISTINCT i.value->>'code') FROM jsonb_array_elements(coalesce(p.value->'issues','[]'::jsonb)) i(value) WHERE i.value->>'state'='Historical' AND nullif(i.value->>'code','') IS NOT NULL), '{}'::text[]),
       EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(p.value->'issues','[]'::jsonb)) i(value) WHERE i.value->>'state'='Active' AND i.value->>'severity'='Critical'),
       EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(p.value->'issues','[]'::jsonb)) i(value) WHERE i.value->>'state'='Active' AND i.value->>'severity'='Warning')
FROM clusters c
CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(c.workload_inventory->'podObservations')='array'
         THEN c.workload_inventory->'podObservations' ELSE '[]'::jsonb END
) p(value)
WHERE c.workload_inventory IS NOT NULL
  AND nullif(p.value->>'namespace','') IS NOT NULL
  AND nullif(p.value->>'uid','') IS NOT NULL
  AND nullif(p.value->>'name','') IS NOT NULL
ON CONFLICT (cluster_id, namespace, pod_uid) DO NOTHING;
