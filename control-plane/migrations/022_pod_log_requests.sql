-- On-demand log output exists only for an explicit, authorized request. The
-- payload is bounded by the API contract and cleared shortly after completion
-- or request expiry. Request metadata remains briefly for audit and diagnosis.
CREATE TABLE pod_log_requests (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations(id),
    cluster_id uuid NOT NULL REFERENCES clusters(id),
    requested_by text NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 512),
    namespace text NOT NULL CHECK (length(namespace) BETWEEN 1 AND 253),
    pod_name text NOT NULL CHECK (length(pod_name) BETWEEN 1 AND 253),
    pod_uid text NOT NULL CHECK (length(pod_uid) BETWEEN 1 AND 128),
    container_name text NOT NULL CHECK (length(container_name) BETWEEN 1 AND 253),
    previous boolean NOT NULL DEFAULT false,
    tail_lines integer NOT NULL CHECK (tail_lines BETWEEN 1 AND 2000),
    max_bytes integer NOT NULL CHECK (max_bytes BETWEEN 1 AND 262144),
    status text NOT NULL CHECK (status IN ('Pending','Succeeded','Denied','Unavailable','TimedOut','StalePod','InvalidContainer','Failed','Expired')),
    response_text text,
    truncated boolean NOT NULL DEFAULT false,
    requested_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    offered_at timestamptz,
    completed_at timestamptz,
    retrieved_at timestamptz,
    CHECK (response_text IS NULL OR (status='Succeeded' AND octet_length(response_text)<=262144)),
    CHECK (status='Succeeded' OR response_text IS NULL)
);
CREATE INDEX pod_log_requests_pending ON pod_log_requests(cluster_id,requested_at)
    WHERE status='Pending';
CREATE INDEX pod_log_requests_rate ON pod_log_requests(organization_id,cluster_id,requested_by,requested_at);
CREATE INDEX pod_log_requests_expiry ON pod_log_requests(expires_at);
CREATE INDEX pod_log_requests_requested ON pod_log_requests(requested_at);
