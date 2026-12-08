-- Registration recovery is an explicit, auditable two-person decision. Lease
-- expiry alone never changes the active registration or fencing generation.
ALTER TABLE clusters ADD COLUMN fencing_generation bigint NOT NULL DEFAULT 0 CHECK (fencing_generation >= 0);

CREATE TABLE registration_recovery_evidence (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    old_registration_id uuid NOT NULL,
    new_registration_id uuid NOT NULL,
    cluster_uid text NOT NULL CHECK (length(cluster_uid) BETWEEN 1 AND 128),
    lease_resource_version text NOT NULL CHECK (length(lease_resource_version) BETWEEN 1 AND 64),
    fencing_generation bigint NOT NULL CHECK (fencing_generation >= 0),
    node_maintenance_count integer NOT NULL CHECK (node_maintenance_count BETWEEN 0 AND 10000),
    active_operation_count integer NOT NULL CHECK (active_operation_count BETWEEN 0 AND node_maintenance_count),
    pending_acknowledgement_count integer NOT NULL CHECK (pending_acknowledgement_count BETWEEN 0 AND node_maintenance_count),
    active_reservation_count integer NOT NULL CHECK (active_reservation_count BETWEEN 0 AND 10000),
    old_identity_key_id text,
    old_identity_signature text,
    operation_digest text NOT NULL CHECK (operation_digest ~ '^[a-f0-9]{64}$'),
    evidence jsonb NOT NULL,
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    consumed_at timestamptz,
    FOREIGN KEY (organization_id, cluster_id) REFERENCES clusters(organization_id, id),
    CHECK (old_registration_id <> new_registration_id),
    CHECK ((old_identity_key_id IS NULL) = (old_identity_signature IS NULL))
);
CREATE INDEX registration_recovery_evidence_latest
    ON registration_recovery_evidence(cluster_id, received_at DESC);
CREATE UNIQUE INDEX registration_recovery_evidence_pending_snapshot
    ON registration_recovery_evidence(cluster_id, new_registration_id, lease_resource_version, fencing_generation, operation_digest)
    WHERE consumed_at IS NULL;

CREATE TABLE registration_recoveries (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    evidence_id uuid NOT NULL REFERENCES registration_recovery_evidence(id),
    mode text NOT NULL CHECK (mode IN ('old-identity','independent-evidence')),
    initiated_by text NOT NULL CHECK (length(initiated_by) BETWEEN 1 AND 255),
    approved_by text CHECK (approved_by IS NULL OR length(approved_by) BETWEEN 1 AND 255),
    state text NOT NULL CHECK (state IN ('PendingApproval','Authorized','Rejected','Applied','Expired')),
    authorization_json jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    approved_at timestamptz,
    completed_at timestamptz,
    FOREIGN KEY (organization_id, cluster_id) REFERENCES clusters(organization_id, id),
    CHECK (approved_by IS NULL OR approved_by <> initiated_by),
    CHECK (state = 'Expired' OR ((state IN ('Authorized','Applied')) = (authorization_json IS NOT NULL)))
);
CREATE UNIQUE INDEX registration_recovery_one_pending
    ON registration_recoveries(cluster_id) WHERE state IN ('PendingApproval','Authorized');
