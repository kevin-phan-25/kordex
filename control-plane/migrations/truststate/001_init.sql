-- Kordex Portable Reference Trust-State Service (protocol kordex-m3-trust-state-v2)
-- Vendor-neutral PostgreSQL schema with atomic CAS heads, immutable generation history,
-- append-only signed audit log, and startup recovery-floor tracking.

CREATE TABLE IF NOT EXISTS trust_state_schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS trust_state_heads (
    customer_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence >= 1),
    configuration_sha256 TEXT NOT NULL CHECK (configuration_sha256 ~ '^[a-f0-9]{64}$'),
    configuration_canonical_json TEXT NOT NULL,
    root_fingerprint TEXT NOT NULL CHECK (root_fingerprint ~ '^[a-f0-9]{64}$'),
    root_signature_sha256 TEXT NOT NULL CHECK (root_signature_sha256 ~ '^[a-f0-9]{64}$'),
    root_signature_hex TEXT NOT NULL CHECK (root_signature_hex ~ '^[a-f0-9]{128}$'),
    transition_id TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (customer_id, namespace)
);

CREATE TABLE IF NOT EXISTS trust_state_generations (
    customer_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence >= 1),
    configuration_sha256 TEXT NOT NULL CHECK (configuration_sha256 ~ '^[a-f0-9]{64}$'),
    configuration_canonical_json TEXT NOT NULL,
    root_fingerprint TEXT NOT NULL CHECK (root_fingerprint ~ '^[a-f0-9]{64}$'),
    root_signature_sha256 TEXT NOT NULL CHECK (root_signature_sha256 ~ '^[a-f0-9]{64}$'),
    root_signature_hex TEXT NOT NULL CHECK (root_signature_hex ~ '^[a-f0-9]{128}$'),
    transition_id TEXT NOT NULL,
    committed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (customer_id, namespace, sequence)
);

CREATE TABLE IF NOT EXISTS trust_state_audit_log (
    audit_seq BIGSERIAL PRIMARY KEY,
    audit_id TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL CHECK (action IN ('read-state', 'compare-and-swap')),
    status TEXT NOT NULL CHECK (status IN ('current', 'committed', 'conflict')),
    backend_identity TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    transition_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id ~ '^[a-f0-9]{64}$'),
    sequence BIGINT NOT NULL CHECK (sequence >= 0),
    configuration_sha256 TEXT NOT NULL CHECK (configuration_sha256 ~ '^[a-f0-9]{64}$'),
    root_fingerprint TEXT NOT NULL CHECK (root_fingerprint ~ '^[a-f0-9]{64}$'),
    root_signature_sha256 TEXT NOT NULL CHECK (root_signature_sha256 ~ '^[a-f0-9]{64}$'),
    attestation_fingerprint TEXT NOT NULL CHECK (attestation_fingerprint ~ '^[a-f0-9]{64}$'),
    observed_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    receipt_signature_hex TEXT NOT NULL CHECK (receipt_signature_hex ~ '^[a-f0-9]{128}$'),
    client_subject TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_trust_state_audit_customer_ns_seq
    ON trust_state_audit_log (customer_id, namespace, audit_seq DESC);

CREATE INDEX IF NOT EXISTS idx_trust_state_audit_request_id
    ON trust_state_audit_log (request_id);
