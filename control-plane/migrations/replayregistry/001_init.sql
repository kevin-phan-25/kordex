-- Portable durable replay registry v1 schema for Kordex M3.
-- Append-only indefinite retention: no delete/reset paths exist so run IDs,
-- run nonces, manifest digests, and review digests can never be replayed.

CREATE TABLE IF NOT EXISTS replay_registry_schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS replay_registry_sequences (
    namespace TEXT PRIMARY KEY,
    next_sequence BIGINT NOT NULL CHECK (next_sequence >= 1)
);

CREATE TABLE IF NOT EXISTS replay_registry_runs (
    namespace TEXT NOT NULL,
    run_id TEXT NOT NULL,
    run_nonce TEXT NOT NULL,
    canonical_matrix_sha256 TEXT NOT NULL,
    trust_configuration_sha256 TEXT NOT NULL,
    reservation_sequence BIGINT NOT NULL CHECK (reservation_sequence >= 1),
    reservation_id TEXT NOT NULL,
    reservation_sha256 TEXT NOT NULL,
    reservation_receipt_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'accepted')),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (namespace, run_id),
    UNIQUE (namespace, run_nonce),
    UNIQUE (namespace, reservation_id),
    UNIQUE (namespace, reservation_sha256),
    CHECK (expires_at > created_at)
);

CREATE TABLE IF NOT EXISTS replay_registry_acceptances (
    namespace TEXT NOT NULL,
    run_id TEXT NOT NULL,
    run_nonce TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    challenge TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    review_sha256 TEXT NOT NULL,
    trust_configuration_sha256 TEXT NOT NULL,
    canonical_matrix_sha256 TEXT NOT NULL,
    reservation_sha256 TEXT NOT NULL,
    acceptance_sequence BIGINT NOT NULL CHECK (acceptance_sequence >= 1),
    committed_at TIMESTAMPTZ NOT NULL,
    acceptance_receipt_json TEXT NOT NULL,
    PRIMARY KEY (namespace, run_id),
    UNIQUE (namespace, run_nonce),
    UNIQUE (namespace, operation_id),
    UNIQUE (namespace, manifest_sha256),
    UNIQUE (namespace, review_sha256),
    UNIQUE (namespace, reservation_sha256),
    FOREIGN KEY (namespace, run_id) REFERENCES replay_registry_runs (namespace, run_id)
);

CREATE TABLE IF NOT EXISTS replay_registry_audit_log (
    audit_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('reserve-run', 'accept-run', 'lookup-run')),
    outcome TEXT NOT NULL,
    run_id TEXT NOT NULL,
    run_nonce TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence >= 0),
    operation_id TEXT NOT NULL DEFAULT '',
    manifest_sha256 TEXT NOT NULL DEFAULT '',
    review_sha256 TEXT NOT NULL DEFAULT '',
    client_subject TEXT NOT NULL DEFAULT '',
    observed_at TIMESTAMPTZ NOT NULL,
    receipt_signature_hex TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_replay_registry_audit_ns_time
    ON replay_registry_audit_log (namespace, observed_at DESC);
