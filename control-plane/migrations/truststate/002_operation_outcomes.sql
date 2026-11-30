-- Stable CAS operation outcomes are separate from per-request challenges. The
-- operation row is committed atomically with the generation head and can be
-- queried after a lost acknowledgement even after later generations advance.
CREATE TABLE IF NOT EXISTS trust_state_operations (
    customer_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    operation_sha256 TEXT NOT NULL CHECK (operation_sha256 ~ '^[a-f0-9]{64}$'),
    outcome TEXT NOT NULL CHECK (outcome IN ('committed', 'rejected')),
    target_sequence BIGINT NOT NULL CHECK (target_sequence >= 1),
    target_configuration_sha256 TEXT NOT NULL CHECK (target_configuration_sha256 ~ '^[a-f0-9]{64}$'),
    target_root_fingerprint TEXT NOT NULL CHECK (target_root_fingerprint ~ '^[a-f0-9]{64}$'),
    target_root_signature_sha256 TEXT NOT NULL CHECK (target_root_signature_sha256 ~ '^[a-f0-9]{64}$'),
    result_sequence BIGINT NOT NULL CHECK (result_sequence >= 0),
    result_configuration_sha256 TEXT NOT NULL CHECK (result_configuration_sha256 ~ '^[a-f0-9]{64}$'),
    result_root_fingerprint TEXT NOT NULL CHECK (result_root_fingerprint ~ '^[a-f0-9]{64}$'),
    result_root_signature_sha256 TEXT NOT NULL CHECK (result_root_signature_sha256 ~ '^[a-f0-9]{64}$'),
    original_request_id TEXT NOT NULL CHECK (original_request_id ~ '^[a-f0-9]{64}$'),
    decided_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (customer_id, namespace, operation_id)
);

CREATE TABLE IF NOT EXISTS trust_state_operation_resolution_audit (
    resolution_seq BIGSERIAL PRIMARY KEY,
    audit_id TEXT NOT NULL UNIQUE,
    customer_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    operation_sha256 TEXT NOT NULL CHECK (operation_sha256 ~ '^[a-f0-9]{64}$'),
    outcome TEXT NOT NULL CHECK (outcome IN ('committed', 'rejected')),
    request_id TEXT NOT NULL CHECK (request_id ~ '^[a-f0-9]{64}$'),
    attestation_fingerprint TEXT NOT NULL CHECK (attestation_fingerprint ~ '^[a-f0-9]{64}$'),
    observed_at TIMESTAMPTZ NOT NULL,
    receipt_signature_hex TEXT NOT NULL CHECK (receipt_signature_hex ~ '^[a-f0-9]{128}$'),
    client_subject TEXT NOT NULL DEFAULT '',
    CONSTRAINT trust_state_operation_resolution_challenge_key UNIQUE (customer_id, namespace, request_id)
);

CREATE INDEX IF NOT EXISTS idx_trust_state_operations_target
    ON trust_state_operations (customer_id, namespace, target_sequence);
