-- Monotonic namespace checkpoint ledger for Kordex M3 durable replay registry.
-- Bound to the coordinated kordex-recovery-witness-v1 external witness contract
-- so stale database restores and divergent history fail closed.

CREATE TABLE IF NOT EXISTS replay_registry_checkpoint_heads (
    namespace TEXT PRIMARY KEY,
    sequence BIGINT NOT NULL CHECK (sequence >= 0),
    payload BYTEA NOT NULL,
    payload_sha256 TEXT NOT NULL,
    signature BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS replay_registry_checkpoints (
    namespace TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence >= 0),
    operation_id TEXT NOT NULL,
    operation_sha256 TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('genesis', 'reserve-run', 'accept-run')),
    payload BYTEA NOT NULL,
    payload_sha256 TEXT NOT NULL,
    signature BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (namespace, sequence),
    UNIQUE (namespace, payload_sha256)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_replay_registry_checkpoints_operation
    ON replay_registry_checkpoints (namespace, operation_id)
    WHERE operation_id <> '';

ALTER TABLE replay_registry_audit_log
    DROP CONSTRAINT IF EXISTS replay_registry_audit_log_action_check;

ALTER TABLE replay_registry_audit_log
    ADD CONSTRAINT replay_registry_audit_log_action_check
    CHECK (action IN ('reserve-run', 'accept-run', 'lookup-run', 'resolve-operation'));
