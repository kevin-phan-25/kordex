CREATE TABLE IF NOT EXISTS kordex_recovery_schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS kordex_recovery_events (
    customer_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence >= 0),
    operation_id TEXT NOT NULL,
    operation_sha256 TEXT NOT NULL CHECK (operation_sha256 ~ '^[a-f0-9]{64}$'),
    payload BYTEA NOT NULL,
    payload_sha256 TEXT NOT NULL CHECK (payload_sha256 ~ '^[a-f0-9]{64}$'),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (customer_id, namespace, sequence),
    UNIQUE (customer_id, namespace, operation_id)
);

CREATE TABLE IF NOT EXISTS kordex_recovery_heads (
    customer_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence >= 0),
    payload BYTEA NOT NULL,
    payload_sha256 TEXT NOT NULL CHECK (payload_sha256 ~ '^[a-f0-9]{64}$'),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (customer_id, namespace)
);
