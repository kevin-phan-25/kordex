-- Each CAS operation receives a monotonic slot in the independent recovery
-- authority log. Nullable columns intentionally make legacy operation history
-- fail closed until an explicitly authorized bootstrap is performed.
ALTER TABLE trust_state_operations
    ADD COLUMN IF NOT EXISTS recovery_sequence BIGINT,
    ADD COLUMN IF NOT EXISTS recovery_event_payload BYTEA,
    ADD COLUMN IF NOT EXISTS recovery_event_digest TEXT,
    ADD COLUMN IF NOT EXISTS recovery_event_signature BYTEA;

CREATE UNIQUE INDEX IF NOT EXISTS trust_state_operations_recovery_sequence
    ON trust_state_operations (customer_id, namespace, recovery_sequence)
    WHERE recovery_sequence IS NOT NULL;

ALTER TABLE trust_state_operations
    ADD CONSTRAINT trust_state_operations_recovery_binding_check
    CHECK (
        (recovery_sequence IS NULL AND recovery_event_payload IS NULL AND recovery_event_digest IS NULL AND recovery_event_signature IS NULL)
        OR
        (recovery_sequence > 0 AND recovery_event_payload IS NOT NULL AND recovery_event_digest IS NOT NULL AND recovery_event_digest ~ '^[a-f0-9]{64}$' AND recovery_event_signature IS NOT NULL AND octet_length(recovery_event_signature) = 64)
    ) NOT VALID;

ALTER TABLE trust_state_operations
    VALIDATE CONSTRAINT trust_state_operations_recovery_binding_check;
