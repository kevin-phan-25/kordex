-- Preserve the signed genesis as the first immutable event so the complete
-- authority hash chain can be verified after service restart.
ALTER TABLE kordex_recovery_events
    DROP CONSTRAINT IF EXISTS kordex_recovery_events_sequence_check;

ALTER TABLE kordex_recovery_events
    ADD CONSTRAINT kordex_recovery_events_sequence_check CHECK (sequence >= 0) NOT VALID;

ALTER TABLE kordex_recovery_events
    VALIDATE CONSTRAINT kordex_recovery_events_sequence_check;
