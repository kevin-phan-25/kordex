-- Retain stale recovery proofs as immutable history while allowing a fresh
-- signed observation for the same replacement registration.
ALTER TABLE registration_recovery_evidence
  ADD COLUMN superseded_at timestamptz,
  ADD CONSTRAINT registration_recovery_evidence_single_lifecycle_state
    CHECK (consumed_at IS NULL OR superseded_at IS NULL);

DROP INDEX registration_recovery_evidence_pending_snapshot;
CREATE UNIQUE INDEX registration_recovery_evidence_pending_snapshot
  ON registration_recovery_evidence(cluster_id, new_registration_id, lease_resource_version, fencing_generation, operation_digest)
  WHERE consumed_at IS NULL AND superseded_at IS NULL;

CREATE OR REPLACE FUNCTION kordex_guard_recovery_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (to_jsonb(NEW) - 'consumed_at' - 'superseded_at') IS DISTINCT FROM
     (to_jsonb(OLD) - 'consumed_at' - 'superseded_at') THEN
    RAISE EXCEPTION 'registration recovery evidence is immutable';
  END IF;
  IF OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at THEN
    RAISE EXCEPTION 'consumed registration recovery evidence is immutable';
  END IF;
  IF OLD.superseded_at IS NOT NULL AND NEW.superseded_at IS DISTINCT FROM OLD.superseded_at THEN
    RAISE EXCEPTION 'superseded registration recovery evidence is immutable';
  END IF;
  IF NEW.consumed_at IS NOT NULL AND NEW.superseded_at IS NOT NULL THEN
    RAISE EXCEPTION 'registration recovery evidence cannot be consumed and superseded';
  END IF;
  RETURN NEW;
END
$$;

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kordex_runtime') THEN
    REVOKE UPDATE ON registration_recovery_evidence FROM kordex_runtime;
    GRANT UPDATE (consumed_at, superseded_at) ON registration_recovery_evidence TO kordex_runtime;
  END IF;
END $$;
