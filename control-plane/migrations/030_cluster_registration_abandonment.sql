-- Lifecycle support for abandoning never-enrolled cluster registrations
-- distinctly from retiring enrolled clusters (migrations 027-029).
-- An abandoned registration is immutable once marked, can NEVER be set on a
-- cluster that was ever enrolled or retired, and cannot receive new enrollment
-- tokens or agent identities.

ALTER TABLE clusters ADD COLUMN registration_abandoned_at timestamptz;
ALTER TABLE clusters ADD COLUMN registration_abandoned_by text;
ALTER TABLE clusters ADD COLUMN registration_abandon_reason text;

ALTER TABLE clusters ADD CONSTRAINT clusters_abandoned_shape CHECK (
  (registration_abandoned_at IS NULL AND registration_abandoned_by IS NULL AND registration_abandon_reason IS NULL)
  OR (
    registration_abandoned_at IS NOT NULL
    AND registration_abandoned_by IS NOT NULL AND length(btrim(registration_abandoned_by)) > 0
    AND registration_abandon_reason IS NOT NULL AND length(btrim(registration_abandon_reason)) > 0
    AND registration_retired_at IS NULL
    AND cluster_uid IS NULL
  )
);

CREATE FUNCTION kordex_guard_registration_abandoned() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.registration_abandoned_at IS NOT NULL AND (
    NEW.registration_abandoned_at IS DISTINCT FROM OLD.registration_abandoned_at
    OR NEW.registration_abandoned_by IS DISTINCT FROM OLD.registration_abandoned_by
    OR NEW.registration_abandon_reason IS DISTINCT FROM OLD.registration_abandon_reason
    OR NEW.cluster_uid IS DISTINCT FROM OLD.cluster_uid
    OR NEW.registration_retired_at IS DISTINCT FROM OLD.registration_retired_at
  ) THEN
    RAISE EXCEPTION 'abandoned cluster registration is immutable';
  END IF;
  IF OLD.registration_abandoned_at IS NULL AND NEW.registration_abandoned_at IS NOT NULL THEN
    IF OLD.cluster_uid IS NOT NULL OR NEW.cluster_uid IS NOT NULL OR OLD.registration_retired_at IS NOT NULL THEN
      RAISE EXCEPTION 'cannot abandon an enrolled or retired cluster registration; use authorized retirement';
    END IF;
    IF EXISTS (SELECT 1 FROM agent_identities ai WHERE ai.cluster_id = NEW.id) THEN
      RAISE EXCEPTION 'cannot abandon a cluster registration with historical agent identity';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER clusters_guard_registration_abandoned
  BEFORE UPDATE OF registration_abandoned_at, registration_abandoned_by, registration_abandon_reason, cluster_uid, registration_retired_at ON clusters
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_registration_abandoned();

-- Guard agent_identities against enrollment onto an abandoned cluster.
CREATE FUNCTION kordex_guard_no_identity_on_abandoned_cluster() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM clusters c WHERE c.id = NEW.cluster_id AND c.registration_abandoned_at IS NOT NULL) THEN
    RAISE EXCEPTION 'abandoned cluster registration cannot accept an agent identity';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER agent_identities_guard_abandoned_cluster
  BEFORE INSERT OR UPDATE ON agent_identities
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_no_identity_on_abandoned_cluster();

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kordex_runtime') THEN
    GRANT UPDATE (registration_abandoned_at, registration_abandoned_by, registration_abandon_reason) ON clusters TO kordex_runtime;
  END IF;
END
$$;
