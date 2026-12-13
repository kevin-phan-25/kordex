-- Retire a compromised cluster registration without erasing its audit or
-- recovery history. A new, independently enrolled registration may then bind
-- the same Kubernetes UID while all old registration authority stays retired.
ALTER TABLE clusters ADD COLUMN registration_retired_at timestamptz;
ALTER TABLE clusters DROP CONSTRAINT clusters_cluster_uid_key;
CREATE UNIQUE INDEX clusters_active_cluster_uid_unique
  ON clusters(cluster_uid)
  WHERE cluster_uid IS NOT NULL AND registration_retired_at IS NULL;

CREATE TABLE cluster_registration_retirements (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL,
  cluster_id uuid NOT NULL,
  cluster_uid text NOT NULL CHECK (length(cluster_uid) BETWEEN 1 AND 128),
  recovery_operator_key_id text NOT NULL CHECK (length(recovery_operator_key_id)=64),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
  initiated_by text NOT NULL,
  approved_by text,
  state text NOT NULL CHECK (state IN ('PendingApproval','Retired','Rejected')),
  created_at timestamptz NOT NULL DEFAULT now(),
  approved_at timestamptz,
  UNIQUE (organization_id, id),
  FOREIGN KEY (organization_id, cluster_id) REFERENCES clusters(organization_id, id),
  CHECK ((state='Retired') = (approved_by IS NOT NULL AND approved_at IS NOT NULL)),
  CHECK (approved_by IS NULL OR approved_by<>initiated_by)
);
CREATE UNIQUE INDEX cluster_registration_retirements_one_pending
  ON cluster_registration_retirements(cluster_id) WHERE state='PendingApproval';

CREATE FUNCTION kordex_guard_cluster_registration_retirement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
     OR NEW.cluster_id IS DISTINCT FROM OLD.cluster_id
     OR NEW.cluster_uid IS DISTINCT FROM OLD.cluster_uid
     OR NEW.recovery_operator_key_id IS DISTINCT FROM OLD.recovery_operator_key_id
     OR NEW.reason IS DISTINCT FROM OLD.reason
     OR NEW.initiated_by IS DISTINCT FROM OLD.initiated_by
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'cluster registration retirement request is immutable';
  END IF;
  IF OLD.state <> 'PendingApproval' OR NEW.state NOT IN ('Retired','Rejected') THEN
    RAISE EXCEPTION 'invalid cluster registration retirement transition';
  END IF;
  IF NEW.state='Retired' AND (NEW.approved_by IS NULL OR NEW.approved_by=NEW.initiated_by OR NEW.approved_at IS NULL) THEN
    RAISE EXCEPTION 'registration retirement requires independent approval';
  END IF;
  IF NEW.state='Retired' AND NOT EXISTS (
    SELECT 1 FROM clusters c WHERE c.id=NEW.cluster_id AND c.registration_retired_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'cluster registration must be retired before approval is recorded';
  END IF;
  IF NEW.state='Rejected' AND (NEW.approved_by IS NOT NULL OR NEW.approved_at IS NOT NULL) THEN
    RAISE EXCEPTION 'rejected registration retirement cannot record approval';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER cluster_registration_retirements_guard
  BEFORE UPDATE ON cluster_registration_retirements
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_cluster_registration_retirement();

CREATE FUNCTION kordex_guard_registration_retired_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.registration_retired_at IS NOT NULL AND NEW.registration_retired_at IS DISTINCT FROM OLD.registration_retired_at THEN
    RAISE EXCEPTION 'retired cluster registration cannot be reactivated';
  END IF;
  IF OLD.registration_retired_at IS NULL AND NEW.registration_retired_at IS NOT NULL
     AND NOT EXISTS (
       SELECT 1 FROM cluster_registration_retirements r
       WHERE r.cluster_id=NEW.id AND r.organization_id=NEW.organization_id AND r.state='PendingApproval'
     ) THEN
    RAISE EXCEPTION 'cluster registration retirement requires an approved request';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER clusters_guard_registration_retired_at
  BEFORE UPDATE OF registration_retired_at ON clusters
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_registration_retired_at();

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kordex_runtime') THEN
    GRANT SELECT, INSERT ON cluster_registration_retirements TO kordex_runtime;
    REVOKE DELETE, TRUNCATE, UPDATE ON cluster_registration_retirements FROM kordex_runtime;
    GRANT UPDATE (state, approved_by, approved_at) ON cluster_registration_retirements TO kordex_runtime;
    GRANT UPDATE (registration_retired_at) ON clusters TO kordex_runtime;
  END IF;
END $$;
