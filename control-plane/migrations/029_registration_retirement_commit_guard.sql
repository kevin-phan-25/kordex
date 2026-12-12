ALTER TABLE cluster_registration_retirements
  ADD CONSTRAINT cluster_registration_retirements_initiator_nonempty
  CHECK (length(btrim(initiated_by)) > 0);

CREATE OR REPLACE FUNCTION kordex_guard_cluster_registration_retirement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='INSERT' THEN
    IF NEW.state <> 'PendingApproval' OR NEW.approved_by IS NOT NULL OR NEW.approved_at IS NOT NULL THEN
      RAISE EXCEPTION 'registration retirement must start pending independent approval';
    END IF;
    RETURN NEW;
  END IF;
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
    SELECT 1 FROM clusters c
    WHERE c.id=NEW.cluster_id AND c.organization_id=NEW.organization_id
      AND c.registration_retired_at IS NOT NULL AND c.cluster_uid=NEW.cluster_uid
      AND c.recovery_operator_public_key IS NOT NULL
      AND NEW.recovery_operator_key_id=encode(sha256(c.recovery_operator_public_key),'hex')
  ) THEN
    RAISE EXCEPTION 'cluster registration must be retired with its preserved UID and recovery key before approval is recorded';
  END IF;
  IF NEW.state='Rejected' AND (NEW.approved_by IS NOT NULL OR NEW.approved_at IS NOT NULL) THEN
    RAISE EXCEPTION 'rejected registration retirement cannot record approval';
  END IF;
  RETURN NEW;
END
$$;

DROP TRIGGER cluster_registration_retirements_guard ON cluster_registration_retirements;
CREATE TRIGGER cluster_registration_retirements_guard
  BEFORE INSERT OR UPDATE ON cluster_registration_retirements
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_cluster_registration_retirement();

CREATE OR REPLACE FUNCTION kordex_guard_registration_retired_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.registration_retired_at IS NOT NULL AND (
      NEW.registration_retired_at IS DISTINCT FROM OLD.registration_retired_at
      OR NEW.cluster_uid IS DISTINCT FROM OLD.cluster_uid
      OR NEW.recovery_operator_public_key IS DISTINCT FROM OLD.recovery_operator_public_key
  ) THEN
    RAISE EXCEPTION 'retired cluster registration identity and authority cannot be changed';
  END IF;
  IF OLD.registration_retired_at IS NULL AND NEW.registration_retired_at IS NOT NULL
     AND (NEW.cluster_uid IS DISTINCT FROM OLD.cluster_uid
       OR NEW.recovery_operator_public_key IS DISTINCT FROM OLD.recovery_operator_public_key
       OR NOT EXISTS (
         SELECT 1 FROM cluster_registration_retirements r
         WHERE r.cluster_id=NEW.id AND r.organization_id=NEW.organization_id
           AND r.cluster_uid=NEW.cluster_uid
           AND r.recovery_operator_key_id=encode(sha256(NEW.recovery_operator_public_key),'hex')
           AND r.state='PendingApproval'
       )) THEN
    RAISE EXCEPTION 'cluster registration retirement requires a pending request for its unchanged UID and recovery key';
  END IF;
  RETURN NEW;
END
$$;

DROP TRIGGER clusters_guard_registration_retired_at ON clusters;
CREATE TRIGGER clusters_guard_registration_retired_at
  BEFORE UPDATE OF registration_retired_at, cluster_uid, recovery_operator_public_key ON clusters
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_registration_retired_at();

CREATE FUNCTION kordex_require_registration_retirement_commit() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  target_cluster uuid;
BEGIN
  IF TG_TABLE_NAME='clusters' THEN
    target_cluster := coalesce(NEW.id,OLD.id);
    IF NEW.registration_retired_at IS NOT DISTINCT FROM OLD.registration_retired_at
       AND NEW.cluster_uid IS NOT DISTINCT FROM OLD.cluster_uid
       AND NEW.recovery_operator_public_key IS NOT DISTINCT FROM OLD.recovery_operator_public_key THEN
      RETURN NULL;
    END IF;
  ELSE
    target_cluster := coalesce(NEW.cluster_id,OLD.cluster_id);
  END IF;
  IF EXISTS (
    SELECT 1 FROM clusters c WHERE c.id=target_cluster AND c.registration_retired_at IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM cluster_registration_retirements r
        WHERE r.cluster_id=c.id AND r.organization_id=c.organization_id
          AND r.cluster_uid=c.cluster_uid
          AND r.recovery_operator_key_id=encode(sha256(c.recovery_operator_public_key),'hex')
          AND r.state='Retired' AND r.approved_by IS NOT NULL AND r.approved_by<>r.initiated_by
          AND r.approved_at IS NOT NULL
      )
  ) THEN
    RAISE EXCEPTION 'retired cluster registration requires a committed independent approval record';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER clusters_require_registration_retirement_commit
  AFTER UPDATE ON clusters DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_registration_retirement_commit();
CREATE CONSTRAINT TRIGGER retirement_records_require_registration_commit
  AFTER INSERT OR UPDATE OR DELETE ON cluster_registration_retirements DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_registration_retirement_commit();
