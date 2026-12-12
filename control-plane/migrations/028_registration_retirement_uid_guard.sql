CREATE OR REPLACE FUNCTION kordex_guard_registration_retired_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.registration_retired_at IS NOT NULL AND NEW.registration_retired_at IS DISTINCT FROM OLD.registration_retired_at THEN
    RAISE EXCEPTION 'retired cluster registration cannot be reactivated';
  END IF;
  IF OLD.registration_retired_at IS NULL AND NEW.registration_retired_at IS NOT NULL
     AND (NEW.cluster_uid IS DISTINCT FROM OLD.cluster_uid OR NOT EXISTS (
       SELECT 1 FROM cluster_registration_retirements r
       WHERE r.cluster_id=NEW.id AND r.organization_id=NEW.organization_id
         AND r.cluster_uid=NEW.cluster_uid AND r.state='PendingApproval'
     )) THEN
    RAISE EXCEPTION 'cluster registration retirement requires an approved request for the unchanged cluster UID';
  END IF;
  RETURN NEW;
END
$$;
