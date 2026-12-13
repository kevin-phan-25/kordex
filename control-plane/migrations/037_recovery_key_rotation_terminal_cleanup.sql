-- Resolve the ordering between recovery-operator key rotation and terminal
-- registration lifecycle transitions. A live pending rotation blocks retirement
-- or abandonment. Legacy terminal registrations may still reject/cancel/expire
-- their pending request, but may never rotate or reactivate a recovery key.

CREATE OR REPLACE FUNCTION kordex_require_recovery_operator_key_rotation_commit() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  target_cluster uuid;
  terminal_registration boolean;
BEGIN
  IF TG_TABLE_NAME = 'clusters' THEN
    IF NEW.recovery_operator_public_key IS NOT DISTINCT FROM OLD.recovery_operator_public_key
       OR OLD.recovery_operator_public_key IS NULL THEN
      RETURN NULL;
    END IF;
    target_cluster := NEW.id;
  ELSE
    target_cluster := NEW.cluster_id;
    SELECT registration_retired_at IS NOT NULL OR registration_abandoned_at IS NOT NULL
      INTO terminal_registration
      FROM clusters WHERE id=target_cluster;
    IF terminal_registration THEN
      IF EXISTS (
        SELECT 1 FROM cluster_recovery_operator_keys
        WHERE cluster_id=target_cluster AND state='Active'
      ) THEN
        RAISE EXCEPTION 'terminal registration cannot retain an active recovery operator key';
      END IF;
      IF NEW.state IN ('Rejected','Cancelled','Expired') THEN
        RETURN NULL;
      END IF;
    END IF;
  END IF;

  IF EXISTS (
    SELECT 1 FROM clusters c
    WHERE c.id = target_cluster
      AND c.recovery_operator_public_key IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM cluster_recovery_operator_keys k
        WHERE k.cluster_id = c.id
          AND k.state = 'Active'
          AND k.public_key = c.recovery_operator_public_key
      )
  ) THEN
    RAISE EXCEPTION 'active recovery operator key history must match pinned cluster key at commit';
  END IF;

  IF TG_TABLE_NAME = 'clusters' THEN
    IF OLD.recovery_operator_public_key IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM cluster_recovery_operator_key_rotations r
      WHERE r.cluster_id = target_cluster
        AND r.state = 'Rotated'
        AND r.approved_by IS NOT NULL
        AND r.approved_by <> r.initiated_by
        AND r.approved_at IS NOT NULL
        AND r.old_key_id = encode(sha256(OLD.recovery_operator_public_key), 'hex')
        AND r.new_public_key = NEW.recovery_operator_public_key
    ) THEN
      RAISE EXCEPTION 'recovery operator key update requires a committed independent rotation approval';
    END IF;
  END IF;

  RETURN NULL;
END
$$;

-- Defense in depth for callers that bypass the store methods. Expired
-- rotations must first transition to Expired; a live PendingApproval request
-- cannot coexist with a terminal registration state.
CREATE FUNCTION kordex_guard_pending_recovery_rotation_terminal_state() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF ((OLD.registration_retired_at IS NULL AND NEW.registration_retired_at IS NOT NULL)
      OR (OLD.registration_abandoned_at IS NULL AND NEW.registration_abandoned_at IS NOT NULL))
     AND EXISTS (
       SELECT 1 FROM cluster_recovery_operator_key_rotations
       WHERE cluster_id=NEW.id AND state='PendingApproval'
     ) THEN
    RAISE EXCEPTION 'registration cannot become terminal while a recovery operator key rotation is pending';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER clusters_guard_pending_recovery_rotation_terminal_state
  BEFORE UPDATE OF registration_retired_at,registration_abandoned_at ON clusters
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_pending_recovery_rotation_terminal_state();
