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
      ELSE
        RAISE EXCEPTION 'terminal registration cannot rotate or reactivate a recovery operator key';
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

-- A rotation INSERT must take the same cluster-row lock used by retirement and
-- abandonment before it becomes visible. Without this ordering, a concurrent
-- terminal update and pending-row insert can each pass an immediate check and
-- later deadlock or commit an inconsistent state under READ COMMITTED.
CREATE FUNCTION kordex_lock_nonterminal_registration_for_recovery_rotation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE
  retired_at timestamptz;
  abandoned_at timestamptz;
BEGIN
  PERFORM 1 FROM public.clusters WHERE id=NEW.cluster_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'recovery operator key rotation requires an existing registration';
  END IF;

  SELECT c.registration_retired_at,c.registration_abandoned_at
    INTO retired_at,abandoned_at
    FROM public.clusters c WHERE c.id=NEW.cluster_id;
  IF retired_at IS NOT NULL OR abandoned_at IS NOT NULL THEN
    RAISE EXCEPTION 'terminal registration cannot create a recovery operator key rotation';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION kordex_lock_nonterminal_registration_for_recovery_rotation() FROM PUBLIC;

CREATE TRIGGER cluster_recovery_operator_key_rotations_lock_registration
  BEFORE INSERT ON cluster_recovery_operator_key_rotations
  FOR EACH ROW EXECUTE FUNCTION kordex_lock_nonterminal_registration_for_recovery_rotation();

-- Serialize the invariant at commit as well as in Store methods and the
-- immediate trigger. This closes the READ COMMITTED race between a terminal
-- cluster update and an independently inserted pending rotation row. The
-- definer context is read/lock-only and pins search_path because the runtime
-- role intentionally has column-scoped, not table-wide, write grants.
CREATE FUNCTION kordex_require_terminal_registration_rotation_invariant() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE
  target_cluster uuid;
  retired_at timestamptz;
  abandoned_at timestamptz;
  active_key boolean;
  pending_rotation boolean;
BEGIN
  IF TG_TABLE_NAME='clusters' THEN
    target_cluster := NEW.id;
  ELSE
    target_cluster := NEW.cluster_id;
  END IF;

  -- Both trigger paths lock the same cluster row. If a direct SQL caller races
  -- a rotation INSERT against retirement/abandonment, one transaction waits
  -- and rechecks the other transaction's committed state.
  PERFORM 1 FROM public.clusters WHERE id=target_cluster FOR UPDATE;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  SELECT c.registration_retired_at,c.registration_abandoned_at
    INTO retired_at,abandoned_at
    FROM public.clusters c WHERE c.id=target_cluster;
  IF retired_at IS NULL AND abandoned_at IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT EXISTS(
    SELECT 1 FROM public.cluster_recovery_operator_keys
    WHERE cluster_id=target_cluster AND state='Active'
  ) INTO active_key;
  IF active_key THEN
    RAISE EXCEPTION 'terminal registration cannot retain an active recovery operator key';
  END IF;

  IF TG_TABLE_NAME='cluster_recovery_operator_key_rotations' THEN
    IF NEW.state NOT IN ('Rejected','Cancelled','Expired') THEN
      RAISE EXCEPTION 'terminal registration cannot create or complete a recovery operator key rotation';
    END IF;
  END IF;

  SELECT EXISTS(
    SELECT 1 FROM public.cluster_recovery_operator_key_rotations
    WHERE cluster_id=target_cluster AND state='PendingApproval'
  ) INTO pending_rotation;
  IF pending_rotation THEN
    RAISE EXCEPTION 'terminal registration cannot retain a pending recovery operator key rotation';
  END IF;
  RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION kordex_require_terminal_registration_rotation_invariant() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER clusters_terminal_registration_rotation_invariant
  AFTER UPDATE OF registration_retired_at,registration_abandoned_at ON clusters
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_terminal_registration_rotation_invariant();

CREATE CONSTRAINT TRIGGER recovery_rotations_terminal_registration_invariant
  AFTER INSERT OR UPDATE ON cluster_recovery_operator_key_rotations
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_terminal_registration_rotation_invariant();
