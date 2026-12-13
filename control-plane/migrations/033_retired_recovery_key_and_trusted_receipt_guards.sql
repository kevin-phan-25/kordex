-- Retired and abandoned registrations must have no usable recovery receipt
-- key. Existing lifecycle states are backfilled with their recorded actor and
-- reason where available.
UPDATE cluster_recovery_operator_keys k
SET state='Revoked',
    revoked_at=COALESCE(c.registration_retired_at,c.registration_abandoned_at),
    revoked_by=COALESCE(ret.approved_by,c.registration_abandoned_by,'migration:033'),
    revocation_reason=COALESCE(NULLIF(ret.reason, ''),NULLIF(c.registration_abandon_reason, ''), 'registration lifecycle ended before recovery-key lifecycle')
FROM clusters c
LEFT JOIN LATERAL (
  SELECT r.approved_by, r.reason
  FROM cluster_registration_retirements r
  WHERE r.cluster_id=c.id AND r.state='Retired'
  ORDER BY r.approved_at DESC NULLS LAST, r.created_at DESC
  LIMIT 1
) ret ON TRUE
WHERE k.cluster_id=c.id
  AND (c.registration_retired_at IS NOT NULL OR c.registration_abandoned_at IS NOT NULL)
  AND k.state='Active';

-- Direct retirement and abandonment paths also revoke any still-active key in
-- the same transaction.
CREATE FUNCTION kordex_revoke_recovery_key_on_registration_retirement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.registration_retired_at IS NULL AND NEW.registration_retired_at IS NOT NULL THEN
    UPDATE cluster_recovery_operator_keys
    SET state='Revoked',
        revoked_at=NEW.registration_retired_at,
        revoked_by='system:registration-retirement',
        revocation_reason='registration retired'
    WHERE cluster_id=NEW.id AND state='Active';
  ELSIF OLD.registration_abandoned_at IS NULL AND NEW.registration_abandoned_at IS NOT NULL THEN
    UPDATE cluster_recovery_operator_keys
    SET state='Revoked',
        revoked_at=NEW.registration_abandoned_at,
        revoked_by=NEW.registration_abandoned_by,
        revocation_reason=NEW.registration_abandon_reason
    WHERE cluster_id=NEW.id AND state='Active';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER clusters_revoke_recovery_operator_key_on_retirement
  AFTER UPDATE OF registration_retired_at,registration_abandoned_at ON clusters
  FOR EACH ROW EXECUTE FUNCTION kordex_revoke_recovery_key_on_registration_retirement();

CREATE UNIQUE INDEX cluster_recovery_operator_keys_one_rotation_generation
  ON cluster_recovery_operator_keys (rotation_id)
  WHERE rotation_id IS NOT NULL;

-- Do not allow the runtime role to manufacture Revoked history or insert an
-- Active generation outside first registration or its matching pending,
-- independently approved rotation transaction.
CREATE FUNCTION kordex_guard_recovery_operator_key_insert() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  pinned_key bytea;
  retired_at timestamptz;
  abandoned_at timestamptz;
  existing_count integer;
BEGIN
  IF NEW.state <> 'Active' OR NEW.revoked_at IS NOT NULL OR NEW.revoked_by IS NOT NULL OR NEW.revocation_reason IS NOT NULL THEN
    RAISE EXCEPTION 'recovery operator key generations must be created Active without revocation metadata';
  END IF;
  SELECT recovery_operator_public_key,registration_retired_at,registration_abandoned_at
    INTO pinned_key,retired_at,abandoned_at FROM clusters
    WHERE id=NEW.cluster_id AND organization_id=NEW.organization_id FOR UPDATE;
  IF NOT FOUND OR retired_at IS NOT NULL OR abandoned_at IS NOT NULL THEN
    RAISE EXCEPTION 'new recovery operator key must belong to a live cluster';
  END IF;
  SELECT count(*) INTO existing_count FROM cluster_recovery_operator_keys WHERE cluster_id=NEW.cluster_id;
  IF NEW.rotation_id IS NULL THEN
    IF NEW.generation <> 1 OR existing_count <> 0 OR pinned_key IS DISTINCT FROM NEW.public_key THEN
      RAISE EXCEPTION 'initial recovery operator key must be generation one with no prior key history';
    END IF;
    RETURN NEW;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM cluster_recovery_operator_key_rotations r
    JOIN cluster_recovery_operator_keys prior_key
      ON prior_key.cluster_id=r.cluster_id AND prior_key.generation=r.old_generation
    WHERE r.id=NEW.rotation_id
      AND r.cluster_id=NEW.cluster_id
      AND r.organization_id=NEW.organization_id
      AND r.state='PendingApproval'
      AND r.old_generation + 1=NEW.generation
      AND r.new_generation=NEW.generation
      AND r.new_key_id=NEW.key_id
      AND r.new_public_key=NEW.public_key
      AND r.initiated_by<>NEW.registered_by
      AND prior_key.key_id=r.old_key_id
      AND prior_key.state='Revoked'
      AND prior_key.revoked_by=NEW.registered_by
      AND prior_key.revocation_reason=r.reason
      AND prior_key.public_key=pinned_key
  ) THEN
    RAISE EXCEPTION 'replacement recovery operator key requires its matching pending independently approved rotation';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER cluster_recovery_operator_keys_insert_guard
  BEFORE INSERT ON cluster_recovery_operator_keys
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_operator_key_insert();

-- Every active history row must be the single key pinned on a live cluster;
-- retired or abandoned clusters must have no Active generation.
CREATE FUNCTION kordex_require_recovery_operator_key_state_consistency() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  target_cluster uuid;
BEGIN
  IF TG_TABLE_NAME='clusters' THEN
    target_cluster := NEW.id;
  ELSE
    target_cluster := NEW.cluster_id;
  END IF;
  IF EXISTS (
    SELECT 1 FROM clusters c
    WHERE c.id=target_cluster
      AND (
        ((c.registration_retired_at IS NOT NULL OR c.registration_abandoned_at IS NOT NULL) AND EXISTS (
          SELECT 1 FROM cluster_recovery_operator_keys k WHERE k.cluster_id=c.id AND k.state='Active'
        ))
        OR
        (c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.recovery_operator_public_key IS NULL AND EXISTS (
          SELECT 1 FROM cluster_recovery_operator_keys k WHERE k.cluster_id=c.id AND k.state='Active'
        ))
        OR
        (c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.recovery_operator_public_key IS NOT NULL AND (
          (SELECT count(*) FROM cluster_recovery_operator_keys k WHERE k.cluster_id=c.id AND k.state='Active') <> 1
          OR NOT EXISTS (
            SELECT 1 FROM cluster_recovery_operator_keys k
            WHERE k.cluster_id=c.id AND k.state='Active' AND k.public_key=c.recovery_operator_public_key
          )
        ))
      )
  ) THEN
    RAISE EXCEPTION 'recovery operator key history must match live registration state and pinned key';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER recovery_operator_key_rows_require_consistency
  AFTER INSERT OR UPDATE ON cluster_recovery_operator_keys DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_recovery_operator_key_state_consistency();

CREATE CONSTRAINT TRIGGER clusters_recovery_operator_key_state_require_consistency
  AFTER UPDATE OF registration_retired_at, registration_abandoned_at, recovery_operator_public_key ON clusters DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_recovery_operator_key_state_consistency();

-- The runtime may insert a receipt but must not choose/backdate the
-- server-assigned recorded_at timestamp.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kordex_runtime') THEN
    REVOKE INSERT ON cluster_recovery_receipt_records FROM kordex_runtime;
    GRANT INSERT (recovery_id,organization_id,cluster_id,operator_key_id,operator_key_generation,receipt_sha256,receipt_json)
      ON cluster_recovery_receipt_records TO kordex_runtime;
  END IF;
END
$$;
