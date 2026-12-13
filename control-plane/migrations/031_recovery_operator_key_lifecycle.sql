-- Durable lifecycle and two-person independent rotation for per-cluster
-- registration-recovery operator receipt keys.
-- Historical key generations remain immutable so past signed receipts stay
-- verifiable after rotation, while live recovery completion/cancellation
-- accepts only the single Active key pinned on clusters.recovery_operator_public_key.

CREATE TABLE cluster_recovery_operator_keys (
  cluster_id uuid NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  generation bigint NOT NULL CHECK (generation >= 1),
  key_id text NOT NULL CHECK (length(key_id) = 64),
  public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
  state text NOT NULL CHECK (state IN ('Active', 'Revoked')),
  registered_by text NOT NULL CHECK (length(btrim(registered_by)) > 0),
  registered_at timestamptz NOT NULL DEFAULT now(),
  rotation_id uuid,
  revoked_at timestamptz,
  revoked_by text,
  revocation_reason text,
  PRIMARY KEY (cluster_id, generation),
  UNIQUE (cluster_id, key_id),
  CHECK (key_id = encode(sha256(public_key), 'hex')),
  CHECK ((state = 'Active' AND revoked_at IS NULL AND revoked_by IS NULL)
      OR (state = 'Revoked' AND revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND length(btrim(revoked_by)) > 0))
);

CREATE UNIQUE INDEX cluster_recovery_operator_keys_one_active
  ON cluster_recovery_operator_keys (cluster_id)
  WHERE state = 'Active';

CREATE TABLE cluster_recovery_operator_key_rotations (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  cluster_id uuid NOT NULL REFERENCES clusters(id),
  old_key_id text NOT NULL CHECK (length(old_key_id) = 64),
  old_generation bigint NOT NULL CHECK (old_generation >= 1),
  new_key_id text NOT NULL CHECK (length(new_key_id) = 64),
  new_public_key bytea NOT NULL CHECK (octet_length(new_public_key) = 32),
  new_generation bigint NOT NULL CHECK (new_generation = old_generation + 1),
  reason text NOT NULL CHECK (length(btrim(reason)) > 0),
  request_id text NOT NULL CHECK (length(btrim(request_id)) > 0),
  state text NOT NULL CHECK (state IN ('PendingApproval', 'Rotated', 'Rejected', 'Cancelled', 'Expired')),
  initiated_by text NOT NULL CHECK (length(btrim(initiated_by)) > 0),
  approved_by text,
  approved_at timestamptz,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (cluster_id, request_id),
  CHECK (new_key_id = encode(sha256(new_public_key), 'hex')),
  CHECK (new_key_id <> old_key_id),
  CHECK (
    (state = 'Rotated' AND approved_by IS NOT NULL AND approved_by <> initiated_by AND approved_at IS NOT NULL)
    OR (state <> 'Rotated' AND approved_by IS NULL AND approved_at IS NULL)
  )
);

CREATE UNIQUE INDEX cluster_recovery_operator_key_rotations_one_pending
  ON cluster_recovery_operator_key_rotations (cluster_id)
  WHERE state = 'PendingApproval';

ALTER TABLE cluster_recovery_operator_keys
  ADD CONSTRAINT cluster_recovery_operator_keys_rotation_fk
  FOREIGN KEY (rotation_id) REFERENCES cluster_recovery_operator_key_rotations(id);

-- Backfill existing pinned operator receipt keys as generation 1 Active.
INSERT INTO cluster_recovery_operator_keys (
  cluster_id, organization_id, generation, key_id, public_key, state, registered_by, registered_at
)
SELECT
  c.id,
  c.organization_id,
  1,
  encode(sha256(c.recovery_operator_public_key), 'hex'),
  c.recovery_operator_public_key,
  'Active',
  'migration:031',
  c.created_at
FROM clusters c
WHERE c.recovery_operator_public_key IS NOT NULL
ON CONFLICT DO NOTHING;

-- Guard historical key records: identity/public key/generation are immutable;
-- state may only transition one-way Active -> Revoked.
CREATE FUNCTION kordex_guard_recovery_operator_key_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'recovery operator key history cannot be deleted';
  END IF;
  -- Runtime revocation timestamps are part of the trusted-receipt boundary.
  -- Ignore caller-supplied values and bind the transition to PostgreSQL's
  -- transaction clock so a compromised runtime credential cannot backdate it.
  IF OLD.state = 'Active' AND NEW.state = 'Revoked' AND current_user = 'kordex_runtime' THEN
    NEW.revoked_at := transaction_timestamp();
  END IF;
  IF (NEW.cluster_id IS DISTINCT FROM OLD.cluster_id AND pg_trigger_depth() <= 1)
     OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
     OR NEW.generation IS DISTINCT FROM OLD.generation
     OR NEW.key_id IS DISTINCT FROM OLD.key_id
     OR NEW.public_key IS DISTINCT FROM OLD.public_key
     OR NEW.registered_by IS DISTINCT FROM OLD.registered_by
     OR NEW.registered_at IS DISTINCT FROM OLD.registered_at
     OR NEW.rotation_id IS DISTINCT FROM OLD.rotation_id THEN
    RAISE EXCEPTION 'recovery operator key identity fields are immutable';
  END IF;
  IF OLD.state = 'Revoked' AND (NEW.state IS DISTINCT FROM OLD.state OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason) THEN
    RAISE EXCEPTION 'revoked recovery operator key cannot be modified or reactivated';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state AND NOT (OLD.state = 'Active' AND NEW.state = 'Revoked') THEN
    RAISE EXCEPTION 'invalid recovery operator key state transition';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER cluster_recovery_operator_keys_guard
  BEFORE UPDATE OR DELETE ON cluster_recovery_operator_keys
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_operator_key_history();

-- Guard rotation request state machine and immutability.
CREATE FUNCTION kordex_guard_recovery_operator_key_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'recovery operator key rotation records cannot be deleted';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.state <> 'PendingApproval' OR NEW.approved_by IS NOT NULL OR NEW.approved_at IS NOT NULL THEN
      RAISE EXCEPTION 'recovery operator key rotation must start PendingApproval without approval';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
     OR NEW.cluster_id IS DISTINCT FROM OLD.cluster_id
     OR NEW.old_key_id IS DISTINCT FROM OLD.old_key_id
     OR NEW.old_generation IS DISTINCT FROM OLD.old_generation
     OR NEW.new_key_id IS DISTINCT FROM OLD.new_key_id
     OR NEW.new_public_key IS DISTINCT FROM OLD.new_public_key
     OR NEW.new_generation IS DISTINCT FROM OLD.new_generation
     OR NEW.reason IS DISTINCT FROM OLD.reason
     OR NEW.request_id IS DISTINCT FROM OLD.request_id
     OR NEW.initiated_by IS DISTINCT FROM OLD.initiated_by
     OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'recovery operator key rotation request fields are immutable';
  END IF;
  IF OLD.state <> 'PendingApproval' OR NEW.state NOT IN ('Rotated', 'Rejected', 'Cancelled', 'Expired') THEN
    RAISE EXCEPTION 'invalid recovery operator key rotation state transition';
  END IF;
  IF NEW.state = 'Rotated' AND (NEW.approved_by IS NULL OR NEW.approved_by = NEW.initiated_by OR NEW.approved_at IS NULL) THEN
    RAISE EXCEPTION 'recovery operator key rotation requires independent approval';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER cluster_recovery_operator_key_rotations_guard
  BEFORE INSERT OR UPDATE OR DELETE ON cluster_recovery_operator_key_rotations
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_operator_key_rotation();

-- Replace the unconditional immutability trigger on clusters.recovery_operator_public_key
-- so that updates are allowed ONLY via a matching PendingApproval rotation on a
-- non-retired cluster. The deferrable commit trigger below verifies that the
-- rotation commits in state='Rotated' with independent approval and matching key history.
CREATE OR REPLACE FUNCTION kordex_guard_recovery_operator_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.recovery_operator_public_key IS NOT NULL
     AND NEW.recovery_operator_public_key IS DISTINCT FROM OLD.recovery_operator_public_key THEN
    IF OLD.registration_retired_at IS NOT NULL OR NEW.registration_retired_at IS NOT NULL
       OR OLD.registration_abandoned_at IS NOT NULL OR NEW.registration_abandoned_at IS NOT NULL THEN
      RAISE EXCEPTION 'retired or abandoned cluster recovery operator key cannot be rotated';
    END IF;
    IF NEW.recovery_operator_public_key IS NULL OR NOT EXISTS (
      SELECT 1 FROM cluster_recovery_operator_key_rotations r
      WHERE r.cluster_id = NEW.id
        AND r.organization_id = NEW.organization_id
        AND r.state IN ('PendingApproval', 'Rotated')
        AND r.old_key_id = encode(sha256(OLD.recovery_operator_public_key), 'hex')
        AND r.new_public_key = NEW.recovery_operator_public_key
    ) THEN
      RAISE EXCEPTION 'registration recovery operator key rotation requires an authorized rotation record';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

-- Deferrable commit guard: any cluster whose recovery_operator_public_key changed
-- must have a committed Rotated two-person approval record and matching Active key row.
CREATE FUNCTION kordex_require_recovery_operator_key_rotation_commit() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  target_cluster uuid;
BEGIN
  IF TG_TABLE_NAME = 'clusters' THEN
    IF NEW.recovery_operator_public_key IS NOT DISTINCT FROM OLD.recovery_operator_public_key
       OR OLD.recovery_operator_public_key IS NULL THEN
      RETURN NULL;
    END IF;
    target_cluster := NEW.id;
  ELSE
    target_cluster := NEW.cluster_id;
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

CREATE CONSTRAINT TRIGGER clusters_require_recovery_key_rotation_commit
  AFTER UPDATE OF recovery_operator_public_key ON clusters DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_recovery_operator_key_rotation_commit();

CREATE CONSTRAINT TRIGGER recovery_key_rotations_require_commit
  AFTER UPDATE ON cluster_recovery_operator_key_rotations DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_recovery_operator_key_rotation_commit();
