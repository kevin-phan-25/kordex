-- Recovery governance is explicit per organization. Existing organizations
-- retain the previous two-person behavior; single-owner is an opt-in profile.
ALTER TABLE organizations
  ADD COLUMN recovery_approval_mode text NOT NULL DEFAULT 'two_person'
    CHECK (recovery_approval_mode IN ('two_person', 'single_owner'));

-- The previous table CHECKs encoded distinct actors unconditionally. Move
-- that invariant into policy-aware triggers so single-owner authorization is
-- possible only when the organization explicitly selected that profile.
DO $$
DECLARE c record;
BEGIN
  FOR c IN
    SELECT conrelid::regclass AS relation_name, conname
    FROM pg_constraint
    WHERE contype = 'c'
      AND conrelid IN ('registration_recoveries'::regclass,
                       'cluster_recovery_operator_key_rotations'::regclass)
      AND pg_get_constraintdef(oid) ILIKE '%approved_by%'
      AND pg_get_constraintdef(oid) ILIKE '%initiated_by%'
  LOOP
    EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', c.relation_name, c.conname);
  END LOOP;
END
$$;

CREATE FUNCTION kordex_guard_recovery_approval_policy() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE approval_mode text;
BEGIN
  IF NEW.approved_by IS DISTINCT FROM NEW.initiated_by THEN
    RETURN NEW;
  END IF;
  IF NEW.approved_by IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT recovery_approval_mode INTO approval_mode
    FROM organizations WHERE id = NEW.organization_id;
  IF approval_mode IS DISTINCT FROM 'single_owner' THEN
    RAISE EXCEPTION 'recovery approval requires a distinct administrator';
  END IF;
  IF TG_TABLE_NAME = 'registration_recoveries' THEN
    IF NEW.mode <> 'independent-evidence' THEN
      RAISE EXCEPTION 'single-owner recovery requires independent local evidence';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER registration_recoveries_approval_policy
  BEFORE UPDATE OF approved_by, state ON registration_recoveries
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_approval_policy();

CREATE TRIGGER recovery_key_rotations_approval_policy
  BEFORE UPDATE OF approved_by, state ON cluster_recovery_operator_key_rotations
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_approval_policy();

-- Preserve the registration recovery state machine while allowing a
-- single-owner authorization only for an explicitly configured personal
-- organization and a fresh, replacement-identity-signed independent snapshot.
CREATE OR REPLACE FUNCTION kordex_guard_registration_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  approval_mode text;
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
     OR NEW.cluster_id IS DISTINCT FROM OLD.cluster_id OR NEW.evidence_id IS DISTINCT FROM OLD.evidence_id
     OR NEW.mode IS DISTINCT FROM OLD.mode OR NEW.initiated_by IS DISTINCT FROM OLD.initiated_by
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'registration recovery identity and request fields are immutable';
  END IF;
  IF OLD.approved_by IS NOT NULL AND NEW.approved_by IS DISTINCT FROM OLD.approved_by THEN
    RAISE EXCEPTION 'registration recovery approver is immutable';
  END IF;
  IF OLD.approved_at IS NOT NULL AND NEW.approved_at IS DISTINCT FROM OLD.approved_at THEN
    RAISE EXCEPTION 'registration recovery approval time is immutable';
  END IF;
  IF OLD.authorization_json IS NOT NULL AND NEW.authorization_json IS DISTINCT FROM OLD.authorization_json THEN
    RAISE EXCEPTION 'registration recovery authorization is immutable';
  END IF;
  IF OLD.completed_at IS NOT NULL AND NEW.completed_at IS DISTINCT FROM OLD.completed_at THEN
    RAISE EXCEPTION 'registration recovery completion time is immutable';
  END IF;
  IF OLD.cancellation_receipt IS NOT NULL AND NEW.cancellation_receipt IS DISTINCT FROM OLD.cancellation_receipt THEN
    RAISE EXCEPTION 'registration recovery cancellation receipt is immutable';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
       (OLD.state='PendingApproval' AND NEW.state IN ('Authorized','Expired','Rejected','Cancelled')) OR
       (OLD.state='Authorized' AND NEW.state IN ('Applied','Cancelled'))
     ) THEN
    RAISE EXCEPTION 'invalid registration recovery state transition';
  END IF;
  IF NEW.state='Authorized' AND OLD.state='PendingApproval' THEN
    IF NEW.approved_by IS NULL OR NEW.authorization_json IS NULL OR NEW.approved_at IS NULL THEN
      RAISE EXCEPTION 'registration recovery authorization requires an authenticated approval';
    END IF;
    IF NEW.approved_by=NEW.initiated_by THEN
      SELECT recovery_approval_mode INTO approval_mode
        FROM organizations WHERE id=NEW.organization_id;
      IF approval_mode IS DISTINCT FROM 'single_owner' OR NEW.mode <> 'independent-evidence'
         OR NOT EXISTS (
           SELECT 1
           FROM registration_recovery_evidence e
           JOIN clusters c ON c.id=e.cluster_id AND c.organization_id=e.organization_id
           WHERE e.id=NEW.evidence_id
             AND e.organization_id=NEW.organization_id
             AND e.cluster_id=NEW.cluster_id
             AND e.managed_cluster_id=NEW.cluster_id
             AND e.consumed_at IS NULL
             AND e.superseded_at IS NULL
             AND e.old_identity_signature IS NULL
             AND e.new_identity_signature IS NOT NULL
             AND e.received_at > transaction_timestamp() - interval '5 minutes'
             AND e.fencing_generation=c.fencing_generation
             AND e.cluster_uid=c.cluster_uid
             AND e.node_maintenance_count=0
             AND e.active_operation_count=0
             AND e.pending_acknowledgement_count=0
             AND e.active_reservation_count=0
         ) THEN
        RAISE EXCEPTION 'single-owner registration recovery requires fresh independent replacement-identity evidence';
      END IF;
    END IF;
  END IF;
  IF NEW.state='Applied' AND OLD.state='Authorized' AND NOT EXISTS (
    SELECT 1 FROM registration_recovery_evidence e
    JOIN agent_identities ai ON ai.cluster_id=e.cluster_id
    JOIN clusters c ON c.id=e.cluster_id
    WHERE e.id=NEW.evidence_id AND ai.registration_id=e.new_registration_id
      AND ai.key_id=e.new_identity_key_id AND c.fencing_generation=e.fencing_generation+1
  ) THEN
    RAISE EXCEPTION 'registration recovery cannot complete before identity and fencing activation';
  END IF;
  IF NEW.state='Cancelled' AND OLD.state='Authorized' AND NEW.cancellation_receipt IS NULL THEN
    RAISE EXCEPTION 'authorized recovery cancellation requires local operator evidence';
  END IF;
  IF NEW.state='Cancelled' AND OLD.state='PendingApproval' AND NEW.cancellation_receipt IS NOT NULL THEN
    RAISE EXCEPTION 'pending recovery cancellation cannot carry transfer evidence';
  END IF;
  RETURN NEW;
END
$$;

-- Migration 033 tightened key insertion after migration 031. Preserve those
-- immutability and generation checks, while allowing the explicitly configured
-- single-owner profile only after its same-transaction rotation approval and
-- fresh independent cluster evidence have been recorded.
CREATE OR REPLACE FUNCTION kordex_guard_recovery_operator_key_insert() RETURNS trigger LANGUAGE plpgsql AS $$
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
    JOIN organizations o ON o.id=r.organization_id
    WHERE r.id=NEW.rotation_id
      AND r.cluster_id=NEW.cluster_id
      AND r.organization_id=NEW.organization_id
      AND r.state='Rotated'
      AND r.approved_by=NEW.registered_by
      AND r.approved_at IS NOT NULL
      AND r.old_generation + 1=NEW.generation
      AND r.new_generation=NEW.generation
      AND r.new_key_id=NEW.key_id
      AND r.new_public_key=NEW.public_key
      AND prior_key.key_id=r.old_key_id
      AND prior_key.state='Revoked'
      AND prior_key.revoked_by=NEW.registered_by
      AND prior_key.revocation_reason=r.reason
      AND prior_key.public_key=pinned_key
      AND (
        r.initiated_by<>NEW.registered_by
        OR (r.initiated_by=NEW.registered_by
          AND o.recovery_approval_mode='single_owner'
          AND EXISTS (
            SELECT 1 FROM registration_recovery_evidence e
            WHERE e.cluster_id=NEW.cluster_id
              AND e.consumed_at IS NULL
              AND e.superseded_at IS NULL
              AND e.old_identity_signature IS NULL
              AND e.received_at > transaction_timestamp() - interval '5 minutes'
          ))
      )
  ) THEN
    RAISE EXCEPTION 'replacement recovery operator key requires a matching policy-authorized rotation';
  END IF;
  RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION kordex_guard_recovery_operator_key_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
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
  IF NEW.state = 'Rotated' AND (NEW.approved_by IS NULL OR NEW.approved_at IS NULL) THEN
    RAISE EXCEPTION 'recovery operator key rotation requires an authenticated approval';
  END IF;
  IF NEW.state = 'Rotated' AND NEW.approved_by = NEW.initiated_by AND NOT EXISTS (
    SELECT 1 FROM organizations o
    WHERE o.id = NEW.organization_id
      AND o.recovery_approval_mode = 'single_owner'
      AND EXISTS (
        SELECT 1 FROM registration_recovery_evidence e
        WHERE e.cluster_id = NEW.cluster_id
          AND e.consumed_at IS NULL
          AND e.superseded_at IS NULL
          AND e.old_identity_signature IS NULL
          AND e.received_at > transaction_timestamp() - interval '5 minutes'
      )
  ) THEN
    RAISE EXCEPTION 'single-owner recovery-key rotation requires fresh independent cluster evidence';
  END IF;
  RETURN NEW;
END
$$;

-- Replace the existing commit guard with a policy-aware version. A single-owner
-- key rotation must also have fresh, unused independent recovery evidence from
-- the cluster; a setting change alone cannot authorize key replacement.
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
      INTO terminal_registration FROM clusters WHERE id=target_cluster;
    IF terminal_registration THEN
      IF EXISTS (SELECT 1 FROM cluster_recovery_operator_keys WHERE cluster_id=target_cluster AND state='Active') THEN
        RAISE EXCEPTION 'terminal registration cannot retain an active recovery operator key';
      END IF;
      IF NEW.state IN ('Rejected','Cancelled','Expired') THEN
        RETURN NULL;
      END IF;
      RAISE EXCEPTION 'terminal registration cannot rotate or reactivate a recovery operator key';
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
      SELECT 1
      FROM cluster_recovery_operator_key_rotations r
      JOIN organizations o ON o.id = r.organization_id
      WHERE r.cluster_id = target_cluster
        AND r.state = 'Rotated'
        AND r.approved_by IS NOT NULL
        AND r.approved_at IS NOT NULL
        AND r.old_key_id = encode(sha256(OLD.recovery_operator_public_key), 'hex')
        AND r.new_public_key = NEW.recovery_operator_public_key
        AND (
          r.approved_by <> r.initiated_by
          OR (o.recovery_approval_mode = 'single_owner' AND EXISTS (
            SELECT 1 FROM registration_recovery_evidence e
            JOIN clusters c ON c.id=e.cluster_id AND c.organization_id=e.organization_id
            WHERE e.cluster_id = target_cluster
              AND e.managed_cluster_id=target_cluster
              AND e.consumed_at IS NULL
              AND e.superseded_at IS NULL
              AND e.old_identity_signature IS NULL
              AND e.new_identity_signature IS NOT NULL
              AND e.received_at > transaction_timestamp() - interval '5 minutes'
              AND e.fencing_generation=c.fencing_generation
              AND e.cluster_uid=c.cluster_uid
              AND e.node_maintenance_count=0
              AND e.active_operation_count=0
              AND e.pending_acknowledgement_count=0
              AND e.active_reservation_count=0
          ))
        )
    ) THEN
      RAISE EXCEPTION 'recovery operator key update lacks policy-authorized approval and fresh recovery evidence';
    END IF;
  END IF;
  RETURN NULL;
END
$$;
