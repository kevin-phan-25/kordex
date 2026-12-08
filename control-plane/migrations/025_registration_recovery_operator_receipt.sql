-- A pre-provisioned local operator key signs proof of the Kubernetes Lease CAS.
-- The key is registered by an organization administrator and is immutable once
-- set so a replacement agent cannot nominate its own completion authority.
ALTER TABLE clusters ADD COLUMN recovery_operator_public_key bytea;
ALTER TABLE clusters ADD CONSTRAINT recovery_operator_public_key_shape
  CHECK (recovery_operator_public_key IS NULL OR octet_length(recovery_operator_public_key)=32);
ALTER TABLE registration_recovery_evidence ADD COLUMN old_registration_key_id text;
ALTER TABLE registration_recoveries ADD COLUMN cancellation_receipt jsonb;
UPDATE registration_recovery_evidence e SET old_registration_key_id=ai.key_id
FROM agent_identities ai
WHERE ai.cluster_id=e.cluster_id AND ai.registration_id=e.old_registration_id;
ALTER TABLE registration_recovery_evidence ADD CONSTRAINT recovery_old_registration_key_shape
  CHECK (old_registration_key_id IS NULL OR length(old_registration_key_id)=64);

ALTER TABLE registration_recoveries DROP CONSTRAINT registration_recoveries_state_check;
ALTER TABLE registration_recoveries ADD CONSTRAINT registration_recoveries_state_check
  CHECK (state IN ('PendingApproval','Authorized','Rejected','Applied','Expired','Cancelled'));
ALTER TABLE registration_recoveries DROP CONSTRAINT registration_recoveries_check1;
ALTER TABLE registration_recoveries ADD CONSTRAINT registration_recoveries_authorization_shape
  CHECK (state IN ('Expired','Cancelled') OR ((state IN ('Authorized','Applied')) = (authorization_json IS NOT NULL)));

CREATE FUNCTION kordex_guard_recovery_operator_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.recovery_operator_public_key IS NOT NULL
     AND NEW.recovery_operator_public_key IS DISTINCT FROM OLD.recovery_operator_public_key THEN
    RAISE EXCEPTION 'registration recovery operator key is immutable once registered';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER clusters_recovery_operator_key_immutable
  BEFORE UPDATE OF recovery_operator_public_key ON clusters
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_operator_key();

-- Evidence is immutable except for the one-way consumption marker.
CREATE FUNCTION kordex_guard_recovery_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (to_jsonb(NEW) - 'consumed_at') IS DISTINCT FROM (to_jsonb(OLD) - 'consumed_at') THEN
    RAISE EXCEPTION 'registration recovery evidence is immutable';
  END IF;
  IF OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at THEN
    RAISE EXCEPTION 'consumed registration recovery evidence is immutable';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER registration_recovery_evidence_immutable
  BEFORE UPDATE ON registration_recovery_evidence
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_evidence();

-- Approval identities and signed authorization cannot be rewritten after the
-- decision. State transitions are limited to the recovery state machine.
CREATE FUNCTION kordex_guard_registration_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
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
  IF NEW.state='Authorized' AND OLD.state='PendingApproval' AND (
       NEW.approved_by IS NULL OR NEW.approved_by=NEW.initiated_by OR NEW.authorization_json IS NULL OR NEW.approved_at IS NULL
     ) THEN
    RAISE EXCEPTION 'registration recovery authorization requires an independent approval';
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
CREATE TRIGGER registration_recoveries_guard_transition
  BEFORE UPDATE ON registration_recoveries
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_registration_recovery();

-- The permanent cluster key cannot be changed. A registration identity change
-- is only valid while the matching, single authorized recovery is in flight.
CREATE FUNCTION kordex_guard_agent_identity_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.cluster_id IS DISTINCT FROM OLD.cluster_id THEN
    RAISE EXCEPTION 'agent identity cannot move between permanent clusters';
  END IF;
  IF NEW.registration_id IS DISTINCT FROM OLD.registration_id AND NOT EXISTS (
    SELECT 1 FROM registration_recoveries r
    JOIN registration_recovery_evidence e ON e.id=r.evidence_id
    WHERE r.cluster_id=OLD.cluster_id AND r.state='Authorized'
      AND e.old_registration_id=OLD.registration_id
      AND e.old_registration_key_id=OLD.key_id
      AND e.new_registration_id=NEW.registration_id
      AND e.new_identity_key_id=NEW.key_id
      AND e.new_identity_public_key=NEW.public_key
  ) THEN
    RAISE EXCEPTION 'agent registration identity may change only through authorized recovery';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL AND EXISTS (
    SELECT 1 FROM registration_recoveries r
    JOIN registration_recovery_evidence e ON e.id=r.evidence_id
    WHERE r.cluster_id=OLD.cluster_id AND r.state='Applied'
      AND OLD.registration_id IN (e.old_registration_id,e.new_registration_id)
  ) AND NOT EXISTS (
    SELECT 1 FROM registration_recoveries r
    JOIN registration_recovery_evidence e ON e.id=r.evidence_id
    WHERE r.cluster_id=OLD.cluster_id AND r.state='Authorized'
      AND e.old_registration_id=OLD.registration_id
      AND e.old_registration_key_id=OLD.key_id
      AND e.new_registration_id=NEW.registration_id
      AND e.new_identity_key_id=NEW.key_id
      AND e.new_identity_public_key=NEW.public_key
  ) THEN
    RAISE EXCEPTION 'retired agent registration cannot regain authority';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER agent_identities_guard_recovery
  BEFORE UPDATE ON agent_identities
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_agent_identity_recovery();

CREATE FUNCTION kordex_guard_fencing_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.fencing_generation IS DISTINCT FROM OLD.fencing_generation AND (
      NEW.fencing_generation <> OLD.fencing_generation + 1 OR NOT EXISTS (
        SELECT 1 FROM registration_recoveries r
        JOIN registration_recovery_evidence e ON e.id=r.evidence_id
        WHERE r.cluster_id=OLD.id AND r.state='Authorized'
          AND e.fencing_generation=OLD.fencing_generation
      )
  ) THEN
    RAISE EXCEPTION 'fencing generation must advance once through authorized recovery';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER clusters_guard_fencing_generation
  BEFORE UPDATE OF fencing_generation ON clusters
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_fencing_generation();

-- The runtime role is trusted control-plane code, not an untrusted API caller.
-- Keep its recovery table capabilities narrow and protect append-only evidence.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kordex_runtime') THEN
    REVOKE DELETE, TRUNCATE ON registration_recovery_evidence, registration_recoveries, agent_identities FROM kordex_runtime;
    REVOKE UPDATE ON registration_recovery_evidence, registration_recoveries, agent_identities FROM kordex_runtime;
    GRANT UPDATE (consumed_at) ON registration_recovery_evidence TO kordex_runtime;
    GRANT UPDATE (state, approved_by, authorization_json, approved_at, completed_at, cancellation_receipt) ON registration_recoveries TO kordex_runtime;
    GRANT UPDATE (registration_id, key_id, public_key, expires_at, revoked_at) ON agent_identities TO kordex_runtime;
  END IF;
END $$;
