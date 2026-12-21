-- Durable, replay-protected handoff state for cross-Hub registration transfer.
-- The source row records relinquishment before a destination can import it;
-- the destination row remains Imported until the existing local Operator
-- recovery receipt proves that the Lease and fencing transition completed.
CREATE TABLE hub_registration_transfers (
    transfer_id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    direction text NOT NULL CHECK (direction IN ('Source','Destination')),
    state text NOT NULL CHECK (state IN ('PendingApproval','Relinquished','Imported','Applied','Cancelled')),
    destination_hub_key_id text NOT NULL CHECK (destination_hub_key_id ~ '^[a-f0-9]{64}$'),
    old_registration_id uuid NOT NULL,
    new_registration_id uuid NOT NULL,
    new_identity_key_id text NOT NULL CHECK (new_identity_key_id ~ '^[a-f0-9]{64}$'),
    new_identity_public_key bytea NOT NULL CHECK (octet_length(new_identity_public_key)=32),
    source_hub_key_id text NOT NULL CHECK (source_hub_key_id ~ '^[a-f0-9]{64}$'),
    source_hub_public_key bytea NOT NULL CHECK (octet_length(source_hub_public_key)=32),
    source_release jsonb,
    operator_consent jsonb,
    destination_authorization jsonb,
    operator_receipt jsonb,
    source_retirement_id uuid,
    initiated_by text NOT NULL CHECK (length(initiated_by) BETWEEN 1 AND 255),
    approved_by text CHECK (approved_by IS NULL OR length(approved_by) BETWEEN 1 AND 255),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    approved_at timestamptz,
    applied_at timestamptz,
    FOREIGN KEY (organization_id,cluster_id) REFERENCES clusters(organization_id,id),
    CHECK (old_registration_id <> new_registration_id),
    CHECK ((direction='Source' AND state IN ('PendingApproval','Relinquished','Cancelled')) OR
           (direction='Destination' AND state IN ('Imported','Applied','Cancelled'))),
    CHECK (state NOT IN ('Relinquished','Imported','Applied') OR source_release IS NOT NULL),
    CHECK (direction <> 'Destination' OR state NOT IN ('Imported','Applied') OR operator_consent IS NOT NULL),
    CHECK (state <> 'Applied' OR (operator_receipt IS NOT NULL AND applied_at IS NOT NULL)),
    CHECK (approved_by IS NULL OR approved_by <> initiated_by)
);

CREATE UNIQUE INDEX hub_registration_transfer_one_live_per_cluster
    ON hub_registration_transfers(cluster_id)
    WHERE state IN ('PendingApproval','Relinquished','Imported');
CREATE UNIQUE INDEX hub_registration_transfer_source_retirement
    ON hub_registration_transfers(source_retirement_id)
    WHERE source_retirement_id IS NOT NULL;
CREATE UNIQUE INDEX hub_registration_transfer_candidate
    ON hub_registration_transfers(new_registration_id);

CREATE TABLE hub_registration_transfer_authorization_history (
    transfer_id uuid NOT NULL REFERENCES hub_registration_transfers(transfer_id),
    attempt integer NOT NULL CHECK (attempt > 0),
    signed_authorization jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (transfer_id,attempt)
);

CREATE FUNCTION kordex_guard_hub_registration_transfer_authorization_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Hub transfer authorization history is append-only';
END
$$;
CREATE TRIGGER hub_registration_transfer_authorization_history_immutable
  BEFORE UPDATE OR DELETE ON hub_registration_transfer_authorization_history
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_hub_registration_transfer_authorization_history();

CREATE FUNCTION kordex_guard_hub_registration_transfer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.transfer_id IS DISTINCT FROM OLD.transfer_id
     OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
     OR NEW.cluster_id IS DISTINCT FROM OLD.cluster_id
     OR NEW.direction IS DISTINCT FROM OLD.direction
     OR NEW.destination_hub_key_id IS DISTINCT FROM OLD.destination_hub_key_id
     OR NEW.old_registration_id IS DISTINCT FROM OLD.old_registration_id
     OR NEW.new_registration_id IS DISTINCT FROM OLD.new_registration_id
     OR NEW.new_identity_key_id IS DISTINCT FROM OLD.new_identity_key_id
     OR NEW.new_identity_public_key IS DISTINCT FROM OLD.new_identity_public_key
     OR NEW.source_hub_key_id IS DISTINCT FROM OLD.source_hub_key_id
     OR NEW.source_hub_public_key IS DISTINCT FROM OLD.source_hub_public_key
     OR NEW.initiated_by IS DISTINCT FROM OLD.initiated_by
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'Hub registration transfer identity is immutable';
  END IF;
  IF OLD.source_release IS NOT NULL AND NEW.source_release IS DISTINCT FROM OLD.source_release THEN
    RAISE EXCEPTION 'Hub registration transfer source release is immutable';
  END IF;
  IF OLD.operator_consent IS NOT NULL AND NEW.operator_consent IS DISTINCT FROM OLD.operator_consent THEN
    RAISE EXCEPTION 'Hub registration transfer Operator consent is immutable';
  END IF;
  IF OLD.destination_authorization IS NOT NULL AND NEW.destination_authorization IS DISTINCT FROM OLD.destination_authorization THEN
    IF OLD.state <> 'Imported' OR NEW.state <> 'Imported' OR
       (NEW.destination_authorization->'authorization'->>'issuedAt')::timestamptz <
       (OLD.destination_authorization->'authorization'->>'expiresAt')::timestamptz THEN
      RAISE EXCEPTION 'Hub registration transfer authorization may be replaced only after expiry';
    END IF;
    INSERT INTO hub_registration_transfer_authorization_history(transfer_id,attempt,signed_authorization)
      SELECT OLD.transfer_id,coalesce(max(attempt),0)+1,OLD.destination_authorization
      FROM hub_registration_transfer_authorization_history WHERE transfer_id=OLD.transfer_id;
  END IF;
  IF OLD.operator_receipt IS NOT NULL AND NEW.operator_receipt IS DISTINCT FROM OLD.operator_receipt THEN
    RAISE EXCEPTION 'Hub registration transfer Operator receipt is immutable';
  END IF;
  IF OLD.source_retirement_id IS NOT NULL AND NEW.source_retirement_id IS DISTINCT FROM OLD.source_retirement_id THEN
    RAISE EXCEPTION 'Hub registration transfer source retirement is immutable';
  END IF;
  IF OLD.approved_by IS NOT NULL AND NEW.approved_by IS DISTINCT FROM OLD.approved_by THEN
    RAISE EXCEPTION 'Hub registration transfer approver is immutable';
  END IF;
  IF OLD.approved_at IS NOT NULL AND NEW.approved_at IS DISTINCT FROM OLD.approved_at THEN
    RAISE EXCEPTION 'Hub registration transfer approval time is immutable';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
       (OLD.state='PendingApproval' AND NEW.state IN ('Relinquished','Cancelled')) OR
       (OLD.state='Imported' AND NEW.state IN ('Applied','Cancelled'))
     ) THEN
    RAISE EXCEPTION 'invalid Hub registration transfer state transition';
  END IF;
  IF NEW.state='Relinquished' AND OLD.state='PendingApproval' AND
     (NEW.approved_by IS NULL OR NEW.approved_at IS NULL OR NEW.source_release IS NULL OR NEW.source_retirement_id IS NULL) THEN
    RAISE EXCEPTION 'source relinquishment requires approval and immutable source release';
  END IF;
  IF NEW.state='Applied' AND OLD.state='Imported' AND
     (NEW.operator_receipt IS NULL OR NEW.applied_at IS NULL) THEN
    RAISE EXCEPTION 'destination transfer requires a local Operator receipt';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER hub_registration_transfer_guard
  BEFORE UPDATE ON hub_registration_transfers
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_hub_registration_transfer();

-- Rebind the one current destination identity row only after the transfer's
-- Operator receipt has been verified and persisted as Applied by the Hub.
CREATE OR REPLACE FUNCTION kordex_guard_agent_identity_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.cluster_id IS DISTINCT FROM OLD.cluster_id THEN
    RAISE EXCEPTION 'agent identity cannot move between permanent clusters';
  END IF;
  IF NEW.registration_id IS DISTINCT FROM OLD.registration_id AND NOT (
    EXISTS (
      SELECT 1 FROM registration_recoveries r
      JOIN registration_recovery_evidence e ON e.id=r.evidence_id
      WHERE r.cluster_id=OLD.cluster_id AND r.state='Authorized'
        AND e.old_registration_id=OLD.registration_id AND e.old_registration_key_id=OLD.key_id
        AND e.new_registration_id=NEW.registration_id AND e.new_identity_key_id=NEW.key_id
        AND e.new_identity_public_key=NEW.public_key
    ) OR EXISTS (
      SELECT 1 FROM hub_registration_transfers t
      WHERE t.cluster_id=OLD.cluster_id AND t.direction='Destination' AND t.state='Applied'
        AND t.old_registration_id=OLD.registration_id AND t.new_registration_id=NEW.registration_id
        AND t.new_identity_key_id=NEW.key_id AND t.new_identity_public_key=NEW.public_key
        AND t.operator_receipt->'receipt'->>'oldRegistrationId'=OLD.registration_id::text
        AND t.operator_receipt->'receipt'->>'newRegistrationId'=NEW.registration_id::text
    )
  ) THEN
    RAISE EXCEPTION 'agent registration identity may change only through authorized recovery or Hub transfer';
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
      AND e.old_registration_id=OLD.registration_id AND e.old_registration_key_id=OLD.key_id
      AND e.new_registration_id=NEW.registration_id AND e.new_identity_key_id=NEW.key_id
      AND e.new_identity_public_key=NEW.public_key
  ) THEN
    RAISE EXCEPTION 'retired agent registration cannot regain authority';
  END IF;
  RETURN NEW;
END
$$;

-- Permit fencing advancement only through the existing independently
-- approved recovery path or this transfer path after a validated Operator
-- receipt has moved the transfer row to Applied in the same transaction.
CREATE OR REPLACE FUNCTION kordex_guard_fencing_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.fencing_generation IS DISTINCT FROM OLD.fencing_generation AND (
      NEW.fencing_generation <> OLD.fencing_generation + 1 OR NOT (
        EXISTS (
          SELECT 1 FROM registration_recoveries r
          JOIN registration_recovery_evidence e ON e.id=r.evidence_id
          WHERE r.cluster_id=OLD.id AND r.state='Authorized'
            AND e.fencing_generation=OLD.fencing_generation
        ) OR EXISTS (
          SELECT 1 FROM hub_registration_transfers t
          WHERE t.cluster_id=OLD.id AND t.direction='Destination' AND t.state='Applied'
            AND (t.destination_authorization->'authorization'->>'destinationFencingGeneration')::bigint=OLD.fencing_generation
            AND (t.destination_authorization->'authorization'->>'newFencingGeneration')::bigint=NEW.fencing_generation
            AND t.operator_receipt->'receipt'->>'clusterUid'=OLD.cluster_uid
            AND (t.operator_receipt->'receipt'->>'fencingGeneration')::bigint=NEW.fencing_generation
        )
      )
  ) THEN
    RAISE EXCEPTION 'fencing generation must advance once through authorized recovery or Hub transfer';
  END IF;
  RETURN NEW;
END
$$;

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kordex_runtime') THEN
    GRANT SELECT, INSERT ON hub_registration_transfers TO kordex_runtime;
    GRANT UPDATE (state,approved_by,approved_at,source_release,operator_consent,destination_authorization,source_retirement_id,operator_receipt,applied_at)
      ON hub_registration_transfers TO kordex_runtime;
    REVOKE DELETE, TRUNCATE ON hub_registration_transfers FROM kordex_runtime;
    GRANT SELECT, INSERT ON hub_registration_transfer_authorization_history TO kordex_runtime;
    REVOKE UPDATE, DELETE, TRUNCATE ON hub_registration_transfer_authorization_history FROM kordex_runtime;
  END IF;
END $$;
