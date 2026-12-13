-- Trusted server-recorded recovery transfer receipts.
-- Prevents a compromised revoked recovery operator key from forging backdated
-- historical receipts: historical verification checks the server-assigned
-- recorded_at timestamp against key revocation time rather than trusting a
-- self-asserted receipt timestamp alone.

CREATE TABLE cluster_recovery_receipt_records (
  recovery_id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  cluster_id uuid NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  operator_key_id text NOT NULL CHECK (length(operator_key_id) = 64),
  operator_key_generation bigint NOT NULL CHECK (operator_key_generation >= 1),
  receipt_sha256 text NOT NULL CHECK (length(receipt_sha256) = 64),
  receipt_json jsonb NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (cluster_id, operator_key_generation)
    REFERENCES cluster_recovery_operator_keys (cluster_id, generation)
);

CREATE FUNCTION kordex_guard_recovery_receipt_records() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'recorded recovery receipt history cannot be deleted';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF NEW.cluster_id IS DISTINCT FROM OLD.cluster_id AND pg_trigger_depth() > 1
       AND (to_jsonb(NEW) - 'cluster_id') IS NOT DISTINCT FROM (to_jsonb(OLD) - 'cluster_id') THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'recorded recovery receipt history is immutable';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER cluster_recovery_receipt_records_immutable
  BEFORE UPDATE OR DELETE ON cluster_recovery_receipt_records
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_receipt_records();

-- Enforce narrow runtime role privileges when kordex_runtime exists.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kordex_runtime') THEN
    REVOKE ALL ON cluster_recovery_operator_keys, cluster_recovery_operator_key_rotations, cluster_recovery_receipt_records FROM kordex_runtime;
    GRANT SELECT, INSERT ON cluster_recovery_operator_keys, cluster_recovery_operator_key_rotations, cluster_recovery_receipt_records TO kordex_runtime;
    GRANT UPDATE (state, revoked_at, revoked_by, revocation_reason) ON cluster_recovery_operator_keys TO kordex_runtime;
    GRANT UPDATE (state, approved_by, approved_at) ON cluster_recovery_operator_key_rotations TO kordex_runtime;
  END IF;
END
$$;
