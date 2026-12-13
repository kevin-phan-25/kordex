-- Trusted recovery receipts must correspond to an actually applied recovery
-- and to the live, pinned operator key that signed the receipt.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM cluster_recovery_receipt_records rr
    LEFT JOIN registration_recoveries r
      ON r.id=rr.recovery_id
     AND r.cluster_id=rr.cluster_id
     AND r.organization_id=rr.organization_id
    WHERE r.id IS NULL OR r.state <> 'Applied'
  ) THEN
    RAISE EXCEPTION 'existing trusted recovery receipts are not bound to applied recoveries';
  END IF;
END
$$;

ALTER TABLE cluster_recovery_receipt_records
  ADD CONSTRAINT cluster_recovery_receipt_records_applied_recovery_fk
  FOREIGN KEY (recovery_id) REFERENCES registration_recoveries(id) NOT VALID;
ALTER TABLE cluster_recovery_receipt_records
  VALIDATE CONSTRAINT cluster_recovery_receipt_records_applied_recovery_fk;

CREATE FUNCTION kordex_guard_recovery_receipt_applied_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.receipt_json #>> '{receipt,recoveryId}' IS DISTINCT FROM NEW.recovery_id::text
     OR NEW.receipt_json #>> '{receipt,organizationId}' IS DISTINCT FROM NEW.organization_id::text
     OR NEW.receipt_json #>> '{receipt,managedClusterId}' IS DISTINCT FROM NEW.cluster_id::text
     OR NEW.receipt_json #>> '{receipt,keyId}' IS DISTINCT FROM NEW.operator_key_id
     OR NOT EXISTS (
       SELECT 1
       FROM registration_recoveries r
       JOIN clusters c
         ON c.id=r.cluster_id AND c.organization_id=r.organization_id
       JOIN cluster_recovery_operator_keys k
         ON k.cluster_id=c.id
        AND k.organization_id=c.organization_id
        AND k.generation=NEW.operator_key_generation
        AND k.key_id=NEW.operator_key_id
        AND k.state='Active'
        AND k.public_key=c.recovery_operator_public_key
       WHERE r.id=NEW.recovery_id
         AND r.cluster_id=NEW.cluster_id
         AND r.organization_id=NEW.organization_id
         AND r.state='Applied'
         AND c.registration_retired_at IS NULL
         AND c.registration_abandoned_at IS NULL
     ) THEN
    RAISE EXCEPTION 'trusted receipt must bind an applied recovery and its active pinned operator key';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER cluster_recovery_receipt_records_applied_binding
  BEFORE INSERT ON cluster_recovery_receipt_records
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_recovery_receipt_applied_binding();
