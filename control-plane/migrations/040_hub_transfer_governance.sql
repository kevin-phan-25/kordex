-- Snapshot the recovery-governance profile on each transfer direction. Old
-- records remain two-person; policy can never be changed after initiation.
ALTER TABLE hub_registration_transfers
    ADD COLUMN approval_policy text NOT NULL DEFAULT 'two_person';

DO $$
DECLARE c record;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
    WHERE conrelid='hub_registration_transfers'::regclass AND contype='c'
      AND pg_get_constraintdef(oid) LIKE '%approved_by%initiated_by%'
  LOOP
    EXECUTE format('ALTER TABLE hub_registration_transfers DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE hub_registration_transfers
  ADD CONSTRAINT hub_registration_transfer_approval_policy_valid
    CHECK (approval_policy IN ('two_person','single_owner')),
  ADD CONSTRAINT hub_registration_transfer_approval_matches_policy
    CHECK (approved_by IS NULL OR approval_policy='single_owner' OR approved_by<>initiated_by);

CREATE FUNCTION kordex_guard_hub_registration_transfer_approval_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.approval_policy IS DISTINCT FROM OLD.approval_policy THEN
    RAISE EXCEPTION 'Hub registration transfer governance policy is immutable';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER hub_registration_transfer_approval_policy_immutable
  BEFORE UPDATE ON hub_registration_transfers
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_hub_registration_transfer_approval_policy();
