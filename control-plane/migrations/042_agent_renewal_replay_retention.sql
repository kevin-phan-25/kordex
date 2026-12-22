-- Request IDs remain idempotent for as long as the renewal key that
-- authorized them remains valid. A shorter retry window must not turn a late
-- exact retry into a fresh credential rotation.
CREATE OR REPLACE FUNCTION kordex_guard_agent_renewal_request_history() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='DELETE' AND OLD.expires_at<=transaction_timestamp()
     AND NOT EXISTS (
       SELECT 1 FROM public.agent_renewal_trust t
       WHERE t.cluster_id=OLD.cluster_id AND t.key_id=OLD.renewal_key_id
         AND t.revoked_at IS NULL AND t.expires_at>transaction_timestamp()
     ) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'Agent renewal request history is append-only while its authority remains valid';
END
$$;
