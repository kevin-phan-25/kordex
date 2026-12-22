-- A distinct, revocable key authorizes only short-lived Agent identity
-- renewal. It is bound to a permanent cluster and one active registration;
-- it is never accepted by ordinary Agent routes.
CREATE TABLE agent_renewal_trust (
  cluster_id uuid PRIMARY KEY REFERENCES clusters(id),
  registration_id uuid NOT NULL,
  key_id text NOT NULL UNIQUE CHECK (length(key_id)=64),
  public_key bytea NOT NULL CHECK (octet_length(public_key)=32),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
  CHECK (key_id=encode(sha256(public_key),'hex'))
);

CREATE TABLE agent_renewal_trust_key_history (
  key_id text PRIMARY KEY CHECK (length(key_id)=64),
  cluster_id uuid NOT NULL REFERENCES clusters(id),
  registration_id uuid NOT NULL,
  public_key bytea NOT NULL CHECK (octet_length(public_key)=32),
  state text NOT NULL CHECK (state IN ('Active','Revoked')),
  recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
  revoked_at timestamptz,
  revocation_reason text,
  CHECK (key_id=encode(sha256(public_key),'hex')),
  CHECK ((state='Active' AND revoked_at IS NULL AND revocation_reason IS NULL)
      OR (state='Revoked' AND revoked_at IS NOT NULL AND length(btrim(revocation_reason))>0))
);

CREATE TABLE agent_renewal_requests (
  cluster_id uuid NOT NULL REFERENCES clusters(id),
  request_id uuid NOT NULL,
  registration_id uuid NOT NULL,
  renewal_key_id text NOT NULL CHECK (length(renewal_key_id)=64),
  request_digest bytea NOT NULL CHECK (octet_length(request_digest)=32),
  new_agent_key_id text NOT NULL CHECK (length(new_agent_key_id)=64),
  new_agent_public_key bytea NOT NULL CHECK (octet_length(new_agent_public_key)=32),
  identity_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY(cluster_id,request_id),
  CHECK (new_agent_key_id=encode(sha256(new_agent_public_key),'hex')),
  CHECK (expires_at>created_at)
);
CREATE INDEX agent_renewal_requests_expiry ON agent_renewal_requests(expires_at);

CREATE FUNCTION kordex_guard_agent_renewal_trust_history() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='UPDATE' AND OLD.state='Active' AND NEW.state='Revoked'
     AND NEW.key_id=OLD.key_id AND NEW.cluster_id=OLD.cluster_id
     AND NEW.registration_id=OLD.registration_id AND NEW.public_key=OLD.public_key
     AND NEW.recorded_at=OLD.recorded_at AND NEW.revoked_at IS NOT NULL
     AND length(btrim(NEW.revocation_reason))>0 THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Agent renewal trust history only permits terminal revocation';
END
$$;
CREATE TRIGGER agent_renewal_trust_history_immutable
  BEFORE UPDATE OR DELETE ON agent_renewal_trust_key_history
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_agent_renewal_trust_history();

CREATE FUNCTION kordex_guard_agent_renewal_request_history() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='DELETE' AND OLD.expires_at<=transaction_timestamp() THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'Agent renewal request history is append-only';
END
$$;
CREATE TRIGGER agent_renewal_requests_immutable
  BEFORE UPDATE OR DELETE ON agent_renewal_requests
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_agent_renewal_request_history();

CREATE FUNCTION kordex_guard_agent_renewal_trust_key() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE affected integer;
BEGIN
  IF TG_OP='DELETE' THEN
    IF OLD.revoked_at IS NOT NULL THEN RETURN OLD; END IF;
    RAISE EXCEPTION 'Agent renewal trust cannot be deleted';
  END IF;
  IF TG_OP='INSERT' THEN
    IF NEW.revoked_at IS NOT NULL OR NEW.expires_at<=transaction_timestamp()
       OR NEW.expires_at>transaction_timestamp()+interval '90 days' THEN
      RAISE EXCEPTION 'Agent renewal trust must be active and have bounded validity';
    END IF;
    IF EXISTS (SELECT 1 FROM public.agent_renewal_trust_key_history WHERE key_id=NEW.key_id) THEN
      RAISE EXCEPTION 'Agent renewal trust key has already been used' USING ERRCODE='23505';
    END IF;
    INSERT INTO public.agent_renewal_trust_key_history(key_id,cluster_id,registration_id,public_key,state)
      VALUES (NEW.key_id,NEW.cluster_id,NEW.registration_id,NEW.public_key,'Active');
    RETURN NEW;
  END IF;
  IF NEW.cluster_id IS DISTINCT FROM OLD.cluster_id THEN
    RAISE EXCEPTION 'Agent renewal trust cannot move between permanent clusters';
  END IF;
  IF NEW.revoked_at IS NULL AND OLD.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'revoked Agent renewal trust cannot be reactivated';
  END IF;
  IF NEW.revoked_at IS NULL THEN
    IF NEW.expires_at IS DISTINCT FROM OLD.expires_at AND NEW.key_id=OLD.key_id THEN
      RAISE EXCEPTION 'Agent renewal trust validity can change only with a fresh key';
    END IF;
    IF NEW.expires_at<=transaction_timestamp() OR NEW.expires_at>transaction_timestamp()+interval '90 days' THEN
      RAISE EXCEPTION 'Agent renewal trust validity must remain bounded';
    END IF;
  END IF;
  IF NEW.key_id IS DISTINCT FROM OLD.key_id OR NEW.public_key IS DISTINCT FROM OLD.public_key
     OR NEW.registration_id IS DISTINCT FROM OLD.registration_id THEN
    IF NEW.key_id=OLD.key_id OR NEW.public_key=OLD.public_key THEN
      RAISE EXCEPTION 'renewal trust replacement requires a fresh key';
    END IF;
    IF EXISTS (SELECT 1 FROM public.agent_renewal_trust_key_history WHERE key_id=NEW.key_id) THEN
      RAISE EXCEPTION 'Agent renewal trust key has already been used' USING ERRCODE='23505';
    END IF;
    UPDATE public.agent_renewal_trust_key_history SET state='Revoked',revoked_at=transaction_timestamp(),
      revocation_reason='renewal trust key replaced' WHERE key_id=OLD.key_id AND state='Active';
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN
      RAISE EXCEPTION 'active Agent renewal trust history is missing';
    END IF;
    INSERT INTO public.agent_renewal_trust_key_history(key_id,cluster_id,registration_id,public_key,state)
      VALUES (NEW.key_id,NEW.cluster_id,NEW.registration_id,NEW.public_key,'Active');
  ELSIF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
    UPDATE public.agent_renewal_trust_key_history SET state='Revoked',revoked_at=NEW.revoked_at,
      revocation_reason='Agent renewal trust revoked' WHERE key_id=OLD.key_id AND state='Active';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER agent_renewal_trust_key_guard
  BEFORE INSERT OR UPDATE OR DELETE ON agent_renewal_trust
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_agent_renewal_trust_key();

CREATE FUNCTION kordex_retire_renewal_trust_with_agent_identity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
  IF NEW.registration_id IS DISTINCT FROM OLD.registration_id OR
     (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL) THEN
    UPDATE public.agent_renewal_trust SET revoked_at=transaction_timestamp()
      WHERE cluster_id=OLD.cluster_id AND registration_id=OLD.registration_id AND revoked_at IS NULL;
    DELETE FROM public.agent_renewal_trust WHERE cluster_id=OLD.cluster_id AND registration_id=OLD.registration_id AND revoked_at IS NOT NULL;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER agent_identity_retire_renewal_trust
  AFTER UPDATE OF registration_id,revoked_at ON agent_identities
  FOR EACH ROW EXECUTE FUNCTION kordex_retire_renewal_trust_with_agent_identity();

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kordex_runtime') THEN
    GRANT SELECT,INSERT ON agent_renewal_trust TO kordex_runtime;
    GRANT UPDATE (registration_id,key_id,public_key,expires_at) ON agent_renewal_trust TO kordex_runtime;
    -- History writes are made by the SECURITY DEFINER lifecycle trigger only.
    GRANT SELECT,INSERT,DELETE ON agent_renewal_requests TO kordex_runtime;
  END IF;
END $$;
