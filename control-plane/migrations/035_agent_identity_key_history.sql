-- Preserve every agent signing key ever bound to a permanent cluster. The
-- current identity row is mutable during supported re-enrollment and recovery;
-- this append-only history prevents a revoked key from becoming reusable after
-- a later identity replaces the single current row.
CREATE TABLE agent_identity_key_history (
  key_id text PRIMARY KEY CHECK (length(key_id) = 64),
  cluster_id uuid NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  registration_id uuid NOT NULL,
  public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
  state text NOT NULL CHECK (state IN ('Active', 'Revoked')),
  recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
  revoked_at timestamptz,
  revocation_reason text,
  CHECK (key_id = encode(sha256(public_key), 'hex')),
  CHECK (
    (state = 'Active' AND revoked_at IS NULL AND revocation_reason IS NULL)
    OR (state = 'Revoked' AND revoked_at IS NOT NULL
        AND revocation_reason IS NOT NULL AND length(btrim(revocation_reason)) > 0)
  )
);

-- Preserve the key currently recorded for every existing registration. Prior
-- keys overwritten before this migration cannot be reconstructed; future
-- identity transitions are captured transactionally below.
INSERT INTO agent_identity_key_history (
  key_id, cluster_id, registration_id, public_key, state, revoked_at, revocation_reason
)
SELECT key_id, cluster_id, registration_id, public_key,
       CASE WHEN revoked_at IS NULL THEN 'Active' ELSE 'Revoked' END,
       revoked_at,
       CASE WHEN revoked_at IS NULL THEN NULL ELSE 'migration:035 existing revocation' END
FROM agent_identities;

CREATE FUNCTION kordex_guard_agent_identity_key_reuse() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  key_was_used boolean;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'agent identity history cannot be discarded by deleting the current identity';
  END IF;
  IF TG_OP = 'INSERT' THEN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.agent_identity_key_history WHERE key_id = $1)', TG_TABLE_SCHEMA)
      INTO key_was_used USING NEW.key_id;
    IF key_was_used THEN
      RAISE EXCEPTION 'agent signing key has already been used' USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.cluster_id IS DISTINCT FROM OLD.cluster_id THEN
    RAISE EXCEPTION 'agent identity cannot move between permanent clusters';
  END IF;
  IF NEW.key_id IS DISTINCT FROM OLD.key_id
     OR NEW.public_key IS DISTINCT FROM OLD.public_key
     OR NEW.registration_id IS DISTINCT FROM OLD.registration_id THEN
    IF NEW.key_id = OLD.key_id OR NEW.public_key = OLD.public_key THEN
      RAISE EXCEPTION 'a replacement registration requires a fresh agent signing key';
    END IF;
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.agent_identity_key_history WHERE key_id = $1)', TG_TABLE_SCHEMA)
      INTO key_was_used USING NEW.key_id;
    IF key_was_used THEN
      RAISE EXCEPTION 'agent signing key has already been used' USING ERRCODE = '23505';
    END IF;
  ELSIF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL THEN
    RAISE EXCEPTION 'revoked agent signing key cannot be reactivated';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER agent_identities_guard_key_reuse
  BEFORE INSERT OR UPDATE OR DELETE ON agent_identities
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_agent_identity_key_reuse();

CREATE FUNCTION kordex_record_agent_identity_key_history() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  prior_state text;
  history_schema text;
BEGIN
  history_schema := TG_TABLE_SCHEMA;
  IF TG_OP = 'INSERT' THEN
    EXECUTE format('INSERT INTO %I.agent_identity_key_history
      (key_id, cluster_id, registration_id, public_key, state)
      VALUES ($1,$2,$3,$4,''Active'')', history_schema)
      USING NEW.key_id, NEW.cluster_id, NEW.registration_id, NEW.public_key;
    RETURN NEW;
  END IF;

  IF OLD.key_id IS DISTINCT FROM NEW.key_id
     OR OLD.public_key IS DISTINCT FROM NEW.public_key
     OR OLD.registration_id IS DISTINCT FROM NEW.registration_id
     OR (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL) THEN
    IF OLD.key_id IS DISTINCT FROM NEW.key_id
       OR OLD.public_key IS DISTINCT FROM NEW.public_key
       OR OLD.registration_id IS DISTINCT FROM NEW.registration_id THEN
      EXECUTE format($sql$UPDATE %I.agent_identity_key_history
      SET state = 'Revoked',
          revoked_at = COALESCE(revoked_at, transaction_timestamp()),
          revocation_reason = COALESCE(revocation_reason, 'agent identity replaced')
      WHERE key_id = $1 AND state = 'Active'$sql$, history_schema)
        USING OLD.key_id;
      EXECUTE format('SELECT state FROM %I.agent_identity_key_history WHERE key_id=$1', history_schema)
        INTO prior_state USING OLD.key_id;
      IF prior_state IS DISTINCT FROM 'Revoked' THEN
        RAISE EXCEPTION 'prior agent signing key is missing from immutable history';
      END IF;
      EXECUTE format('INSERT INTO %I.agent_identity_key_history
        (key_id, cluster_id, registration_id, public_key, state)
        VALUES ($1,$2,$3,$4,''Active'')', history_schema)
        USING NEW.key_id, NEW.cluster_id, NEW.registration_id, NEW.public_key;
    ELSE
      EXECUTE format($sql$UPDATE %I.agent_identity_key_history
      SET state = 'Revoked',
          revoked_at = $2,
          revocation_reason = 'agent identity revoked'
      WHERE key_id = $1 AND state = 'Active'$sql$, history_schema)
        USING OLD.key_id, NEW.revoked_at;
      EXECUTE format('SELECT state FROM %I.agent_identity_key_history WHERE key_id=$1', history_schema)
        INTO prior_state USING OLD.key_id;
      IF prior_state IS DISTINCT FROM 'Revoked' THEN
        RAISE EXCEPTION 'revoked agent signing key history could not be committed';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER agent_identities_record_key_history
  AFTER INSERT OR UPDATE ON agent_identities
  FOR EACH ROW EXECUTE FUNCTION kordex_record_agent_identity_key_history();

CREATE FUNCTION kordex_guard_agent_identity_key_history() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'agent signing key history cannot be deleted';
  END IF;
  IF NEW.key_id IS DISTINCT FROM OLD.key_id
     OR NEW.cluster_id IS DISTINCT FROM OLD.cluster_id
     OR NEW.registration_id IS DISTINCT FROM OLD.registration_id
     OR NEW.public_key IS DISTINCT FROM OLD.public_key
     OR NEW.recorded_at IS DISTINCT FROM OLD.recorded_at THEN
    RAISE EXCEPTION 'agent signing key history identity is immutable';
  END IF;
  IF OLD.state = 'Revoked' AND to_jsonb(NEW) IS DISTINCT FROM to_jsonb(OLD) THEN
    RAISE EXCEPTION 'revoked agent signing key history is immutable';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state AND NOT (OLD.state = 'Active' AND NEW.state = 'Revoked') THEN
    RAISE EXCEPTION 'invalid agent signing key history transition';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER agent_identity_key_history_immutable
  BEFORE UPDATE OR DELETE ON agent_identity_key_history
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_agent_identity_key_history();

REVOKE ALL ON agent_identity_key_history FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kordex_runtime') THEN
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON agent_identity_key_history FROM kordex_runtime;
    GRANT SELECT ON agent_identity_key_history TO kordex_runtime;
  END IF;
END
$$;
