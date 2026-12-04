CREATE TABLE IF NOT EXISTS kordex_recovery_witness_heads (
 witness_id TEXT NOT NULL,
 authority_id TEXT NOT NULL,
 authority_key_fingerprint TEXT NOT NULL CHECK (authority_key_fingerprint ~ '^[a-f0-9]{64}$'),
 customer_id TEXT NOT NULL,
 namespace TEXT NOT NULL,
 sequence BIGINT NOT NULL CHECK (sequence >= -1),
 digest TEXT NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
 previous_digest TEXT NOT NULL DEFAULT '',
 operation_id TEXT NOT NULL DEFAULT '',
 operation_sha256 TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(customer_id, namespace)
);

CREATE TABLE IF NOT EXISTS kordex_recovery_witness_events (
 customer_id TEXT NOT NULL,
 namespace TEXT NOT NULL,
 sequence BIGINT NOT NULL CHECK (sequence >= 0),
 digest TEXT NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
 previous_digest TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 operation_sha256 TEXT NOT NULL,
 payload BYTEA NOT NULL,
 signature BYTEA NOT NULL CHECK (octet_length(signature)=64),
 PRIMARY KEY(customer_id, namespace, sequence),
 UNIQUE(customer_id, namespace, operation_id)
);

CREATE TABLE IF NOT EXISTS kordex_recovery_witness_requests (
 request_id TEXT PRIMARY KEY CHECK (request_id ~ '^[a-f0-9]{64}$'),
 action TEXT NOT NULL CHECK (action IN ('read','advance')),
 customer_id TEXT NOT NULL,
 namespace TEXT NOT NULL,
 digest TEXT NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
 occurred_at TIMESTAMPTZ NOT NULL
);

CREATE OR REPLACE FUNCTION kordex_recovery_witness_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'recovery witness events are append-only'; END;
$$;

DO $$ BEGIN
 IF NOT EXISTS (
   SELECT 1 FROM pg_trigger
   WHERE tgname='kordex_recovery_witness_events_no_mutation'
     AND tgrelid='kordex_recovery_witness_events'::regclass
     AND NOT tgisinternal
 ) THEN
  CREATE TRIGGER kordex_recovery_witness_events_no_mutation
  BEFORE UPDATE OR DELETE ON kordex_recovery_witness_events
  FOR EACH ROW EXECUTE FUNCTION kordex_recovery_witness_events_immutable();
 END IF;
END $$;

CREATE OR REPLACE FUNCTION kordex_recovery_witness_requests_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'recovery witness request log is append-only'; END;
$$;

DO $$ BEGIN
 IF NOT EXISTS (
   SELECT 1 FROM pg_trigger
   WHERE tgname='kordex_recovery_witness_requests_no_mutation'
     AND tgrelid='kordex_recovery_witness_requests'::regclass
     AND NOT tgisinternal
 ) THEN
  CREATE TRIGGER kordex_recovery_witness_requests_no_mutation
  BEFORE UPDATE OR DELETE ON kordex_recovery_witness_requests
  FOR EACH ROW EXECUTE FUNCTION kordex_recovery_witness_requests_immutable();
 END IF;
END $$;
