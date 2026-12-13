-- Abandoned registrations are durable lifecycle and audit history. The
-- runtime role must not remove a never-enrolled cluster row after abandonment.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kordex_runtime') THEN
    REVOKE DELETE, TRUNCATE ON clusters FROM kordex_runtime;
  END IF;
END
$$;
