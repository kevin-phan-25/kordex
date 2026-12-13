-- Apply as the migration owner after creating kordex_runtime and kordex_migrator.
-- The API/scheduler connect as kordex_runtime; only the pre-upgrade migration job
-- connects as kordex_migrator. Configure both credentials through the secret manager.
DO $$ BEGIN
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO kordex_runtime', current_database());
END $$;
GRANT USAGE ON SCHEMA public TO kordex_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO kordex_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO kordex_runtime;
-- Registration abandonment is an immutable audit state, including for
-- never-enrolled clusters with no child rows to preserve them via a foreign key.
REVOKE DELETE, TRUNCATE ON clusters FROM kordex_runtime;

-- Cluster inventory may advance only through the fields written by the API
-- and agent store paths. Keep identity, ownership, and lifecycle fields
-- column-scoped so migration-installed transition guards remain meaningful.
REVOKE UPDATE ON clusters FROM kordex_runtime;
GRANT UPDATE (
  cluster_capabilities,
  cluster_uid,
  fencing_generation,
  kubernetes_version,
  last_heartbeat_at,
  maintenance_policy_catalog,
  maintenance_policy_catalog_observed_at,
  observed_at,
  provider_metadata,
  recovery_operator_public_key,
  registration_abandon_reason,
  registration_abandoned_at,
  registration_abandoned_by,
  registration_retired_at,
  snapshot_version,
  workload_events_complete,
  workload_events_observed_at,
  workload_events_resource_version,
  workload_events_state,
  workload_inventory,
  workload_inventory_observed_at
) ON clusters TO kordex_runtime;

-- Agent key history is read by enrollment and written only through the
-- migration-owned SECURITY DEFINER identity-history triggers.
GRANT SELECT ON agent_identity_key_history TO kordex_runtime;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON agent_identity_key_history FROM kordex_runtime;

-- The app appends audit rows and reads them, but cannot rewrite or remove history.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM kordex_runtime;
GRANT SELECT, INSERT ON audit_events TO kordex_runtime;

-- Audit chain heads may be initialized and advanced by the app, but cannot be
-- removed or truncated independently of their append-only event history.
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON audit_chain_heads FROM kordex_runtime;
GRANT SELECT, INSERT, UPDATE ON audit_chain_heads TO kordex_runtime;

-- Authenticated access denials use a separate platform-wide hash chain. Runtime
-- may append and export records but cannot rewrite or remove event rows.
REVOKE UPDATE, DELETE, TRUNCATE ON security_audit_events FROM kordex_runtime;
GRANT SELECT, INSERT ON security_audit_events TO kordex_runtime;
REVOKE INSERT, DELETE, TRUNCATE ON security_audit_chain_head FROM kordex_runtime;
REVOKE REFERENCES, TRIGGER ON security_audit_chain_head FROM kordex_runtime;
GRANT SELECT, UPDATE ON security_audit_chain_head TO kordex_runtime;

-- Recovery records have narrowly scoped mutable fields. Registration evidence
-- cannot be rewritten; only its one-way consumed/superseded markers may advance. Recovery
-- identity/approval fields and permanent agent cluster bindings are protected
-- by column grants and migration-installed transition triggers.
REVOKE DELETE, TRUNCATE ON registration_recovery_evidence, registration_recoveries, agent_identities FROM kordex_runtime;
REVOKE UPDATE ON registration_recovery_evidence, registration_recoveries, agent_identities FROM kordex_runtime;
GRANT UPDATE (consumed_at, superseded_at) ON registration_recovery_evidence TO kordex_runtime;
GRANT UPDATE (state, approved_by, authorization_json, approved_at, completed_at, cancellation_receipt) ON registration_recoveries TO kordex_runtime;
GRANT UPDATE (registration_id, key_id, public_key, expires_at, revoked_at) ON agent_identities TO kordex_runtime;

-- Registration retirement history is append-only except for its approved
-- one-way state transition. Preserve the migration's column-scoped grant after
-- the broad default runtime grants above.
REVOKE DELETE, TRUNCATE, UPDATE ON cluster_registration_retirements FROM kordex_runtime;
GRANT UPDATE (state, approved_by, approved_at) ON cluster_registration_retirements TO kordex_runtime;

-- Recovery operator receipt key history and rotation requests are append-only
-- with narrow column-scoped transitions enforced by triggers.
REVOKE DELETE, TRUNCATE ON cluster_recovery_operator_keys, cluster_recovery_operator_key_rotations FROM kordex_runtime;
REVOKE UPDATE ON cluster_recovery_operator_keys, cluster_recovery_operator_key_rotations FROM kordex_runtime;
GRANT UPDATE (state, revoked_at, revoked_by, revocation_reason) ON cluster_recovery_operator_keys TO kordex_runtime;
GRANT UPDATE (state, approved_by, approved_at) ON cluster_recovery_operator_key_rotations TO kordex_runtime;

-- Trusted recovery receipt history is strictly append-only.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON cluster_recovery_receipt_records FROM kordex_runtime;
GRANT SELECT ON cluster_recovery_receipt_records TO kordex_runtime;
GRANT INSERT (recovery_id,organization_id,cluster_id,operator_key_id,operator_key_generation,receipt_sha256,receipt_json)
  ON cluster_recovery_receipt_records TO kordex_runtime;

-- API bearer-token revocations are append-only until their verified expiry.
-- The bounded SECURITY DEFINER function can remove only expired rows.
REVOKE UPDATE, DELETE, TRUNCATE ON oidc_token_revocations FROM kordex_runtime;
GRANT SELECT, INSERT ON oidc_token_revocations TO kordex_runtime;
GRANT EXECUTE ON FUNCTION purge_expired_oidc_token_revocations() TO kordex_runtime;

-- Readiness checks inspect migration versions; runtime cannot alter migration history.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON schema_migrations FROM kordex_runtime;
GRANT SELECT ON schema_migrations TO kordex_runtime;

-- Ensure future tables and sequences created by the migration owner receive the
-- same runtime grants. Reapply the audit_events/schema_migrations revocations after
-- each schema migration if new objects are introduced there.
ALTER DEFAULT PRIVILEGES FOR ROLE kordex_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO kordex_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE kordex_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO kordex_runtime;
