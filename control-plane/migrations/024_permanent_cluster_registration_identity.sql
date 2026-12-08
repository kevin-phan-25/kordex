-- Keep clusters.id as the permanent managed-cluster identity. Agent
-- registration IDs may change independently during an authorized recovery.
ALTER TABLE agent_identities ADD COLUMN registration_id uuid;
UPDATE agent_identities SET registration_id = cluster_id WHERE registration_id IS NULL;
ALTER TABLE agent_identities ALTER COLUMN registration_id SET NOT NULL;
CREATE UNIQUE INDEX agent_identities_registration_id ON agent_identities(registration_id);

-- The candidate key is durable review evidence until an independently
-- authorized recovery is completed. A pending registration is not an active
-- agent identity and is deliberately not present in agent_identities.
ALTER TABLE registration_recovery_evidence
    ADD COLUMN new_identity_key_id text,
    ADD COLUMN new_identity_public_key bytea,
    ADD COLUMN new_identity_signature text,
    ADD COLUMN managed_cluster_id uuid;

UPDATE registration_recovery_evidence
SET managed_cluster_id = cluster_id
WHERE managed_cluster_id IS NULL;

ALTER TABLE registration_recovery_evidence
    ADD CONSTRAINT registration_recovery_managed_cluster_fk
      FOREIGN KEY (organization_id, managed_cluster_id)
      REFERENCES clusters(organization_id, id),
    ADD CONSTRAINT registration_recovery_new_key_shape CHECK (
      (new_identity_key_id IS NULL AND new_identity_public_key IS NULL AND new_identity_signature IS NULL)
      OR (new_identity_key_id IS NOT NULL AND length(new_identity_key_id) = 64
          AND new_identity_public_key IS NOT NULL AND octet_length(new_identity_public_key) = 32
          AND new_identity_signature IS NOT NULL AND length(new_identity_signature) BETWEEN 1 AND 128)
    );

CREATE INDEX registration_recovery_candidate_lookup
    ON registration_recovery_evidence(new_registration_id, consumed_at);

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kordex_runtime') THEN
        GRANT SELECT, INSERT, UPDATE ON registration_recovery_evidence TO kordex_runtime;
        GRANT SELECT, INSERT, UPDATE ON registration_recoveries TO kordex_runtime;
        GRANT SELECT, INSERT, UPDATE ON agent_identities TO kordex_runtime;
    END IF;
END $$;
