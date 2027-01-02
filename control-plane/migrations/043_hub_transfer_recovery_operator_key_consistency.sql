-- Reconcile the recovery Operator key lifecycle record omitted by historical
-- destination Hub-registration imports. Historical SQL and migration checksums
-- remain untouched. This migration repairs only a uniquely evidenced import
-- with no key history at all; it never creates authorization evidence.

CREATE TABLE IF NOT EXISTS hub_transfer_recovery_key_reconciliation (
  cluster_id uuid PRIMARY KEY REFERENCES clusters(id),
  transfer_id uuid REFERENCES hub_registration_transfers(transfer_id),
  outcome text NOT NULL CHECK (outcome IN ('Repaired', 'Blocked')),
  reason_code text NOT NULL CHECK (reason_code IN (
    'verified_import_repaired',
    'existing_key_history',
    'ambiguous_transfer_provenance',
    'transfer_provenance_unverified'
  )),
  recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
  CHECK ((outcome = 'Repaired' AND reason_code = 'verified_import_repaired' AND transfer_id IS NOT NULL)
      OR (outcome = 'Blocked' AND reason_code <> 'verified_import_repaired'))
);

CREATE OR REPLACE FUNCTION kordex_guard_hub_transfer_recovery_key_reconciliation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Hub transfer recovery-key reconciliation records are append-only';
END
$$;
DROP TRIGGER IF EXISTS hub_transfer_recovery_key_reconciliation_immutable ON hub_transfer_recovery_key_reconciliation;
CREATE TRIGGER hub_transfer_recovery_key_reconciliation_immutable
  BEFORE UPDATE OR DELETE ON hub_transfer_recovery_key_reconciliation
  FOR EACH ROW EXECUTE FUNCTION kordex_guard_hub_transfer_recovery_key_reconciliation();

-- Close the historical INSERT gap: a cluster row with a pinned Operator key
-- may commit only if its active immutable key-history row is present in the
-- same transaction. The deferred check permits the import transaction to
-- insert the cluster first and the generation-one key row immediately after.
DROP TRIGGER IF EXISTS clusters_recovery_operator_key_state_require_consistency ON clusters;
CREATE CONSTRAINT TRIGGER clusters_recovery_operator_key_state_require_consistency
  AFTER INSERT OR UPDATE ON clusters DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION kordex_require_recovery_operator_key_state_consistency();

-- A stored Imported/Applied destination row can be used as provenance because
-- the transfer-import path verified the source Hub signature and local
-- Operator consent before inserting it. SQL rechecks all persisted identity
-- bindings below; cryptographic signature verification remains the importer
-- contract and is not fabricated or replaced by this migration.
WITH verified_transfers AS (
  SELECT t.transfer_id, t.cluster_id, t.organization_id,
         t.old_registration_id, t.new_registration_id,
         t.new_identity_key_id, t.new_identity_public_key,
         t.source_hub_key_id, t.source_hub_public_key, t.source_retirement_id,
         t.created_at,
         r.release_json, r.recovery_public_key
  FROM hub_registration_transfers t
  JOIN clusters c ON c.id=t.cluster_id AND c.organization_id=t.organization_id
  CROSS JOIN LATERAL (
    SELECT t.source_release->'release' AS release_json,
           CASE
             WHEN (t.source_release->'release'->>'recoveryOperatorPublicKey') ~ '^[A-Za-z0-9+/]{43}$'
             THEN decode(rpad(t.source_release->'release'->>'recoveryOperatorPublicKey', 44, '='), 'base64')
             ELSE NULL
           END AS recovery_public_key
  ) r
  WHERE t.direction='Destination' AND t.state IN ('Imported','Applied')
    AND c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL
    AND c.recovery_operator_public_key IS NOT NULL AND octet_length(c.recovery_operator_public_key)=32
    AND r.release_json IS NOT NULL AND r.recovery_public_key=c.recovery_operator_public_key
    AND t.source_release->>'signature' ~ '^[A-Za-z0-9+/]{86}$'
    AND t.operator_consent->>'signature' ~ '^[A-Za-z0-9+/]{86}$'
    AND r.release_json->>'version'='v2'
    AND r.release_json->>'transferId'=t.transfer_id::text
    AND r.release_json->>'sourceHubKeyId'=t.source_hub_key_id
    AND t.source_hub_key_id=encode(sha256(t.source_hub_public_key),'hex')
    AND r.release_json->>'destinationHubKeyId'=t.destination_hub_key_id
    AND r.release_json->>'managedClusterId'=t.cluster_id::text
    AND r.release_json->>'clusterUid'=c.cluster_uid
    AND r.release_json->>'oldRegistrationId'=t.old_registration_id::text
    AND (r.release_json->>'oldIdentityPublicKey') ~ '^[A-Za-z0-9+/]{43}$'
    AND CASE WHEN (r.release_json->>'oldIdentityPublicKey') ~ '^[A-Za-z0-9+/]{43}$'
             THEN r.release_json->>'oldIdentityKeyId'=encode(sha256(decode(rpad(r.release_json->>'oldIdentityPublicKey',44,'='),'base64')),'hex')
             ELSE false END
    AND r.release_json->>'newRegistrationId'=t.new_registration_id::text
    AND r.release_json->>'newIdentityKeyId'=t.new_identity_key_id
    AND (r.release_json->>'newIdentityPublicKey') ~ '^[A-Za-z0-9+/]{43}$'
    AND CASE WHEN (r.release_json->>'newIdentityPublicKey') ~ '^[A-Za-z0-9+/]{43}$'
             THEN decode(rpad(r.release_json->>'newIdentityPublicKey',44,'='),'base64')=t.new_identity_public_key
             ELSE false END
    AND t.new_identity_key_id=encode(sha256(t.new_identity_public_key),'hex')
    AND r.release_json->>'recoveryOperatorKeyId'=encode(sha256(c.recovery_operator_public_key),'hex')
    AND r.release_json->>'sourceRetirementId'=t.source_retirement_id::text
    AND r.release_json->>'fencingGeneration'=t.operator_consent->'consent'->>'fencingGeneration'
    AND r.release_json->>'operationDigest'=t.operator_consent->'consent'->>'operationDigest'
    AND t.operator_consent->'consent'->>'version'='v2'
    AND t.operator_consent->'consent'->>'transferId'=t.transfer_id::text
    AND t.operator_consent->'consent'->>'releaseDigest' ~ '^[a-f0-9]{64}$'
    AND t.operator_consent->'consent'->>'managedClusterId'=t.cluster_id::text
    AND t.operator_consent->'consent'->>'clusterUid'=c.cluster_uid
    AND t.operator_consent->'consent'->>'observedHolderId'=t.old_registration_id::text
    AND coalesce(t.operator_consent->'consent'->>'leaseResourceVersion','')<>''
    AND coalesce(t.operator_consent->'consent'->>'observedAt','')<>''
    AND t.operator_consent->'consent'->>'activeOperationCount'='0'
    AND t.operator_consent->'consent'->>'activeReservationCount'='0'
  ), impacted AS (
    SELECT c.id AS cluster_id,
           count(DISTINCT t.transfer_id) AS transfer_count,
           count(DISTINCT v.transfer_id) AS verified_count,
           count(DISTINCT k.generation) AS history_count,
           (array_agg(DISTINCT v.transfer_id ORDER BY v.transfer_id)
             FILTER (WHERE v.transfer_id IS NOT NULL))[1] AS verified_transfer_id,
           (bool_or(k.state='Active' AND k.public_key=c.recovery_operator_public_key)
             AND count(DISTINCT k.generation) FILTER (WHERE k.state='Active')=1
             AND count(DISTINCT k.generation)>0
             AND min(k.generation)=1
             AND max(k.generation)=count(DISTINCT k.generation)) AS history_complete
    FROM clusters c
    JOIN hub_registration_transfers t ON t.cluster_id=c.id AND t.organization_id=c.organization_id
      AND t.direction='Destination' AND t.state IN ('Imported','Applied')
    LEFT JOIN verified_transfers v ON v.transfer_id=t.transfer_id
    LEFT JOIN cluster_recovery_operator_keys k ON k.cluster_id=c.id
    WHERE c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL
      AND c.recovery_operator_public_key IS NOT NULL
    GROUP BY c.id
  )
INSERT INTO hub_transfer_recovery_key_reconciliation(cluster_id,transfer_id,outcome,reason_code)
SELECT cluster_id,
       CASE WHEN history_count=0 AND transfer_count=1 AND verified_count=1 THEN verified_transfer_id ELSE NULL END,
       CASE WHEN history_count=0 AND transfer_count=1 AND verified_count=1 THEN 'Repaired' ELSE 'Blocked' END,
       CASE WHEN history_count>0 THEN 'existing_key_history'
            WHEN transfer_count<>1 THEN 'ambiguous_transfer_provenance'
            WHEN verified_count<>1 THEN 'transfer_provenance_unverified'
            ELSE 'verified_import_repaired' END
FROM impacted
WHERE NOT coalesce(history_complete,false)
ON CONFLICT (cluster_id) DO NOTHING;

-- The insert guard from migration 033 accepts only a first generation pinned
-- to the live cluster key. It protects this backfill with the same invariants
-- as normal first registration. Existing or revoked history is never touched.
INSERT INTO cluster_recovery_operator_keys (
  cluster_id,organization_id,generation,key_id,public_key,state,registered_by,registered_at
)
SELECT c.id,c.organization_id,1,
       encode(sha256(c.recovery_operator_public_key),'hex'),
       c.recovery_operator_public_key,'Active','migration:043',t.created_at
FROM hub_transfer_recovery_key_reconciliation q
JOIN clusters c ON c.id=q.cluster_id
JOIN hub_registration_transfers t ON t.transfer_id=q.transfer_id AND t.cluster_id=c.id
WHERE q.outcome='Repaired' AND q.reason_code='verified_import_repaired'
  AND NOT EXISTS (SELECT 1 FROM cluster_recovery_operator_keys k WHERE k.cluster_id=c.id);

DO $$
BEGIN
  IF EXISTS (
    SELECT q.cluster_id
    FROM hub_transfer_recovery_key_reconciliation q
    JOIN clusters c ON c.id=q.cluster_id
    LEFT JOIN cluster_recovery_operator_keys k ON k.cluster_id=c.id
    WHERE q.outcome='Repaired'
    GROUP BY q.cluster_id,c.recovery_operator_public_key
    HAVING count(k.generation)=0
       OR min(k.generation)<>1
       OR max(k.generation)<>count(DISTINCT k.generation)
       OR count(*) FILTER (WHERE k.state='Active')<>1
       OR count(*) FILTER (WHERE k.state='Active' AND k.public_key=c.recovery_operator_public_key)<>1
  ) THEN
    RAISE EXCEPTION 'migration 043 recovery-key reconciliation postcondition failed';
  END IF;
END
$$;
