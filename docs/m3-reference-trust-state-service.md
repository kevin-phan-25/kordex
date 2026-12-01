# Kordex M3 Reference Monotonic Trust-State Service (`kordex-trust-state`)

## Purpose and Vendor-Neutral Design

`kordex-trust-state` is the portable, vendor-neutral reference implementation of the Kordex M3 monotonic trust-state protocol v2 (`kordex-m3-trust-state-v2`). It runs identically across AWS, GCP, Azure, Proxmox, VMware, bare metal, private Kubernetes clusters, and fully air-gapped environments using only:

- Go standard library HTTPS/TLS 1.2+ server (`control-plane/cmd/kordex-trust-state`, `control-plane/internal/truststate`)
- PostgreSQL 15+ / 17 transactional storage (`control-plane/migrations/truststate/001_init.sql`)
- Standard Ed25519 cryptography (SPKI DER SHA-256 fingerprints matching `openssl pkey -pubin -outform DER | sha256sum`)
- Standard X.509 mTLS and/or Bearer token authentication
- Pure-stdlib installable Python client adapter wheel (`integrations/m3-trust-state-adapter/`, distribution `kordex-m3-trust-state-adapter`)

No cloud provider SDK, cloud IAM, cloud object store, or public internet access is required.

## Status Boundary

Implementing, locally testing, and integration-testing this service against PostgreSQL 17 establishes **implementation and local/integration test verification only**. It does **not** establish production trust acceptance, independent review signoff, or real-host M3 qualification (`0/22` real-host rows until actual real-host runs are independently accepted).

## HTTP API (`kordex-m3-trust-state-v2`)

All API endpoints require HTTPS (TLS 1.2+ with AEAD cipher suites) and configured authentication (mTLS client certificate verification with optional subject allowlist and/or Bearer token from a protected secret file).

- `POST /v2/trust-state/read`:
  - Acquires a shared PostgreSQL advisory transaction lock (`pg_advisory_xact_lock_shared`) for `(customerId, namespace)`.
  - Reads the durable committed head (`sequence=0`, zero digests if uninitialized).
  - Enforces any configured external recovery floor before signing.
  - Inserts a durable audit log record in `trust_state_audit_log` inside the same transaction.
  - Returns a canonical JSON 19-field `kordex-m3-trust-state-v2` receipt signed by the backend Ed25519 attestor key.
- `POST /v2/trust-state/cas`:
  - Rejects duplicate JSON keys, oversized payloads (> 1 MiB), unconfigured namespaces, mismatched digests/identities, and invalid Ed25519 root signatures **before touching durable storage** (`403 Forbidden`).
  - Isolates `kordex-conformance-*` namespaces strictly to `--conformance-root-pub-file`; production namespaces strictly require `--production-root-pub-file`. The production root, conformance root, and attestor keys must all be cryptographically distinct.
  - Acquires an exclusive transaction advisory lock (`pg_advisory_xact_lock`) for `(customerId, namespace)`.
  - Atomically commits `newSequence = expectedSequence + 1` into `trust_state_heads`, immutable history table `trust_state_generations`, the stable operation-outcome table, and `trust_state_audit_log` in one PostgreSQL transaction; otherwise leaves durable state unchanged and returns a signed `status="conflict"` receipt reporting the current durable head.
  - An operation identity is terminal after its first committed or rejected result. Replaying the same operation/payload returns a signed conflict for the current head; reusing the identity with another payload returns `409`. It never re-evaluates a previously rejected operation against a newer head.
  - Deliberately provides **no reset, rollback, or delete API**.
- `POST /v1/trust-state/operation-result` (protocol
  `kordex-m3-trust-state-operation-v1`):
  - Looks up immutable CAS outcomes stored atomically with each first committed
    or rejected operation.
  - Requires a fresh request challenge and returns a separately signed
    historical result, including both the original CAS challenge and the new
    resolution challenge. A later generation does not erase the earlier result.
  - Resolution request challenges are single-use per customer and namespace;
    replay returns `409`. Unknown operations return `404` and payload conflicts
    return `409`; callers fail closed for both.
- `GET /healthz`, `GET /readyz`, `GET /metrics`:
  - Exposed on `--probe-listen` (recommended in Kubernetes so the main `:8443` listener uses `tls.RequireAndVerifyClientCert` at the TLS handshake layer) or on the main HTTPS listener when `--probe-listen` is omitted.
  - `/readyz` fails closed (`503`) if either PostgreSQL cluster or the independently designated witness is unreachable, an authorized namespace cannot be reconciled with either durable history, or a configured additional recovery floor is violated. Both the PostgreSQL authority and a root-pinned witness client are mandatory for serving; the optional static floor is defense in depth only.

## Installable Python Adapter (`kordex-m3-trust-state-adapter`)

The Python adapter in `integrations/m3-trust-state-adapter/` exposes both Kordex entry points:

- `kordex.m3.trust_state:customer` -> `kordex_m3_trust_state_adapter.entrypoint:create_production_transport`
  - Refuses `kordex-conformance-*` namespaces.
  - Deliberately exposes **no** `lose_next_ack` hook.
- `kordex.m3.trust_state.conformance:customer` -> `kordex_m3_trust_state_adapter.entrypoint:create_conformance_adapter`
  - Strictly restricted to `kordex-conformance-*` namespaces.
  - Exposes isolated one-shot `lose_next_ack()` that commits against the real HTTPS backend before dropping the acknowledgement so `CustomerTrustStateClient` resolves the signed historical operation result.
  - Signs only isolated `kordex-conformance-*` documents using `conformanceRootPrivateKeyFile`.

### Reproducible Offline Wheel Build and Installation

```bash
python3 -B integrations/m3-trust-state-adapter/build_reproducible_wheel.py build \
  --out-dir /tmp/kordex-wheels

# As root into protected Python site-packages (0755 dirs, 0644 files, no __pycache__):
sudo python3 -B integrations/m3-trust-state-adapter/build_reproducible_wheel.py install \
  --wheel /tmp/kordex-wheels/kordex_m3_trust_state_adapter-1.1.0-py3-none-any.whl \
  --target /usr/local/lib/python3.12/dist-packages
```

Pin the reported `adapterTreeSha256` inside the root-signed conformance bootstrap and production trust configuration.

### Protected Runtime Configuration (`/etc/kordex/m3/trust-state-adapter-runtime.json`)

The adapter reads **zero** environment variables and accepts **no** CLI endpoint overrides. Root-signed trust settings supply `backendIdentity`, `namespace`, and `endpointReference`; only TLS trust and client credentials are loaded from the root-owned file `/etc/kordex/m3/trust-state-adapter-runtime.json`:

```json
{
  "schemaVersion": 1,
  "customerId": "kordex-internal-qualification",
  "caCertFile": "/etc/kordex/m3/trust-state-ca.crt",
  "clientCertFile": "/etc/kordex/m3/trust-state-client.crt",
  "clientKeyFile": "/etc/kordex/m3/trust-state-client.key",
  "bearerTokenFile": "/etc/kordex/m3/trust-state-bearer.token",
  "timeoutSeconds": 15,
  "allowedBackendIdentity": "kiqt-trust-state-ref-v1",
  "allowedEndpointReference": "https://trust-state.kiqt.internal:8443"
}
```

For isolated conformance runs only, add `"conformanceRootPrivateKeyFile"` pointing to a `0600` root-owned Ed25519 private key distinct from the production root, attestor, and reviewer keys.

### Trust Boundary (In-Process TCB)

Per `scripts/run_m3_trust_state_conformance.py` and `scripts/m3_trust_state.py`, the installed Python adapter executes in-process inside the verifier/runner TCB with the runner's effective privileges. It is not a sandboxed plugin; integrity relies on root-owned installation paths, root-signed `adapterTreeSha256` verification before and after import, and independent code review.

## Key Rotation and Deployment

- **Attestor key rotation:** Issue a new Ed25519 attestor keypair, publish the new `trust-state-attestor` key and fingerprint in the next root-signed trust generation, perform a coordinated switchover, and retain the previous audit log rows (each row records the `attestation_fingerprint` that signed its receipt).
- **TLS / mTLS rotation:** Mount certificates from Kubernetes Secrets or host PKI paths and roll pods/restarts cleanly; Kubernetes projected Secrets (`0440` + relative `..data` symlinks within the mount root) are supported with `--allow-projected-secret-key`.
- **Portable deployments:**
  - Container image: `control-plane/Dockerfile.trust-state` (digest-pinned builder & distroless non-root `65532:65532` runtime).
  - Helm chart: `deployments/helm/kordex-trust-state/` (digest-pinned image, strict NetworkPolicies, PDB, separate trust-state and signer Deployments, read-only rootfs).
  - Kustomize component: `deployments/kustomize/components/trust-state/`.
  - Local Podman/Docker Compose: `deployments/local/compose.trust-services.yaml`, with separate signer-only and operational files mounts.

### Recovery signing boundary

The reference image now contains two separately invoked processes. The
operational `kordex-trust-state` process receives only the root-authorized
recovery public key and calls the typed `kordex-recovery-signer` HTTPS API over
mTLS. The signer accepts only recovery-event, witness-read, and
witness-advance requests; it checks the root-bound authority, namespace,
operation, sequence, freshness, and witness checkpoint bindings before signing.
Its audit append must succeed and flush before a signature is returned. The
Helm chart mounts the recovery authority private-key Secret only into a
single-replica signer Deployment, restricts signer ingress to the trust-state
Pods, gives the signer no egress, and requires a separately provided durable
audit PVC. Compose likewise uses separate directories; the operational files
directory must never contain the authority private key.

This is process and Kubernetes workload separation, not a hardware security
boundary or sandbox. A compromised signer process, its node, cluster
administrator, or host root can access the key; a compromised trust-state
process with its authorized mTLS client identity can request signatures for
the explicitly allowed namespaces and typed protocol objects. The signer
audit file/PVC is not itself a non-rollbackable witness or immutable archive.
Production key custody, client identity issuance, independent audit retention,
rotation/revocation operations, deployment controls, and separate security
review remain unconfigured and unverified. Signer unavailability or audit
failure causes the operation to fail closed.

### Release and offline-delivery boundary

The CI and manual release workflows build and retain the trust-state service as a
supporting image with its own component evidence artifact. The service remains
excluded from the fixed six-component M3 image lock. The offline bundle tooling
can separately verify and transport this supporting image, write a separate
signed support inventory, and configure dedicated Helm/Kustomize deployment
inputs without changing the six-image lock. A local test of that path is not a
release: actual registry digest, signed SBOM/provenance, approved source and
builder identities, and the separate supporting-image lock signature must be
verified for the intended release before deployment.

## Backup, PITR, Restore, and Honest Rollback-Detection Boundary

- PostgreSQL backups must use continuous WAL archiving / Point-In-Time Recovery (PITR) rather than stale periodic dumps alone.
- **Independent authority protocol implemented; production qualification remains open.** Serving now requires a root-signed recovery-authority binding (protocol v2) that pins the authority identity, PostgreSQL `system_identifier`, signing-key fingerprint, trust version, customer/backend, and validity period. `--print-postgres-system-identifier --database-url-file <protected-url-file>` prints the connected cluster identifier for the authorized binding ceremony; the root signer must bind the value for the independently operated recovery cluster. A different/replaced cluster fails startup. CAS holds the namespace advisory lock, commits its operation and signed pending checkpoint atomically in the operational PostgreSQL transaction, then appends the checkpoint to the separate authority. Reads, operation resolution, readiness, and subsequent writes reconcile pending events and compare the local signed history/head with the authority. Authority outage, a missing or mismatched local tail, stale operational state, and indeterminate reconciliation fail closed. A lost append acknowledgment is reconciled by operation identity and exact signed event content; callers do not infer success from the current head alone.
- **Independent witness contract implemented; witness service not supplied.** Serving also requires a separate root-signed witness binding, pinned witness receipt key, private CA, and mTLS client identity. The `kordex-recovery-witness-v1` client sends authority-signed, namespace-bound checkpoint/read requests with fresh 256-bit request challenges. It validates signed responses, freshness, namespace/authority identity, and exact sequence/digest/operation bindings. Recovery authority commits its signed event to PostgreSQL before advancing the witness. A lost witness acknowledgment is reconciled by replaying only the already authenticated contiguous authority event chain. A witness ahead of PostgreSQL, a fork, unavailable witness, invalid receipt, or incomplete history fails closed. The witness's `advance` operation must atomically enforce monotonic sequence and previous-digest CAS, make exact retries idempotent, retain historical operation identities, and never return an empty namespace after previously accepting its genesis.
- **Threat model and limits:** assuming the witness service has independently administered identity, storage, backup/restore and retention, accidental restoration of either database or coordinated restoration of both operational and authority database snapshots is detected when the witness head is ahead. A third ordinary PostgreSQL database alone is not non-rollbackable; its administrators could restore it too. Compromised operational or authority database administrators cannot forge witness receipts, but can cause denial of service. The operational trust-state process no longer loads the recovery authority private key; a separate restricted signer process does. Compromise of that signer process/key can still forge checkpoint events accepted by the witness. A compromised witness administrator, signing authority, or coordinated compromise of all trust domains defeats this protection. The separate process and deployment manifests are implementation only: no production signer, hardware monotonic counter, independently administered witness service, or qualified key custody is deployed. The Go integration fixture persists signed witness history in a third PostgreSQL cluster and tests service-object restart and stale authority restore detection, but the cluster/key are test-only and the fixture does not establish non-rollback protection.
- **Crash and reconciliation protocol:** (1) an operation and its signed pending event commit atomically in the operational database; (2) the authority database appends the exact event; (3) the witness atomically appends and signs its head; (4) only then may the API return success. Crash before step 1 leaves no operation. Crash after step 1 is reconciled from the signed pending event. Crash after step 2 but before step 3 is reconciled by advancing the witness over verified authority history. Crash after step 3 but before acknowledgment is resolved by a challenged witness read that finds the exact event. If the witness is ahead of the authority database, or either required service is unavailable, the operation is not declared successful and the service stays unready. Recovery from witness-ahead state requires separately authorized investigation; there is no automatic rollback or state reset.
- **Recovery boundaries:** the root-signed authority binding pins authority identity, PostgreSQL `system_identifier`, signing-key fingerprint, trust version, customer/backend, and validity. A different/replaced authority cluster is rejected. The witness independently pins the authority identity and signing-key fingerprint and its own identity/key/endpoint. The system detects stale PostgreSQL history only while the designated witness's non-rollback guarantee holds. No protection is claimed if the witness itself is restored, compromised, or unavailable.
- The authority schema and signed history are tested against separate real PostgreSQL clusters, including authority append failure after the operational commit, service restart reconciliation, malformed/replaced authority identity rejection, stale operational-head detection, and witness acknowledgment loss followed by reconciliation. The required Go integration environment uses `KORDEX_TEST_DATABASE_URL`, `KORDEX_RECOVERY_TEST_DATABASE_URL`, and `KORDEX_WITNESS_TEST_DATABASE_URL`, each pointing to a distinct PostgreSQL cluster. Its test-only third-cluster witness verifies authenticated authority checkpoint signatures, serializes monotonic updates, and retains signed history across fixture reconstruction. These tests establish implementation behavior only. Root-authorized bindings, a genuinely independently administered append-only witness, production key custody, separately administered backup/restore controls, deployment evidence, independent security review, and real customer conformance remain required. The service is not production-qualified and no M3 row is accepted by these tests.
