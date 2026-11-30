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
  - `/readyz` fails closed (`503`) if PostgreSQL is unreachable or any configured recovery floor is violated. Recovery floors are currently optional static minimums. They do not advance atomically with CAS and cannot prevent restoration to a database state at or above a stale floor. They are not a complete rollback-protection authority and do not qualify production recovery safety.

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
  - Helm chart: `deployments/helm/kordex-trust-state/` (digest-pinned image, strict NetworkPolicy, PDB, read-only rootfs).
  - Kustomize component: `deployments/kustomize/components/trust-state/`.
  - Local Podman/Docker Compose: `deployments/local/compose.trust-services.yaml`.

### Release and offline-delivery boundary

The CI and manual release workflows build and retain the trust-state service as a
supporting image with its own component evidence artifact. The service is
deliberately excluded from the fixed six-component M3 image lock. This keeps
the existing qualification lock contract unchanged; it does **not** mean the
service is available in the M3 offline bundle. Before an air-gapped deployment
can use this service, its digest, SBOM, provenance, approval, and delivery must
be added through a separately reviewed offline-delivery contract. No production
or qualification deployment should infer approval from the CI supporting-image
artifact.

## Backup, PITR, Restore, and Honest Rollback-Detection Boundary

- PostgreSQL backups must use continuous WAL archiving / Point-In-Time Recovery (PITR) rather than stale periodic dumps alone.
- **Honest limitation:** PostgreSQL by itself cannot detect that an operator restored an older snapshot (`pg_dump` or stale volume snapshot) if the entire database was rolled back to an earlier consistent state.
- **Current static-floor behavior is not production rollback protection.** `--recovery-floor-file` is optional today and supplies a static minimum that is not atomically advanced with a PostgreSQL transition. It can detect a restore below a previously recorded minimum, but it cannot detect every stale restore, especially a restore to a generation at or above an old floor. An empty or absent file does not establish an authenticated recovery authority. The current `/readyz` response must therefore not be interpreted as proof that database rollback is prevented.
- Production qualification remains blocked on a separate authenticated, durable recovery authority with monotonic per-namespace state, operation binding, and an explicit crash-consistent prepare/commit/reconciliation protocol. The authority must survive restoration of the trust-state PostgreSQL database, serialize concurrent writers, and fail closed during outages or indeterminate outcomes. A deployment-specific signed static file is not a substitute. Until that protocol and an independently retained authority are implemented and tested, this reference service is not production-qualified for rollback-safe trust-state transitions.
