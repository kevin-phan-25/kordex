# Kordex M3 Portable Durable Replay Registry (`kordex-replay-registry`)

## Purpose and Vendor-Neutral Design

`kordex-replay-registry` is the portable, vendor-neutral implementation of the Kordex M3 durable replay registry protocol v1 (`kordex-m3-replay-registry-v1`). It is wire-compatible with both `scripts/verify-m3-evidence-provenance.py` (`reserve_run_context`, `validate_run_reservation`, `claim_durable_replay_registry`) and `scripts/m3_replay_registry_conformance.py`.

It operates across bare metal, Proxmox, VMware, on-premises VMs, private Kubernetes, AWS, Azure, GCP, and fully air-gapped networks using only:

- Go HTTPS/TLS 1.2+ server (`control-plane/cmd/kordex-replay-registry`, `control-plane/internal/replayregistry`)
- PostgreSQL 15+ / 17 transactional storage (`control-plane/migrations/replayregistry/001_init.sql`)
- Standard Ed25519 cryptography (SPKI DER SHA-256 fingerprints)
- X.509 mTLS and/or Bearer token authentication
- Pure-stdlib reproducible Python adapter wheel (`integrations/m3-replay-registry-adapter/`, distribution `kordex-m3-replay-registry-adapter`)

No cloud IAM, cloud KMS, cloud object storage, or internet access is required.

## Status Boundary

Local Go `-race` tests, PostgreSQL 17 integration tests, and local conformance harness runs verify implementation correctness only. They do **not** constitute customer production conformance approval or real-host M3 qualification (`0/22` real-host rows until actual real-host runs are independently accepted).

## Wire Protocol (`kordex-m3-replay-registry-v1`)

All endpoints enforce HTTPS (TLS 1.2+ AEAD), zero HTTP redirects, strict duplicate-key-free JSON parsing, canonical JSON responses, and Ed25519 detached signatures (`signature`: 128 lowercase hex chars over `canonical_json(receipt_without_signature)`).

- Production dispatch: `POST /` or `POST /v1/replay-registry` (bound strictly to `--namespace`, default `production`).
- Isolated conformance dispatch: `POST /v1/conformance/kordex-conformance-<id>` (disabled by default; enabled only with `--enable-conformance-namespaces`).
- Actions:
  - `reserve-run`: atomically allocates a contiguous monotonic sequence for `(namespace, runId, runNonce)`. Concurrent identical requests produce exactly one `status="newly-reserved"` winner and idempotent `status="already-reserved"` siblings sharing the same sequence and registration timestamp. Any `runId`/`runNonce` pairing or matrix/trust binding conflict leaves state unchanged and returns `status="conflict"`.
  - `accept-run`: atomically consumes a reserved run, enforcing uniqueness across `(namespace, runId)`, `(namespace, runNonce)`, `(namespace, manifestSha256)`, `(namespace, reviewSha256)`, `(namespace, reservationSha256)`, and durable `operation_id`. Concurrent identical acceptances produce exactly one `claim="newly-accepted"` winner and `claim="already-accepted"` siblings. Changed challenges or changed digests against an already-accepted run return `claim="already-accepted"` without mutating stored state; replaying an accepted `manifestSha256` or `reviewSha256` under a different run returns `claim="conflict"`.
  - `lookup-run`: returns a signed durable state record (`not-found` | `reserved` | `accepted` | `conflict`) with `reservationId`, `reservationSha256`, `operationId`, and `sequence` for restart and lost-acknowledgment recovery.
- Operational endpoints: `GET /healthz`, `GET /readyz`, `GET /metrics` (exposed on `--probe-listen` in Kubernetes so `:8443` can enforce `tls.RequireAndVerifyClientCert`).

## Expiration and Indefinite Retention Policy

- Each reservation carries `createdAt` and `expiresAt` (bounded to `<= 30 days`).
- Once `now > expiresAt`, new `accept-run` attempts against that reservation fail closed with `claim="conflict"`.
- **Indefinite append-only retention:** expired reservations, accepted runs, manifest/review digests, and `replay_registry_audit_log` entries are **never** deleted or purged. No reset/delete endpoint exists.

## Multi-Replica Consistency and Backup/Restore Rollback Boundary

- Embedded SQL migrations execute atomically inside one transaction serialized by `pg_advisory_xact_lock('kordex:replayregistry:migrations:v1')`.
- Per-namespace mutations serialize via length-prefixed `pg_advisory_xact_lock` plus database `PRIMARY KEY`/`UNIQUE` constraints so multiple replicas converge identically.
- `pgxpool` validates idle connections via `BeforeAcquire` pings so PostgreSQL restarts or primary failovers recover transparently, while genuine storage outages fail closed with HTTP `503`.
- **Honest rollback limitation & external floor mitigation:** PostgreSQL alone cannot detect restoration of a stale snapshot that predates previously accepted runs. Supply `--recovery-floor-file` (and `--require-recovery-floor` in production/qualification) populated from an out-of-band witness/checkpoint outside the PostgreSQL backup domain. Every startup, `/readyz`, and transaction fails closed (`exit 1` / HTTP `503`) if `sequence`, `runs`, or `acceptances` fall below the external floor.
