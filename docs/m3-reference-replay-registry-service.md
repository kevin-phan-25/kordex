# Portable M3 Reference Durable Replay Registry Service (`kordex-replay-registry`)

## Overview

`kordex-replay-registry` is a vendor-neutral Go HTTPS + PostgreSQL 17 service implementing the Kordex M3 durable replay-registry v1 contract (`kordex-m3-replay-registry-v1`), paired with the pure-stdlib reproducible wheel adapter `kordex-m3-replay-registry-adapter`.

It runs identically across AWS, GCP, Azure, Proxmox, VMware, bare metal, private Kubernetes clusters, and fully air-gapped environments with zero cloud SDK or cloud metadata dependencies.

## Security Controls (Remediating Event 304)

### 1. Mandatory Client Authentication & Per-Subject Authorization
- **No TLS-only bypass:** `--allow-tls-only-private-network` has been completely removed. NetworkPolicy and private IPs are defense-in-depth only, never authentication substitutes.
- **Strong caller authentication:** Every request requires verified mTLS client certificates (`--client-ca-file`) and/or a constant-time Bearer token (`--auth-token-file`, `>=16` chars). When both are configured, **both** are enforced. Authentication allowlists and private network controls do not grant action authorization.
- **Mandatory namespace and operation authorization:** Every serving deployment must provide `--authorization-policy-file` with at least one explicit subject grant to exact allowed namespaces (`production` and/or isolated `kordex-conformance-*`) and actions (`reserve-run`, `accept-run`, `lookup-run`, `resolve-operation`). Startup fails if the file or grants are missing; cross-namespace, unlisted-subject, or disallowed-action requests fail closed with HTTP `403`.

### 2. Immutable Acceptance & Contract Correction
- Once a reserved run transitions to `accepted`, its originally committed evidence bindings (`runNonce`, `manifestSha256`, `reviewSha256`, `trustConfigurationSha256`, `canonicalMatrixSha256`, `reservationSha256`, `acceptance_sequence`, `committed_at`) are immutable.
- Duplicate `accept-run` calls with **identical** authenticated evidence bindings return `claim: "already-accepted"` bound to the original `sequence` and `committedAt`.
- Duplicate `accept-run` calls with a **changed `manifestSha256`, `reviewSha256`, `reservationSha256`, `trustConfigurationSha256`, `canonicalMatrixSha256`, or `runNonce`** are strictly rejected with `claim: "conflict"`. No signed receipt ever attests `"already-accepted"` over different evidence.
- `scripts/m3_replay_registry_conformance.py` has been corrected accordingly (coordinated with Codex) to assert that changed manifest, review, and reservation digests are rejected rather than falsely accepted.
- Historical outcomes can be resolved cleanly via `action: "resolve-operation"` returning the exact immutable originally accepted evidence bindings.

### 3. Mandatory Production Rollback Protection & Coordinated Witness Contract
- **Mandatory production namespace floor:** `--recovery-floor-file` is always required and **must cover the configured `--namespace`**. An unrelated namespace floor does not satisfy production startup or `/readyz`.
- **Coordinated `kordex-recovery-witness-v1` external witness:** Uses the exact same root-signed `kordex-recovery-witness-binding-v1` and `kordex-recovery-witness-v1` mTLS + Ed25519 wire contract coordinated with `kordex-trust-state` (no competing witness protocol).
- **Distinct signing keys and trust roles:** `--signing-key-file` (replay receipt signing, role `replay-registry`) and `--checkpoint-authority-key-file` (monotonic checkpoint & witness request signing) MUST be distinct from each other, from the production root key, and from the witness public key.
- **Crash-consistent reconciliation & fail-closed outage:** Every reservation and acceptance appends a signed monotonic `ReplayCheckpointEvent` in the same PostgreSQL transaction and withholds the HTTP `200` receipt until the independent witness durably advances. Witness outages, forks, invalid signatures, or stale database restorations fail closed (`503`).

### Honest Threat-Model Boundaries
- Local/CI tests use a **test-only** witness (separate PostgreSQL cluster or in-process mTLS harness). A test PostgreSQL witness exercises the exact wire protocol and rollback detection mechanics, but **does not provide genuine production non-rollbackability**. Production deployment requires an independently administered append-only witness outside the PostgreSQL backup/restore domain.
- Passing local Go/Python E2E and conformance suites does **not** constitute M3 qualification acceptance.
