# Kordex M3 Disconnected & Air-Gapped Runtime Validation

## Scope & Honest Boundaries (Remediating Event 307)

This validation track covers two distinct layers and intentionally keeps them separated so neither is overstated:

1. **Cryptographic Offline Artifact & OCI Archive Verification (`scripts/verify_m3_airgap_runtime.py`):**
   - Never trusts self-declared checksum manifests or OCI archive filenames.
   - Verifies detached Ed25519 signatures rooted in customer trust on:
     - The frozen six-image M3 release lock (`release-lock-signer`).
     - The separate supporting-image lock containing **both** required supporting components (`trust-state` and `replay-registry`, `release-lock-signer`).
     - The release verification evidence manifest (`release-lock-verifier`) binding lock digests, expected platforms, OS mirror metadata, K3s artifacts, adapter wheels, and trust roots.
   - Inspects actual OCI 1.0.0 tar archives (`oci-layout`, `index.json`, image indexes / platform manifests, config blobs, and layer blobs), recomputing SHA-256 digests and sizes directly from archive bytes.
   - Requires all 8 image digests (6 core + 2 supporting) to be globally distinct and present with all required platforms. Legitimate multi-image OCI archives are supported by verifying every descriptor independently; repeating one archive to cover unrelated components fails closed.
   - Outputs `status: "ARTIFACTS_CRYPTOGRAPHICALLY_VERIFIED_OFFLINE"` with `offlineRuntimeExecuted: false` and `platformAirGapQualified: false`.

2. **Real Disconnected Runtime Verification (`tests/infrastructure/test_m3_airgap_runtime.py`):**
   - Builds a real `kordex-replay-registry` OCI image offline (`--network=none --pull=never`), exports it to an OCI archive (`skopeo copy ... oci-archive:...`), verifies the archive via `inspect_oci_archive`, deletes the local image, and re-imports it offline via `podman load`.
   - Builds and installs both reproducible Python adapter wheels (`kordex-m3-trust-state-adapter` and `kordex-m3-replay-registry-adapter`) offline into isolated `site-packages`.
   - Starts the offline-imported `kordex-replay-registry` OCI container and `postgres:17-alpine` inside a shared `--network=none` loopback-only namespace alongside a test-only loopback `kordex-recovery-witness-v1` peer.
   - Proves public IP (`1.1.1.1:443`) and public DNS (`example.com`) fail closed, then exercises authenticated mTLS + Bearer `reserve-run`, `accept-run`, idempotent retry, changed-manifest rejection (`conflict`), unauthenticated rejection, real container + PostgreSQL restart, and post-restart `lookup-run` + `resolve-operation`.

### Exact Components Exercised vs. Not Yet Qualified
- **Exercised offline in `--network=none`:** `kordex-replay-registry` (offline OCI archive build/export/inspect/load/run), `postgres:17-alpine`, loopback test-only `kordex-recovery-witness-v1` peer, and offline reproducible wheel builds/installs (`kordex-m3-trust-state-adapter`, `kordex-m3-replay-registry-adapter`).
- **NOT qualified by this test:** Full K3s installation, OS package mirror installation on real Debian 13.8 / RHEL 9.8+ hosts, production HSM-backed signing, production non-rollbackable witness custody, or the 22 real-host M3 qualification scenarios.

## Controlled Supporting-Image Release Matrix
- `scripts/assemble_m3_release_evidence.py`, `scripts/prepare-release-image-build-args.sh`, `scripts/verify_container_base_lock.py`, and `.github/workflows/ci.yaml` include **both** `trust-state` and `replay-registry` in the controlled supporting-image build/Trivy/SBOM/provenance/Cosign attestation matrix while preserving the frozen six-image M3 qualification lock (`control-plane`, `agent`, `operator`, `dashboard`, `ansible-ee`, `postgres`).
