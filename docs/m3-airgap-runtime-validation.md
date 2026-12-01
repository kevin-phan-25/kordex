# Kordex M3 Air-Gapped Runtime Validation

## Disconnected Architecture Guarantees

Kordex M3 supports full offline and air-gapped operation without public DNS, public OCI registries, GitHub, cloud IAM, cloud KMS, or public package repositories:

1. **Six-image M3 qualification lock preserved:** `control-plane`, `agent`, `operator`, `dashboard`, `ansible-ee`, and `postgres` remain locked by immutable `@sha256` digests in the primary lock file.
2. **Supporting services transported separately:** `trust-state` and `replay-registry` images use a dedicated supporting-image digest lock (matching Codex's `prepare_offline_supporting_image.py` / `push-offline-bundle.sh` split) without altering the six-image lock.
3. **Offline adapter distribution:** Both `kordex-m3-trust-state-adapter` and `kordex-m3-replay-registry-adapter` build and install bit-for-bit reproducible `.whl` packages using only the Python standard library (zero `pip` or PyPI access required).
4. **Disconnected network-denied verification:** `tests/infrastructure/test_m3_airgap_runtime.py` executes both the bundle validator (`scripts/verify_m3_airgap_runtime.py`) and a real `podman run --network=none` container running real PostgreSQL 17 and the compiled `kordex-replay-registry` binary over loopback TLS, proving both that public DNS/internet fails as expected and that Kordex trust/replay operations succeed 100% disconnected.

## Usage

```bash
python3 scripts/verify_m3_airgap_runtime.py \
  --bundle-dir /opt/kordex/airgap-bundle-v1 \
  --inventory tests/fixtures/inventory/proxmox-airgapped-rhel98.json
```
