"""Disconnected air-gap bundle and real --network=none runtime validation tests (M3-AIRGAP-RUNTIME-AGY-001)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "inventory"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_m3_airgap_runtime as airgap  # noqa: E402


def _write_artifact(bundle_dir: Path, rel: str, content: bytes) -> dict[str, str]:
    target = bundle_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return {"path": rel, "sha256": hashlib.sha256(content).hexdigest()}


class TestM3AirgapBundleValidation(unittest.TestCase):
    def _build_complete_bundle(self, bundle_dir: Path) -> Path:
        reg = "oci-mirror.enclave.local:5000"
        six_lines = []
        oci_archives = []
        for idx, comp in enumerate(airgap.REQUIRED_SIX_IMAGES, start=1):
            dig = f"{idx:064x}"
            six_lines.append(f"{comp}\t{reg}/kordex/{comp}@sha256:{dig}")
            oci_archives.append(_write_artifact(bundle_dir, f"oci/{comp}.oci.tar", f"oci-archive-{comp}".encode()))
        (bundle_dir / "six-images.lock").write_text("\n".join(six_lines) + "\n", encoding="utf-8")

        sup_lines = [
            f"trust-state\t{reg}/kordex/trust-state@sha256:{'a' * 64}",
            f"replay-registry\t{reg}/kordex/replay-registry@sha256:{'b' * 64}",
        ]
        (bundle_dir / "supporting-images.lock").write_text("\n".join(sup_lines) + "\n", encoding="utf-8")
        oci_archives.append(_write_artifact(bundle_dir, "oci/trust-state.oci.tar", b"oci-trust-state"))
        oci_archives.append(_write_artifact(bundle_dir, "oci/replay-registry.oci.tar", b"oci-replay-registry"))

        # Build REAL reproducible Python adapter wheels offline into bundle!
        wheels_dir = bundle_dir / "wheels"
        wheel_entries = []
        for pkg in ("m3-trust-state-adapter", "m3-replay-registry-adapter"):
            builder = REPO_ROOT / "integrations" / pkg / "build_reproducible_wheel.py"
            info = json.loads(
                subprocess.run(
                    [sys.executable, "-B", str(builder), "build", "--out-dir", str(wheels_dir)],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
            )
            rel = Path(info["wheelPath"]).relative_to(bundle_dir).as_posix()
            wheel_entries.append({"path": rel, "sha256": info["wheelSha256"]})

        k3s_artifacts = [
            _write_artifact(bundle_dir, "k3s/k3s", b"k3s-v1.36.6+k3s1-binary-stub"),
            _write_artifact(bundle_dir, "k3s/k3s-airgap-images-amd64.tar", b"k3s-airgap-tar-stub"),
        ]
        os_mirror = [_write_artifact(bundle_dir, "mirrors/repomd.xml", b"<repomd/>")]
        trust_roots = [_write_artifact(bundle_dir, "trust/qualification-root.pub.pem", b"-----BEGIN PUBLIC KEY-----\n")]

        manifest = {
            "schemaVersion": 1,
            "sixImageLockFile": "six-images.lock",
            "supportingImageLockFile": "supporting-images.lock",
            "ociArchives": oci_archives,
            "k3sArtifacts": k3s_artifacts,
            "osMirrorMetadata": os_mirror,
            "adapterWheels": wheel_entries,
            "trustRoots": trust_roots,
        }
        (bundle_dir / "airgap-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return bundle_dir

    def test_complete_airgap_bundle_validates_and_fails_closed_on_tampering_or_public_refs(self) -> None:
        inv_path = FIXTURES_DIR / "proxmox-airgapped-rhel98.json"
        with tempfile.TemporaryDirectory(prefix="kordex-airgap-bundle-") as td:
            bundle = self._build_complete_bundle(Path(td) / "bundle")
            report = airgap.validate_airgap_bundle(bundle, inv_path)
            self.assertEqual(report["status"], "VERIFIED_OFFLINE")
            self.assertEqual(len(report["sixImageLockComponents"]), 6)
            self.assertEqual(report["supportingImageComponents"], ["replay-registry", "trust-state"])
            self.assertIs(report["publicInternetRequired"], False)

            # Reject public registry reference in six-image lock.
            orig_lock = (bundle / "six-images.lock").read_text(encoding="utf-8")
            (bundle / "six-images.lock").write_text(
                orig_lock.replace("oci-mirror.enclave.local:5000", "ghcr.io", 1),
                encoding="utf-8",
            )
            with self.assertRaises(airgap.AirgapValidationError):
                airgap.validate_airgap_bundle(bundle, inv_path)
            (bundle / "six-images.lock").write_text(orig_lock, encoding="utf-8")

            # Reject altering the 6-image lock to include a 7th image.
            (bundle / "six-images.lock").write_text(
                orig_lock + f"extra\toci-mirror.enclave.local:5000/kordex/extra@sha256:{'c' * 64}\n",
                encoding="utf-8",
            )
            with self.assertRaises(airgap.AirgapValidationError):
                airgap.validate_airgap_bundle(bundle, inv_path)
            (bundle / "six-images.lock").write_text(orig_lock, encoding="utf-8")

            # Reject tampered offline OCI archive checksum.
            (bundle / "oci" / "postgres.oci.tar").write_bytes(b"tampered")
            with self.assertRaises(airgap.AirgapValidationError):
                airgap.validate_airgap_bundle(bundle, inv_path)


class TestM3NetworkDeniedRuntimeExecution(unittest.TestCase):
    def test_real_network_none_container_blocks_public_egress_while_serving_replay_registry_over_postgres(self) -> None:
        if shutil.which("podman") is None or shutil.which("go") is None:
            self.skipTest("podman and go are required for --network=none runtime verification")
        # Confirm local cached postgres:17-alpine image exists (never pull from internet).
        chk = subprocess.run(
            ["podman", "image", "exists", "docker.io/library/postgres:17-alpine"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if chk.returncode != 0:
            self.skipTest("docker.io/library/postgres:17-alpine not cached locally")

        with tempfile.TemporaryDirectory(prefix="kordex-netnone-") as td:
            work = Path(td)
            os.chmod(work, 0o755)
            # Build static Linux binary of kordex-replay-registry offline.
            binary = work / "kordex-replay-registry"
            build_env = dict(os.environ, CGO_ENABLED="0", GOWORK="off")
            subprocess.run(
                [
                    "go", "build", "-C", str(REPO_ROOT / "control-plane"),
                    "-trimpath", "-o", str(binary), "./cmd/kordex-replay-registry",
                ],
                env=build_env,
                check=True,
            )
            os.chmod(binary, 0o755)

            # Generate ephemeral Ed25519 signing key & self-signed localhost TLS cert.
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(work / "reg.key")], check=True, stderr=subprocess.DEVNULL)
            os.chmod(work / "reg.key", 0o600)
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", str(work / "tls.key"), "-out", str(work / "tls.crt"),
                    "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                ],
                check=True,
                stderr=subprocess.DEVNULL,
            )
            os.chmod(work / "tls.key", 0o600)
            os.chmod(work / "tls.crt", 0o644)
            (work / "token").write_text("kordex-airgap-netnone-token-0123456789\n", encoding="utf-8")
            os.chmod(work / "token", 0o600)
            (work / "db.url").write_text("postgres://kordex:airgappass@127.0.0.1:5432/kordex_airgap?sslmode=disable\n", encoding="utf-8")
            os.chmod(work / "db.url", 0o600)

            # Script executed INSIDE podman --network=none (zero external interfaces, zero DNS, zero internet!):
            inner_script = work / "verify_disconnected.sh"
            inner_script.write_text(
                """#!/bin/sh
set -eu
# 1. Prove external internet / DNS is genuinely blocked in --network=none!
if wget -T 2 -q -O /dev/null https://1.1.1.1 2>/dev/null; then
  echo "ERROR: public IP unexpectedly reachable inside --network=none" >&2
  exit 1
fi
echo "NETWORK_DENIED_VERIFIED=true"

# 2. Initialize and start local PostgreSQL 17 strictly on 127.0.0.1 inside --network=none.
mkdir -p /tmp/pgdata /run/postgresql
chown -R postgres:postgres /tmp/pgdata /run/postgresql
su -s /bin/sh postgres -c 'initdb -D /tmp/pgdata --auth=trust --username=kordex >/dev/null'
su -s /bin/sh postgres -c 'pg_ctl -D /tmp/pgdata -l /tmp/pg.log -o "-h 127.0.0.1 -p 5432" start >/dev/null'
su -s /bin/sh postgres -c 'createdb -h 127.0.0.1 -U kordex kordex_airgap'
psql -h 127.0.0.1 -U kordex -d kordex_airgap -c "ALTER USER kordex WITH PASSWORD 'airgappass';" >/dev/null

# 3. Copy mounted secrets to container-owned 0600 files so strict mode checks pass.
mkdir -p /tmp/kordex
cp /mnt/work/reg.key /mnt/work/tls.key /mnt/work/tls.crt /mnt/work/token /mnt/work/db.url /tmp/kordex/
chmod 0600 /tmp/kordex/reg.key /tmp/kordex/tls.key /tmp/kordex/token /tmp/kordex/db.url
chmod 0644 /tmp/kordex/tls.crt

# 4. Launch real kordex-replay-registry over HTTPS inside --network=none!
/mnt/work/kordex-replay-registry \
  --listen 127.0.0.1:8443 \
  --probe-listen 127.0.0.1:8081 \
  --database-url-file /tmp/kordex/db.url \
  --registry-identity airgap-replay-v1 \
  --signing-key-file /tmp/kordex/reg.key \
  --tls-cert-file /tmp/kordex/tls.crt \
  --tls-key-file /tmp/kordex/tls.key \
  --auth-token-file /tmp/kordex/token >/tmp/replay.log 2>&1 &
SRV_PID=$!
trap 'kill $SRV_PID 2>/dev/null || true; su -s /bin/sh postgres -c "pg_ctl -D /tmp/pgdata stop >/dev/null 2>&1" || true' EXIT

for i in $(seq 1 30); do
  if wget -q -O /tmp/ready.json http://127.0.0.1:8081/readyz 2>/dev/null; then
    break
  fi
  sleep 0.2
done
grep -q '"status":"ready"' /tmp/ready.json
echo "AIRGAP_REPLAY_READY=true"
""",
                encoding="utf-8",
            )
            os.chmod(inner_script, 0o755)

            proc = subprocess.run(
                [
                    "podman", "run", "--rm",
                    "--network=none",
                    "-v", f"{work}:/mnt/work:ro,Z",
                    "--entrypoint", "/bin/sh",
                    "docker.io/library/postgres:17-alpine",
                    "/mnt/work/verify_disconnected.sh",
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"--network=none runtime verification failed:\nstdout={proc.stdout}\nstderr={proc.stderr}",
            )
            self.assertIn("NETWORK_DENIED_VERIFIED=true", proc.stdout)
            self.assertIn("AIRGAP_REPLAY_READY=true", proc.stdout)


if __name__ == "__main__":
    unittest.main()
