"""Full-platform disconnected runtime verification test.

Exercises locally built Kordex platform components inside a Podman internal-only
network. This permits required site-local service communication while denying
external egress, using cached local container images, local
kubebuilder-envtest etcd + kube-apiserver binaries, and local dashboard node_modules:

  1. Public IP, public DNS, and external registry denial on an internal-only network
  2. Local OCI registry (registry:2): push/verify locally
     built OCI archives via OCI Distribution v2 and verify manifest SHA-256 digests
  3. PostgreSQL 17 with isolated control-plane, trust-state, and replay-registry DBs
  4. Disconnected Kubernetes API (etcd + kube-apiserver + Kordex CRDs + 3 nodes),
     with fail-closed TLS admission reachable through an internal-only endpoint
  5. Control-plane (kordex): migrations, 401 denial, authenticated org/site/fleet/
     cluster/enrollment-token creation, and signed ValidateOnly maintenance issuance
  6. Operator (kordex-operator): hub Ed25519 trust bundle (kordex-trust-export),
     leader election, MaintenancePolicy reconciliation, fail-closed rejection of
     forged/unsigned NodeMaintenance, and signed ValidateOnly reconciliation -> Succeeded
  7. Agent (kordex-agent): disconnected Kubernetes registration, node & policy
     catalog sync, hub-connection lease renewal, signed NodeMaintenance bridging,
     and terminal outcome reporting back to control-plane
  8. Trust-state service (kordex-trust-state): mTLS + Bearer, unauthenticated denial,
     authenticated read (seq 0), root-signed CAS (seq 0 -> 1), and read verification
  9. Replay registry (kordex-replay-registry) + loopback kordex-recovery-witness-v1
     test witness: mTLS + Bearer, reserve-run, accept-run, idempotent retry,
     changed-digest conflict rejection, process restart, lookup-run, resolve-operation
 10. Dashboard (Next.js standalone built offline from local node_modules, served
     in node:22-bookworm-slim): GET /login 200 + CSP/XFO
     headers and fail-closed unauthenticated /api/session
 11. Ansible EE (cached local image) + local package staging verifier
     (scripts/install-offline-package-artifacts.py) inside --network=none:
     ansible-playbook --syntax-check on upgrade-debian.yml and upgrade-rhel.yml,
     plus test-only offline package archive staging and tamper rejection
 12. Recovery signer hook: exercised automatically when control-plane/cmd/kordex-recovery-signer
     is present on the branch (e.g., codex/m3-integration); otherwise honestly reported
     as pending branch integration.

HONEST BOUNDARY: This local disconnected runtime suite uses workspace-built binaries,
test-only ephemeral PKI, a loopback test witness, and test-only package fixtures. It
NEVER fabricates signed M3 release locks, release bundles, or customer trust roots,
and does NOT qualify M3 or full production air-gap deployment (M3 remains 0/22).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import m3_customer_trust as customer_trust  # noqa: E402
import verify_m3_airgap_runtime as airgap  # noqa: E402


def _gen_ed25519(directory: Path, prefix: str) -> tuple[Path, Path, bytes, str]:
    priv = directory / f"{prefix}.key.pem"
    pub = directory / f"{prefix}.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, stderr=subprocess.DEVNULL)
    pub_bytes = pub.read_bytes()
    return priv, pub, pub_bytes, customer_trust.fingerprint(pub_bytes)


def _sign(priv: Path, payload: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="kordex-disc-sign-") as td:
        p = Path(td) / "payload"
        s = Path(td) / "sig"
        p.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(priv), "-in", str(p), "-out", str(s)],
            check=True, stderr=subprocess.DEVNULL,
        )
        return s.read_bytes()


def _find_envtest_bin_dir() -> Path | None:
    candidates = [
        Path.home() / ".local/share/kubebuilder-envtest/k8s",
        Path("/usr/local/kubebuilder/bin"),
    ]
    for base in candidates:
        if not base.is_dir():
            continue
        if (base / "kube-apiserver").is_file() and (base / "etcd").is_file():
            return base
        for child in sorted(base.iterdir(), reverse=True):
            if child.is_dir() and (child / "kube-apiserver").is_file() and (child / "etcd").is_file():
                return child
    return None


def _build_test_offline_package_fixture(work: Path) -> tuple[Path, Path, Path]:
    """Create a test-only schema-v2 MaintenancePolicy + valid/tampered offline .deb archives.

    Explicitly test-only: never represents a genuine signed OS release artifact.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location("kordex_ee_upgrade", REPO_ROOT / "integrations/ansible-ee/upgrade.py")
    assert spec is not None and spec.loader is not None
    ee_upgrade = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ee_upgrade)

    pkg_bytes = b"test-only-offline-deb-payload-not-a-signed-release-artifact\n"
    pkg_sha = hashlib.sha256(pkg_bytes).hexdigest()
    policy_doc = {
        "apiVersion": "operations.kordex.local/v1alpha1",
        "kind": "MaintenancePolicy",
        "metadata": {"name": "airgap-offline-pkg-test", "namespace": "kordex-system"},
        "spec": {
            "nodeSelector": {"matchLabels": {"kordex.local/maintenance-pool": "airgap"}},
            "allowedActions": ["UpgradePackages"],
            "upgrade": {
                "schemaVersion": 2,
                "id": "airgap-offline-pkg-test",
                "actionMarkerVersion": 1,
                "osFamily": "debian",
                "osId": "debian",
                "osMajor": "13",
                "osMinor": "",
                "osPointRelease": "13.8",
                "executionBackend": "ansible-ee",
                "playbookCatalogId": "kordex.os-upgrade.debian.v2",
                "executionEnvironment": "registry.local:5000/kordex/ansible-ee@sha256:" + "1" * 64,
                "channel": "stable",
                "reboot": "Never",
                "executionTimeout": 900_000_000_000,
                "rebootTimeout": 60_000_000_000,
                "verificationTimeout": 60_000_000_000,
                "maxAttempts": 1,
                "preHooks": [],
                "postHooks": [],
                "artifactMode": "OfflineArtifacts",
                "playbookDigest": "2" * 64,
                "collectionsDigest": "3" * 64,
                "packages": [
                    {
                        "name": "openssl",
                        "version": "3.5.0-1+deb13u1",
                        "architecture": "amd64",
                        "artifactSHA256": pkg_sha,
                    }
                ],
            },
        },
    }
    plan_digest = ee_upgrade.upgrade_policy_digest(policy_doc["spec"]["upgrade"])
    policy_path = work / "offline-pkg-policy.json"
    policy_path.write_text(json.dumps(policy_doc, indent=2) + "\n", encoding="utf-8")

    manifest_doc = {
        "schemaVersion": 1,
        "policyName": policy_doc["metadata"]["name"],
        "policyId": policy_doc["spec"]["upgrade"]["id"],
        "planDigest": plan_digest,
        "osFamily": "debian",
        "artifacts": [
            {
                "name": "openssl",
                "version": "3.5.0-1+deb13u1",
                "sha256": pkg_sha,
                "file": f"artifacts/{pkg_sha}.deb",
            }
        ],
    }
    manifest_bytes = (json.dumps(manifest_doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

    def write_tar(path: Path, payload: bytes) -> None:
        with tarfile.open(path, "w") as tf:
            for name, content in (("manifest.json", manifest_bytes), (f"artifacts/{pkg_sha}.deb", payload)):
                ti = tarfile.TarInfo(name=name)
                ti.size = len(content)
                ti.mode = 0o644
                ti.mtime = 0
                tf.addfile(ti, io.BytesIO(content))

    valid_tar = work / "offline-pkg-valid.tar"
    tampered_tar = work / "offline-pkg-tampered.tar"
    write_tar(valid_tar, pkg_bytes)
    write_tar(tampered_tar, b"tampered-deb-bytes" + pkg_bytes[18:])
    return policy_path, valid_tar, tampered_tar


class TestM3DisconnectedPlatformRuntime(unittest.TestCase):
    def test_full_platform_stack_on_isolated_internal_network(self) -> None:
        for tool in ("podman", "go", "openssl", "node", "npm"):
            if shutil.which(tool) is None:
                self.skipTest(f"{tool} is required for full-platform disconnected runtime verification")
        envtest_dir = _find_envtest_bin_dir()
        if envtest_dir is None:
            self.skipTest("local kubebuilder-envtest kube-apiserver/etcd binaries are required")
        if not (REPO_ROOT / "dashboard/node_modules").is_dir():
            self.skipTest("local dashboard/node_modules is required for offline dashboard build")

        required_images = (
            "docker.io/library/postgres:17",
            "docker.io/library/registry:2",
            "docker.io/library/node:22-bookworm-slim",
            "gcr.io/distroless/static-debian12:nonroot",
        )
        for img in required_images:
            if subprocess.run(["podman", "image", "exists", img], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
                self.skipTest(f"required locally cached container image missing: {img}")

        has_ee_image = (
            subprocess.run(
                ["podman", "image", "exists", "localhost/kordex-ansible-ee:m3-takeover-review"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode == 0
        )
        has_recovery_signer = (REPO_ROOT / "control-plane/cmd/kordex-recovery-signer").is_dir()

        nonce = secrets.token_hex(4)
        anchor_name = f"kordex-plat-anchor-{nonce}"
        admission_proxy_name = f"kordex-plat-admission-proxy-{nonce}"
        reg_name = f"kordex-plat-reg-{nonce}"
        dash_name = f"kordex-plat-dash-{nonce}"
        network_name = f"kordex-plat-net-{nonce}"
        oci_tags: list[str] = []
        evidence_dir = None
        evidence_path = os.environ.get("KORDEX_M3_OFFLINE_EVIDENCE_DIR")
        if evidence_path:
            evidence_dir = Path(evidence_path)
            evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=False)

        def save_evidence(name: str, contents: bytes) -> None:
            if evidence_dir is None:
                return
            path = evidence_dir / name
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                output.write(contents)

        def cleanup() -> None:
            for cname in (dash_name, reg_name, admission_proxy_name, anchor_name):
                subprocess.run(["podman", "rm", "-f", "-t", "0", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["podman", "network", "rm", network_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for tag in oci_tags:
                subprocess.run(["podman", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        self.addCleanup(cleanup)

        with tempfile.TemporaryDirectory(prefix="kordex-full-airgap-") as td:
            work = Path(td)
            os.chmod(work, 0o755)
            bins = work / "bins"
            bins.mkdir(mode=0o755)
            oci_dir = work / "oci"
            oci_dir.mkdir(mode=0o755)

            # 1. Build all core Go platform binaries offline (CGO_ENABLED=0, GOWORK=off).
            build_env = dict(os.environ, CGO_ENABLED="0", GOWORK="off")
            go_targets = [
                ("control-plane", "./cmd/kordex", "kordex"),
                ("control-plane", "./cmd/kordex-trust-state", "kordex-trust-state"),
                ("control-plane", "./cmd/kordex-replay-registry", "kordex-replay-registry"),
                ("agent", "./cmd/kordex-agent", "kordex-agent"),
                ("operator", "./cmd/kordex-operator", "kordex-operator"),
                ("api", "./cmd/kordex-trust-export", "kordex-trust-export"),
            ]
            if has_recovery_signer:
                go_targets.append(("control-plane", "./cmd/kordex-recovery-signer", "kordex-recovery-signer"))
            for mod_dir, pkg, out_name in go_targets:
                out_path = bins / out_name
                subprocess.run(
                    ["go", "build", "-C", str(REPO_ROOT / mod_dir), "-trimpath", "-o", str(out_path), pkg],
                    env=build_env, check=True,
                )
                os.chmod(out_path, 0o755)

            # 2. Build real OCI archives offline for core services and inspect with inspect_oci_archive.
            oci_components = ["kordex", "kordex-agent", "kordex-operator", "kordex-trust-state", "kordex-replay-registry"]
            for comp in oci_components:
                ctx_dir = work / f"oci-ctx-{comp}"
                ctx_dir.mkdir()
                shutil.copy2(bins / comp, ctx_dir / comp)
                (ctx_dir / "Containerfile").write_text(
                    "FROM gcr.io/distroless/static-debian12:nonroot\n"
                    f"COPY {comp} /{comp}\n"
                    "USER 65532:65532\n"
                    f"ENTRYPOINT [\"/{comp}\"]\n",
                    encoding="utf-8",
                )
                tag = f"localhost/kordex-airgap-plat-{comp}:{nonce}"
                oci_tags.append(tag)
                subprocess.run(
                    ["podman", "build", "--network=none", "--pull=never", "-t", tag, "-f", str(ctx_dir / "Containerfile"), str(ctx_dir)],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                )
                tar_path = oci_dir / f"{comp}.oci.tar"
                save_res = subprocess.run(
                    ["podman", "save", "--format", "oci-archive", "-o", str(tar_path), tag],
                    capture_output=True, text=True,
                )
                self.assertEqual(save_res.returncode, 0, msg=f"podman save {comp} failed: {save_res.stderr}")
                inspected = airgap.inspect_oci_archive(tar_path)
                self.assertEqual(len(inspected), 1)
                self.assertIn("linux/amd64", next(iter(inspected.values()))["platforms"])

            # 3. Build the Dashboard from a staged local dependency tree, without registry access.
            dash_build = work / "dash-src"
            shutil.copytree(
                REPO_ROOT / "dashboard",
                dash_build,
                ignore=shutil.ignore_patterns("node_modules", ".next"),
            )
            # Turbopack resolves packages within its detected workspace root and
            # deliberately does not follow a node_modules symlink outside that
            # root. Copy the already-installed dependencies into the staged
            # workspace so the offline build exercises the same package tree
            # without depending on a registry or a workspace escape.
            shutil.copytree(REPO_ROOT / "dashboard/node_modules", dash_build / "node_modules", symlinks=True)
            self.assertTrue((dash_build / "node_modules/next/package.json").is_file())
            dash_env = dict(
                os.environ,
                NEXT_TELEMETRY_DISABLED="1",
                NODE_ENV="production",
                NODE_OPTIONS="--max-old-space-size=1024",
                GOMAXPROCS="2",
            )
            dash_build_res = subprocess.run(
                ["npm", "run", "build"],
                cwd=str(dash_build), env=dash_env, capture_output=True, text=True,
            )
            self.assertEqual(dash_build_res.returncode, 0, msg=f"offline dashboard build failed:\n{dash_build_res.stdout}\n{dash_build_res.stderr}")
            dash_runtime = work / "dash-runtime"
            shutil.copytree(dash_build / ".next/standalone", dash_runtime)
            if (dash_build / ".next/static").is_dir():
                shutil.copytree(dash_build / ".next/static", dash_runtime / ".next/static")
            if (dash_build / "public").is_dir():
                shutil.copytree(dash_build / "public", dash_runtime / "public")
            shutil.rmtree(dash_build)

            # 4. Copy local envtest binaries + CRDs + offline package fixture.
            k8s_bins = work / "k8s-bins"
            k8s_bins.mkdir(mode=0o755)
            for bname in ("etcd", "kube-apiserver", "kubectl"):
                src = envtest_dir / bname
                if src.is_file():
                    shutil.copy2(src, k8s_bins / bname)
                    os.chmod(k8s_bins / bname, 0o755)
            shutil.copytree(REPO_ROOT / "deployments/kustomize/base/crds", work / "crds")
            shutil.copy2(REPO_ROOT / "deployments/kustomize/base/leases.yaml", work / "leases.yaml")
            shutil.copy2(
                REPO_ROOT / "deployments/kustomize/bootstrap/connection-lease.yaml",
                work / "connection-lease-bootstrap.yaml",
            )
            # Render the actual maintenance-enabled agent profile. Applying only
            # the base agent Role omits the opt-in MaintenancePolicy read and
            # NodeMaintenance mutation permissions that this scenario enables.
            # Keeping the test fixture generated from the production component
            # prevents it from drifting from the supported customer package.
            agent_profile = work / "agent-maintenance-profile"
            agent_profile.mkdir(mode=0o755)
            shutil.copy2(
                REPO_ROOT / "deployments/kustomize/components/agent/rbac.yaml",
                agent_profile / "agent-rbac.yaml",
            )
            shutil.copytree(
                REPO_ROOT / "deployments/kustomize/components/agent-maintenance",
                agent_profile / "agent-maintenance",
            )
            (agent_profile / "kustomization.yaml").write_text(
                "apiVersion: kustomize.config.k8s.io/v1beta1\n"
                "kind: Kustomization\n"
                "resources:\n  - agent-rbac.yaml\n"
                "components:\n  - agent-maintenance\n",
                encoding="utf-8",
            )
            rendered_agent_rbac = subprocess.run(
                [str(k8s_bins / "kubectl"), "kustomize", str(agent_profile)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                rendered_agent_rbac.returncode,
                0,
                msg=f"render maintenance-enabled agent RBAC failed:\n{rendered_agent_rbac.stderr}",
            )
            (work / "agent-rbac.yaml").write_text(rendered_agent_rbac.stdout, encoding="utf-8")
            shutil.copy2(REPO_ROOT / "deployments/kustomize/components/operator/rbac.yaml", work / "operator-rbac.yaml")
            pkg_policy, pkg_valid_tar, pkg_tampered_tar = _build_test_offline_package_fixture(work)

            # 5. Generate ephemeral test-only PKI, Ed25519 keys, hub trust bundle, and witness binding.
            cfg = work / "cfg"
            cfg.mkdir(mode=0o755)
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", str(cfg / "ca.key"), "-out", str(cfg / "ca.crt"),
                 "-days", "1", "-subj", "/CN=airgap-plat-ca"], check=True, stderr=subprocess.DEVNULL,
            )
            (cfg / "srv.ext").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
            subprocess.run(
                ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", str(cfg / "server.key"), "-out", str(cfg / "srv.csr"), "-subj", "/CN=localhost"],
                check=True, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "x509", "-req", "-in", str(cfg / "srv.csr"), "-CA", str(cfg / "ca.crt"),
                 "-CAkey", str(cfg / "ca.key"), "-CAcreateserial", "-out", str(cfg / "server.crt"),
                 "-days", "1", "-extfile", str(cfg / "srv.ext")], check=True, stderr=subprocess.DEVNULL,
            )
            (cfg / "cli.ext").write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
            subprocess.run(
                ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", str(cfg / "client.key"), "-out", str(cfg / "cli.csr"), "-subj", "/CN=airgap-client"],
                check=True, stderr=subprocess.DEVNULL,
            )
            # Separate, short-lived CA for the real API-server -> operator
            # admission connection. The serving identity is the Kubernetes
            # Service DNS name and is verified by both operator and API server.
            admission_ca_key = cfg / "admission-ca.key"
            admission_ca = cfg / "admission-ca.crt"
            admission_server_key = cfg / "admission-tls.key"
            admission_server_csr = cfg / "admission-tls.csr"
            admission_server_cert = cfg / "admission-tls.crt"
            admission_service_dns = "kordex-operator-admission.kordex-system.svc"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", str(admission_ca_key), "-out", str(admission_ca), "-days", "1",
                 "-subj", "/CN=kordex-disconnected-admission-test-ca",
                 "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                check=True, stderr=subprocess.DEVNULL,
            )
            admission_ext = cfg / "admission-server.ext"
            admission_ext.write_text(
                f"subjectAltName=DNS:{admission_service_dns}\nextendedKeyUsage=serverAuth\n"
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n",
                encoding="utf-8",
            )
            subprocess.run(
                ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", str(admission_server_key), "-out", str(admission_server_csr),
                 "-subj", f"/CN={admission_service_dns}"],
                check=True, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "x509", "-req", "-in", str(admission_server_csr), "-CA", str(admission_ca),
                 "-CAkey", str(admission_ca_key), "-CAcreateserial", "-out", str(admission_server_cert),
                 "-days", "1", "-extfile", str(admission_ext)],
                check=True, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "verify", "-CAfile", str(admission_ca), "-verify_hostname", admission_service_dns,
                 str(admission_server_cert)], check=True, capture_output=True, text=True,
            )
            admission_manifest = REPO_ROOT / "deployments/kustomize/components/operator/registration-lease-admission.yaml"
            admission_yaml = admission_manifest.read_text(encoding="utf-8")
            self.assertIn("caBundle: \"\"", admission_yaml)
            admission_yaml = admission_yaml.replace(
                'caBundle: ""', f'caBundle: "{base64.b64encode(admission_ca.read_bytes()).decode("ascii")}"', 1,
            )
            subprocess.run(
                ["openssl", "x509", "-req", "-in", str(cfg / "cli.csr"), "-CA", str(cfg / "ca.crt"),
                 "-CAkey", str(cfg / "ca.key"), "-CAcreateserial", "-out", str(cfg / "client.crt"),
                 "-days", "1", "-extfile", str(cfg / "cli.ext")], check=True, stderr=subprocess.DEVNULL,
            )
            # RSA keypair for kube-apiserver service account signing.
            subprocess.run(["openssl", "genrsa", "-out", str(cfg / "sa.key"), "2048"], check=True, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "rsa", "-in", str(cfg / "sa.key"), "-pubout", "-out", str(cfg / "sa.pub")], check=True, stderr=subprocess.DEVNULL)

            # Maintenance & audit Ed25519 keys (raw unpadded base64 32-byte seed) + exported hub trust bundle.
            maint_seed = secrets.token_bytes(32)
            audit_seed = secrets.token_bytes(32)
            maint_key_file = cfg / "maintenance.seed"
            audit_key_file = cfg / "audit.seed"
            maint_key_file.write_text(base64.RawStdEncoding.encodeToString(maint_seed) if hasattr(base64, "RawStdEncoding") else base64.b64encode(maint_seed).decode("ascii").rstrip("=") + "\n", encoding="utf-8")
            audit_key_file.write_text(base64.b64encode(audit_seed).decode("ascii").rstrip("=") + "\n", encoding="utf-8")
            os.chmod(maint_key_file, 0o600)
            os.chmod(audit_key_file, 0o600)
            hub_pub_file = cfg / "hub-public-keys.json"
            subprocess.run(
                [str(bins / "kordex-trust-export"), "-private-file", str(maint_key_file), "-public-file", str(hub_pub_file)],
                check=True,
            )

            # Trust-state + replay-registry + witness Ed25519 keys.
            root_priv, root_pub, _, root_fp = _gen_ed25519(cfg, "root")
            att_priv, att_pub, _, _ = _gen_ed25519(cfg, "att")
            reg_priv, reg_pub, _, _ = _gen_ed25519(cfg, "reg")
            cp_priv, cp_pub, _, cp_fp = _gen_ed25519(cfg, "cp")
            wit_priv, wit_pub, _, wit_fp = _gen_ed25519(cfg, "wit")
            recovery_priv, recovery_pub, _, recovery_fp = _gen_ed25519(cfg, "recovery")
            for src, dst in (
                (root_priv, "root.key"), (root_pub, "root.pub"),
                (att_priv, "att.key"), (att_pub, "att.pub"),
                (reg_priv, "reg.key"), (reg_pub, "reg.pub"),
                (cp_priv, "cp.key"), (cp_pub, "cp.pub"),
                (wit_priv, "wit.key"), (wit_pub, "wit.pub"),
                (recovery_priv, "recovery.key"), (recovery_pub, "recovery.pub"),
            ):
                shutil.copy2(src, cfg / dst)

            now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            binding_doc = {
                "schemaVersion": 1,
                "protocolVersion": "kordex-recovery-witness-binding-v1",
                "witnessId": "airgap-plat-witness",
                "endpoint": "https://127.0.0.1:8449",
                "keyFingerprint": wit_fp,
                "authorityKeyFingerprint": cp_fp,
                "rootFingerprint": root_fp,
                "customerId": "airgap-customer",
                "authorityId": "airgap-replay-v1",
                "issuedAt": (now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "expiresAt": (now + dt.timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            }
            binding_bytes = customer_trust.canonical_json(binding_doc)
            (cfg / "witness-binding.json").write_bytes(binding_bytes)
            (cfg / "witness-binding.sig").write_bytes(_sign(root_priv, binding_bytes))
            (cfg / "floors.json").write_text(json.dumps([{"namespace": "production", "minSequence": 0}]) + "\n", encoding="utf-8")
            (cfg / "token").write_text("kordex-airgap-platform-token-0123456789abcdef\n", encoding="utf-8")
            (cfg / "cp.db.url").write_text("postgres://kordex:airgappass@127.0.0.1:5432/kordex_cp?sslmode=disable\n", encoding="utf-8")
            (cfg / "trust.db.url").write_text("postgres://kordex:airgappass@127.0.0.1:5432/kordex_trust?sslmode=disable\n", encoding="utf-8")
            (cfg / "replay.db.url").write_text("postgres://kordex:airgappass@127.0.0.1:5432/kordex_replay?sslmode=disable\n", encoding="utf-8")
            (cfg / "recovery.db.url").write_text("postgres://kordex:airgappass@127.0.0.1:5433/kordex_recovery?sslmode=disable\n", encoding="utf-8")
            (cfg / "tokens.csv").write_text(
                "airgap-k8s-admin-token-0123456789,admin,1,\"system:masters\"\n"
                "airgap-agent-token-0123456789,system:serviceaccount:kordex-system:kordex-agent,2,"
                "\"system:serviceaccounts,system:serviceaccounts:kordex-system,system:authenticated\"\n"
                "airgap-operator-token-0123456789,system:serviceaccount:kordex-system:kordex-operator,3,"
                "\"system:serviceaccounts,system:serviceaccounts:kordex-system,system:authenticated\"\n",
                encoding="utf-8",
            )
            authorization_policy = {
                "CN=airgap-client": {
                    "namespaces": ["production"],
                    "actions": ["reserve-run", "accept-run", "lookup-run", "resolve-operation"],
                }
            }
            (cfg / "authorization-policy.json").write_text(
                json.dumps(authorization_policy, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8",
            )
            for p in cfg.iterdir():
                os.chmod(p, 0o444)

            # 6. Build pure-Go static platform-driver binary (witness + full disconnected E2E verifier).
            driver_src = work / "driver"
            driver_src.mkdir()
            (driver_src / "main.go").write_text(
                textwrap.dedent(
                    """\
                    package main

                    import (
                        "archive/tar"
                        "bytes"
                        "crypto/ed25519"
                        "crypto/rand"
                        "crypto/sha256"
                        "crypto/tls"
                        "crypto/x509"
                        "encoding/base64"
                        "encoding/hex"
                        "encoding/json"
                        "encoding/pem"
                        "flag"
                        "fmt"
                        "io"
                        "net"
                        "net/http"
                        "os"
                        "path/filepath"
                        "strings"
                        "sync"
                        "time"
                    )

                    func canonJSON(v any) []byte {
                        var buf bytes.Buffer
                        enc := json.NewEncoder(&buf)
                        enc.SetEscapeHTML(false)
                        if err := enc.Encode(v); err != nil {
                            panic(err)
                        }
                        return buf.Bytes()
                    }
                    func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
                    func randHex() string { var b [32]byte; _, _ = rand.Read(b[:]); return hex.EncodeToString(b[:]) }
                    func mustRead(p string) []byte {
                        b, err := os.ReadFile(p)
                        if err != nil {
                            panic(err)
                        }
                        return b
                    }
                    func loadPriv(p string) ed25519.PrivateKey {
                        blk, _ := pem.Decode(mustRead(p))
                        k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
                        if err != nil {
                            panic(err)
                        }
                        return k.(ed25519.PrivateKey)
                    }
                    func loadPub(p string) (ed25519.PublicKey, string) {
                        blk, _ := pem.Decode(mustRead(p))
                        k, err := x509.ParsePKIXPublicKey(blk.Bytes)
                        if err != nil {
                            panic(err)
                        }
                        pub := k.(ed25519.PublicKey)
                        der, _ := x509.MarshalPKIXPublicKey(pub)
                        return pub, sha256Hex(der)
                    }

                    type witHead struct {
                        Seq           int64
                        Digest, Prev  string
                        OpID, OpSHA   string
                    }

                    func runWitness(dir string) {
                        witKey := loadPriv(dir + "/wit.key")
                        authPub, authFP := loadPub(dir + "/cp.pub")
                        recoveryPub, recoveryFP := loadPub(dir + "/recovery.pub")
                        type authorityIdentity struct {
                            publicKey   ed25519.PublicKey
                            authorityID string
                        }
                        authorities := map[string]authorityIdentity{
                            authFP:      {publicKey: authPub, authorityID: "airgap-replay-v1"},
                            recoveryFP:  {publicKey: recoveryPub, authorityID: "airgap-recovery-v1"},
                        }
                        caPool := x509.NewCertPool()
                        caPool.AppendCertsFromPEM(mustRead(dir + "/ca.crt"))
                        srvCert, err := tls.LoadX509KeyPair(dir+"/server.crt", dir+"/server.key")
                        if err != nil {
                            panic(err)
                        }
                        var mu sync.Mutex
                        heads := map[string]witHead{}
                        consumedRequests := map[string]struct{}{}
                        signRec := func(authorityID, authorityFP, cust, ns, reqID string, h witHead) []byte {
                            m := map[string]any{
                                "protocolVersion": "kordex-recovery-witness-v1", "witnessId": "airgap-plat-witness",
                                "authorityId": authorityID, "authorityKeyFingerprint": authorityFP,
                                "customerId": cust, "namespace": ns, "sequence": h.Seq, "digest": h.Digest,
                                "previousDigest": h.Prev, "operationId": h.OpID, "operationSha256": h.OpSHA,
                                "requestId": reqID, "issuedAt": time.Now().UTC().Format(time.RFC3339Nano),
                                "signature": "",
                            }
                            u := canonJSON(m)
                            m["signature"] = base64.RawStdEncoding.EncodeToString(ed25519.Sign(witKey, u))
                            return canonJSON(m)
                        }
                        mux := http.NewServeMux()
                        mux.HandleFunc("/v1/checkpoints/read", func(w http.ResponseWriter, r *http.Request) {
                            raw, _ := io.ReadAll(r.Body)
                            var req map[string]any
                            if json.Unmarshal(raw, &req) != nil {
                                http.Error(w, "invalid request", 400)
                                return
                            }
                            authorityID, _ := req["authorityId"].(string)
                            authorityFP, _ := req["authorityKeyFingerprint"].(string)
                            authority, authorized := authorities[authorityFP]
                            if !authorized || authority.authorityID != authorityID {
                                fmt.Printf("witness read rejected: unrecognized authority id=%q fingerprint=%q\\n", authorityID, authorityFP)
                                http.Error(w, "unknown authority", 403)
                                return
                            }
                            sigText, _ := req["signature"].(string)
                            sig, _ := base64.RawStdEncoding.DecodeString(sigText)
                            req["signature"] = ""
                            issuedAt, timeErr := time.Parse(time.RFC3339Nano, fmt.Sprint(req["issuedAt"]))
                            if timeErr != nil || time.Since(issuedAt) > 2*time.Minute || time.Until(issuedAt) > 30*time.Second ||
                                !ed25519.Verify(authority.publicKey, canonJSON(req), sig) {
                                fmt.Printf("witness read rejected: invalid signature or timestamp authority=%q\\n", authorityID)
                                http.Error(w, "bad sig", 403)
                                return
                            }
                            cust, ns, reqID := req["customerId"].(string), req["namespace"].(string), req["requestId"].(string)
                            mu.Lock()
                            requestKey := authorityID + "|" + reqID
                            if _, replayed := consumedRequests[requestKey]; replayed {
                                mu.Unlock()
                                http.Error(w, "replayed request", 409)
                                return
                            }
                            consumedRequests[requestKey] = struct{}{}
                            cur, ok := heads[cust+"|"+authorityID+"|"+ns]
                            mu.Unlock()
                            if !ok {
                                cur = witHead{Seq: -1, Digest: strings.Repeat("0", 64)}
                            }
                            w.Header().Set("Content-Type", "application/json")
                            _, _ = w.Write(signRec(authorityID, authorityFP, cust, ns, reqID, cur))
                        })
                        mux.HandleFunc("/v1/checkpoints/advance", func(w http.ResponseWriter, r *http.Request) {
                            raw, _ := io.ReadAll(r.Body)
                            var env struct {
                                Checkpoint          map[string]any `json:"checkpoint"`
                                Payload             string         `json:"payload"`
                                CheckpointSignature string         `json:"checkpointSignature"`
                                RequestSignature    string         `json:"requestSignature"`
                            }
                            _ = json.Unmarshal(raw, &env)
                            cp := env.Checkpoint
                            authorityID, _ := cp["authorityId"].(string)
                            authorityFP, _ := cp["authorityKeyFingerprint"].(string)
                            authority, authorized := authorities[authorityFP]
                            if !authorized || authority.authorityID != authorityID {
                                fmt.Printf("witness advance rejected: unrecognized authority id=%q fingerprint=%q\\n", authorityID, authorityFP)
                                http.Error(w, "unknown authority", 403)
                                return
                            }
                            requestSig, _ := base64.RawStdEncoding.DecodeString(env.RequestSignature)
                            unsignedEnvelope := map[string]any{
                                "checkpoint": env.Checkpoint,
                                "payload": env.Payload,
                                "checkpointSignature": env.CheckpointSignature,
                                "requestSignature": "",
                            }
                            if !ed25519.Verify(authority.publicKey, canonJSON(unsignedEnvelope), requestSig) {
                                fmt.Printf("witness advance rejected: request signature authority=%q\\n", authorityID)
                                http.Error(w, "bad request signature", 403)
                                return
                            }
                            cpPayload, _ := base64.RawStdEncoding.DecodeString(env.Payload)
                            cpSig, _ := base64.RawStdEncoding.DecodeString(env.CheckpointSignature)
                            if !ed25519.Verify(authority.publicKey, cpPayload, cpSig) || sha256Hex(cpPayload) != cp["digest"] {
                                fmt.Printf("witness advance rejected: checkpoint signature or digest authority=%q\\n", authorityID)
                                http.Error(w, "bad cp sig", 403)
                                return
                            }
                            cust, ns := cp["customerId"].(string), cp["namespace"].(string)
                            seq := int64(cp["sequence"].(float64))
                            dig, prev := cp["digest"].(string), cp["previousDigest"].(string)
                            opID, opSHA, reqID := cp["operationId"].(string), cp["operationSha256"].(string), cp["requestId"].(string)
                            issuedAt, timeErr := time.Parse(time.RFC3339Nano, cp["issuedAt"].(string))
                            if timeErr != nil || time.Since(issuedAt) > 2*time.Minute || time.Until(issuedAt) > 30*time.Second {
                                fmt.Printf("witness advance rejected: stale challenge authority=%q\\n", authorityID)
                                http.Error(w, "stale checkpoint challenge", 403)
                                return
                            }
                            mu.Lock()
                            requestKey := authorityID + "|" + reqID
                            if _, replayed := consumedRequests[requestKey]; replayed {
                                mu.Unlock()
                                http.Error(w, "replayed request", 409)
                                return
                            }
                            consumedRequests[requestKey] = struct{}{}
                            headKey := cust+"|"+authorityID+"|"+ns
                            cur, ok := heads[headKey]
                            if !ok && seq == 0 {
                                cur = witHead{Seq: 0, Digest: dig, Prev: prev, OpID: opID, OpSHA: opSHA}
                                heads[headKey] = cur
                            } else if ok && seq == cur.Seq && dig == cur.Digest && prev == cur.Prev && opID == cur.OpID && opSHA == cur.OpSHA {
                            } else if ok && seq == cur.Seq+1 && prev == cur.Digest {
                                cur = witHead{Seq: seq, Digest: dig, Prev: prev, OpID: opID, OpSHA: opSHA}
                                heads[headKey] = cur
                            } else {
                                mu.Unlock()
                                http.Error(w, "conflict", 409)
                                return
                            }
                            mu.Unlock()
                            w.Header().Set("Content-Type", "application/json")
                            _, _ = w.Write(signRec(authorityID, authorityFP, cust, ns, reqID, cur))
                        })
                        srv := &http.Server{
                            Addr: "127.0.0.1:8449", Handler: mux,
                            TLSConfig: &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: caPool, ClientAuth: tls.RequireAndVerifyClientCert},
                        }
                        panic(srv.ListenAndServeTLS("", ""))
                    }

                    func pushOCIArchive(regBase, repo, tag, tarPath string) string {
                        f, err := os.Open(tarPath)
                        if err != nil {
                            panic(err)
                        }
                        defer f.Close()
                        blobs := map[string][]byte{}
                        var indexBytes []byte
                        tr := tar.NewReader(f)
                        for {
                            h, err := tr.Next()
                            if err == io.EOF {
                                break
                            }
                            if err != nil {
                                panic(err)
                            }
                            if h.Typeflag != tar.TypeReg {
                                continue
                            }
                            data, err := io.ReadAll(tr)
                            if err != nil {
                                panic(err)
                            }
                            name := strings.TrimPrefix(filepath.Clean(h.Name), "./")
                            if name == "index.json" {
                                indexBytes = data
                            } else if strings.HasPrefix(name, "blobs/sha256/") {
                                blobs["sha256:"+strings.TrimPrefix(name, "blobs/sha256/")] = data
                            }
                        }
                        var idx struct {
                            Manifests []struct {
                                MediaType string `json:"mediaType"`
                                Digest    string `json:"digest"`
                            } `json:"manifests"`
                        }
                        if err := json.Unmarshal(indexBytes, &idx); err != nil || len(idx.Manifests) == 0 {
                            panic("invalid oci index.json in " + tarPath)
                        }
                        rootDesc := idx.Manifests[0]
                        cli := &http.Client{Timeout: 15 * time.Second}
                        uploadBlob := func(digest string, data []byte) {
                            if "sha256:"+sha256Hex(data) != digest {
                                panic("blob digest mismatch: " + digest)
                            }
                            resp, err := cli.Post(regBase+"/v2/"+repo+"/blobs/uploads/", "", nil)
                            if err != nil || resp.StatusCode != 202 {
                                panic(fmt.Sprintf("blob upload init failed for %s: %v", repo, err))
                            }
                            loc := resp.Header.Get("Location")
                            resp.Body.Close()
                            if strings.HasPrefix(loc, "/") {
                                loc = regBase + loc
                            }
                            sep := "?"
                            if strings.Contains(loc, "?") {
                                sep = "&"
                            }
                            req, _ := http.NewRequest(http.MethodPut, loc+sep+"digest="+digest, bytes.NewReader(data))
                            req.Header.Set("Content-Type", "application/octet-stream")
                            resp2, err := cli.Do(req)
                            if err != nil || (resp2.StatusCode != 201 && resp2.StatusCode != 202) {
                                panic(fmt.Sprintf("blob PUT failed for %s %s: %v", repo, digest, err))
                            }
                            resp2.Body.Close()
                        }
                        rootBytes := blobs[rootDesc.Digest]
                        if rootBytes == nil {
                            panic("missing root manifest blob " + rootDesc.Digest)
                        }
                        for d, b := range blobs {
                            if d == rootDesc.Digest {
                                continue
                            }
                            uploadBlob(d, b)
                        }
                        // Also push nested manifests if root is an index.
                        var maybeIndex struct {
                            Manifests []struct {
                                MediaType string `json:"mediaType"`
                                Digest    string `json:"digest"`
                            } `json:"manifests"`
                        }
                        _ = json.Unmarshal(rootBytes, &maybeIndex)
                        for _, m := range maybeIndex.Manifests {
                            mb := blobs[m.Digest]
                            req, _ := http.NewRequest(http.MethodPut, regBase+"/v2/"+repo+"/manifests/"+m.Digest, bytes.NewReader(mb))
                            req.Header.Set("Content-Type", m.MediaType)
                            resp, err := cli.Do(req)
                            if err != nil || resp.StatusCode != 201 {
                                panic(fmt.Sprintf("child manifest PUT failed %s: %v", repo, err))
                            }
                            resp.Body.Close()
                        }
                        req, _ := http.NewRequest(http.MethodPut, regBase+"/v2/"+repo+"/manifests/"+tag, bytes.NewReader(rootBytes))
                        req.Header.Set("Content-Type", rootDesc.MediaType)
                        resp, err := cli.Do(req)
                        if err != nil || resp.StatusCode != 201 {
                            body, _ := io.ReadAll(resp.Body)
                            panic(fmt.Sprintf("manifest PUT failed %s: %d %s", repo, resp.StatusCode, string(body)))
                        }
                        gotDigest := resp.Header.Get("Docker-Content-Digest")
                        resp.Body.Close()
                        if gotDigest != rootDesc.Digest {
                            panic(fmt.Sprintf("registry altered manifest digest: want %s got %s", rootDesc.Digest, gotDigest))
                        }
                        // Pull manifest back by digest and verify bytes match.
                        getReq, _ := http.NewRequest(http.MethodGet, regBase+"/v2/"+repo+"/manifests/"+rootDesc.Digest, nil)
                        getReq.Header.Set("Accept", rootDesc.MediaType)
                        getResp, err := cli.Do(getReq)
                        if err != nil || getResp.StatusCode != 200 {
                            panic("manifest GET failed for " + repo)
                        }
                        fetched, _ := io.ReadAll(getResp.Body)
                        getResp.Body.Close()
                        if "sha256:"+sha256Hex(fetched) != rootDesc.Digest {
                            panic("fetched manifest digest mismatch for " + repo)
                        }
                        return rootDesc.Digest
                    }

                    func httpJSON(cli *http.Client, method, url, token string, body any) (int, []byte) {
                        var rdr io.Reader
                        if body != nil {
                            rdr = bytes.NewReader(canonJSON(body))
                        }
                        req, _ := http.NewRequest(method, url, rdr)
                        if body != nil {
                            req.Header.Set("Content-Type", "application/json")
                        }
                        if token != "" {
                            req.Header.Set("Authorization", "Bearer "+token)
                        }
                        resp, err := cli.Do(req)
                        if err != nil {
                            panic(fmt.Sprintf("%s %s failed: %v", method, url, err))
                        }
                        defer resp.Body.Close()
                        out, _ := io.ReadAll(resp.Body)
                        return resp.StatusCode, out
                    }

                    func runVerify(dir, ociDir, mode string) {
                        // A. Verify external IP, DNS, and registry access are denied.
                        if conn, err := net.DialTimeout("tcp", "1.1.1.1:443", 500*time.Millisecond); err == nil {
                            _ = conn.Close()
                            panic("public IP unexpectedly reachable from the internal-only network")
                        }
                        if _, err := net.LookupHost("github.com"); err == nil {
                            panic("public DNS unexpectedly resolved from the internal-only network")
                        }
                        if _, err := net.LookupHost("registry-1.docker.io"); err == nil {
                            panic("external registry DNS unexpectedly resolved from the internal-only network")
                        }
                        fmt.Println("PUBLIC_EGRESS_AND_DNS_DENIED=true")
                        fmt.Println("EXTERNAL_REGISTRY_DNS_DENIED=true")

                        // B. Local OCI registry push + catalog + digest round-trip verification.
                        if mode == "phase1" {
                            regBase := "http://127.0.0.1:5000"
                            for _, comp := range []string{"kordex", "kordex-agent", "kordex-operator", "kordex-trust-state", "kordex-replay-registry"} {
                                pushOCIArchive(regBase, "kordex/"+comp, "airgap-local", filepath.Join(ociDir, comp+".oci.tar"))
                            }
                            plainCli := &http.Client{Timeout: 10 * time.Second}
                            code, catBytes := httpJSON(plainCli, http.MethodGet, regBase+"/v2/_catalog", "", nil)
                            if code != 200 || !strings.Contains(string(catBytes), "kordex/kordex-replay-registry") || !strings.Contains(string(catBytes), "kordex/kordex-operator") {
                                panic(fmt.Sprintf("registry catalog check failed: %d %s", code, string(catBytes)))
                            }
                            fmt.Println("LOCAL_OCI_REGISTRY_VERIFIED=true")

                            // C. Verify Dashboard served through local-only connectivity.
                            dashResp, err := plainCli.Get("http://127.0.0.1:3000/login")
                            if err != nil {
                                panic(err)
                            }
                            dashBody, _ := io.ReadAll(dashResp.Body)
                            dashResp.Body.Close()
                            if dashResp.StatusCode != 200 || dashResp.Header.Get("X-Frame-Options") != "DENY" || dashResp.Header.Get("Content-Security-Policy") == "" || !strings.Contains(string(dashBody), "Kordex") {
                                panic(fmt.Sprintf("dashboard /login check failed: status=%d xfo=%s csp=%s", dashResp.StatusCode, dashResp.Header.Get("X-Frame-Options"), dashResp.Header.Get("Content-Security-Policy")))
                            }
                            sessCode, _ := httpJSON(plainCli, http.MethodGet, "http://127.0.0.1:3000/api/session", "", nil)
                            if sessCode != 401 {
                                panic(fmt.Sprintf("dashboard unauthenticated /api/session expected 401 got %d", sessCode))
                            }
                            fmt.Println("DASHBOARD_OFFLINE_VERIFIED=true")

                            // D. Verify trust-state service (mTLS + Bearer + PostgreSQL 17): deny unauth, read 0, CAS 0->1, read 1.
                            caPool := x509.NewCertPool()
                            caPool.AppendCertsFromPEM(mustRead(dir + "/ca.crt"))
                            cliCert, err := tls.LoadX509KeyPair(dir+"/client.crt", dir+"/client.key")
                            if err != nil {
                                panic(err)
                            }
                            noAuthTLS := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool}}, Timeout: 5 * time.Second}
                            mtlsCli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool, Certificates: []tls.Certificate{cliCert}}}, Timeout: 5 * time.Second}
                            token := strings.TrimSpace(string(mustRead(dir + "/token")))
                            rootKey := loadPriv(dir + "/root.key")
                            _, rootFP := loadPub(dir + "/root.pub")

                            unauthReq, err := http.NewRequest(http.MethodPost, "https://127.0.0.1:8444/v2/trust-state/read", bytes.NewReader(canonJSON(map[string]any{
                                "schemaVersion": 1, "protocolVersion": "kordex-m3-trust-state-v2", "action": "read-state",
                                "customerId": "airgap-customer", "backendIdentity": "airgap-trust-v1", "namespace": "production",
                                "transitionId": "airgap-read-unauth-001", "requestId": randHex(),
                            })))
                            if err != nil {
                                panic(err)
                            }
                            unauthResp, unauthErr := noAuthTLS.Do(unauthReq)
                            if unauthErr == nil {
                                _, _ = io.Copy(io.Discard, io.LimitReader(unauthResp.Body, 4096))
                                unauthResp.Body.Close()
                                if unauthResp.StatusCode == http.StatusOK {
                                    panic("unauthenticated trust-state read unexpectedly succeeded")
                                }
                            } else if !strings.Contains(strings.ToLower(unauthErr.Error()), "certificate") {
                                panic(fmt.Sprintf("unauthenticated trust-state request failed for unexpected reason: %v", unauthErr))
                            }
                            code, r0 := httpJSON(mtlsCli, http.MethodPost, "https://127.0.0.1:8444/v2/trust-state/read", token, map[string]any{
                                "schemaVersion": 1, "protocolVersion": "kordex-m3-trust-state-v2", "action": "read-state",
                                "customerId": "airgap-customer", "backendIdentity": "airgap-trust-v1", "namespace": "production",
                                "transitionId": "airgap-read-initial-001", "requestId": randHex(),
                            })
                            if code != 200 || !strings.Contains(string(r0), `"sequence":0`) {
                                panic(fmt.Sprintf("trust-state read seq 0 failed: %d %s", code, string(r0)))
                            }
                            trustDoc := map[string]any{
                                "schemaVersion": 1, "customerId": "airgap-customer", "sequence": 1,
                                "trustState": map[string]any{"backendIdentity": "airgap-trust-v1", "namespace": "production"},
                                "payload": "airgap-trust-state-generation-one",
                            }
                            docBytes := canonJSON(trustDoc)
                            docSig := ed25519.Sign(rootKey, docBytes)
                            code, casOut := httpJSON(mtlsCli, http.MethodPost, "https://127.0.0.1:8444/v2/trust-state/cas", token, map[string]any{
                                "schemaVersion": 1, "protocolVersion": "kordex-m3-trust-state-v2", "action": "compare-and-swap",
                                "customerId": "airgap-customer", "backendIdentity": "airgap-trust-v1", "namespace": "production",
                                "requestId": randHex(), "transitionId": "airgap-cas-0001", "expectedSequence": 0, "expectedConfigurationSha256": strings.Repeat("0", 64),
                                "newSequence": 1, "newConfigurationSha256": sha256Hex(docBytes), "configuration": trustDoc,
                                "rootFingerprint": rootFP, "rootSignatureSha256": sha256Hex(docSig),
                                "rootSignature": hex.EncodeToString(docSig),
                            })
                            if code != 200 || !strings.Contains(string(casOut), `"status":"committed"`) || !strings.Contains(string(casOut), `"sequence":1`) {
                                panic(fmt.Sprintf("trust-state CAS failed: %d %s", code, string(casOut)))
                            }
                            fmt.Println("TRUST_STATE_CAS_VERIFIED=true")

                            // E. Verify replay-registry (mTLS + Bearer + loopback witness): unauth deny, reserve, accept, retry, changed-digest conflict.
                            regPub, _ := loadPub(dir + "/reg.pub")
                            verifyReplaySig := func(raw []byte) map[string]any {
                                var m map[string]any
                                dec := json.NewDecoder(bytes.NewReader(raw))
                                dec.UseNumber()
                                _ = dec.Decode(&m)
                                sig, err := hex.DecodeString(m["signature"].(string))
                                if err != nil || len(sig) != ed25519.SignatureSize {
                                    panic("invalid replay receipt signature encoding")
                                }
                                u := map[string]any{}
                                for k, v := range m {
                                    if k != "signature" {
                                        u[k] = v
                                    }
                                }
                                if !ed25519.Verify(regPub, canonJSON(u), sig) {
                                    panic("invalid replay receipt signature")
                                }
                                return m
                            }
                            unauthReplayReq, err := http.NewRequest(http.MethodPost, "https://127.0.0.1:8443/v1/replay-registry", bytes.NewReader(canonJSON(map[string]any{
                                "schemaVersion": 1, "action": "lookup-run", "runId": "x",
                            })))
                            if err != nil {
                                panic(err)
                            }
                            unauthReplayResp, unauthReplayErr := noAuthTLS.Do(unauthReplayReq)
                            if unauthReplayErr == nil {
                                _, _ = io.Copy(io.Discard, io.LimitReader(unauthReplayResp.Body, 4096))
                                unauthReplayResp.Body.Close()
                                if unauthReplayResp.StatusCode == http.StatusOK {
                                    panic("unauthenticated replay-registry request succeeded")
                                }
                            } else if !strings.Contains(strings.ToLower(unauthReplayErr.Error()), "certificate") {
                                panic(fmt.Sprintf("unauthenticated replay-registry request failed for unexpected reason: %v", unauthReplayErr))
                            }
                            now := time.Now().UTC().Truncate(time.Second)
                            runID, runNonce := "run-plat-airgap-001", strings.Repeat("e", 64)
                            manifestSHA, reviewSHA := strings.Repeat("a", 64), strings.Repeat("b", 64)
                            trustSHA, matrixSHA := strings.Repeat("c", 64), strings.Repeat("d", 64)
                            code, resRaw := httpJSON(mtlsCli, http.MethodPost, "https://127.0.0.1:8443/v1/replay-registry", token, map[string]any{
                                "schemaVersion": 1, "action": "reserve-run",
                                "runId": runID, "runNonce": runNonce, "trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA,
                                "createdAt": now.Format(time.RFC3339), "expiresAt": now.Add(time.Hour).Format(time.RFC3339),
                            })
                            if code != 200 || verifyReplaySig(resRaw)["status"] != "newly-reserved" {
                                panic(fmt.Sprintf("replay reserve failed: %d %s", code, string(resRaw)))
                            }
                            resSHA := sha256Hex(resRaw)
                            code, accRaw := httpJSON(mtlsCli, http.MethodPost, "https://127.0.0.1:8443/v1/replay-registry", token, map[string]any{
                                "schemaVersion": 1, "action": "accept-run", "challenge": randHex(),
                                "runId": runID, "runNonce": runNonce, "manifestSha256": manifestSHA, "reviewSha256": reviewSHA,
                                "trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA, "reservationSha256": resSHA,
                            })
                            if code != 200 || verifyReplaySig(accRaw)["claim"] != "newly-accepted" {
                                panic(fmt.Sprintf("replay accept failed: %d %s", code, string(accRaw)))
                            }
                            code, retryRaw := httpJSON(mtlsCli, http.MethodPost, "https://127.0.0.1:8443/v1/replay-registry", token, map[string]any{
                                "schemaVersion": 1, "action": "accept-run", "challenge": randHex(),
                                "runId": runID, "runNonce": runNonce, "manifestSha256": manifestSHA, "reviewSha256": reviewSHA,
                                "trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA, "reservationSha256": resSHA,
                            })
                            if code != 200 || verifyReplaySig(retryRaw)["claim"] != "already-accepted" {
                                panic(fmt.Sprintf("replay retry failed: %d %s", code, string(retryRaw)))
                            }
                            code, badRaw := httpJSON(mtlsCli, http.MethodPost, "https://127.0.0.1:8443/v1/replay-registry", token, map[string]any{
                                "schemaVersion": 1, "action": "accept-run", "challenge": randHex(),
                                "runId": runID, "runNonce": runNonce, "manifestSha256": strings.Repeat("9", 64), "reviewSha256": reviewSHA,
                                "trustConfigurationSha256": trustSHA, "canonicalMatrixSha256": matrixSHA, "reservationSha256": resSHA,
                            })
                            if code != 200 || verifyReplaySig(badRaw)["claim"] != "conflict" {
                                panic(fmt.Sprintf("replay changed-manifest conflict check failed: %d %s", code, string(badRaw)))
                            }
                            fmt.Println("REPLAY_REGISTRY_OPS_VERIFIED=true")
                            return
                        }

                        if mode == "bootstrap-cp" {
                            // F. Bootstrap Control-Plane org -> site -> fleet -> cluster -> enrollment token.
                            plainCli := &http.Client{Timeout: 10 * time.Second}
                            token := strings.TrimSpace(string(mustRead(dir + "/token")))
                            if code, _ := httpJSON(plainCli, http.MethodGet, "http://127.0.0.1:8080/v1/organizations", "", nil); code != 401 {
                                panic(fmt.Sprintf("unauthenticated control-plane expected 401 got %d", code))
                            }
                            code, orgRaw := httpJSON(plainCli, http.MethodPost, "http://127.0.0.1:8080/v1/organizations", token, map[string]any{"name": "airgap-org"})
                            if code != 201 {
                                panic(fmt.Sprintf("create org failed: %d %s", code, string(orgRaw)))
                            }
                            var org struct{ ID string `json:"id"` }
                            _ = json.Unmarshal(orgRaw, &org)
                            code, siteRaw := httpJSON(plainCli, http.MethodPost, "http://127.0.0.1:8080/v1/organizations/"+org.ID+"/sites", token, map[string]any{"name": "airgap-site", "region": "airgap-local"})
                            if code != 201 {
                                panic(fmt.Sprintf("create site failed: %d %s", code, string(siteRaw)))
                            }
                            var site struct{ ID string `json:"id"` }
                            _ = json.Unmarshal(siteRaw, &site)
                            code, fleetRaw := httpJSON(plainCli, http.MethodPost, "http://127.0.0.1:8080/v1/organizations/"+org.ID+"/fleets", token, map[string]any{"name": "airgap-fleet"})
                            if code != 201 {
                                panic(fmt.Sprintf("create fleet failed: %d %s", code, string(fleetRaw)))
                            }
                            var fleet struct{ ID string `json:"id"` }
                            _ = json.Unmarshal(fleetRaw, &fleet)
                            code, clRaw := httpJSON(plainCli, http.MethodPost, "http://127.0.0.1:8080/v1/organizations/"+org.ID+"/clusters", token, map[string]any{
                                "name": "airgap-k8s-cluster", "fleetId": fleet.ID, "siteId": site.ID, "provider": "self-managed",
                            })
                            if code != 201 {
                                panic(fmt.Sprintf("create cluster failed: %d %s", code, string(clRaw)))
                            }
                            var cl struct{ ID string `json:"id"` }
                            _ = json.Unmarshal(clRaw, &cl)
                            code, tokRaw := httpJSON(plainCli, http.MethodPost, "http://127.0.0.1:8080/v1/organizations/"+org.ID+"/clusters/"+cl.ID+"/enrollment-tokens", token, nil)
                            if code != 201 {
                                panic(fmt.Sprintf("issue enrollment token failed: %d %s", code, string(tokRaw)))
                            }
                            var enr struct{ Token string `json:"token"` }
                            _ = json.Unmarshal(tokRaw, &enr)
                            _ = os.WriteFile("/tmp/cp-ids.json", canonJSON(map[string]any{"orgId": org.ID, "clusterId": cl.ID}), 0o600)
                            _ = os.WriteFile("/tmp/enrollment.token", []byte(enr.Token+"\\n"), 0o600)
                            fmt.Println("CONTROL_PLANE_BOOTSTRAP_VERIFIED=true")
                            return
                        }

                        if mode == "verify-maintenance" {
                            plainCli := &http.Client{Timeout: 10 * time.Second}
                            token := strings.TrimSpace(string(mustRead(dir + "/token")))
                            var ids struct {
                                OrgID     string `json:"orgId"`
                                ClusterID string `json:"clusterId"`
                            }
                            _ = json.Unmarshal(mustRead("/tmp/cp-ids.json"), &ids)
                            // Wait for kordex-agent to enroll and sync nodes + maintenance-policies.
                            var nodeUID, policyUID string
                            var policyGen int64
                            deadline := time.Now().Add(45 * time.Second)
                            for time.Now().Before(deadline) {
                                code1, nodesRaw := httpJSON(plainCli, http.MethodGet, "http://127.0.0.1:8080/v1/organizations/"+ids.OrgID+"/clusters/"+ids.ClusterID+"/nodes", token, nil)
                                code2, polsRaw := httpJSON(plainCli, http.MethodGet, "http://127.0.0.1:8080/v1/organizations/"+ids.OrgID+"/clusters/"+ids.ClusterID+"/maintenance-policies", token, nil)
                                if code1 == 200 && code2 == 200 {
                                    var nr struct {
                                        Items []struct {
                                            Name string `json:"name"`
                                            UID  string `json:"uid"`
                                        } `json:"items"`
                                    }
                                    var pr struct {
                                        Items []struct {
                                            Policy struct {
                                                Name       string `json:"name"`
                                                UID        string `json:"uid"`
                                                Generation int64  `json:"generation"`
                                            } `json:"policy"`
                                        } `json:"items"`
                                    }
                                    _ = json.Unmarshal(nodesRaw, &nr)
                                    _ = json.Unmarshal(polsRaw, &pr)
                                    for _, n := range nr.Items {
                                        if n.Name == "airgap-worker-1" && n.UID != "" {
                                            nodeUID = n.UID
                                        }
                                    }
                                    for _, p := range pr.Items {
                                        if p.Policy.Name == "airgap-validate-policy" && p.Policy.UID != "" && p.Policy.Generation >= 1 {
                                            policyUID = p.Policy.UID
                                            policyGen = p.Policy.Generation
                                        }
                                    }
                                    if nodeUID != "" && policyUID != "" {
                                        break
                                    }
                                }
                                time.Sleep(1 * time.Second)
                            }
                            if nodeUID == "" || policyUID == "" {
                                panic(fmt.Sprintf("disconnected agent registration/sync timed out (nodeUID=%q policyUID=%q)", nodeUID, policyUID))
                            }
                            fmt.Println("DISCONNECTED_K8S_REGISTRATION_VERIFIED=true")

                            // Issue authenticated ValidateOnly maintenance operation!
                            opID := "11111111-2222-4333-8444-555555555555"
                            if code, _ := httpJSON(plainCli, http.MethodPost, "http://127.0.0.1:8080/v1/organizations/"+ids.OrgID+"/clusters/"+ids.ClusterID+"/operations", "", map[string]any{}); code != 401 {
                                panic(fmt.Sprintf("unauthenticated maintenance op expected 401 got %d", code))
                            }
                            code, opRaw := httpJSON(plainCli, http.MethodPost, "http://127.0.0.1:8080/v1/organizations/"+ids.OrgID+"/clusters/"+ids.ClusterID+"/operations", token, map[string]any{
                                "operationId": opID,
                                "nodeName":    "airgap-worker-1",
                                "nodeUid":     nodeUID,
                                "policy":      map[string]any{"name": "airgap-validate-policy", "uid": policyUID, "generation": policyGen},
                                "action":      "ValidateOnly",
                            })
                            if code != 201 {
                                panic(fmt.Sprintf("create maintenance op failed: %d %s", code, string(opRaw)))
                            }
                            // Wait for agent -> operator (Ed25519 permit verification + safety preflight) -> agent sync -> control-plane Succeeded!
                            opDeadline := time.Now().Add(60 * time.Second)
                            var finalPhase string
                            var finalReason string
                            for time.Now().Before(opDeadline) {
                                c, listRaw := httpJSON(plainCli, http.MethodGet, "http://127.0.0.1:8080/v1/organizations/"+ids.OrgID+"/clusters/"+ids.ClusterID+"/operations", token, nil)
                                if c == 200 {
                                    var lr struct {
                                        Items []struct {
                                            ID     string `json:"id"`
                                            Phase  string `json:"phase"`
                                            Status struct {
                                                Reason string `json:"reason"`
                                            } `json:"status"`
                                        } `json:"items"`
                                    }
                                    _ = json.Unmarshal(listRaw, &lr)
                                    for _, item := range lr.Items {
                                        if item.ID == opID {
                                            finalPhase = item.Phase
                                            finalReason = item.Status.Reason
                                        }
                                    }
                                    if finalPhase == "Succeeded" {
                                        break
                                    }
                                }
                                time.Sleep(1 * time.Second)
                            }
                            if finalPhase != "Succeeded" {
                                panic(fmt.Sprintf("authenticated maintenance workflow did not reach Succeeded; finalPhase=%q finalReason=%q", finalPhase, finalReason))
                            }
                            fmt.Println("AUTHENTICATED_MAINTENANCE_WORKFLOW_VERIFIED=true")
                            return
                        }

                        if mode == "post-restart" {
                            // Verify replay-registry persistence & resolution after restart.
                            caPool := x509.NewCertPool()
                            caPool.AppendCertsFromPEM(mustRead(dir + "/ca.crt"))
                            cliCert, err := tls.LoadX509KeyPair(dir+"/client.crt", dir+"/client.key")
                            if err != nil {
                                panic(err)
                            }
                            mtlsCli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool, Certificates: []tls.Certificate{cliCert}}}, Timeout: 5 * time.Second}
                            token := strings.TrimSpace(string(mustRead(dir + "/token")))
                            code1, lk := httpJSON(mtlsCli, http.MethodPost, "https://127.0.0.1:8443/v1/replay-registry", token, map[string]any{
                                "schemaVersion": 1, "action": "lookup-run", "runId": "run-plat-airgap-001", "runNonce": strings.Repeat("e", 64),
                            })
                            code2, ro := httpJSON(mtlsCli, http.MethodPost, "https://127.0.0.1:8443/v1/replay-registry", token, map[string]any{
                                "schemaVersion": 1, "action": "resolve-operation", "challenge": randHex(), "runId": "run-plat-airgap-001", "runNonce": strings.Repeat("e", 64),
                            })
                            if code1 != 200 || !strings.Contains(string(lk), `"state":"accepted"`) || code2 != 200 || !strings.Contains(string(ro), `"manifestSha256":"`+strings.Repeat("a", 64)+`"`) {
                                panic(fmt.Sprintf("post-restart replay check failed: %d %s / %d %s", code1, string(lk), code2, string(ro)))
                            }
                            fmt.Println("POST_RESTART_PERSISTENCE_VERIFIED=true")
                        }
                    }

                    func probeStatus(client *http.Client, endpoint, token string) int {
                        req, err := http.NewRequest(http.MethodGet, endpoint, nil)
                        if err != nil {
                            return 0
                        }
                        if token != "" {
                            req.Header.Set("Authorization", "Bearer "+token)
                        }
                        resp, err := client.Do(req)
                        if err != nil {
                            return 0
                        }
                        defer resp.Body.Close()
                        _, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
                        return resp.StatusCode
                    }

                    func waitForHTTP(endpoints []string) (bool, []int) {
                        client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
                        statuses := make([]int, len(endpoints))
                        for attempt := 0; attempt < 90; attempt++ {
                            ready := true
                            for i, endpoint := range endpoints {
                                statuses[i] = probeStatus(client, endpoint, "")
                                ready = ready && statuses[i] == http.StatusOK
                            }
                            if ready {
                                return true, statuses
                            }
                            time.Sleep(500 * time.Millisecond)
                        }
                        return false, statuses
                    }

                    func runWaitInitial() {
                        endpoints := []string{
                            "http://127.0.0.1:8080/readyz",
                            "http://127.0.0.1:18086/readyz",
                            "http://127.0.0.1:18084/readyz",
                            "http://127.0.0.1:18083/readyz",
                            "http://127.0.0.1:5000/v2/",
                            "http://127.0.0.1:3000/login",
                        }
                        ready, statuses := waitForHTTP(endpoints)
                        if !ready {
                            for i, endpoint := range endpoints {
                                fmt.Printf("readiness %s=%d\\n", endpoint, statuses[i])
                            }
                            os.Exit(1)
                        }
                        fmt.Println("DISCONNECTED_INITIAL_STACK_READY=true")
                    }

                    func runWaitURL(endpoint string) {
                        ready, statuses := waitForHTTP([]string{endpoint})
                        if !ready {
                            fmt.Printf("readiness %s=%d\\n", endpoint, statuses[0])
                            os.Exit(1)
                        }
                    }

                    func runWaitKubernetesAPI() {
                        var certPEM []byte
                        for attempt := 0; attempt < 90; attempt++ {
                            certPEM, _ = os.ReadFile("/tmp/k8s-certs/apiserver.crt")
                            if len(certPEM) != 0 {
                                break
                            }
                            time.Sleep(500 * time.Millisecond)
                        }
                        if len(certPEM) == 0 {
                            fmt.Println("kube-apiserver certificate was not generated")
                            os.Exit(1)
                        }
                        roots := x509.NewCertPool()
                        if !roots.AppendCertsFromPEM(certPEM) {
                            panic("kube-apiserver CA certificate is invalid")
                        }
                        client := &http.Client{
                            Timeout: 2 * time.Second,
                            Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}},
                        }
                        token := "airgap-k8s-admin-token-0123456789"
                        endpoint := "https://127.0.0.1:6443/readyz"
                        for attempt := 0; attempt < 90; attempt++ {
                            if probeStatus(client, endpoint, token) == http.StatusOK {
                                fmt.Println("DISCONNECTED_KUBERNETES_API_READY=true")
                                return
                            }
                            time.Sleep(500 * time.Millisecond)
                        }
                        fmt.Printf("kube-apiserver readiness status=%d\\n", probeStatus(client, endpoint, token))
                        os.Exit(1)
                    }

                    // envtest's standalone kube-apiserver does not run kube-proxy.
                    // This test-only TCP forwarder supplies the Service dataplane
                    // address on the isolated bridge while preserving end-to-end
                    // TLS from kube-apiserver to the real operator endpoint.
                    func runAdmissionProxy(listenAddr, upstreamAddr string) {
                        ln, err := net.Listen("tcp", listenAddr)
                        if err != nil { panic(err) }
                        fmt.Printf("ADMISSION_PROXY_LISTENING=%s UPSTREAM=%s\\n", listenAddr, upstreamAddr)
                        for {
                            client, err := ln.Accept()
                            if err != nil { panic(err) }
                            go func(client net.Conn) {
                                backend, err := net.DialTimeout("tcp", upstreamAddr, 3*time.Second)
                                if err != nil { _ = client.Close(); return }
                                done := make(chan struct{}, 2)
                                go func() { _, _ = io.Copy(backend, client); if tcp, ok := backend.(*net.TCPConn); ok { _ = tcp.CloseWrite() }; done <- struct{}{} }()
                                go func() { _, _ = io.Copy(client, backend); if tcp, ok := client.(*net.TCPConn); ok { _ = tcp.CloseWrite() }; done <- struct{}{} }()
                                <-done
                                _ = client.Close()
                                _ = backend.Close()
                                <-done
                            }(client)
                        }
                    }

                    func runLeaseHolderJSON(path, holder string) {
                        var object map[string]any
                        if err := json.Unmarshal(mustRead(path), &object); err != nil { panic(err) }
                        spec, ok := object["spec"].(map[string]any)
                        if !ok { spec = map[string]any{}; object["spec"] = spec }
                        spec["holderIdentity"] = holder
                        encoded, err := json.MarshalIndent(object, "", "  ")
                        if err != nil { panic(err) }
                        fmt.Println(string(encoded))
                    }

                    func main() {
                        mode := flag.String("mode", "", "mode")
                        dir := flag.String("dir", "", "cfg dir")
                        ociDir := flag.String("oci-dir", "", "oci dir")
                        endpoint := flag.String("url", "", "HTTP readiness URL")
                        listen := flag.String("listen", "", "TCP proxy listen address")
                        upstream := flag.String("upstream", "", "TCP proxy upstream address")
                        inputFile := flag.String("file", "", "input JSON file")
                        holder := flag.String("holder", "", "Lease holder identity")
                        flag.Parse()
                        switch *mode {
                        case "witness":
                            runWitness(*dir)
                        case "phase1", "bootstrap-cp", "verify-maintenance", "post-restart":
                            runVerify(*dir, *ociDir, *mode)
                        case "wait-initial":
                            runWaitInitial()
                        case "wait-url":
                            runWaitURL(*endpoint)
                        case "wait-kubernetes-api":
                            runWaitKubernetesAPI()
                        case "admission-proxy":
                            runAdmissionProxy(*listen, *upstream)
                        case "lease-holder-json":
                            runLeaseHolderJSON(*inputFile, *holder)
                        default:
                            os.Exit(2)
                        }
                    }
                    """
                ),
                encoding="utf-8",
            )
            driver_bin = bins / "platform-driver"
            subprocess.run(["go", "build", "-trimpath", "-o", str(driver_bin), str(driver_src / "main.go")], env=build_env, check=True)
            os.chmod(driver_bin, 0o755)

            # 7. Write the anchor startup script. It uses an isolated internal
            # network so the API server can reach the required admission service.
            init_sh = work / "anchor_init.sh"
            init_sh.write_text(
                textwrap.dedent(
                    """\
                    #!/bin/sh
                    set -eu
                    mkdir -p /tmp/pgdata /tmp/recovery-pgdata /run/postgresql /tmp/cfg /tmp/etcd /tmp/k8s-certs /tmp/logs /tmp/admission-tls
                    touch /tmp/logs/pg.log
                    touch /tmp/logs/pg-recovery.log
                    chown postgres:postgres /tmp/logs/pg.log /tmp/logs/pg-recovery.log
                    chmod 0600 /tmp/logs/pg.log /tmp/logs/pg-recovery.log
                    cp /mnt/work/cfg/* /tmp/cfg/
                    chmod 0600 /tmp/cfg/*.key /tmp/cfg/*.seed /tmp/cfg/token /tmp/cfg/*.db.url /tmp/cfg/tokens.csv
                    cp /tmp/cfg/admission-ca.crt /tmp/admission-tls/ca.crt
                    cp /tmp/cfg/admission-tls.crt /tmp/admission-tls/tls.crt
                    cp /tmp/cfg/admission-tls.key /tmp/admission-tls/tls.key
                    chmod 0600 /tmp/admission-tls/tls.key
                    chown -R postgres:postgres /tmp/pgdata /tmp/recovery-pgdata /run/postgresql

                    # Start PostgreSQL 17 locally on 127.0.0.1:5432 with 3 isolated DBs.
                    su -s /bin/sh postgres -c 'initdb -D /tmp/pgdata --auth=trust --username=kordex >/dev/null'
                    su -s /bin/sh postgres -c 'pg_ctl -D /tmp/pgdata -l /tmp/logs/pg.log -o "-h 127.0.0.1 -p 5432 -c shared_buffers=16MB -c max_connections=30 -c work_mem=2MB -c maintenance_work_mem=16MB -c fsync=on" start >/dev/null'
                    for db in kordex_cp kordex_trust kordex_replay; do
                      su -s /bin/sh postgres -c "createdb -h 127.0.0.1 -U kordex $db"
                    done
                    psql -h 127.0.0.1 -U kordex -d kordex_cp -c "ALTER USER kordex WITH PASSWORD 'airgappass';" >/dev/null

                    # Keep the trust recovery authority on a second PostgreSQL cluster identity.
                    su -s /bin/sh postgres -c 'initdb -D /tmp/recovery-pgdata --auth=trust --username=kordex >/dev/null'
                    su -s /bin/sh postgres -c 'pg_ctl -D /tmp/recovery-pgdata -l /tmp/logs/pg-recovery.log -o "-h 127.0.0.1 -p 5433 -c shared_buffers=16MB -c max_connections=30 -c work_mem=2MB -c maintenance_work_mem=16MB -c fsync=on" start >/dev/null'
                    su -s /bin/sh postgres -c 'createdb --maintenance-db=postgres -h 127.0.0.1 -p 5433 -U kordex kordex_recovery'
                    psql -h 127.0.0.1 -p 5433 -U kordex -d kordex_recovery -c "ALTER USER kordex WITH PASSWORD 'airgappass';" >/dev/null

                    # Start loopback test-only witness on 127.0.0.1:8449.
                    /mnt/work/bins/platform-driver --mode witness --dir /tmp/cfg >/tmp/logs/witness.log 2>&1 &

                    # Start etcd now; defer kube-apiserver until after the registry/dashboard phase.
                    # This bounds peak memory while preserving the complete Kubernetes assertions.
                    /mnt/work/k8s-bins/etcd \
                      --data-dir=/tmp/etcd \
                      --quota-backend-bytes=134217728 \
                      --listen-client-urls=http://127.0.0.1:2379 \
                      --advertise-client-urls=http://127.0.0.1:2379 \
                      --listen-peer-urls=http://127.0.0.1:2380 >/tmp/logs/etcd.log 2>&1 &

                    # Run control-plane migrations and start control-plane on 127.0.0.1:8080.
                    export DATABASE_URL="$(cat /tmp/cfg/cp.db.url)"
                    export KORDEX_ADMIN_TOKEN="$(cat /tmp/cfg/token)"
                    export KORDEX_LISTEN_ADDRESS="127.0.0.1:8080"
                    export KORDEX_METRICS_LISTEN_ADDRESS="127.0.0.1:19090"
                    export KORDEX_LOCAL_DEVELOPMENT="true"
                    export KORDEX_MAINTENANCE_SIGNING_KEY_FILE="/tmp/cfg/maintenance.seed"
                    export KORDEX_AUDIT_SIGNING_KEY_FILE="/tmp/cfg/audit.seed"
                    /mnt/work/bins/kordex -migrate >/tmp/logs/cp-migrate.log 2>&1
                    /mnt/work/bins/kordex >/tmp/logs/control-plane.log 2>&1 &

                    # Keep container alive until stopped.
                    while true; do sleep 60; done
                    """
                ),
                encoding="utf-8",
            )
            os.chmod(init_sh, 0o755)

            # Required in-cluster service calls are allowed. The Podman
            # internal network denies external egress and has no public route.
            subprocess.run(["podman", "network", "create", "--internal", network_name], check=True,
                           capture_output=True, text=True)
            network_inspect = subprocess.run(
                ["podman", "network", "inspect", network_name], check=True, capture_output=True, text=True,
            )
            network_doc = json.loads(network_inspect.stdout)[0]
            self.assertTrue(network_doc.get("internal"), msg="Podman network must be explicitly internal")
            subnet_entries = network_doc.get("subnets") or []
            self.assertTrue(subnet_entries and subnet_entries[0].get("subnet"),
                            msg="internal Podman network did not report its routable subnet")
            service_cidr = subnet_entries[0]["subnet"]
            save_evidence("podman-internal-network.json", (json.dumps(network_doc, sort_keys=True, indent=2) + "\n").encode())
            print("PODMAN_INTERNAL_NETWORK_VERIFIED=true")
            subprocess.run(
                [
                    "podman", "run", "-d", "--name", anchor_name, f"--network={network_name}",
                    "-e", "GOMAXPROCS=2", "-e", "GOGC=40", "-e", "GOMEMLIMIT=256MiB",
                    "-v", f"{work}:/mnt/work:ro,z",
                    "--entrypoint", "/bin/sh",
                    "docker.io/library/postgres:17",
                    "/mnt/work/anchor_init.sh",
                ],
                check=True, stdout=subprocess.DEVNULL,
            )
            anchor_inspect = subprocess.run(
                ["podman", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", anchor_name],
                check=True, capture_output=True, text=True,
            )
            anchor_ip = anchor_inspect.stdout.strip()
            self.assertRegex(anchor_ip, r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
                             msg="isolated network did not assign the anchor a routable internal IP")
            # Standalone envtest kube-apiserver has no kube-proxy. Give the
            # production ClusterIP a routable address on this internal-only
            # bridge and forward TCP unchanged to the actual operator endpoint.
            # TLS remains end-to-end: API-server verifies the Service DNS SAN
            # against the CA from the production ValidatingWebhookConfiguration.
            subprocess.run(
                [
                    "podman", "run", "-d", "--name", admission_proxy_name,
                    f"--network={network_name}", "-v", f"{work}:/mnt/work:ro,z",
                    "--entrypoint", "/mnt/work/bins/platform-driver",
                    "docker.io/library/postgres:17", "--mode", "admission-proxy",
                    "--listen", "0.0.0.0:443", "--upstream", f"{anchor_ip}:9443",
                ],
                check=True, capture_output=True, text=True,
            )
            proxy_inspect = subprocess.run(
                ["podman", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", admission_proxy_name],
                check=True, capture_output=True, text=True,
            )
            proxy_ip = proxy_inspect.stdout.strip()
            self.assertRegex(proxy_ip, r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
                             msg="internal admission Service frontend has no routable bridge IP")
            proxy_ready = False
            for _ in range(40):
                logs = subprocess.run(["podman", "logs", admission_proxy_name], capture_output=True, text=True)
                if "ADMISSION_PROXY_LISTENING=0.0.0.0:443" in logs.stdout:
                    proxy_ready = True
                    break
                time.sleep(0.25)
            self.assertTrue(proxy_ready, msg=f"internal admission frontend did not start: {logs.stdout} {logs.stderr}")
            service_marker = "  type: ClusterIP\n"
            self.assertIn(service_marker, admission_yaml)
            admission_yaml = admission_yaml.replace(
                service_marker, f"{service_marker}  clusterIP: {proxy_ip}\n", 1,
            )
            (work / "registration-lease-admission.yaml").write_text(admission_yaml, encoding="utf-8")
            save_evidence(
                "admission-endpoint.json",
                (json.dumps({
                    "mode": "internal-test-only-tcp-forwarder",
                    "podmanNetwork": network_name,
                    "podmanSubnet": service_cidr,
                    "networkInternal": network_doc["internal"],
                    "serviceClusterIP": proxy_ip,
                    "servicePort": 443,
                    "operatorEndpointIP": anchor_ip,
                    "operatorEndpointPort": 9443,
                    "tlsTermination": "operator endpoint; proxy forwards bytes without TLS termination",
                    "hostNetwork": False,
                }, sort_keys=True, indent=2) + "\n").encode(),
            )
            endpoint_manifest = textwrap.dedent(f"""\
                apiVersion: v1
                kind: Endpoints
                metadata:
                  name: kordex-operator-admission
                  namespace: kordex-system
                subsets:
                - addresses:
                  - ip: {anchor_ip}
                  ports:
                  - name: admission
                    port: 9443
                    protocol: TCP
                ---
                apiVersion: discovery.k8s.io/v1
                kind: EndpointSlice
                metadata:
                  name: kordex-operator-admission-1
                  namespace: kordex-system
                  labels:
                    kubernetes.io/service-name: kordex-operator-admission
                addressType: IPv4
                endpoints:
                - addresses: [{anchor_ip}]
                  conditions:
                    ready: true
                ports:
                - name: admission
                  port: 9443
                  protocol: TCP
                """)
            (work / "admission-endpoints.yaml").write_text(endpoint_manifest, encoding="utf-8")

            postgres_ready = False
            for _ in range(60):
                probe = subprocess.run(
                    ["podman", "exec", anchor_name, "psql", "-h", "127.0.0.1", "-p", "5433", "-U", "kordex", "-d", "postgres", "-Atqc",
                     "SELECT 1 FROM pg_database WHERE datname='kordex_recovery'"],
                    capture_output=True, text=True,
                )
                if probe.returncode == 0 and probe.stdout.strip() == "1":
                    postgres_ready = True
                    break
                time.sleep(0.5)
            self.assertTrue(postgres_ready, msg="independent recovery PostgreSQL test cluster did not become ready")

            cluster_id_result = subprocess.run(
                ["podman", "exec", anchor_name, "/mnt/work/bins/kordex-trust-state",
                 "--database-url-file=/tmp/cfg/recovery.db.url", "--print-postgres-system-identifier"],
                capture_output=True, text=True,
            )
            self.assertEqual(
                cluster_id_result.returncode, 0,
                msg=f"could not read test recovery PostgreSQL identity: {cluster_id_result.stderr}",
            )
            recovery_cluster_id = cluster_id_result.stdout.strip()
            self.assertRegex(recovery_cluster_id, r"^[1-9][0-9]*$")

            binding_now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            recovery_authority_id = "airgap-recovery-v1"
            recovery_authority_binding = {
                "schemaVersion": 2,
                "protocolVersion": "kordex-trust-recovery-authority-binding-v2",
                "trustVersion": 1,
                "customerId": "airgap-customer",
                "backendIdentity": "airgap-trust-v1",
                "authorityId": recovery_authority_id,
                "authorityClusterId": recovery_cluster_id,
                "keyFingerprint": recovery_fp,
                "rootFingerprint": root_fp,
                "issuedAt": (binding_now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "expiresAt": (binding_now + dt.timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            }
            recovery_binding_bytes = customer_trust.canonical_json(recovery_authority_binding)
            recovery_binding_file = cfg / "recovery-authority-binding.json"
            recovery_binding_signature_file = cfg / "recovery-authority-binding.sig"
            recovery_binding_file.write_bytes(recovery_binding_bytes)
            recovery_binding_signature_file.write_bytes(_sign(root_priv, recovery_binding_bytes))

            trust_witness_binding = {
                "schemaVersion": 1,
                "protocolVersion": "kordex-recovery-witness-binding-v1",
                "witnessId": "airgap-plat-witness",
                "endpoint": "https://127.0.0.1:8449",
                "keyFingerprint": wit_fp,
                "authorityKeyFingerprint": recovery_fp,
                "rootFingerprint": root_fp,
                "customerId": "airgap-customer",
                "authorityId": recovery_authority_id,
                "issuedAt": (binding_now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "expiresAt": (binding_now + dt.timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            }
            trust_witness_bytes = customer_trust.canonical_json(trust_witness_binding)
            trust_witness_binding_file = cfg / "trust-witness-binding.json"
            trust_witness_signature_file = cfg / "trust-witness-binding.sig"
            trust_witness_binding_file.write_bytes(trust_witness_bytes)
            trust_witness_signature_file.write_bytes(_sign(root_priv, trust_witness_bytes))
            for path in (
                recovery_binding_file, recovery_binding_signature_file,
                trust_witness_binding_file, trust_witness_signature_file,
            ):
                os.chmod(path, 0o444)
                copied = subprocess.run(
                    ["podman", "cp", str(path), f"{anchor_name}:/tmp/cfg/{path.name}"],
                    capture_output=True, text=True,
                )
                self.assertEqual(copied.returncode, 0, msg=f"could not stage test trust binding {path.name}: {copied.stderr}")

            services_sh = textwrap.dedent(
                """\
                set -eu
                mkdir -m 0700 /tmp/signer-volume
                /mnt/work/bins/kordex-recovery-signer --initialize-audit-directory /tmp/signer-volume/audit
                /mnt/work/bins/kordex-recovery-signer \
                  --listen=127.0.0.1:8445 --probe-listen=127.0.0.1:18086 \
                  --tls-cert-file=/tmp/cfg/server.crt --tls-key-file=/tmp/cfg/server.key \
                  --client-ca-file=/tmp/cfg/ca.crt --allowed-client-subjects-json='["CN=airgap-client"]' \
                  --customer-id=airgap-customer --backend-identity=airgap-trust-v1 \
                  --production-root-pub-file=/tmp/cfg/root.pub \
                  --recovery-authority-binding-file=/tmp/cfg/recovery-authority-binding.json \
                  --recovery-authority-binding-signature-file=/tmp/cfg/recovery-authority-binding.sig \
                  --recovery-witness-binding-file=/tmp/cfg/trust-witness-binding.json \
                  --recovery-witness-binding-signature-file=/tmp/cfg/trust-witness-binding.sig \
                  --recovery-authority-key-file=/tmp/cfg/recovery.key \
                  --audit-log-file=/tmp/signer-volume/audit/recovery-signer-audit.jsonl \
                  --allowed-namespaces=production >/tmp/logs/recovery-signer.log 2>&1 &
                /mnt/work/bins/kordex-trust-state \
                  --listen=127.0.0.1:8444 --probe-listen=127.0.0.1:18084 \
                  --database-url-file=/tmp/cfg/trust.db.url \
                  --recovery-database-url-file=/tmp/cfg/recovery.db.url \
                  --recovery-authority-binding-file=/tmp/cfg/recovery-authority-binding.json \
                  --recovery-authority-binding-signature-file=/tmp/cfg/recovery-authority-binding.sig \
                  --recovery-authority-public-key-file=/tmp/cfg/recovery.pub \
                  --recovery-signer-endpoint=https://127.0.0.1:8445 \
                  --recovery-signer-ca-file=/tmp/cfg/ca.crt \
                  --recovery-signer-client-cert-file=/tmp/cfg/client.crt \
                  --recovery-signer-client-key-file=/tmp/cfg/client.key \
                  --recovery-witness-binding-file=/tmp/cfg/trust-witness-binding.json \
                  --recovery-witness-binding-signature-file=/tmp/cfg/trust-witness-binding.sig \
                  --recovery-witness-public-key-file=/tmp/cfg/wit.pub \
                  --recovery-witness-ca-file=/tmp/cfg/ca.crt \
                  --recovery-witness-client-cert-file=/tmp/cfg/client.crt \
                  --recovery-witness-client-key-file=/tmp/cfg/client.key \
                  --customer-id=airgap-customer --backend-identity=airgap-trust-v1 \
                  --allowed-namespaces=production --attestor-key-file=/tmp/cfg/att.key \
                  --production-root-pub-file=/tmp/cfg/root.pub \
                  --tls-cert-file=/tmp/cfg/server.crt --tls-key-file=/tmp/cfg/server.key \
                  --client-ca-file=/tmp/cfg/ca.crt --allowed-client-subjects=airgap-client \
                  --auth-token-file=/tmp/cfg/token >/tmp/logs/trust-state.log 2>&1 &
                /mnt/work/bins/kordex-replay-registry \
                  --listen=127.0.0.1:8443 --probe-listen=127.0.0.1:18083 \
                  --database-url-file=/tmp/cfg/replay.db.url \
                  --customer-id=airgap-customer --registry-identity=airgap-replay-v1 --namespace=production \
                  --signing-key-file=/tmp/cfg/reg.key --checkpoint-authority-key-file=/tmp/cfg/cp.key \
                  --production-root-pub-file=/tmp/cfg/root.pub \
                  --recovery-witness-binding-file=/tmp/cfg/witness-binding.json \
                  --recovery-witness-binding-signature-file=/tmp/cfg/witness-binding.sig \
                  --recovery-witness-public-key-file=/tmp/cfg/wit.pub \
                  --recovery-witness-ca-file=/tmp/cfg/ca.crt \
                  --recovery-witness-client-cert-file=/tmp/cfg/client.crt \
                  --recovery-witness-client-key-file=/tmp/cfg/client.key \
                  --recovery-floor-file=/tmp/cfg/floors.json \
                  --tls-cert-file=/tmp/cfg/server.crt --tls-key-file=/tmp/cfg/server.key \
                  --client-ca-file=/tmp/cfg/ca.crt --allowed-client-subjects=airgap-client \
                  --authorization-policy-file=/tmp/cfg/authorization-policy.json \
                  --auth-token-file=/tmp/cfg/token >/tmp/logs/replay-registry.log 2>&1 &
                echo $! > /tmp/replay.pid
                """
            )
            service_start = subprocess.run(
                ["podman", "exec", anchor_name, "sh", "-c", services_sh], capture_output=True, text=True,
            )
            self.assertEqual(
                service_start.returncode, 0,
                msg=f"could not start test trust services:\n{service_start.stdout}\n{service_start.stderr}",
            )

            # Start the local OCI registry in the anchor's private network namespace.
            subprocess.run(
                [
                    "podman", "run", "-d", "--name", reg_name,
                    f"--network=container:{anchor_name}",
                    "-e", "REGISTRY_HTTP_ADDR=127.0.0.1:5000",
                    "docker.io/library/registry:2",
                ],
                check=True, stdout=subprocess.DEVNULL,
            )

            # Start the Dashboard in the anchor's private network namespace.
            subprocess.run(
                [
                    "podman", "run", "-d", "--name", dash_name,
                    f"--network=container:{anchor_name}",
                    "-v", f"{dash_runtime}:/app:ro,z",
                    "-w", "/app",
                    "-e", "NODE_ENV=production",
                    "-e", "NEXT_TELEMETRY_DISABLED=1",
                    "-e", "NODE_OPTIONS=--max-old-space-size=384",
                    "-e", "HOSTNAME=127.0.0.1",
                    "-e", "PORT=3000",
                    "-e", "KORDEX_PRODUCT_NAME=Kordex",
                    "-e", "KORDEX_DASHBOARD_URL=http://127.0.0.1:3000",
                    "-e", "KORDEX_API_URL=http://127.0.0.1:8080",
                    "-e", "KORDEX_SESSION_SECRET=" + secrets.token_hex(32),
                    "docker.io/library/node:22-bookworm-slim",
                    "node", "server.js",
                ],
                check=True, stdout=subprocess.DEVNULL,
            )

            # Wait for control-plane, trust-state, replay-registry, registry:2, and dashboard.
            # kube-apiserver starts after Phase 1, when registry and dashboard are stopped.
            ready = subprocess.run(
                ["podman", "exec", anchor_name, "/mnt/work/bins/platform-driver", "--mode", "wait-initial"],
                capture_output=True, text=True,
            )
            if ready.returncode != 0:
                service_logs = subprocess.run(
                    [
                        "podman",
                        "exec",
                        anchor_name,
                        "sh",
                        "-c",
                        "for f in /tmp/logs/*.log; do [ -f \"$f\" ] || continue; "
                        "echo === $f ===; tail -n 30 \"$f\"; done",
                    ],
                    capture_output=True,
                    text=True,
                )
                d_logs = subprocess.run(["podman", "logs", dash_name], capture_output=True, text=True)
                anchor_state = subprocess.run(
                    ["podman", "inspect", "--format", "exit={{.State.ExitCode}} oomKilled={{.State.OOMKilled}} error={{.State.Error}}", anchor_name],
                    capture_output=True, text=True,
                )
                anchor_logs = subprocess.run(["podman", "logs", "--tail", "40", anchor_name], capture_output=True, text=True)
                resource_diag = subprocess.run(
                    ["sh", "-c", "uname -r; cat /sys/fs/cgroup/user.slice/memory.events 2>/dev/null || true; "
                     "cat /sys/fs/cgroup/user.slice/memory.current 2>/dev/null || true; "
                     "free -h 2>/dev/null || true"],
                    capture_output=True, text=True,
                )
                diagnostic = "\n".join((
                    ready.stdout, ready.stderr, anchor_state.stdout, anchor_state.stderr,
                    anchor_logs.stdout, anchor_logs.stderr, service_logs.stdout, service_logs.stderr,
                    d_logs.stdout, d_logs.stderr, resource_diag.stdout, resource_diag.stderr,
                ))
                diagnostic = re.sub(r"postgres://[^\s]+", "postgres://[REDACTED]", diagnostic)
                diagnostic = re.sub(r"(?i)(bearer\s+)[^\s]+", r"\1[REDACTED]", diagnostic)
                diagnostic = re.sub(r"airgap-[A-Za-z0-9_-]*token-[A-Za-z0-9_-]+", "[TEST_TOKEN_REDACTED]", diagnostic)
                self.fail(f"Disconnected stack not ready (podman exec exit {ready.returncode}):\n{diagnostic}")

            # 8. Phase 1: Network/DNS denial + Local OCI registry push/pull + Dashboard + Trust-state CAS + Replay registry ops!
            p1 = subprocess.run(
                ["podman", "exec", anchor_name, "/mnt/work/bins/platform-driver", "--mode", "phase1", "--dir", "/tmp/cfg", "--oci-dir", "/mnt/work/oci"],
                capture_output=True, text=True,
            )
            self.assertEqual(p1.returncode, 0, msg=f"phase1 failed:\n{p1.stdout}\n{p1.stderr}")
            for marker in (
                "PUBLIC_EGRESS_AND_DNS_DENIED=true",
                "EXTERNAL_REGISTRY_DNS_DENIED=true",
                "LOCAL_OCI_REGISTRY_VERIFIED=true",
                "DASHBOARD_OFFLINE_VERIFIED=true",
                "TRUST_STATE_CAS_VERIFIED=true",
                "REPLAY_REGISTRY_OPS_VERIFIED=true",
            ):
                self.assertIn(marker, p1.stdout)
                print(marker)
            save_evidence("external-egress-checks.txt", ("\n".join(
                line for line in p1.stdout.splitlines()
                if "EGRESS" in line or "DNS_DENIED" in line
            ) + "\n").encode())

            # Release memory used by Phase 1 services before starting the API server.
            # The full offline assertions still run; only the lifetime of already-verified
            # registry and dashboard processes is shortened.
            for cname in (dash_name, reg_name):
                stopped = subprocess.run(["podman", "stop", "--time", "2", cname], capture_output=True, text=True)
                self.assertEqual(stopped.returncode, 0, msg=f"could not stop completed Phase 1 container {cname}: {stopped.stderr}")

            k8s_start_sh = textwrap.dedent(
                """\
                set -eu
                GOMAXPROCS=2 GOGC=40 GOMEMLIMIT=512MiB /mnt/work/k8s-bins/kube-apiserver \
                  --etcd-servers=http://127.0.0.1:2379 \
                  --secure-port=6443 \
                  --bind-address=127.0.0.1 \
                  --advertise-address=192.0.2.10 \
                  --service-cluster-ip-range=__SERVICE_CLUSTER_CIDR__ \
                  --cert-dir=/tmp/k8s-certs \
                  --service-account-issuer=https://kubernetes.default.svc \
                  --service-account-key-file=/tmp/cfg/sa.pub \
                  --service-account-signing-key-file=/tmp/cfg/sa.key \
                  --token-auth-file=/tmp/cfg/tokens.csv \
                  --authorization-mode=RBAC \
                  --watch-cache=false >/tmp/logs/apiserver.log 2>&1 &
                echo "KUBERNETES_API_STARTED=true"
                """
            )
            k8s_start_sh = k8s_start_sh.replace("__SERVICE_CLUSTER_CIDR__", service_cidr)
            k8s_start = subprocess.run(
                ["podman", "exec", anchor_name, "sh", "-c", k8s_start_sh], capture_output=True, text=True,
            )
            self.assertEqual(
                k8s_start.returncode, 0,
                msg=f"disconnected Kubernetes API did not become ready:\n{k8s_start.stdout}\n{k8s_start.stderr}",
            )
            self.assertIn("KUBERNETES_API_STARTED=true", k8s_start.stdout)
            k8s_ready = subprocess.run(
                ["podman", "exec", anchor_name, "/mnt/work/bins/platform-driver", "--mode", "wait-kubernetes-api"],
                capture_output=True, text=True,
            )
            if k8s_ready.returncode != 0:
                logs = subprocess.run(
                    ["podman", "exec", anchor_name, "sh", "-c", "tail -n 60 /tmp/logs/etcd.log /tmp/logs/apiserver.log 2>/dev/null || true"],
                    capture_output=True, text=True,
                )
                self.fail(f"disconnected Kubernetes API did not become ready:\n{k8s_ready.stdout}\n{k8s_ready.stderr}\n{logs.stdout}")
            self.assertIn("DISCONNECTED_KUBERNETES_API_READY=true", k8s_ready.stdout)

            # 9. Bootstrap Control-Plane org/site/fleet/cluster/enrollment token.
            bp = subprocess.run(
                ["podman", "exec", anchor_name, "/mnt/work/bins/platform-driver", "--mode", "bootstrap-cp", "--dir", "/tmp/cfg"],
                capture_output=True, text=True,
            )
            self.assertEqual(bp.returncode, 0, msg=f"bootstrap-cp failed:\n{bp.stdout}\n{bp.stderr}")
            self.assertIn("CONTROL_PLANE_BOOTSTRAP_VERIFIED=true", bp.stdout)

            # 10. Configure disconnected Kubernetes cluster (CRDs, namespaces, 3 nodes, MaintenancePolicy),
            #     start kordex-operator + kordex-agent, verify forged NodeMaintenance rejection AND signed ValidateOnly workflow!
            k8s_setup_sh = textwrap.dedent(
                """\
                set -eu
                cat >/tmp/kubeconfig <<'EOF'
                apiVersion: v1
                kind: Config
                clusters:
                - name: airgap
                  cluster:
                    server: https://127.0.0.1:6443
                    certificate-authority: /tmp/k8s-certs/apiserver.crt
                contexts:
                - name: airgap
                  context:
                    cluster: airgap
                    user: admin
                current-context: airgap
                users:
                - name: admin
                  user:
                    token: airgap-k8s-admin-token-0123456789
                EOF
                export KUBECONFIG=/tmp/kubeconfig
                KCTL=/mnt/work/k8s-bins/kubectl
                $KCTL apply -f /mnt/work/crds/ >/dev/null
                $KCTL create namespace kordex-system >/dev/null
                $KCTL create namespace kordex-operations-ledger >/dev/null
                if ! $KCTL get namespace kube-node-lease >/dev/null 2>&1; then
                  $KCTL create namespace kube-node-lease >/dev/null
                fi
                # A fresh cluster must receive the supported empty Lease bootstrap
                # before admission and runtime ownership begin. The operator never
                # recreates a missing protected Lease implicitly.
                $KCTL create -f /mnt/work/connection-lease-bootstrap.yaml >/dev/null
                echo "CONNECTION_LEASE_BOOTSTRAP_CREATED=true"
                # Apply the exact production-scoped service-account RBAC.
                $KCTL apply -f /mnt/work/operator-rbac.yaml >/dev/null
                $KCTL apply -f /mnt/work/agent-rbac.yaml >/dev/null
                echo "MAINTENANCE_RBAC_PROFILE_RENDERED=true"
                $KCTL apply -f /mnt/work/leases.yaml >/dev/null
                $KCTL apply -f /mnt/work/registration-lease-admission.yaml >/dev/null
                $KCTL apply -f /mnt/work/admission-endpoints.yaml >/dev/null
                for n in airgap-cp-1 airgap-worker-1 airgap-worker-2; do
                  role_label=""
                  if [ "$n" = "airgap-cp-1" ]; then
                    role_label='    node-role.kubernetes.io/control-plane: ""'
                  else
                    role_label='    kordex.local/maintenance-pool: "airgap"'
                  fi
                  cat <<YAML | $KCTL apply -f - >/dev/null
                apiVersion: v1
                kind: Node
                metadata:
                  name: $n
                  labels:
                $role_label
                YAML
                  $KCTL patch node "$n" --subresource=status --type=merge -p '{"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"osImage":"Debian GNU/Linux 13 (trixie)","kernelVersion":"6.12.0-amd64","kubeletVersion":"v1.36.6+k3s1","bootID":"boot-'"$n"'","machineID":"0123456789abcdef0123456789abcdef"}}}' >/dev/null
                  if [ "$n" != "airgap-cp-1" ]; then
                    $KCTL label node "$n" operations.kordex.local/maintenance=stateless >/dev/null
                  fi
                done
                if $KCTL --token=airgap-agent-token-0123456789 patch node airgap-worker-1 --type=merge \
                  -p '{"metadata":{"labels":{"kordex.local/unauthorized-test":"true"}}}' \
                  >/tmp/agent-node-patch.out 2>&1; then
                  echo "agent unexpectedly patched a Kubernetes Node" >&2
                  exit 1
                fi
                grep -qi "forbidden" /tmp/agent-node-patch.out || { cat /tmp/agent-node-patch.out >&2; exit 1; }
                echo "AGENT_NODE_PATCH_RBAC_DENIED=true"
                sed 's/airgap-k8s-admin-token-0123456789/airgap-operator-token-0123456789/' /tmp/kubeconfig >/tmp/operator-kubeconfig
                sed 's/airgap-k8s-admin-token-0123456789/airgap-agent-token-0123456789/' /tmp/kubeconfig >/tmp/agent-kubeconfig
                echo "SERVICE_ACCOUNT_KUBECONFIGS_READY=true"
                READY_AT="$(date -u -d '30 seconds ago' +%Y-%m-%dT%H:%M:%SZ)"
                cat > /tmp/node-status-patch.json <<EOF
                {"status":{"conditions":[
                  {"type":"Ready","status":"True","lastTransitionTime":"$READY_AT"},
                  {"type":"MemoryPressure","status":"False","lastTransitionTime":"$READY_AT"},
                  {"type":"DiskPressure","status":"False","lastTransitionTime":"$READY_AT"},
                  {"type":"PIDPressure","status":"False","lastTransitionTime":"$READY_AT"},
                  {"type":"NetworkUnavailable","status":"False","lastTransitionTime":"$READY_AT"}
                ]}}
                EOF
                for n in airgap-cp-1 airgap-worker-1 airgap-worker-2; do
                  $KCTL patch node "$n" --subresource=status --type=merge --patch-file=/tmp/node-status-patch.json >/dev/null
                  LEASE_RENEW="$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)"
                  cat <<YAML | $KCTL apply -f - >/dev/null
                apiVersion: coordination.k8s.io/v1
                kind: Lease
                metadata:
                  name: $n
                  namespace: kube-node-lease
                spec:
                  holderIdentity: $n
                  leaseDurationSeconds: 40
                  renewTime: "$LEASE_RENEW"
                YAML
                done
                cat <<'YAML' | $KCTL apply -f - >/dev/null
                apiVersion: operations.kordex.local/v1alpha1
                kind: MaintenancePolicy
                metadata:
                  name: airgap-validate-policy
                  namespace: kordex-system
                spec:
                  nodeSelector:
                    matchLabels:
                      kordex.local/maintenance-pool: airgap
                  allowedActions:
                    - ValidateOnly
                  recoverySeconds: 10
                  gracePeriodSeconds: 30
                YAML
                echo "K8S_RBAC_RESOURCES_READY=true"

                CLUSTER_ID="$(sed -n 's/.*"clusterId":"\\([^"]*\\)".*/\\1/p' /tmp/cp-ids.json)"

                # Start kordex-operator with exported Ed25519 hub trust bundle.
                KUBECONFIG=/tmp/operator-kubeconfig \
                KORDEX_CLUSTER_ID="$CLUSTER_ID" \
                KORDEX_NAMESPACE="kordex-system" \
                KORDEX_HUB_PUBLIC_KEYS_FILE="/tmp/cfg/hub-public-keys.json" \
                KORDEX_HEALTH_PROBE_ADDR="127.0.0.1:18082" \
                KORDEX_METRICS_ADDR="127.0.0.1:18092" \
                KORDEX_ADMISSION_CERT_DIR="/tmp/admission-tls" \
                  /mnt/work/bins/kordex-operator >/tmp/logs/operator.log 2>&1 &

                mkdir -m 0700 /tmp/agent-state
                # Start kordex-agent with maintenance bridge enabled.
                KUBECONFIG=/tmp/agent-kubeconfig \
                KORDEX_CONTROL_PLANE_URL="http://127.0.0.1:8080" \
                KORDEX_LOCAL_DEVELOPMENT="true" \
                KORDEX_CLUSTER_ID="$CLUSTER_ID" \
                KORDEX_NAMESPACE="kordex-system" \
                KORDEX_ENROLLMENT_TOKEN_FILE="/tmp/enrollment.token" \
                KORDEX_STATE_FILE="/tmp/agent-state/state.json" \
                KORDEX_ENABLE_MAINTENANCE="true" \
                KORDEX_HEALTH_ADDR="127.0.0.1:18085" \
                  /mnt/work/bins/kordex-agent >/tmp/logs/agent.log 2>&1 &

                # Wait for operator readyz + forged unsigned NodeMaintenance rejection!
                /mnt/work/bins/platform-driver --mode wait-url --url http://127.0.0.1:18082/readyz || {
                  cat /tmp/logs/operator.log >&2 || true
                  exit 1
                }
                echo "OPERATOR_READY_WITH_SERVICEACCOUNT=true"

                # Real API-server admission over the internal-only route:
                # an authenticated agent cannot replace the operator-initialized holder.
                # HTTP readiness means the operator's health endpoint is serving; its
                # separate Lease reconciliation may still be in flight under a loaded
                # full-suite runner. Wait on the actual initialized holder predicate,
                # and preserve state/log context if that prerequisite never appears.
                HOLDER_BEFORE=""
                for attempt in $(seq 1 40); do
                  HOLDER_BEFORE="$($KCTL -n kordex-system get lease kordex-hub-connection -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)"
                  if [ -n "$HOLDER_BEFORE" ]; then
                    break
                  fi
                  sleep 0.25
                done
                if [ -z "$HOLDER_BEFORE" ]; then
                  echo "INITIAL_CONNECTION_LEASE_HOLDER_NOT_READY=true" >&2
                  $KCTL -n kordex-system get lease kordex-hub-connection -o yaml >&2 || true
                  echo "=== operator log tail ===" >&2
                  tail -n 100 /tmp/logs/operator.log >&2 || true
                  exit 1
                fi
                echo "INITIAL_CONNECTION_LEASE_HOLDER_READY=true"
                $KCTL -n kordex-system get lease kordex-hub-connection -o json >/tmp/agent-lease.json
                /mnt/work/bins/platform-driver --mode lease-holder-json --file /tmp/agent-lease.json \
                  --holder 11111111-2222-4333-8444-555555555555 >/tmp/agent-lease-takeover.json
                if ! grep -q '11111111-2222-4333-8444-555555555555' /tmp/agent-lease-takeover.json; then
                  echo "test Lease mutation document was not generated" >&2
                  cat /tmp/agent-lease-takeover.json >&2
                  exit 1
                fi
                echo "LEASE_TAKEOVER_DOCUMENT_READY=true"
                if $KCTL --token=airgap-agent-token-0123456789 replace -f /tmp/agent-lease-takeover.json \
                  >/tmp/agent-lease-patch.out 2>&1; then
                  echo "agent unexpectedly changed the connection Lease holder" >&2
                  exit 1
                fi
                grep -q "agent may renew only its existing connection Lease holder" /tmp/agent-lease-patch.out || {
                  cat /tmp/agent-lease-patch.out >&2
                  echo "agent Lease mutation was denied for an unexpected reason" >&2
                  exit 1
                }
                HOLDER_AFTER="$($KCTL -n kordex-system get lease kordex-hub-connection -o jsonpath='{.spec.holderIdentity}')"
                if [ "$HOLDER_AFTER" != "$HOLDER_BEFORE" ]; then
                  echo "denied agent update changed Lease holder: before=$HOLDER_BEFORE after=$HOLDER_AFTER" >&2
                  exit 1
                fi
                echo "TLS_ADMISSION_AGENT_HOLDER_CHANGE_DENIED=true"
                echo "AGENT_AUTHENTICATED_LEASE_UPDATE_DENIED=true"

                # Negative security test: submit forged/unsigned NodeMaintenance directly in K8s; operator MUST fail closed!
                cat <<'YAML' | $KCTL apply -f - >/dev/null
                apiVersion: operations.kordex.local/v1alpha1
                kind: NodeMaintenance
                metadata:
                  name: op-99999999-8888-4777-8666-555555555555
                  namespace: kordex-system
                spec:
                  authorization: '{"version":"v1","operationId":"99999999-8888-4777-8666-555555555555"}'
                  signature: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                YAML
                for i in $(seq 1 30); do
                  reason="$($KCTL -n kordex-system get nodemaintenance op-99999999-8888-4777-8666-555555555555 -o jsonpath='{.status.failureReason}' 2>/dev/null || true)"
                  if [ "$reason" = "InvalidAuthorization" ]; then
                    echo "FORGED_MAINTENANCE_REJECTED=true"
                  (
                    while true; do
                      for n in airgap-cp-1 airgap-worker-1 airgap-worker-2; do
                        LEASE_RENEW="$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)"
                        cat <<YAML | $KCTL apply -f - >/dev/null 2>&1 || true
                apiVersion: coordination.k8s.io/v1
                kind: Lease
                metadata:
                  name: $n
                  namespace: kube-node-lease
                spec:
                  holderIdentity: $n
                  leaseDurationSeconds: 40
                  renewTime: "$LEASE_RENEW"
                YAML
                      done
                      sleep 10
                    done
                  ) >/tmp/logs/test-node-heartbeat.log 2>&1 &
                    exit 0
                  fi
                  sleep 0.5
                done
                echo "Forged NodeMaintenance was not rejected as InvalidAuthorization" >&2
                cat /tmp/logs/operator.log >&2 || true
                exit 1
                """
            )
            k8s_setup = subprocess.run(["podman", "exec", anchor_name, "sh", "-c", k8s_setup_sh], capture_output=True, text=True)
            self.assertEqual(k8s_setup.returncode, 0, msg=f"k8s setup/forged rejection failed:\n{k8s_setup.stdout}\n{k8s_setup.stderr}")
            self.assertIn("CONNECTION_LEASE_BOOTSTRAP_CREATED=true", k8s_setup.stdout)
            self.assertIn("MAINTENANCE_RBAC_PROFILE_RENDERED=true", k8s_setup.stdout)
            self.assertIn("FORGED_MAINTENANCE_REJECTED=true", k8s_setup.stdout)
            self.assertIn("AGENT_NODE_PATCH_RBAC_DENIED=true", k8s_setup.stdout)
            self.assertIn("SERVICE_ACCOUNT_KUBECONFIGS_READY=true", k8s_setup.stdout)
            self.assertIn("OPERATOR_READY_WITH_SERVICEACCOUNT=true", k8s_setup.stdout)
            self.assertIn("TLS_ADMISSION_AGENT_HOLDER_CHANGE_DENIED=true", k8s_setup.stdout)
            print("TLS_ADMISSION_AGENT_HOLDER_CHANGE_DENIED=true")
            print("FORGED_MAINTENANCE_REJECTED=true")
            save_evidence("admission-checks.txt", ("\n".join(
                line for line in k8s_setup.stdout.splitlines()
                if "ADMISSION_" in line or "MAINTENANCE_REJECTED" in line or "_RBAC_" in line or "SERVICE_ACCOUNT_" in line or "OPERATOR_READY_" in line or "LEASE_TAKEOVER_" in line
            ) + "\n").encode())

            # 11. Verify disconnected cluster registration + end-to-end authenticated maintenance workflow!
            maint = subprocess.run(
                ["podman", "exec", anchor_name, "/mnt/work/bins/platform-driver", "--mode", "verify-maintenance", "--dir", "/tmp/cfg"],
                capture_output=True, text=True,
            )
            if maint.returncode != 0:
                logs = subprocess.run(
                    ["podman", "exec", anchor_name, "sh", "-c", "for f in /tmp/logs/control-plane.log /tmp/logs/agent.log /tmp/logs/operator.log; do echo === $f ===; tail -n 35 $f; done"],
                    capture_output=True, text=True,
                )
                node_state = subprocess.run(
                    ["podman", "exec", anchor_name, "sh", "-c",
                     "export KUBECONFIG=/tmp/kubeconfig; /mnt/work/k8s-bins/kubectl get node airgap-worker-1 -o json; "
                     "/mnt/work/k8s-bins/kubectl -n kube-node-lease get lease airgap-worker-1 -o json"],
                    capture_output=True, text=True,
                )
                self.fail(f"authenticated maintenance workflow failed:\n{maint.stdout}\n{maint.stderr}\n{logs.stdout}\nnode and lease:\n{node_state.stdout}\n{node_state.stderr}")
            self.assertIn("DISCONNECTED_K8S_REGISTRATION_VERIFIED=true", maint.stdout)
            self.assertIn("AUTHENTICATED_MAINTENANCE_WORKFLOW_VERIFIED=true", maint.stdout)

            # 12. Restart replay-registry + PostgreSQL on the isolated internal-only network and verify persistence.
            restart_sh = textwrap.dedent(
                """\
                set -eu
                kill "$(cat /tmp/replay.pid)" || true
                sleep 0.5
                su -s /bin/sh postgres -c 'pg_ctl -D /tmp/pgdata -l /tmp/logs/pg.log -o "-h 127.0.0.1 -p 5432 -c shared_buffers=16MB -c max_connections=30 -c work_mem=2MB -c maintenance_work_mem=16MB -c fsync=on" restart >/dev/null'
                /mnt/work/bins/kordex-replay-registry \
                  --listen=127.0.0.1:8443 \
                  --probe-listen=127.0.0.1:18083 \
                  --database-url-file=/tmp/cfg/replay.db.url \
                  --customer-id=airgap-customer \
                  --registry-identity=airgap-replay-v1 \
                  --namespace=production \
                  --signing-key-file=/tmp/cfg/reg.key \
                  --checkpoint-authority-key-file=/tmp/cfg/cp.key \
                  --production-root-pub-file=/tmp/cfg/root.pub \
                  --recovery-witness-binding-file=/tmp/cfg/witness-binding.json \
                  --recovery-witness-binding-signature-file=/tmp/cfg/witness-binding.sig \
                  --recovery-witness-public-key-file=/tmp/cfg/wit.pub \
                  --recovery-witness-ca-file=/tmp/cfg/ca.crt \
                  --recovery-witness-client-cert-file=/tmp/cfg/client.crt \
                  --recovery-witness-client-key-file=/tmp/cfg/client.key \
                  --recovery-floor-file=/tmp/cfg/floors.json \
                  --tls-cert-file=/tmp/cfg/server.crt \
                  --tls-key-file=/tmp/cfg/server.key \
                  --client-ca-file=/tmp/cfg/ca.crt \
                  --allowed-client-subjects=airgap-client \
                  --authorization-policy-file=/tmp/cfg/authorization-policy.json \
                  --auth-token-file=/tmp/cfg/token >/tmp/logs/replay-registry-restarted.log 2>&1 &
                /mnt/work/bins/platform-driver --mode wait-url --url http://127.0.0.1:18083/readyz || {
                  cat /tmp/logs/replay-registry-restarted.log >&2 || true
                  exit 1
                }
                """
            )
            rst = subprocess.run(["podman", "exec", anchor_name, "sh", "-c", restart_sh], capture_output=True, text=True)
            self.assertEqual(rst.returncode, 0, msg=f"restart failed:\n{rst.stderr}")
            pr = subprocess.run(
                ["podman", "exec", anchor_name, "/mnt/work/bins/platform-driver", "--mode", "post-restart", "--dir", "/tmp/cfg"],
                capture_output=True, text=True,
            )
            self.assertEqual(pr.returncode, 0, msg=f"post-restart failed:\n{pr.stdout}\n{pr.stderr}")
            self.assertIn("POST_RESTART_PERSISTENCE_VERIFIED=true", pr.stdout)

            # 13. Ansible EE syntax verification + offline local package artifact staging/tamper rejection inside --network=none!
            if has_ee_image:
                ee_cmd = textwrap.dedent(
                    """\
                    set -eu
                    ansible-playbook --syntax-check -i "localhost," /mnt/repo/integrations/ansible-ee/upgrade-debian.yml >/dev/null
                    ansible-playbook --syntax-check -i "localhost," /mnt/repo/integrations/ansible-ee/upgrade-rhel.yml >/dev/null
                    mkdir -p /var/cache/kordex/artifacts
                    chmod 0755 /var/cache/kordex /var/cache/kordex/artifacts
                    python3 /mnt/repo/scripts/install-offline-package-artifacts.py /mnt/work/offline-pkg-policy.json /mnt/work/offline-pkg-valid.tar >/tmp/staged.out
                    rm -rf /var/cache/kordex/artifacts/*
                    if python3 /mnt/repo/scripts/install-offline-package-artifacts.py /mnt/work/offline-pkg-policy.json /mnt/work/offline-pkg-tampered.tar >/dev/null 2>&1; then
                      echo "tampered offline package was unexpectedly accepted" >&2
                      exit 1
                    fi
                    echo "ANSIBLE_EE_AND_OFFLINE_PACKAGE_ARTIFACTS_VERIFIED=true"
                    """
                )
                ee_res = subprocess.run(
                    [
                        "podman", "run", "--rm", "--network=none", "--user", "0:0",
                        "-v", f"{REPO_ROOT}:/mnt/repo:ro,z",
                        "-v", f"{work}:/mnt/work:ro,z",
                        "localhost/kordex-ansible-ee:m3-takeover-review",
                        "sh", "-c", ee_cmd,
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(ee_res.returncode, 0, msg=f"ansible-ee offline test failed:\n{ee_res.stdout}\n{ee_res.stderr}")
                self.assertIn("ANSIBLE_EE_AND_OFFLINE_PACKAGE_ARTIFACTS_VERIFIED=true", ee_res.stdout)

            # 14. Honest boundary assertion: never claim full platform qualification or genuine signed release inputs!
            summary = {
                "networkBoundary": "podman internal network; internal API/webhook communication allowed; external IP, DNS, and registry access denied",
                "admissionTLS": "service DNS SAN verified against dedicated CA; actual API-server webhook call denied agent Lease takeover",
                "exercisedComponents": [
                    "registry:2",
                    "postgres:17",
                    "etcd+kube-apiserver",
                    "control-plane",
                    "kordex-agent",
                    "kordex-operator",
                    "kordex-trust-state",
                    "kordex-replay-registry",
                    "loopback-test-witness",
                    "dashboard",
                    *(["ansible-ee", "offline-package-stager"] if has_ee_image else []),
                    *(["kordex-recovery-signer"] if has_recovery_signer else []),
                ],
                "recoverySignerPresentOnBranch": has_recovery_signer,
                "genuineSignedReleaseArtifactsProvided": False,
                "platformAirGapQualified": False,
                "m3QualificationComplete": False,
            }
            self.assertFalse(summary["genuineSignedReleaseArtifactsProvided"])
            self.assertFalse(summary["platformAirGapQualified"])
            self.assertFalse(summary["m3QualificationComplete"])
            save_evidence("offline-runtime-summary.json", (json.dumps({
                **summary,
                "completed": True,
                "networkIP": anchor_ip,
                "admissionCAFileSha256": hashlib.sha256(admission_ca.read_bytes()).hexdigest(),
                "admissionServingCertificateSha256": hashlib.sha256(admission_server_cert.read_bytes()).hexdigest(),
                "admissionServingDNS": admission_service_dns,
                "externalPublicDNSDenied": True,
                "externalRegistryDNSDenied": True,
                "externalPublicIPTCPDenied": True,
                "operatorAdmissionTLSVerified": True,
                "agentLeaseHolderMutationDeniedByAPIServer": True,
            }, sort_keys=True, indent=2) + "\n").encode())


if __name__ == "__main__":
    unittest.main()
