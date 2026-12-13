#!/usr/bin/env python3
"""Regression tests for KORDEX Installer Preflight and Artifact Validation.

Covers valid static/live configurations plus all 13 recurring GCP deployment
failure scenarios, including synthetic credential-canary redaction.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import io
import json
import os
import socket
import subprocess
import tempfile
import threading
import tarfile
import urllib.request
import unittest
from pathlib import Path

from scripts import kordex_install_preflight as preflight

DIGEST_A = "sha256:" + ("a" * 64)
DIGEST_B = "sha256:" + ("b" * 64)
DIGEST_WRONG = "sha256:" + ("f" * 64)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _create_valid_fixture(root: Path) -> dict[str, Path]:
    pkg = root / "pkg"
    overlay = root / "overlay"
    (pkg / "sql").mkdir(parents=True)
    (pkg / "bin").mkdir(parents=True)
    (pkg / "oci" / "kordex-control-plane").mkdir(parents=True)
    (pkg / "oci" / "kordex-agent").mkdir(parents=True)
    (pkg / "charts" / "kordex" / "templates").mkdir(parents=True)
    (pkg / "kustomize").mkdir(parents=True)
    overlay.mkdir(parents=True)

    grants = pkg / "sql" / "postgres-runtime-grants.sql"
    grants.write_text("GRANT SELECT ON ALL TABLES IN SCHEMA public TO kordex_runtime;\n", encoding="utf-8")

    helper = pkg / "bin" / "kordex-bootstrap"
    helper.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")

    (pkg / "oci" / "kordex-control-plane" / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": [{"digest": DIGEST_A}]}), encoding="utf-8"
    )
    (pkg / "oci" / "kordex-agent" / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": [{"digest": DIGEST_B}]}), encoding="utf-8"
    )
    (pkg / "charts" / "kordex" / "Chart.yaml").write_text("apiVersion: v2\nname: kordex\nversion: 0.1.0\n", encoding="utf-8")
    (pkg / "charts" / "kordex" / "values.yaml").write_text("global:\n  registry: registry.internal:5000\n", encoding="utf-8")
    (pkg / "kustomize" / "kustomization.yaml").write_text("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n", encoding="utf-8")

    manifest = {
        "sourceIdentity": "67323af1d6348b90b5ba63a249675e5336279b84",
        "architectures": ["linux/amd64"],
        "requiredSqlFiles": ["sql/postgres-runtime-grants.sql"],
        "requiredBootstrapHelpers": ["bin/kordex-bootstrap"],
        "images": [
            {"name": "kordex-control-plane", "digest": DIGEST_A, "ociPath": "oci/kordex-control-plane"},
            {"name": "kordex-agent", "digest": DIGEST_B, "ociPath": "oci/kordex-agent"},
        ],
    }
    manifest_path = pkg / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    sums = [
        f"{_sha256(path)}  {path.relative_to(pkg).as_posix()}"
        for path in sorted(p for p in pkg.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
    ]
    (pkg / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")

    (overlay / "deployment.yaml").write_text(
        f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: kordex-agent
spec:
  template:
    metadata:
      labels:
        app.kubernetes.io/name: kordex-agent
    spec:
      containers:
        - name: agent
          image: registry.internal:5000/kordex/kordex-agent@{DIGEST_B}
          env:
            - name: KORDEX_RELAY_URL
              value: https://relay.internal:8443
---
apiVersion: v1
kind: Service
metadata:
  name: kordex-relay
spec:
  ports:
    - name: https
      port: 8443
      targetPort: 8443
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: kordex-agent-egress
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: kordex-agent
""",
        encoding="utf-8",
    )

    enroll_cfg = root / "enrollment.json"
    enroll_cfg.write_text(
        json.dumps(
            {
                "registrationId": "reg-active-1111",
                "registrationState": "NeverEnrolled",
                "relayIdentityEnabled": True,
                "enrollmentAuthorizationState": "Valid",
                "clusterUid": "k8s-uid-fresh-001",
                "existingActiveClusterUids": ["k8s-uid-other-999"],
                "retiredRegistrationIds": ["reg-retired-9999"],
                "abandonedRegistrationIds": ["reg-abandoned-8888"],
                "revokedRegistrationIds": ["reg-revoked-7777"],
            }
        ),
        encoding="utf-8",
    )

    lease = root / "lease.yaml"
    lease.write_text(
        """apiVersion: coordination.k8s.io/v1
kind: Lease
metadata:
  name: kordex-connection
  annotations:
    kordex.io/registration-id: reg-active-1111
spec:
  holderIdentity: reg-active-1111
""",
        encoding="utf-8",
    )

    # Generate a real valid self-signed cert (valid 30 days)
    cert = root / "valid.crt"
    key = root / "valid.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "30",
            "-nodes",
            "-subj",
            "/CN=registry.internal",
        ],
        check=True,
        capture_output=True,
    )

    return {
        "pkg": pkg,
        "overlay": overlay,
        "enrollment": enroll_cfg,
        "lease": lease,
        "cert": cert,
    }


def _generate_expired_cert(root: Path) -> Path:
    """Create a real X.509 certificate whose notAfter is in the past."""
    ca_key = root / "ca.key"
    ca_crt = root / "ca.crt"
    leaf_key = root / "exp.key"
    leaf_csr = root / "exp.csr"
    leaf_crt = root / "exp.crt"
    db_index = root / "index.txt"
    db_serial = root / "serial"
    db_index.write_text("", encoding="utf-8")
    db_serial.write_text("1000\n", encoding="utf-8")
    ca_conf = root / "ca.cnf"
    ca_conf.write_text(
        f"""[ ca ]
default_ca = CA_default
[ CA_default ]
dir = {root}
database = {db_index}
new_certs_dir = {root}
certificate = {ca_crt}
serial = {db_serial}
private_key = {ca_key}
default_md = sha256
policy = policy_any
[ policy_any ]
commonName = supplied
""",
        encoding="utf-8",
    )
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "30", "-nodes", "-subj", "/CN=test-ca"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "req", "-new", "-newkey", "rsa:2048", "-keyout", str(leaf_key), "-out", str(leaf_csr), "-nodes", "-subj", "/CN=expired.internal"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "ca",
            "-batch",
            "-config",
            str(ca_conf),
            "-in",
            str(leaf_csr),
            "-out",
            str(leaf_crt),
            "-startdate",
            "20200101000000Z",
            "-enddate",
            "20210101000000Z",
        ],
        check=True,
        capture_output=True,
    )
    return leaf_crt


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = preflight.main(argv)
    return rc, buf.getvalue()


class TestKordexInstallPreflight(unittest.TestCase):
    def _base_static_args(self, fx: dict[str, Path], as_json: bool = False) -> list[str]:
        args = [
            "static",
            "--package-dir",
            str(fx["pkg"]),
            "--overlay-dir",
            str(fx["overlay"]),
            "--expected-registry",
            "registry.internal:5000",
            "--cert",
            str(fx["cert"]),
            "--enrollment-config",
            str(fx["enrollment"]),
            "--lease-file",
            str(fx["lease"]),
            "--expected-relay-port",
            "8443",
        ]
        if as_json:
            args.append("--json")
        return args

    def test_valid_static_human_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 0, out)
            self.assertIn("Summary: PASS", out)

            rc_j, out_j = _run_cli(self._base_static_args(fx, as_json=True))
            self.assertEqual(rc_j, 0, out_j)
            data = json.loads(out_j)
            self.assertEqual(data["verdict"], "PASS")
            self.assertEqual(data["counts"]["error"], 0)

    def test_official_community_release_manifest_is_supported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            package = root / "customer-artifact"
            (package / "tools").mkdir(parents=True)
            (package / "charts").mkdir()
            (package / "installers").mkdir()
            grants = package / "tools" / "postgres-runtime-grants.sql"
            grants.write_text("GRANT SELECT ON ALL TABLES IN SCHEMA public TO kordex_runtime;\n", encoding="utf-8")
            helper = package / "tools" / "seed_agent_identity_secret.py"
            helper.write_text("#!/usr/bin/env python3\nraise SystemExit(0)\n", encoding="utf-8")
            chart = package / "charts" / "kordex-hub-1.2.3.tgz"
            with tarfile.open(chart, "w:gz") as archive:
                for name in ("kordex/Chart.yaml", "kordex/values.yaml", "kordex/templates/deployment.yaml"):
                    payload = b"chart fixture\n"
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
            kustomize = package / "installers" / "kustomize-community-v1.2.3.tar.gz"
            with tarfile.open(kustomize, "w:gz") as archive:
                for name in (
                    "kustomize/README.md",
                    "kustomize/base/namespaces.yaml",
                    "kustomize/overlays/self-managed/kustomization.yaml",
                ):
                    payload = b"customer installer fixture\n"
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
            hub_kustomize = package / "installers" / "kustomize-hub-v1.2.3.tar.gz"
            with tarfile.open(hub_kustomize, "w:gz") as archive:
                for name in (
                    "hub/overlays/self-hosted/kustomization.yaml",
                    "hub/tools/postgres-runtime-grants.sql",
                ):
                    payload = b"hub installer fixture\n"
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
            payload_files = sorted(
                path for path in package.rglob("*")
                if path.is_file() and path.name not in ("release-manifest.json", "SHA256SUMS")
            )
            manifest_path = package / "release-manifest.json"
            manifest_path.write_text(json.dumps({
                "schemaVersion": 1,
                "release": "Kordex Community",
                "releaseTag": "v1.2.3",
                "sourceRevision": "67323af1d6348b90b5ba63a249675e5336279b84",
                "architecture": "linux/amd64",
                "components": [{
                    "component": "kordex-agent",
                    "image": "registry.internal/kordex-agent",
                    "digest": DIGEST_B,
                    "helmChart": "charts/kordex-hub-1.2.3.tgz",
                }],
                "installers": {
                    "helmCharts": ["charts/kordex-hub-1.2.3.tgz"],
                    "kustomize": "installers/kustomize-community-v1.2.3.tar.gz",
                    "hubKustomize": "installers/kustomize-hub-v1.2.3.tar.gz",
                },
                "tools": {
                    "seed_agent_identity_secret": {"path": "tools/seed_agent_identity_secret.py"},
                },
                "files": {
                    path.relative_to(package).as_posix(): _sha256(path)
                    for path in payload_files
                },
            }, indent=2), encoding="utf-8")
            checksum_files = [*payload_files, manifest_path]
            (package / "SHA256SUMS").write_text(
                "".join(f"{_sha256(path)}  {path.relative_to(package).as_posix()}\n" for path in checksum_files),
                encoding="ascii",
            )

            results = preflight.check_artifact_integrity(package, "linux/amd64")
            errors = [r for r in results if r.status == "ERROR"]
            self.assertEqual(errors, [], "\n".join(f"{r.check_id}: {r.summary}" for r in errors))
            self.assertIn("artifact.helm.release_chart", [r.check_id for r in results])
            self.assertIn("artifact.kustomize.release_archive", [r.check_id for r in results])
            self.assertIn("artifact.kustomize.archive_structure", [r.check_id for r in results])
            self.assertIn("artifact.kustomize.hub_archive_structure", [r.check_id for r in results])

            with tarfile.open(kustomize, "w:gz") as archive:
                for name in (
                    "kustomize/README.md",
                    "kustomize/base/namespaces.yaml",
                    "kustomize/overlays/self-managed/kustomization.yaml",
                ):
                    payload = b"customer installer fixture\n"
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
                link = tarfile.TarInfo("kustomize/tools/external-link")
                link.type = tarfile.SYMTYPE
                link.linkname = "../../outside"
                archive.addfile(link)
            sums = package / "SHA256SUMS"
            rows = sums.read_text(encoding="ascii").splitlines()
            rows = [f"{_sha256(kustomize)}  installers/{kustomize.name}" if row.endswith(
                f"installers/{kustomize.name}") else row for row in rows]
            sums.write_text("\n".join(rows) + "\n", encoding="ascii")
            rejected = preflight.check_artifact_integrity(package, "linux/amd64")
            archive_errors = [r for r in rejected if r.check_id == "artifact.kustomize.archive_structure" and r.status == "ERROR"]
            self.assertEqual(len(archive_errors), 1)

    def test_official_manifest_digest_pins_are_used(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            package = root / "package"
            package.mkdir()
            (package / "release-manifest.json").write_text(json.dumps({
                "sourceRevision": "commit",
                "architecture": "linux/amd64",
                "components": [{"component": "kordex-agent", "image": "registry.internal/kordex-agent",
                                "digest": DIGEST_B, "helmChart": "charts/kordex-agent.tgz"}],
                "installers": {"helmCharts": ["charts/kordex-agent.tgz"],
                               "kustomize": "installers/kustomize.tar.gz",
                               "hubKustomize": "installers/kustomize-hub.tar.gz"},
            }), encoding="utf-8")
            overlay = root / "overlay"
            overlay.mkdir()
            (overlay / "deployment.yaml").write_text(
                f"image: registry.internal/kordex-agent@{DIGEST_WRONG}\n", encoding="utf-8"
            )
            results = preflight.check_registry_and_overlay_pins(package, overlay, "registry.internal")
            mismatch = [r for r in results if r.check_id == "registry.image_digest_pin"]
            self.assertEqual(len(mismatch), 1)
            self.assertEqual(mismatch[0].status, "ERROR")

    def test_relative_package_directory_is_validated_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            previous = Path.cwd()
            try:
                os.chdir(Path(td))
                results = preflight.check_artifact_integrity(Path("pkg"), "linux/amd64")
            finally:
                os.chdir(previous)
            self.assertFalse(any(r.status == "ERROR" for r in results),
                             "\n".join(f"{r.check_id}: {r.summary}" for r in results if r.status == "ERROR"))

    def test_stale_ip_in_kustomize_new_name_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            overlay_file = fx["overlay"] / "kustomization.yaml"
            overlay_file.write_text(
                """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
images:
  - name: kordex/kordex-agent
    newName: 10.82.0.2:5000/kordex-agent
    digest: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
""",
                encoding="utf-8",
            )
            results = preflight.check_registry_and_overlay_pins(
                fx["pkg"], fx["overlay"], "registry.internal:5000"
            )
            stale = next(r for r in results if r.check_id == "registry.stale_ip")
            self.assertEqual(stale.status, "ERROR")
            self.assertIn("10.82.0.2", stale.actual)

    def test_json_image_fields_are_checked_for_digest_pins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            (fx["overlay"] / "deployment.json").write_text(
                json.dumps({"kind": "Pod", "spec": {"containers": [{
                    "name": "agent", "image": f"registry.internal/kordex-agent@{DIGEST_WRONG}"
                }]}}),
                encoding="utf-8",
            )
            results = preflight.check_registry_and_overlay_pins(
                fx["pkg"], fx["overlay"], "registry.internal:5000"
            )
            pins = next(r for r in results if r.check_id == "registry.image_digest_pin")
            self.assertEqual(pins.status, "ERROR")

    def test_official_manifest_requires_both_supported_kustomize_archives(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            package = Path(td) / "package"
            package.mkdir()
            manifest_path = package / "release-manifest.json"
            manifest_path.write_text(json.dumps({
                "sourceRevision": "commit",
                "architecture": "linux/amd64",
                "components": [{"component": "kordex-agent", "image": "registry.internal/kordex-agent",
                                "digest": DIGEST_B, "helmChart": "charts/kordex-agent.tgz"}],
                "installers": {"helmCharts": ["charts/kordex-agent.tgz"],
                               "kustomize": "installers/kustomize.tar.gz"},
            }), encoding="utf-8")
            manifest, _, error = preflight._load_package_manifest(package)
            self.assertIsNone(manifest)
            self.assertIn("Hub Kustomize", error or "")

    def test_same_origin_redirect_policy_rejects_origin_change_and_downgrade(self) -> None:
        handler = preflight._SameOriginRedirectHandler()
        request = urllib.request.Request("https://registry.internal/v2/")
        self.assertIsNone(handler.redirect_request(
            request, None, 302, "Found", {}, "http://registry.internal/v2/"
        ))
        self.assertIsNone(handler.redirect_request(
            request, None, 302, "Found", {}, "https://other.internal/v2/"
        ))

    def test_manifest_package_paths_reject_traversal_and_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            outside = Path(td) / "outside.sql"
            outside.write_text("not in package\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                preflight._safe_package_path(fx["pkg"], "../outside.sql")
            link = fx["pkg"] / "sql" / "external.sql"
            link.symlink_to(outside)
            with self.assertRaises(ValueError):
                preflight._safe_package_path(fx["pkg"], "sql/external.sql")

    def test_checksum_manifest_requires_all_files_and_accepts_uppercase_hex(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            sums = fx["pkg"] / "SHA256SUMS"
            rows = sums.read_text(encoding="utf-8").splitlines()
            digest, path = rows[0].split(None, 1)
            rows[0] = f"{digest.upper()}  {path.strip()}"
            sums.write_text("\n".join(rows) + "\n", encoding="utf-8")
            results = preflight.check_artifact_integrity(fx["pkg"], "linux/amd64")
            self.assertFalse(any(r.check_id == "artifact.checksums" and r.status == "ERROR" for r in results))

            sums.write_text("\n".join(rows[1:]) + "\n", encoding="utf-8")
            results = preflight.check_artifact_integrity(fx["pkg"], "linux/amd64")
            checksum = next(r for r in results if r.check_id == "artifact.checksums")
            self.assertEqual(checksum.status, "ERROR")
            self.assertIn("not covered", checksum.actual)

    def test_kustomize_image_pins_pair_sibling_digest_and_match_exact_component(self) -> None:
        text = """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
images:
  - name: kordex/agent
    newName: registry.internal/acme/kordex-agent
    digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  - name: monitoring/agent
    newName: registry.internal/acme/monitoring-agent
    digest: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
"""
        entries = preflight._kustomize_image_entries(text)
        self.assertEqual(entries[0][0], "registry.internal/acme/kordex-agent")
        self.assertEqual(entries[0][1], "sha256:" + "a" * 64)
        self.assertFalse(preflight._image_matches_component(entries[1][0], "agent"))

    def test_network_policy_reads_only_spec_pod_selector_and_warns_without_workloads(self) -> None:
        raw = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: selector-order
spec:
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: unrelated
  podSelector:
    matchLabels:
      app: kordex-agent
"""
        self.assertEqual(preflight._extract_network_policy_pod_selector(raw), {"app": "kordex-agent"})

    def test_empty_network_policy_selector_is_not_confused_by_nested_peer_selector(self) -> None:
        raw = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: all-pods
spec:
  podSelector: {}
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: nonexistent
"""
        self.assertEqual(preflight._extract_network_policy_pod_selector(raw), {})

    def test_network_policy_without_workloads_warns_instead_of_claiming_match(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            overlay = Path(td)
            (overlay / "netpol.yaml").write_text("""apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: isolated
spec:
  podSelector:
    matchLabels:
      app: kordex
  policyTypes: [Egress]
""", encoding="utf-8")
            result = preflight.check_network_manifests(overlay)
            selector = next(item for item in result if item.check_id == "network.netpol_selector")
            self.assertEqual(selector.status, "WARN")

    def test_partial_network_policy_patch_warns_for_rendered_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            overlay = Path(td)
            (overlay / "operator-admission-ingress.patch.yaml").write_text("""apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: operator-admission
spec:
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: kubernetes-api
""", encoding="utf-8")
            result = preflight.check_network_manifests(overlay)
            selector = next(item for item in result if item.check_id == "network.netpol_selector")
            self.assertEqual(selector.status, "WARN")
            self.assertIn("rendered-manifest", selector.summary)

    def test_stale_registry_ip_scan_ignores_cluster_service_ips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            (fx["overlay"] / "service.yaml").write_text("""apiVersion: v1
kind: Service
metadata:
  name: kube-dns
spec:
  clusterIP: 10.43.0.1
""", encoding="utf-8")
            (fx["overlay"] / "deployment.yaml").write_text(
                f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: agent\nspec:\n  containers:\n  - name: agent\n    image: 10.82.0.2:5000/kordex-agent@{DIGEST_B}\n",
                encoding="utf-8",
            )
            result = preflight.check_registry_and_overlay_pins(
                fx["pkg"], fx["overlay"], "registry.kordex.test"
            )
            stale = next(item for item in result if item.check_id == "registry.stale_ip")
            self.assertEqual(stale.status, "ERROR")
            self.assertIn("10.82.0.2", stale.actual)
            self.assertNotIn("10.43.0.1", stale.actual)

    def test_network_policy_unsupported_selector_fails_closed(self) -> None:
        raw = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: expressions
spec:
  podSelector:
    matchExpressions:
    - key: app
      operator: In
      values: [kordex]
"""
        self.assertIsNone(preflight._extract_network_policy_pod_selector(raw))

    def test_live_preflight_rejects_embedded_url_credentials_and_invalid_inputs(self) -> None:
        results = preflight.run_live_checks(
            registry_url="https://safe-user:CANARY_REGISTRY_PASSWORD@registry.invalid",
            ca_bundle=None,
            oidc_issuer="https://alice:CANARY_OIDC_PASSWORD@issuer.invalid/realm",
            postgres_endpoint="postgres://db.internal:notaport/db",
        )
        rendered = preflight.format_json("live", results)
        self.assertNotIn("CANARY_REGISTRY_PASSWORD", rendered)
        self.assertNotIn("CANARY_OIDC_PASSWORD", rendered)
        ids = {result.check_id: result for result in results}
        self.assertEqual(ids["live.registry.url"].status, "ERROR")
        self.assertEqual(ids["live.oidc.url"].status, "ERROR")
        self.assertEqual(ids["live.postgres.endpoint"].status, "ERROR")

    def test_live_preflight_validates_explicit_ca_and_ipv6_endpoint_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            invalid_ca = Path(td) / "invalid-ca.pem"
            invalid_ca.write_text("not a certificate\n", encoding="ascii")
            results = preflight.run_live_checks(
                registry_url="https://registry.invalid:5443",
                ca_bundle=invalid_ca,
                oidc_issuer="file://issuer.invalid/realm",
                postgres_endpoint="postgresql://[::1]:5432/kordex",
                timeout_sec=0.01,
            )
            ids = {result.check_id: result for result in results}
            self.assertEqual(ids["live.tls.ca_bundle"].status, "ERROR")
            self.assertEqual(ids["live.oidc.url"].status, "ERROR")
            self.assertNotIn("live.postgres.endpoint", ids)

    def test_empty_architecture_checksum_and_oci_manifests_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            manifest_path = fx["pkg"] / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["architectures"] = []
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            (fx["pkg"] / "SHA256SUMS").write_text("# empty\n", encoding="ascii")
            (fx["pkg"] / "oci/kordex-agent/index.json").write_text(
                json.dumps({"schemaVersion": 2, "manifests": []}), encoding="utf-8"
            )
            results = preflight.check_artifact_integrity(fx["pkg"], "linux/amd64")
            errors = {(item.check_id, item.status) for item in results}
            self.assertIn(("artifact.architecture", "ERROR"), errors)
            self.assertIn(("artifact.checksums", "ERROR"), errors)
            self.assertIn(("artifact.oci.index", "ERROR"), errors)

    def test_helm_release_archive_is_validated_and_requires_chart_contents(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            package = root / "package"
            (package / "charts").mkdir(parents=True)
            (package / "tools").mkdir()
            (package / "tools/postgres-runtime-grants.sql").write_text("-- grants\n")
            (package / "tools/seed_agent_identity_secret.py").write_text("# helper\n")
            chart = package / "charts/bad.tgz"
            chart.write_bytes(b"not a tar archive")
            (package / "release-manifest.json").write_text(json.dumps({
                "schemaVersion": 1, "release": "Kordex Community", "releaseTag": "v1.2.3",
                "sourceRevision": "commit", "architecture": "linux/amd64",
                "components": [{"component": "agent", "image": "registry.invalid/agent",
                                 "digest": DIGEST_A, "helmChart": "charts/bad.tgz"}],
                "installers": {"helmCharts": ["charts/bad.tgz"], "kustomize": "../escape.tar.gz",
                               "hubKustomize": "../escape-hub.tar.gz"},
            }), encoding="utf-8")
            results = preflight.check_artifact_integrity(package, "linux/amd64")
            self.assertIn("artifact.helm.archive_structure", [r.check_id for r in results])
            self.assertTrue(any(r.check_id == "artifact.helm.archive_structure" and r.status == "ERROR" for r in results))
            self.assertTrue(any(r.check_id == "artifact.kustomize.release_archive" and r.status == "ERROR" for r in results))

    def test_missing_overlay_and_zero_scanned_image_pins_do_not_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            missing = Path(td) / "absent-overlay"
            results = preflight.check_registry_and_overlay_pins(fx["pkg"], missing, "registry.internal:5000")
            self.assertTrue(any(r.check_id == "registry.overlay.exists" and r.status == "ERROR" for r in results))
            empty = Path(td) / "empty-overlay"
            empty.mkdir()
            results = preflight.check_registry_and_overlay_pins(fx["pkg"], empty, "registry.internal:5000")
            self.assertTrue(any(r.check_id == "registry.image_digest_pin" and r.status == "ERROR" for r in results))

    def test_empty_registration_id_and_lease_mismatches_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            cfg = json.loads(fx["enrollment"].read_text(encoding="utf-8"))
            cfg["registrationId"] = ""
            fx["enrollment"].write_text(json.dumps(cfg), encoding="utf-8")
            results = preflight.check_enrollment_and_lease(fx["enrollment"], fx["overlay"], fx["lease"])
            self.assertTrue(any(r.check_id == "enrollment.config.required_fields" and r.status == "ERROR" for r in results))

            cfg["registrationId"] = "reg-1"
            fx["enrollment"].write_text(json.dumps(cfg), encoding="utf-8")
            fx["lease"].write_text(json.dumps({"kind": "Lease", "metadata": {"annotations": {
                "kordex.io/registration-id": "reg-10"}}, "spec": {"holderIdentity": "foreign-reg-1-old"}}))
            results = preflight.check_enrollment_and_lease(fx["enrollment"], fx["overlay"], fx["lease"])
            self.assertTrue(any(r.check_id == "enrollment.protected_lease_conflict" and r.status == "ERROR" for r in results))

            results = preflight.check_enrollment_and_lease(fx["enrollment"], fx["overlay"], fx["lease"].parent / "missing.yaml")
            self.assertTrue(any(r.check_id == "enrollment.protected_lease_conflict" and r.status == "ERROR" for r in results))

    def test_extracted_official_kustomize_profile_is_recognized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            kustomize = fx["pkg"] / "kustomize"
            root_manifest = kustomize / "kustomization.yaml"
            target = kustomize / "overlays" / "self-managed" / "kustomization.yaml"
            target.parent.mkdir(parents=True)
            root_manifest.rename(target)
            results = preflight.check_artifact_integrity(fx["pkg"], "linux/amd64")
            completeness = [r for r in results if r.check_id == "artifact.kustomize.completeness"]
            self.assertEqual(len(completeness), 1)
            self.assertEqual(completeness[0].status, "PASS")

    def test_01_stale_registry_ip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            dep = fx["overlay"] / "deployment.yaml"
            dep.write_text(dep.read_text(encoding="utf-8").replace("registry.internal:5000", "10.128.0.42:5000"), encoding="utf-8")
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("registry.stale_ip", out)
            self.assertIn("10.128.0.42", out)

    def test_02_incorrect_image_digest_pin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            dep = fx["overlay"] / "deployment.yaml"
            dep.write_text(dep.read_text(encoding="utf-8").replace(DIGEST_B, DIGEST_WRONG), encoding="utf-8")
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("registry.image_digest_pin", out)
            self.assertIn("Expected:", out)
            self.assertIn("Action:", out)

    def test_03_missing_oci_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            (fx["pkg"] / "oci" / "kordex-agent" / "index.json").unlink()
            (fx["pkg"] / "oci" / "kordex-agent").rmdir()
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("artifact.oci.payload", out)

    def test_04_missing_grants_sql(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            (fx["pkg"] / "sql" / "postgres-runtime-grants.sql").unlink()
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("artifact.sql.required", out)

    def test_05_missing_bootstrap_helper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            (fx["pkg"] / "bin" / "kordex-bootstrap").unlink()
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("artifact.bootstrap.helper", out)

    def test_06_retired_registration_embedded_in_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            (fx["overlay"] / "config.yaml").write_text("clusterId: reg-retired-9999\n", encoding="utf-8")
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("enrollment.overlay_retired_id", out)

    def test_07_disabled_relay_identity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            cfg = json.loads(fx["enrollment"].read_text(encoding="utf-8"))
            cfg["relayIdentityEnabled"] = False
            fx["enrollment"].write_text(json.dumps(cfg), encoding="utf-8")
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("enrollment.relay_identity", out)

    def test_08_expired_tls_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fx = _create_valid_fixture(root)
            fx["cert"] = _generate_expired_cert(root)
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("tls.cert.expired", out)

    def test_09_incorrect_relay_port(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            dep = fx["overlay"] / "deployment.yaml"
            dep.write_text(dep.read_text(encoding="utf-8").replace("port: 8443", "port: 9443"), encoding="utf-8")
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("network.relay_port", out)

    def test_10_networkpolicy_selector_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            dep = fx["overlay"] / "deployment.yaml"
            dep.write_text(
                dep.read_text(encoding="utf-8").replace(
                    "matchLabels:\n      app.kubernetes.io/name: kordex-agent",
                    "matchLabels:\n      app.kubernetes.io/name: kordex-wrong-selector",
                ),
                encoding="utf-8",
            )
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("network.netpol_selector", out)

    def test_11_protected_lease_foreign_registration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            fx["lease"].write_text(
                fx["lease"].read_text(encoding="utf-8").replace("reg-active-1111", "reg-foreign-deadbeef"),
                encoding="utf-8",
            )
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("enrollment.protected_lease_conflict", out)

    def test_12_revoked_enrollment_authorization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            cfg = json.loads(fx["enrollment"].read_text(encoding="utf-8"))
            cfg["enrollmentAuthorizationState"] = "Revoked"
            fx["enrollment"].write_text(json.dumps(cfg), encoding="utf-8")
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("enrollment.authorization", out)

    def test_enrollment_config_missing_security_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            cfg = json.loads(fx["enrollment"].read_text(encoding="utf-8"))
            for field in ("registrationState", "relayIdentityEnabled", "enrollmentAuthorizationState", "revokedRegistrationIds"):
                cfg.pop(field)
            fx["enrollment"].write_text(json.dumps(cfg), encoding="utf-8")
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("enrollment.config.required_fields", out)
            self.assertNotIn("state (NeverEnrolled) is eligible", out)

    def test_enrollment_config_unknown_states_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _create_valid_fixture(Path(td))
            cfg = json.loads(fx["enrollment"].read_text(encoding="utf-8"))
            cfg["registrationState"] = "Unknown"
            cfg["enrollmentAuthorizationState"] = "Unknown"
            fx["enrollment"].write_text(json.dumps(cfg), encoding="utf-8")
            rc, out = _run_cli(self._base_static_args(fx))
            self.assertEqual(rc, 1)
            self.assertIn("enrollment.registration_state", out)
            self.assertIn("enrollment.authorization", out)

    def test_13_sensitive_credential_canary_redaction(self) -> None:
        bearer_canary = "CANARY_BEARER_SECRET_9876543210"
        enr_canary = "kordex_enr_CANARY_ENROLL_TOKEN_11223344"
        pg_pw_canary = "CANARY_PG_SUPERSECRET_5566"
        priv_key_canary = "-----BEGIN PRIVATE KEY-----\nMIIECANARYPRIVATEKEYDATA\n-----END PRIVATE KEY-----"

        sample_result = preflight.CheckResult(
            check_id="canary.test",
            domain="enrollment",
            status="ERROR",
            summary=f"Auth failed with Bearer {bearer_canary} and token={enr_canary}",
            actual=f"postgres://kordex:{pg_pw_canary}@127.0.0.1:5432/kordex key={priv_key_canary}",
            action="Rotate credentials",
        )
        human = preflight.format_human([sample_result])
        as_json = preflight.format_json("static", [sample_result])
        for output in (human, as_json):
            for canary in (bearer_canary, enr_canary, pg_pw_canary, "MIIECANARYPRIVATEKEYDATA"):
                self.assertNotIn(canary, output)
            self.assertIn("[REDACTED", output)

    def test_live_mode_local_mock_endpoints(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/v2/":
                    self.send_response(200)
                    self.end_headers()
                elif self.path == "/realms/kordex/.well-known/openid-configuration":
                    body = json.dumps({"issuer": "http://127.0.0.1/realms/kordex", "jwks_uri": "http://127.0.0.1/jwks"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, fmt: str, *args: object) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            rc, out = _run_cli(
                [
                    "live",
                    "--registry-url",
                    f"http://127.0.0.1:{port}",
                    "--oidc-issuer",
                    f"http://127.0.0.1:{port}/realms/kordex",
                    "--postgres-endpoint",
                    f"postgres://kordex:CANARY_LIVE_PG_PW@127.0.0.1:{port}/kordex",
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, out)
            self.assertNotIn("CANARY_LIVE_PG_PW", out)
            payload = json.loads(out)
            self.assertEqual(payload["verdict"], "PASS")
            ids = {c["check_id"] for c in payload["checks"]}
            self.assertTrue({"live.registry.dns", "live.registry.http", "live.oidc.discovery", "live.postgres.tcp"} <= ids)
        finally:
            server.shutdown()
            server.server_close()

    def test_live_oidc_discovery_response_is_size_bounded(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b"{" + (b"x" * (preflight.MAX_OIDC_DISCOVERY_BYTES + 8)) + b"}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            results = preflight.run_live_checks(
                registry_url=None,
                ca_bundle=None,
                oidc_issuer=f"http://127.0.0.1:{port}/realms/kordex",
                postgres_endpoint=None,
                timeout_sec=2,
            )
            discovery = next(r for r in results if r.check_id == "live.oidc.discovery")
            self.assertEqual(discovery.status, "ERROR")
            self.assertIn("1 MiB limit", discovery.actual)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
