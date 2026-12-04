"""End-to-end tests for the portable M3 reference trust-state service and installed wheel adapter."""

from __future__ import annotations

import datetime as dt
import base64
import hashlib
import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
ADAPTER_PKG_DIR = REPO_ROOT / "integrations" / "m3-trust-state-adapter"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import m3_customer_trust as customer_trust  # noqa: E402
import m3_trust_state as trust_state  # noqa: E402
import m3_trust_state_conformance as conformance  # noqa: E402
from tests.infrastructure.m3_test_witness import TestRecoveryWitness  # noqa: E402


def _openssl(*args: str, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        input=input_bytes,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout


def _generate_ed25519_pair(directory: Path, name: str) -> tuple[Path, Path, bytes, str]:
    priv = directory / f"{name}.key.pem"
    pub = directory / f"{name}.pub.pem"
    _openssl("genpkey", "-algorithm", "ED25519", "-out", str(priv))
    os.chmod(priv, 0o600)
    _openssl("pkey", "-in", str(priv), "-pubout", "-out", str(pub))
    os.chmod(pub, 0o644)
    pub_bytes = pub.read_bytes()
    return priv, pub, pub_bytes, customer_trust.fingerprint(pub_bytes)


def _sign_ed25519(priv_path: Path, payload: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="kordex-sign-") as td:
        in_path = Path(td) / "in.bin"
        out_path = Path(td) / "out.sig"
        in_path.write_bytes(payload)
        _openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(priv_path), "-in", str(in_path), "-out", str(out_path))
        return out_path.read_bytes()


def _verify_ed25519(pub_path: Path, payload: bytes, signature: bytes) -> None:
    with tempfile.TemporaryDirectory(prefix="kordex-verify-") as td:
        in_path = Path(td) / "in.bin"
        sig_path = Path(td) / "sig.bin"
        in_path.write_bytes(payload)
        sig_path.write_bytes(signature)
        subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(pub_path), "-in", str(in_path), "-sigfile", str(sig_path)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )


def _generate_mtls_pki(directory: Path) -> dict[str, Path]:
    ca_key = directory / "ca.key.pem"
    ca_cert = directory / "ca.cert.pem"
    _openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(ca_key), "-out", str(ca_cert),
        "-days", "2", "-subj", "/CN=kordex-test-ca",
    )
    os.chmod(ca_key, 0o600)
    os.chmod(ca_cert, 0o644)

    srv_key = directory / "server.key.pem"
    srv_csr = directory / "server.csr.pem"
    srv_cert = directory / "server.cert.pem"
    srv_ext = directory / "server.ext"
    srv_ext.write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
    _openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=localhost",
    )
    _openssl(
        "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(srv_cert), "-days", "2", "-extfile", str(srv_ext),
    )
    os.chmod(srv_key, 0o600)
    os.chmod(srv_cert, 0o644)

    cli_key = directory / "client.key.pem"
    cli_csr = directory / "client.csr.pem"
    cli_cert = directory / "client.cert.pem"
    cli_ext = directory / "client.ext"
    cli_ext.write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
    _openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(cli_key), "-out", str(cli_csr), "-subj", "/CN=kordex-m3-client",
    )
    _openssl(
        "x509", "-req", "-in", str(cli_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(cli_cert), "-days", "2", "-extfile", str(cli_ext),
    )
    os.chmod(cli_key, 0o600)
    os.chmod(cli_cert, 0o644)
    return {
        "ca_cert": ca_cert,
        "server_cert": srv_cert,
        "server_key": srv_key,
        "client_cert": cli_cert,
        "client_key": cli_key,
    }


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_ready(url: str, ca_cert: Path, proc: subprocess.Popen, log_path: Path, timeout_s: float = 15.0) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(ca_cert))
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            raise AssertionError(f"service exited early rc={proc.returncode}\nlog={log_text}")
        try:
            with urllib.request.urlopen(url, timeout=2, context=ctx) as resp:
                if resp.status == 200:
                    return
        except Exception as err:  # noqa: BLE001
            last_err = err
        time.sleep(0.2)
    raise AssertionError(f"service did not become ready at {url}: {last_err}")


def _build_and_install_wheel(tmp_dir: Path) -> tuple[dict, Path]:
    builder = ADAPTER_PKG_DIR / "build_reproducible_wheel.py"
    dist_dir = tmp_dir / "dist"
    site_dir = tmp_dir / "site-packages"
    out = subprocess.run(
        [sys.executable, "-B", str(builder), "build", "--out-dir", str(dist_dir)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    build_info = json.loads(out)
    inst_out = subprocess.run(
        [sys.executable, "-B", str(builder), "install", "--wheel", build_info["wheelPath"], "--target", str(site_dir)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    inst_info = json.loads(inst_out)
    assert inst_info["adapterTreeSha256"] == build_info["adapterTreeSha256"]
    return build_info, site_dir


class TestM3ReferenceTrustStateAdapterPackaging(unittest.TestCase):
    def test_reproducible_wheel_and_zero_env_or_cloud_sdk_dependencies(self) -> None:
        # Static hygiene: adapter source must never read os.environ/os.getenv or cloud SDKs.
        src_dir = ADAPTER_PKG_DIR / "src" / "kordex_m3_trust_state_adapter"
        forbidden = ("os.environ", "os.getenv", "google.cloud", "boto3", "azure.", "metadata.google.internal")
        for py_file in sorted(src_dir.glob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            for token in forbidden:
                self.assertNotIn(token, text, f"forbidden token {token!r} found in {py_file}")

        with tempfile.TemporaryDirectory(prefix="kordex-whl-repro-") as td:
            root = Path(td)
            os.chmod(root, 0o755)
            builder = ADAPTER_PKG_DIR / "build_reproducible_wheel.py"
            out1 = json.loads(
                subprocess.run(
                    [sys.executable, "-B", str(builder), "build", "--out-dir", str(root / "d1")],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
            )
            out2 = json.loads(
                subprocess.run(
                    [sys.executable, "-B", str(builder), "build", "--out-dir", str(root / "d2")],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
            )
            self.assertEqual(out1["wheelSha256"], out2["wheelSha256"])
            self.assertEqual(out1["adapterTreeSha256"], out2["adapterTreeSha256"])

            # Install into isolated site-packages and verify adapter_distribution_sha256 matches exactly.
            site = root / "site"
            subprocess.run(
                [sys.executable, "-B", str(builder), "install", "--wheel", out1["wheelPath"], "--target", str(site)],
                check=True,
                capture_output=True,
                text=True,
            )
            dists = list(importlib.metadata.distributions(path=[str(site)]))
            self.assertEqual(len(dists), 1)
            dist = dists[0]
            self.assertEqual(dist.name, "kordex-m3-trust-state-adapter")
            self.assertEqual(dist.version, "1.1.0")
            computed = trust_state.adapter_distribution_sha256(dist, owner_uid=os.getuid(), ancestor_stop=root)
            self.assertEqual(computed, out1["adapterTreeSha256"])


class TestM3ReferenceTrustStateRealPostgresE2E(unittest.TestCase):
    def test_installed_wheel_conformance_and_production_flow_against_real_go_and_postgres(self) -> None:
        db_url = os.environ.get("KORDEX_TEST_DATABASE_URL", "").strip()
        recovery_db_url = os.environ.get("KORDEX_RECOVERY_TEST_DATABASE_URL", "").strip()
        witness_db_url = os.environ.get("KORDEX_WITNESS_TEST_DATABASE_URL", "").strip()
        trust_database_name = os.environ.get("KORDEX_TRUST_TEST_DATABASE_NAME", "kordex_trust_test").strip()
        if not db_url or not recovery_db_url or not witness_db_url:
            self.skipTest("KORDEX_TEST_DATABASE_URL, KORDEX_RECOVERY_TEST_DATABASE_URL, and KORDEX_WITNESS_TEST_DATABASE_URL are required for the independent triple-PostgreSQL E2E test")

        with tempfile.TemporaryDirectory(prefix="kordex-trust-e2e-") as td:
            root = Path(td)
            os.chmod(root, 0o755)

            # 1. Build real Go kordex-trust-state binary.
            binary = root / "kordex-trust-state"
            subprocess.run(
                ["go", "build", "-C", str(REPO_ROOT / "control-plane"), "-o", str(binary), "./cmd/kordex-trust-state"],
                check=True,
            )
            signer_binary = root / "kordex-recovery-signer"
            subprocess.run(
                ["go", "build", "-C", str(REPO_ROOT / "control-plane"), "-o", str(signer_binary), "./cmd/kordex-recovery-signer"],
                check=True,
            )

            # 2. Build and install real .whl into isolated site-packages (no source-tree import).
            build_info, site_dir = _build_and_install_wheel(root)
            dists = list(importlib.metadata.distributions(path=[str(site_dir)]))
            self.assertEqual(len(dists), 1)
            dist = dists[0]
            tree_sha = trust_state.adapter_distribution_sha256(dist, owner_uid=os.getuid(), ancestor_stop=root)
            self.assertEqual(tree_sha, build_info["adapterTreeSha256"])

            # 3. Generate distinct Ed25519 keys & mTLS PKI.
            keys_dir = root / "keys"
            keys_dir.mkdir(mode=0o700)
            pki = _generate_mtls_pki(keys_dir)
            root_priv, root_pub, root_pub_bytes, root_fp = _generate_ed25519_pair(keys_dir, "qual-root")
            conf_priv, conf_pub, conf_pub_bytes, _ = _generate_ed25519_pair(keys_dir, "conf-root")
            att_priv, att_pub, att_pub_bytes, att_fp = _generate_ed25519_pair(keys_dir, "attestor")
            recovery_priv, recovery_pub, _, recovery_fp = _generate_ed25519_pair(keys_dir, "recovery-authority")
            witness_priv, witness_pub, _, witness_fp = _generate_ed25519_pair(keys_dir, "recovery-witness")
            rev_priv, _, rev_pub_bytes, rev_fp = _generate_ed25519_pair(keys_dir, "reviewer")
            sig_priv, _, sig_pub_bytes, sig_fp = _generate_ed25519_pair(keys_dir, "release-signer")
            ver_priv, _, ver_pub_bytes, ver_fp = _generate_ed25519_pair(keys_dir, "release-verifier")
            del sig_priv, ver_priv

            token_file = keys_dir / "bearer.token"
            token_file.write_text("kordex-e2e-bearer-token-9876543210abcdef\n", encoding="utf-8")
            os.chmod(token_file, 0o600)
            customer_id = "kordex-internal-qualification"
            backend_id = "kiqt-trust-state-ref-v1"
            db_url_file = keys_dir / "database.url"
            db_url_file.write_text(db_url + "\n", encoding="utf-8")
            os.chmod(db_url_file, 0o600)
            recovery_db_url_file = keys_dir / "recovery-database.url"
            recovery_db_url_file.write_text(recovery_db_url + "\n", encoding="utf-8")
            os.chmod(recovery_db_url_file, 0o600)
            witness_db_url_file = keys_dir / "witness-database.url"
            witness_db_url_file.write_text(witness_db_url + "\n", encoding="utf-8")
            os.chmod(witness_db_url_file, 0o600)
            authority_cluster_id = subprocess.run(
                [str(binary), "--database-url-file", str(recovery_db_url_file), "--print-postgres-system-identifier"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            self.assertTrue(authority_cluster_id.isdecimal() and int(authority_cluster_id) > 0)
            witness_cluster_id = subprocess.run(
                [str(binary), "--database-url-file", str(witness_db_url_file), "--print-postgres-system-identifier"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            self.assertTrue(witness_cluster_id.isdecimal() and int(witness_cluster_id) > 0)
            self.assertNotIn(witness_cluster_id, {authority_cluster_id})
            recovery_binding_file = keys_dir / "recovery-authority-binding.json"
            recovery_binding_signature_file = keys_dir / "recovery-authority-binding.sig"
            binding_now = dt.datetime.now(dt.timezone.utc)
            recovery_binding = {
                "schemaVersion": 2,
                "protocolVersion": "kordex-trust-recovery-authority-binding-v2",
                "trustVersion": 1,
                "customerId": customer_id,
                "backendIdentity": backend_id,
                "authorityId": "kiqt-recovery-authority-e2e",
                "authorityClusterId": authority_cluster_id,
                "keyFingerprint": recovery_fp,
                "rootFingerprint": root_fp,
                "issuedAt": (binding_now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "expiresAt": (binding_now + dt.timedelta(days=1)).isoformat().replace("+00:00", "Z"),
            }
            binding_bytes = customer_trust.canonical_json(recovery_binding)
            recovery_binding_file.write_bytes(binding_bytes)
            recovery_binding_signature_file.write_bytes(_sign_ed25519(root_priv, binding_bytes))
            os.chmod(recovery_binding_file, 0o444)
            os.chmod(recovery_binding_signature_file, 0o444)

            witness_port = _free_local_port()
            witness_endpoint = f"https://127.0.0.1:{witness_port}"
            recovery_witness = TestRecoveryWitness(witness_endpoint, pki["ca_cert"], pki["server_cert"], pki["server_key"],
                recovery_pub, witness_priv, "kiqt-independent-witness-e2e", recovery_binding["authorityId"], recovery_fp,
                customer_trust.canonical_json, _sign_ed25519)
            self.addCleanup(recovery_witness.close)
            witness_binding_file = keys_dir / "recovery-witness-binding.json"
            witness_binding_signature_file = keys_dir / "recovery-witness-binding.sig"
            witness_binding = {
                "schemaVersion": 1,
                "protocolVersion": "kordex-recovery-witness-binding-v1",
                "witnessId": "kiqt-independent-witness-e2e",
                "endpoint": witness_endpoint,
                "keyFingerprint": witness_fp,
                "authorityKeyFingerprint": recovery_fp,
                "rootFingerprint": root_fp,
                "customerId": customer_id,
                "authorityId": recovery_binding["authorityId"],
                "issuedAt": (binding_now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "expiresAt": (binding_now + dt.timedelta(days=1)).isoformat().replace("+00:00", "Z"),
            }
            witness_binding_bytes = customer_trust.canonical_json(witness_binding)
            witness_binding_file.write_bytes(witness_binding_bytes)
            witness_binding_signature_file.write_bytes(_sign_ed25519(root_priv, witness_binding_bytes))
            os.chmod(witness_binding_file, 0o444)
            os.chmod(witness_binding_signature_file, 0o444)
            # Generated namespaces are unique to this run and never reusable.
            prod_ns = f"kordex-prod-trust-e2e-{secrets.token_hex(6)}"

            # The recovery private key is mounted only into this distinct signer
            # process. The trust-state service receives the public key and a
            # separate mTLS client identity, never the authority key file.
            signer_port = _free_local_port()
            signer_probe_port = _free_local_port()
            signer_endpoint = f"https://127.0.0.1:{signer_port}"
            signer_audit_dir = root / "recovery-signer-audit"
            subprocess.run(
                [str(signer_binary), "--initialize-audit-directory", str(signer_audit_dir)],
                check=True,
            )
            self.assertEqual(signer_audit_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual(signer_audit_dir.stat().st_uid, os.getuid())
            self.assertEqual(signer_audit_dir.stat().st_gid, os.getgid())
            signer_audit_file = signer_audit_dir / "recovery-signer-audit.jsonl"
            signer_log_path = root / "recovery-signer.log"
            signer_cmd = [
                str(signer_binary),
                "--listen", f"127.0.0.1:{signer_port}",
                "--probe-listen", f"127.0.0.1:{signer_probe_port}",
                "--tls-cert-file", str(pki["server_cert"]),
                "--tls-key-file", str(pki["server_key"]),
                "--client-ca-file", str(pki["ca_cert"]),
                "--allowed-client-subjects-json", json.dumps(["CN=kordex-m3-client"], separators=(",", ":")),
                "--customer-id", customer_id,
                "--backend-identity", backend_id,
                "--production-root-pub-file", str(root_pub),
                "--recovery-authority-binding-file", str(recovery_binding_file),
                "--recovery-authority-binding-signature-file", str(recovery_binding_signature_file),
                "--recovery-witness-binding-file", str(witness_binding_file),
                "--recovery-witness-binding-signature-file", str(witness_binding_signature_file),
                "--recovery-authority-key-file", str(recovery_priv),
                "--audit-log-file", str(signer_audit_file),
                "--allowed-namespaces", prod_ns,
                "--allowed-namespace-prefixes", "kordex-conformance-",
            ]
            signer_log_fh = open(signer_log_path, "ab")
            signer_proc = subprocess.Popen(signer_cmd, stdout=signer_log_fh, stderr=subprocess.STDOUT)
            signer_log_fh.close()
            self.addCleanup(lambda: signer_proc.poll() is None and (signer_proc.terminate(), signer_proc.wait(timeout=10)))

            def wait_signer_ready() -> None:
                deadline = time.monotonic() + 15
                last_error: Exception | None = None
                while time.monotonic() < deadline:
                    if signer_proc.poll() is not None:
                        raise AssertionError("recovery signer exited before readiness")
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{signer_probe_port}/readyz", timeout=2) as response:
                            if response.status == 200:
                                return
                    except Exception as error:  # noqa: BLE001
                        last_error = error
                    time.sleep(0.1)
                raise AssertionError(f"recovery signer readiness failed: {last_error}")

            signer_deadline = time.monotonic() + 15
            while time.monotonic() < signer_deadline:
                if signer_proc.poll() is not None:
                    self.fail("recovery signer exited early: " + signer_log_path.read_text(encoding="utf-8", errors="replace"))
                try:
                    with socket.create_connection(("127.0.0.1", signer_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail("recovery signer did not listen: " + signer_log_path.read_text(encoding="utf-8", errors="replace"))
            wait_signer_ready()

            def restart_signer() -> None:
                nonlocal signer_proc
                if signer_proc.poll() is None:
                    signer_proc.terminate()
                    signer_proc.wait(timeout=10)
                log_fh = open(signer_log_path, "ab")
                signer_proc = subprocess.Popen(signer_cmd, stdout=log_fh, stderr=subprocess.STDOUT)
                log_fh.close()
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if signer_proc.poll() is not None:
                        raise AssertionError("recovery signer failed after restart")
                    try:
                        with socket.create_connection(("127.0.0.1", signer_port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise AssertionError("recovery signer did not listen after restart")
                wait_signer_ready()

            port = _free_local_port()
            endpoint = f"https://127.0.0.1:{port}"

            runtime_cfg_path = keys_dir / "trust-state-adapter-runtime.json"
            runtime_cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "customerId": customer_id,
                        "caCertFile": str(pki["ca_cert"]),
                        "clientCertFile": str(pki["client_cert"]),
                        "clientKeyFile": str(pki["client_key"]),
                        "bearerTokenFile": str(token_file),
                        "timeoutSeconds": 15,
                        "conformanceRootPrivateKeyFile": str(conf_priv),
                        "allowedBackendIdentity": backend_id,
                        "allowedEndpointReference": endpoint,
                    },
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(runtime_cfg_path, 0o644)

            service_log_path = root / "service.log"

            def start_service(recovery_floor_file: Path | None = None) -> subprocess.Popen:
                cmd = [
                    str(binary),
                    "--listen", f"127.0.0.1:{port}",
                    "--database-url-file", str(db_url_file),
                    "--recovery-database-url-file", str(recovery_db_url_file),
                    "--recovery-authority-binding-file", str(recovery_binding_file),
                    "--recovery-authority-binding-signature-file", str(recovery_binding_signature_file),
                    "--recovery-authority-public-key-file", str(recovery_pub),
                    "--recovery-signer-endpoint", signer_endpoint,
                    "--recovery-signer-ca-file", str(pki["ca_cert"]),
                    "--recovery-signer-client-cert-file", str(pki["client_cert"]),
                    "--recovery-signer-client-key-file", str(pki["client_key"]),
                    "--recovery-witness-binding-file", str(witness_binding_file),
                    "--recovery-witness-binding-signature-file", str(witness_binding_signature_file),
                    "--recovery-witness-public-key-file", str(witness_pub),
                    "--recovery-witness-ca-file", str(pki["ca_cert"]),
                    "--recovery-witness-client-cert-file", str(pki["client_cert"]),
                    "--recovery-witness-client-key-file", str(pki["client_key"]),
                    "--customer-id", customer_id,
                    "--backend-identity", backend_id,
                    "--allowed-namespaces", prod_ns,
                    "--attestor-key-file", str(att_priv),
                    "--production-root-pub-file", str(root_pub),
                    "--conformance-root-pub-file", str(conf_pub),
                    "--tls-cert-file", str(pki["server_cert"]),
                    "--tls-key-file", str(pki["server_key"]),
                    "--client-ca-file", str(pki["ca_cert"]),
                    "--allowed-client-subjects", "kordex-m3-client",
                    "--auth-token-file", str(token_file),
                ]
                if recovery_floor_file is not None:
                    cmd.extend(["--recovery-floor-file", str(recovery_floor_file)])
                self.assertNotIn(str(recovery_priv), cmd, "operational trust-state command must never receive recovery signing key")
                log_fh = open(service_log_path, "ab")
                proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
                log_fh.close()
                _wait_ready(f"{endpoint}/readyz", pki["ca_cert"], proc, service_log_path)
                return proc

            # 4. Launch real kordex-trust-state Go HTTPS service.
            proc = start_service()
            prev_sys_path = list(sys.path)
            prev_dont_write = sys.dont_write_bytecode
            sys.dont_write_bytecode = True
            for mod_name in list(sys.modules):
                if mod_name == "kordex_m3_trust_state_adapter" or mod_name.startswith("kordex_m3_trust_state_adapter."):
                    sys.modules.pop(mod_name, None)
            sys.path.insert(0, str(site_dir))

            try:
                # Verify entry points from the installed wheel ONLY.
                conf_eps = [
                    ep for ep in dist.entry_points
                    if ep.group == "kordex.m3.trust_state.conformance" and ep.name == "customer"
                ]
                prod_eps = [
                    ep for ep in dist.entry_points
                    if ep.group == "kordex.m3.trust_state" and ep.name == "customer"
                ]
                self.assertEqual(len(conf_eps), 1)
                self.assertEqual(len(prod_eps), 1)

                conf_factory = conf_eps[0].load()
                prod_factory = prod_eps[0].load()
                adapter_ep_mod = importlib.import_module("kordex_m3_trust_state_adapter.entrypoint")
                # Confirm module actually loaded from installed site-packages, NOT repo source tree!
                self.assertTrue(Path(adapter_ep_mod.__file__).resolve().is_relative_to(site_dir.resolve()))
                adapter_ep_mod.RUNTIME_CONFIG_PATH = runtime_cfg_path
                adapter_ep_mod.REQUIRE_ROOT_OWNED = False

                now = dt.datetime.now(dt.timezone.utc)
                issued = (now - dt.timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
                expires = (now + dt.timedelta(days=20)).isoformat().replace("+00:00", "Z")
                commit_sha = "a" * 40

                def make_trust_doc(sequence: int, conf_report_sha: str, conf_reviewed: str, conf_expires: str) -> dict:
                    return {
                        "schemaVersion": 1,
                        "customerId": customer_id,
                        "sequence": sequence,
                        "issuedAt": issued,
                        "expiresAt": expires,
                        "keys": [
                            {
                                "identity": "kiqt-attestor-01",
                                "role": "trust-state-attestor",
                                "fingerprint": att_fp,
                                "publicKeyPem": att_pub_bytes.decode("ascii"),
                                "validFrom": issued,
                                "validUntil": expires,
                                "revokedAt": None,
                            },
                            {
                                "identity": "kiqt-reviewer-01",
                                "role": "reviewer",
                                "fingerprint": rev_fp,
                                "publicKeyPem": rev_pub_bytes.decode("ascii"),
                                "validFrom": issued,
                                "validUntil": expires,
                                "revokedAt": None,
                            },
                            {
                                "identity": "kiqt-rel-signer-01",
                                "role": "release-lock-signer",
                                "fingerprint": sig_fp,
                                "publicKeyPem": sig_pub_bytes.decode("ascii"),
                                "validFrom": issued,
                                "validUntil": expires,
                                "revokedAt": None,
                            },
                            {
                                "identity": "kiqt-rel-verifier-01",
                                "role": "release-lock-verifier",
                                "fingerprint": ver_fp,
                                "publicKeyPem": ver_pub_bytes.decode("ascii"),
                                "validFrom": issued,
                                "validUntil": expires,
                                "revokedAt": None,
                            },
                        ],
                        "releaseLockSigning": {
                            "signerIdentity": "kiqt-rel-signer-01",
                            "signerFingerprint": sig_fp,
                            "signerSourceCommit": commit_sha,
                            "verifierSourceCommit": commit_sha,
                        },
                        "releaseLockVerification": {
                            "verifierIdentity": "kiqt-rel-verifier-01",
                            "verifierFingerprint": ver_fp,
                            "sourceCommit": commit_sha,
                        },
                        "trustState": {
                            "backendIdentity": backend_id,
                            "namespace": prod_ns,
                            "endpointReference": endpoint,
                            "attestorIdentity": "kiqt-attestor-01",
                            "adapterDistribution": "kordex-m3-trust-state-adapter",
                            "adapterVersion": "1.1.0",
                            "adapterTreeSha256": tree_sha,
                            "conformanceReportSha256": conf_report_sha,
                            "conformanceReviewerIdentity": "kiqt-reviewer-01",
                            "conformanceReviewedAt": conf_reviewed,
                            "conformanceExpiresAt": conf_expires,
                        },
                    }

                # 5. Execute official m3_trust_state_conformance.run_conformance against real Go+PG17!
                policy_doc = make_trust_doc(1, "1" * 64, issued, expires)
                policy_sig = _sign_ed25519(root_priv, customer_trust.canonical_json(policy_doc))
                adapter_bundle = conf_factory(
                    {
                        "customerId": customer_id,
                        "backendIdentity": backend_id,
                        "endpointReference": endpoint,
                        "evidenceReference": "kiqt-e2e-real-pg17-001",
                    }
                )
                result = conformance.run_conformance(
                    transport_factory=adapter_bundle["transportFactory"],
                    customer_id=customer_id,
                    backend_identity=backend_id,
                    endpoint_reference=endpoint,
                    attestation_public_key=att_pub_bytes,
                    attestation_fingerprint=att_fp,
                    evidence_reference="kiqt-e2e-real-pg17-001",
                    conformance_root_public_key=conf_pub_bytes,
                    sign_conformance_configuration=adapter_bundle["signConformanceConfiguration"],
                    trust_policy_document=policy_doc,
                    trust_policy_signature=policy_sig,
                    trust_policy_root_public_key=root_pub_bytes,
                )
                self.assertEqual(result["backendContractChecks"], "EXECUTED")
                self.assertEqual(len(result["tests"]), 17)
                self.assertEqual(len(result["trustPolicyTests"]), 10)
                self.assertFalse(result["unitOrFixtureExecution"])
                self.assertFalse(result["productionTrustAccepted"])
                self.assertTrue(result["requiresIndependentReview"])
                # Confirm installed wheel tree digest did NOT mutate (no __pycache__ pollution!).
                self.assertEqual(
                    trust_state.adapter_distribution_sha256(dist, owner_uid=os.getuid(), ancestor_stop=root),
                    tree_sha,
                )

                # 6. Exercise production transport entry point (must NOT expose lose_next_ack).
                conf_report = dict(result["conformanceReportCandidate"])
                conf_report["decision"] = "accepted"
                conf_report["reviewerIdentity"] = "kiqt-reviewer-01"
                conf_report_raw = customer_trust.canonical_json(conf_report)
                conf_report_sha = hashlib.sha256(conf_report_raw).hexdigest()
                conf_report_sig = _sign_ed25519(rev_priv, conf_report_raw)
                conf_report_path = keys_dir / "trust-state-conformance.json"
                conf_sig_path = keys_dir / "trust-state-conformance.json.sig"
                conf_report_path.write_bytes(conf_report_raw)
                conf_sig_path.write_bytes(conf_report_sig)

                doc1 = make_trust_doc(1, conf_report_sha, conf_report["reviewedAt"], conf_report["expiresAt"])
                doc1_raw = customer_trust.canonical_json(doc1)
                doc1_sha = hashlib.sha256(doc1_raw).hexdigest()
                doc1_sig = _sign_ed25519(root_priv, doc1_raw)

                # Verify conformance report + production entry point transport.
                verified_conf_sha = trust_state.verify_customer_backend_conformance(
                    doc1, report_path=conf_report_path, signature_path=conf_sig_path
                )
                self.assertEqual(verified_conf_sha, conf_report_sha)

                prod_transport = prod_factory(dict(doc1["trustState"]))
                self.assertFalse(hasattr(prod_transport, "lose_next_ack"))
                client = trust_state.CustomerTrustStateClient._from_customer_trust_candidate(prod_transport, doc1)
                state1 = client.verify_and_advance(doc1, doc1_sha, root_signature=doc1_sig, root_public_key=root_pub_bytes)
                self.assertEqual(state1["sequence"], 1)
                self.assertEqual(state1["configurationSha256"], doc1_sha)
                self.assertTrue(state1["durable"])

                # 7. Real Go service restart durability + advance to generation 2 + rollback rejection.
                proc.terminate()
                proc.wait(timeout=10)
                proc = start_service()
                # Restart the separate signing process as well; its identity is
                # pinned by the binding and its audit chain must remain intact.
                restart_signer()

                doc2 = make_trust_doc(2, conf_report_sha, conf_report["reviewedAt"], conf_report["expiresAt"])
                doc2_raw = customer_trust.canonical_json(doc2)
                doc2_sha = hashlib.sha256(doc2_raw).hexdigest()
                doc2_sig = _sign_ed25519(root_priv, doc2_raw)
                prod_transport2 = prod_factory(dict(doc2["trustState"]))
                client2 = trust_state.CustomerTrustStateClient._from_customer_trust_candidate(prod_transport2, doc2)
                state2 = client2.verify_and_advance(doc2, doc2_sha, root_signature=doc2_sig, root_public_key=root_pub_bytes)
                self.assertEqual(state2["sequence"], 2)
                self.assertEqual(state2["configurationSha256"], doc2_sha)

                with self.assertRaises(trust_state.TrustStateError):
                    client2.verify_and_advance(doc1, doc1_sha, root_signature=doc1_sig, root_public_key=root_pub_bytes)

                # 8. Optional real PostgreSQL container restart & real pg_dump/pg_restore rollback test.
                pg_container = os.environ.get("KORDEX_TEST_PG_CONTAINER", "").strip()
                if pg_container:
                    # Capture pg_dump at sequence 2.
                    dump_sql = subprocess.run(
                        ["podman", "exec", pg_container, "pg_dump", "-U", "kordex", "-d", trust_database_name, "--clean", "--if-exists"],
                        check=True,
                        capture_output=True,
                    ).stdout
                    # Advance to sequence 3.
                    doc3 = make_trust_doc(3, conf_report_sha, conf_report["reviewedAt"], conf_report["expiresAt"])
                    doc3_raw = customer_trust.canonical_json(doc3)
                    doc3_sha = hashlib.sha256(doc3_raw).hexdigest()
                    doc3_sig = _sign_ed25519(root_priv, doc3_raw)
                    state3 = client2.verify_and_advance(doc3, doc3_sha, root_signature=doc3_sig, root_public_key=root_pub_bytes)
                    self.assertEqual(state3["sequence"], 3)

                    # Cold-restart real PostgreSQL 17 container and verify durability of sequence 3 across DB restart.
                    subprocess.run(["podman", "stop", "-t", "5", pg_container], check=True, stdout=subprocess.DEVNULL)
                    with self.assertRaises(trust_state.TrustStateError):
                        client2.verify_and_advance(doc3, doc3_sha, root_signature=doc3_sig, root_public_key=root_pub_bytes)
                    subprocess.run(["podman", "start", pg_container], check=True, stdout=subprocess.DEVNULL)
                    for _ in range(40):
                        chk = subprocess.run(
                            ["podman", "exec", pg_container, "pg_isready", "-U", "kordex", "-d", trust_database_name],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        if chk.returncode == 0:
                            break
                        time.sleep(0.25)
                    state3_after_pg = client2.verify_and_advance(doc3, doc3_sha, root_signature=doc3_sig, root_public_key=root_pub_bytes)
                    self.assertEqual(state3_after_pg["sequence"], 3)

                    # Now restore stale pg_dump from sequence 2 and verify external recovery floor = 3 blocks startup!
                    proc.terminate()
                    proc.wait(timeout=10)
                    subprocess.run(
                        ["podman", "exec", "-i", pg_container, "psql", "-v", "ON_ERROR_STOP=1", "-U", "kordex", "-d", trust_database_name],
                        input=dump_sql,
                        check=True,
                        stdout=subprocess.DEVNULL,
                    )
                    floor_file = keys_dir / "recovery-floor.json"
                    floor_file.write_text(
                        json.dumps(
                            [
                                {
                                    "customerId": customer_id,
                                    "namespace": prod_ns,
                                    "minSequence": 3,
                                    "expectedConfigurationSha256": doc3_sha,
                                }
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    os.chmod(floor_file, 0o644)
                    failed_start = subprocess.run(
                        [
                            str(binary),
                            "--listen", f"127.0.0.1:{port}",
                            "--database-url-file", str(db_url_file),
                            "--recovery-database-url-file", str(recovery_db_url_file),
                            "--recovery-authority-binding-file", str(recovery_binding_file),
                            "--recovery-authority-binding-signature-file", str(recovery_binding_signature_file),
                            "--recovery-authority-public-key-file", str(recovery_pub),
                            "--recovery-signer-endpoint", signer_endpoint,
                            "--recovery-signer-ca-file", str(pki["ca_cert"]),
                            "--recovery-signer-client-cert-file", str(pki["client_cert"]),
                            "--recovery-signer-client-key-file", str(pki["client_key"]),
                            "--recovery-witness-binding-file", str(witness_binding_file),
                            "--recovery-witness-binding-signature-file", str(witness_binding_signature_file),
                            "--recovery-witness-public-key-file", str(witness_pub),
                            "--recovery-witness-ca-file", str(pki["ca_cert"]),
                            "--recovery-witness-client-cert-file", str(pki["client_cert"]),
                            "--recovery-witness-client-key-file", str(pki["client_key"]),
                            "--customer-id", customer_id,
                            "--backend-identity", backend_id,
                            "--allowed-namespaces", prod_ns,
                            "--attestor-key-file", str(att_priv),
                            "--production-root-pub-file", str(root_pub),
                            "--tls-cert-file", str(pki["server_cert"]),
                            "--tls-key-file", str(pki["server_key"]),
                            "--client-ca-file", str(pki["ca_cert"]),
                            "--auth-token-file", str(token_file),
                            "--recovery-floor-file", str(floor_file),
                        ],
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(failed_start.returncode, 0)
                    self.assertIn("database rollback detected", failed_start.stderr)
                    proc = None

                # 9. Outage fail-closed: when service is down, adapter fails closed.
                if proc is not None:
                    proc.terminate()
                    proc.wait(timeout=10)
                    proc = None
                with self.assertRaises(trust_state.TrustStateError):
                    client2.verify_and_advance(doc2, doc2_sha, root_signature=doc2_sig, root_public_key=root_pub_bytes)
                audit_records = [json.loads(line) for line in signer_audit_file.read_text(encoding="utf-8").splitlines()]
                self.assertTrue(audit_records, "separate signer must durably audit every signing operation")
                signer_logs = signer_log_path.read_text(encoding="utf-8", errors="replace")
                self.assertNotIn(recovery_priv.read_text(encoding="utf-8"), signer_logs, "signing private key leaked into signer logs")
                self.assertNotIn("BEGIN PRIVATE KEY", signer_logs, "private key material leaked into signer logs")
                self.assertTrue(any(record["kind"] == "recovery-event" for record in audit_records))
                self.assertTrue(all(record["keyFingerprint"] == recovery_fp for record in audit_records))
                previous_audit_digest = "0" * 64
                audit_lines = signer_audit_file.read_bytes().splitlines()
                self.assertEqual(len(audit_lines), len(audit_records))
                for line, record in zip(audit_lines, audit_records, strict=True):
                    self.assertEqual(record["previousRecordSha256"], previous_audit_digest)
                    encoded_signature = record["recordSignature"]
                    signature = base64.b64decode(encoded_signature + "=" * (-len(encoded_signature) % 4), validate=True)
                    unsigned_record = dict(record)
                    unsigned_record["recordSignature"] = ""
                    _verify_ed25519(recovery_pub, trust_state.canonical_json(unsigned_record), signature)
                    previous_audit_digest = hashlib.sha256(line + b"\n").hexdigest()
            finally:
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                if service_log_path.exists() and os.environ.get("KORDEX_E2E_DUMP_LOG") == "1":
                    print("\n--- kordex-trust-state log ---\n" + service_log_path.read_text(encoding="utf-8", errors="replace"))
                sys.path[:] = prev_sys_path
                sys.dont_write_bytecode = prev_dont_write


if __name__ == "__main__":
    unittest.main()
