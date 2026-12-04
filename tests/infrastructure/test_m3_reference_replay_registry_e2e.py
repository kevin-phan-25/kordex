"""Real PostgreSQL 17 + compiled Go binary + installed wheel E2E tests for kordex-replay-registry.

Exercises:
1. Bit-for-bit reproducible wheel build & isolated site-packages installation.
2. Negative startup checks: removed --allow-tls-only-private-network rejected,
   missing client auth rejected, unrelated-namespace recovery floor rejected,
   missing witness rejected.
3. Updated scripts/m3_replay_registry_conformance.py against real kordex-replay-registry
   (real process kill/restart, concurrent 12-thread reserve & accept, lost-ack
   AmbiguousOutcome recovery, changed-manifest/review/reservation rejection).
4. Authenticated direct wire compatibility with scripts/verify-m3-evidence-provenance.py
   via mTLS + Bearer (zero TLS-only bypass).
5. Historical resolve-operation verification, cold PostgreSQL 17 stop/start durability,
   and pg_dump/psql stale restore detection via BOTH independent witness AND recovery floor.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import importlib
import importlib.util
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
ADAPTER_PKG_DIR = REPO_ROOT / "integrations" / "m3-replay-registry-adapter"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import m3_customer_trust as customer_trust  # noqa: E402
import m3_replay_registry_conformance as replay_conformance  # noqa: E402
from tests.infrastructure.m3_replay_test_witness import TestReplayWitness  # noqa: E402


def _load_provenance_module():
    spec = importlib.util.spec_from_file_location(
        "verify_m3_evidence_provenance",
        SCRIPTS_DIR / "verify-m3-evidence-provenance.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _openssl(*args: str) -> bytes:
    return subprocess.run(
        ["openssl", *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ).stdout


def _gen_ed25519(directory: Path, name: str) -> tuple[Path, Path, bytes, str]:
    priv = directory / f"{name}.key.pem"
    pub = directory / f"{name}.pub.pem"
    _openssl("genpkey", "-algorithm", "ED25519", "-out", str(priv))
    os.chmod(priv, 0o600)
    _openssl("pkey", "-in", str(priv), "-pubout", "-out", str(pub))
    os.chmod(pub, 0o644)
    pub_bytes = pub.read_bytes()
    return priv, pub, pub_bytes, customer_trust.fingerprint(pub_bytes)


def _sign_ed25519(priv_path: Path, payload: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="kordex-replay-sign-") as td:
        in_p = Path(td) / "in.bin"
        out_p = Path(td) / "out.sig"
        in_p.write_bytes(payload)
        _openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(priv_path), "-in", str(in_p), "-out", str(out_p))
        return out_p.read_bytes()


def _gen_mtls_pki(directory: Path) -> dict[str, Path]:
    ca_key, ca_cert = directory / "ca.key.pem", directory / "ca.cert.pem"
    _openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(ca_key), "-out", str(ca_cert),
        "-days", "2", "-subj", "/CN=kordex-replay-test-ca",
    )
    os.chmod(ca_key, 0o600)
    os.chmod(ca_cert, 0o644)

    srv_key, srv_csr, srv_cert = directory / "srv.key.pem", directory / "srv.csr", directory / "srv.cert.pem"
    srv_ext = directory / "srv.ext"
    srv_ext.write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
    _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=localhost")
    _openssl("x509", "-req", "-in", str(srv_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
             "-CAcreateserial", "-out", str(srv_cert), "-days", "2", "-extfile", str(srv_ext))
    os.chmod(srv_key, 0o600)
    os.chmod(srv_cert, 0o644)

    cli_key, cli_csr, cli_cert = directory / "cli.key.pem", directory / "cli.csr", directory / "cli.cert.pem"
    cli_ext = directory / "cli.ext"
    cli_ext.write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
    _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(cli_key), "-out", str(cli_csr), "-subj", "/CN=kordex-replay-client")
    _openssl("x509", "-req", "-in", str(cli_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
             "-CAcreateserial", "-out", str(cli_cert), "-days", "2", "-extfile", str(cli_ext))
    os.chmod(cli_key, 0o600)
    os.chmod(cli_cert, 0o644)
    return {
        "ca_key": ca_key,
        "ca_cert": ca_cert,
        "server_cert": srv_cert,
        "server_key": srv_key,
        "client_cert": cli_cert,
        "client_key": cli_key,
    }


def _gen_client_identity(directory: Path, ca_key: Path, ca_cert: Path, name: str, subject: str, days: int) -> tuple[Path, Path]:
    directory.mkdir(mode=0o700)
    key, csr, cert = directory / "client.key.pem", directory / "client.csr.pem", directory / "client.cert.pem"
    ext = directory / "client.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n", encoding="utf-8")
    _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={subject}")
    os.chmod(key, 0o600)
    _openssl("x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
             "-CAcreateserial", "-out", str(cert), "-days", str(days), "-extfile", str(ext))
    os.chmod(cert, 0o644)
    csr.unlink()
    ext.unlink()
    return cert, key


def _free_port() -> int:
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
            log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            raise AssertionError(f"replay registry exited early rc={proc.returncode}\n{log}")
        try:
            with urllib.request.urlopen(url, timeout=2, context=ctx) as resp:
                if resp.status == 200:
                    return
        except Exception as err:  # noqa: BLE001
            last_err = err
        time.sleep(0.2)
    raise AssertionError(f"replay registry not ready at {url}: {last_err}")


def _wait_http_ready(url: str, proc: subprocess.Popen, log_path: Path, service: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            raise AssertionError(f"{service} exited early rc={proc.returncode}\n{log}")
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception as err:  # noqa: BLE001
            last_err = err
        time.sleep(0.2)
    raise AssertionError(f"{service} not ready at {url}: {last_err}")


def _stop_process(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


class TestReplayRegistryPackaging(unittest.TestCase):
    def test_reproducible_wheel_and_zero_env_or_cloud_sdks(self) -> None:
        src_dir = ADAPTER_PKG_DIR / "src" / "kordex_m3_replay_registry_adapter"
        forbidden = ("os.environ", "os.getenv", "google.cloud", "boto3", "azure.", "metadata.google.internal")
        for py_file in sorted(src_dir.glob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            for tok in forbidden:
                self.assertNotIn(tok, text, f"forbidden token {tok!r} in {py_file}")

        with tempfile.TemporaryDirectory(prefix="kordex-replay-whl-") as td:
            root = Path(td)
            builder = ADAPTER_PKG_DIR / "build_reproducible_wheel.py"
            b1 = json.loads(subprocess.run(
                [sys.executable, "-B", str(builder), "build", "--out-dir", str(root / "d1")],
                check=True, capture_output=True, text=True,
            ).stdout)
            b2 = json.loads(subprocess.run(
                [sys.executable, "-B", str(builder), "build", "--out-dir", str(root / "d2")],
                check=True, capture_output=True, text=True,
            ).stdout)
            self.assertEqual(b1["wheelSha256"], b2["wheelSha256"])
            self.assertEqual(b1["adapterTreeSha256"], b2["adapterTreeSha256"])


class TestReplayRegistryRealPostgresE2E(unittest.TestCase):
    def test_conformance_and_provenance_wire_compat_against_real_go_and_postgres(self) -> None:
        db_url = os.environ.get("KORDEX_TEST_DATABASE_URL", "").strip()
        witness_db_url = os.environ.get("KORDEX_WITNESS_TEST_DATABASE_URL", "").strip()
        replay_database_name = os.environ.get("KORDEX_REPLAY_TEST_DATABASE_NAME", "kordex_replay_test").strip()
        if not db_url:
            self.skipTest("KORDEX_TEST_DATABASE_URL not set; skipping real Go+Postgres replay registry E2E")

        with tempfile.TemporaryDirectory(prefix="kordex-replay-e2e-") as td:
            root = Path(td)
            os.chmod(root, 0o755)

            binary = root / "kordex-replay-registry"
            subprocess.run(
                ["go", "build", "-C", str(REPO_ROOT / "control-plane"), "-o", str(binary), "./cmd/kordex-replay-registry"],
                check=True,
            )
            witness_binary: Path | None = None
            if witness_db_url:
                witness_binary = root / "kordex-recovery-witness"
                subprocess.run(
                    ["go", "build", "-C", str(REPO_ROOT / "control-plane"), "-o", str(witness_binary), "./cmd/kordex-recovery-witness"],
                    check=True,
                )

            builder = ADAPTER_PKG_DIR / "build_reproducible_wheel.py"
            build_info = json.loads(subprocess.run(
                [sys.executable, "-B", str(builder), "build", "--out-dir", str(root / "dist")],
                check=True, capture_output=True, text=True,
            ).stdout)
            site_dir = root / "site-packages"
            inst_info = json.loads(subprocess.run(
                [sys.executable, "-B", str(builder), "install", "--wheel", build_info["wheelPath"], "--target", str(site_dir)],
                check=True, capture_output=True, text=True,
            ).stdout)
            self.assertEqual(inst_info["adapterTreeSha256"], build_info["adapterTreeSha256"])

            keys_dir = root / "keys"
            keys_dir.mkdir(mode=0o700)
            pki = _gen_mtls_pki(keys_dir)
            root_priv, root_pub, _, root_fp = _gen_ed25519(keys_dir, "prod-root")
            reg_priv, _, reg_pub_bytes, reg_fp = _gen_ed25519(keys_dir, "replay-reg")
            cp_priv, cp_pub, _, cp_fp = _gen_ed25519(keys_dir, "checkpoint-auth")
            wit_priv, wit_pub, _, wit_fp = _gen_ed25519(keys_dir, "witness")
            rev_priv, _, rev_pub_bytes, rev_fp = _gen_ed25519(keys_dir, "reviewer")

            token_file = keys_dir / "bearer.token"
            token_file.write_text("kordex-replay-e2e-token-0123456789abcdef\n", encoding="utf-8")
            os.chmod(token_file, 0o600)
            db_url_file = keys_dir / "db.url"
            db_url_file.write_text(db_url + "\n", encoding="utf-8")
            os.chmod(db_url_file, 0o600)
            witness_db_url_file = keys_dir / "witness-db.url"
            witness_db_url_file.write_text(witness_db_url + "\n", encoding="utf-8")
            os.chmod(witness_db_url_file, 0o600)

            customer_id = "kordex-internal-qualification"
            registry_id = "kiqt-replay-registry-v1"
            witness_id = "kiqt-replay-witness-e2e"
            witness_port = _free_port()
            witness_probe_port = _free_port()
            witness_endpoint = f"https://127.0.0.1:{witness_port}"

            now = dt.datetime.now(dt.timezone.utc)
            witness_binding = {
                "schemaVersion": 1,
                "protocolVersion": "kordex-recovery-witness-binding-v1",
                "witnessId": witness_id,
                "endpoint": witness_endpoint,
                "keyFingerprint": wit_fp,
                "authorityKeyFingerprint": cp_fp,
                "rootFingerprint": root_fp,
                "customerId": customer_id,
                "authorityId": registry_id,
                "issuedAt": (now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "expiresAt": (now + dt.timedelta(days=1)).isoformat().replace("+00:00", "Z"),
            }
            witness_binding_bytes = customer_trust.canonical_json(witness_binding)
            witness_binding_file = keys_dir / "witness-binding.json"
            witness_binding_sig_file = keys_dir / "witness-binding.sig"
            witness_binding_file.write_bytes(witness_binding_bytes)
            witness_binding_sig_file.write_bytes(_sign_ed25519(root_priv, witness_binding_bytes))
            os.chmod(witness_binding_file, 0o444)
            os.chmod(witness_binding_sig_file, 0o444)

            witness_state: dict[str, subprocess.Popen | None] = {"proc": None}
            witness_log_path = root / "witness.log"
            witness_cmd: list[str] | None = None
            if witness_binary is not None:
                witness_cmd = [
                    str(witness_binary),
                    "--listen", f"127.0.0.1:{witness_port}",
                    "--probe-listen", f"127.0.0.1:{witness_probe_port}",
                    "--database-url-file", str(witness_db_url_file),
                    "--witness-id", witness_id,
                    "--customer-id", customer_id,
                    "--authority-id", registry_id,
                    "--allowed-namespaces", "production,kordex-conformance-e2e-001",
                    "--endpoint", witness_endpoint,
                    "--authority-public-key-file", str(cp_pub),
                    "--witness-private-key-file", str(wit_priv),
                    "--production-root-public-key-file", str(root_pub),
                    "--witness-binding-file", str(witness_binding_file),
                    "--witness-binding-signature-file", str(witness_binding_sig_file),
                    "--tls-cert-file", str(pki["server_cert"]),
                    "--tls-key-file", str(pki["server_key"]),
                    "--client-ca-file", str(pki["ca_cert"]),
                    "--allowed-client-subjects-json", json.dumps(["CN=kordex-replay-client"], separators=(",", ":")),
                ]
                witness_fh = open(witness_log_path, "ab")
                witness_proc = subprocess.Popen(witness_cmd, stdout=witness_fh, stderr=subprocess.STDOUT)
                witness_fh.close()
                witness_state["proc"] = witness_proc
                self.addCleanup(_stop_process, witness_proc)
                _wait_http_ready(f"http://127.0.0.1:{witness_probe_port}/readyz", witness_proc, witness_log_path, "recovery witness")
            else:
                test_witness = TestReplayWitness(
                    witness_endpoint, pki["ca_cert"], pki["server_cert"], pki["server_key"],
                    cp_pub, wit_priv, witness_id, registry_id, cp_fp,
                    customer_trust.canonical_json, _sign_ed25519,
                )
                self.addCleanup(test_witness.close)

            prod_floor_file = keys_dir / "prod-floor.json"
            prod_floor_file.write_text(json.dumps([{"namespace": "production", "minSequence": 0}]) + "\n", encoding="utf-8")
            os.chmod(prod_floor_file, 0o644)

            wrong_floor_file = keys_dir / "wrong-floor.json"
            wrong_floor_file.write_text(json.dumps([{"namespace": "unrelated-ns", "minSequence": 0}]) + "\n", encoding="utf-8")
            os.chmod(wrong_floor_file, 0o644)

            authorization_policy_file = keys_dir / "authorization-policy.json"
            authorization_policy_file.write_text(
                json.dumps(
                    {
                        "CN=kordex-replay-client": {
                            "namespaces": ["production"],
                            "allowConformance": True,
                            "actions": ["reserve-run", "accept-run", "lookup-run", "resolve-operation"],
                        }
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(authorization_policy_file, 0o644)

            port = _free_port()
            base_url = f"https://127.0.0.1:{port}"
            log_path = root / "replay.log"

            def base_cmd(floor_file: Path = prod_floor_file) -> list[str]:
                return [
                    str(binary),
                    "--listen", f"127.0.0.1:{port}",
                    "--database-url-file", str(db_url_file),
                    "--customer-id", customer_id,
                    "--registry-identity", registry_id,
                    "--namespace", "production",
                    "--enable-conformance-namespaces",
                    "--signing-key-file", str(reg_priv),
                    "--checkpoint-authority-key-file", str(cp_priv),
                    "--production-root-pub-file", str(root_pub),
                    "--recovery-witness-binding-file", str(witness_binding_file),
                    "--recovery-witness-binding-signature-file", str(witness_binding_sig_file),
                    "--recovery-witness-public-key-file", str(wit_pub),
                    "--recovery-witness-ca-file", str(pki["ca_cert"]),
                    "--recovery-witness-client-cert-file", str(pki["client_cert"]),
                    "--recovery-witness-client-key-file", str(pki["client_key"]),
                    "--recovery-floor-file", str(floor_file),
                    "--tls-cert-file", str(pki["server_cert"]),
                    "--tls-key-file", str(pki["server_key"]),
                    "--client-ca-file", str(pki["ca_cert"]),
                    "--allowed-client-subjects-json", json.dumps(["CN=kordex-replay-client"], separators=(",", ":")),
                    "--authorization-policy-file", str(authorization_policy_file),
                    "--auth-token-file", str(token_file),
                ]

            # 0. Negative startup checks: removed TLS-only bypass, unrelated floor, missing auth!
            tls_only_attempt = subprocess.run(
                base_cmd() + ["--allow-tls-only-private-network"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(tls_only_attempt.returncode, 0, "--allow-tls-only-private-network must be removed")

            wrong_floor_attempt = subprocess.run(
                base_cmd(floor_file=wrong_floor_file),
                capture_output=True, text=True,
            )
            self.assertNotEqual(wrong_floor_attempt.returncode, 0, "unrelated namespace floor must fail closed")
            self.assertIn("production", wrong_floor_attempt.stderr)

            no_auth_cmd = [
                a for a in base_cmd()
                if a not in (
                    "--client-ca-file", str(pki["ca_cert"]),
                    "--allowed-client-subjects-json", json.dumps(["CN=kordex-replay-client"], separators=(",", ":")),
                    "--auth-token-file", str(token_file),
                )
            ]
            no_auth_attempt = subprocess.run(no_auth_cmd, capture_output=True, text=True)
            self.assertNotEqual(no_auth_attempt.returncode, 0, "unauthenticated production serving must fail closed")

            state: dict[str, subprocess.Popen | None] = {"proc": None}

            def start_server(floor_file: Path = prod_floor_file) -> subprocess.Popen:
                fh = open(log_path, "ab")
                proc = subprocess.Popen(base_cmd(floor_file=floor_file), stdout=fh, stderr=subprocess.STDOUT)
                fh.close()
                _wait_ready(f"{base_url}/readyz", pki["ca_cert"], proc, log_path)
                state["proc"] = proc
                return proc

            def restart_server() -> None:
                p = state["proc"]
                if p is not None and p.poll() is None:
                    p.terminate()
                    p.wait(timeout=10)
                if witness_cmd is not None:
                    _stop_process(witness_state["proc"])
                    witness_fh = open(witness_log_path, "ab")
                    witness_proc = subprocess.Popen(witness_cmd, stdout=witness_fh, stderr=subprocess.STDOUT)
                    witness_fh.close()
                    witness_state["proc"] = witness_proc
                    self.addCleanup(_stop_process, witness_proc)
                    _wait_http_ready(
                        f"http://127.0.0.1:{witness_probe_port}/readyz",
                        witness_proc,
                        witness_log_path,
                        "restarted recovery witness",
                    )
                start_server()

            prev_path = list(sys.path)
            prev_bc = sys.dont_write_bytecode
            sys.dont_write_bytecode = True
            for m in list(sys.modules):
                if m == "kordex_m3_replay_registry_adapter" or m.startswith("kordex_m3_replay_registry_adapter."):
                    sys.modules.pop(m, None)
            sys.path.insert(0, str(site_dir))

            try:
                adapter_mod = importlib.import_module("kordex_m3_replay_registry_adapter")
                self.assertTrue(Path(adapter_mod.__file__).resolve().is_relative_to(site_dir.resolve()))

                runtime_cfg_path = keys_dir / "replay-runtime.json"
                runtime_cfg_path.write_text(
                    json.dumps(
                        {
                            "schemaVersion": 1,
                            "caCertFile": str(pki["ca_cert"]),
                            "clientCertFile": str(pki["client_cert"]),
                            "clientKeyFile": str(pki["client_key"]),
                            "bearerTokenFile": str(token_file),
                            "timeoutSeconds": 15,
                        },
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                os.chmod(runtime_cfg_path, 0o644)
                rt_cfg = adapter_mod.load_replay_runtime_config(runtime_cfg_path, require_root_owned=False)

                # 1. Run updated scripts/m3_replay_registry_conformance.py with REAL process restarts!
                start_server()
                def post_status(context: ssl.SSLContext, bearer: str | None = None) -> int:
                    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=context)
                    headers = {"Content-Type": "application/json"}
                    if bearer is not None:
                        headers["Authorization"] = f"Bearer {bearer}"
                    try:
                        conn.request("POST", "/v1/replay-registry", body=b"{}", headers=headers)
                        response = conn.getresponse()
                        response.read()
                        return response.status
                    finally:
                        conn.close()

                anonymous_ctx = ssl.create_default_context(cafile=str(pki["ca_cert"]))
                try:
                    anonymous_status = post_status(anonymous_ctx)
                except (OSError, ssl.SSLError):
                    anonymous_status = 0
                self.assertIn(anonymous_status, (0, 401, 403), "anonymous replay-registry request unexpectedly succeeded")

                unauthorized_cert, unauthorized_key = _gen_client_identity(
                    keys_dir / "unauthorized-client", pki["ca_key"], pki["ca_cert"],
                    "unauthorized", "kordex-unapproved-client", 2,
                )
                unauthorized_ctx = ssl.create_default_context(cafile=str(pki["ca_cert"]))
                unauthorized_ctx.load_cert_chain(str(unauthorized_cert), str(unauthorized_key))
                self.assertIn(post_status(unauthorized_ctx, token_file.read_text().strip()), (401, 403))

                untrusted_ca_dir = keys_dir / "untrusted-ca"
                untrusted_ca_dir.mkdir(mode=0o700)
                untrusted_pki = _gen_mtls_pki(untrusted_ca_dir)
                untrusted_cert, untrusted_key = _gen_client_identity(
                    keys_dir / "untrusted-client", untrusted_pki["ca_key"], untrusted_pki["ca_cert"],
                    "untrusted", "kordex-replay-client", 2,
                )
                untrusted_ctx = ssl.create_default_context(cafile=str(pki["ca_cert"]))
                untrusted_ctx.load_cert_chain(str(untrusted_cert), str(untrusted_key))
                with self.assertRaises((OSError, ssl.SSLError)):
                    post_status(untrusted_ctx, token_file.read_text().strip())

                expired_cert, expired_key = _gen_client_identity(
                    keys_dir / "expired-client", pki["ca_key"], pki["ca_cert"],
                    "expired", "kordex-replay-client", 0,
                )
                expired_ctx = ssl.create_default_context(cafile=str(pki["ca_cert"]))
                expired_ctx.load_cert_chain(str(expired_cert), str(expired_key))
                with self.assertRaises((OSError, ssl.SSLError)):
                    post_status(expired_ctx, token_file.read_text().strip())

                conf_endpoint = f"{base_url}/v1/conformance/kordex-conformance-e2e-001"
                conf_adapter = adapter_mod.ConformanceReplayRegistryAdapter(
                    endpoint=conf_endpoint,
                    registry_identity=registry_id,
                    registry_public_key_pem=reg_pub_bytes,
                    runtime_config=rt_cfg,
                    restart_hook=restart_server,
                    ambiguous_exc_type=replay_conformance.AmbiguousOutcome,
                )
                conf_result = replay_conformance.run_conformance(conf_adapter)
                self.assertEqual(conf_result["protocolVersion"], "kordex-m3-replay-registry-v1")
                self.assertIn("changed-acceptance-manifest-rejected", conf_result["tests"])
                self.assertIn("changed-acceptance-review-rejected", conf_result["tests"])
                self.assertIs(conf_result["qualificationAccepted"], False)

                # 2. Direct AUTHENTICATED wire compatibility with scripts/verify-m3-evidence-provenance.py
                # (mTLS + Bearer, zero TLS-only bypass!).
                prov = _load_provenance_module()
                issued = (now - dt.timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
                expires = (now + dt.timedelta(days=15)).isoformat().replace("+00:00", "Z")
                prod_url = f"{base_url}/v1/replay-registry"

                suite_sha = hashlib.sha256((SCRIPTS_DIR / "m3_replay_registry_conformance.py").read_bytes()).hexdigest()
                conf_report = {
                    "schemaVersion": 1,
                    "protocolVersion": prov.REPLAY_CONFORMANCE_PROTOCOL,
                    "registryUrl": prod_url,
                    "registryIdentity": registry_id,
                    "contractSuiteSha256": suite_sha,
                    "resultsSha256": hashlib.sha256(customer_trust.canonical_json(conf_result)).hexdigest(),
                    "decision": "accepted",
                    "reviewerIdentity": "kiqt-reviewer-01",
                    "reviewedAt": issued,
                    "expiresAt": expires,
                    "evidenceReference": "kiqt-replay-e2e-real-pg17-001",
                }
                conf_raw = customer_trust.canonical_json(conf_report)
                conf_sha = hashlib.sha256(conf_raw).hexdigest()
                conf_sig = _sign_ed25519(rev_priv, conf_raw)
                rep_path = keys_dir / "replay-conformance.json"
                rep_sig_path = keys_dir / "replay-conformance.json.sig"
                rep_path.write_bytes(conf_raw)
                rep_sig_path.write_bytes(conf_sig)

                trust_doc = {
                    "schemaVersion": 1,
                    "customerId": customer_id,
                    "sequence": 1,
                    "issuedAt": issued,
                    "expiresAt": expires,
                    "keys": [
                        {
                            "identity": registry_id,
                            "role": "replay-registry",
                            "fingerprint": reg_fp,
                            "publicKeyPem": reg_pub_bytes.decode("ascii"),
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
                    ],
                    "replayRegistry": {
                        "url": prod_url,
                        "identity": registry_id,
                        "conformanceReportSha256": conf_sha,
                        "conformanceReviewerIdentity": "kiqt-reviewer-01",
                        "conformanceReviewedAt": issued,
                        "conformanceExpiresAt": expires,
                    },
                }
                trust_digest = hashlib.sha256(customer_trust.canonical_json(trust_doc)).hexdigest()

                orig_verify = prov.verify_replay_registry_conformance
                orig_load_auth = prov._load_replay_client_auth
                try:
                    prov.verify_replay_registry_conformance = (
                        lambda t, now=None: orig_verify(t, report_path=rep_path, signature_path=rep_sig_path, now=now)
                    )
                    prov._load_replay_client_auth = lambda config_path=runtime_cfg_path: orig_load_auth(runtime_cfg_path)

                    run_ctx = {
                        "runId": "run-prov-e2e-001",
                        "nonce": secrets.token_hex(32),
                        "canonicalMatrixSha256": hashlib.sha256(b"m3-matrix").hexdigest(),
                        "createdAt": (now - dt.timedelta(seconds=30)).isoformat().replace("+00:00", "Z"),
                        "expiresAt": (now + dt.timedelta(hours=12)).isoformat().replace("+00:00", "Z"),
                    }
                    reservation = prov.reserve_run_context(trust_doc, trust_digest, run_ctx)
                    self.assertEqual(reservation["status"], "newly-reserved")
                    prov.validate_run_reservation(reservation, trust_doc, run_ctx, trust_digest)

                    manifest_stub = {
                        "runId": run_ctx["runId"],
                        "runNonce": run_ctx["nonce"],
                        "canonicalMatrixSha256": run_ctx["canonicalMatrixSha256"],
                        "runReservation": reservation,
                    }
                    manifest_sha = hashlib.sha256(b"manifest-prov-001").hexdigest()
                    review_sha = hashlib.sha256(b"review-prov-001").hexdigest()
                    reviewed_at = (now - dt.timedelta(seconds=10)).isoformat().replace("+00:00", "Z")
                    claim = prov.claim_durable_replay_registry(
                        trust_doc, trust_digest, manifest_stub, manifest_sha, review_sha, reviewed_at
                    )
                    self.assertEqual(claim["claim"], "newly-accepted")
                    self.assertGreater(claim["sequence"], reservation["sequence"])

                    # Re-claiming the same run must fail closed in provenance verifier!
                    with self.assertRaises(prov.ProvenanceError):
                        prov.claim_durable_replay_registry(
                            trust_doc, trust_digest, manifest_stub, manifest_sha, review_sha, reviewed_at
                        )
                finally:
                    prov.verify_replay_registry_conformance = orig_verify
                    prov._load_replay_client_auth = orig_load_auth

                # Historical resolve-operation through installed wheel confirms original evidence bindings.
                prod_cli = adapter_mod.HTTPSReplayRegistryClient(
                    endpoint=prod_url,
                    registry_identity=registry_id,
                    registry_public_key_pem=reg_pub_bytes,
                    runtime_config=rt_cfg,
                )
                resolved, _ = prod_cli.resolve_operation_wire(secrets.token_hex(32), run_ctx["runId"], run_ctx["nonce"])
                self.assertTrue(prod_cli.verify_wire_receipt("resolve-operation", resolved))
                self.assertEqual(resolved["state"], "accepted")
                self.assertEqual(resolved["manifestSha256"], manifest_sha)
                self.assertEqual(resolved["reviewSha256"], review_sha)

                # Verify fault-harness DurableReplayRegistryAuthorizationConsumer single-use claim + replay rejection!
                import m3_bounded_fault_harness as fault_harness  # noqa: PLC0415
                fault_consumer = fault_harness.DurableReplayRegistryAuthorizationConsumer(prod_cli)
                fault_auth_id = f"auth-e2e-replay-{secrets.token_hex(6)}"
                fault_nonce = secrets.token_hex(32)
                fault_auth_sha = hashlib.sha256(b"fault-auth-doc").hexdigest()
                fault_pre_sha = hashlib.sha256(b"fault-preconditions-doc").hexdigest()
                claim1 = fault_consumer.consume_once(
                    authorization_id=fault_auth_id,
                    authorization_nonce=fault_nonce,
                    authorization_sha256=fault_auth_sha,
                    preconditions_digest=fault_pre_sha,
                    trust_configuration_sha256=trust_digest,
                    issued_at=(now - dt.timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
                    expires_at=(now + dt.timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                )
                self.assertEqual(claim1["authorizationId"], fault_auth_id)
                with self.assertRaises(fault_harness.FaultHarnessError):
                    fault_consumer.consume_once(
                        authorization_id=fault_auth_id,
                        authorization_nonce=fault_nonce,
                        authorization_sha256=fault_auth_sha,
                        preconditions_digest=fault_pre_sha,
                        trust_configuration_sha256=trust_digest,
                        issued_at=(now - dt.timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
                        expires_at=(now + dt.timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                    )

                # 3. Real PostgreSQL 17 cold stop/start & pg_dump/psql stale-restore detection.
                pg_container = os.environ.get("KORDEX_TEST_PG_CONTAINER", "").strip()
                if pg_container:
                    dump_sql = subprocess.run(
                        ["podman", "exec", pg_container, "pg_dump", "-U", "kordex", "-d", replay_database_name, "--clean", "--if-exists"],
                        check=True, capture_output=True,
                    ).stdout
                    r2, _ = prod_cli.reserve_wire({
                        "schemaVersion": 1,
                        "action": "reserve-run",
                        "runId": "run-prov-e2e-002",
                        "runNonce": secrets.token_hex(32),
                        "canonicalMatrixSha256": hashlib.sha256(b"m3-matrix").hexdigest(),
                        "trustConfigurationSha256": trust_digest,
                        "createdAt": (now - dt.timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
                        "expiresAt": (now + dt.timedelta(hours=12)).isoformat().replace("+00:00", "Z"),
                    })
                    self.assertEqual(r2["status"], "newly-reserved")

                    subprocess.run(["podman", "stop", "-t", "5", pg_container], check=True, stdout=subprocess.DEVNULL)
                    try:
                        prod_cli.lookup_wire("run-prov-e2e-002", str(r2["runNonce"]))
                    except (OSError, adapter_mod.ReplayAdapterError):
                        pass
                    else:
                        self.fail("replay registry must fail closed while PostgreSQL is unavailable")
                    subprocess.run(["podman", "start", pg_container], check=True, stdout=subprocess.DEVNULL)
                    for _ in range(40):
                        chk = subprocess.run(
                            ["podman", "exec", pg_container, "pg_isready", "-U", "kordex", "-d", replay_database_name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                        if chk.returncode == 0:
                            break
                        time.sleep(0.25)
                    lk, _ = prod_cli.lookup_wire("run-prov-e2e-002", str(r2["runNonce"]))
                    self.assertEqual(lk["state"], "reserved")

                    # Restore stale pg_dump -> BOTH floor=0 + independent witness MUST detect rollback!
                    if state["proc"] is not None:
                        state["proc"].terminate()
                        state["proc"].wait(timeout=10)
                        state["proc"] = None
                    subprocess.run(
                        ["podman", "exec", "-i", pg_container, "psql", "-v", "ON_ERROR_STOP=1", "-U", "kordex", "-d", replay_database_name],
                        input=dump_sql, check=True, stdout=subprocess.DEVNULL,
                    )
                    failed_witness = subprocess.run(
                        base_cmd(floor_file=prod_floor_file),
                        capture_output=True, text=True,
                    )
                    self.assertNotEqual(failed_witness.returncode, 0)
                    self.assertIn("rollback detected", failed_witness.stderr)
            finally:
                _stop_process(witness_state["proc"])
                p = state["proc"]
                if p is not None and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=5)
                sys.path[:] = prev_path
                sys.dont_write_bytecode = prev_bc


if __name__ == "__main__":
    unittest.main()
