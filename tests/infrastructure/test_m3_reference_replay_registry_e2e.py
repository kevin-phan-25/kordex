"""Real PostgreSQL 17 + compiled Go binary + installed wheel E2E tests for kordex-replay-registry.

Exercises:
1. Bit-for-bit reproducible wheel build & isolated site-packages installation.
2. Unmodified scripts/m3_replay_registry_conformance.py against real kordex-replay-registry
   (including real process kill/restart inside restart_and_reopen, concurrent 12-thread
   reserve & accept, lost-ack AmbiguousOutcome recovery, and changed-acceptance replay).
3. Direct byte-for-byte wire compatibility with scripts/verify-m3-evidence-provenance.py
   (reserve_run_context, validate_run_reservation, claim_durable_replay_registry).
4. Real PostgreSQL 17 cold stop/start durability + pg_dump/psql stale restore detection
   via --recovery-floor-file + outage fail-closed.
"""

from __future__ import annotations

import datetime as dt
import hashlib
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
        "ca_cert": ca_cert,
        "server_cert": srv_cert,
        "server_key": srv_key,
        "client_cert": cli_cert,
        "client_key": cli_key,
    }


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
            keys_dir.mkdir(mode=0o755)
            pki = _gen_mtls_pki(keys_dir)
            reg_priv, _, reg_pub_bytes, reg_fp = _gen_ed25519(keys_dir, "replay-reg")
            rev_priv, _, rev_pub_bytes, rev_fp = _gen_ed25519(keys_dir, "reviewer")
            token_file = keys_dir / "bearer.token"
            token_file.write_text("kordex-replay-e2e-token-0123456789abcdef\n", encoding="utf-8")
            os.chmod(token_file, 0o600)
            db_url_file = keys_dir / "db.url"
            db_url_file.write_text(db_url + "\n", encoding="utf-8")
            os.chmod(db_url_file, 0o600)

            registry_id = "kiqt-replay-registry-v1"
            port = _free_port()
            base_url = f"https://127.0.0.1:{port}"
            log_path = root / "replay.log"

            state: dict[str, subprocess.Popen | None] = {"proc": None}

            def start_server(*, allow_tls_only: bool = False, floor_file: Path | None = None) -> subprocess.Popen:
                cmd = [
                    str(binary),
                    "--listen", f"127.0.0.1:{port}",
                    "--database-url-file", str(db_url_file),
                    "--registry-identity", registry_id,
                    "--namespace", "production",
                    "--enable-conformance-namespaces",
                    "--signing-key-file", str(reg_priv),
                    "--tls-cert-file", str(pki["server_cert"]),
                    "--tls-key-file", str(pki["server_key"]),
                ]
                if allow_tls_only:
                    cmd.append("--allow-tls-only-private-network")
                else:
                    cmd.extend([
                        "--client-ca-file", str(pki["ca_cert"]),
                        "--allowed-client-subjects", "kordex-replay-client",
                        "--auth-token-file", str(token_file),
                    ])
                if floor_file is not None:
                    cmd.extend(["--recovery-floor-file", str(floor_file), "--require-recovery-floor"])
                fh = open(log_path, "ab")
                proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT)
                fh.close()
                _wait_ready(f"{base_url}/readyz", pki["ca_cert"], proc, log_path)
                state["proc"] = proc
                return proc

            def restart_server() -> None:
                p = state["proc"]
                if p is not None and p.poll() is None:
                    p.terminate()
                    p.wait(timeout=10)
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

                # 1. Run unmodified scripts/m3_replay_registry_conformance.py with REAL process restarts!
                start_server()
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
                self.assertEqual(len(conf_result["tests"]), 7)
                self.assertIs(conf_result["qualificationAccepted"], False)

                # 2. Direct wire compatibility with scripts/verify-m3-evidence-provenance.py!
                # Restart with --allow-tls-only-private-network and verify reserve_run_context +
                # validate_run_reservation + claim_durable_replay_registry against live Go HTTPS server.
                if state["proc"] is not None:
                    state["proc"].terminate()
                    state["proc"].wait(timeout=10)
                start_server(allow_tls_only=True)

                prov = _load_provenance_module()
                now = dt.datetime.now(dt.timezone.utc)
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
                    "customerId": "kordex-internal-qualification",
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

                # Point provenance's HTTPS opener at our ephemeral test CA + report paths.
                orig_rep, orig_sig = prov.REPLAY_CONFORMANCE_REPORT, prov.REPLAY_CONFORMANCE_SIGNATURE
                orig_verify = prov.verify_replay_registry_conformance
                orig_build_opener = urllib.request.build_opener
                test_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                test_ctx.load_verify_locations(cafile=str(pki["ca_cert"]))
                try:
                    prov.verify_replay_registry_conformance = (
                        lambda t, now=None: orig_verify(t, report_path=rep_path, signature_path=rep_sig_path, now=now)
                    )
                    urllib.request.build_opener = lambda *handlers: orig_build_opener(
                        *handlers, urllib.request.HTTPSHandler(context=test_ctx)
                    )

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
                    prov.REPLAY_CONFORMANCE_REPORT = orig_rep
                    prov.REPLAY_CONFORMANCE_SIGNATURE = orig_sig
                    prov.verify_replay_registry_conformance = orig_verify
                    urllib.request.build_opener = orig_build_opener

                # 3. Optional real PostgreSQL 17 cold stop/start & pg_dump/psql stale-restore rollback test.
                pg_container = os.environ.get("KORDEX_TEST_PG_CONTAINER", "").strip()
                if pg_container:
                    # Take pg_dump at sequence 2 (after 1 accepted production run).
                    dump_sql = subprocess.run(
                        ["podman", "exec", pg_container, "pg_dump", "-U", "kordex", "-d", "kordex_replay_test", "--clean", "--if-exists"],
                        check=True, capture_output=True,
                    ).stdout
                    # Reserve a second production run (advances sequence to 3).
                    if state["proc"] is not None:
                        state["proc"].terminate()
                        state["proc"].wait(timeout=10)
                    start_server()
                    prod_cli = adapter_mod.HTTPSReplayRegistryClient(
                        endpoint=prod_url,
                        registry_identity=registry_id,
                        registry_public_key_pem=reg_pub_bytes,
                        runtime_config=rt_cfg,
                    )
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
                    self.assertGreaterEqual(r2["sequence"], 3)

                    # Cold-restart real PostgreSQL 17 container and verify live recovery via BeforeAcquire!
                    subprocess.run(["podman", "stop", "-t", "5", pg_container], check=True, stdout=subprocess.DEVNULL)
                    subprocess.run(["podman", "start", pg_container], check=True, stdout=subprocess.DEVNULL)
                    for _ in range(40):
                        chk = subprocess.run(
                            ["podman", "exec", pg_container, "pg_isready", "-U", "kordex", "-d", "kordex_replay_test"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                        if chk.returncode == 0:
                            break
                        time.sleep(0.25)
                    lk, _ = prod_cli.lookup_wire("run-prov-e2e-002", str(r2["runNonce"]))
                    self.assertEqual(lk["state"], "reserved")

                    # Restore stale pg_dump from sequence 2 -> startup with external floor=3 MUST FAIL CLOSED!
                    if state["proc"] is not None:
                        state["proc"].terminate()
                        state["proc"].wait(timeout=10)
                        state["proc"] = None
                    subprocess.run(
                        ["podman", "exec", "-i", pg_container, "psql", "-v", "ON_ERROR_STOP=1", "-U", "kordex", "-d", "kordex_replay_test"],
                        input=dump_sql, check=True, stdout=subprocess.DEVNULL,
                    )
                    floor_file = keys_dir / "replay-floor.json"
                    floor_file.write_text(
                        json.dumps([{"namespace": "production", "minSequence": int(r2["sequence"]), "minRunsCount": 2}]) + "\n",
                        encoding="utf-8",
                    )
                    os.chmod(floor_file, 0o644)
                    failed = subprocess.run(
                        [
                            str(binary),
                            "--listen", f"127.0.0.1:{port}",
                            "--database-url-file", str(db_url_file),
                            "--registry-identity", registry_id,
                            "--signing-key-file", str(reg_priv),
                            "--tls-cert-file", str(pki["server_cert"]),
                            "--tls-key-file", str(pki["server_key"]),
                            "--client-ca-file", str(pki["ca_cert"]),
                            "--auth-token-file", str(token_file),
                            "--recovery-floor-file", str(floor_file),
                            "--require-recovery-floor",
                        ],
                        capture_output=True, text=True,
                    )
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertIn("replay registry rollback detected", failed.stderr)
            finally:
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
