#!/usr/bin/env python3
"""Exercise the async API worker alongside the synchronous browser driver."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[2]
WORKER = ROOT / "tests/integration/quickstart_api_request_client.py"


class _ProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(204)
        self.end_headers()

    def log_message(self, _format: str, *_args: object) -> None:
        return


class _ProbeServer(ThreadingHTTPServer):
    daemon_threads = True


def _issue_server_certificate(directory: Path, label: str) -> tuple[Path, Path, Path]:
    ca_key = directory / f"{label}-ca.key"
    ca_cert = directory / f"{label}-ca.crt"
    server_key = directory / f"{label}-server.key"
    request = directory / f"{label}-server.csr"
    server_cert = directory / f"{label}-server.crt"
    extensions = directory / f"{label}-server.ext"
    commands = [
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
         "-out", str(ca_cert), "-days", "2", "-subj", f"/CN={label} test CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(server_key),
         "-out", str(request), "-subj", "/CN=127.0.0.1"],
    ]
    for command in commands:
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
    extensions.write_text(
        "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
        encoding="ascii",
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(request), "-CA", str(ca_cert), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(server_cert), "-days", "2", "-extfile", str(extensions)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30,
    )
    return ca_cert, server_cert, server_key


class QuickstartAPIRequestClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.environ.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0":
            raise RuntimeError("TLS verification is disabled by the test environment")
        cls.temp = tempfile.TemporaryDirectory(prefix="kordex-api-client-test-")
        cls.directory = Path(cls.temp.name)
        cls.trusted_ca, trusted_cert, trusted_key = _issue_server_certificate(cls.directory, "quickstart")
        _, unrelated_cert, unrelated_key = _issue_server_certificate(cls.directory, "unrelated")
        cls.trusted_server, cls.trusted_thread, cls.trusted_url = cls._start_server(trusted_cert, trusted_key)
        cls.unrelated_server, cls.unrelated_thread, cls.unrelated_url = cls._start_server(unrelated_cert, unrelated_key)

    @classmethod
    def _start_server(cls, certificate: Path, key: Path) -> tuple[_ProbeServer, threading.Thread, str]:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(certificate), str(key))
        server = _ProbeServer(("127.0.0.1", 0), _ProbeHandler)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, f"https://127.0.0.1:{server.server_address[1]}/probe"

    @classmethod
    def tearDownClass(cls) -> None:
        for server, thread in ((cls.trusted_server, cls.trusted_thread), (cls.unrelated_server, cls.unrelated_thread)):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        cls.temp.cleanup()

    def _run_worker_while_sync_driver_is_active(self, url: str) -> dict[str, object]:
        env = os.environ.copy()
        env["NODE_EXTRA_CA_CERTS"] = str(self.trusted_ca)
        with sync_playwright():
            # The production journey keeps its synchronous Chromium controller
            # active while this separate process creates the async API client.
            result = subprocess.run(
                [sys.executable, str(WORKER)], input=json.dumps({"action": "get", "url": url}),
                text=True, capture_output=True, env=env, timeout=30, check=False,
            )
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"Isolated API worker returned no structured result (exit={result.returncode})")
        return {"exitCode": result.returncode, **payload}

    def test_async_api_worker_accepts_quickstart_ca_with_sync_browser_driver_active(self) -> None:
        result = self._run_worker_while_sync_driver_is_active(self.trusted_url)
        self.assertEqual(result, {"exitCode": 0, "result": "PASS", "status": 204})

    def test_async_api_worker_rejects_unrelated_ca_with_sync_browser_driver_active(self) -> None:
        result = self._run_worker_while_sync_driver_is_active(self.unrelated_url)
        self.assertEqual(result, {"exitCode": 1, "result": "FAIL", "error": "tls_verification_failed"})


if __name__ == "__main__":
    unittest.main()
