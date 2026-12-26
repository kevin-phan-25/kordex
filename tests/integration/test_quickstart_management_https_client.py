from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import TestCase
from unittest.mock import patch

from tests.integration.quickstart_restart_matrix import (
    LoopbackHTTPSConnection,
    RestartExperimentError,
    classify_management_request_failure,
    management_https_get,
    summarize_agroal_metrics,
    summarize_keycloak_health,
)


HEALTH_READY = json.dumps({
    "status": "UP",
    "checks": [{"name": "Keycloak database connections health check", "status": "UP"}],
}).encode()
POOL_METRICS = (
    b"agroal_available_count{pool=\"default\"} 10\n"
    b"agroal_active_count{pool=\"default\"} 2\n"
    b"agroal_awaiting_count{pool=\"default\"} 0\n"
)


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, _request: object, _client_address: object) -> None:
        # The cleartext negative control deliberately causes a TLS handshake error.
        return


class QuickstartManagementHTTPSClientTests(TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tempdir = tempfile.TemporaryDirectory(prefix="kordex-management-https-")
        cls.pki = Path(cls.tempdir.name)
        cls.ca_key = cls.pki / "ca.key"
        cls.ca_cert = cls.pki / "ca.crt"
        cls.server_key = cls.pki / "server.key"
        cls.server_csr = cls.pki / "server.csr"
        cls.server_cert = cls.pki / "server.crt"
        extensions = cls.pki / "server.ext"
        extensions.write_text(
            "subjectAltName=DNS:keycloak.localhost\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n",
            encoding="ascii",
        )
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(cls.ca_key), "-out", str(cls.ca_cert), "-days", "2",
            "-subj", "/CN=KORDEX local management test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ], check=True, capture_output=True, timeout=15)
        subprocess.run([
            "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(cls.server_key), "-out", str(cls.server_csr),
            "-subj", "/CN=keycloak.localhost",
        ], check=True, capture_output=True, timeout=15)
        subprocess.run([
            "openssl", "x509", "-req", "-in", str(cls.server_csr),
            "-CA", str(cls.ca_cert), "-CAkey", str(cls.ca_key), "-CAcreateserial",
            "-out", str(cls.server_cert), "-days", "1", "-extfile", str(extensions),
        ], check=True, capture_output=True, timeout=15)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    def setUp(self) -> None:
        self.responses = {
            "/health/ready": (200, HEALTH_READY, "application/json"),
            "/metrics": (200, POOL_METRICS, "text/plain; version=0.0.4"),
            "/error": (503, b"temporarily unavailable", "text/plain"),
            "/malformed": (200, b"{bad json", "application/json"),
        }
        responses = self.responses

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(handler_self) -> None:
                status, body, content_type = responses.get(
                    handler_self.path, (404, b"missing", "text/plain"),
                )
                handler_self.send_response(status)
                handler_self.send_header("Content-Type", content_type)
                handler_self.send_header("Content-Length", str(len(body)))
                handler_self.send_header("Connection", "close")
                handler_self.end_headers()
                handler_self.wfile.write(body)

            def log_message(handler_self, _format: str, *_args: object) -> None:
                return

        self.server = QuietThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(str(self.server_cert), str(self.server_key))
        self.server.socket = server_context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=3)

    def trusted_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=str(self.ca_cert))

    def test_production_client_reads_verified_health_and_pool_metrics_despite_proxy_environment(self) -> None:
        context = self.trusted_context()
        proxy = {key: "http://127.0.0.1:1" for key in (
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
        )}
        proxy["NO_PROXY"] = ""
        proxy["no_proxy"] = ""
        stages: list[str] = []
        with patch.dict(os.environ, proxy):
            health_status, health_body = management_https_get(
                self.port, context, "/health/ready", 65536, on_stage=stages.append,
            )
            metrics_status, metrics_body = management_https_get(
                self.port, context, "/metrics", 1024 * 1024, on_stage=stages.append,
            )
        self.assertEqual(health_status, 200)
        self.assertEqual(summarize_keycloak_health(health_status, health_body)["databaseCheckStatus"], "UP")
        self.assertEqual(metrics_status, 200)
        self.assertEqual(set(summarize_agroal_metrics(metrics_body)), {
            "availableCount", "activeCount", "awaitingCount",
        })
        self.assertEqual(stages, [
            "create_readiness_https_connection", "send_readiness_https_request",
            "receive_readiness_https_response", "read_readiness_https_body",
            "create_metrics_https_connection", "send_metrics_https_request",
            "receive_metrics_https_response", "read_metrics_https_body",
        ])

    def test_invalid_hostname_and_untrusted_ca_fail_tls_verification(self) -> None:
        wrong_hostname = LoopbackHTTPSConnection(
            "wrong.localhost", port=self.port, timeout=3, context=self.trusted_context(),
        )
        try:
            with self.assertRaises(ssl.SSLCertVerificationError):
                wrong_hostname.request("GET", "/health/ready")
        finally:
            wrong_hostname.close()

        untrusted = LoopbackHTTPSConnection(
            "keycloak.localhost", port=self.port, timeout=3, context=ssl.create_default_context(),
        )
        try:
            with self.assertRaises(ssl.SSLCertVerificationError):
                untrusted.request("GET", "/health/ready")
        finally:
            untrusted.close()

    def test_unavailable_listener_is_classified_as_refused(self) -> None:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            closed_port = listener.getsockname()[1]
        with self.assertRaises(ConnectionRefusedError) as caught:
            management_https_get(closed_port, self.trusted_context(), "/health/ready", 1024)
        self.assertEqual(classify_management_request_failure(caught.exception), "tcp_connection_refused")

    def test_http_error_and_malformed_payload_are_distinguishable(self) -> None:
        self.responses["/health/ready"] = (503, b"temporarily unavailable", "text/plain")
        status, body = management_https_get(self.port, self.trusted_context(), "/health/ready", 1024)
        self.assertEqual(status, 503)
        self.assertEqual(body, b"temporarily unavailable")
        self.responses["/health/ready"] = (200, b"{bad json", "application/json")
        status, body = management_https_get(self.port, self.trusted_context(), "/health/ready", 1024)
        with self.assertRaises(RestartExperimentError):
            summarize_keycloak_health(status, body)

    def test_response_read_is_bounded_and_argument_types_fail_before_connect(self) -> None:
        status, body = management_https_get(self.port, self.trusted_context(), "/health/ready", 8)
        self.assertEqual(status, 200)
        self.assertEqual(len(body), 9)
        for args in (
            (str(self.port), self.trusted_context(), "/health/ready", 8),
            (self.port, object(), "/health/ready", 8),
            (self.port, self.trusted_context(), [], 8),
            (self.port, self.trusted_context(), "/health/ready", True),
        ):
            with self.subTest(args=args[0:1]):
                with self.assertRaises((TypeError, ValueError)):
                    management_https_get(*args)

    def test_cleartext_request_does_not_receive_an_http_success(self) -> None:
        client = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            with self.assertRaises((OSError, http.client.HTTPException)):
                client.request("GET", "/health/ready")
                client.getresponse()
        finally:
            client.close()


if __name__ == "__main__":
    import unittest

    unittest.main()
