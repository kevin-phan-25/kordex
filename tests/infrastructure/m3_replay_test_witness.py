"""TEST-ONLY stdlib HTTPS mTLS witness implementing kordex-recovery-witness-v1.

Strictly for local/CI integration tests of kordex-replay-registry. An in-process
or local test witness does NOT provide genuine production non-rollbackability.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit

PROTOCOL_VERSION = "kordex-recovery-witness-v1"
EMPTY_DIGEST = "0" * 64


def _verify_ed25519(pub_path: Path, payload: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="kordex-wit-ver-") as td:
            p = Path(td)
            (p / "payload").write_bytes(payload)
            (p / "sig").write_bytes(signature)
            subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                    "-inkey", str(pub_path), "-in", str(p / "payload"), "-sigfile", str(p / "sig"),
                ],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            return True
    except (OSError, subprocess.CalledProcessError):
        return False


def _b64_raw_decode(value: str) -> bytes:
    pad = "=" * (-len(value) % 4)
    return base64.b64decode(value + pad, validate=True)


def _b64_raw_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


class TestReplayWitness:
    """TEST-ONLY mTLS HTTPS kordex-recovery-witness-v1 server for E2E tests."""

    def __init__(
        self,
        endpoint: str,
        ca_cert: Path,
        server_cert: Path,
        server_key: Path,
        authority_pub: Path,
        witness_priv: Path,
        witness_id: str,
        authority_id: str,
        authority_fp: str,
        canonical_json_fn,
        sign_fn,
    ) -> None:
        parsed = urlsplit(endpoint)
        assert parsed.hostname and parsed.port
        self.witness_id = witness_id
        self.authority_id = authority_id
        self.authority_fp = authority_fp
        self.authority_pub = authority_pub
        self.witness_priv = witness_priv
        self.canonical_json = canonical_json_fn
        self.sign = sign_fn
        self._lock = threading.Lock()
        self._heads: dict[tuple[str, str], dict[str, object]] = {}

        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, obj: dict[str, object]) -> None:
                raw = owner.canonical_json(obj)
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 128 * 1024:
                    self.send_error(400)
                    return
                raw = self.rfile.read(length)
                try:
                    req = json.loads(raw.decode("utf-8"))
                except Exception:  # noqa: BLE001
                    self.send_error(400)
                    return

                if self.path == "/v1/checkpoints/read":
                    sig_b64 = str(req.get("signature", ""))
                    unsigned = dict(req)
                    unsigned["signature"] = ""
                    if not _verify_ed25519(owner.authority_pub, owner.canonical_json(unsigned), _b64_raw_decode(sig_b64)):
                        self.send_error(401)
                        return
                    key = (str(req["customerId"]), str(req["namespace"]))
                    with owner._lock:
                        head = owner._heads.get(
                            key,
                            {
                                "sequence": -1,
                                "digest": EMPTY_DIGEST,
                                "previousDigest": "",
                                "operationId": "",
                                "operationSha256": "",
                            },
                        )
                    receipt = {
                        "protocolVersion": PROTOCOL_VERSION,
                        "witnessId": owner.witness_id,
                        "authorityId": owner.authority_id,
                        "authorityKeyFingerprint": owner.authority_fp,
                        "customerId": key[0],
                        "namespace": key[1],
                        "sequence": head["sequence"],
                        "digest": head["digest"],
                        "previousDigest": head["previousDigest"],
                        "operationId": head["operationId"],
                        "operationSha256": head["operationSha256"],
                        "requestId": str(req["requestId"]),
                        "issuedAt": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                        "signature": "",
                    }
                    receipt["signature"] = _b64_raw_encode(owner.sign(owner.witness_priv, owner.canonical_json(receipt)))
                    self._send_json(200, receipt)
                    return

                if self.path == "/v1/checkpoints/advance":
                    req_sig = _b64_raw_decode(str(req.get("requestSignature", "")))
                    unsigned = dict(req)
                    unsigned["requestSignature"] = ""
                    if not _verify_ed25519(owner.authority_pub, owner.canonical_json(unsigned), req_sig):
                        self.send_error(401)
                        return
                    cp = req["checkpoint"]
                    payload = _b64_raw_decode(str(req["payload"]))
                    cp_sig = _b64_raw_decode(str(req["checkpointSignature"]))
                    if hashlib.sha256(payload).hexdigest() != cp["digest"]:
                        self.send_error(400)
                        return
                    if not _verify_ed25519(owner.authority_pub, payload, cp_sig):
                        self.send_error(401)
                        return
                    key = (str(cp["customerId"]), str(cp["namespace"]))
                    with owner._lock:
                        cur = owner._heads.get(
                            key,
                            {
                                "sequence": -1,
                                "digest": EMPTY_DIGEST,
                                "previousDigest": "",
                                "operationId": "",
                                "operationSha256": "",
                            },
                        )
                        req_seq = int(cp["sequence"])
                        if cur["sequence"] == req_seq:
                            if (
                                cur["digest"] != cp["digest"]
                                or cur["previousDigest"] != cp["previousDigest"]
                                or cur["operationId"] != cp["operationId"]
                                or cur["operationSha256"] != cp["operationSha256"]
                            ):
                                self.send_error(409)
                                return
                        elif req_seq == int(cur["sequence"]) + 1 and cp["previousDigest"] == cur["digest"]:
                            owner._heads[key] = {
                                "sequence": req_seq,
                                "digest": str(cp["digest"]),
                                "previousDigest": str(cp["previousDigest"]),
                                "operationId": str(cp["operationId"]),
                                "operationSha256": str(cp["operationSha256"]),
                            }
                        else:
                            self.send_error(409)
                            return
                        head = owner._heads[key]
                    receipt = {
                        "protocolVersion": PROTOCOL_VERSION,
                        "witnessId": owner.witness_id,
                        "authorityId": owner.authority_id,
                        "authorityKeyFingerprint": owner.authority_fp,
                        "customerId": key[0],
                        "namespace": key[1],
                        "sequence": head["sequence"],
                        "digest": head["digest"],
                        "previousDigest": head["previousDigest"],
                        "operationId": head["operationId"],
                        "operationSha256": head["operationSha256"],
                        "requestId": str(cp["requestId"]),
                        "issuedAt": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                        "signature": "",
                    }
                    receipt["signature"] = _b64_raw_encode(owner.sign(owner.witness_priv, owner.canonical_json(receipt)))
                    self._send_json(200, receipt)
                    return

                self.send_error(404)

        self._server = ThreadingHTTPServer((parsed.hostname, parsed.port), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
        ctx.load_verify_locations(cafile=str(ca_cert))
        ctx.verify_mode = ssl.CERT_REQUIRED
        self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
