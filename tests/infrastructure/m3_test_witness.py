"""Ephemeral HTTPS witness protocol fixture; never production security evidence."""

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


def _verify_ed25519(pub_path: Path, payload: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory(prefix="kordex-test-witness-verify-") as td:
        payload_path, signature_path = Path(td) / "payload", Path(td) / "signature"
        payload_path.write_bytes(payload)
        signature_path.write_bytes(signature)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(pub_path),
             "-in", str(payload_path), "-sigfile", str(signature_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return result.returncode == 0


class TestRecoveryWitness:
    """Short-lived process fixture with volatile storage, explicitly test-only."""

    def __init__(self, endpoint: str, ca_cert: Path, server_cert: Path, server_key: Path,
                 authority_pub: Path, witness_priv: Path, witness_id: str,
                 authority_id: str, authority_fp: str, canonical_json, sign_ed25519) -> None:
        self.authority_pub = authority_pub
        self.witness_priv = witness_priv
        self.witness_id = witness_id
        self.authority_id = authority_id
        self.authority_fp = authority_fp
        self.canonical_json = canonical_json
        self.sign_ed25519 = sign_ed25519
        self.heads: dict[tuple[str, str], dict] = {}
        self.lock = threading.RLock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def respond(self, code: int, obj: dict) -> None:
                raw = parent.canonical_json(obj)
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def read_body(self) -> dict:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 64 * 1024:
                    raise ValueError("invalid request size")
                return json.loads(self.rfile.read(length))

            def receipt(self, request_id: str, customer: str, namespace: str) -> dict:
                state = parent.heads.get((customer, namespace))
                if state is None:
                    state = {
                        "protocolVersion": "kordex-recovery-witness-v1", "witnessId": parent.witness_id,
                        "authorityId": parent.authority_id, "authorityKeyFingerprint": parent.authority_fp,
                        "customerId": customer, "namespace": namespace, "sequence": -1,
                        "digest": "0" * 64, "previousDigest": "", "operationId": "",
                        "operationSha256": "",
                    }
                result = dict(state)
                result.update({"requestId": request_id, "issuedAt": dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"), "signature": ""})
                result["signature"] = base64.b64encode(parent.sign_ed25519(parent.witness_priv, parent.canonical_json(result))).decode("ascii").rstrip("=")
                return result

            def do_POST(self):
                try:
                    body = self.read_body()
                    if self.path == "/v1/checkpoints/read":
                        unsigned = dict(body)
                        signature = base64.b64decode(unsigned["signature"] + "==")
                        unsigned["signature"] = ""
                        if not _verify_ed25519(parent.authority_pub, parent.canonical_json(unsigned), signature):
                            self.respond(401, {"error": "invalid authority read signature"})
                            return
                        if body.get("protocolVersion") != "kordex-recovery-witness-v1" or body.get("witnessId") != parent.witness_id or body.get("authorityId") != parent.authority_id or body.get("authorityKeyFingerprint") != parent.authority_fp:
                            self.respond(409, {"error": "read identity mismatch"})
                            return
                        with parent.lock:
                            self.respond(200, self.receipt(body["requestId"], body["customerId"], body["namespace"]))
                        return
                    if self.path != "/v1/checkpoints/advance":
                        self.respond(404, {"error": "not found"})
                        return
                    unsigned = dict(body)
                    request_signature = base64.b64decode(unsigned["requestSignature"] + "==")
                    unsigned["requestSignature"] = ""
                    if not _verify_ed25519(parent.authority_pub, parent.canonical_json(unsigned), request_signature):
                        self.respond(401, {"error": "invalid request signature"})
                        return
                    cp = body["checkpoint"]
                    raw = base64.b64decode(body["payload"] + "==")
                    cp_signature = base64.b64decode(body["checkpointSignature"] + "==")
                    event = json.loads(raw)
                    if not _verify_ed25519(parent.authority_pub, raw, cp_signature) or hashlib.sha256(raw).hexdigest() != cp["digest"]:
                        self.respond(401, {"error": "invalid checkpoint signature or digest"})
                        return
                    if event["customerId"] != cp["customerId"] or event["namespace"] != cp["namespace"] or event["sequence"] != cp["sequence"] or event["operationId"] != cp["operationId"]:
                        self.respond(409, {"error": "event binding mismatch"})
                        return
                    key = (cp["customerId"], cp["namespace"])
                    with parent.lock:
                        current = parent.heads.get(key)
                        current_seq = -1 if current is None else current["sequence"]
                        current_digest = "0" * 64 if current is None else current["digest"]
                        exact_replay = current is not None and cp["sequence"] == current_seq and cp["digest"] == current["digest"] and cp["operationId"] == current["operationId"]
                        if not exact_replay and (cp["sequence"] != current_seq + 1 or cp["previousDigest"] != current_digest):
                            self.respond(409, {"error": "non-monotonic checkpoint"})
                            return
                        if not exact_replay:
                            parent.heads[key] = {
                                "protocolVersion": "kordex-recovery-witness-v1", "witnessId": parent.witness_id,
                                "authorityId": parent.authority_id, "authorityKeyFingerprint": parent.authority_fp,
                                "customerId": cp["customerId"], "namespace": cp["namespace"],
                                "sequence": cp["sequence"], "digest": cp["digest"], "previousDigest": cp["previousDigest"],
                                "operationId": cp["operationId"], "operationSha256": cp["operationSha256"],
                            }
                        self.respond(200, self.receipt(cp["requestId"], *key))
                except Exception as exc:  # fixtures return errors; clients must fail closed
                    print(f"test witness fixture rejected request: {exc}", flush=True)
                    self.respond(400, {"error": str(exc)})

        port = int(endpoint.rsplit(":", 1)[1])
        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(server_cert), str(server_key))
        context.load_verify_locations(cafile=str(ca_cert))
        context.verify_mode = ssl.CERT_REQUIRED
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
