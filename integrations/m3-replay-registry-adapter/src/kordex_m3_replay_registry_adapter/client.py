"""Stdlib-only HTTPS client and isolated conformance adapter for Kordex M3 replay registry v1.

Never reads environment variables or CLI overrides to select endpoints or identities.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import tempfile
import threading
from typing import Callable
from urllib.parse import urlsplit

PROTOCOL_VERSION = "kordex-m3-replay-registry-v1"
CONFORMANCE_PATH_PREFIX = "/v1/conformance/kordex-conformance-"
MAX_CONFIG_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{2,127}$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
SIG_HEX_RE = re.compile(r"^[a-f0-9]{128}$")

RESERVE_WIRE_KEYS = {
    "schemaVersion",
    "action",
    "registryIdentity",
    "runId",
    "runNonce",
    "canonicalMatrixSha256",
    "trustConfigurationSha256",
    "sequence",
    "status",
    "registeredAt",
}
ACCEPT_WIRE_KEYS = {
    "schemaVersion",
    "action",
    "registryIdentity",
    "challenge",
    "runId",
    "runNonce",
    "manifestSha256",
    "reviewSha256",
    "trustConfigurationSha256",
    "canonicalMatrixSha256",
    "reservationSha256",
    "claim",
    "sequence",
    "committedAt",
}
LOOKUP_WIRE_KEYS = {
    "schemaVersion",
    "action",
    "registryIdentity",
    "runId",
    "runNonce",
    "state",
    "reservationId",
    "reservationSha256",
    "operationId",
    "sequence",
    "observedAt",
}
RESOLVE_WIRE_KEYS = {
    "schemaVersion",
    "action",
    "registryIdentity",
    "namespace",
    "challenge",
    "runId",
    "runNonce",
    "state",
    "operationId",
    "manifestSha256",
    "reviewSha256",
    "trustConfigurationSha256",
    "canonicalMatrixSha256",
    "reservationSha256",
    "sequence",
    "committedAt",
    "observedAt",
}


class ReplayAdapterError(ValueError):
    """Raised when replay registry transport, config, or signature checks fail closed."""


def canonical_json(value: object) -> bytes:
    try:
        return (
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as error:
        raise ReplayAdapterError("replay registry record is not canonicalizable") from error


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ReplayAdapterError(f"duplicate JSON field: {k}")
        out[k] = v
    return out


def _check_protected_path(path: Path, *, require_root_owned: bool, strict_secret: bool) -> None:
    if not path.is_absolute():
        raise ReplayAdapterError(f"protected runtime path must be absolute: {path}")
    if require_root_owned:
        for ancestor in path.parents:
            info = ancestor.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ReplayAdapterError(f"runtime ancestor directory is not protected: {ancestor}")
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ReplayAdapterError(f"runtime file must be a regular non-symlink file: {path}")
    if require_root_owned and info.st_uid != 0:
        raise ReplayAdapterError(f"runtime file must be root-owned: {path}")
    if strict_secret:
        if info.st_mode & 0o077:
            raise ReplayAdapterError(f"secret runtime file must not be group/world accessible: {path}")
    elif info.st_mode & 0o022:
        raise ReplayAdapterError(f"runtime file must not be group/world writable: {path}")


def _read_protected(path: Path, *, limit: int, require_root_owned: bool, strict_secret: bool) -> bytes:
    _check_protected_path(path, require_root_owned=require_root_owned, strict_secret=strict_secret)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if (
        not stat.S_ISREG(before.st_mode)
        or len(data) != before.st_size
        or len(data) > limit
        or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    ):
        raise ReplayAdapterError(f"runtime file changed or exceeded size limit: {path}")
    return data


def _verify_ed25519(payload: bytes, signature: bytes, public_key_pem: bytes) -> bool:
    if len(signature) != 64:
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="kordex-replay-verify-") as td:
            root = Path(td)
            (root / "payload").write_bytes(payload)
            (root / "sig").write_bytes(signature)
            (root / "pub.pem").write_bytes(public_key_pem)
            subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(root / "pub.pem"),
                    "-rawin",
                    "-in",
                    str(root / "payload"),
                    "-sigfile",
                    str(root / "sig"),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
    except (OSError, subprocess.CalledProcessError):
        return False


def deterministic_reservation_id(registry_identity: str, run_id: str, run_nonce: str, sequence: int) -> str:
    raw = canonical_json(
        {
            "registryIdentity": registry_identity,
            "runId": run_id,
            "runNonce": run_nonce,
            "sequence": sequence,
        }
    )
    return "res-" + hashlib.sha256(raw).hexdigest()[:24]


@dataclass(frozen=True)
class ReplayRuntimeConfig:
    ca_cert_file: Path
    client_cert_file: Path | None
    client_key_file: Path | None
    bearer_token: str | None
    timeout_seconds: int


def load_replay_runtime_config(path: Path, *, require_root_owned: bool = True) -> ReplayRuntimeConfig:
    raw = _read_protected(path, limit=MAX_CONFIG_BYTES, require_root_owned=require_root_owned, strict_secret=False)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    allowed = {"schemaVersion", "caCertFile", "clientCertFile", "clientKeyFile", "bearerTokenFile", "timeoutSeconds"}
    if not isinstance(doc, dict) or not set(doc).issubset(allowed) or doc.get("schemaVersion") != 1:
        raise ReplayAdapterError("replay runtime configuration is invalid")
    ca_cert = Path(str(doc.get("caCertFile", "")))
    _check_protected_path(ca_cert, require_root_owned=require_root_owned, strict_secret=False)

    cli_cert: Path | None = None
    cli_key: Path | None = None
    if bool(doc.get("clientCertFile")) != bool(doc.get("clientKeyFile")):
        raise ReplayAdapterError("clientCertFile and clientKeyFile must be configured together")
    if doc.get("clientCertFile") and doc.get("clientKeyFile"):
        cli_cert = Path(str(doc["clientCertFile"]))
        cli_key = Path(str(doc["clientKeyFile"]))
        _check_protected_path(cli_cert, require_root_owned=require_root_owned, strict_secret=False)
        _check_protected_path(cli_key, require_root_owned=require_root_owned, strict_secret=True)

    bearer: str | None = None
    if doc.get("bearerTokenFile") is not None:
        tok = _read_protected(
            Path(str(doc["bearerTokenFile"])),
            limit=4096,
            require_root_owned=require_root_owned,
            strict_secret=True,
        ).decode("utf-8").strip()
        if len(tok) < 16:
            raise ReplayAdapterError("bearer token must be at least 16 characters")
        bearer = tok

    if cli_cert is None and bearer is None:
        raise ReplayAdapterError("at least one client authentication mechanism (mTLS or bearerTokenFile) is required")

    timeout = doc.get("timeoutSeconds", 15)
    if type(timeout) is not int or timeout < 1 or timeout > 60:
        raise ReplayAdapterError("timeoutSeconds must be an integer between 1 and 60")

    return ReplayRuntimeConfig(
        ca_cert_file=ca_cert,
        client_cert_file=cli_cert,
        client_key_file=cli_key,
        bearer_token=bearer,
        timeout_seconds=timeout,
    )


class HTTPSReplayRegistryClient:
    """Production HTTPS client for the Kordex M3 durable replay registry v1."""

    def __init__(
        self,
        *,
        endpoint: str,
        registry_identity: str,
        registry_public_key_pem: bytes,
        runtime_config: ReplayRuntimeConfig,
    ) -> None:
        parsed = urlsplit(endpoint)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ReplayAdapterError("replay registry endpoint must be a credential-free HTTPS URL")
        if not IDENTITY_RE.fullmatch(registry_identity):
            raise ReplayAdapterError("registry_identity is malformed")
        self._endpoint = endpoint
        self._host = parsed.hostname
        self._port = parsed.port or 443
        self._path = parsed.path or "/"
        self._registry_identity = registry_identity
        self._registry_public_key_pem = registry_public_key_pem
        self._runtime_config = runtime_config

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_verify_locations(cafile=str(runtime_config.ca_cert_file))
        if runtime_config.client_cert_file and runtime_config.client_key_file:
            ctx.load_cert_chain(
                certfile=str(runtime_config.client_cert_file),
                keyfile=str(runtime_config.client_key_file),
            )
        self._ssl_context = ctx

    def _post(self, payload: dict[str, object]) -> tuple[dict[str, object], bytes]:
        body = canonical_json(payload)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Connection": "close",
            "User-Agent": "kordex-m3-replay-registry-adapter/1.0.0",
        }
        if self._runtime_config.bearer_token is not None:
            headers["Authorization"] = f"Bearer {self._runtime_config.bearer_token}"

        conn = http.client.HTTPSConnection(
            self._host,
            self._port,
            timeout=self._runtime_config.timeout_seconds,
            context=self._ssl_context,
        )
        try:
            conn.request("POST", self._path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            status = resp.status
        except (OSError, http.client.HTTPException, ssl.SSLError) as error:
            raise OSError(f"replay registry HTTPS request failed: {error}") from error
        finally:
            conn.close()

        if status != 200:
            raise ReplayAdapterError(f"replay registry rejected request with HTTP {status}")
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ReplayAdapterError("replay registry response exceeded size limit")
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(parsed, dict) or raw != canonical_json(parsed):
            raise ReplayAdapterError("replay registry response is not canonical JSON")
        return parsed, raw

    def reserve_wire(self, request: dict[str, object]) -> tuple[dict[str, object], bytes]:
        return self._post(request)

    def accept_wire(self, request: dict[str, object]) -> tuple[dict[str, object], bytes]:
        return self._post(request)

    def lookup_wire(self, run_id: str, run_nonce: str) -> tuple[dict[str, object], bytes]:
        return self._post({"schemaVersion": 1, "action": "lookup-run", "runId": run_id, "runNonce": run_nonce})

    def resolve_operation_wire(self, challenge: str, run_id: str, run_nonce: str) -> tuple[dict[str, object], bytes]:
        return self._post({
            "schemaVersion": 1,
            "action": "resolve-operation",
            "challenge": challenge,
            "runId": run_id,
            "runNonce": run_nonce,
        })

    def verify_wire_receipt(self, action: str, wire_receipt: dict[str, object]) -> bool:
        if not isinstance(wire_receipt, dict):
            return False
        sig_hex = wire_receipt.get("signature")
        if not isinstance(sig_hex, str) or not SIG_HEX_RE.fullmatch(sig_hex):
            return False
        unsigned = {k: v for k, v in wire_receipt.items() if k != "signature"}
        expected_keys = {
            "reserve-run": RESERVE_WIRE_KEYS,
            "accept-run": ACCEPT_WIRE_KEYS,
            "lookup-run": LOOKUP_WIRE_KEYS,
            "resolve-operation": RESOLVE_WIRE_KEYS,
        }.get(action)
        if expected_keys is None or set(unsigned) != expected_keys:
            return False
        if unsigned.get("action") != action or unsigned.get("registryIdentity") != self._registry_identity:
            return False
        return _verify_ed25519(canonical_json(unsigned), bytes.fromhex(sig_hex), self._registry_public_key_pem)


class ConformanceReplayRegistryAdapter:
    """Adapter implementing ``scripts/m3_replay_registry_conformance.py`` strictly on isolated endpoints."""

    def __init__(
        self,
        *,
        endpoint: str,
        registry_identity: str,
        registry_public_key_pem: bytes,
        runtime_config: ReplayRuntimeConfig,
        restart_hook: Callable[[], None],
        ambiguous_exc_type: type[Exception],
    ) -> None:
        parsed = urlsplit(endpoint)
        if not parsed.path.startswith(CONFORMANCE_PATH_PREFIX):
            raise ReplayAdapterError(
                f"conformance adapter must target an isolated {CONFORMANCE_PATH_PREFIX}* endpoint"
            )
        self._client = HTTPSReplayRegistryClient(
            endpoint=endpoint,
            registry_identity=registry_identity,
            registry_public_key_pem=registry_public_key_pem,
            runtime_config=runtime_config,
        )
        self._endpoint = endpoint
        self._registry_identity = registry_identity
        self._restart_hook = restart_hook
        self._ambiguous_exc_type = ambiguous_exc_type
        self._lock = threading.Lock()
        self._armed_lost_ack: set[str] = set()

    def identity(self) -> dict[str, object]:
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "registryIdentity": self._registry_identity,
            "endpoint": self._endpoint,
            "isolatedTestEndpoint": True,
        }

    def lose_next_ack(self, action: str) -> None:
        if action not in {"reserve-run", "accept-run"}:
            raise ReplayAdapterError(f"unsupported lost-ack action: {action}")
        with self._lock:
            self._armed_lost_ack.add(action)

    def _consume_lost_ack(self, action: str) -> bool:
        with self._lock:
            if action in self._armed_lost_ack:
                self._armed_lost_ack.remove(action)
                return True
            return False

    def reserve(self, request: dict[str, object]) -> dict[str, object]:
        wire, raw = self._client.reserve_wire(request)
        if self._consume_lost_ack("reserve-run"):
            raise self._ambiguous_exc_type("isolated conformance lost acknowledgement after durable reserve-run commit")
        out = dict(wire)
        seq = wire.get("sequence")
        if isinstance(seq, int) and seq > 0:
            out["reservationId"] = deterministic_reservation_id(
                str(wire["registryIdentity"]),
                str(wire["runId"]),
                str(wire["runNonce"]),
                seq,
            )
            out["reservationSha256"] = hashlib.sha256(raw).hexdigest()
        return out

    def accept(self, request: dict[str, object]) -> dict[str, object]:
        wire, _ = self._client.accept_wire(request)
        if self._consume_lost_ack("accept-run"):
            raise self._ambiguous_exc_type("isolated conformance lost acknowledgement after durable accept-run commit")
        return dict(wire)

    def lookup(self, request: dict[str, object]) -> dict[str, object]:
        wire, _ = self._client.lookup_wire(str(request["runId"]), str(request["runNonce"]))
        return dict(wire)

    def restart_and_reopen(self) -> None:
        self._restart_hook()

    def verify_receipt(self, action: str, receipt: dict[str, object]) -> bool:
        if not isinstance(receipt, dict):
            return False
        wire = dict(receipt)
        if action == "reserve-run":
            wire.pop("reservationId", None)
            wire.pop("reservationSha256", None)
        return self._client.verify_wire_receipt(action, wire)
