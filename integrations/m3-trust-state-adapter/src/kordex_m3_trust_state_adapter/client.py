"""Transport-neutral HTTPS client for Kordex M3 monotonic trust-state v2.

This module intentionally uses only the Python standard library and never reads
environment variables or CLI arguments to override endpoints or identities.
"""

from __future__ import annotations

from dataclasses import dataclass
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
from urllib.parse import urlsplit

PROTOCOL_VERSION = "kordex-m3-trust-state-v2"
OPERATION_PROTOCOL_VERSION = "kordex-m3-trust-state-operation-v1"
CONFORMANCE_PREFIX = "kordex-conformance-"
MAX_CONFIG_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{2,127}$")
ENDPOINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{2,255}$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class AdapterError(ValueError):
    """Raised when runtime configuration, TLS verification, or HTTPS I/O fails closed."""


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
        raise AdapterError("trust-state payload is not canonicalizable") from error


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise AdapterError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _check_protected_path(path: Path, *, require_root_owned: bool, strict_secret: bool) -> None:
    if not path.is_absolute():
        raise AdapterError(f"protected runtime path must be absolute: {path}")
    if require_root_owned:
        for ancestor in path.parents:
            try:
                info = ancestor.lstat()
            except OSError as error:
                raise AdapterError(f"runtime config directory is unavailable: {ancestor}") from error
            if (
                stat.S_ISLNK(info.st_mode)
                or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o022
            ):
                raise AdapterError(f"runtime config ancestor directory is not protected: {ancestor}")
    try:
        info = path.lstat()
    except OSError as error:
        raise AdapterError(f"protected runtime file is unavailable: {path}") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise AdapterError(f"runtime file must be a regular non-symlink file: {path}")
    if require_root_owned and info.st_uid != 0:
        raise AdapterError(f"runtime file must be root-owned: {path}")
    if strict_secret:
        if info.st_mode & 0o077:
            raise AdapterError(f"secret runtime file must not be group/world accessible: {path}")
    elif info.st_mode & 0o022:
        raise AdapterError(f"runtime file must not be group/world writable: {path}")


def _read_regular_protected(
    path: Path,
    *,
    limit: int,
    require_root_owned: bool,
    strict_secret: bool,
) -> bytes:
    _check_protected_path(path, require_root_owned=require_root_owned, strict_secret=strict_secret)
    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            data = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
    except OSError as error:
        raise AdapterError(f"unable to read protected runtime file: {path}") from error
    if (
        not stat.S_ISREG(before.st_mode)
        or len(data) != before.st_size
        or len(data) > limit
        or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    ):
        raise AdapterError(f"runtime file changed or exceeded size limit while reading: {path}")
    return data


def _validate_https_endpoint(endpoint_reference: str) -> tuple[str, int, str]:
    if not isinstance(endpoint_reference, str) or not ENDPOINT_RE.fullmatch(endpoint_reference):
        raise AdapterError("endpointReference is malformed")
    parsed = urlsplit(endpoint_reference)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise AdapterError("endpointReference must be a credential-free HTTPS URL")
    port = parsed.port or 443
    base_path = parsed.path.rstrip("/")
    return parsed.hostname, port, base_path


@dataclass(frozen=True)
class RuntimeConfig:
    customer_id: str
    ca_cert_file: Path
    client_cert_file: Path | None
    client_key_file: Path | None
    bearer_token: str | None
    timeout_seconds: int
    conformance_root_private_key_file: Path | None
    allowed_backend_identity: str | None
    allowed_endpoint_reference: str | None


def load_runtime_config(path: Path, *, require_root_owned: bool = True) -> RuntimeConfig:
    raw = _read_regular_protected(
        path,
        limit=MAX_CONFIG_BYTES,
        require_root_owned=require_root_owned,
        strict_secret=False,
    )
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise AdapterError("runtime configuration is malformed JSON") from error
    allowed_keys = {
        "schemaVersion",
        "customerId",
        "caCertFile",
        "clientCertFile",
        "clientKeyFile",
        "bearerTokenFile",
        "timeoutSeconds",
        "conformanceRootPrivateKeyFile",
        "allowedBackendIdentity",
        "allowedEndpointReference",
    }
    if not isinstance(doc, dict) or not set(doc).issubset(allowed_keys):
        raise AdapterError("runtime configuration contains unsupported fields")
    if type(doc.get("schemaVersion")) is not int or doc["schemaVersion"] != 1:
        raise AdapterError("runtime configuration schemaVersion must be 1")
    customer_id = doc.get("customerId")
    if not isinstance(customer_id, str) or not IDENTITY_RE.fullmatch(customer_id):
        raise AdapterError("runtime configuration customerId is invalid")

    ca_raw = doc.get("caCertFile")
    if not isinstance(ca_raw, str) or not ca_raw:
        raise AdapterError("runtime configuration caCertFile is required")
    ca_cert_file = Path(ca_raw)
    _check_protected_path(ca_cert_file, require_root_owned=require_root_owned, strict_secret=False)

    client_cert_raw = doc.get("clientCertFile")
    client_key_raw = doc.get("clientKeyFile")
    if bool(client_cert_raw) != bool(client_key_raw):
        raise AdapterError("clientCertFile and clientKeyFile must be configured together")
    client_cert_file: Path | None = None
    client_key_file: Path | None = None
    if client_cert_raw and client_key_raw:
        if not isinstance(client_cert_raw, str) or not isinstance(client_key_raw, str):
            raise AdapterError("clientCertFile and clientKeyFile must be strings")
        client_cert_file = Path(client_cert_raw)
        client_key_file = Path(client_key_raw)
        _check_protected_path(client_cert_file, require_root_owned=require_root_owned, strict_secret=False)
        _check_protected_path(client_key_file, require_root_owned=require_root_owned, strict_secret=True)

    bearer_token: str | None = None
    bearer_raw = doc.get("bearerTokenFile")
    if bearer_raw is not None:
        if not isinstance(bearer_raw, str) or not bearer_raw:
            raise AdapterError("bearerTokenFile must be a non-empty file path")
        token_bytes = _read_regular_protected(
            Path(bearer_raw),
            limit=4096,
            require_root_owned=require_root_owned,
            strict_secret=True,
        )
        token_val = token_bytes.decode("utf-8").strip()
        if len(token_val) < 16:
            raise AdapterError("bearer token must be at least 16 characters")
        bearer_token = token_val

    if client_cert_file is None and bearer_token is None:
        raise AdapterError("at least one client authentication mechanism (mTLS or bearerTokenFile) is required")

    timeout = doc.get("timeoutSeconds", 15)
    if type(timeout) is not int or timeout < 1 or timeout > 60:
        raise AdapterError("timeoutSeconds must be an integer between 1 and 60")

    conf_key_file: Path | None = None
    conf_raw = doc.get("conformanceRootPrivateKeyFile")
    if conf_raw is not None:
        if not isinstance(conf_raw, str) or not conf_raw:
            raise AdapterError("conformanceRootPrivateKeyFile must be a non-empty file path")
        conf_key_file = Path(conf_raw)
        _check_protected_path(conf_key_file, require_root_owned=require_root_owned, strict_secret=True)

    allowed_backend = doc.get("allowedBackendIdentity")
    if allowed_backend is not None:
        if not isinstance(allowed_backend, str) or not IDENTITY_RE.fullmatch(allowed_backend):
            raise AdapterError("allowedBackendIdentity is invalid")
    allowed_endpoint = doc.get("allowedEndpointReference")
    if allowed_endpoint is not None:
        _validate_https_endpoint(allowed_endpoint)

    return RuntimeConfig(
        customer_id=customer_id,
        ca_cert_file=ca_cert_file,
        client_cert_file=client_cert_file,
        client_key_file=client_key_file,
        bearer_token=bearer_token,
        timeout_seconds=timeout,
        conformance_root_private_key_file=conf_key_file,
        allowed_backend_identity=allowed_backend,
        allowed_endpoint_reference=allowed_endpoint,
    )


class HTTPSTrustStateTransport:
    """Production HTTPS transport for the Kordex monotonic trust-state v2 service.

    Deliberately exposes no fault-injection hooks (such as lose_next_ack) and no
    reset/delete operations.
    """

    def __init__(
        self,
        *,
        customer_id: str,
        backend_identity: str,
        namespace: str,
        endpoint_reference: str,
        runtime_config: RuntimeConfig,
        allow_conformance_namespace: bool = False,
    ) -> None:
        if (
            not isinstance(customer_id, str)
            or not IDENTITY_RE.fullmatch(customer_id)
            or not isinstance(backend_identity, str)
            or not IDENTITY_RE.fullmatch(backend_identity)
            or not isinstance(namespace, str)
            or not IDENTITY_RE.fullmatch(namespace)
        ):
            raise AdapterError("trust-state identity or namespace is malformed")
        if customer_id != runtime_config.customer_id:
            raise AdapterError("customerId differs from protected adapter runtime configuration")
        if (
            runtime_config.allowed_backend_identity is not None
            and backend_identity != runtime_config.allowed_backend_identity
        ):
            raise AdapterError("backendIdentity differs from protected adapter runtime guard")
        if (
            runtime_config.allowed_endpoint_reference is not None
            and endpoint_reference != runtime_config.allowed_endpoint_reference
        ):
            raise AdapterError("endpointReference differs from protected adapter runtime guard")
        if allow_conformance_namespace:
            if not namespace.startswith(CONFORMANCE_PREFIX):
                raise AdapterError("conformance transport may only operate on kordex-conformance-* namespaces")
        elif namespace.startswith(CONFORMANCE_PREFIX):
            raise AdapterError("production transport refuses isolated kordex-conformance-* namespaces")

        self._customer_id = customer_id
        self._backend_identity = backend_identity
        self._namespace = namespace
        self._endpoint_reference = endpoint_reference
        self._host, self._port, self._base_path = _validate_https_endpoint(endpoint_reference)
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

    def identity(self) -> dict[str, str]:
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "customerId": self._customer_id,
            "backendIdentity": self._backend_identity,
            "namespace": self._namespace,
            "endpointReference": self._endpoint_reference,
        }

    def _post_json(self, suffix: str, payload: dict[str, object]) -> dict[str, object]:
        body = canonical_json(payload)
        path = f"{self._base_path}{suffix}"
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Connection": "close",
            "User-Agent": "kordex-m3-trust-state-adapter/1.1.0",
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
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            status = response.status
        except (OSError, http.client.HTTPException, ssl.SSLError) as error:
            raise OSError(f"trust-state HTTPS request failed: {error}") from error
        finally:
            conn.close()

        if status != 200:
            raise AdapterError(f"trust-state backend rejected request with HTTP {status}")
        if len(raw) > MAX_RESPONSE_BYTES:
            raise AdapterError("trust-state backend response exceeded size limit")
        try:
            parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise AdapterError("trust-state backend returned malformed JSON") from error
        if not isinstance(parsed, dict):
            raise AdapterError("trust-state backend response must be a JSON object")
        return parsed

    def read_state(
        self,
        customer_id: str,
        namespace: str,
        transition_id: str,
        request_id: str,
    ) -> dict[str, object]:
        if customer_id != self._customer_id or namespace != self._namespace:
            raise AdapterError("read_state identity/namespace does not match transport binding")
        if not isinstance(transition_id, str) or not IDENTITY_RE.fullmatch(transition_id):
            raise AdapterError("transition_id is malformed")
        if not isinstance(request_id, str) or not SHA256_RE.fullmatch(request_id):
            raise AdapterError("request_id is malformed")
        request = {
            "schemaVersion": 1,
            "protocolVersion": PROTOCOL_VERSION,
            "action": "read-state",
            "customerId": customer_id,
            "backendIdentity": self._backend_identity,
            "namespace": namespace,
            "transitionId": transition_id,
            "requestId": request_id,
        }
        return self._post_json("/v2/trust-state/read", request)

    def compare_and_swap(self, request: dict[str, object]) -> dict[str, object]:
        if (
            not isinstance(request, dict)
            or request.get("customerId") != self._customer_id
            or request.get("backendIdentity") != self._backend_identity
            or request.get("namespace") != self._namespace
            or request.get("protocolVersion") != PROTOCOL_VERSION
            or request.get("action") != "compare-and-swap"
        ):
            raise AdapterError("compare_and_swap request does not match transport binding")
        return self._post_json("/v2/trust-state/cas", request)

    def resolve_operation(
        self, operation_id: str, operation_sha256: str, request_id: str
    ) -> dict[str, object]:
        """Resolve one stable CAS operation using a fresh transport challenge."""
        if not isinstance(operation_id, str) or not IDENTITY_RE.fullmatch(operation_id):
            raise AdapterError("operation_id is malformed")
        if not isinstance(operation_sha256, str) or not SHA256_RE.fullmatch(operation_sha256):
            raise AdapterError("operation_sha256 is malformed")
        if not isinstance(request_id, str) or not SHA256_RE.fullmatch(request_id):
            raise AdapterError("request_id is malformed")
        request = {
            "schemaVersion": 1,
            "protocolVersion": OPERATION_PROTOCOL_VERSION,
            "action": "resolve-operation",
            "customerId": self._customer_id,
            "backendIdentity": self._backend_identity,
            "namespace": self._namespace,
            "operationId": operation_id,
            "operationSha256": operation_sha256,
            "requestId": request_id,
        }
        return self._post_json("/v1/trust-state/operation-result", request)


class ConformanceTrustStateTransport(HTTPSTrustStateTransport):
    """Isolated conformance transport strictly restricted to kordex-conformance-* namespaces.

    Exposes the contract-required one-shot ``lose_next_ack`` hook backed by a shared
    per-namespace flag so lost-ack reconciliation commits against the real backend first
    and then drops the client acknowledgement across freshly instantiated transports.
    """

    def __init__(
        self,
        *,
        customer_id: str,
        backend_identity: str,
        namespace: str,
        endpoint_reference: str,
        runtime_config: RuntimeConfig,
        lost_ack_lock: threading.Lock,
        lost_ack_namespaces: set[str],
    ) -> None:
        super().__init__(
            customer_id=customer_id,
            backend_identity=backend_identity,
            namespace=namespace,
            endpoint_reference=endpoint_reference,
            runtime_config=runtime_config,
            allow_conformance_namespace=True,
        )
        self._lost_ack_lock = lost_ack_lock
        self._lost_ack_namespaces = lost_ack_namespaces

    def lose_next_ack(self) -> None:
        with self._lost_ack_lock:
            self._lost_ack_namespaces.add(self._namespace)

    def compare_and_swap(self, request: dict[str, object]) -> dict[str, object]:
        # Commit against the real HTTPS backend first; if one-shot lost-ack is armed for
        # this isolated conformance namespace, drop the acknowledgement after commit so
        # the client must reconcile via one authenticated signed read.
        receipt = super().compare_and_swap(request)
        should_drop = False
        with self._lost_ack_lock:
            if self._namespace in self._lost_ack_namespaces:
                self._lost_ack_namespaces.remove(self._namespace)
                should_drop = True
        if should_drop:
            raise OSError("isolated conformance lost acknowledgement after durable backend commit")
        return receipt


def sign_conformance_document(
    document: dict[str, object],
    *,
    expected_customer_id: str,
    expected_backend_identity: str,
    private_key_file: Path,
    require_root_owned: bool,
) -> bytes:
    """Sign an isolated kordex-conformance-* test document with the conformance root key."""
    if not isinstance(document, dict):
        raise AdapterError("conformance document must be a dict")
    trust_state = document.get("trustState")
    if (
        document.get("customerId") != expected_customer_id
        or not isinstance(trust_state, dict)
        or trust_state.get("backendIdentity") != expected_backend_identity
        or not isinstance(trust_state.get("namespace"), str)
        or not trust_state["namespace"].startswith(CONFORMANCE_PREFIX)
    ):
        raise AdapterError("conformance signer refuses non-conformance or mismatched documents")

    _check_protected_path(private_key_file, require_root_owned=require_root_owned, strict_secret=True)
    payload = canonical_json(document)
    try:
        with tempfile.TemporaryDirectory(prefix="kordex-conf-sign-") as temp_dir:
            payload_path = Path(temp_dir) / "payload.json"
            sig_path = Path(temp_dir) / "payload.sig"
            fd = os.open(payload_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
            subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    str(private_key_file),
                    "-in",
                    str(payload_path),
                    "-out",
                    str(sig_path),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            signature = sig_path.read_bytes()
    except (OSError, subprocess.CalledProcessError) as error:
        raise AdapterError("conformance Ed25519 signing failed") from error
    if len(signature) != 64:
        raise AdapterError("conformance Ed25519 signature must be 64 raw bytes")
    return signature
