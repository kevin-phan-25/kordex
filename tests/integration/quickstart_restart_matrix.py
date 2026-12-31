"""Bounded Quickstart restart experiments for the installed-state auth journey."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import http.client
import json
import math
import re
import socket
import ssl
from urllib.error import URLError


RESTART_SCENARIOS: dict[str, tuple[str, ...]] = {
    "baseline": (),
    "postgres-only": ("postgres",),
    "postgres-readiness-comparison": ("postgres",),
    "api-only": ("api",),
    "agent-only": ("agent",),
    "combined": ("postgres", "api", "agent"),
}
KEYCLOAK_VARIANTS = {"locked", "db-health"}
PORT_FORWARD_ERROR_CATEGORIES = {
    "none",
    "port_forward_error_unavailable",
    "port_forward_error_unclassified",
    "port_forward_local_bind_failed",
    "port_forward_remote_target_refused",
    "port_forward_remote_stream_failed",
}
MANAGEMENT_PROBE_STAGES = {
    "allocate_loopback_port",
    "launch_port_forward",
    "await_port_forward_listener",
    "create_verified_tls_context",
    "request_readiness",
    "create_readiness_https_connection",
    "send_readiness_https_request",
    "receive_readiness_https_response",
    "read_readiness_https_body",
    "parse_readiness",
    "summarize_readiness",
    "request_bounded_metrics",
    "create_metrics_https_connection",
    "send_metrics_https_request",
    "receive_metrics_https_response",
    "read_metrics_https_body",
    "summarize_pool_metrics",
    "run_negative_controls",
    "cleanup_port_forward",
}


class LoopbackHTTPSConnection(http.client.HTTPSConnection):
    """Connect to the private IPv4 forward while verifying the Keycloak DNS identity."""

    def connect(self) -> None:
        self.sock = socket.create_connection(("127.0.0.1", self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)
        except Exception:
            self.sock.close()
            raise


def management_https_get(
    port: object,
    context: object,
    path: object,
    maximum: object,
    *,
    on_stage: Callable[[str], None] | None = None,
) -> tuple[int, bytes]:
    """Issue a bounded HTTPS GET to the private forward with fixed Keycloak identity."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("management HTTPS port is invalid")
    if not isinstance(context, ssl.SSLContext):
        raise TypeError("management HTTPS context must be an SSLContext")
    if not isinstance(path, str) or path not in {"/health/ready", "/metrics"}:
        raise ValueError("management HTTPS path is unsupported")
    if type(maximum) is not int or maximum < 0:
        raise ValueError("management HTTPS response limit is invalid")
    if on_stage is not None and not callable(on_stage):
        raise TypeError("management HTTPS stage observer must be callable")

    def set_stage(stage: str) -> None:
        if on_stage is not None:
            on_stage(stage)

    endpoint = "readiness" if path == "/health/ready" else "metrics"
    set_stage(f"create_{endpoint}_https_connection")
    client = LoopbackHTTPSConnection("keycloak.localhost", port=port, timeout=5, context=context)
    try:
        set_stage(f"send_{endpoint}_https_request")
        client.request("GET", path, headers={"Connection": "close"})
        set_stage(f"receive_{endpoint}_https_response")
        response = client.getresponse()
        set_stage(f"read_{endpoint}_https_body")
        body = response.read(maximum + 1)
        return response.status, body
    finally:
        client.close()


class RestartExperimentError(ValueError):
    """The requested experiment does not map to a reviewed isolated condition."""


def classify_management_request_failure(error: BaseException) -> str:
    """Return a fixed, secret-free category for a private management probe failure."""
    reason = error.reason if isinstance(error, URLError) else error
    if isinstance(reason, ssl.SSLCertVerificationError):
        return "tls_certificate_validation_failed"
    if isinstance(reason, ssl.SSLError):
        return "tls_protocol_or_handshake_failed"
    if isinstance(reason, socket.gaierror):
        return "dns_resolution_failed"
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "management_request_timeout"
    if isinstance(reason, (http.client.BadStatusLine, http.client.RemoteDisconnected)):
        return "http_protocol_mismatch"
    if isinstance(reason, ConnectionRefusedError):
        return "tcp_connection_refused"
    if isinstance(reason, ConnectionResetError):
        return "tcp_connection_reset"
    if isinstance(reason, http.client.HTTPException):
        return "http_protocol_error"
    if isinstance(reason, OSError):
        return "management_network_error"
    return "management_request_failed"


def classify_management_probe_exception(error: BaseException) -> str:
    """Classify unexpected probe implementation failures without retaining messages."""
    categories = (
        (AttributeError, "management_probe_attribute_error"),
        (TypeError, "management_probe_type_error"),
        (KeyError, "management_probe_key_error"),
        (IndexError, "management_probe_index_error"),
        (AssertionError, "management_probe_assertion_error"),
        (RuntimeError, "management_probe_runtime_error"),
    )
    for error_type, category in categories:
        if isinstance(error, error_type):
            return category
    request_category = classify_management_request_failure(error)
    if request_category != "management_request_failed":
        return request_category
    return "management_probe_internal_error"


def management_probe_failure_snapshot(error: BaseException, stage: object) -> dict[str, object]:
    """Retain only a fixed exception class and an allowlisted probe boundary."""
    safe_stage = stage if isinstance(stage, str) and stage in MANAGEMENT_PROBE_STAGES else "unknown_probe_stage"
    return {
        "mode": "db-health",
        "querySucceeded": False,
        "failureClass": classify_management_probe_exception(error),
        "probeStage": safe_stage,
    }


def classify_management_http_failure(endpoint: str, status_code: int) -> str:
    """Classify only the endpoint and status; never retain a response body."""
    if endpoint not in {"health", "metrics"} or type(status_code) is not int:
        raise RestartExperimentError("invalid management HTTP failure metadata")
    if status_code == 404:
        return f"{endpoint}_endpoint_missing"
    return f"{endpoint}_http_status_unexpected"


def classify_cleartext_management_response(status_code: int) -> str:
    """Accept only the management listener's explicit rejection of cleartext."""
    if type(status_code) is not int:
        raise RestartExperimentError("invalid cleartext management response status")
    if status_code in {400, 426}:
        return "cleartext_http_rejected"
    return "unexpected_cleartext_http_response"


def restart_scenario(environment: Mapping[str, str]) -> str:
    scenario = environment.get("KORDEX_QS_RESTART_SCENARIO", "combined").strip().lower()
    if scenario not in RESTART_SCENARIOS:
        raise RestartExperimentError("unsupported Quickstart restart scenario")
    return scenario


def restart_components(scenario: str) -> tuple[str, ...]:
    try:
        return RESTART_SCENARIOS[scenario]
    except KeyError as error:
        raise RestartExperimentError("unsupported Quickstart restart scenario") from error


def keycloak_database_readiness_is_up(snapshot: Mapping[str, object]) -> bool:
    """Accept only verified HTTPS readiness with the database check and bounded pool metrics."""
    pool = snapshot.get("agroalPoolMetrics")
    return (
        snapshot.get("querySucceeded") is True
        and snapshot.get("tlsVerified") is True
        and snapshot.get("healthHttpStatus") == 200
        and snapshot.get("metricsHttpStatus") == 200
        and snapshot.get("healthStatus") == "UP"
        and snapshot.get("databaseCheckPresent") is True
        and snapshot.get("databaseCheckStatus") == "UP"
        and snapshot.get("agroalMetricsPresent") is True
        and isinstance(pool, Mapping)
        and all(type(pool.get(key)) in {int, float} and math.isfinite(pool[key]) and pool[key] >= 0
                for key in ("activeCount", "availableCount", "awaitingCount"))
    )


def is_verified_diagnostic_keycloak_runtime(
    record: Mapping[str, object], *, expected_image: str, expected_config_digest: str,
    expected_source_revision: str,
) -> bool:
    """Match only the local health-enabled image with exact source and config identity."""
    return (
        isinstance(expected_image, str)
        and re.fullmatch(r"localhost:5000/kordex-keycloak-diagnostic:[A-Za-z0-9_.-]+", expected_image) is not None
        and isinstance(expected_config_digest, str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", expected_config_digest) is not None
        and isinstance(expected_source_revision, str)
        and re.fullmatch(r"[0-9a-f]{40}", expected_source_revision) is not None
        and record.get("container") == "keycloak"
        and record.get("declaredImage") == expected_image
        and record.get("imageConfigDigest") == expected_config_digest
        and record.get("sourceRevision") == expected_source_revision
    )


def runtime_image_bundle_signature(runtime: Mapping[str, object]) -> tuple[tuple[str, ...], ...]:
    """Identify one immutable runtime bundle while ignoring replaceable Pod/process identities."""
    rows: set[tuple[str, ...]] = set()
    for context, records in runtime.items():
        if not isinstance(context, str) or not isinstance(records, list):
            raise RestartExperimentError("runtime image inventory is incomplete")
        for record in records:
            if not isinstance(record, Mapping):
                raise RestartExperimentError("runtime image record is invalid")
            required = (
                "clusterUid", "container", "declaredImage", "imageRef", "kubernetesImageID",
                "imageConfigDigest", "imageOS", "nodeArchitecture",
            )
            if any(not isinstance(record.get(field), str) or not record[field] for field in required):
                raise RestartExperimentError("runtime image provenance is incomplete")
            if not isinstance(record.get("sourceRevision"), str):
                raise RestartExperimentError("runtime source revision evidence is invalid")
            repo_digests = record.get("repoDigests", [])
            if not isinstance(repo_digests, list) or any(not isinstance(item, str) for item in repo_digests):
                raise RestartExperimentError("runtime repository digest evidence is invalid")
            rows.add((
                context,
                *(str(record[field]) for field in required),
                str(record["sourceRevision"]),
                ",".join(sorted(repo_digests)),
            ))
    return tuple(sorted(rows))


def runtime_image_bundle_matches(
    expected: tuple[tuple[str, ...], ...], actual: Mapping[str, object],
) -> bool:
    try:
        return runtime_image_bundle_signature(actual) == expected
    except RestartExperimentError:
        return False


def keycloak_variant(environment: Mapping[str, str]) -> str:
    variant = environment.get("KORDEX_QS_KEYCLOAK_VARIANT", "locked").strip().lower()
    if variant not in KEYCLOAK_VARIANTS:
        raise RestartExperimentError("unsupported Quickstart Keycloak variant")
    return variant


def management_preflight_only(environment: Mapping[str, str]) -> bool:
    value = environment.get("KORDEX_QS_MANAGEMENT_PREFLIGHT_ONLY", "false").strip().lower()
    if value not in {"true", "false"}:
        raise RestartExperimentError("management preflight selector must be true or false")
    return value == "true"


def management_preflight_gate(environment: Mapping[str, str]) -> bool:
    value = environment.get("KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE", "false").strip().lower()
    if value not in {"true", "false"}:
        raise RestartExperimentError("management preflight gate must be true or false")
    configured = value == "true"
    diagnostic_push = (
        environment.get("GITHUB_EVENT_NAME") == "push"
        and environment.get("GITHUB_REF") == "refs/heads/integration/quickstart-restart-matrix"
    )
    diagnostic_pull_request = (
        environment.get("GITHUB_EVENT_NAME") == "pull_request"
        and environment.get("GITHUB_HEAD_REF") == "integration/quickstart-restart-matrix"
    )
    return configured or diagnostic_push or diagnostic_pull_request


def management_preflight_result_allows_full_journey(result: object) -> bool:
    """Only an explicit preflight PASS may unlock the rest of a diagnostic journey."""
    return result == "PASS"


def is_stale_terminal_runtime_pod(owner_kind: object, pod_phase: object) -> bool:
    """Ignore terminal non-Job pods when collecting the current runtime image set.

    Workload controllers can leave a replaced Pod visible after a rollout. Its
    terminated container is historical evidence, not a running image identity
    for the post-restart boundary. Completed Jobs remain part of the image set.
    """
    return pod_phase in {"Succeeded", "Failed"} and owner_kind != "Job"


def diagnostic_keycloak_cli_source(source: object, image: object) -> str:
    """Use the optimized diagnostic image and its persisted health/metrics build options."""
    if (not isinstance(source, str) or not isinstance(image, str)
            or not re.fullmatch(r"localhost:5000/kordex-keycloak-diagnostic:[A-Za-z0-9_.-]+", image)):
        raise RestartExperimentError("invalid diagnostic Keycloak source or image")
    image_expression = '"image": QUICKSTART_IMAGES["keycloak"]'
    args_expression = '"args": ["start-dev",'
    if source.count(image_expression) != 1 or source.count(args_expression) != 1:
        raise RestartExperimentError("installed Quickstart Keycloak configuration is ambiguous")
    source = source.replace(image_expression, f'"image": {image!r}')
    return source.replace(args_expression, '"args": ["start", "--optimized",', 1)


def classify_management_preflight_failure(
    *, runtime_image_verified: bool, snapshot: Mapping[str, object], controls: Mapping[str, object],
) -> str | None:
    """Return a bounded failure category for the management gate, never response data."""
    if not runtime_image_verified:
        return "runtime_image_identity_unavailable_or_mismatched"
    if snapshot.get("querySucceeded") is not True:
        category = snapshot.get("failureClass")
        port_forward_category = snapshot.get("portForwardErrorClass")
        if (snapshot.get("portForwardProcessState") == "exited"
                and port_forward_category in PORT_FORWARD_ERROR_CATEGORIES
                and port_forward_category not in {"none", "port_forward_error_unavailable",
                                                  "port_forward_error_unclassified"}):
            return port_forward_category
        if isinstance(category, str) and re.fullmatch(r"[a-z0-9_]{1,80}", category):
            return category
        return "management_response_incomplete"
    if snapshot.get("tlsVerified") is not True:
        return "management_tls_not_verified"
    if snapshot.get("healthStatus") != "UP":
        return "keycloak_readiness_not_up"
    if snapshot.get("databaseCheckPresent") is not True:
        return "database_health_check_missing"
    if snapshot.get("databaseCheckStatus") != "UP":
        return "database_health_check_not_up"
    if snapshot.get("agroalMetricsPresent") is not True:
        return "database_pool_metrics_missing"
    cleartext = controls.get("cleartextProtocol")
    if not isinstance(cleartext, Mapping) or cleartext.get("rejected") is not True:
        return "cleartext_protocol_not_rejected"
    unavailable = controls.get("unavailableEndpoint")
    if not isinstance(unavailable, Mapping) or unavailable.get("rejected") is not True:
        return "unavailable_endpoint_not_rejected"
    return None


def classify_port_forward_error(output: object) -> str:
    """Reduce kubectl port-forward diagnostics to bounded, secret-free categories."""
    if not isinstance(output, str):
        return "port_forward_error_unavailable"
    text = output.lower()
    if not text.strip():
        return "none"
    if "address already in use" in text or "unable to listen on port" in text:
        return "port_forward_local_bind_failed"
    if "connect: connection refused" in text or "failed to connect to localhost:9000" in text:
        return "port_forward_remote_target_refused"
    if "lost connection to pod" in text or "error forwarding port" in text:
        return "port_forward_remote_stream_failed"
    return "port_forward_error_unclassified"


def summarize_keycloak_health(status_code: object, body: object) -> dict[str, object]:
    """Keep only the overall and database-check statuses from Keycloak health JSON."""
    if type(status_code) is not int or status_code not in {200, 503}:
        raise RestartExperimentError("unexpected Keycloak health HTTP status")
    if not isinstance(body, (bytes, str)) or len(body) > 64 * 1024:
        raise RestartExperimentError("invalid or oversized Keycloak health response")
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RestartExperimentError("invalid Keycloak health JSON") from error
    if not isinstance(payload, dict):
        raise RestartExperimentError("invalid Keycloak health document")
    overall = payload.get("status")
    if overall not in {"UP", "DOWN"}:
        raise RestartExperimentError("invalid Keycloak overall health status")
    checks = payload.get("checks")
    if not isinstance(checks, list) or any(
        not isinstance(item, dict)
        or not isinstance(item.get("name"), str)
        or item.get("status") not in {"UP", "DOWN"}
        for item in checks
    ):
        raise RestartExperimentError("invalid Keycloak health check structure")
    database_checks = [
        item for item in checks if isinstance(item, dict)
        and isinstance(item.get("name"), str) and "database" in item["name"].lower()
    ]
    states = [item.get("status") for item in database_checks]
    database_status = (states[0] if len(states) == 1 and states[0] in {"UP", "DOWN"}
                       else "unknown")
    return {
        "healthHttpStatus": status_code,
        "healthStatus": overall,
        "databaseCheckPresent": len(database_checks) == 1,
        "databaseCheckStatus": database_status,
    }


def summarize_agroal_metrics(body: object) -> dict[str, float]:
    """Aggregate only the three supported pool counters; discard metric labels and all other text."""
    if not isinstance(body, (bytes, str)) or len(body) > 1024 * 1024:
        raise RestartExperimentError("invalid or oversized Keycloak metrics response")
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    totals: dict[str, float] = {}
    pattern = re.compile(
        r"agroal_(available|active|awaiting)_count(?:\{[^}\r\n]{0,512}\})?\s+"
        r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)",
    )
    recognized = re.compile(r"^agroal_(?:available|active|awaiting)_count(?:\{|[ \t])")
    for line in text.splitlines():
        match = pattern.fullmatch(line)
        if recognized.match(line) and match is None:
            raise RestartExperimentError("invalid Keycloak connection-pool metric format")
        if match:
            value = float(match.group(2))
            if not math.isfinite(value) or value < 0:
                raise RestartExperimentError("invalid Keycloak connection-pool metric value")
            key = match.group(1) + "Count"
            totals[key] = totals.get(key, 0.0) + value
    return totals
