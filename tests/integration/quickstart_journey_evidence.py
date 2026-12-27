"""Sanitized, failure-safe evidence helpers for the exact-source journey."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import pexpect
import re
import time
import tempfile
from typing import Any, Callable, Mapping, Sequence


CONNECTIVITY_FIELDS = {
    "status", "processExitCode", "privateDNSVerified", "relayReachable",
    "agentRouteAvailable", "route", "tlsIdentityVerified",
    "clientCertificateAccepted", "certificateMapping", "apiResponse",
    "clusterIdentityMatches", "agentIdentityMatches",
}
STATUS_ROW_FIELDS = {
    "state", "connected", "apiConnected", "registrationLifecycleState",
    "agentIdentityStatus", "observedAt", "lastHeartbeatAt",
}
STATUS_VALUES = {
    "state": {"connected", "recovering", "retired", "abandoned", "expired", "revoked",
              "not_enrolled", "unknown", "status_inconsistent", "stale_or_disconnected"},
    "registrationLifecycleState": {"Active", "Recovering", "Retired", "Abandoned", "Unknown"},
    "agentIdentityStatus": {"Valid", "Expired", "Revoked", "NeverEnrolled", "NotEnrolled", "Unknown"},
}
AGENT_POD_PHASES = {"Pending", "Running", "Succeeded", "Failed", "Unknown"}
AGENT_CONTAINER_WAIT_REASONS = {
    "ContainerCreating", "CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff",
    "CreateContainerConfigError", "RunContainerError", "InvalidImageName", "ContainerCannotRun",
}
AGENT_CONTAINER_TERMINATION_REASONS = {"Completed", "Error", "OOMKilled", "DeadlineExceeded"}
DEPLOYMENT_CONDITION_REASONS = {
    "MinimumReplicasAvailable", "MinimumReplicasUnavailable", "NewReplicaSetAvailable",
    "ProgressDeadlineExceeded", "ReplicaSetUpdated", "ReplicaFailure",
}


def summarize_agent_deployment_readiness(
    deployment: object, pods_document: object, *, pod_query_succeeded: bool,
) -> dict[str, Any]:
    """Summarize Deployment and Pod readiness without names, addresses, or raw messages."""
    deployment = deployment if isinstance(deployment, Mapping) else {}
    metadata = deployment.get("metadata") if isinstance(deployment.get("metadata"), Mapping) else {}
    spec = deployment.get("spec") if isinstance(deployment.get("spec"), Mapping) else {}
    status = deployment.get("status") if isinstance(deployment.get("status"), Mapping) else {}

    def count(value: object) -> int | None:
        return value if type(value) is int and value >= 0 else None

    raw_items = pods_document.get("items") if isinstance(pods_document, Mapping) else None
    valid_document = isinstance(raw_items, list)
    items = [item for item in raw_items if isinstance(item, Mapping)] if valid_document else []
    pod_states = []
    ready_count = unknown_count = 0
    for pod in items[:16]:
        pod_status = pod.get("status") if isinstance(pod.get("status"), Mapping) else {}
        phase = pod_status.get("phase")
        phase = phase if isinstance(phase, str) and phase in AGENT_POD_PHASES else "Unknown"
        conditions = pod_status.get("conditions")
        ready_condition = next((item for item in conditions if isinstance(item, Mapping)
                                and item.get("type") == "Ready"), None) if isinstance(conditions, list) else None
        value = ready_condition.get("status") if isinstance(ready_condition, Mapping) else None
        ready = value == "True" if isinstance(value, str) and value in {"True", "False"} else None
        ready_count += ready is True
        unknown_count += ready is None
        containers = []
        container_statuses = pod_status.get("containerStatuses")
        for container in container_statuses[:8] if isinstance(container_statuses, list) else []:
            if not isinstance(container, Mapping):
                continue
            state = container.get("state") if isinstance(container.get("state"), Mapping) else {}
            state_name = next((key for key in ("running", "waiting", "terminated")
                               if isinstance(state.get(key), Mapping)), "unknown")
            item: dict[str, Any] = {"state": state_name}
            detail = state.get(state_name) if isinstance(state.get(state_name), Mapping) else {}
            reason = detail.get("reason")
            if state_name == "waiting" and isinstance(reason, str) and reason in AGENT_CONTAINER_WAIT_REASONS:
                item["reason"] = reason
            if state_name == "terminated":
                if type(detail.get("exitCode")) is int:
                    item["exitCode"] = detail["exitCode"]
                if isinstance(reason, str) and reason in AGENT_CONTAINER_TERMINATION_REASONS:
                    item["reason"] = reason
            restart_count = count(container.get("restartCount"))
            if restart_count is not None:
                item["restartCount"] = restart_count
            containers.append(item)
        pod_states.append({"phase": phase, "ready": ready, "containers": containers})

    condition_states = []
    conditions = status.get("conditions")
    if isinstance(conditions, list):
        for condition in conditions:
            if not isinstance(condition, Mapping) or not isinstance(condition.get("type"), str) or condition.get("type") not in {
                "Available", "Progressing", "ReplicaFailure",
            }:
                continue
            state = condition.get("status")
            item = {"type": condition["type"],
                    "status": state if isinstance(state, str) and state in {"True", "False", "Unknown"}
                    else "Unknown"}
            reason = condition.get("reason")
            if isinstance(reason, str) and reason in DEPLOYMENT_CONDITION_REASONS:
                item["reason"] = reason
            condition_states.append(item)
    return {
        "deploymentGeneration": count(metadata.get("generation")),
        "observedGeneration": count(status.get("observedGeneration")),
        "desiredReplicas": count(spec.get("replicas")),
        "replicas": count(status.get("replicas")),
        "updatedReplicas": count(status.get("updatedReplicas")),
        "readyReplicas": count(status.get("readyReplicas")),
        "availableReplicas": count(status.get("availableReplicas")),
        "deploymentConditions": condition_states[:8],
        "podQuerySucceeded": pod_query_succeeded and valid_document,
        "podCount": len(items) if valid_document else None,
        "readyPodCount": ready_count if valid_document else None,
        "unknownPodReadinessCount": unknown_count if valid_document else None,
        "podsTruncated": len(items) > 16,
        "pods": pod_states,
    }


def expected_supporting_runtime_images(
    image_locks: object, *, keycloak_replaced_by_diagnostic: bool,
) -> set[str]:
    """Return locked supporting images expected to appear as workload runtimes.

    The database-health diagnostic Keycloak image replaces the locked Keycloak
    runtime. Its separate build evidence binds it to the locked base image, so
    that base must not also be required as a running workload image.
    """
    if not isinstance(image_locks, Mapping) or not image_locks:
        raise ValueError("Quickstart image locks are missing")
    references = {
        row.get("reference") for row in image_locks.values()
        if isinstance(row, Mapping) and isinstance(row.get("reference"), str)
    }
    if len(references) != len(image_locks):
        raise ValueError("Quickstart image locks contain an invalid reference")
    if keycloak_replaced_by_diagnostic:
        keycloak = image_locks.get("keycloak")
        reference = keycloak.get("reference") if isinstance(keycloak, Mapping) else None
        if not isinstance(reference, str) or reference not in references:
            raise ValueError("Locked Keycloak image is unavailable for diagnostic replacement")
        references.remove(reference)
    return references

def summarize_oidc_browser_cookie_state(cookies: object) -> dict[str, Any]:
    """Record only presence booleans for Keycloak session cookies; never values or names."""
    if not isinstance(cookies, list):
        return {"available": False, "issuerCookieCount": None}
    names = {
        cookie.get("name") for cookie in cookies
        if isinstance(cookie, Mapping) and isinstance(cookie.get("name"), str)
    }
    return {
        "available": True,
        "issuerCookieCount": len(cookies),
        "ssoSessionCookiePresent": bool(names & {"KEYCLOAK_SESSION", "KEYCLOAK_IDENTITY"}),
        "authenticationSessionCookiePresent": bool(names & {"AUTH_SESSION_ID", "AUTH_SESSION_ID_LEGACY"}),
        "restartCookiePresent": "KC_RESTART" in names,
    }


def sanitize_auth_dependency_runtime(resources: Mapping[str, object]) -> dict[str, Any]:
    """Summarize Keycloak/PostgreSQL Kubernetes readiness without resource identities or secrets."""
    result: dict[str, Any] = {}
    digest_pattern = re.compile(r"sha256:[0-9a-f]{64}")
    safe_phases = {"Pending", "Running", "Succeeded", "Failed", "Unknown"}
    for service_name in ("keycloak", "postgres"):
        raw = resources.get(service_name)
        if not isinstance(raw, Mapping):
            result[service_name] = {"querySucceeded": False, "queryFailureClass": "unavailable"}
            continue
        if raw.get("queryFailureClass") is not None:
            failure_class = raw.get("queryFailureClass")
            result[service_name] = {
                "querySucceeded": False,
                "queryFailureClass": failure_class if isinstance(failure_class, str) and failure_class in {
                    "timeout", "FileNotFoundError", "RuntimeError", "JSONDecodeError", "OSError",
                } else "other",
            }
            continue
        deployment = raw.get("deployment")
        deployment = deployment if isinstance(deployment, Mapping) else {}
        deployment_status = deployment.get("status")
        deployment_status = deployment_status if isinstance(deployment_status, Mapping) else {}
        deployment_spec = deployment.get("spec")
        deployment_spec = deployment_spec if isinstance(deployment_spec, Mapping) else {}
        template = deployment_spec.get("template")
        template_spec = template.get("spec") if isinstance(template, Mapping) else None
        template_spec = template_spec if isinstance(template_spec, Mapping) else {}
        deployment_containers = template_spec.get("containers")
        main_container = deployment_containers[0] if (
            isinstance(deployment_containers, list) and deployment_containers
            and isinstance(deployment_containers[0], Mapping)
        ) else {}
        def nonnegative_int(value: object) -> int | None:
            return value if type(value) is int and value >= 0 else None

        def probe_summary(probe: object) -> dict[str, Any]:
            if not isinstance(probe, Mapping):
                return {"type": "missing"}
            for probe_type in ("tcpSocket", "httpGet", "exec", "grpc"):
                config = probe.get(probe_type)
                if isinstance(config, Mapping):
                    summary: dict[str, Any] = {"type": probe_type}
                    port = config.get("port")
                    if type(port) is int and 1 <= port <= 65535:
                        summary["port"] = port
                    if probe_type == "httpGet":
                        summary["path"] = "/health/ready" if config.get("path") == "/health/ready" else "other"
                        scheme = config.get("scheme")
                        summary["scheme"] = scheme if isinstance(scheme, str) and scheme in {"HTTP", "HTTPS"} else "other"
                    return summary
            return {"type": "unknown"}

        conditions = deployment_status.get("conditions")
        condition_state: dict[str, str] = {}
        if isinstance(conditions, list):
            for item in conditions:
                if not isinstance(item, Mapping) or not isinstance(item.get("type"), str) or item.get("type") not in {"Available", "Progressing", "ReplicaFailure"}:
                    continue
                state = item.get("status")
                condition_state[item["type"]] = state if isinstance(state, str) and state in {"True", "False", "Unknown"} else "Unknown"
        pods_doc = raw.get("pods")
        pods = pods_doc.get("items", []) if isinstance(pods_doc, Mapping) else []
        pod_count = ready_pod_count = restart_count = 0
        pod_states: list[dict[str, Any]] = []
        if isinstance(pods, list):
            for pod in pods[:10]:
                if not isinstance(pod, Mapping):
                    continue
                pod_count += 1
                status = pod.get("status")
                status = status if isinstance(status, Mapping) else {}
                pod_conditions = status.get("conditions")
                ready = isinstance(pod_conditions, list) and any(
                    isinstance(item, Mapping) and item.get("type") == "Ready" and item.get("status") == "True"
                    for item in pod_conditions
                )
                ready_pod_count += int(ready)
                states = status.get("containerStatuses")
                safe_containers = [item for item in states[:10] if isinstance(item, Mapping)] if isinstance(states, list) else []
                restart_count += sum(nonnegative_int(item.get("restartCount")) or 0 for item in safe_containers)
                image_digests = sorted({
                    match.group(0)
                    for item in safe_containers
                    if isinstance(item.get("imageID"), str)
                    for match in [digest_pattern.search(item["imageID"])] if match
                })
                pod_states.append({
                    "phase": status.get("phase") if isinstance(status.get("phase"), str) and status.get("phase") in safe_phases else "Unknown",
                    "ready": ready,
                    "startedAt": _safe_timestamp(status.get("startTime")),
                    "containerRestartCount": sum(nonnegative_int(item.get("restartCount")) or 0 for item in safe_containers),
                    "imageDigests": image_digests,
                })
        endpoint_doc = raw.get("endpointSlices")
        endpoint_items = endpoint_doc.get("items", []) if isinstance(endpoint_doc, Mapping) else []
        ready_endpoints = 0
        endpoint_count = 0
        if isinstance(endpoint_items, list):
            for endpoint_slice in endpoint_items:
                if not isinstance(endpoint_slice, Mapping):
                    continue
                endpoints = endpoint_slice.get("endpoints", [])
                if not isinstance(endpoints, list):
                    continue
                for endpoint in endpoints:
                    if not isinstance(endpoint, Mapping):
                        continue
                    endpoint_count += 1
                    conditions = endpoint.get("conditions")
                    ready_endpoints += int(isinstance(conditions, Mapping) and conditions.get("ready") is True)
        result[service_name] = {
            "querySucceeded": True,
            "deployment": {
                "generation": nonnegative_int(deployment.get("metadata", {}).get("generation")) if isinstance(deployment.get("metadata"), Mapping) else None,
                "observedGeneration": nonnegative_int(deployment_status.get("observedGeneration")),
                "desiredReplicas": nonnegative_int(deployment_spec.get("replicas")),
                "readyReplicas": nonnegative_int(deployment_status.get("readyReplicas", 0)),
                "updatedReplicas": nonnegative_int(deployment_status.get("updatedReplicas", 0)),
                "conditionStatus": condition_state,
                "readinessProbe": probe_summary(main_container.get("readinessProbe")),
                "startupProbe": probe_summary(main_container.get("startupProbe")),
            },
            "podCount": pod_count,
            "readyPodCount": ready_pod_count,
            "containerRestartCount": restart_count,
            "pods": pod_states,
            "serviceEndpoints": {"count": endpoint_count, "readyCount": ready_endpoints},
        }
    return result


def keycloak_diagnostic_window_start(
    authorization_started_at: datetime,
    contextual_start_at: datetime | None,
) -> tuple[datetime, str]:
    """Use a prior known lifecycle boundary when collecting temporal context."""
    if contextual_start_at is None:
        return authorization_started_at, "authorization_attempt"
    authorization_started_at = authorization_started_at.astimezone(timezone.utc)
    contextual_start_at = contextual_start_at.astimezone(timezone.utc)
    if contextual_start_at <= authorization_started_at:
        return contextual_start_at, "hub_restart_sequence"
    return authorization_started_at, "authorization_attempt"


def keycloak_diagnostic_window_end(
    authorization_responses: Sequence[Mapping[str, Any]],
    fallback_at: datetime,
) -> tuple[datetime, str]:
    """Bound log comparison at the first failed authorization response when observed."""
    for response in authorization_responses:
        if type(response.get("status")) is not int or response["status"] < 400:
            continue
        observed_at = response.get("observedAt")
        if not isinstance(observed_at, str):
            continue
        try:
            parsed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc), "first_failed_authorization_response"
    return fallback_at.astimezone(timezone.utc), "failure_observed"


def summarize_bounded_log_capture(
    output: object, *, output_limit_bytes: int, query_succeeded: bool,
) -> dict[str, Any]:
    """Describe bounded log-capture completeness without retaining log content."""
    if type(output_limit_bytes) is not int or output_limit_bytes <= 0:
        raise ValueError("output_limit_bytes must be positive")
    output_bytes = len(output.encode("utf-8", "replace")) if isinstance(output, str) else 0
    truncated = output_bytes >= output_limit_bytes
    complete = query_succeeded and not truncated
    return {
        "logOutputLimitBytes": output_limit_bytes,
        "logOutputBytes": output_bytes,
        "logOutputTruncated": truncated,
        "logWindowComplete": complete,
        "logWindowCompleteness": (
            "complete_within_time_window" if complete else
            "byte_limit_reached" if truncated else "query_incomplete"
        ),
    }


def sanitize_connectivity_evidence(result: object, *, elapsed_seconds: float) -> dict[str, Any]:
    """Allow-list checker output; never persist arbitrary process output."""
    if not isinstance(result, dict):
        return {
            "status": "invalid_result",
            "failedBoundary": "connectivity_check_result",
            "elapsedSeconds": round(max(0.0, elapsed_seconds), 3),
        }
    evidence = {key: result[key] for key in CONNECTIVITY_FIELDS if key in result}
    status = evidence.get("status")
    evidence["failedBoundary"] = None if status == "verified" else status or "unknown"
    evidence["elapsedSeconds"] = round(max(0.0, elapsed_seconds), 3)
    evidence["observedAt"] = datetime.now(timezone.utc).isoformat()
    return evidence


def sanitize_status_evidence(result: object, *, expected_cluster_ids: set[str],
                             elapsed_seconds: float, process_exit_code: int | None = 0,
                             timed_out: bool = False,
                             command_lifecycle: object = None,
                             freshness_baseline: datetime | None = None,
                             freshness_cluster_ids: set[str] | None = None,
                             freshness_max_age_seconds: float | None = None,
                             freshness_observed_at: datetime | None = None) -> dict[str, Any]:
    """Allow-list status fields and report restart reconciliation without IDs or secrets."""
    rows = result.get("clusters") if isinstance(result, dict) else None
    if not isinstance(rows, list):
        rows = []
    safe_rows: list[dict[str, Any]] = []
    seen_ids: list[str] = []
    freshness_rows: list[dict[str, Any]] = []
    malformed_rows = 0
    required_freshness_ids = (freshness_cluster_ids if freshness_cluster_ids is not None
                              else expected_cluster_ids)
    observed_at = freshness_observed_at or datetime.now(timezone.utc)
    for row in rows:
        if not isinstance(row, dict):
            malformed_rows += 1
            continue
        cluster_id = row.get("id")
        if isinstance(cluster_id, str):
            seen_ids.append(cluster_id)
        safe: dict[str, Any] = {}
        for key in STATUS_ROW_FIELDS:
            value = row.get(key)
            if key in {"connected", "apiConnected"}:
                safe[key] = value is True
            elif key in {"observedAt", "lastHeartbeatAt"}:
                safe[key] = _safe_timestamp(value)
            elif key in STATUS_VALUES:
                safe[key] = (value if isinstance(value, str) and value in STATUS_VALUES[key]
                             else "unrecognized")
        safe["idMatchesExpected"] = isinstance(cluster_id, str) and cluster_id in expected_cluster_ids
        safe["freshnessRequired"] = (isinstance(cluster_id, str)
                                     and cluster_id in required_freshness_ids)
        safe["inventoryAdvancedAfterBaseline"] = (
            safe["freshnessRequired"] and _timestamp_is_after(safe.get("observedAt"), freshness_baseline)
        )
        safe["heartbeatAdvancedAfterBaseline"] = (
            safe["freshnessRequired"] and _timestamp_is_after(safe.get("lastHeartbeatAt"), freshness_baseline)
        )
        if freshness_max_age_seconds is not None:
            safe["inventoryCurrent"] = _timestamp_is_current(
                safe.get("observedAt"), observed_at, freshness_max_age_seconds,
            )
            safe["heartbeatCurrent"] = _timestamp_is_current(
                safe.get("lastHeartbeatAt"), observed_at, freshness_max_age_seconds,
            )
        else:
            safe["inventoryCurrent"] = None
            safe["heartbeatCurrent"] = None
        if safe["freshnessRequired"]:
            freshness_rows.append(safe)
        safe_rows.append(safe)
    ids_unique = len(seen_ids) == len(set(seen_ids))
    ids_match = (malformed_rows == 0 and len(seen_ids) == len(expected_cluster_ids)
                 and set(seen_ids) == expected_cluster_ids and ids_unique)
    all_connected = (malformed_rows == 0 and len(safe_rows) == len(expected_cluster_ids)
                     and all(row.get("connected") is True for row in safe_rows))
    all_identity_valid = (malformed_rows == 0 and len(safe_rows) == len(expected_cluster_ids)
                          and all(row.get("registrationLifecycleState") == "Active"
                                  and row.get("agentIdentityStatus") == "Valid" for row in safe_rows))
    inventory_after_baseline = bool(freshness_rows) and all(
        row["inventoryAdvancedAfterBaseline"] for row in freshness_rows
    )
    heartbeat_after_baseline = bool(freshness_rows) and all(
        row["heartbeatAdvancedAfterBaseline"] for row in freshness_rows
    )
    inventory_current = (freshness_max_age_seconds is not None and len(safe_rows) == len(expected_cluster_ids)
                         and all(row["inventoryCurrent"] is True for row in safe_rows))
    heartbeat_current = (freshness_max_age_seconds is not None and len(safe_rows) == len(expected_cluster_ids)
                         and all(row["heartbeatCurrent"] is True for row in safe_rows))
    lifecycle = command_lifecycle if isinstance(command_lifecycle, dict) else {}
    safe_lifecycle = {
        "browserSignInRequested": lifecycle.get("browserSignInRequested") is True,
        "browserAuthFlowCompleted": lifecycle.get("browserAuthFlowCompleted") is True,
        "unexpectedCredentialPrompt": lifecycle.get("unexpectedCredentialPrompt") is True,
        "commandTimedOut": lifecycle.get("commandTimedOut") is True,
        "commandSpawned": lifecycle.get("commandSpawned") is True,
        "browserAuthFailureClass": (lifecycle.get("browserAuthFailureClass")
                                     if lifecycle.get("browserAuthFailureClass") in
                                     {"TimeoutError", "RuntimeError", "BrowserAutomationError", "Other"}
                                     else None),
        "spawnFailureClass": (lifecycle.get("spawnFailureClass")
                               if lifecycle.get("spawnFailureClass") in
                               {"FileNotFoundError", "PermissionError", "Other"}
                               else None),
        "runnerFailureClass": (lifecycle.get("runnerFailureClass")
                                if lifecycle.get("runnerFailureClass") in
                                {"TimeoutError", "RuntimeError", "BrowserAutomationError", "Other"}
                                else None),
        "statusOutputClass": (lifecycle.get("statusOutputClass")
                              if lifecycle.get("statusOutputClass") in {
                                  "empty_output", "invalid_json", "non_object_json",
                                  "clusters_field_missing", "clusters_field_not_array",
                                  "empty_cluster_list", "cluster_list_present",
                              } else None),
    }
    status_output_boundaries = {
        "empty_output": "status_output_empty",
        "invalid_json": "status_output_invalid_json",
        "non_object_json": "status_output_non_object_json",
        "clusters_field_missing": "status_output_clusters_field_missing",
        "clusters_field_not_array": "status_output_clusters_field_not_array",
        "empty_cluster_list": "status_output_empty_cluster_list",
    }
    if safe_lifecycle["spawnFailureClass"]:
        failed_boundary = "status_process_spawn"
    elif safe_lifecycle["unexpectedCredentialPrompt"]:
        failed_boundary = "unexpected_credential_prompt"
    elif timed_out or safe_lifecycle["commandTimedOut"]:
        failed_boundary = "status_command_timeout"
    elif safe_lifecycle["browserAuthFailureClass"]:
        failed_boundary = "browser_authentication"
    elif safe_lifecycle["runnerFailureClass"]:
        failed_boundary = "status_command_runner"
    elif process_exit_code not in (None, 0):
        failed_boundary = "status_command_exit"
    elif safe_lifecycle["statusOutputClass"] in status_output_boundaries:
        failed_boundary = status_output_boundaries[safe_lifecycle["statusOutputClass"]]
    elif not (isinstance(result, dict) and isinstance(result.get("clusters"), list)):
        failed_boundary = "status_output_invalid"
    elif not ids_match:
        failed_boundary = "cluster_identity"
    elif not all_identity_valid:
        failed_boundary = "agent_identity"
    elif not all_connected:
        failed_boundary = "cluster_disconnected"
    elif freshness_baseline is not None and not (inventory_after_baseline and heartbeat_after_baseline):
        failed_boundary = "inventory_freshness"
    elif freshness_max_age_seconds is not None and not (inventory_current and heartbeat_current):
        failed_boundary = "inventory_freshness"
    else:
        failed_boundary = None
    return {
        "processExitCode": process_exit_code,
        "timedOut": timed_out,
        "elapsedSeconds": round(max(0.0, elapsed_seconds), 3),
        "statusPayloadValid": isinstance(result, dict) and isinstance(result.get("clusters"), list),
        "clusterCount": len(safe_rows),
        "expectedClusterCount": len(expected_cluster_ids),
        "malformedRowCount": malformed_rows,
        "clusterIdsMatchExpected": ids_match,
        "clusterIdsUnique": ids_unique,
        "allConnected": all_connected,
        "allIdentityValid": all_identity_valid,
        "inventoryAdvancedAfterBaseline": inventory_after_baseline,
        "heartbeatAdvancedAfterBaseline": heartbeat_after_baseline,
        "freshnessRequiredClusterCount": len(freshness_rows),
        "allInventoryCurrent": inventory_current,
        "allHeartbeatsCurrent": heartbeat_current,
        "freshnessMaxAgeSeconds": (freshness_max_age_seconds
                                   if freshness_max_age_seconds is not None else None),
        "clusters": safe_rows,
        "commandLifecycle": safe_lifecycle,
        "failedBoundary": failed_boundary,
        "observedAt": datetime.now(timezone.utc).isoformat(),
    }


def run_browser_aware_status_command(
    command: Sequence[str], *, cwd: Path, env: Mapping[str, str],
    on_browser_signin: Callable[[int], None], timeout: float = 180.0,
) -> tuple[dict[str, Any], float, int | None, bool, dict[str, Any]]:
    """Run status through the existing pexpect/browser OIDC path, retaining no raw output."""
    started = time.monotonic()
    output_buffer = _BoundedOutputBuffer(max_characters=4 * 1024 * 1024)
    lifecycle: dict[str, Any] = {
        "commandSpawned": False,
        "browserSignInRequested": False,
        "browserAuthFlowCompleted": False,
        "browserAuthFailureClass": None,
        "unexpectedCredentialPrompt": False,
        "commandTimedOut": False,
    }
    try:
        child = pexpect.spawn(str(command[0]), list(command[1:]), cwd=str(cwd), env=dict(env),
                              encoding="utf-8", timeout=1, echo=False)
    except OSError as exc:
        lifecycle["spawnFailureClass"] = (
            "FileNotFoundError" if isinstance(exc, FileNotFoundError)
            else "PermissionError" if isinstance(exc, PermissionError)
            else "Other"
        )
        return {}, round(time.monotonic() - started, 2), None, False, lifecycle
    lifecycle["commandSpawned"] = True
    child.logfile_read = output_buffer
    exit_code: int | None = None
    timed_out = False
    try:
        while child.isalive():
            remaining = timeout - (time.monotonic() - started)
            if remaining <= 0:
                timed_out = True
                lifecycle["commandTimedOut"] = True
                child.close(force=True)
                break
            index = child.expect([
                "Choose the initial KORDEX administrator password",
                "Confirm the initial KORDEX administrator password",
                "Waiting for browser sign-in on 127.0.0.1:8765",
                pexpect.EOF,
                pexpect.TIMEOUT,
            ], timeout=min(1.0, remaining))
            if index in (0, 1):
                lifecycle["unexpectedCredentialPrompt"] = True
                child.close(force=True)
                break
            if index == 2:
                lifecycle["browserSignInRequested"] = True
                auth_remaining = max(1, min(120, int(timeout - (time.monotonic() - started))))
                try:
                    on_browser_signin(auth_remaining)
                    lifecycle["browserAuthFlowCompleted"] = True
                except Exception as exc:
                    lifecycle["browserAuthFailureClass"] = _safe_failure_class(exc)
                    child.close(force=True)
                    break
            elif index == 3:
                break
    except Exception as exc:
        lifecycle["runnerFailureClass"] = _safe_failure_class(exc)
        child.close(force=True)
    if child.isalive():
        child.close(force=True)
    else:
        child.close()
    exit_code = child.exitstatus
    output = output_buffer.getvalue()
    try:
        start = output.rfind("\n{")
        payload = json.loads(output[start + 1:] if start >= 0 else output)
        if not isinstance(payload, dict):
            lifecycle["statusOutputClass"] = "non_object_json"
            payload = {}
        elif "clusters" not in payload:
            lifecycle["statusOutputClass"] = "clusters_field_missing"
        elif not isinstance(payload.get("clusters"), list):
            lifecycle["statusOutputClass"] = "clusters_field_not_array"
        elif not payload["clusters"]:
            lifecycle["statusOutputClass"] = "empty_cluster_list"
        else:
            lifecycle["statusOutputClass"] = "cluster_list_present"
    except json.JSONDecodeError:
        lifecycle["statusOutputClass"] = "empty_output" if not output.strip() else "invalid_json"
        payload = {}
    return payload, round(time.monotonic() - started, 2), exit_code, timed_out, lifecycle


def _safe_failure_class(error: BaseException) -> str:
    name = type(error).__name__
    if "Timeout" in name:
        return "TimeoutError"
    if name == "RuntimeError":
        return "RuntimeError"
    if "Playwright" in name or "Error" == name:
        return "BrowserAutomationError"
    return "Other"


def write_cli_oidc_failure_fallback(
    output_dir: Path, *, source_commit: str, failure_class: str,
) -> bool:
    """Persist minimal sanitized evidence when detailed browser diagnostics failed to write."""
    destination = output_dir / "cli-oidc-failure.json"
    if destination.exists():
        return False
    commit = source_commit if re.fullmatch(r"[0-9a-f]{40}", source_commit) else "unknown"
    safe_class = failure_class if failure_class in {
        "TimeoutError", "RuntimeError", "BrowserAutomationError", "Other",
    } else "Other"
    report = {
        "schemaVersion": 1,
        "result": "FAIL",
        "stage": "cli-oidc-pkce-callback",
        "sourceCommit": commit,
        "diagnosticCompleteness": "minimal_fallback",
        "failureBoundary": "browser_authentication",
        "failureClass": safe_class,
    }
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".cli-oidc-failure-", suffix=".json", dir=output_dir)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(report, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, destination)
        except FileExistsError:
            return False
        return True
    finally:
        temporary.unlink(missing_ok=True)


class _BoundedOutputBuffer(io.TextIOBase):
    """Keep only a bounded tail of child output in memory for JSON parsing."""

    def __init__(self, *, max_characters: int) -> None:
        self._max_characters = max_characters
        self._value = ""

    def write(self, value: str) -> int:
        if not isinstance(value, str):
            return 0
        if len(value) >= self._max_characters:
            self._value = value[-self._max_characters:]
        else:
            self._value = (self._value + value)[-self._max_characters:]
        return len(value)

    def getvalue(self) -> str:
        return self._value


def _safe_timestamp(value: object) -> str | None:
    """Keep timestamps useful while excluding arbitrary API-provided text."""
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc).isoformat()


def _timestamp_is_after(value: object, baseline: datetime | None) -> bool:
    if not isinstance(value, str) or baseline is None or baseline.tzinfo is None:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.astimezone(timezone.utc) > baseline.astimezone(timezone.utc)


def summarize_dashboard_inventory_observation(
    http_status: object, payload: object, *, cluster_name: str, baseline: datetime,
) -> dict[str, Any]:
    """Summarize one authenticated Dashboard inventory read without returning cluster payloads."""
    if type(http_status) is not int:
        return {"apiStatus": None, "failedBoundary": "dashboard_inventory_transport"}
    if http_status != 200:
        boundary = "dashboard_session_expired" if http_status == 401 else (
            "dashboard_authorization" if http_status == 403 else "dashboard_inventory_api"
        )
        return {"apiStatus": http_status, "failedBoundary": boundary}
    if not isinstance(payload, Mapping) or not isinstance(payload.get("items"), list):
        return {"apiStatus": http_status, "failedBoundary": "dashboard_inventory_payload_invalid"}
    matches = [
        row for row in payload["items"]
        if isinstance(row, Mapping) and row.get("name") == cluster_name
    ]
    if len(matches) != 1:
        return {
            "apiStatus": http_status,
            "matchedClusterCount": len(matches),
            "failedBoundary": "dashboard_inventory_identity",
        }
    row = matches[0]
    observed_at = _safe_timestamp(row.get("observedAt"))
    return {
        "apiStatus": http_status,
        "matchedClusterCount": 1,
        "connected": row.get("connected") is True,
        "observedAt": observed_at,
        "observationAdvancedAfterBaseline": _timestamp_is_after(observed_at, baseline),
        "failedBoundary": None,
    }


def dashboard_cluster_snapshot_baseline(
    http_status: object, payload: object, *, cluster_id: str, observed_at: datetime,
    maximum_age_seconds: float = 90.0,
) -> tuple[dict[str, Any], str | None]:
    """Capture a current committed snapshot high-water and keep the UID out of evidence."""
    if type(http_status) is not int:
        return {"apiStatus": None, "failedBoundary": "dashboard_inventory_transport"}, None
    if http_status != 200:
        boundary = "dashboard_session_expired" if http_status == 401 else (
            "dashboard_authorization" if http_status == 403 else "dashboard_inventory_api"
        )
        return {"apiStatus": http_status, "failedBoundary": boundary}, None
    if not isinstance(payload, Mapping) or not isinstance(payload.get("items"), list):
        return {"apiStatus": http_status, "failedBoundary": "dashboard_inventory_payload_invalid"}, None
    matches = [row for row in payload["items"] if isinstance(row, Mapping) and row.get("id") == cluster_id]
    if len(matches) != 1:
        return {"apiStatus": http_status, "matchedClusterCount": len(matches),
                "failedBoundary": "dashboard_inventory_identity"}, None
    row = matches[0]
    version = row.get("snapshotVersion")
    if type(version) is not int or version < 0:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "failedBoundary": "inventory_snapshot_version_invalid"}, None
    uid = row.get("clusterUid")
    if not isinstance(uid, str) or not uid:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "failedBoundary": "inventory_cluster_uid_invalid"}, None
    inventory_at = _safe_timestamp(row.get("observedAt"))
    heartbeat_at = _safe_timestamp(row.get("lastHeartbeatAt"))
    if inventory_at is None:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "failedBoundary": "inventory_timestamp_invalid"}, None
    if heartbeat_at is None:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "failedBoundary": "heartbeat_timestamp_invalid"}, None
    summary = {
        "apiStatus": http_status,
        "matchedClusterCount": 1,
        "connected": row.get("connected") is True,
        "snapshotVersion": version,
        "clusterUidPresent": True,
        "inventoryCurrent": _timestamp_is_current(inventory_at, observed_at, maximum_age_seconds),
        "heartbeatCurrent": _timestamp_is_current(heartbeat_at, observed_at, maximum_age_seconds),
        "failedBoundary": None,
    }
    if (summary["connected"] is not True or summary["inventoryCurrent"] is not True
            or summary["heartbeatCurrent"] is not True):
        summary["failedBoundary"] = "inventory_snapshot_baseline_not_current"
        return summary, None
    return summary, uid


def summarize_dashboard_cluster_freshness(
    http_status: object, payload: object, *, cluster_id: str, baseline: datetime,
    observed_at: datetime, baseline_snapshot_version: int,
    expected_cluster_uid: str, maximum_age_seconds: float = 90.0,
) -> dict[str, Any]:
    """Allowlist one committed snapshot generation and its inventory freshness."""
    if type(baseline_snapshot_version) is not int or baseline_snapshot_version < 0:
        return {"apiStatus": http_status if type(http_status) is int else None,
                "failedBoundary": "inventory_snapshot_baseline_invalid"}
    if not isinstance(expected_cluster_uid, str) or not expected_cluster_uid:
        return {"apiStatus": http_status if type(http_status) is int else None,
                "failedBoundary": "inventory_cluster_uid_baseline_invalid"}
    if type(http_status) is not int:
        return {"apiStatus": None, "failedBoundary": "dashboard_inventory_transport"}
    if http_status != 200:
        boundary = "dashboard_session_expired" if http_status == 401 else (
            "dashboard_authorization" if http_status == 403 else "dashboard_inventory_api"
        )
        return {"apiStatus": http_status, "failedBoundary": boundary}
    if not isinstance(payload, Mapping) or not isinstance(payload.get("items"), list):
        return {"apiStatus": http_status, "failedBoundary": "dashboard_inventory_payload_invalid"}
    matches = [row for row in payload["items"] if isinstance(row, Mapping) and row.get("id") == cluster_id]
    if len(matches) != 1:
        return {"apiStatus": http_status, "matchedClusterCount": len(matches),
                "failedBoundary": "dashboard_inventory_identity"}
    row = matches[0]
    snapshot_version = row.get("snapshotVersion")
    if type(snapshot_version) is not int or snapshot_version < 0:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "failedBoundary": "inventory_snapshot_version_invalid"}
    cluster_uid = row.get("clusterUid")
    if not isinstance(cluster_uid, str) or not cluster_uid:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "failedBoundary": "inventory_cluster_uid_invalid"}
    if cluster_uid != expected_cluster_uid:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "clusterUidMatchesBaseline": False,
                "failedBoundary": "inventory_registration_generation_changed"}
    if snapshot_version < baseline_snapshot_version:
        # Enrollment/recovery resets this high-water mark. Do not compare the
        # new epoch with the old one or treat a lower value as a fresh restart
        # report; this journey expects the existing Agent registration.
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "clusterUidMatchesBaseline": True, "snapshotVersion": snapshot_version,
                "failedBoundary": "inventory_registration_generation_changed"}
    inventory_at = _safe_timestamp(row.get("observedAt"))
    heartbeat_at = _safe_timestamp(row.get("lastHeartbeatAt"))
    if inventory_at is None:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "failedBoundary": "inventory_timestamp_invalid"}
    if heartbeat_at is None:
        return {"apiStatus": http_status, "matchedClusterCount": 1,
                "failedBoundary": "heartbeat_timestamp_invalid"}
    return {
        "apiStatus": http_status,
        "matchedClusterCount": 1,
        "clusterIdMatchesExpected": True,
        "clusterUidMatchesBaseline": True,
        "connected": row.get("connected") is True,
        "snapshotVersion": snapshot_version,
        "snapshotVersionAdvancedAfterBaseline": snapshot_version > baseline_snapshot_version,
        "inventoryObservedAt": inventory_at,
        "heartbeatObservedAt": heartbeat_at,
        "inventoryAdvancedAfterBaseline": _timestamp_is_after(inventory_at, baseline),
        "heartbeatAdvancedAfterBaseline": _timestamp_is_after(heartbeat_at, baseline),
        "inventoryCurrent": _timestamp_is_current(inventory_at, observed_at, maximum_age_seconds),
        "heartbeatCurrent": _timestamp_is_current(heartbeat_at, observed_at, maximum_age_seconds),
        "failedBoundary": None,
    }


def _timestamp_is_current(value: object, observed_at: datetime, maximum_age_seconds: float) -> bool:
    if not isinstance(value, str) or observed_at.tzinfo is None or maximum_age_seconds < 0:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    if parsed.tzinfo is None:
        return False
    age_seconds = (observed_at.astimezone(timezone.utc) - parsed.astimezone(timezone.utc)).total_seconds()
    return -5.0 <= age_seconds <= maximum_age_seconds


def status_retryable_freshness(evidence: Mapping[str, Any]) -> bool:
    """Retry only valid, identity-authenticated freshness or reconnect observations.

    A Hub restart can temporarily leave a cluster disconnected while its Agent
    retries the next sync cycle. The caller must keep this inside its fixed
    deadline and retain strict freshness/connected assertions on the final
    snapshot. Authentication, identity, payload, process, and timeout failures
    are never retryable here.
    """
    return (
        evidence.get("failedBoundary") in {"inventory_freshness", "cluster_disconnected"}
        and evidence.get("processExitCode") == 0
        and evidence.get("timedOut") is False
        and evidence.get("statusPayloadValid") is True
        and evidence.get("clusterIdsMatchExpected") is True
        and evidence.get("allIdentityValid") is True
    )


def classify_keycloak_auth_log(
    log_text: object, *, query_succeeded: bool = True,
    window_start: datetime | None = None, window_end: datetime | None = None,
    response_correlations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Keep allowlisted Keycloak auth events and enforce an optional UTC time window.

    With a window, only timestamp-prefixed `kubectl logs --timestamps` records
    inside the authorization attempt are considered. Values from arbitrary log
    fields are never copied; only known event types, error categories and
    syntactically valid opaque IDs are retained.
    """
    if not query_succeeded or not isinstance(log_text, str):
        return {"querySucceeded": False, "relevantLineCount": 0, "errorCategories": []}
    timestamp_pattern = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(.*)$")
    event_id_pattern = re.compile(r"\b(?:eventId|event_id)[=\" ]+([0-9a-fA-F-]{32,36})\b")
    request_id_pattern = re.compile(r"\b(?:requestId|request_id)[=\" ]+([0-9a-fA-F-]{32,36})\b")
    correlation_id_pattern = re.compile(r"\b(?:correlationId|correlation_id)[=\" ]+([0-9a-fA-F-]{32,36})\b")
    trace_id_pattern = re.compile(r"\b(?:traceId|trace_id)[=\" ]+([0-9a-fA-F]{32})\b")
    allowed_events = {
        "LOGIN", "LOGIN_ERROR", "CODE_TO_TOKEN", "CODE_TO_TOKEN_ERROR",
        "IDENTITY_PROVIDER_LOGIN", "IDENTITY_PROVIDER_LOGIN_ERROR",
    }
    category_patterns = (
        (r"error[=\" ]+invalid_redirect_uri", "invalid_redirect_uri"),
        (r"error[=\" ]+invalid_client", "invalid_client"),
        (r"error[=\" ]+invalid_request", "invalid_request"),
        (r"error[=\" ]+invalid_code_challenge", "invalid_code_challenge"),
        (r"error[=\" ]+invalid_code_verifier", "invalid_code_verifier"),
        (r"error[=\" ]+invalid_scope", "invalid_scope"),
        (r"error[=\" ]+client_not_found", "client_not_found"),
        (r"error[=\" ]+expired_code", "expired_code"),
        (r"error[=\" ]+invalid_user_credentials", "invalid_user_credentials"),
        (r"invalid parameter\s*:\s*redirect_uri", "invalid_parameter_redirect_uri"),
        (r"invalid parameter\s*:\s*code_challenge", "invalid_parameter_code_challenge"),
    )
    database_patterns = (
        (r"connection refused|connection reset|connection timed out|could not connect to server", "database_transport_failure"),
        (r"database system is starting up|database is shutting down|not yet accepting connections", "database_not_ready"),
        (r"timeout acquiring connection|failed to acquire connection|unable to acquire jdbc connection|connection pool.*(?:exhausted|unavailable)", "database_pool_unavailable"),
        (r"psqlexception|sqltransientconnectionexception", "database_driver_exception"),
    )
    relevant_lines: list[tuple[str | None, str, str | None, str | None, str | None, str | None]] = []
    database_lines: list[tuple[str | None, str, str | None, str | None, str | None, str | None]] = []
    uncorrelated_timestamp_count = 0
    outside_window_count = 0
    for line in log_text.splitlines()[-1000:]:
        timestamp: str | None = None
        payload = line
        if window_start is not None or window_end is not None:
            match = timestamp_pattern.match(line)
            if match is None:
                uncorrelated_timestamp_count += 1
                continue
            timestamp, payload = match.groups()
            try:
                parsed_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError:
                uncorrelated_timestamp_count += 1
                continue
            if parsed_timestamp.tzinfo is None:
                uncorrelated_timestamp_count += 1
                continue
            if ((window_start is not None and parsed_timestamp < window_start)
                    or (window_end is not None and parsed_timestamp > window_end)):
                outside_window_count += 1
                continue
        lowered = payload.lower()
        database_category = next((name for pattern, name in database_patterns if re.search(pattern, lowered)), None)
        if database_category:
            request_match_id = request_id_pattern.search(payload)
            correlation_match_id = correlation_id_pattern.search(payload)
            trace_match_id = trace_id_pattern.search(payload)
            sql_state_match = re.search(r"\bsqlstate[=: ]+['\"]?([0-9A-Z]{5})\b", payload, re.IGNORECASE)
            database_lines.append((
                timestamp, database_category,
                request_match_id.group(1).lower() if request_match_id else None,
                correlation_match_id.group(1).lower() if correlation_match_id else None,
                trace_match_id.group(1).lower() if trace_match_id else None,
                sql_state_match.group(1).upper() if sql_state_match else None,
            ))
        if not ("login_error" in lowered or "failed authentication" in lowered
                or "invalid parameter" in lowered or "code_to_token_error" in lowered):
            continue
        event_match = re.search(r"\btype[=\" ]+([A-Za-z_]+)", payload)
        event_type = event_match.group(1).upper() if event_match else None
        if event_type not in allowed_events:
            event_type = "OTHER_AUTH_FAILURE"
        event_match_id = event_id_pattern.search(payload)
        request_match_id = request_id_pattern.search(payload)
        correlation_match_id = correlation_id_pattern.search(payload)
        trace_match_id = trace_id_pattern.search(payload)
        event_id = event_match_id.group(1).lower() if event_match_id else None
        request_id = request_match_id.group(1).lower() if request_match_id else None
        correlation_id = correlation_match_id.group(1).lower() if correlation_match_id else None
        trace_id = trace_match_id.group(1).lower() if trace_match_id else None
        relevant_lines.append((timestamp, payload.lower(), event_id, request_id, correlation_id, trace_id))
    categories: set[str] = set()
    correlated_categories: set[str] = set()
    event_records: list[dict[str, Any]] = []
    correlated_event_count = 0
    for timestamp, line, event_id, request_id, correlation_id, trace_id in relevant_lines:
        category = next((name for pattern, name in category_patterns if re.search(pattern, line)), None)
        category = category or "unclassified_auth_rejection"
        categories.add(category)
        matched_response_indices = [
            response.get("responseIndex", index) for index, response in enumerate(response_correlations or [])
            if any(
                field in {"requestId", "correlationId", "traceId"}
                and isinstance(response.get(field), str)
                and response[field].lower() == observed
                for field, observed in (
                    ("requestId", request_id),
                    ("correlationId", correlation_id),
                    ("traceId", trace_id),
                )
            )
        ]
        if matched_response_indices:
            correlated_categories.add(category)
        record: dict[str, Any] = {"errorCategory": category}
        if timestamp is not None:
            record["timestamp"] = timestamp
        if "type=login_error" in line or 'type="login_error"' in line:
            record["eventType"] = "LOGIN_ERROR"
        elif "type=code_to_token_error" in line or 'type="code_to_token_error"' in line:
            record["eventType"] = "CODE_TO_TOKEN_ERROR"
        else:
            record["eventType"] = "OTHER_AUTH_FAILURE"
        if event_id is not None:
            record["eventId"] = event_id
        if request_id is not None:
            record["requestId"] = request_id
        if correlation_id is not None:
            record["correlationId"] = correlation_id
        if trace_id is not None:
            record["traceId"] = trace_id
        record["matchesAuthorizationResponse"] = bool(matched_response_indices)
        if matched_response_indices:
            record["matchedResponseIndices"] = matched_response_indices
        correlated_event_count += int(record["matchesAuthorizationResponse"])
        if len(event_records) < 20:
            event_records.append(record)
    evidence = {
        "querySucceeded": True,
        "relevantLineCount": len(relevant_lines),
        "errorCategories": sorted(categories),
    }
    if window_start is not None or window_end is not None:
        evidence.update({
            # In a time-window query, errorCategories names only events matched
            # to an authorization response. Other events remain explicitly
            # temporal context and cannot be mistaken for this request's cause.
            "errorCategories": sorted(correlated_categories),
            "temporalErrorCategories": sorted(categories),
            "responseMatchedErrorCategories": sorted(correlated_categories),
            "windowStart": window_start.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            if window_start is not None else None,
            "windowEnd": window_end.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            if window_end is not None else None,
            "outsideWindowLineCount": outside_window_count,
            "missingTimestampLineCount": uncorrelated_timestamp_count,
            "events": event_records,
            "responseCorrelationMatchedEventCount": correlated_event_count,
            "correlationMode": "response-id" if correlated_event_count else "timestamp-window-only",
        })
        database_events: list[dict[str, Any]] = []
        for timestamp, category, request_id, correlation_id, trace_id, sql_state in database_lines[:20]:
            matched_response_indices = [
                response.get("responseIndex", index) for index, response in enumerate(response_correlations or [])
                if any(
                    isinstance(response.get(field), str) and response[field].lower() == observed
                    for field, observed in (
                        ("requestId", request_id), ("correlationId", correlation_id), ("traceId", trace_id),
                    ) if observed is not None
                )
            ]
            event: dict[str, Any] = {"eventType": "DATABASE_RUNTIME", "errorCategory": category,
                                     "matchesAuthorizationResponse": bool(matched_response_indices)}
            if timestamp is not None:
                event["timestamp"] = timestamp
            if request_id is not None:
                event["requestId"] = request_id
            if correlation_id is not None:
                event["correlationId"] = correlation_id
            if trace_id is not None:
                event["traceId"] = trace_id
            if sql_state is not None:
                event["sqlState"] = sql_state
            if matched_response_indices:
                event["matchedResponseIndices"] = matched_response_indices
            database_events.append(event)
        evidence["databaseRuntimeEventCount"] = len(database_lines)
        evidence["databaseRuntimeEvents"] = database_events
    return evidence


def write_partial_journey_evidence(
    output_dir: Path,
    *,
    source_commit: str,
    stage: str,
    events: list[dict[str, Any]],
    error_type: str | None = None,
) -> None:
    """Atomically persist a credential-free partial or failed journey report."""
    report = {
        "schemaVersion": 1,
        "sourceCommit": source_commit,
        "result": "FAIL" if error_type else "IN_PROGRESS",
        "partial": True,
        "stage": stage,
        "errorType": error_type,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
        "events": events,
    }
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = output_dir / "customer-journey.json"
    fd, temporary_name = tempfile.mkstemp(prefix=".customer-journey-", suffix=".json", dir=output_dir)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(destination)
        if error_type:
            failure_copy = output_dir / "journey-failure.json"
            failure_copy.write_text(destination.read_text(encoding="utf-8"), encoding="utf-8")
            failure_copy.chmod(0o600)
    finally:
        temporary.unlink(missing_ok=True)

