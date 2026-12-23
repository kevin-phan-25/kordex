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
            payload = {}
    except json.JSONDecodeError:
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


def classify_keycloak_auth_log(log_text: object, *, query_succeeded: bool = True) -> dict[str, Any]:
    """Keep only allowlisted Keycloak authorization rejection categories."""
    if not query_succeeded or not isinstance(log_text, str):
        return {"querySucceeded": False, "relevantLineCount": 0, "errorCategories": []}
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
    relevant_lines = [
        line.lower() for line in log_text.splitlines()[-300:]
        if "login_error" in line.lower() or "failed authentication" in line.lower()
        or "invalid parameter" in line.lower()
    ]
    categories: set[str] = set()
    for line in relevant_lines:
        category = next((name for pattern, name in category_patterns if re.search(pattern, line)), None)
        categories.add(category or "unclassified_auth_rejection")
    return {
        "querySucceeded": True,
        "relevantLineCount": len(relevant_lines),
        "errorCategories": sorted(categories),
    }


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

