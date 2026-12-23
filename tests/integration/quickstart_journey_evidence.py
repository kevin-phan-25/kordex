"""Sanitized, failure-safe evidence helpers for the exact-source journey."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from typing import Any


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
                             timed_out: bool = False) -> dict[str, Any]:
    """Allow-list status fields and report restart reconciliation without IDs or secrets."""
    rows = result.get("clusters") if isinstance(result, dict) else None
    if not isinstance(rows, list):
        rows = []
    safe_rows: list[dict[str, Any]] = []
    seen_ids: list[str] = []
    malformed_rows = 0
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
        safe_rows.append(safe)
    ids_unique = len(seen_ids) == len(set(seen_ids))
    ids_match = (malformed_rows == 0 and len(seen_ids) == len(expected_cluster_ids)
                 and set(seen_ids) == expected_cluster_ids and ids_unique)
    all_connected = (malformed_rows == 0 and len(safe_rows) == len(expected_cluster_ids)
                     and all(row.get("connected") is True for row in safe_rows))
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
        "clusters": safe_rows,
        "observedAt": datetime.now(timezone.utc).isoformat(),
    }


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

