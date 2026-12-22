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

