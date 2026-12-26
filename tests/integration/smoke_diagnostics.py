"""Bounded, credential-redacted diagnostics for process smoke tests."""

from __future__ import annotations

import json
import re
import socket
import tempfile
from pathlib import Path
from typing import TextIO


_REDACTORS = (
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(\bpassword\s*[=:]\s*)[^\s,;&]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(postgres(?:ql)?://[^:/@\s]+:)[^@/\s]+@"), r"\1<redacted>@"),
)
_SENSITIVE_JSON_FIELDS = {
    "token", "accesstoken", "refreshtoken", "idtoken", "enrollmenttoken",
    "clientsecret", "password", "privatekey", "authorization",
    "proxyauthorization", "cookie", "setcookie", "credential", "credentials",
    "apikey",
}
_QUOTED_CREDENTIAL = re.compile(
    r"(?i)(?P<key>\b(?:authorization|(?:access|refresh|id|enrollment)?[_-]?token|"
    r"client[_-]?secret|password|private[_-]?key)\b)(?P<sep>\s*[:=]\s*)"
    r"(?P<quote>[\"'])(?P<value>(?:\\.|(?!(?P=quote))[\s\S])*)(?P=quote)"
)
_UNQUOTED_CREDENTIAL = re.compile(
    r"(?i)(?P<key>\b(?:access|refresh|id|enrollment)?[_-]?token|client[_-]?secret|"
    r"password|private[_-]?key)\b(?P<sep>\s*[:=]\s*)(?![\"'])[^\s,;]+"
)
_BEARER_CREDENTIAL = re.compile(
    r"(?i)(\bauthorization\s*[:=]\s*bearer\s+)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;]+)"
)
_PRIVATE_KEY_PEM = re.compile(
    r"(?is)(-----BEGIN [^-]*PRIVATE KEY-----).*?(-----END [^-]*PRIVATE KEY-----)"
)


def _redact_structured_value(value):
    if isinstance(value, dict):
        safe = {}
        for key, item in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            sensitive = normalized in _SENSITIVE_JSON_FIELDS or normalized.endswith(("token", "secret", "credential"))
            safe[key] = "[REDACTED]" if sensitive else _redact_structured_value(item)
        return safe
    if isinstance(value, list):
        return [_redact_structured_value(item) for item in value]
    if isinstance(value, str):
        return _redact_plain_text(value)
    return value


def _redact_plain_text(text: str) -> str:
    text = _PRIVATE_KEY_PEM.sub(r"\1[REDACTED]\2", text)
    text = _BEARER_CREDENTIAL.sub(r"\1[REDACTED]", text)
    text = _QUOTED_CREDENTIAL.sub(
        lambda match: match.group("key") + match.group("sep") + match.group("quote")
        + "[REDACTED]" + match.group("quote"), text)
    return _UNQUOTED_CREDENTIAL.sub(
        lambda match: match.group("key") + match.group("sep") + "[REDACTED]", text)


def redact_diagnostic_text(text: str) -> str:
    """Redact credentials and private keys before diagnostics reach CI output."""
    text = _PRIVATE_KEY_PEM.sub(r"\1[REDACTED]\2", text)
    redacted_lines = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        try:
            structured = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            redacted_lines.append(_redact_plain_text(body) + ending)
        else:
            redacted_lines.append(json.dumps(
                _redact_structured_value(structured), sort_keys=True, separators=(",", ":")) + ending)
    return "".join(redacted_lines)


def agent_inventory_sync_logged(log_text: str) -> bool:
    """Require a successful sync event from this process's private log."""
    for line in log_text.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("msg") == "inventory synchronized":
            return True
    return False


def admission_service_drained(pods: list[dict], endpoint_slices: list[dict]) -> bool:
    """Prove the admission Service has no Pod or endpoint that can receive traffic."""
    if not isinstance(pods, list) or not isinstance(endpoint_slices, list) or pods:
        return False
    for endpoint_slice in endpoint_slices:
        if not isinstance(endpoint_slice, dict):
            return False
        endpoints = endpoint_slice.get("endpoints", [])
        if endpoints is None:
            endpoints = []
        if not isinstance(endpoints, list):
            return False
        for endpoint in endpoints:
            if not isinstance(endpoint, dict):
                return False
            addresses = endpoint.get("addresses")
            if not isinstance(addresses, list) or addresses:
                if not isinstance(addresses, list):
                    return False
                conditions = endpoint.get("conditions")
                if not isinstance(conditions, dict):
                    return False
                # EndpointSlice defaults are ready=true, serving=true, and
                # terminating=false when omitted. A not-ready terminating
                # endpoint can still receive traffic when all endpoints are
                # terminating, so that exception must remain unavailable.
                ready = conditions.get("ready", True)
                serving = conditions.get("serving", True)
                terminating = conditions.get("terminating", False)
                if not all(isinstance(value, bool) for value in (ready, serving, terminating)):
                    return False
                if ready or (terminating and serving):
                    return False
    return True


def admission_service_snapshot(pods: list[dict], endpoint_slices: list[dict]) -> dict:
    """Return bounded outage diagnostics without publishing endpoint IPs or Pod names."""
    endpoint_states = []
    malformed = False
    for endpoint_slice in endpoint_slices if isinstance(endpoint_slices, list) else []:
        if not isinstance(endpoint_slice, dict):
            malformed = True
            continue
        endpoints = endpoint_slice.get("endpoints", [])
        if endpoints is None:
            endpoints = []
        if not isinstance(endpoints, list):
            malformed = True
            continue
        for endpoint in endpoints:
            if not isinstance(endpoint, dict) or not isinstance(endpoint.get("addresses"), list):
                malformed = True
                continue
            conditions = endpoint.get("conditions")
            if not isinstance(conditions, dict):
                malformed = True
                conditions = {}
            ready = conditions.get("ready", True)
            serving = conditions.get("serving", True)
            terminating = conditions.get("terminating", False)
            endpoint_states.append({
                "addressCount": len(endpoint["addresses"]),
                "ready": ready if isinstance(ready, bool) else "unknown",
                "serving": serving if isinstance(serving, bool) else "unknown",
                "terminating": terminating if isinstance(terminating, bool) else "unknown",
            })
    return {
        "podCount": len(pods) if isinstance(pods, list) else None,
        "endpointSliceCount": len(endpoint_slices) if isinstance(endpoint_slices, list) else None,
        "endpointCount": len(endpoint_states),
        "endpointsTruncated": len(endpoint_states) > 32,
        "malformed": malformed,
        "endpoints": endpoint_states[:32],
    }


def shutdown_evidence_root(configured: str | None = None, temporary_root: str | None = None) -> Path:
    """Choose a writable, configurable location for process-shutdown evidence."""
    if configured:
        return Path(configured).expanduser()
    return Path(temporary_root or tempfile.gettempdir()) / "kordex-smoke-evidence"


def create_private_evidence_directory(path: Path) -> Path:
    """Create an evidence directory inaccessible to other local users."""
    path.mkdir(mode=0o700, parents=True, exist_ok=False)
    path.chmod(0o700)
    return path


def shutdown_evidence_summary(report: dict) -> dict:
    """Select bounded, non-secret fields for CI output when shutdown fails."""
    process = report.get("process") or {}
    before = process.get("stateBeforeStop") or {}
    lease = report.get("lease") or {}
    annotations = lease.get("annotations") or {}
    context = report.get("context") or {}
    output = redact_diagnostic_text(report.get("recentAgentOutput") or "<no agent output captured>")
    output_tail = "\n".join(output.splitlines()[-12:])
    if len(output_tail) > 4000:
        output_tail = "[earlier agent output omitted]\n" + output_tail[-4000:]
    return {
        "process": {
            "name": process.get("name"),
            "pid": process.get("pid"),
            "stateBeforeStop": before.get("state"),
            "parentPid": before.get("ppid"),
            "processGroup": before.get("pgrp"),
            "signalSent": process.get("signalSent"),
            "exitedBeforeSignal": process.get("exitedBeforeSignal"),
            "timedOut": process.get("timedOut"),
            "exitCode": process.get("exitCode"),
            "descendantCountBeforeStop": len(process.get("descendantsBeforeStop") or []),
            "descendantCountAfterStop": len(process.get("descendantsRemaining") or []),
            "processGroupMemberCountBeforeStop": len(process.get("processGroupMembersBeforeStop") or []),
            "processGroupMemberCountAfterStop": len(process.get("processGroupMembersAfterStop") or []),
        },
        "phase": context.get("phase"),
        "lease": {
            "holderIdentity": lease.get("holderIdentity"),
            "resourceVersion": lease.get("resourceVersion"),
            "fencingGeneration": next((value for key, value in annotations.items()
                if "fencing-generation" in key), None),
        },
        "recentAgentOutputTail": output_tail,
    }


def allocate_loopback_address(socket_factory=socket.socket) -> str:
    """Ask the OS for an unused loopback port for an isolated process smoke test."""
    with socket_factory(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        host, port = listener.getsockname()
    return f"{host}:{port}"


def validate_loopback_address(address: str) -> str:
    """Validate a smoke API bind address without permitting non-loopback exposure."""
    host, separator, port_text = address.rpartition(":")
    if not separator or host != "127.0.0.1":
        raise ValueError("smoke API address must use IPv4 loopback")
    try:
        port = int(port_text)
    except ValueError as error:
        raise ValueError("smoke API address must include a valid TCP port") from error
    if not 1 <= port <= 65535:
        raise ValueError("smoke API port must be between 1 and 65535")
    return f"{host}:{port}"


def inventory_label_matches_nodes(items, expected_names, key, value):
    """Match the exact nodes carrying a per-run inventory marker."""
    observed = {
        node.get("name") for node in items
        if node.get("labels", {}).get(key) == value
    }
    return observed == set(expected_names)


def inventory_label_absent(items, key):
    """Return true only after no reported node retains a test label key."""
    return not any(key in node.get("labels", {}) for node in items)


def lease_holder_matches_registration(lease, registration_id):
    """Compare the connection Lease to the active agent identity, not the stable cluster ID."""
    return lease.get("spec", {}).get("holderIdentity") == registration_id


def maintenance_audit_match_report(items, operation_id: str, expected_events) -> dict:
    """Correlate repeated phase names by durable operation event sequence."""
    expected_by_sequence = {}
    expected_action_counts = {"maintenance.requested": 1}
    malformed_expected = []
    for event in expected_events:
        sequence = event.get("sequence")
        phase = event.get("phase")
        if not isinstance(sequence, int) or sequence < 1 or not isinstance(phase, str):
            malformed_expected.append({"sequence": sequence, "phase": phase})
            continue
        if sequence in expected_by_sequence:
            malformed_expected.append({"sequence": sequence, "phase": phase, "duplicate": True})
        expected_by_sequence[sequence] = {
            "sequence": sequence,
            "phase": phase,
            "reason": event.get("reason", ""),
            "resourceUid": event.get("resourceUid", ""),
        }
        action = "maintenance." + phase
        expected_action_counts[action] = expected_action_counts.get(action, 0) + 1

    matching = [item for item in items
                if isinstance(item, dict) and item.get("resourceId") == operation_id
                and str(item.get("action", "")).startswith("maintenance.")]
    actual_action_counts = {}
    actual_by_sequence = {}
    event_ids = []
    malformed_actual = []
    for item in matching:
        action = item.get("action")
        if not isinstance(action, str):
            malformed_actual.append({"eventId": item.get("id"), "reason": "missing_action"})
            continue
        actual_action_counts[action] = actual_action_counts.get(action, 0) + 1
        event_ids.append(item.get("id"))
        if action == "maintenance.requested":
            continue
        metadata = item.get("metadata")
        if not isinstance(metadata, dict):
            malformed_actual.append({"eventId": item.get("id"), "reason": "missing_phase_metadata"})
            continue
        sequence = metadata.get("sequence")
        phase = metadata.get("phase")
        if not isinstance(sequence, int) or sequence < 1 or not isinstance(phase, str):
            malformed_actual.append({"eventId": item.get("id"), "reason": "invalid_phase_identity"})
            continue
        actual = {
            "eventId": item.get("id"),
            "operationId": operation_id,
            "sequence": sequence,
            "action": action,
            "phase": phase,
            "reason": metadata.get("reason", ""),
            "resourceUid": metadata.get("resourceUid", ""),
        }
        actual_by_sequence.setdefault(sequence, []).append(actual)

    duplicate_ids = sorted({event_id for event_id in event_ids if event_ids.count(event_id) > 1},
                           key=str)
    duplicate_sequences = sorted(sequence for sequence, rows in actual_by_sequence.items()
                                 if len(rows) > 1)
    missing_sequences = sorted(set(expected_by_sequence) - set(actual_by_sequence))
    unexpected_sequences = sorted(set(actual_by_sequence) - set(expected_by_sequence))
    field_mismatches = []
    for sequence in sorted(set(expected_by_sequence) & set(actual_by_sequence)):
        expected = expected_by_sequence[sequence]
        for actual in actual_by_sequence[sequence]:
            if (actual["action"] != "maintenance." + expected["phase"]
                    or actual["phase"] != expected["phase"]
                    or actual["reason"] != expected["reason"]
                    or actual["resourceUid"] != expected["resourceUid"]):
                field_mismatches.append({"sequence": sequence, "expected": expected,
                                         "actual": actual})
    return {
        "passed": bool(operation_id and expected_by_sequence and not malformed_expected
                       and not malformed_actual and not duplicate_ids and not duplicate_sequences
                       and not missing_sequences and not unexpected_sequences
                       and not field_mismatches
                       and actual_action_counts == expected_action_counts),
        "operationId": operation_id,
        "expectedActionCounts": expected_action_counts,
        "actualActionCounts": actual_action_counts,
        "expectedEventCount": len(expected_by_sequence),
        "actualPhaseEventCount": sum(len(rows) for rows in actual_by_sequence.values()),
        "missingSequences": missing_sequences,
        "unexpectedSequences": unexpected_sequences,
        "duplicateSequences": duplicate_sequences,
        "duplicateAuditEventIds": duplicate_ids,
        "malformedExpected": malformed_expected[:32],
        "malformedActual": malformed_actual[:32],
        "fieldMismatches": field_mismatches[:32],
        "expectedEvents": [expected_by_sequence[key] for key in sorted(expected_by_sequence)[:64]],
        "observedEvents": [row for key in sorted(actual_by_sequence)
                           for row in actual_by_sequence[key]][:64],
        "auditEventIds": event_ids[:128],
    }


def maintenance_audit_identity(items, operation_id: str) -> tuple:
    """Return stable audit-row identities for one operation, excluding display fields."""
    return tuple(sorted((item.get("id"), item.get("action"), item.get("eventHash"),
                         (item.get("metadata") or {}).get("sequence"))
                        for item in items if isinstance(item, dict)
                        and item.get("resourceId") == operation_id
                        and str(item.get("action", "")).startswith("maintenance.")))


def maintenance_audit_unchanged(before, after, operation_id: str) -> bool:
    """Require idempotent retry to leave operation audit row identities unchanged."""
    return maintenance_audit_identity(before, operation_id) == maintenance_audit_identity(
        after, operation_id)


def sanitized_tail(log: TextIO, secrets: list[str], max_characters: int = 16_000) -> str:
    """Read only the bounded tail and redact known credentials before display."""
    if max_characters < 1:
        raise ValueError("max_characters must be positive")
    log.flush()
    log.seek(0, 2)
    size = log.tell()
    start = max(0, size - max_characters)
    log.seek(start)
    output = log.read()
    if start:
        output = "[earlier child output omitted]\n" + output
    for secret in secrets:
        if secret:
            output = output.replace(secret, "<redacted>")
    for pattern, replacement in _REDACTORS:
        output = pattern.sub(replacement, output)
    return output.strip() or "<no child output captured>"
