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


def maintenance_audit_is_complete(items, operation_id: str, expected_actions) -> bool:
    """Require one hash-chained Hub audit record for each expected operation action."""
    expected = set(expected_actions)
    if not operation_id or not expected:
        return False
    matching = [item for item in items
                if item.get("resourceId") == operation_id
                and str(item.get("action", "")).startswith("maintenance.")]
    counts = {}
    for item in matching:
        action = item.get("action")
        event_hash = item.get("eventHash", "")
        previous_hash = item.get("previousHash", "")
        if (not isinstance(action, str) or not isinstance(event_hash, str)
                or not isinstance(previous_hash, str)
                or not re.fullmatch(r"[0-9a-f]{64}", event_hash)
                or not re.fullmatch(r"[0-9a-f]{64}", previous_hash)):
            return False
        counts[action] = counts.get(action, 0) + 1
    return all(counts.get(action) == 1 for action in expected)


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
