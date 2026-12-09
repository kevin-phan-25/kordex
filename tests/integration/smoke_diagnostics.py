"""Bounded, credential-redacted diagnostics for process smoke tests."""

from __future__ import annotations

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
