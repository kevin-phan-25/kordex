"""Bounded, credential-redacted diagnostics for process smoke tests."""

from __future__ import annotations

import re
import socket
from typing import TextIO


_REDACTORS = (
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(\bpassword\s*[=:]\s*)[^\s,;&]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(postgres(?:ql)?://[^:/@\s]+:)[^@/\s]+@"), r"\1<redacted>@"),
)


def allocate_loopback_address(socket_factory=socket.socket) -> str:
    """Ask the OS for an unused loopback port for an isolated process smoke test."""
    with socket_factory(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        host, port = listener.getsockname()
    return f"{host}:{port}"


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
