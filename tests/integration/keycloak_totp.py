"""In-memory TOTP helper for the disposable Keycloak Quickstart journey."""

from __future__ import annotations

import hashlib
import hmac
import struct
import time


def keycloak_totp(seed: str, timestamp: int | None = None) -> str:
    """Generate a TOTP from Keycloak's raw, 20-character ASCII secret field.

    Keycloak's enrollment form also renders a Base32-encoded representation
    for authenticator apps. The hidden ``totpSecret`` input is the raw string;
    Keycloak computes HMAC over that string's bytes.
    """
    if len(seed) != 20 or not seed.isascii() or not seed.isalnum():
        raise ValueError("invalid disposable Keycloak OTP seed")
    key = seed.encode("ascii")
    counter = int(time.time() if timestamp is None else timestamp) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"
