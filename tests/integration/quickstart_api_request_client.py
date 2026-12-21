#!/usr/bin/env python3
"""Isolated asynchronous Playwright API client for the Quickstart journey."""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import sys
from typing import Any

from playwright.async_api import async_playwright


CERTIFICATE_ERRORS = (
    "unable to verify the first certificate",
    "self-signed certificate",
    "unable to get local issuer certificate",
    "unable_to_verify_leaf_signature",
    "self_signed_cert_in_chain",
    "unable_to_get_issuer_cert_locally",
)


def emit(result: dict[str, Any], status: int) -> int:
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return status


async def execute(payload: dict[str, Any]) -> int:
    ca_bundle = os.environ.get("NODE_EXTRA_CA_CERTS", "")
    if not ca_bundle or not os.path.isfile(ca_bundle):
        return emit({"result": "FAIL", "error": "trusted_ca_missing"}, 2)
    if os.environ.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0":
        return emit({"result": "FAIL", "error": "tls_verification_disabled"}, 2)
    try:
        ssl.create_default_context(cafile=ca_bundle)
    except (OSError, ssl.SSLError):
        return emit({"result": "FAIL", "error": "trusted_ca_invalid"}, 2)

    async with async_playwright() as playwright:
        context = await playwright.request.new_context(storage_state=payload.get("storageState"))
        try:
            action = payload.get("action")
            if action == "get":
                try:
                    response = await context.get(payload["url"], timeout=int(payload.get("timeoutMs", 15000)))
                except Exception as exc:
                    code = "tls_verification_failed" if any(marker in str(exc).lower() for marker in CERTIFICATE_ERRORS) else "request_failed"
                    return emit({"result": "FAIL", "error": code}, 1)
                return emit({"result": "PASS", "status": response.status}, 0)

            if action == "verify-ca":
                try:
                    trusted = await context.get(payload["trustedUrl"], timeout=15000)
                except Exception as exc:
                    code = "tls_verification_failed" if any(marker in str(exc).lower() for marker in CERTIFICATE_ERRORS) else "trusted_probe_failed"
                    return emit({"result": "FAIL", "error": code}, 1)
                if trusted.status != 401:
                    return emit({"result": "FAIL", "error": "trusted_probe_unexpected_status"}, 1)

                try:
                    await context.get(payload["unrelatedCaUrl"], timeout=10000)
                except Exception as exc:
                    if any(marker in str(exc).lower() for marker in CERTIFICATE_ERRORS):
                        return emit({
                            "result": "PASS",
                            "quickstartCaAccepted": True,
                            "unrelatedCaRejected": True,
                            "tlsVerificationBypass": False,
                            "unauthenticatedSessionStatus": trusted.status,
                        }, 0)
                    return emit({"result": "FAIL", "error": "unrelated_probe_failed_unexpectedly"}, 1)
                return emit({"result": "FAIL", "error": "unrelated_ca_accepted"}, 1)

            return emit({"result": "FAIL", "error": "unsupported_action"}, 2)
        finally:
            await context.dispose()


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            return emit({"result": "FAIL", "error": "invalid_request"}, 2)
        return asyncio.run(execute(payload))
    except Exception:
        return emit({"result": "FAIL", "error": "client_lifecycle_failed"}, 2)


if __name__ == "__main__":
    raise SystemExit(main())
