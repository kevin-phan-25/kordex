"""Sanitized Quickstart recovery authentication evidence helpers."""

from __future__ import annotations

import json
from pathlib import Path


def classify_verified_otp_stepup(*, password_submitted: bool, enrollment_submitted: bool,
                                 enrollment_code_submitted: bool, otp_challenge_submitted: bool,
                                 signed_recovery_acr_active: bool, authentication_fresh: bool,
                                 management_api_authorized: bool) -> str | None:
    """Accept an enrollment code only when the signed step-up is independently proven."""
    if not all((password_submitted, enrollment_submitted, signed_recovery_acr_active,
                authentication_fresh, management_api_authorized)):
        return None
    if otp_challenge_submitted:
        return "separate-otp-challenge-bound-to-signed-fresh-acr"
    if enrollment_code_submitted:
        return "enrollment-code-bound-to-signed-fresh-acr"
    return None


def classify_authorized_candidate_retirement(*, cluster_preflight_status: int, response_status: int,
                                            error_code: str | None, retired_candidates: object) -> str | None:
    """Distinguish an authorized retirement from the valid no-candidate result."""
    if cluster_preflight_status != 200:
        return None
    if response_status == 200 and type(retired_candidates) is int and retired_candidates > 0:
        return "authorized-and-candidate-retired"
    if response_status == 404 and error_code == "not_found" and retired_candidates is None:
        # The cluster was confirmed under this organization immediately before
        # the guarded call; this route returns not_found when there is no
        # unbound candidate. A missing/invalid recovery assurance is rejected
        # earlier as 403.
        return "authorized-no-unbound-candidate"
    return None


def write_recovery_stepup_diagnostic(*, output_path: Path, source_commit: str,
                                    stages: dict[str, str], failure_stage: str,
                                    exception_type: str, route: str, auth_request_count: int,
                                    oidc_contract: dict[str, bool], provider_error_present: bool,
                                    route_history: list[str],
                                    management_api_outcome: dict[str, int | str | bool | None]) -> None:
    """Persist stage outcomes only; never include tokens, codes, cookies, or form data."""
    diagnostic = {
        "schemaVersion": 1,
        "result": "FAIL",
        "sourceCommit": source_commit,
        "failureStage": failure_stage,
        "exceptionType": exception_type,
        "stages": stages,
        "route": route,
        "authRequestCount": auth_request_count,
        "oidcContract": oidc_contract,
        "providerErrorPresent": provider_error_present,
        "navigationRoutes": route_history[-40:],
        "managementApiOutcome": management_api_outcome,
        "credentialValuesRecorded": False,
        "tokenOrCookieRecorded": False,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(diagnostic, indent=2, sort_keys=True) + "\n", encoding="utf-8")
