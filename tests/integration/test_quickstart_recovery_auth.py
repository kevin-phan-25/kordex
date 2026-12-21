from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tests.integration.quickstart_recovery_auth import (
    classify_authorized_candidate_retirement,
    classify_verified_otp_stepup,
    write_recovery_stepup_diagnostic,
)


class QuickstartRecoveryAuthenticationTests(unittest.TestCase):
    def test_verified_enrollment_code_can_satisfy_fresh_signed_recovery_stepup(self) -> None:
        evidence = classify_verified_otp_stepup(
            password_submitted=True,
            enrollment_submitted=True,
            enrollment_code_submitted=True,
            otp_challenge_submitted=False,
            signed_recovery_acr_active=True,
            authentication_fresh=True,
            management_api_authorized=True,
        )

        self.assertEqual(evidence, "enrollment-code-bound-to-signed-fresh-acr")

    def test_separate_otp_challenge_requires_all_signed_and_api_checks(self) -> None:
        evidence = classify_verified_otp_stepup(
            password_submitted=True,
            enrollment_submitted=True,
            enrollment_code_submitted=True,
            otp_challenge_submitted=True,
            signed_recovery_acr_active=True,
            authentication_fresh=True,
            management_api_authorized=True,
        )

        self.assertEqual(evidence, "separate-otp-challenge-bound-to-signed-fresh-acr")

    def test_enrollment_alone_does_not_count_as_recovery_authorization(self) -> None:
        for signed_acr, fresh, api_authorized in (
            (False, True, True),
            (True, False, True),
            (True, True, False),
        ):
            with self.subTest(signed_acr=signed_acr, fresh=fresh, api_authorized=api_authorized):
                evidence = classify_verified_otp_stepup(
                    password_submitted=True,
                    enrollment_submitted=True,
                    enrollment_code_submitted=True,
                    otp_challenge_submitted=False,
                    signed_recovery_acr_active=signed_acr,
                    authentication_fresh=fresh,
                    management_api_authorized=api_authorized,
                )
                self.assertIsNone(evidence)

    def test_fresh_stepup_authorizes_real_candidate_retirement(self) -> None:
        outcome = classify_authorized_candidate_retirement(
            cluster_preflight_status=200,
            response_status=200,
            error_code=None,
            retired_candidates=1,
        )

        self.assertEqual(outcome, "authorized-and-candidate-retired")

    def test_fresh_stepup_authorizes_no_candidate_result_without_fabricating_success(self) -> None:
        outcome = classify_authorized_candidate_retirement(
            cluster_preflight_status=200,
            response_status=404,
            error_code="not_found",
            retired_candidates=None,
        )

        self.assertEqual(outcome, "authorized-no-unbound-candidate")

    def test_candidate_retirement_rejects_missing_cluster_and_auth_failures(self) -> None:
        cases = (
            (404, 200, None, 1),
            (200, 403, "recovery_acr_missing", None),
            (200, 404, "not_found", 0),
            (200, 200, None, 0),
        )
        for preflight, status, error, count in cases:
            with self.subTest(preflight=preflight, status=status, error=error, count=count):
                self.assertIsNone(classify_authorized_candidate_retirement(
                    cluster_preflight_status=preflight,
                    response_status=status,
                    error_code=error,
                    retired_candidates=count,
                ))

    def test_failure_diagnostic_contains_only_sanitized_stage_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "recovery-stepup-diagnostic.json"
            write_recovery_stepup_diagnostic(
                output_path=output,
                source_commit="test-commit",
                stages={"passwordAuthentication": "credentials-submitted"},
                failure_stage="oauth-callback",
                exception_type="TimeoutError",
                route="https://keycloak.localhost/realms/kordex/login-actions/authenticate",
                auth_request_count=1,
                oidc_contract={"requiredRecoveryAcr": True},
                provider_error_present=False,
                route_history=["https://keycloak.localhost/realms/kordex/login-actions/authenticate"],
                management_api_outcome={"clusterPreflightStatus": 200, "freshSessionStatus": 404},
            )
            serialized = output.read_text()

        diagnostic = json.loads(serialized)
        self.assertEqual(diagnostic["failureStage"], "oauth-callback")
        self.assertEqual(diagnostic["authRequestCount"], 1)
        self.assertEqual(diagnostic["managementApiOutcome"]["freshSessionStatus"], 404)
        self.assertFalse(diagnostic["credentialValuesRecorded"])
        self.assertFalse(diagnostic["tokenOrCookieRecorded"])
        for sensitive_value in ("test-password-value", "123456", "bearer abc", "session-cookie-value", "totp-seed-value"):
            self.assertNotIn(sensitive_value, serialized.casefold())
        self.assertNotIn("authorizationCode", diagnostic)
        self.assertNotIn("sessionCookie", diagnostic)
        self.assertNotIn("totpSeed", diagnostic)


if __name__ == "__main__":
    unittest.main()
