from __future__ import annotations

import unittest

from tests.integration.keycloak_totp import keycloak_totp


class KeycloakTOTPTests(unittest.TestCase):
    def test_keycloak_raw_ascii_seed_matches_rfc6238_sha1_vector(self) -> None:
        # RFC 6238's SHA-1 test secret and time 59 use a 30-second period and
        # yield 287082 when truncated to the six digits configured by Quickstart.
        self.assertEqual(keycloak_totp("12345678901234567890", timestamp=59), "287082")

    def test_rejects_non_keycloak_seed_shape_without_echoing_seed(self) -> None:
        for invalid in ("", "1234567890123456789", "123456789012345678901", "ABCD EFGHIJKLMNOPQRST", "é" * 20):
            with self.subTest(length=len(invalid)):
                with self.assertRaisesRegex(ValueError, "invalid disposable Keycloak OTP seed"):
                    keycloak_totp(invalid, timestamp=59)


if __name__ == "__main__":
    unittest.main()
