from __future__ import annotations

import tempfile
import unittest

from smoke_diagnostics import sanitized_tail


class SmokeDiagnosticsTests(unittest.TestCase):
    def test_redacts_configured_secrets_and_common_credential_forms(self) -> None:
        token = "smoke-admin-token-value"
        database_url = "postgres://smoke_user:db-password-value@localhost/kordex"
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as log:
            log.write(
                f"token={token}\nDATABASE_URL={database_url}\n"
                "Authorization: Bearer leaked-bearer-value\npassword=inline-password\n"
            )
            output = sanitized_tail(log, [token, database_url])

        for secret in (token, database_url, "db-password-value", "leaked-bearer-value", "inline-password"):
            self.assertNotIn(secret, output)
        self.assertIn("<redacted>", output)

    def test_output_tail_is_bounded_and_marks_omitted_prefix(self) -> None:
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as log:
            log.write("x" * 200 + "last diagnostic")
            output = sanitized_tail(log, [], max_characters=24)

        self.assertTrue(output.startswith("[earlier child output omitted]"))
        self.assertTrue(output.endswith("last diagnostic"))

    def test_empty_log_has_explicit_diagnostic(self) -> None:
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as log:
            self.assertEqual(sanitized_tail(log, []), "<no child output captured>")


if __name__ == "__main__":
    unittest.main()
