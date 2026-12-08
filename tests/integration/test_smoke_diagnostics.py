from __future__ import annotations

import tempfile
import unittest

from smoke_diagnostics import allocate_loopback_address, sanitized_tail


class SmokeDiagnosticsTests(unittest.TestCase):
    def test_smoke_listener_requests_an_os_assigned_loopback_port(self) -> None:
        class SocketStub:
            def __init__(self, *_args):
                self.bind_address = None

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def bind(self, address):
                self.bind_address = address

            def getsockname(self):
                return ('127.0.0.1', 54321)

        stub = SocketStub()
        self.assertEqual(allocate_loopback_address(lambda *_args: stub), '127.0.0.1:54321')
        self.assertEqual(stub.bind_address, ('127.0.0.1', 0))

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
