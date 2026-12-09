from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from smoke_diagnostics import (
    allocate_loopback_address,
    create_private_evidence_directory,
    inventory_label_absent,
    inventory_label_matches_nodes,
    lease_holder_matches_registration,
    sanitized_tail,
    shutdown_evidence_root,
    validate_loopback_address,
)


class SmokeDiagnosticsTests(unittest.TestCase):
    def test_shutdown_evidence_directory_is_private(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            path = create_private_evidence_directory(Path(temporary_root) / 'evidence')
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)

    def test_shutdown_evidence_uses_configured_directory(self) -> None:
        self.assertEqual(
            shutdown_evidence_root('/runner/temp/kordex-evidence', '/tmp'),
            Path('/runner/temp/kordex-evidence'),
        )

    def test_shutdown_evidence_fallback_is_temporary_and_portable(self) -> None:
        self.assertEqual(
            shutdown_evidence_root(None, '/runner/temp'),
            Path('/runner/temp/kordex-smoke-evidence'),
        )

    def test_api_address_uses_loopback_and_accepts_an_available_port(self) -> None:
        self.assertEqual(validate_loopback_address('127.0.0.1:49152'), '127.0.0.1:49152')

    def test_api_address_rejects_non_loopback_and_invalid_ports(self) -> None:
        for address in ('0.0.0.0:8080', 'localhost:8080', '127.0.0.1:0', '127.0.0.1:65536'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                validate_loopback_address(address)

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

    def test_inventory_label_sync_ignores_a_stale_label_from_another_fixture(self) -> None:
        items = [
            {"name": "pdb-target", "labels": {"operations.kordex.local/maintenance": "stateless"}},
            {"name": "campaign-target", "labels": {"operations.kordex.local/qualification-scope": "run-17"}},
        ]
        self.assertTrue(inventory_label_matches_nodes(
            items, {"campaign-target"}, "operations.kordex.local/qualification-scope", "run-17"))

    def test_inventory_label_sync_requires_the_exact_expected_node_set(self) -> None:
        items = [
            {"name": "worker-a", "labels": {"operations.kordex.local/scope": "run-17"}},
            {"name": "worker-b", "labels": {"operations.kordex.local/scope": "run-17"}},
        ]
        self.assertFalse(inventory_label_matches_nodes(
            items, {"worker-a"}, "operations.kordex.local/scope", "run-17"))

    def test_inventory_label_change_and_removal_are_observable(self) -> None:
        key = "operations.kordex.local/scope"
        items = [{"name": "worker", "labels": {key: "observe"}}]
        self.assertFalse(inventory_label_matches_nodes(items, {"worker"}, key, "campaign"))
        items[0]["labels"][key] = "campaign"
        self.assertTrue(inventory_label_matches_nodes(items, {"worker"}, key, "campaign"))
        del items[0]["labels"][key]
        self.assertTrue(inventory_label_absent(items, key))

    def test_recovered_lease_holder_uses_active_registration_identity(self) -> None:
        permanent_cluster_id = "a9fa8677-6480-4581-8cde-949b6577eb5c"
        replacement_registration_id = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
        lease = {"spec": {"holderIdentity": replacement_registration_id}}
        self.assertTrue(lease_holder_matches_registration(lease, replacement_registration_id))
        self.assertFalse(lease_holder_matches_registration(lease, permanent_cluster_id))


if __name__ == "__main__":
    unittest.main()
