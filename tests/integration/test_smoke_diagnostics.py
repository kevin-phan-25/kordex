from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from smoke_diagnostics import (
    allocate_loopback_address,
    agent_inventory_sync_logged,
    create_private_evidence_directory,
    inventory_label_absent,
    inventory_label_matches_nodes,
    lease_holder_matches_registration,
    maintenance_audit_is_complete,
    redact_diagnostic_text,
    sanitized_tail,
    shutdown_evidence_root,
    shutdown_evidence_summary,
    validate_loopback_address,
)


class SmokeDiagnosticsTests(unittest.TestCase):
    def test_maintenance_audit_requires_unique_hash_chained_operation_events(self) -> None:
        operation_id = 'operation-1'
        expected = {'maintenance.requested', 'maintenance.Blocked', 'maintenance.Succeeded'}
        entries = [
            {'resourceId': operation_id, 'action': action,
             'previousHash': 'a' * 64, 'eventHash': chr(ord('b') + index) * 64}
            for index, action in enumerate(sorted(expected))
        ]
        self.assertTrue(maintenance_audit_is_complete(entries, operation_id, expected))
        self.assertFalse(maintenance_audit_is_complete(entries[:-1], operation_id, expected))
        self.assertFalse(maintenance_audit_is_complete(
            entries + [entries[0]], operation_id, expected))
        self.assertFalse(maintenance_audit_is_complete(
            [{**entry, 'eventHash': ''} if entry['action'] == 'maintenance.Succeeded' else entry
             for entry in entries], operation_id, expected))
        self.assertFalse(maintenance_audit_is_complete(
            [{**entry, 'resourceId': 'other-operation'} for entry in entries],
            operation_id, expected))

    def test_restored_agent_wait_requires_a_sync_from_its_own_log(self) -> None:
        self.assertFalse(agent_inventory_sync_logged(""))
        self.assertFalse(agent_inventory_sync_logged(
            '{"level":"warn","msg":"agent cycle failed"}\n'))
        self.assertTrue(agent_inventory_sync_logged(
            '{"level":"info","msg":"inventory synchronized"}\n'))

    def test_shutdown_evidence_directory_is_private(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            path = create_private_evidence_directory(Path(temporary_root) / 'evidence')
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)

    def test_shutdown_diagnostics_redact_credentials_and_private_keys(self) -> None:
        sensitive = (
            "Authorization: Bearer bearer-value\n"
            "access_token=token-value\npassword=secret-value\n"
            "token=generic-token\nenrollment_token=enrollment-value\n"
            '{"token":"json-token","enrollment_token":"json-enrollment",'
            '"password":"secret with spaces","Authorization":"Bearer json-bearer"}\n'
            'password="quoted secret with spaces"\n'
            "-----BEGIN PRIVATE KEY-----\nprivate-key-value\n-----END PRIVATE KEY-----"
        )
        safe = redact_diagnostic_text(sensitive)

        for value in (
            "bearer-value", "token-value", "secret-value", "generic-token",
            "enrollment-value", "json-token", "json-enrollment", "secret with spaces",
            "json-bearer", "quoted secret with spaces", "private-key-value",
        ):
            self.assertNotIn(value, safe)
        self.assertIn("[REDACTED]", safe)
        json_line = next(line for line in safe.splitlines() if line.startswith('{'))
        self.assertEqual(json.loads(json_line), {
            "token": "[REDACTED]",
            "enrollment_token": "[REDACTED]",
            "password": "[REDACTED]",
            "Authorization": "[REDACTED]",
        })
        self.assertIn('password="[REDACTED]"', safe)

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

    def test_shutdown_failure_summary_is_bounded_and_uses_recovery_context(self) -> None:
        report = {
            "process": {
                "name": "agent-restored",
                "pid": 42,
                "signalSent": "SIGTERM",
                "exitedBeforeSignal": False,
                "timedOut": False,
                "exitCode": -15,
                "stateBeforeStop": {"state": "S", "ppid": 7, "pgrp": 42},
                "descendantsBeforeStop": [{"pid": 43}],
                "descendantsRemaining": [],
                "processGroupMembersBeforeStop": [{"pid": 42}],
                "processGroupMembersAfterStop": [],
            },
            "context": {"phase": "restored-old-registration-stop-after-cancel"},
            "lease": {
                "holderIdentity": "registration-1",
                "resourceVersion": "17",
                "annotations": {"operations.kordex.local/fencing-generation": "2"},
            },
            "recentAgentOutput": "cycle one\ncycle two\ncycle three",
        }
        summary = shutdown_evidence_summary(report)

        self.assertEqual(summary["process"]["exitCode"], -15)
        self.assertEqual(summary["process"]["descendantCountBeforeStop"], 1)
        self.assertEqual(summary["phase"], "restored-old-registration-stop-after-cancel")
        self.assertEqual(summary["lease"]["fencingGeneration"], "2")
        self.assertEqual(summary["recentAgentOutputTail"], "cycle one\ncycle two\ncycle three")

        report["recentAgentOutput"] = "\n".join(f"log-line-{index}" for index in range(20)) + "\n" + "x" * 5000
        summary = shutdown_evidence_summary(report)
        self.assertTrue(summary["recentAgentOutputTail"].startswith("[earlier agent output omitted]"))
        self.assertLessEqual(len(summary["recentAgentOutputTail"]), 4031)

        report["recentAgentOutput"] = "access_token=must-not-appear"
        summary = shutdown_evidence_summary(report)
        self.assertNotIn("must-not-appear", summary["recentAgentOutputTail"])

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
