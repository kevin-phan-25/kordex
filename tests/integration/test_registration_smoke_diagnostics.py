import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from registration_smoke_diagnostics import (
    summarize_agent_readiness,
    summarize_child_process,
    summarize_cluster_registration,
)


class RegistrationSmokeDiagnosticsTests(unittest.TestCase):
    def test_smoke_harness_early_child_exit_preserves_only_sanitized_diagnostics(self):
        smoke = Path(__file__).with_name("registration_smoke.py")
        with tempfile.TemporaryDirectory(prefix="kordex-smoke-negative-") as directory:
            binary = Path(directory) / "kordex-failing-control"
            binary.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "if len(sys.argv) > 1 and sys.argv[1] == '-migrate':\n"
                "    raise SystemExit(0)\n"
                "print('database connection refused synthetic-secret', file=sys.stderr, flush=True)\n"
                "raise SystemExit(23)\n",
                encoding="utf-8",
            )
            binary.chmod(0o700)
            env = dict(os.environ)
            env.update({
                "KORDEX_BINARY": str(binary),
                "KORDEX_AGENT_BINARY": str(binary),
                "KORDEX_TEST_DATABASE_URL": "postgres://fixture.invalid/kordex",
            })
            result = subprocess.run(
                [sys.executable, str(smoke)], cwd=smoke.parent, env=env,
                capture_output=True, text=True, timeout=8,
            )

        combined = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("database_dependency", combined)
        self.assertIn("23", combined)
        self.assertNotIn("synthetic-secret", combined)
        self.assertNotIn("fixture.invalid", combined)

    def test_agent_summary_is_allowlisted_and_bounds_status_values(self):
        summarized = summarize_agent_readiness({
            "ready": True,
            "leader": True,
            "consecutiveFailures": 4,
            "lastFailureCode": "CycleFailed",
            "identityStatus": "renewal_failed",
            "privateKey": "synthetic-private-value",
            "enrollmentToken": "synthetic-token-value",
        })
        self.assertEqual(summarized, {
            "available": True,
            "ready": True,
            "leader": True,
            "consecutiveFailures": 4,
            "lastFailureCode": "CycleFailed",
            "identityStatus": "renewal_failed",
        })
        self.assertNotIn("synthetic-private-value", repr(summarized))
        self.assertNotIn("synthetic-token-value", repr(summarized))

    def test_unknown_agent_status_values_are_not_reflected(self):
        summarized = summarize_agent_readiness({
            "ready": False,
            "leader": False,
            "consecutiveFailures": -1,
            "lastFailureCode": ["untrusted payload"],
            "identityStatus": ["private key material"],
        })
        self.assertEqual(summarized["consecutiveFailures"], None)
        self.assertEqual(summarized["lastFailureCode"], "Unknown")
        self.assertEqual(summarized["identityStatus"], "unknown")

    def test_safe_failure_stage_is_reported_but_raw_error_is_not(self):
        summarized = summarize_agent_readiness({
            "ready": False,
            "leader": True,
            "consecutiveFailures": 2,
            "lastFailureCode": "inventory_report_upload",
            "identityStatus": "valid",
            "error": "synthetic-private-token",
        })
        self.assertEqual(summarized["lastFailureCode"], "inventory_report_upload")
        self.assertNotIn("synthetic-private-token", repr(summarized))

    def test_safe_report_rejection_class_is_reported_without_response_text(self):
        summarized = summarize_agent_readiness({
            "ready": False,
            "leader": True,
            "consecutiveFailures": 2,
            "lastFailureCode": "inventory_report_invalid",
            "identityStatus": "valid",
            "error": "synthetic-private-token",
        })
        self.assertEqual(summarized["lastFailureCode"], "inventory_report_invalid")
        self.assertNotIn("synthetic-private-token", repr(summarized))

    def test_safe_workload_rejection_category_is_reported(self):
        summarized = summarize_agent_readiness({
            "ready": False,
            "leader": True,
            "consecutiveFailures": 2,
            "lastFailureCode": "inventory_report_invalid_workload_inventory_pods",
            "identityStatus": "valid",
        })
        self.assertEqual(summarized["lastFailureCode"], "inventory_report_invalid_workload_inventory_pods")

    def test_fixed_report_schema_category_is_reported(self):
        summarized = summarize_agent_readiness({
            "ready": False,
            "leader": True,
            "consecutiveFailures": 2,
            "lastFailureCode": "inventory_report_invalid_node_labels",
            "identityStatus": "valid",
        })
        self.assertEqual(summarized["lastFailureCode"], "inventory_report_invalid_node_labels")

    def test_cluster_summary_exposes_only_connectivity_and_snapshot_version(self):
        summarized = summarize_cluster_registration({
            "connected": True,
            "snapshotVersion": 7,
            "agentPublicKey": "synthetic-public-key",
            "credential": "synthetic-token-value",
        })
        self.assertEqual(summarized, {"available": True, "connected": True, "snapshotVersion": 7})
        self.assertNotIn("synthetic-token-value", repr(summarized))

    def test_child_startup_diagnostics_classify_bounded_failure_without_logs(self):
        cases = (
            ("database connection refused synthetic-secret", "database_dependency"),
            ("listen tcp: address already in use", "bind_conflict"),
            ("invalid configuration at synthetic-private-path", "configuration_error"),
            ("out of memory", "resource_error_reported"),
            ("unclassified synthetic-token-value", "unclassified"),
        )
        for message, expected in cases:
            with self.subTest(expected=expected):
                result = summarize_child_process("control-plane", 1, 2.5, message)
                self.assertEqual(result["failureCategory"], expected)
                self.assertEqual(result["exitStatus"], 1)
                self.assertNotIn("synthetic-secret", repr(result))
                self.assertNotIn("synthetic-private-path", repr(result))
                self.assertNotIn("synthetic-token-value", repr(result))

    def test_child_signal_and_unknown_role_are_bounded(self):
        result = summarize_child_process("unexpected-role", -9, 1.2, b"")
        self.assertEqual(result["role"], "unknown")
        self.assertIsNone(result["exitStatus"])
        self.assertEqual(result["signal"], 9)
        self.assertEqual(result["failureCategory"], "process_signal")


if __name__ == "__main__":
    unittest.main()
