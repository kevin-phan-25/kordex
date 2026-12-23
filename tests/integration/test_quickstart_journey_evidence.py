from __future__ import annotations

import unittest

from tests.integration.quickstart_journey_evidence import sanitize_status_evidence


class QuickstartStatusEvidenceTests(unittest.TestCase):
    def test_status_diagnostic_records_restart_state_without_cluster_ids_or_secrets(self) -> None:
        expected_ids = {"cluster-a", "cluster-b"}
        sanitized = sanitize_status_evidence({
            "clusters": [
                {"id": "cluster-a", "name": "customer-sensitive-name", "state": "connected",
                 "connected": True, "apiConnected": True, "registrationLifecycleState": "Active",
                 "agentIdentityStatus": "Valid", "observedAt": "2026-12-23T04:20:00Z",
                 "lastHeartbeatAt": "2026-12-23T04:19:59+00:00", "privateKey": "never-write"},
                {"id": "cluster-b", "name": "another-sensitive-name", "state": "stale_or_disconnected",
                 "connected": False, "apiConnected": False, "registrationLifecycleState": "Active",
                 "agentIdentityStatus": "Valid", "observedAt": "not-a-time", "bearerToken": "never-write"},
            ]
        }, expected_cluster_ids=expected_ids, elapsed_seconds=1.25, process_exit_code=0)

        self.assertEqual(sanitized["processExitCode"], 0)
        self.assertTrue(sanitized["statusPayloadValid"])
        self.assertEqual(sanitized["clusterCount"], 2)
        self.assertTrue(sanitized["clusterIdsMatchExpected"])
        self.assertTrue(sanitized["clusterIdsUnique"])
        self.assertFalse(sanitized["allConnected"])
        self.assertEqual(sanitized["clusters"][0]["observedAt"], "2026-12-23T04:20:00+00:00")
        self.assertIsNone(sanitized["clusters"][1]["observedAt"])
        encoded = repr(sanitized)
        for private_value in (*expected_ids, "customer-sensitive-name", "another-sensitive-name",
                              "never-write", "privateKey", "bearerToken"):
            self.assertNotIn(private_value, encoded)

    def test_status_diagnostic_reports_missing_changed_duplicate_and_malformed_rows(self) -> None:
        expected_ids = {"expected-a", "expected-b"}
        cases = [
            ({"clusters": []}, {"clusterCount": 0, "clusterIdsMatchExpected": False, "allConnected": False}),
            ({"clusters": [{"id": "wrong", "connected": True}]},
             {"clusterCount": 1, "clusterIdsMatchExpected": False, "allConnected": False}),
            ({"clusters": [{"id": "expected-a", "connected": True},
                            {"id": "expected-a", "connected": True}]},
             {"clusterIdsUnique": False, "clusterIdsMatchExpected": False}),
            ({"clusters": [{"id": "expected-a", "connected": True}, None]},
             {"malformedRowCount": 1, "clusterIdsMatchExpected": False, "allConnected": False}),
            ({"clusters": "invalid"}, {"statusPayloadValid": False, "clusterCount": 0}),
        ]
        for payload, expected in cases:
            with self.subTest(payload=payload):
                result = sanitize_status_evidence(payload, expected_cluster_ids=expected_ids,
                                                  elapsed_seconds=0.1, process_exit_code=0)
                for key, value in expected.items():
                    self.assertEqual(result[key], value)

    def test_process_failure_is_preserved_without_serializing_process_output(self) -> None:
        result = sanitize_status_evidence({"clusters": []}, expected_cluster_ids={"expected"},
                                          elapsed_seconds=2.5, process_exit_code=7)
        self.assertEqual(result["processExitCode"], 7)
        self.assertFalse(result["clusterIdsMatchExpected"])
        self.assertNotIn("stdout", result)
        self.assertNotIn("stderr", result)

    def test_timeout_is_not_misreported_as_a_process_exit_code(self) -> None:
        result = sanitize_status_evidence({}, expected_cluster_ids={"expected"},
                                          elapsed_seconds=180.0, process_exit_code=None, timed_out=True)
        self.assertIsNone(result["processExitCode"])
        self.assertTrue(result["timedOut"])
        self.assertFalse(result["statusPayloadValid"])


if __name__ == "__main__":
    unittest.main()
