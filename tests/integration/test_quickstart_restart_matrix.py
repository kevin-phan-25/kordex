from __future__ import annotations

import json
import unittest

from tests.integration.quickstart_restart_matrix import (
    RestartExperimentError,
    keycloak_variant,
    restart_components,
    restart_scenario,
    summarize_agroal_metrics,
    summarize_keycloak_health,
)


class QuickstartRestartMatrixTests(unittest.TestCase):
    def test_scenarios_isolate_each_restart_and_preserve_combined_order(self) -> None:
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "baseline"})), ())
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "postgres-only"})),
                         ("postgres",))
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "api-only"})),
                         ("api",))
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "agent-only"})),
                         ("agent",))
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "combined"})),
                         ("postgres", "api", "agent"))

    def test_default_scenario_keeps_existing_customer_journey_behavior(self) -> None:
        self.assertEqual(restart_scenario({}), "combined")

    def test_unknown_scenario_fails_closed(self) -> None:
        with self.assertRaises(RestartExperimentError):
            restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "postgres-then-maybe-api"})
        with self.assertRaises(RestartExperimentError):
            restart_components("postgres-and-agent")

    def test_keycloak_variant_is_explicit_and_fail_closed(self) -> None:
        self.assertEqual(keycloak_variant({}), "locked")
        self.assertEqual(keycloak_variant({"KORDEX_QS_KEYCLOAK_VARIANT": "db-health"}), "db-health")
        with self.assertRaises(RestartExperimentError):
            keycloak_variant({"KORDEX_QS_KEYCLOAK_VARIANT": "silent-retry"})

    def test_health_summary_retains_only_overall_and_unique_database_check_status(self) -> None:
        body = {
            "status": "UP",
            "checks": [
                {"name": "Keycloak database connections health check", "status": "UP",
                 "details": {"username": "sensitive-user", "password": "synthetic-password"}},
                {"name": "some unrelated check", "status": "UP", "details": {"secret": "private"}},
            ],
            "sensitive": "synthetic-token",
        }
        result = summarize_keycloak_health(200, json.dumps(body))
        self.assertEqual(result, {
            "healthHttpStatus": 200,
            "healthStatus": "UP",
            "databaseCheckPresent": True,
            "databaseCheckStatus": "UP",
        })
        serialized = json.dumps(result)
        for secret in ("sensitive-user", "synthetic-password", "synthetic-token", "private"):
            self.assertNotIn(secret, serialized)

    def test_health_summary_preserves_down_state_and_rejects_ambiguous_database_checks(self) -> None:
        down = summarize_keycloak_health(503, json.dumps({
            "status": "DOWN", "checks": [{"name": "Database", "status": "DOWN"}],
        }))
        self.assertEqual(down["healthStatus"], "DOWN")
        self.assertEqual(down["databaseCheckStatus"], "DOWN")
        missing = summarize_keycloak_health(200, json.dumps({"status": "UP", "checks": []}))
        self.assertFalse(missing["databaseCheckPresent"])
        self.assertEqual(missing["databaseCheckStatus"], "unknown")
        duplicate = summarize_keycloak_health(200, json.dumps({
            "status": "UP", "checks": [
                {"name": "database primary", "status": "UP"},
                {"name": "database replica", "status": "UP"},
            ],
        }))
        self.assertFalse(duplicate["databaseCheckPresent"])
        self.assertEqual(duplicate["databaseCheckStatus"], "unknown")

    def test_health_summary_rejects_unexpected_status_malformed_json_and_oversized_body(self) -> None:
        for code, body in ((400, "{}"), (200, "not-json"), (200, "x" * (64 * 1024 + 1))):
            with self.subTest(code=code, body_size=len(body)), self.assertRaises(RestartExperimentError):
                summarize_keycloak_health(code, body)

    def test_agroal_metrics_are_aggregated_without_retaining_labels_or_unrelated_text(self) -> None:
        body = "\n".join((
            'agroal_available_count{pool="KeycloakPool",user="synthetic-user"} 4',
            'agroal_available_count{pool="OtherPool"} 3',
            'agroal_active_count{pool="KeycloakPool"} 2',
            'agroal_awaiting_count{pool="KeycloakPool"} 0',
            '# synthetic-token must not be retained',
            'some_other_metric{password="synthetic-password"} 1',
        ))
        result = summarize_agroal_metrics(body)
        self.assertEqual(result, {"availableCount": 7.0, "activeCount": 2.0, "awaitingCount": 0.0})
        serialized = json.dumps(result)
        for secret in ("synthetic-user", "synthetic-token", "synthetic-password", "KeycloakPool"):
            self.assertNotIn(secret, serialized)

    def test_agroal_metrics_reject_invalid_values_and_oversized_body(self) -> None:
        for body in (
            'agroal_active_count NaN',
            'agroal_active_count 1e999',
            'agroal_active_count -1',
            "x" * (1024 * 1024 + 1),
        ):
            with self.subTest(body_size=len(body)), self.assertRaises(RestartExperimentError):
                summarize_agroal_metrics(body)

if __name__ == "__main__":
    unittest.main()
