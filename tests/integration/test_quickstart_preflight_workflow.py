from __future__ import annotations

import unittest
from pathlib import Path
import ssl
from unittest.mock import Mock, patch

import yaml

from tests.integration.quickstart_restart_matrix import LoopbackHTTPSConnection


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ROOT / ".github/workflows/ci.yaml"
JOURNEY_PATH = ROOT / "tests/integration/quickstart_customer_journey.py"
RESTART_MATRIX_PATH = ROOT / "tests/integration/quickstart_restart_matrix.py"


class QuickstartPreflightWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        cls.workflow = yaml.safe_load(cls.workflow_text)
        cls.job = cls.workflow["jobs"]["quickstart-customer-journey"]
        cls.journey_text = JOURNEY_PATH.read_text(encoding="utf-8")
        cls.evidence_text = (ROOT / "tests/integration/quickstart_journey_evidence.py").read_text(encoding="utf-8")
        cls.restart_matrix_text = RESTART_MATRIX_PATH.read_text(encoding="utf-8")

    def test_normal_customer_journey_uses_locked_runtime_and_requires_preflight(self) -> None:
        self.assertNotIn("env", self.job, "empty job-level env blocks workflow validation")
        diagnostic_build = next(
            step for step in self.job["steps"]
            if step.get("name") == "Build source-bound Keycloak database-health diagnostic derivative"
        )
        self.assertEqual(
            diagnostic_build["if"],
            "github.event_name == 'workflow_dispatch' && inputs.keycloak_variant == 'db-health'",
        )
        self.assertIn("health-enabled=true --metrics-enabled=true", diagnostic_build["run"])
        self.assertIn("FROM %s", diagnostic_build["run"])
        self.assertIn("org.opencontainers.image.revision=$GITHUB_SHA", diagnostic_build["run"])
        self.assertIn("org.opencontainers.image.base.name=$locked_image", diagnostic_build["run"])
        journey = next(
            step for step in self.job["steps"]
            if step.get("run") == "python3 tests/integration/quickstart_customer_journey.py"
        )
        self.assertNotIn("if", journey)
        self.assertNotIn("continue-on-error", journey)
        self.assertNotIn("if", self.job)
        self.assertFalse(any("continue-on-error" in step for step in self.job["steps"]))
        self.assertIn("KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE", journey["env"])
        self.assertIn("KORDEX_QS_KEYCLOAK_VARIANT", journey["env"])
        event_config = self.workflow.get("on", self.workflow.get(True))
        self.assertEqual(event_config["workflow_dispatch"]["inputs"]["keycloak_variant"]["default"], "locked")
        self.assertEqual(journey["env"]["KORDEX_QS_KEYCLOAK_VARIANT"],
                         "${{ github.event_name == 'workflow_dispatch' && inputs.keycloak_variant || 'locked' }}")
        self.assertEqual(
            journey["env"]["KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE"],
            "${{ (github.event_name != 'workflow_dispatch' || inputs.management_preflight_only == false) && 'true' || 'false' }}",
        )
        quickstart_source = (ROOT / "scripts/kordex_quickstart.py").read_text(encoding="utf-8")
        self.assertIn('{"name": "KC_HEALTH_ENABLED", "value": "true"}', quickstart_source)
        self.assertIn('{"name": "KC_METRICS_ENABLED", "value": "true"}', quickstart_source)
        self.assertIn('"/health/ready", "port": "management", "scheme": "HTTPS"', quickstart_source)

    def test_manual_preflight_only_has_a_distinct_non_customer_check_name(self) -> None:
        self.assertIn("Keycloak management readiness preflight (diagnostic only)", self.job["name"])
        self.assertIn("Exact-source Quickstart customer journey", self.job["name"])
        self.assertIn("inputs.management_preflight_only == true", self.job["name"])
        artifact = next(step for step in self.job["steps"] if step.get("name") == "Retain sanitized exact-source customer journey evidence")
        self.assertEqual(artifact.get("if"), "always()")
        self.assertIn("keycloak-management-preflight.json", artifact["with"]["path"])

    def test_preflight_failure_precedes_dashboard_and_restart_steps(self) -> None:
        outcome_guard = "management_preflight_result_allows_full_journey(preflight_evidence.get(\"result\"))"
        self.assertIn(outcome_guard, self.journey_text)
        self.assertLess(self.journey_text.index('preflight_path.write_text('), self.journey_text.index(outcome_guard))
        self.assertLess(self.journey_text.index('"SHA256SUMS").write_text(', self.journey_text.index('preflight_path.write_text(')),
                        self.journey_text.index(outcome_guard))
        self.assertLess(self.journey_text.index(outcome_guard), self.journey_text.index("dashboard = browser.dashboard_login("))
        self.assertLess(self.journey_text.index(outcome_guard), self.journey_text.index("relay_restart_requested_at = datetime.now"))
        self.assertIn("failure_class = runtime_identity_failure or classify_management_preflight_failure(", self.journey_text)
        self.assertIn('"keycloak-management-preflight.json"', self.journey_text)
        self.assertIn('"gate_passed_before_full_customer_journey"', self.journey_text)

    def test_fault_comparison_is_an_explicit_experiment_and_normal_journey_uses_restart_scenario_input(self) -> None:
        event_config = self.workflow.get("on", self.workflow.get(True))
        dispatch = event_config["workflow_dispatch"]["inputs"]["restart_scenario"]
        self.assertIn("postgres-readiness-comparison", dispatch["options"])
        journey = next(
            step for step in self.job["steps"]
            if step.get("run") == "python3 tests/integration/quickstart_customer_journey.py"
        )
        scenario_expression = journey["env"]["KORDEX_QS_RESTART_SCENARIO"]
        self.assertEqual(scenario_expression, "${{ github.event_name == 'workflow_dispatch' && inputs.restart_scenario || 'combined' }}")
        self.assertEqual(dispatch["default"], "combined")
        self.assertIn("control_no_restart", self.journey_text)
        self.assertIn("postgres_restart_immediate", self.journey_text)
        self.assertIn("postgres_database_ready", self.journey_text)
        self.assertIn("wait_for_keycloak_database_readiness", self.journey_text)
        self.assertIn("Runtime image bundle changed", self.journey_text)
        self.assertIn("first_authorization_failure_preserved", self.journey_text)
        self.assertNotIn("postgres-readiness-comparison') ||", scenario_expression)

    def test_normal_restart_paths_wait_for_database_readiness_before_the_single_auth_attempt(self) -> None:
        postgres_auth = self.journey_text.index('postgres_auth, postgres_auth_elapsed = verify_auth_boundary("postgres_ready")')
        postgres_wait = self.journey_text.index('wait_for_keycloak_database_readiness(\n                boundary="postgres_restart_database_ready"', postgres_auth - 1400)
        self.assertLess(postgres_wait, postgres_auth)
        api_wait = self.journey_text.index('wait_for_keycloak_database_readiness(boundary="api_restart_authentication")')
        api_auth = self.journey_text.index('api_auth, api_auth_elapsed = verify_auth_boundary("api_ready")')
        self.assertLess(api_wait, api_auth)
        agent_wait = self.journey_text.index(
            'agent_database_readiness = wait_for_keycloak_database_readiness(\n'
            '                boundary="agent_restart_authentication"'
        )
        agent_auth = self.journey_text.index('agent_auth, agent_auth_elapsed = verify_auth_boundary(')
        self.assertLess(agent_wait, agent_auth)
        self.assertIn('wait_for_keycloak_database_readiness(\n                boundary="postgres_restart_database_ready"', self.journey_text)

    def test_agent_restart_uses_one_cli_auth_check_then_authenticated_inventory_convergence(self) -> None:
        self.assertIn('verify_auth_boundary(\n                "agent_ready", enforce=False', self.journey_text)
        self.assertIn("dashboard_cluster_snapshot_baseline(", self.journey_text)
        self.assertIn('"agent_inventory_snapshot_baseline"', self.journey_text)
        self.assertIn('"snapshotVersionAdvancedAfterBaseline"', self.journey_text)
        self.assertIn('"inventory_registration_generation_changed"', self.evidence_text)
        self.assertIn("restarted_agent_inventory_converged", self.journey_text)
        self.assertIn('"/api/kordex/dashboard/clusters?limit=500"', self.journey_text)
        self.assertIn('"inventory_convergence_timeout"', self.journey_text)

    def test_management_probe_uses_private_ipv4_and_keeps_hostname_verification(self) -> None:
        self.assertIn('LoopbackHTTPSConnection', self.journey_text)
        self.assertIn('socket.create_connection(("127.0.0.1", self.port)', self.restart_matrix_text)
        self.assertIn('self._context.wrap_socket(self.sock, server_hostname=self.host)', self.restart_matrix_text)
        self.assertIn('create_default_context(cafile=str(STATE / "pki/ca.crt"))', self.journey_text)
        self.assertIn('classify_port_forward_error(', self.journey_text)
        self.assertIn('"portForwardProcessState"', self.journey_text)
        self.assertIn('http.client.HTTPConnection("127.0.0.1", port', self.journey_text)
        self.assertNotIn('ignoreHTTPSErrors', self.journey_text)

    def test_management_tls_uses_loopback_transport_and_keycloak_hostname_sni(self) -> None:
        raw_socket = Mock()
        wrapped_socket = Mock()

        class VerifiedContext:
            check_hostname = True
            verify_mode = ssl.CERT_REQUIRED

            def wrap_socket(self, sock, *, server_hostname):
                self.requested_server_hostname = server_hostname
                self.wrapped_socket = sock
                return wrapped_socket

        context = VerifiedContext()
        connection = LoopbackHTTPSConnection("keycloak.localhost", port=45678, timeout=5, context=context)
        with patch(
            "tests.integration.quickstart_restart_matrix.socket.create_connection",
            return_value=raw_socket,
        ) as create_connection:
            connection.connect()

        create_connection.assert_called_once_with(("127.0.0.1", 45678), 5, None)
        self.assertIs(context.wrapped_socket, raw_socket)
        self.assertEqual(context.requested_server_hostname, "keycloak.localhost")
        self.assertIs(connection.sock, wrapped_socket)
        connection.close()

    def test_auth_responses_and_network_failures_are_checkpointed_as_they_happen(self) -> None:
        response_start = self.journey_text.index("def record_response(response: Any)")
        response_end = self.journey_text.index("def current_page()", response_start)
        response_handler = self.journey_text[response_start:response_end]
        failure_start = self.journey_text.index("def record_request_failure(request: Any)")
        failure_end = self.journey_text.index("def record_response(response: Any)", failure_start)
        failure_handler = self.journey_text[failure_start:failure_end]

        self.assertIn('"cli_oidc_authorization_response"', response_handler)
        self.assertIn('"cli_oidc_authorization_request_failed"', failure_handler)
        self.assertIn("oidc_http_error_category(", response_handler)
        checkpoint_call = response_handler.split('"cli_oidc_authorization_response"', 1)[1]
        self.assertIn("observation,", checkpoint_call)
        self.assertNotIn("response_body", checkpoint_call)
        self.assertNotIn("request.failure", failure_handler.split("checkpoint_journey(", 1)[1])


if __name__ == "__main__":
    unittest.main()
