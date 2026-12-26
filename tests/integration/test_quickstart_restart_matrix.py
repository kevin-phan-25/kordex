from __future__ import annotations

import json
import socket
import ssl
import unittest
from urllib.error import URLError

from tests.integration.quickstart_restart_matrix import (
    RestartExperimentError,
    keycloak_variant,
    restart_components,
    restart_scenario,
    summarize_agroal_metrics,
    summarize_keycloak_health,
    keycloak_database_readiness_is_up,
    is_verified_diagnostic_keycloak_runtime,
    runtime_image_bundle_signature,
    runtime_image_bundle_matches,
    classify_management_request_failure,
    classify_management_http_failure,
    classify_cleartext_management_response,
    classify_management_preflight_failure,
    diagnostic_keycloak_cli_source,
    classify_management_probe_exception,
    classify_port_forward_error,
    management_preflight_only,
    management_preflight_gate,
    management_preflight_result_allows_full_journey,
    is_stale_terminal_runtime_pod,
    management_probe_failure_snapshot,
)


class QuickstartRestartMatrixTests(unittest.TestCase):
    def test_scenarios_isolate_each_restart_and_preserve_combined_order(self) -> None:
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "baseline"})), ())
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "postgres-only"})),
                         ("postgres",))
        self.assertEqual(restart_components(restart_scenario({
            "KORDEX_QS_RESTART_SCENARIO": "postgres-readiness-comparison",
        })), ("postgres",))
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "api-only"})),
                         ("api",))
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "agent-only"})),
                         ("agent",))
        self.assertEqual(restart_components(restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "combined"})),
                         ("postgres", "api", "agent"))

    def test_default_scenario_keeps_existing_customer_journey_behavior(self) -> None:
        self.assertEqual(restart_scenario({}), "combined")

    def test_runtime_image_collection_ignores_replaced_terminal_workload_pods(self) -> None:
        self.assertTrue(is_stale_terminal_runtime_pod("ReplicaSet", "Succeeded"))
        self.assertTrue(is_stale_terminal_runtime_pod("StatefulSet", "Failed"))
        self.assertTrue(is_stale_terminal_runtime_pod(None, "Succeeded"))
        self.assertFalse(is_stale_terminal_runtime_pod("ReplicaSet", "Running"))
        self.assertFalse(is_stale_terminal_runtime_pod("Job", "Succeeded"))
        self.assertFalse(is_stale_terminal_runtime_pod("Job", "Failed"))

    def test_unknown_scenario_fails_closed(self) -> None:
        with self.assertRaises(RestartExperimentError):
            restart_scenario({"KORDEX_QS_RESTART_SCENARIO": "postgres-then-maybe-api"})
        with self.assertRaises(RestartExperimentError):
            restart_components("postgres-and-agent")

    def test_database_readiness_requires_verified_health_and_pool_metrics(self) -> None:
        ready = {
            "querySucceeded": True, "tlsVerified": True,
            "healthHttpStatus": 200, "metricsHttpStatus": 200,
            "healthStatus": "UP", "databaseCheckPresent": True,
            "databaseCheckStatus": "UP", "agroalMetricsPresent": True,
            "agroalPoolMetrics": {"activeCount": 0, "availableCount": 4, "awaitingCount": 0},
        }
        self.assertTrue(keycloak_database_readiness_is_up(ready))
        self.assertFalse(keycloak_database_readiness_is_up({**ready, "databaseCheckStatus": "DOWN"}))
        self.assertFalse(keycloak_database_readiness_is_up({**ready, "tlsVerified": False}))
        self.assertFalse(keycloak_database_readiness_is_up({**ready, "agroalMetricsPresent": False}))
        self.assertFalse(keycloak_database_readiness_is_up({**ready, "agroalPoolMetrics": {}}))
        self.assertFalse(keycloak_database_readiness_is_up({
            **ready, "agroalPoolMetrics": {**ready["agroalPoolMetrics"], "activeCount": True},
        }))
        decimal_metrics = {**ready, "agroalPoolMetrics": {
            "activeCount": 0.0, "availableCount": 2.0, "awaitingCount": 0.0,
        }}
        self.assertTrue(keycloak_database_readiness_is_up(decimal_metrics))
        self.assertFalse(keycloak_database_readiness_is_up({
            **decimal_metrics, "agroalPoolMetrics": {**decimal_metrics["agroalPoolMetrics"],
                                                      "activeCount": float("nan")},
        }))

    def test_agroal_summarizer_output_is_accepted_by_database_readiness_predicate(self) -> None:
        metrics = summarize_agroal_metrics("\n".join((
            'agroal_active_count{pool="KeycloakPool"} 0.0',
            'agroal_available_count{pool="KeycloakPool"} 2.0',
            'agroal_awaiting_count{pool="KeycloakPool"} 0.0',
        )))
        snapshot = {
            "querySucceeded": True, "tlsVerified": True,
            "healthHttpStatus": 200, "metricsHttpStatus": 200,
            "healthStatus": "UP", "databaseCheckPresent": True,
            "databaseCheckStatus": "UP", "agroalMetricsPresent": True,
            "agroalPoolMetrics": metrics,
        }
        self.assertEqual(metrics, {"activeCount": 0.0, "availableCount": 2.0, "awaitingCount": 0.0})
        self.assertTrue(keycloak_database_readiness_is_up(snapshot))

        for value in ("NaN", "Infinity", "+Inf", "1e999", "-1"):
            with self.subTest(value=value), self.assertRaises(RestartExperimentError):
                summarize_agroal_metrics(f"agroal_active_count {value}")
        with self.assertRaises(RestartExperimentError):
            summarize_agroal_metrics('agroal_active_count{pool="KeycloakPool"}')
        self.assertFalse(keycloak_database_readiness_is_up({
            **snapshot, "agroalPoolMetrics": {**metrics, "activeCount": True},
        }))
        for required in (
            "querySucceeded", "tlsVerified", "healthHttpStatus", "metricsHttpStatus",
            "healthStatus", "databaseCheckPresent", "databaseCheckStatus", "agroalMetricsPresent",
        ):
            with self.subTest(missing=required):
                incomplete = dict(snapshot)
                incomplete.pop(required)
                self.assertFalse(keycloak_database_readiness_is_up(incomplete))

    def test_diagnostic_keycloak_runtime_requires_exact_reference_and_config(self) -> None:
        image = "localhost:5000/kordex-keycloak-diagnostic:ci"
        config = "sha256:" + "a" * 64
        source = "a" * 40
        record = {"container": "keycloak", "declaredImage": image, "imageConfigDigest": config,
                  "sourceRevision": source}
        self.assertTrue(is_verified_diagnostic_keycloak_runtime(
            record, expected_image=image, expected_config_digest=config, expected_source_revision=source,
        ))
        self.assertFalse(is_verified_diagnostic_keycloak_runtime(
            record, expected_image="localhost:5000/other:ci", expected_config_digest=config,
            expected_source_revision=source,
        ))
        self.assertFalse(is_verified_diagnostic_keycloak_runtime(
            {**record, "imageConfigDigest": "sha256:" + "b" * 64},
            expected_image=image, expected_config_digest=config, expected_source_revision=source,
        ))
        self.assertFalse(is_verified_diagnostic_keycloak_runtime(
            {**record, "container": "api"}, expected_image=image, expected_config_digest=config,
            expected_source_revision=source,
        ))
        self.assertFalse(is_verified_diagnostic_keycloak_runtime(
            {**record, "sourceRevision": "b" * 40}, expected_image=image,
            expected_config_digest=config, expected_source_revision=source,
        ))
        self.assertFalse(is_verified_diagnostic_keycloak_runtime(
            {**record, "sourceRevision": "b" * 40}, expected_image=image,
            expected_config_digest=config, expected_source_revision=source,
        ))

    def test_runtime_bundle_comparison_binds_immutable_image_provenance(self) -> None:
        record = {
            "clusterUid": "cluster-uid", "container": "api", "declaredImage": "registry/api:ci",
            "imageRef": "registry/api@sha256:" + "a" * 64,
            "kubernetesImageID": "containerd://sha256:" + "b" * 64,
            "imageConfigDigest": "sha256:" + "b" * 64,
            "sourceRevision": "c" * 40, "imageOS": "linux", "nodeArchitecture": "amd64",
            "repoDigests": ["registry/api@sha256:" + "a" * 64],
            "podUID": "replaceable-pod-uid", "containerID": "replaceable-container-id",
        }
        before = {"kind-hub": [record]}
        expected = runtime_image_bundle_signature(before)
        replacement = {"kind-hub": [{**record, "podUID": "new-pod", "containerID": "new-container"}]}
        self.assertTrue(runtime_image_bundle_matches(expected, replacement))
        changed = {"kind-hub": [{**record, "imageConfigDigest": "sha256:" + "d" * 64}]}
        self.assertFalse(runtime_image_bundle_matches(expected, changed))
        self.assertFalse(runtime_image_bundle_matches(expected, {"kind-hub": [{"container": "api"}]}))

    def test_keycloak_variant_is_explicit_and_fail_closed(self) -> None:
        self.assertEqual(keycloak_variant({}), "locked")
        self.assertEqual(keycloak_variant({"KORDEX_QS_KEYCLOAK_VARIANT": "db-health"}), "db-health")
        with self.assertRaises(RestartExperimentError):
            keycloak_variant({"KORDEX_QS_KEYCLOAK_VARIANT": "silent-retry"})

    def test_management_preflight_selection_is_explicit_and_fail_closed(self) -> None:
        self.assertFalse(management_preflight_only({}))
        self.assertTrue(management_preflight_only({"KORDEX_QS_MANAGEMENT_PREFLIGHT_ONLY": "true"}))
        with self.assertRaises(RestartExperimentError):
            management_preflight_only({"KORDEX_QS_MANAGEMENT_PREFLIGHT_ONLY": "yes"})

    def test_full_diagnostic_journey_requires_explicit_preflight_gate(self) -> None:
        self.assertFalse(management_preflight_gate({}))
        self.assertTrue(management_preflight_gate({"KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE": "true"}))
        with self.assertRaises(RestartExperimentError):
            management_preflight_gate({"KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE": "yes"})
        diagnostic_push = {
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/integration/quickstart-restart-matrix",
            "KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE": "true",
        }
        self.assertTrue(management_preflight_gate(diagnostic_push))
        self.assertTrue(management_preflight_gate({**diagnostic_push, "KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE": "false"}))
        diagnostic_pr = {
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_HEAD_REF": "integration/quickstart-restart-matrix",
            "KORDEX_QS_MANAGEMENT_PREFLIGHT_GATE": "true",
        }
        self.assertTrue(management_preflight_gate(diagnostic_pr))
        self.assertFalse(management_preflight_gate({
            "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/another-branch",
        }))
        for outcome in ("FAIL", "FAILED", "CANCELLED", "SKIPPED", "UNKNOWN", None):
            with self.subTest(outcome=outcome):
                self.assertFalse(management_preflight_result_allows_full_journey(outcome))
        self.assertTrue(management_preflight_result_allows_full_journey("PASS"))

    def test_management_preflight_failure_categories_are_specific_and_bounded(self) -> None:
        ready = {
            "querySucceeded": True, "tlsVerified": True, "healthStatus": "UP",
            "databaseCheckPresent": True, "databaseCheckStatus": "UP", "agroalMetricsPresent": True,
        }
        controls = {
            "cleartextProtocol": {"rejected": True},
            "unavailableEndpoint": {"rejected": True},
        }
        self.assertIsNone(classify_management_preflight_failure(
            runtime_image_verified=True, snapshot=ready, controls=controls,
        ))
        self.assertEqual(classify_management_preflight_failure(
            runtime_image_verified=False, snapshot=ready, controls=controls,
        ), "runtime_image_identity_unavailable_or_mismatched")
        self.assertEqual(classify_management_preflight_failure(
            runtime_image_verified=True, snapshot={"querySucceeded": False, "failureClass": "tcp_connection_refused"},
            controls={},
        ), "tcp_connection_refused")
        self.assertEqual(classify_management_preflight_failure(
            runtime_image_verified=True,
            snapshot={"querySucceeded": False, "failureClass": "tcp_connection_refused",
                     "portForwardProcessState": "exited",
                     "portForwardErrorClass": "port_forward_remote_target_refused"},
            controls={},
        ), "port_forward_remote_target_refused")
        self.assertEqual(classify_management_preflight_failure(
            runtime_image_verified=True,
            snapshot={"querySucceeded": False, "failureClass": "port_forward_exited",
                     "portForwardProcessState": "exited",
                     "portForwardErrorClass": "port_forward_local_bind_failed"},
            controls={},
        ), "port_forward_local_bind_failed")
        self.assertEqual(classify_management_preflight_failure(
            runtime_image_verified=True,
            snapshot={"querySucceeded": False, "failureClass": "tls_protocol_or_handshake_failed",
                     "portForwardProcessState": "exited",
                     "portForwardErrorClass": "port_forward_remote_target_refused"},
            controls={},
        ), "port_forward_remote_target_refused")
        for field, value, expected in (
            ("tlsVerified", False, "management_tls_not_verified"),
            ("healthStatus", "DOWN", "keycloak_readiness_not_up"),
            ("databaseCheckPresent", False, "database_health_check_missing"),
            ("databaseCheckStatus", "DOWN", "database_health_check_not_up"),
            ("agroalMetricsPresent", False, "database_pool_metrics_missing"),
        ):
            with self.subTest(field=field):
                self.assertEqual(classify_management_preflight_failure(
                    runtime_image_verified=True, snapshot={**ready, field: value}, controls=controls,
                ), expected)
        self.assertEqual(classify_management_preflight_failure(
            runtime_image_verified=True, snapshot=ready,
            controls={**controls, "cleartextProtocol": {"rejected": False}},
        ), "cleartext_protocol_not_rejected")
        self.assertEqual(classify_management_preflight_failure(
            runtime_image_verified=True, snapshot=ready,
            controls={**controls, "unavailableEndpoint": {"rejected": False}},
        ), "unavailable_endpoint_not_rejected")

    def test_port_forward_errors_are_reduced_to_allowlisted_categories(self) -> None:
        cases = (
            ("error forwarding port 9000: failed to connect to localhost:9000: connect: connection refused",
             "port_forward_remote_target_refused"),
            ("unable to listen on port 1234: address already in use", "port_forward_local_bind_failed"),
            ("lost connection to pod synthetic-private-pod-id", "port_forward_remote_stream_failed"),
            ("", "none"),
            ("synthetic secret and unknown detail", "port_forward_error_unclassified"),
        )
        for output, expected in cases:
            with self.subTest(expected=expected):
                category = classify_port_forward_error(output)
                self.assertEqual(category, expected)
                self.assertNotIn("synthetic-private-pod-id", category)
                self.assertNotIn("secret", category)

    def test_diagnostic_keycloak_source_uses_optimized_build_and_rejects_ambiguous_input(self) -> None:
        source = '''{"image": QUICKSTART_IMAGES["keycloak"], "args": ["start-dev", "--db=postgres"]}'''
        configured = diagnostic_keycloak_cli_source(source, "localhost:5000/kordex-keycloak-diagnostic:ci")
        self.assertIn("\"image\": 'localhost:5000/kordex-keycloak-diagnostic:ci'", configured)
        self.assertIn("\"args\": [\"start\", \"--optimized\",", configured)
        self.assertNotIn("start-dev", configured)
        with self.assertRaises(RestartExperimentError):
            diagnostic_keycloak_cli_source(source, "localhost:5000/kordex-keycloak-diagnostic:ci\"; injected")
        with self.assertRaises(RestartExperimentError):
            diagnostic_keycloak_cli_source(source + source, "localhost:5000/kordex-keycloak-diagnostic:ci")

    def test_management_request_failures_have_bounded_secret_free_categories(self) -> None:
        cases = (
            (URLError(socket.gaierror("sensitive hostname")), "dns_resolution_failed"),
            (URLError(ConnectionRefusedError("sensitive address")), "tcp_connection_refused"),
            (URLError(TimeoutError("sensitive query")), "management_request_timeout"),
            (URLError(ssl.SSLCertVerificationError("synthetic certificate details")),
             "tls_certificate_validation_failed"),
            (URLError(ssl.SSLError("synthetic TLS handshake details")),
             "tls_protocol_or_handshake_failed"),
            (URLError(ConnectionResetError("sensitive peer details")), "tcp_connection_reset"),
            (URLError("synthetic credential-bearing URL"), "management_request_failed"),
        )
        for error, expected in cases:
            with self.subTest(expected=expected):
                result = classify_management_request_failure(error)
                self.assertEqual(result, expected)
                self.assertNotIn(str(error), result)

    def test_unexpected_probe_exceptions_keep_only_bounded_categories(self) -> None:
        cases = (
            (AttributeError("synthetic secret"), "management_probe_attribute_error"),
            (TypeError("synthetic token"), "management_probe_type_error"),
            (RuntimeError("credential-bearing detail"), "management_probe_runtime_error"),
            (Exception("raw private message"), "management_probe_internal_error"),
        )
        for error, expected in cases:
            with self.subTest(expected=expected):
                category = classify_management_probe_exception(error)
                self.assertEqual(category, expected)
                for sensitive in ("secret", "token", "credential-bearing", "raw private"):
                    self.assertNotIn(sensitive, category)

    def test_unexpected_probe_evidence_contains_only_fixed_category_and_allowlisted_stage(self) -> None:
        error = TypeError("synthetic credential-bearing detail")
        stages = (
            "create_readiness_https_connection", "send_readiness_https_request",
            "receive_readiness_https_response", "read_readiness_https_body",
        )
        for stage in stages:
            with self.subTest(stage=stage):
                self.assertEqual(management_probe_failure_snapshot(error, stage), {
                    "mode": "db-health", "querySucceeded": False,
                    "failureClass": "management_probe_type_error", "probeStage": stage,
                })
        self.assertEqual(
            management_probe_failure_snapshot(error, "private-value")["probeStage"],
            "unknown_probe_stage",
        )
        serialized = json.dumps(management_probe_failure_snapshot(error, stages[0]))
        for sensitive in ("credential-bearing", "private detail", "secret", "token"):
            self.assertNotIn(sensitive, serialized)

    def test_management_http_failures_retain_only_allowlisted_endpoint_and_status_category(self) -> None:
        self.assertEqual(classify_management_http_failure("health", 404), "health_endpoint_missing")
        self.assertEqual(classify_management_http_failure("metrics", 503), "metrics_http_status_unexpected")
        with self.assertRaises(RestartExperimentError):
            classify_management_http_failure("untrusted/path", 404)

    def test_cleartext_negative_control_accepts_only_explicit_tls_listener_rejection(self) -> None:
        self.assertEqual(classify_cleartext_management_response(400), "cleartext_http_rejected")
        self.assertEqual(classify_cleartext_management_response(426), "cleartext_http_rejected")
        self.assertEqual(classify_cleartext_management_response(200), "unexpected_cleartext_http_response")
        self.assertEqual(classify_cleartext_management_response(404), "unexpected_cleartext_http_response")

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
        for body in (
            {"status": "UNKNOWN", "checks": []},
            {"status": "UP"},
            {"status": "UP", "checks": "not-a-list"},
            {"status": "UP", "checks": [{"name": "database", "status": "UNKNOWN"}]},
        ):
            with self.subTest(body=body), self.assertRaises(RestartExperimentError):
                summarize_keycloak_health(200, json.dumps(body))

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
