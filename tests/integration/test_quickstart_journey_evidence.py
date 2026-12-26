from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from tests.integration.quickstart_journey_evidence import (
    classify_keycloak_auth_log,
    keycloak_diagnostic_window_end,
    keycloak_diagnostic_window_start,
    run_browser_aware_status_command,
    dashboard_cluster_snapshot_baseline,
    expected_supporting_runtime_images,
    summarize_agent_deployment_readiness,
    sanitize_auth_dependency_runtime,
    sanitize_status_evidence,
    summarize_dashboard_inventory_observation,
    summarize_dashboard_cluster_freshness,
    summarize_oidc_browser_cookie_state,
    status_retryable_freshness,
    summarize_bounded_log_capture,
    write_cli_oidc_failure_fallback,
)
from scripts.quickstart_browser_launcher import oidc_response_observation


class QuickstartStatusEvidenceTests(unittest.TestCase):
    def test_diagnostic_keycloak_replaces_locked_runtime_but_keeps_base_provenance_separate(self) -> None:
        locks = {
            "postgres": {"reference": "example/postgres@sha256:postgres"},
            "keycloak": {"reference": "example/keycloak@sha256:keycloak"},
            "edge": {"reference": "example/edge@sha256:edge"},
        }
        locked = expected_supporting_runtime_images(locks, keycloak_replaced_by_diagnostic=False)
        diagnostic = expected_supporting_runtime_images(locks, keycloak_replaced_by_diagnostic=True)
        self.assertEqual(locked, {row["reference"] for row in locks.values()})
        self.assertEqual(diagnostic, {locks["postgres"]["reference"], locks["edge"]["reference"]})
        self.assertNotIn(locks["keycloak"]["reference"], diagnostic)

    def test_diagnostic_runtime_expected_images_fail_closed_without_locked_keycloak(self) -> None:
        with self.assertRaises(ValueError):
            expected_supporting_runtime_images(
                {"postgres": {"reference": "example/postgres@sha256:postgres"}},
                keycloak_replaced_by_diagnostic=True,
            )

    def test_minimal_oidc_failure_fallback_is_secret_free_and_preserves_detailed_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            self.assertTrue(write_cli_oidc_failure_fallback(
                output, source_commit="a" * 40, failure_class="RuntimeError",
            ))
            diagnostic = output / "cli-oidc-failure.json"
            report = json.loads(diagnostic.read_text(encoding="utf-8"))
            self.assertEqual(report["diagnosticCompleteness"], "minimal_fallback")
            self.assertEqual(report["failureBoundary"], "browser_authentication")
            self.assertEqual(report["failureClass"], "RuntimeError")
            self.assertEqual(diagnostic.stat().st_mode & 0o777, 0o600)
            self.assertFalse(write_cli_oidc_failure_fallback(
                output, source_commit="b" * 40, failure_class="synthetic-token",
            ))
            self.assertEqual(json.loads(diagnostic.read_text(encoding="utf-8")), report)

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            self.assertTrue(write_cli_oidc_failure_fallback(
                output, source_commit="synthetic-secret", failure_class="synthetic-token",
            ))
            raw = (output / "cli-oidc-failure.json").read_text(encoding="utf-8")
            self.assertNotIn("synthetic-secret", raw)
            self.assertNotIn("synthetic-token", raw)
            self.assertEqual(json.loads(raw)["failureClass"], "Other")

    def test_dashboard_cluster_freshness_requires_target_inventory_and_heartbeat_after_baseline(self) -> None:
        baseline = datetime(2026, 12, 26, 18, 0, tzinfo=timezone.utc)
        now = datetime(2026, 12, 26, 18, 1, tzinfo=timezone.utc)
        fresh = {"items": [{
            "id": "target", "connected": True,
            "clusterUid": "private-kubernetes-uid",
            "snapshotVersion": 18,
            "observedAt": "2026-12-26T18:00:30Z",
            "lastHeartbeatAt": "2026-12-26T18:00:25Z",
        }]}
        result = summarize_dashboard_cluster_freshness(
            200, fresh, cluster_id="target", baseline=baseline, observed_at=now,
            baseline_snapshot_version=17, expected_cluster_uid="private-kubernetes-uid",
        )
        self.assertTrue(result["snapshotVersionAdvancedAfterBaseline"])
        self.assertEqual(result["snapshotVersion"], 18)
        self.assertTrue(result["clusterUidMatchesBaseline"])
        self.assertNotIn("private-kubernetes-uid", repr(result))
        self.assertTrue(result["inventoryAdvancedAfterBaseline"])
        self.assertTrue(result["heartbeatAdvancedAfterBaseline"])
        self.assertTrue(result["inventoryCurrent"])
        self.assertTrue(result["heartbeatCurrent"])
        self.assertTrue(result["connected"])
        self.assertNotIn("target", repr({k: v for k, v in result.items() if k != "clusterIdMatchesExpected"}))

        stale = summarize_dashboard_cluster_freshness(
            200, {"items": [{**fresh["items"][0], "snapshotVersion": 17,
                             "observedAt": "2026-12-26T17:59:59Z"}]},
            cluster_id="target", baseline=baseline, observed_at=now,
            baseline_snapshot_version=17, expected_cluster_uid="private-kubernetes-uid",
        )
        self.assertFalse(stale["snapshotVersionAdvancedAfterBaseline"])
        self.assertFalse(stale["inventoryAdvancedAfterBaseline"])
        self.assertTrue(stale["heartbeatAdvancedAfterBaseline"])

    def test_snapshot_version_baseline_is_current_and_uid_is_not_retained(self) -> None:
        now = datetime(2026, 12, 26, 18, 1, tzinfo=timezone.utc)
        summary, uid = dashboard_cluster_snapshot_baseline(
            200, {"items": [{
                "id": "target", "connected": True, "clusterUid": "private-kubernetes-uid",
                "snapshotVersion": 17, "observedAt": "2026-12-26T18:00:30Z",
                "lastHeartbeatAt": "2026-12-26T18:00:25Z",
            }]}, cluster_id="target", observed_at=now,
        )
        self.assertEqual(summary["snapshotVersion"], 17)
        self.assertTrue(summary["clusterUidPresent"])
        self.assertNotIn(uid, repr(summary))
        self.assertEqual(uid, "private-kubernetes-uid")

        invalid, invalid_uid = dashboard_cluster_snapshot_baseline(
            200, {"items": [{"id": "target", "connected": True,
                             "clusterUid": "private-kubernetes-uid", "snapshotVersion": True,
                             "observedAt": "2026-12-26T18:00:30Z",
                             "lastHeartbeatAt": "2026-12-26T18:00:25Z"}]},
            cluster_id="target", observed_at=now,
        )
        self.assertEqual(invalid["failedBoundary"], "inventory_snapshot_version_invalid")
        self.assertIsNone(invalid_uid)

    def test_dashboard_cluster_freshness_fails_closed_on_missing_or_malformed_timestamps(self) -> None:
        baseline = datetime(2026, 12, 26, 18, 0, tzinfo=timezone.utc)
        now = datetime(2026, 12, 26, 18, 1, tzinfo=timezone.utc)
        self.assertEqual(summarize_dashboard_cluster_freshness(
            200, {"items": []}, cluster_id="target", baseline=baseline, observed_at=now,
            baseline_snapshot_version=1, expected_cluster_uid="uid",
        )["failedBoundary"], "dashboard_inventory_identity")
        self.assertEqual(summarize_dashboard_cluster_freshness(
            200, {"items": [{"id": "target", "clusterUid": "uid", "snapshotVersion": 2,
                             "observedAt": "bad", "lastHeartbeatAt": "bad"}]},
            cluster_id="target", baseline=baseline, observed_at=now,
            baseline_snapshot_version=1, expected_cluster_uid="uid",
        )["failedBoundary"], "inventory_timestamp_invalid")
        for malformed in (None, True, -1, 1.0, "2"):
            with self.subTest(snapshotVersion=malformed):
                result = summarize_dashboard_cluster_freshness(
                    200, {"items": [{"id": "target", "clusterUid": "uid",
                                     "snapshotVersion": malformed,
                                     "observedAt": "2026-12-26T18:00:30Z",
                                     "lastHeartbeatAt": "2026-12-26T18:00:25Z"}]},
                    cluster_id="target", baseline=baseline, observed_at=now,
                    baseline_snapshot_version=1, expected_cluster_uid="uid",
                )
                self.assertEqual(result["failedBoundary"], "inventory_snapshot_version_invalid")

    def test_snapshot_version_is_not_compared_across_uid_generation_change(self) -> None:
        baseline = datetime(2026, 12, 26, 18, 0, tzinfo=timezone.utc)
        observed_at = datetime(2026, 12, 26, 18, 1, tzinfo=timezone.utc)
        for cluster_uid, version in (("new-generation", 1), ("old-generation", 1)):
            with self.subTest(clusterUid=cluster_uid, version=version):
                result = summarize_dashboard_cluster_freshness(
                    200, {"items": [{"id": "target", "connected": True,
                                     "clusterUid": cluster_uid, "snapshotVersion": version,
                                     "observedAt": "2026-12-26T18:00:30Z",
                                     "lastHeartbeatAt": "2026-12-26T18:00:25Z"}]},
                    cluster_id="target", baseline=baseline, observed_at=observed_at,
                    baseline_snapshot_version=900, expected_cluster_uid="old-generation",
                )
                self.assertEqual(result["failedBoundary"], "inventory_registration_generation_changed")
                self.assertNotIn("snapshotVersionAdvancedAfterBaseline", result)
                self.assertNotIn("old-generation", repr(result))
                self.assertNotIn("new-generation", repr(result))

    def test_agent_deployment_readiness_snapshot_is_useful_and_sanitized(self) -> None:
        deployment = {
            "metadata": {"name": "private-agent-deployment", "generation": 7},
            "spec": {"replicas": 1},
            "status": {
                "observedGeneration": 6, "replicas": 1, "updatedReplicas": 1,
                "readyReplicas": 0, "availableReplicas": 0,
                "conditions": [{
                    "type": "Progressing", "status": "False",
                    "reason": "ProgressDeadlineExceeded", "message": "sensitive detail",
                }],
            },
        }
        pods = {"items": [{
            "metadata": {
                "name": "private-pod-name", "uid": "private-pod-uid",
                "namespace": "private-namespace", "podIP": "10.0.0.8", "nodeName": "private-node",
            },
            "status": {
                "phase": "Running",
                "conditions": [{"type": "Ready", "status": "False", "reason": "SecretLikeReason"}],
                "containerStatuses": [{
                    "image": "private/image:tag", "restartCount": 2,
                    "state": {"waiting": {"reason": "CrashLoopBackOff", "message": "sensitive detail"}},
                }],
            },
        }]}
        summary = summarize_agent_deployment_readiness(deployment, pods, pod_query_succeeded=True)
        self.assertEqual(summary["deploymentGeneration"], 7)
        self.assertEqual(summary["observedGeneration"], 6)
        self.assertEqual(summary["readyReplicas"], 0)
        self.assertEqual(summary["readyPodCount"], 0)
        self.assertEqual(summary["pods"][0]["containers"][0]["reason"], "CrashLoopBackOff")
        for sensitive in (
            "private-agent-deployment", "private-pod-name", "private-pod-uid",
            "private-namespace", "10.0.0.8", "private-node", "private/image:tag", "sensitive detail",
        ):
            self.assertNotIn(sensitive, json.dumps(summary))

    def test_agent_deployment_readiness_snapshot_marks_incomplete_pod_query(self) -> None:
        summary = summarize_agent_deployment_readiness(
            {"metadata": {"generation": 2}, "spec": {"replicas": 1},
             "status": {"readyReplicas": 1}},
            {}, pod_query_succeeded=False,
        )
        self.assertFalse(summary["podQuerySucceeded"])
        self.assertIsNone(summary["podCount"])

    def test_dashboard_inventory_poll_requires_authenticated_unique_fresh_observation(self) -> None:
        baseline = datetime(2026, 12, 25, 5, 0, tzinfo=timezone.utc)
        fresh = summarize_dashboard_inventory_observation(
            200,
            {"items": [{"id": "private-cluster-id", "name": "quickstart-spoke-3",
                        "connected": True, "observedAt": "2026-12-25T05:00:01Z",
                        "secret": "never-retain-this"}]},
            cluster_name="quickstart-spoke-3", baseline=baseline,
        )
        self.assertIsNone(fresh["failedBoundary"])
        self.assertTrue(fresh["connected"])
        self.assertTrue(fresh["observationAdvancedAfterBaseline"])
        self.assertNotIn("private-cluster-id", json.dumps(fresh))
        self.assertNotIn("never-retain-this", json.dumps(fresh))

        stale = summarize_dashboard_inventory_observation(
            200,
            {"items": [{"name": "quickstart-spoke-3", "connected": True,
                        "observedAt": "2026-12-25T04:59:59Z"}]},
            cluster_name="quickstart-spoke-3", baseline=baseline,
        )
        self.assertFalse(stale["observationAdvancedAfterBaseline"])

    def test_dashboard_inventory_poll_does_not_retry_auth_or_misclassify_bad_responses(self) -> None:
        baseline = datetime(2026, 12, 25, 5, 0, tzinfo=timezone.utc)
        cases = (
            (401, {"items": []}, "dashboard_session_expired"),
            (403, {"items": []}, "dashboard_authorization"),
            (200, {"items": []}, "dashboard_inventory_identity"),
            (200, {"items": [{"name": "quickstart-spoke-3"}] * 2}, "dashboard_inventory_identity"),
            (200, {"items": "invalid"}, "dashboard_inventory_payload_invalid"),
        )
        for status, payload, expected_boundary in cases:
            with self.subTest(status=status, expected_boundary=expected_boundary):
                result = summarize_dashboard_inventory_observation(
                    status, payload, cluster_name="quickstart-spoke-3", baseline=baseline,
                )
                self.assertEqual(result["failedBoundary"], expected_boundary)

    def test_bounded_keycloak_log_capture_reports_completeness_without_log_content(self) -> None:
        under_limit = summarize_bounded_log_capture(
            "sanitized test line", output_limit_bytes=64, query_succeeded=True,
        )
        self.assertTrue(under_limit["logWindowComplete"])
        self.assertFalse(under_limit["logOutputTruncated"])
        self.assertEqual(under_limit["logWindowCompleteness"], "complete_within_time_window")
        at_limit = summarize_bounded_log_capture("x" * 64, output_limit_bytes=64, query_succeeded=True)
        self.assertFalse(at_limit["logWindowComplete"])
        self.assertTrue(at_limit["logOutputTruncated"])
        failed = summarize_bounded_log_capture("", output_limit_bytes=64, query_succeeded=False)
        self.assertFalse(failed["logWindowComplete"])
        self.assertEqual(failed["logWindowCompleteness"], "query_incomplete")
        self.assertNotIn("sanitized test line", json.dumps(under_limit))

    def test_keycloak_error_page_trace_id_correlates_only_the_matching_server_event(self) -> None:
        issuer = "https://keycloak.localhost:30443/realms/kordex"
        trace_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        response = oidc_response_observation(
            issuer + "/protocol/openid-connect/auth", issuer, 400, "text/html",
            response_body=f'<p id="traceId">{trace_id}</p>',
        )
        assert response is not None
        logs = "\n".join((
            f'2026-12-24T01:18:08Z type="LOGIN_ERROR" error="invalid_request" traceId="{trace_id}"',
            '2026-12-24T01:18:08Z ERROR traceId="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" '
            'org.postgresql.util.PSQLException: Connection refused SQLState=08001',
        ))
        evidence = classify_keycloak_auth_log(
            logs,
            window_start=datetime(2026, 12, 24, 1, 18, 0, tzinfo=timezone.utc),
            response_correlations=[{"responseIndex": 0, "traceId": response["traceId"]}],
        )
        self.assertEqual(evidence["correlationMode"], "response-id")
        self.assertEqual(evidence["responseCorrelationMatchedEventCount"], 1)
        self.assertEqual(evidence["errorCategories"], ["invalid_request"])
        self.assertEqual(evidence["temporalErrorCategories"], ["invalid_request"])
        self.assertEqual(evidence["databaseRuntimeEventCount"], 1)
        self.assertFalse(evidence["databaseRuntimeEvents"][0]["matchesAuthorizationResponse"])
        self.assertTrue(evidence["events"][0]["matchesAuthorizationResponse"])

    def test_oidc_cookie_diagnostic_records_only_session_presence(self) -> None:
        observed = summarize_oidc_browser_cookie_state([
            {"name": "KEYCLOAK_SESSION", "value": "private-session-cookie"},
            {"name": "AUTH_SESSION_ID", "value": "private-auth-session"},
            {"name": "unrelated", "value": "private-other-cookie"},
        ])
        self.assertEqual(observed, {
            "available": True,
            "issuerCookieCount": 3,
            "ssoSessionCookiePresent": True,
            "authenticationSessionCookiePresent": True,
            "restartCookiePresent": False,
        })
        self.assertNotIn("private-session-cookie", json.dumps(observed))
        self.assertNotIn("KEYCLOAK_SESSION", json.dumps(observed))
        self.assertEqual(summarize_oidc_browser_cookie_state(None), {
            "available": False, "issuerCookieCount": None,
        })

    def test_keycloak_log_window_covers_restart_to_failed_response_not_later_timeout(self) -> None:
        restart = datetime(2026, 12, 24, 0, 30, 23, tzinfo=timezone.utc)
        authorization = datetime(2026, 12, 24, 0, 31, 19, tzinfo=timezone.utc)
        response_at = datetime(2026, 12, 24, 0, 31, 19, 487000, tzinfo=timezone.utc)
        fallback = datetime(2026, 12, 24, 0, 33, 19, tzinfo=timezone.utc)
        start, reason = keycloak_diagnostic_window_start(authorization, restart)
        end, end_reason = keycloak_diagnostic_window_end([
            {"status": 400, "observedAt": response_at.isoformat().replace("+00:00", "Z")},
            {"status": 200, "observedAt": fallback.isoformat().replace("+00:00", "Z")},
        ], fallback)
        self.assertEqual((start, reason), (restart, "hub_restart_sequence"))
        self.assertEqual((end, end_reason), (response_at, "first_failed_authorization_response"))
        logs = "\n".join((
            "2026-12-24T00:30:22Z type=LOGIN_ERROR error=invalid_scope",
            "2026-12-24T00:30:28Z type=LOGIN_ERROR error=invalid_request requestId=11111111-2222-4333-8444-555555555555",
            "2026-12-24T00:31:19.454Z type=LOGIN_ERROR error=invalid_user_credentials user=private-user",
            "2026-12-24T00:31:19.500Z type=LOGIN_ERROR error=invalid_redirect_uri",
        ))
        evidence = classify_keycloak_auth_log(logs, window_start=start, window_end=end)
        self.assertEqual(evidence["correlationMode"], "timestamp-window-only")
        self.assertEqual(evidence["errorCategories"], [])
        self.assertEqual(evidence["temporalErrorCategories"], [
            "invalid_request", "invalid_user_credentials",
        ])
        self.assertEqual(evidence["outsideWindowLineCount"], 2)
        self.assertNotIn("private-user", json.dumps(evidence))

    def test_keycloak_database_log_evidence_is_allowlisted_and_request_correlated(self) -> None:
        request_id = "12345678-1234-4234-9234-123456789abc"
        start = datetime(2026, 12, 24, 0, 30, 0, tzinfo=timezone.utc)
        end = datetime(2026, 12, 24, 0, 31, 0, tzinfo=timezone.utc)
        logs = "\n".join((
            f'2026-12-24T00:30:10Z ERROR requestId="{request_id}" org.postgresql.util.PSQLException: '
            'Connection refused SQLState=08001 username=private-user password=private-password',
            '2026-12-24T00:30:11Z WARN timeout acquiring connection token=private-token',
        ))
        evidence = classify_keycloak_auth_log(
            logs, window_start=start, window_end=end,
            response_correlations=[{"responseIndex": 0, "requestId": request_id}],
        )
        self.assertEqual(evidence["databaseRuntimeEventCount"], 2)
        self.assertEqual(evidence["databaseRuntimeEvents"][0], {
            "eventType": "DATABASE_RUNTIME",
            "errorCategory": "database_transport_failure",
            "matchesAuthorizationResponse": True,
            "timestamp": "2026-12-24T00:30:10Z",
            "requestId": request_id,
            "sqlState": "08001",
            "matchedResponseIndices": [0],
        })
        self.assertFalse(evidence["databaseRuntimeEvents"][1]["matchesAuthorizationResponse"])
        serialized = json.dumps(evidence)
        for sensitive in ("private-user", "private-password", "private-token", "Connection refused"):
            self.assertNotIn(sensitive, serialized)

    def test_auth_dependency_runtime_snapshot_keeps_only_readiness_and_digest_evidence(self) -> None:
        digest = "sha256:" + "a" * 64
        observed = sanitize_auth_dependency_runtime({
            "keycloak": {
                "deployment": {
                    "metadata": {"name": "secret-pod-name", "generation": 4,
                                 "annotations": {"password": "private-password"}},
                    "spec": {"replicas": 1, "template": {"spec": {"containers": [
                        {"name": "keycloak", "readinessProbe": {"tcpSocket": {"port": 8443}}},
                    ]}}},
                    "status": {"observedGeneration": 4, "readyReplicas": 1, "updatedReplicas": 1,
                               "conditions": [{"type": "Available", "status": "True",
                                               "reason": "MinimumReplicasAvailable"}]},
                },
                "pods": {"items": [{"metadata": {"name": "secret-pod-name", "uid": "private-uid"},
                         "status": {"phase": "Running", "startTime": "2026-12-24T00:00:00Z",
                                    "podIP": "10.23.4.5", "conditions": [{"type": "Ready", "status": "True"}],
                                    "containerStatuses": [{"name": "keycloak", "ready": True,
                                        "restartCount": 2, "imageID": "registry.invalid/keycloak@" + digest,
                                        "state": {"running": {}}}]}}]},
                "endpointSlices": {"items": [{"endpoints": [{"addresses": ["10.23.4.5"],
                    "conditions": {"ready": True}}]}]},
            },
            "postgres": {"queryFailureClass": "timeout"},
        })
        self.assertTrue(observed["keycloak"]["querySucceeded"])
        self.assertEqual(observed["keycloak"]["deployment"]["observedGeneration"], 4)
        self.assertEqual(observed["keycloak"]["readyPodCount"], 1)
        self.assertEqual(observed["keycloak"]["containerRestartCount"], 2)
        self.assertEqual(observed["keycloak"]["pods"][0]["startedAt"], "2026-12-24T00:00:00+00:00")
        self.assertEqual(observed["keycloak"]["pods"][0]["imageDigests"], [digest])
        self.assertEqual(observed["keycloak"]["deployment"]["readinessProbe"], {"type": "tcpSocket", "port": 8443})
        self.assertEqual(observed["keycloak"]["serviceEndpoints"], {"count": 1, "readyCount": 1})
        self.assertEqual(observed["postgres"], {"querySucceeded": False, "queryFailureClass": "timeout"})
        serialized = json.dumps(observed)
        for sensitive in ("secret-pod-name", "private-uid", "10.23.4.5", "private-password", "registry.invalid"):
            self.assertNotIn(sensitive, serialized)

    def test_auth_dependency_runtime_snapshot_rejects_non_timestamp_start_times(self) -> None:
        observed = sanitize_auth_dependency_runtime({
            "keycloak": {"pods": {"items": [{"status": {"startTime": "password=private-value"}}]}},
        })
        self.assertIsNone(observed["keycloak"]["pods"][0]["startedAt"])
        self.assertNotIn("private-value", json.dumps(observed))

    def test_keycloak_auth_log_diagnostic_keeps_only_allowlisted_error_categories(self) -> None:
        evidence = classify_keycloak_auth_log(
            'type=LOGIN_ERROR error="invalid_redirect_uri" user=private-user token=private-token\n'
            'type=LOGIN_ERROR error="made_up_code" authorization=private-value\n'
            'ordinary request completed\n'
        )
        self.assertEqual(evidence, {
            "querySucceeded": True,
            "relevantLineCount": 2,
            "errorCategories": ["invalid_redirect_uri", "unclassified_auth_rejection"],
        })
        serialized = repr(evidence)
        for sensitive in ("private-user", "private-token", "private-value", "made_up_code"):
            self.assertNotIn(sensitive, serialized)
        self.assertFalse(classify_keycloak_auth_log("ignored", query_succeeded=False)["querySucceeded"])

    def test_keycloak_auth_log_window_excludes_unrelated_events_and_sanitizes_correlated_ids(self) -> None:
        start = datetime(2026, 12, 23, 19, 0, 0, tzinfo=timezone.utc)
        end = datetime(2026, 12, 23, 19, 0, 3, tzinfo=timezone.utc)
        request_id = "12345678-1234-4234-9234-123456789abc"
        event_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        logs = "\n".join((
            '2026-12-23T18:59:59.999Z type="LOGIN_ERROR" error="invalid_user_credentials" username=old-user',
            f'2026-12-23T19:00:01.125Z type="LOGIN_ERROR" error="invalid_request" eventId="{event_id}" requestId="{request_id}" username=private-user token=private-token',
            '2026-12-23T19:00:03.001Z type="LOGIN_ERROR" error="invalid_redirect_uri" username=future-user',
            'type="LOGIN_ERROR" error="invalid_client" un-timestamped-secret=private-value',
        ))
        evidence = classify_keycloak_auth_log(
            logs, window_start=start, window_end=end,
            response_correlations=[{"responseIndex": 2, "requestId": request_id}],
        )
        self.assertEqual(evidence["errorCategories"], ["invalid_request"])
        self.assertEqual(evidence["relevantLineCount"], 1)
        self.assertEqual(evidence["outsideWindowLineCount"], 2)
        self.assertEqual(evidence["missingTimestampLineCount"], 1)
        self.assertEqual(evidence["correlationMode"], "response-id")
        self.assertEqual(evidence["responseCorrelationMatchedEventCount"], 1)
        self.assertEqual(evidence["events"], [{
            "errorCategory": "invalid_request",
            "timestamp": "2026-12-23T19:00:01.125Z",
            "eventType": "LOGIN_ERROR",
            "eventId": event_id,
            "requestId": request_id,
            "matchesAuthorizationResponse": True,
            "matchedResponseIndices": [2],
        }])
        serialized = json.dumps(evidence)
        for secret in ("old-user", "private-user", "future-user", "private-token", "private-value"):
            self.assertNotIn(secret, serialized)

    def test_keycloak_auth_log_without_response_id_reports_temporal_correlation_only(self) -> None:
        start = datetime(2026, 12, 23, 19, 0, 0, tzinfo=timezone.utc)
        request_id = "11111111-2222-4333-8444-555555555555"
        trace_id = "a" * 32
        logs = "\n".join((
            f'2026-12-23T19:00:01Z type="LOGIN_ERROR" error="invalid_request" requestId="{request_id}"',
            f'2026-12-23T19:00:01Z type="LOGIN_ERROR" error="invalid_client" requestId="{trace_id}"',
            f'2026-12-23T19:00:02Z type="LOGIN_ERROR" error="invalid_scope" traceId="{trace_id}"',
            f'2026-12-23T19:00:02Z type="LOGIN_ERROR" error="invalid_user_credentials" eventId="{request_id}" requestId="99999999-2222-4333-8444-555555555555"',
        ))
        evidence = classify_keycloak_auth_log(
            logs, window_start=start, response_correlations=[
                {"responseIndex": 4, "requestId": request_id},
                {"responseIndex": 7, "traceId": trace_id},
            ],
        )
        self.assertEqual(evidence["correlationMode"], "response-id")
        self.assertEqual(evidence["errorCategories"], ["invalid_request", "invalid_scope"])
        self.assertEqual(evidence["temporalErrorCategories"], [
            "invalid_client", "invalid_request", "invalid_scope", "invalid_user_credentials",
        ])
        self.assertEqual(evidence["events"][0]["matchedResponseIndices"], [4])
        self.assertFalse(evidence["events"][1]["matchesAuthorizationResponse"])
        self.assertEqual(evidence["events"][2]["matchedResponseIndices"], [7])
        self.assertFalse(evidence["events"][3]["matchesAuthorizationResponse"])
        self.assertEqual(evidence["events"][3]["eventId"], request_id)
        self.assertNotIn("matchedResponseIndices", evidence["events"][3])

    def test_keycloak_auth_log_without_matching_response_id_reports_temporal_only(self) -> None:
        start = datetime(2026, 12, 23, 19, 0, 0, tzinfo=timezone.utc)
        evidence = classify_keycloak_auth_log(
            '2026-12-23T19:00:01Z type="LOGIN_ERROR" error="invalid_code_challenge"',
            window_start=start, response_correlations=[],
        )
        self.assertEqual(evidence["correlationMode"], "timestamp-window-only")
        self.assertEqual(evidence["errorCategories"], [])
        self.assertEqual(evidence["temporalErrorCategories"], ["invalid_code_challenge"])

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
        self.assertEqual(result["failedBoundary"], "status_command_timeout")

    def test_restart_acceptance_requires_fresh_inventory_heartbeat_and_valid_identity(self) -> None:
        baseline = datetime(2026, 12, 23, 4, 0, tzinfo=timezone.utc)
        rows = [{
            "id": "cluster-a", "connected": True, "apiConnected": True,
            "registrationLifecycleState": "Active", "agentIdentityStatus": "Valid",
            "observedAt": "2026-12-23T04:01:00Z", "lastHeartbeatAt": "2026-12-23T04:00:30Z",
        }]
        fresh = sanitize_status_evidence({"clusters": rows}, expected_cluster_ids={"cluster-a"},
                                         elapsed_seconds=0.1, freshness_baseline=baseline)
        self.assertTrue(fresh["allIdentityValid"])
        self.assertTrue(fresh["inventoryAdvancedAfterBaseline"])
        self.assertTrue(fresh["heartbeatAdvancedAfterBaseline"])
        self.assertIsNone(fresh["failedBoundary"])

        rows[0]["observedAt"] = "2026-12-23T03:59:59Z"
        stale = sanitize_status_evidence({"clusters": rows}, expected_cluster_ids={"cluster-a"},
                                         elapsed_seconds=0.1, freshness_baseline=baseline)
        self.assertFalse(stale["inventoryAdvancedAfterBaseline"])
        self.assertTrue(stale["heartbeatAdvancedAfterBaseline"])

        rows[0]["observedAt"] = "2026-12-23T04:01:00Z"
        rows[0]["agentIdentityStatus"] = "Expired"
        expired = sanitize_status_evidence({"clusters": rows}, expected_cluster_ids={"cluster-a"},
                                           elapsed_seconds=0.1, freshness_baseline=baseline)
        self.assertFalse(expired["allIdentityValid"])
        self.assertEqual(expired["failedBoundary"], "agent_identity")

    def test_single_agent_restart_requires_its_new_report_and_current_fleet_observations(self) -> None:
        baseline = datetime(2026, 12, 23, 4, 0, tzinfo=timezone.utc)
        observed_at = datetime(2026, 12, 23, 4, 1, tzinfo=timezone.utc)
        rows = [
            {"id": "restarted", "connected": True, "apiConnected": True,
             "registrationLifecycleState": "Active", "agentIdentityStatus": "Valid",
             "observedAt": "2026-12-23T04:00:40Z", "lastHeartbeatAt": "2026-12-23T04:00:42Z"},
            {"id": "other-a", "connected": True, "apiConnected": True,
             "registrationLifecycleState": "Active", "agentIdentityStatus": "Valid",
             "observedAt": "2026-12-23T03:59:40Z", "lastHeartbeatAt": "2026-12-23T03:59:45Z"},
            {"id": "other-b", "connected": True, "apiConnected": True,
             "registrationLifecycleState": "Active", "agentIdentityStatus": "Valid",
             "observedAt": "2026-12-23T04:00:35Z", "lastHeartbeatAt": "2026-12-23T04:00:38Z"},
        ]
        evidence = sanitize_status_evidence(
            {"clusters": rows}, expected_cluster_ids={"restarted", "other-a", "other-b"},
            elapsed_seconds=0.1, freshness_baseline=baseline,
            freshness_cluster_ids={"restarted"}, freshness_max_age_seconds=90,
            freshness_observed_at=observed_at,
        )
        self.assertTrue(evidence["inventoryAdvancedAfterBaseline"])
        self.assertTrue(evidence["heartbeatAdvancedAfterBaseline"])
        self.assertTrue(evidence["allInventoryCurrent"])
        self.assertTrue(evidence["allHeartbeatsCurrent"])
        self.assertEqual(evidence["freshnessRequiredClusterCount"], 1)
        self.assertIsNone(evidence["failedBoundary"])
        self.assertNotIn("restarted", repr(evidence))

        rows[0]["observedAt"] = "2026-12-23T03:59:59Z"
        stale_restart = sanitize_status_evidence(
            {"clusters": rows}, expected_cluster_ids={"restarted", "other-a", "other-b"},
            elapsed_seconds=0.1, freshness_baseline=baseline,
            freshness_cluster_ids={"restarted"}, freshness_max_age_seconds=90,
            freshness_observed_at=observed_at,
        )
        self.assertEqual(stale_restart["failedBoundary"], "inventory_freshness")
        self.assertFalse(stale_restart["inventoryAdvancedAfterBaseline"])

        rows[0]["observedAt"] = "2026-12-23T04:00:40Z"
        rows[1]["lastHeartbeatAt"] = "2026-12-23T03:58:00Z"
        stale_unrestarted_cluster = sanitize_status_evidence(
            {"clusters": rows}, expected_cluster_ids={"restarted", "other-a", "other-b"},
            elapsed_seconds=0.1, freshness_baseline=baseline,
            freshness_cluster_ids={"restarted"}, freshness_max_age_seconds=90,
            freshness_observed_at=observed_at,
        )
        self.assertEqual(stale_unrestarted_cluster["failedBoundary"], "inventory_freshness")
        self.assertTrue(stale_unrestarted_cluster["inventoryAdvancedAfterBaseline"])
        self.assertFalse(stale_unrestarted_cluster["allHeartbeatsCurrent"])

    def test_only_authenticated_freshness_waits_are_retryable(self) -> None:
        base = {
            "failedBoundary": "inventory_freshness", "processExitCode": 0,
            "timedOut": False, "statusPayloadValid": True,
            "clusterIdsMatchExpected": True, "allIdentityValid": True,
            "allConnected": True,
        }
        self.assertTrue(status_retryable_freshness(base))

        # A Hub/API restart may make a still-valid Agent briefly appear
        # disconnected while it retries its next sync. The journey retries this
        # only inside its existing fixed deadline and still requires a fresh,
        # connected final snapshot.
        disconnected = sanitize_status_evidence(
            {"clusters": [
                {"id": "restart-target", "connected": True, "apiConnected": True,
                 "registrationLifecycleState": "Active", "agentIdentityStatus": "Valid",
                 "observedAt": "2026-12-23T04:00:40Z", "lastHeartbeatAt": "2026-12-23T04:00:42Z"},
                {"id": "temporarily-disconnected", "connected": False, "apiConnected": False,
                 "registrationLifecycleState": "Active", "agentIdentityStatus": "Valid",
                 "observedAt": "2026-12-23T03:59:40Z", "lastHeartbeatAt": "2026-12-23T03:59:45Z"},
            ]},
            expected_cluster_ids={"restart-target", "temporarily-disconnected"},
            elapsed_seconds=0.1,
            freshness_baseline=datetime(2026, 12, 23, 4, 0, tzinfo=timezone.utc),
            freshness_cluster_ids={"restart-target"}, freshness_max_age_seconds=90,
            freshness_observed_at=datetime(2026, 12, 23, 4, 1, tzinfo=timezone.utc),
        )
        self.assertEqual(disconnected["failedBoundary"], "cluster_disconnected")
        self.assertTrue(disconnected["allIdentityValid"])
        self.assertTrue(status_retryable_freshness(disconnected))

        for change in (
            {"processExitCode": 1}, {"timedOut": True}, {"statusPayloadValid": False},
            {"clusterIdsMatchExpected": False}, {"allIdentityValid": False},
            {"failedBoundary": "browser_authentication"},
            {"failedBoundary": "agent_identity"},
            {"failedBoundary": "status_command_timeout"},
        ):
            with self.subTest(change=change):
                self.assertFalse(status_retryable_freshness({**base, **change}))


class BrowserAwareStatusCommandTests(unittest.TestCase):
    def _run(self, script: str, *, timeout: float = 3.0, callback=None):
        return run_browser_aware_status_command(
            [sys.executable, "-c", script], cwd=Path.cwd(), env=os.environ.copy(),
            on_browser_signin=callback or (lambda _timeout: None), timeout=timeout,
        )

    def test_status_command_reuses_browser_authentication_flow(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "authenticated"
            script = (
                "import json, pathlib, sys, time\n"
                "marker = pathlib.Path(sys.argv[1])\n"
                "print('Waiting for browser sign-in on 127.0.0.1:8765', flush=True)\n"
                "deadline = time.monotonic() + 2\n"
                "while not marker.exists() and time.monotonic() < deadline: time.sleep(.01)\n"
                "if not marker.exists(): sys.exit(9)\n"
                "print(json.dumps({'clusters':[{'id':'cluster-a','connected':True}]}), flush=True)\n"
            )
            callbacks: list[int] = []

            def authenticate(remaining: int) -> None:
                callbacks.append(remaining)
                marker.write_text("completed", encoding="utf-8")

            result, _elapsed, exit_code, timed_out, lifecycle = run_browser_aware_status_command(
                [sys.executable, "-c", script, str(marker)], cwd=Path(directory),
                env=os.environ.copy(), on_browser_signin=authenticate, timeout=3.0,
            )
        self.assertEqual(exit_code, 0)
        self.assertFalse(timed_out)
        self.assertEqual(result["clusters"][0]["id"], "cluster-a")
        self.assertEqual(len(callbacks), 1)
        self.assertTrue(lifecycle["browserSignInRequested"])
        self.assertTrue(lifecycle["browserAuthFlowCompleted"])
        sanitized = sanitize_status_evidence(
            result, expected_cluster_ids={"cluster-a"}, elapsed_seconds=0,
            process_exit_code=exit_code, timed_out=timed_out, command_lifecycle=lifecycle,
        )
        self.assertTrue(sanitized["commandLifecycle"]["browserSignInRequested"])
        self.assertTrue(sanitized["commandLifecycle"]["browserAuthFlowCompleted"])

    def test_status_output_classification_is_exact_and_never_persists_raw_output(self) -> None:
        cases = (
            ("", "empty_output"),
            ("not-json synthetic-secret-DO-NOT-LEAK", "invalid_json"),
            ("[]", "non_object_json"),
            ('{"organization":"org"}', "clusters_field_missing"),
            ('{"clusters":null}', "clusters_field_not_array"),
            ('{"clusters":[]}', "empty_cluster_list"),
            ('{"clusters":[{"id":"x"}]}', "cluster_list_present"),
        )
        for output, expected in cases:
            with self.subTest(expected=expected):
                script = "import sys; sys.stdout.write(sys.argv[1])"
                # Pass each fixture through a child argument without retaining it in diagnostics.
                payload, _, exit_code, timed_out, lifecycle = run_browser_aware_status_command(
                    [sys.executable, "-c", script, output], cwd=Path.cwd(), env=os.environ.copy(),
                    on_browser_signin=lambda _timeout: None, timeout=3.0,
                )
                self.assertEqual(lifecycle.get("statusOutputClass"), expected)
                self.assertNotIn("synthetic-secret-DO-NOT-LEAK", repr(lifecycle))
                self.assertNotIn("synthetic-secret-DO-NOT-LEAK", repr(payload))
                self.assertEqual(exit_code, 0)
                self.assertFalse(timed_out)
                sanitized = sanitize_status_evidence(
                    payload, expected_cluster_ids={"x"}, elapsed_seconds=0,
                    process_exit_code=exit_code, timed_out=timed_out, command_lifecycle=lifecycle,
                )
                self.assertEqual(sanitized["commandLifecycle"]["statusOutputClass"], expected)
                self.assertNotIn("synthetic-secret-DO-NOT-LEAK", repr(sanitized))

    def test_status_payload_failure_boundary_preserves_invalid_payload_class(self) -> None:
        cases = (
            ("empty_output", {}, "status_output_empty"),
            ("invalid_json", {}, "status_output_invalid_json"),
            ("non_object_json", {}, "status_output_non_object_json"),
            ("clusters_field_missing", {"organization": "org"}, "status_output_clusters_field_missing"),
            ("clusters_field_not_array", {"clusters": "invalid"}, "status_output_clusters_field_not_array"),
            ("empty_cluster_list", {"clusters": []}, "status_output_empty_cluster_list"),
        )
        for output_class, payload, expected_boundary in cases:
            with self.subTest(output_class=output_class):
                evidence = sanitize_status_evidence(
                    payload, expected_cluster_ids={"expected"}, elapsed_seconds=0,
                    process_exit_code=0, command_lifecycle={"statusOutputClass": output_class},
                )
                self.assertEqual(evidence["commandLifecycle"]["statusOutputClass"], output_class)
                self.assertEqual(evidence["failedBoundary"], expected_boundary)

    def test_command_timeout_has_no_synthetic_status_or_exit_code(self) -> None:
        result, elapsed, exit_code, timed_out, lifecycle = self._run(
            "import time; time.sleep(5)", timeout=0.15,
        )
        self.assertEqual(result, {})
        self.assertLess(elapsed, 2.0)
        self.assertIsNone(exit_code)
        self.assertTrue(timed_out)
        self.assertTrue(lifecycle["commandTimedOut"])
        evidence = sanitize_status_evidence(result, expected_cluster_ids={"cluster-a"},
                                            elapsed_seconds=elapsed, process_exit_code=exit_code,
                                            timed_out=timed_out, command_lifecycle=lifecycle)
        self.assertEqual(evidence["failedBoundary"], "status_command_timeout")

    def test_invalid_output_is_distinct_from_disconnected_cluster_response(self) -> None:
        invalid, _, invalid_exit, invalid_timeout, _ = self._run("print('not-json')")
        self.assertEqual(invalid, {})
        self.assertEqual(invalid_exit, 0)
        self.assertFalse(invalid_timeout)
        invalid_evidence = sanitize_status_evidence(
            invalid, expected_cluster_ids={"cluster-a"}, elapsed_seconds=0,
            process_exit_code=invalid_exit, timed_out=invalid_timeout,
            command_lifecycle={"statusOutputClass": "invalid_json"},
        )
        self.assertFalse(invalid_evidence["statusPayloadValid"])
        self.assertEqual(invalid_evidence["failedBoundary"], "status_output_invalid_json")

        disconnected = {"clusters": [{
            "id": "cluster-a", "state": "stale_or_disconnected", "connected": False,
            "apiConnected": False, "registrationLifecycleState": "Active",
            "agentIdentityStatus": "Valid", "observedAt": "2026-12-23T04:01:00Z",
            "lastHeartbeatAt": "2026-12-23T03:59:00Z",
        }]}
        encoded_disconnected = json.dumps(disconnected)
        script = f"import json; print(json.dumps(json.loads({encoded_disconnected!r})))"
        actual, _, actual_exit, actual_timeout, _ = self._run(script)
        evidence = sanitize_status_evidence(
            actual, expected_cluster_ids={"cluster-a"}, elapsed_seconds=0,
            process_exit_code=actual_exit, timed_out=actual_timeout,
            freshness_baseline=datetime(2026, 12, 23, 4, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(actual_exit, 0)
        self.assertFalse(actual_timeout)
        self.assertTrue(evidence["statusPayloadValid"])
        self.assertTrue(evidence["clusterIdsMatchExpected"])
        self.assertFalse(evidence["allConnected"])
        self.assertFalse(evidence["heartbeatAdvancedAfterBaseline"])
        self.assertEqual(evidence["failedBoundary"], "cluster_disconnected")

    def test_unexpected_password_prompt_fails_closed_without_returning_output(self) -> None:
        _result, _elapsed, exit_code, timed_out, lifecycle = self._run(
            "print('Choose the initial KORDEX administrator password', flush=True); import time; time.sleep(1)",
        )
        self.assertIsNone(exit_code)
        self.assertFalse(timed_out)
        self.assertTrue(lifecycle["unexpectedCredentialPrompt"])
        evidence = sanitize_status_evidence({}, expected_cluster_ids={"cluster-a"}, elapsed_seconds=0,
                                            process_exit_code=exit_code, timed_out=timed_out,
                                            command_lifecycle=lifecycle)
        self.assertEqual(evidence["failedBoundary"], "unexpected_credential_prompt")


if __name__ == "__main__":
    unittest.main()
