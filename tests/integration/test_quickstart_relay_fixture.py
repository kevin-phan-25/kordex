from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess
import unittest

import yaml

from scripts.kordex_relay_profile import render_relay_manifests
from tests.integration.quickstart_relay_fixture import (
    active_old_relay_pod_uids,
    count_ready_relay_endpoints,
    find_helm_owned_relay_deployment,
    is_transient_relay_transport_failure,
    ready_relay_endpoint_observations,
    relay_restart_recovery_state,
    validate_relay_nodeport_service,
)
from tests.integration.quickstart_journey_evidence import (
    sanitize_connectivity_evidence,
    write_partial_journey_evidence,
)


ROOT = Path(__file__).resolve().parents[2]
RELEASE = "kordex-agent-relay"
NAMESPACE = "kordex-relay"
CLUSTER_ID = "11111111-1111-4111-8111-111111111111"
CLIENT_IDENTITY = f"spiffe://kordex.test/kordex/clusters/{CLUSTER_ID}"


@unittest.skipUnless(shutil.which("helm"), "Helm is required to verify rendered relay manifests")
class RenderedRelayFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        command = [
            "helm", "template", RELEASE, str(ROOT / "deployments/helm/kordex-agent-relay"),
            "--namespace", NAMESPACE,
            "--set", "image.repository=registry.example.test/kordex/agent-relay",
            "--set", "image.digest=sha256:" + "0" * 64,
            "--set", "image.requireDigest=true",
            "--set", "api.upstream=http://kordex-api.kordex-qs.svc.cluster.local:8080",
            "--set", "api.namespace=kordex-qs",
            "--set-json", 'api.podSelector={"app.kubernetes.io/component":"api"}',
            "--set", "api.port=8080",
            "--set", "tls.serverName=relay.kordex.test",
            "--set", "tls.serverSecretName=relay-server-tls",
            "--set", "tls.clientCASecretName=relay-client-ca",
            "--set-json", "clientMappings=" + json.dumps([{
                "identity": CLIENT_IDENTITY, "clusterId": CLUSTER_ID, "enabled": True,
            }]),
            "--set-json", 'networkPolicy.allowedCIDRs=["172.28.7.0/24"]',
            "--set", "replicas=1",
        ]
        rendered = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
        if rendered.returncode:
            raise RuntimeError(f"Helm relay chart rendering failed: {rendered.stderr[-1000:]}")
        cls.chart_documents = [item for item in yaml.safe_load_all(rendered.stdout) if isinstance(item, dict)]
        rendered_deployment = next(
            item for item in cls.chart_documents if item.get("kind") == "Deployment"
        )
        cls.deployment = copy.deepcopy(rendered_deployment)
        cls.deployment["metadata"]["namespace"] = NAMESPACE  # Helm applies the release namespace.
        profile_documents = [item for item in yaml.safe_load_all(render_relay_manifests(
            "nodeport", "relay.kordex.test", ["172.28.7.0/24"], namespace=NAMESPACE,
            release_name=RELEASE, service_name=RELEASE, node_port=32443,
        )) if isinstance(item, dict)]
        cls.nodeport_service = next(
            item for item in profile_documents if item.get("kind") == "Service"
        )

    def test_actual_chart_name_is_discovered_by_release_labels_and_helm_owner(self) -> None:
        deployment = self.deployment
        self.assertEqual(deployment["metadata"]["name"], f"{RELEASE}-agent-relay")
        selected = find_helm_owned_relay_deployment(
            {"items": [deployment]},
            [{"name": RELEASE, "namespace": NAMESPACE, "status": "deployed",
              "chart": "kordex-agent-relay-0.1.0"}],
            self.chart_documents,
            release_name=RELEASE, namespace=NAMESPACE,
        )
        self.assertEqual(selected["metadata"]["name"], deployment["metadata"]["name"])

    def test_rendered_private_service_selects_chart_pods_with_ready_https_endpoints(self) -> None:
        service_name = validate_relay_nodeport_service(
            self.nodeport_service, self.deployment, namespace=NAMESPACE, release_name=RELEASE,
        )
        self.assertEqual(service_name, RELEASE)
        ready = count_ready_relay_endpoints({"items": [{
            "metadata": {"labels": {"kubernetes.io/service-name": service_name}},
            "ports": [{"name": "https", "port": 8443}],
            "endpoints": [{"addresses": ["10.233.64.12"], "conditions": {"ready": True}}],
        }]}, service_name)
        self.assertEqual(ready, 1)

    def test_deployment_discovery_rejects_ambiguous_or_wrong_helm_ownership(self) -> None:
        release = [{"name": RELEASE, "namespace": NAMESPACE, "status": "deployed",
                    "chart": "kordex-agent-relay-0.1.0"}]
        with self.assertRaisesRegex(RuntimeError, "exactly one"):
            find_helm_owned_relay_deployment(
                {"items": [self.deployment, self.deployment]}, release,
                self.chart_documents,
                release_name=RELEASE, namespace=NAMESPACE,
            )
        with self.assertRaisesRegex(RuntimeError, "not owned"):
            find_helm_owned_relay_deployment(
                {"items": [self.deployment]},
                [{**release[0], "namespace": "another-namespace"}],
                self.chart_documents,
                release_name=RELEASE, namespace=NAMESPACE,
            )

    def test_deployment_must_be_present_in_its_helm_release_manifest(self) -> None:
        release = [{"name": RELEASE, "namespace": NAMESPACE, "status": "deployed",
                    "chart": "kordex-agent-relay-0.1.0"}]
        with self.assertRaisesRegex(RuntimeError, "release manifest"):
            find_helm_owned_relay_deployment(
                {"items": [self.deployment]}, release, [],
                release_name=RELEASE, namespace=NAMESPACE,
            )

    def test_nodeport_service_must_match_the_release_selector(self) -> None:
        service = {**self.nodeport_service, "spec": {**self.nodeport_service["spec"],
                   "selector": {"app.kubernetes.io/name": "kordex-agent-relay", "app.kubernetes.io/instance": "wrong"}}}
        with self.assertRaisesRegex(RuntimeError, "selector differs"):
            validate_relay_nodeport_service(
                service, self.deployment, namespace=NAMESPACE, release_name=RELEASE,
            )

    def test_endpoint_slice_requires_ready_https_target(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "no Ready HTTPS"):
            count_ready_relay_endpoints({"items": [{
                "metadata": {"labels": {"kubernetes.io/service-name": RELEASE}},
                "ports": [{"name": "https", "port": 8443}],
                "endpoints": [{"addresses": ["10.233.64.12"], "conditions": {"ready": False}}],
            }]}, RELEASE)

    def test_restart_endpoint_evidence_names_ready_replacement_pod(self) -> None:
        observations = ready_relay_endpoint_observations({"items": [{
            "metadata": {"labels": {"kubernetes.io/service-name": RELEASE}},
            "ports": [{"name": "https", "port": 8443}],
            "endpoints": [
                {"addresses": ["10.233.64.18"], "conditions": {"ready": True},
                 "targetRef": {"kind": "Pod", "name": "relay-new"}},
                {"addresses": ["10.233.64.17"], "conditions": {"ready": False},
                 "targetRef": {"kind": "Pod", "name": "relay-old"}},
                {"addresses": ["10.233.64.16"],
                 "conditions": {"ready": True, "terminating": True},
                 "targetRef": {"kind": "Pod", "name": "relay-terminating"}},
            ],
        }]}, RELEASE)
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["targetName"], "relay-new")
        self.assertTrue(observations[0]["ready"])

    def test_terminal_old_pod_is_terminated_even_while_api_object_is_deleting(self) -> None:
        old_uid = "relay-old-uid"
        observations = [
            {"uid": old_uid, "phase": "Succeeded", "deletionTimestamp": "now",
             "containers": [{"terminated": True, "terminatedExitCode": 0}], "ready": False},
            {"uid": "relay-new-uid", "phase": "Running", "containers": [{"terminated": False}],
             "ready": True},
        ]
        self.assertEqual(active_old_relay_pod_uids({old_uid}, observations), [])

    def test_old_relay_pod_still_running_is_not_treated_as_terminated(self) -> None:
        old_uid = "relay-old-uid"
        observations = [{"uid": old_uid, "phase": "Running", "deletionTimestamp": "now",
                         "containers": [{"terminated": False}], "ready": False}]
        self.assertEqual(active_old_relay_pod_uids({old_uid}, observations), [old_uid])


class JourneyFailureEvidenceTests(unittest.TestCase):
    def _relay_restart_snapshot(self) -> dict[str, object]:
        return {
            "deployment": {
                "generation": 2, "observedGeneration": 2,
                "replicas": 1, "readyReplicas": 1, "updatedReplicas": 1,
            },
            "pods": [
                {"uid": "old-uid", "name": "relay-old", "phase": "Running",
                 "podIP": "10.233.64.17", "ready": True,
                 "deletionTimestamp": "2026-12-23T14:26:45Z",
                 "containers": [{"terminated": False}]},
                {"uid": "new-uid", "name": "relay-new", "phase": "Running",
                 "podIP": "10.233.64.18", "ready": True, "deletionTimestamp": None,
                 "containers": [{"terminated": False}]},
            ],
            "service": {
                "readyEndpoints": 1,
                "endpoints": [{
                    "addresses": ["10.233.64.18"],
                    "targetKind": "Pod", "targetName": "relay-new", "targetUID": "new-uid",
                    "ready": True, "serving": True, "terminating": False,
                }],
            },
        }

    def test_relay_restart_waits_until_old_process_terminates(self) -> None:
        snapshot = self._relay_restart_snapshot()
        state = relay_restart_recovery_state(snapshot, {"old-uid"})
        self.assertFalse(state["accepted"])
        self.assertTrue(state["deploymentReconciled"])
        self.assertTrue(state["replacementPodReady"])
        self.assertTrue(state["endpointTargetsReplacement"])
        self.assertEqual(state["replacementPodUID"], "new-uid")
        self.assertFalse(state["oldPodTerminated"])
        self.assertEqual(state["oldPodProcessActiveUIDs"], ["old-uid"])

        old = snapshot["pods"][0]
        old["containers"] = [{"terminated": True, "terminatedExitCode": 0}]
        state = relay_restart_recovery_state(snapshot, {"old-uid"})
        self.assertTrue(state["accepted"])
        self.assertTrue(state["oldPodTerminated"])
        self.assertEqual(state["oldPodProcessActiveUIDs"], [])

    def test_relay_restart_rejects_old_pod_endpoint_after_replacement_is_ready(self) -> None:
        snapshot = self._relay_restart_snapshot()
        service = snapshot["service"]
        assert isinstance(service, dict)
        service["endpoints"] = [{
            "targetKind": "Pod", "targetName": "relay-old", "targetUID": "old-uid",
            "ready": True, "serving": True, "terminating": False,
        }]
        state = relay_restart_recovery_state(snapshot, {"old-uid"})
        self.assertFalse(state["accepted"])
        self.assertEqual(state["oldPodServingEndpointUIDs"], ["old-uid"])

    def test_relay_restart_rejects_stale_endpoint_ip_even_with_replacement_uid(self) -> None:
        snapshot = self._relay_restart_snapshot()
        snapshot["pods"][0]["containers"] = [{"terminated": True}]
        service = snapshot["service"]
        service["endpoints"][0]["addresses"] = ["10.233.64.17"]
        state = relay_restart_recovery_state(snapshot, {"old-uid"})
        self.assertFalse(state["accepted"])
        self.assertFalse(state["endpointTargetsReplacement"])

    def test_relay_restart_requires_exactly_one_ready_serving_replacement_endpoint(self) -> None:
        for change in (
            {"ready": False}, {"serving": False}, {"terminating": True}, {"targetUID": "stale-uid"},
        ):
            with self.subTest(change=change):
                snapshot = self._relay_restart_snapshot()
                service = snapshot["service"]
                assert isinstance(service, dict)
                service["endpoints"] = [{
                    "targetKind": "Pod", "targetName": "relay-new", "targetUID": "new-uid",
                    "ready": True, "serving": True, "terminating": False, **change,
                }]
                state = relay_restart_recovery_state(snapshot, {"old-uid"})
                self.assertFalse(state["accepted"])
        snapshot = self._relay_restart_snapshot()
        service = snapshot["service"]
        assert isinstance(service, dict)
        service["readyEndpoints"] = 2
        service["endpoints"] = [*service["endpoints"], dict(service["endpoints"][0])]
        self.assertFalse(relay_restart_recovery_state(snapshot, {"old-uid"})["accepted"])

    def test_relay_restart_requires_reconciled_deployment_and_terminated_old_pod(self) -> None:
        snapshot = self._relay_restart_snapshot()
        deployment = snapshot["deployment"]
        assert isinstance(deployment, dict)
        deployment["observedGeneration"] = 1
        self.assertFalse(relay_restart_recovery_state(snapshot, {"old-uid"})["accepted"])

        snapshot = self._relay_restart_snapshot()
        pods = snapshot["pods"]
        assert isinstance(pods, list)
        pods[0]["deletionTimestamp"] = None
        self.assertFalse(relay_restart_recovery_state(snapshot, {"old-uid"})["accepted"])

        snapshot = self._relay_restart_snapshot()
        snapshot["deployment"]["generation"] = 3
        snapshot["deployment"]["observedGeneration"] = 2
        self.assertFalse(relay_restart_recovery_state(snapshot, {"old-uid"})["accepted"])

    def test_connectivity_evidence_is_allowlisted_and_identifies_boundary(self) -> None:
        sanitized = sanitize_connectivity_evidence({
            "status": "relay_authorization_rejected",
            "processExitCode": 1,
            "clientCertificateAccepted": True,
            "privateKey": "must-not-be-written",
            "bearerToken": "must-not-be-written",
        }, elapsed_seconds=0.125)
        self.assertEqual(sanitized["failedBoundary"], "relay_authorization_rejected")
        self.assertEqual(sanitized["processExitCode"], 1)
        self.assertNotIn("privateKey", sanitized)
        self.assertNotIn("bearerToken", sanitized)

    def test_failure_report_is_persisted_with_only_error_type_and_sanitized_events(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            event = {"stage": "relay_restart", "details": sanitize_connectivity_evidence({
                "status": "tls_identity_rejected", "processExitCode": 1,
                "clientKey": "must-not-be-written",
            }, elapsed_seconds=0.2)}
            write_partial_journey_evidence(
                output, source_commit="abc123", stage="relay_restart", events=[event],
                error_type="RuntimeError",
            )
            report = json.loads((output / "customer-journey.json").read_text())
            failure = (output / "journey-failure.json").read_text()
            self.assertEqual(report["result"], "FAIL")
            self.assertEqual(report["errorType"], "RuntimeError")
            self.assertEqual(report["events"][0]["details"]["failedBoundary"], "tls_identity_rejected")
            self.assertNotIn("must-not-be-written", failure)
            self.assertEqual((output / "customer-journey.json").stat().st_mode & 0o777, 0o600)

    def test_only_dns_verified_pre_tls_tcp_failure_is_retryable(self) -> None:
        transient = {
            "status": "relay_unreachable", "processExitCode": 1,
            "privateDNSVerified": True, "relayReachable": False,
            "tlsIdentityVerified": False, "clientCertificateAccepted": False,
            "apiResponse": "transport_or_api_error",
        }
        self.assertTrue(is_transient_relay_transport_failure(transient))
        for changed in (
            {**transient, "privateDNSVerified": False},
            {**transient, "relayReachable": True},
            {**transient, "tlsIdentityVerified": True},
            {**transient, "clientCertificateAccepted": True},
            {**transient, "apiResponse": "relay_authorization_rejected"},
            {**transient, "status": "cluster_identity_mismatch"},
            {**transient, "processExitCode": 0},
        ):
            self.assertFalse(is_transient_relay_transport_failure(changed), changed)


if __name__ == "__main__":
    unittest.main()
