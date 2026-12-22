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
    count_ready_relay_endpoints,
    find_helm_owned_relay_deployment,
    validate_relay_nodeport_service,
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


if __name__ == "__main__":
    unittest.main()
