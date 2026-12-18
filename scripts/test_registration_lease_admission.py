from __future__ import annotations

import ast
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
MAINTENANCE_SMOKE = ROOT / "tests/integration/maintenance_smoke.py"


def documents(text: str) -> list[dict]:
    return [item for item in yaml.safe_load_all(text) if isinstance(item, dict)]


class RegistrationLeaseAdmissionPackaging(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.helm = shutil.which("helm")
        cls.kubectl = shutil.which("kubectl")
        if not cls.helm or not cls.kubectl:
            raise unittest.SkipTest("helm and kubectl are required for admission packaging checks")

    def test_helm_packages_narrow_fail_closed_webhook_and_required_credentials(self) -> None:
        args = [
            self.helm, "template", "kordex", "deployments/helm/kordex-operator",
            "--kube-version", "1.30.0", "--namespace", "kordex-system",
            "--set", "clusterID=80bd80f9-f097-4474-86f4-b80986fd5423",
            "--set", "hubPublicKeysConfigMap=kordex-hub-trust",
            "--set-string", "registrationRecoveryAdmission.caBundle=TEST_CA_PEM",
        ]
        rendered = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        objects = documents(rendered.stdout)
        webhook_config = next(obj for obj in objects if obj.get("kind") == "ValidatingWebhookConfiguration" and obj.get("metadata", {}).get("name") == "kordex-registration-recovery")
        self.assertEqual(webhook_config["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
        self.assertEqual(len(webhook_config["webhooks"]), 1)
        webhook = webhook_config["webhooks"][0]
        admission_service = next(obj for obj in objects if obj.get("kind") == "Service" and obj.get("metadata", {}).get("name") == "kordex-operator-admission")
        self.assertEqual(webhook["clientConfig"]["service"]["name"], admission_service["metadata"]["name"])
        self.assertEqual(webhook["failurePolicy"], "Fail")
        self.assertEqual(webhook["matchPolicy"], "Exact")
        self.assertNotIn("namespaceSelector", webhook)
        self.assertNotIn("objectSelector", webhook)
        self.assertEqual({item["name"]: item["expression"] for item in webhook["matchConditions"]}, {
            "kordex-namespace": 'request.namespace == "kordex-system"',
            "connection-lease-name": 'request.name == "kordex-hub-connection"',
        })
        rule = webhook["rules"]
        self.assertEqual(len(rule), 1)
        self.assertEqual(rule[0]["apiGroups"], ["coordination.k8s.io"])
        self.assertEqual(rule[0]["resources"], ["leases"])
        self.assertEqual(set(rule[0]["operations"]), {"CREATE", "UPDATE", "DELETE"})
        self.assertFalse(
            any(obj.get("kind") == "Lease" and obj.get("metadata", {}).get("name") == "kordex-hub-connection" for obj in objects),
            "operator chart must not compete with the agent release for connection Lease ownership",
        )

        deployment = next(obj for obj in objects if obj.get("kind") == "Deployment" and obj.get("metadata", {}).get("name") == "kordex-operator")
        pod_spec = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["serviceAccountName"], "kordex-operator")
        container = pod_spec["containers"][0]
        admission_volume = next(volume for volume in pod_spec["volumes"] if volume["name"] == "k3s-admission-tls")
        self.assertIn({"key": "ca.crt", "path": "ca.crt"}, admission_volume["secret"]["items"])
        self.assertFalse(admission_volume["secret"].get("optional", True))
        env = {entry["name"]: entry.get("value") for entry in container["env"]}
        self.assertEqual(env["KORDEX_AGENT_SERVICE_ACCOUNT"], "kordex-agent")
        self.assertEqual(env["KORDEX_ADMISSION_SERVICE_NAME"], "kordex-operator-admission")

        cluster_role = next(obj for obj in objects if obj.get("kind") == "ClusterRole" and any(rule.get("resources") == ["validatingwebhookconfigurations"] for rule in obj.get("rules", [])))
        config_read = next(rule for rule in cluster_role["rules"] if rule.get("resources") == ["validatingwebhookconfigurations"])
        self.assertEqual(config_read["resourceNames"], ["kordex-registration-recovery"])
        self.assertEqual(config_read["verbs"], ["get"])
        namespaced_role = next(obj for obj in objects if obj.get("kind") == "Role" and obj.get("metadata", {}).get("name") == "kordex-operator")
        endpoint_read = next(rule for rule in namespaced_role["rules"] if rule.get("resources") == ["endpoints"])
        self.assertEqual(endpoint_read["resourceNames"], ["kordex-operator-admission"])
        self.assertEqual(endpoint_read["verbs"], ["get"])
        agent_render = subprocess.run([
            self.helm, "template", "kordex", "deployments/helm/kordex-agent", "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example", "--set", "clusterID=80bd80f9-f097-4474-86f4-b80986fd5423",
            "--set", "enrollmentSecretName=enrollment", "--set", "maintenance.enabled=true",
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(agent_render.returncode, 0, agent_render.stderr)
        agent_objects = documents(agent_render.stdout)
        connection_lease = next(obj for obj in agent_objects if obj.get("kind") == "Lease" and obj.get("metadata", {}).get("name") == "kordex-hub-connection")
        self.assertNotIn("holderIdentity", connection_lease.get("spec", {}), "Helm must install only an unowned initial Lease")
        self.assertEqual(connection_lease["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
        agent_role = next(obj for obj in agent_objects if obj.get("kind") == "Role" and obj.get("metadata", {}).get("name") == "kordex-agent")
        lease_rule = next(rule for rule in agent_role["rules"] if rule.get("apiGroups") == ["coordination.k8s.io"] and "kordex-hub-connection" in rule.get("resourceNames", []))
        self.assertEqual(set(lease_rule["verbs"]), {"get", "update"})

        smoke_render = subprocess.run([
            self.helm, "template", "smoke", "deployments/helm/kordex-operator",
            "--kube-version", "1.30.0", "--namespace", "smoke-system",
            "--set", "clusterID=80bd80f9-f097-4474-86f4-b80986fd5423",
            "--set", "hubPublicKeysConfigMap=kordex-hub-trust",
            "--set-string", "registrationRecoveryAdmission.caBundle=TEST_CA_PEM",
            "--show-only", "templates/registration-lease-admission.yaml",
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(smoke_render.returncode, 0, smoke_render.stderr)
        smoke_objects = documents(smoke_render.stdout)
        smoke_service = next(obj for obj in smoke_objects if obj.get("kind") == "Service")
        smoke_webhook = next(obj for obj in smoke_objects if obj.get("kind") == "ValidatingWebhookConfiguration")
        self.assertEqual(smoke_service["metadata"]["name"], "smoke-operator-admission")
        self.assertEqual(smoke_webhook["webhooks"][0]["clientConfig"]["service"]["name"], smoke_service["metadata"]["name"])

        unsupported = subprocess.run(args[:args.index("--kube-version")] + ["--kube-version", "1.29.0"] + args[args.index("--kube-version") + 2:], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(unsupported.returncode, 0, "chart rendered below the supported API-server capability version")
        disabled = subprocess.run(args + ["--set", "registrationRecoveryAdmission.enabled=false"], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(disabled.returncode, 0, "chart allowed the registration Lease admission boundary to be disabled")

    def test_kustomize_packs_same_narrow_boundary_and_required_tls_mount(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / "deployments" / "kustomize"
            shutil.copytree(ROOT / "deployments/kustomize", copy)
            (copy / "overlays/self-managed/keys.json").write_text('{"keys":[]}', encoding="utf-8")
            rendered = subprocess.run([self.kubectl, "kustomize", str(copy / "overlays/self-managed")], cwd=ROOT, capture_output=True, text=True)
            bootstrap_lease = yaml.safe_load(
                (copy / "bootstrap" / "connection-lease.yaml").read_text(encoding="utf-8")
            )
            customer_docs = (copy / "README.md").read_text(encoding="utf-8")
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        objects = documents(rendered.stdout)
        webhook_config = next(obj for obj in objects if obj.get("kind") == "ValidatingWebhookConfiguration" and obj.get("metadata", {}).get("name") == "kordex-registration-recovery")
        webhook = webhook_config["webhooks"][0]
        self.assertEqual(webhook["failurePolicy"], "Fail")
        self.assertEqual({item["name"] for item in webhook["matchConditions"]}, {"kordex-namespace", "connection-lease-name"})
        self.assertEqual(webhook["clientConfig"]["caBundle"], "", "unpatched empty trust must leave API admission closed")
        self.assertEqual(webhook["rules"][0]["resources"], ["leases"])
        connection_leases = [
            obj for obj in objects
            if obj.get("kind") == "Lease"
            and obj.get("metadata", {}).get("name") == "kordex-hub-connection"
        ]
        self.assertEqual(
            connection_leases, [],
            "normal Kustomize overlays must not own the runtime-managed connection Lease",
        )
        self.assertEqual(bootstrap_lease.get("apiVersion"), "coordination.k8s.io/v1")
        self.assertEqual(bootstrap_lease.get("kind"), "Lease")
        self.assertEqual(bootstrap_lease.get("metadata", {}).get("name"), "kordex-hub-connection")
        self.assertEqual(bootstrap_lease.get("metadata", {}).get("namespace"), "kordex-system")
        self.assertNotIn("spec", bootstrap_lease, "bootstrap Lease must start unowned")
        bootstrap_annotations = bootstrap_lease["metadata"].get("annotations", {})
        self.assertEqual(bootstrap_annotations.get("helm.sh/resource-policy"), "keep")
        self.assertEqual(bootstrap_annotations.get("argocd.argoproj.io/sync-options"), "Prune=false")
        self.assertEqual(bootstrap_annotations.get("kustomize.toolkit.fluxcd.io/prune"), "disabled")
        self.assertIn("kubectl create -f deployments/kustomize/bootstrap/connection-lease.yaml", customer_docs)
        self.assertIn("skip Lease creation when it already exists", customer_docs)
        deployment = next(obj for obj in objects if obj.get("kind") == "Deployment" and obj.get("metadata", {}).get("name") == "kordex-operator")
        pod_spec = deployment["spec"]["template"]["spec"]
        admission_volume = next(volume for volume in pod_spec["volumes"] if volume["name"] == "k3s-admission-tls")
        self.assertFalse(admission_volume["secret"].get("optional", True))
        self.assertEqual({item["key"] for item in admission_volume["secret"]["items"]}, {"ca.crt", "tls.crt", "tls.key"})
        self.assertEqual(pod_spec["serviceAccountName"], "kordex-operator")
        agent_role = next(obj for obj in objects if obj.get("kind") == "Role" and obj.get("metadata", {}).get("name") == "kordex-agent")
        lease_rule = next(rule for rule in agent_role["rules"] if rule.get("apiGroups") == ["coordination.k8s.io"] and "kordex-hub-connection" in rule.get("resourceNames", []))
        self.assertEqual(set(lease_rule["verbs"]), {"get", "update"})


class MaintenanceSmokeLeaseFixture(unittest.TestCase):
    def test_connection_lease_fixture_uses_retained_helm_bootstrap_hooks(self) -> None:
        source = MAINTENANCE_SMOKE.read_text(encoding="utf-8")
        self.assertNotIn("templates/connection-lease.yaml", source)
        self.assertIn("def helm_agent_release(release, maintenance_enabled", source)
        self.assertIn("helm_agent_release('smoke', False)", source)
        self.assertIn("command([helm, 'get', 'hooks'", source)
        self.assertIn("('Lease', 'kordex-hub-connection')", source)
        self.assertIn("retained bootstrap resources as hooks", source)
        self.assertIn("retained bootstrap state leaked into the normal Helm release manifest", source)


class MaintenanceSmokePolling(unittest.TestCase):
    def test_wait_for_retries_unwrapped_socket_read_timeout(self) -> None:
        source = MAINTENANCE_SMOKE.read_text(encoding="utf-8")
        tree = ast.parse(source)
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "wait_for"
        )

        class FakeTime:
            now = 0.0

            @classmethod
            def monotonic(cls) -> float:
                return cls.now

            @classmethod
            def sleep(cls, seconds: float) -> None:
                cls.now += seconds

        namespace = {"time": FakeTime, "processes": [], "urllib": urllib}
        isolated = ast.Module(body=[function], type_ignores=[])
        exec(compile(isolated, str(MAINTENANCE_SMOKE), "exec"), namespace)

        attempts = 0

        def check() -> str | None:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise TimeoutError("HTTP response body stalled during transient apiserver delay")
            return "maintenance checkpoint reconciled"

        result = namespace["wait_for"](check, timeout=5)
        self.assertEqual(result, "maintenance checkpoint reconciled")
        self.assertEqual(attempts, 2)


if __name__ == "__main__":
    unittest.main()
