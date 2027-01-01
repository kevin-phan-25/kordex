#!/usr/bin/env python3
"""Compare the shared workload contract rendered by Helm and Kustomize."""

from __future__ import annotations

import os
import json
import shutil
import subprocess
import tempfile
import unittest
from copy import deepcopy
from decimal import Decimal
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
CLUSTER_ID = "80bd80f9-f097-4474-86f4-b80986fd5423"


def documents(rendered: str) -> list[dict[str, Any]]:
    return [item for item in yaml.safe_load_all(rendered) if isinstance(item, dict)]


def run(command: list[str]) -> str:
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"command failed: {' '.join(command)}\n{result.stderr}")
    return result.stdout


def deployment_components(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for item in items:
        if item.get("kind") != "Deployment":
            continue
        containers = item.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
        if len(containers) != 1:
            continue
        name = containers[0].get("name")
        if name in {"api", "scheduler", "dashboard", "agent", "operator"}:
            if name in found:
                raise ValueError(f"duplicate {name} Deployment")
            found[name] = item
    return found


def proxy_env(container: dict[str, Any]) -> dict[str, dict[str, Any]]:
    names = {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"}
    return {item.get("name"): item for item in container.get("env", []) if item.get("name") in names}


def env_values(container: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item.get("name"): item for item in container.get("env", [])}


def cpu_quantity(value: Any) -> Decimal:
    raw = str(value)
    if raw.endswith("m"):
        return Decimal(raw[:-1]) / Decimal(1000)
    return Decimal(raw)


def memory_quantity(value: Any) -> Decimal:
    raw = str(value)
    for suffix, multiplier in (("Ki", 2**10), ("Mi", 2**20), ("Gi", 2**30),
                               ("Ti", 2**40), ("K", 10**3), ("M", 10**6),
                               ("G", 10**9), ("T", 10**12)):
        if raw.endswith(suffix):
            return Decimal(raw[:-len(suffix)]) * multiplier
    return Decimal(raw)


def canonical_resources(resources: dict[str, Any] | None) -> dict[str, dict[str, Decimal]]:
    result: dict[str, dict[str, Decimal]] = {}
    for direction, quantities in (resources or {}).items():
        result[direction] = {}
        for name, value in quantities.items():
            result[direction][name] = cpu_quantity(value) if name == "cpu" else memory_quantity(value)
    return result


def canonical_probe(probe: dict[str, Any] | None) -> tuple[Any, ...] | None:
    if not probe:
        return None
    get = probe.get("httpGet")
    if not get:
        raise ValueError("deployment parity requires HTTP probes")
    return (
        get.get("path"), get.get("port"), get.get("scheme", "HTTP"),
        probe.get("initialDelaySeconds", 0), probe.get("periodSeconds", 10),
        probe.get("timeoutSeconds", 1), probe.get("successThreshold", 1),
        probe.get("failureThreshold", 3),
    )


def canonical_ports(container: dict[str, Any]) -> tuple[tuple[str, int, str], ...]:
    # Metrics exposure is separately configurable in Helm; compare only the
    # shared application and health ports here.
    shared = {"http", "health"}
    ports = [port for port in container.get("ports", []) if port.get("name") in shared]
    return tuple(sorted(
        (port.get("name", ""), int(port["containerPort"]), port.get("protocol", "TCP"))
        for port in ports
    ))


def canonical_affinity(
    pod: dict[str, Any], pod_labels: dict[str, str], component: str
) -> tuple[int, str] | None:
    terms = pod.get("affinity", {}).get("podAntiAffinity", {}).get(
        "preferredDuringSchedulingIgnoredDuringExecution", [])
    if not terms:
        return None
    for term in terms:
        affinity_term = term.get("podAffinityTerm", {})
        selector = affinity_term.get("labelSelector", {}).get("matchLabels", {})
        if (affinity_term.get("topologyKey") == "kubernetes.io/hostname"
                and term.get("weight") == 100
                and selector
                and all(pod_labels.get(key) == value for key, value in selector.items())):
            return (term["weight"], affinity_term["topologyKey"])
    raise AssertionError(f"{component} has no preferred self anti-affinity by hostname")


def selected_component(selector: dict[str, str], workloads: dict[str, dict[str, Any]]) -> str:
    matches = []
    for component, deployment in workloads.items():
        labels = deployment["spec"]["template"].get("metadata", {}).get("labels", {})
        if selector and all(labels.get(key) == value for key, value in selector.items()):
            matches.append(component)
    if len(matches) != 1:
        raise AssertionError(f"selector must identify one deployment, found {matches}: {selector}")
    return matches[0]


def canonical_services(objects: list[dict[str, Any]], workloads: dict[str, dict[str, Any]]) -> dict[str, tuple[Any, ...]]:
    result = {}
    for item in objects:
        if item.get("kind") != "Service":
            continue
        spec = item.get("spec", {})
        component = selected_component(spec.get("selector", {}), workloads)
        ports = tuple(sorted(
            (port.get("name", ""), int(port["port"]), port.get("targetPort", port["port"]),
             port.get("protocol", "TCP"))
            for port in spec.get("ports", [])
        ))
        result[component] = (spec.get("type", "ClusterIP"), ports)
    return result


def canonical_pdbs(objects: list[dict[str, Any]], workloads: dict[str, dict[str, Any]]) -> dict[str, tuple[Any, Any]]:
    result = {}
    for item in objects:
        if item.get("kind") != "PodDisruptionBudget":
            continue
        spec = item.get("spec", {})
        component = selected_component(spec.get("selector", {}).get("matchLabels", {}), workloads)
        result[component] = (spec.get("minAvailable"), spec.get("maxUnavailable"))
    return result


def canonical_workload(deployment: dict[str, Any], component: str) -> dict[str, Any]:
    spec = deployment["spec"]
    pod = spec["template"]["spec"]
    pod_labels = deployment["spec"]["template"].get("metadata", {}).get("labels", {})
    container = next(item for item in pod["containers"] if item.get("name") == component)
    return {
        "replicas": spec.get("replicas", 1),
        "podSecurityContext": pod.get("securityContext", {}),
        "automountServiceAccountToken": pod.get("automountServiceAccountToken", True),
        "terminationGracePeriodSeconds": pod.get("terminationGracePeriodSeconds", 30),
        "containerSecurityContext": container.get("securityContext", {}),
        "resources": canonical_resources(container.get("resources")),
        "imageTag": container.get("image", "").rsplit(":", 1)[-1],
        "ports": canonical_ports(container),
        "imagePullPolicy": container.get("imagePullPolicy", "IfNotPresent"),
        "startupProbe": canonical_probe(container.get("startupProbe")),
        "readinessProbe": canonical_probe(container.get("readinessProbe")),
        "livenessProbe": canonical_probe(container.get("livenessProbe")),
        "affinity": canonical_affinity(pod, pod_labels, component),
    }


def assert_shared_contract_requirements(
    case: unittest.TestCase, component: str, contract: dict[str, Any]
) -> None:
    expected_replicas = 2 if component in {"api", "scheduler", "dashboard"} else 1
    case.assertEqual(contract["replicas"], expected_replicas)
    pod_security = contract["podSecurityContext"]
    case.assertIs(pod_security.get("runAsNonRoot"), True)
    case.assertEqual(pod_security.get("runAsUser"), 65532)
    case.assertEqual(pod_security.get("runAsGroup"), 65532)
    case.assertEqual(pod_security.get("seccompProfile", {}).get("type"), "RuntimeDefault")
    container_security = contract["containerSecurityContext"]
    case.assertIs(container_security.get("readOnlyRootFilesystem"), True)
    case.assertIs(container_security.get("allowPrivilegeEscalation"), False)
    case.assertIn("ALL", container_security.get("capabilities", {}).get("drop", []))
    case.assertIn("cpu", contract["resources"].get("requests", {}))
    case.assertIn("memory", contract["resources"].get("requests", {}))
    case.assertIn("memory", contract["resources"].get("limits", {}))
    expected_image_tags = {
        "api": "0.8.0",
        "scheduler": "0.8.0",
        "dashboard": "0.8.0",
        "agent": "0.4.0",
        "operator": "0.4.0",
    }
    case.assertEqual(contract["imageTag"], expected_image_tags[component])
    expected_ports = {
        "api": (("http", 8080, "TCP"),),
        "scheduler": (("health", 8081, "TCP"),),
        "dashboard": (("http", 3000, "TCP"),),
        "agent": (("health", 8081, "TCP"),),
        "operator": (("health", 8081, "TCP"),),
    }
    case.assertEqual(contract["ports"], expected_ports[component])
    expected_paths = {
        "api": ("/healthz", "/readyz", "/healthz"),
        "scheduler": ("/healthz", "/readyz", "/healthz"),
        "dashboard": ("/login", "/login", "/login"),
        "agent": ("/healthz", "/readyz", "/healthz"),
        "operator": (None, "/readyz", "/healthz"),
    }
    for field, path in zip(("startupProbe", "readinessProbe", "livenessProbe"), expected_paths[component]):
        probe = contract[field]
        if path is None:
            case.assertIsNone(probe)
            continue
        case.assertIsNotNone(probe)
        case.assertEqual(probe[0], path)
        case.assertEqual(probe[1], "health" if component in {"scheduler", "agent", "operator"} else "http")
    if component in {"api", "scheduler", "dashboard"}:
        case.assertEqual(contract["affinity"], (100, "kubernetes.io/hostname"))


def render_spoke_kustomize(kubectl: str, *, overlay: str = "self-managed", maintenance: bool = False,
                           private_ca: bool = False, outbound_proxy: bool = False,
                           namespace: str | None = None) -> str:
    with tempfile.TemporaryDirectory() as temp:
        target_root = Path(temp) / "kustomize"
        source_root = ROOT / "deployments/kustomize"
        relatives = ["base", "components/agent", "components/agent-maintenance",
                     "components/agent-recovery-ledger",
                     "components/agent-outbound-proxy", "components/operator-outbound-proxy",
                     "components/operator", "components/private-management-ca",
                     "overlays/observe", "overlays/observe-logs", "overlays/gke-inventory",
                     "overlays/self-managed", "overlays/self-managed-private-ca",
                     "overlays/self-managed-production", "overlays/self-managed-restricted-egress",
                     "overlays/gke-fleet"]
        for relative in relatives:
            source = source_root / relative
            target = target_root / relative
            if not source.exists():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, target, ignore=lambda _directory, names: {"keys.json"} & set(names))
        for keys_overlay in ("self-managed", "gke-fleet"):
            (target_root / f"overlays/{keys_overlay}/keys.json").write_text(
                '{"test-key":"public-test-key-only"}\n', encoding="utf-8")
        config_overlay = overlay if overlay in {"self-managed", "gke-fleet"} else "self-managed"
        agent_settings = target_root / f"overlays/{config_overlay}/agent-settings.patch.yaml"
        cluster_id = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
        managed_id = "a9fa8677-6480-4581-8cde-949b6577eb5c"
        agent_data = agent_settings.read_text(encoding="utf-8").replace(
            "clusterID: REPLACE_WITH_REGISTERED_CLUSTER_UUID",
            f"clusterID: {cluster_id}",
        )
        if overlay == "self-managed":
            agent_data = agent_data.replace(
                "managedClusterID: REPLACE_WITH_REGISTERED_CLUSTER_UUID",
                f"managedClusterID: {managed_id}",
            )
        if maintenance:
            agent_data = agent_data.replace('maintenanceEnabled: "false"', 'maintenanceEnabled: "true"')
        agent_settings.write_text(agent_data, encoding="utf-8")
        if config_overlay in {"self-managed", "gke-fleet"}:
            operator_settings = target_root / "overlays/self-managed/operator-settings.patch.yaml"
            if config_overlay == "gke-fleet":
                operator_settings = target_root / "overlays/gke-fleet/operator-settings.patch.yaml"
            operator_data = operator_settings.read_text(encoding="utf-8").replace(
                "clusterID: REPLACE_WITH_REGISTERED_CLUSTER_UUID",
                f"clusterID: {managed_id}\n  registrationID: {cluster_id}" if config_overlay == "self-managed"
                else f"clusterID: {cluster_id}",
            )
            operator_settings.write_text(operator_data, encoding="utf-8")
        manifest = target_root / f"overlays/{overlay}/kustomization.yaml"
        if maintenance or namespace or outbound_proxy:
            rendered = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            if maintenance and "../../components/agent-maintenance" not in rendered.get("components", []):
                rendered.setdefault("components", []).append("../../components/agent-maintenance")
            if outbound_proxy:
                for component in ("agent-outbound-proxy", "operator-outbound-proxy"):
                    reference = f"../../components/{component}"
                    if reference not in rendered.get("components", []):
                        rendered.setdefault("components", []).append(reference)
            if namespace:
                rendered["namespace"] = namespace
            manifest.write_text(yaml.safe_dump(rendered, sort_keys=False), encoding="utf-8")
        target = target_root / ("overlays/self-managed-private-ca" if private_ca else f"overlays/{overlay}")
        return run([kubectl, "kustomize", str(target)])


def render_hub_kustomize_with_proxy(kubectl: str) -> str:
    with tempfile.TemporaryDirectory() as temp:
        target = Path(temp) / "hub"
        shutil.copytree(ROOT / "deployments/kustomize/hub", target)
        manifest = target / "overlays/self-hosted/kustomization.yaml"
        rendered = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        rendered.setdefault("components", []).append("../../components/outbound-proxy")
        manifest.write_text(yaml.safe_dump(rendered, sort_keys=False), encoding="utf-8")
        return run([kubectl, "kustomize", str(target / "overlays/self-hosted")])


class DeploymentParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.helm = os.environ.get("HELM", "helm")
        cls.kubectl = os.environ.get("KUBECTL", "kubectl")
        try:
            run([cls.helm, "version", "--short"])
            run([cls.kubectl, "version", "--client", "-o", "json"])
        except (FileNotFoundError, RuntimeError) as error:
            raise unittest.SkipTest(f"Helm and kubectl are required for deployment parity: {error}")

        cp = run([
            cls.helm, "template", "kordex-prod", "deployments/helm/kordex-control-plane",
            "--namespace", "kordex-management",
            "--set", "credentialsSecretName=kordex-hub-credentials",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.audience=kordex",
            "--set", "imagePullSecrets[0].name=kordex-registry",
        ])
        cp_otel = run([
            cls.helm, "template", "kordex-prod", "deployments/helm/kordex-control-plane",
            "--namespace", "kordex-management",
            "--set", "credentialsSecretName=kordex-hub-credentials",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.audience=kordex",
            "--set", "telemetry.otlpEndpoint=https://otel.example:4318/v1/traces",
        ])
        dashboard = run([
            cls.helm, "template", "kordex-dashboard", "deployments/helm/kordex-dashboard",
            "--namespace", "kordex-management",
            "--set", "image.repository=kordex/dashboard",
            "--set", "imagePullSecrets[0].name=kordex-registry",
            "--set", "dashboardURL=https://dashboard.example",
            "--set", "apiURL=https://api.example",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.clientID=kordex",
            "--set", "oidc.secretName=kordex-dashboard-identity",
        ])
        agent = run([
            cls.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
        ])
        agent_otel = run([
            cls.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
            "--set", "telemetry.otlpEndpoint=https://otel.example:4318/v1/traces",
        ])
        operator = run([
            cls.helm, "template", "kordex-operator", "deployments/helm/kordex-operator",
            "--kube-version", "1.30.0",
            "--namespace", "kordex-system",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "hubPublicKeysConfigMap=kordex-hub-trust",
            "--set-string", "registrationRecoveryAdmission.caBundle=TEST_CA_PEM",
        ])
        operator_otel = run([
            cls.helm, "template", "kordex-operator", "deployments/helm/kordex-operator",
            "--kube-version", "1.30.0",
            "--namespace", "kordex-system",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "hubPublicKeysConfigMap=kordex-hub-trust",
            "--set-string", "registrationRecoveryAdmission.caBundle=TEST_CA_PEM",
            "--set", "telemetry.otlpEndpoint=https://otel.example:4318/v1/traces",
        ])
        replacement_agent = run([
            cls.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", "clusterID=a9fa8677-6480-4581-8cde-949b6577eb5c",
            "--set", "registrationID=b597ba54-6730-4ca4-add3-5ab7374fb1ed",
            "--set", "enrollmentSecretName=kordex-enrollment",
        ])
        replacement_operator = run([
            cls.helm, "template", "kordex-operator", "deployments/helm/kordex-operator",
            "--kube-version", "1.30.0",
            "--namespace", "kordex-system",
            "--set", "clusterID=a9fa8677-6480-4581-8cde-949b6577eb5c",
            "--set", "registrationID=b597ba54-6730-4ca4-add3-5ab7374fb1ed",
            "--set", "hubPublicKeysConfigMap=kordex-hub-trust",
            "--set-string", "registrationRecoveryAdmission.caBundle=TEST_CA_PEM",
        ])
        helm_agent_gitops = run([
            cls.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
            "--set", "connectionLeaseBootstrap.enabled=false",
            "--set", "identitySecretBootstrap.enabled=false",
        ])
        cp_objects = documents(cp)
        cls.helm_otel_objects = documents(cp_otel)
        dashboard_objects = documents(dashboard)
        agent_objects = documents(agent)
        cls.helm_agent_otel_objects = documents(agent_otel)
        operator_objects = documents(operator)
        cls.helm_operator_otel_objects = documents(operator_otel)
        cls.helm_replacement_agent_objects = documents(replacement_agent)
        cls.helm_agent_gitops_objects = documents(helm_agent_gitops)
        if any(item.get("kind") == "Secret" and
               item.get("metadata", {}).get("name") == "kordex-agent-identity"
               for item in cls.helm_agent_gitops_objects):
            raise AssertionError("GitOps Helm rendering must not repeatedly render the identity bootstrap Secret")
        if any(item.get("kind") == "Lease" and
               item.get("metadata", {}).get("name") == "kordex-hub-connection"
               for item in cls.helm_agent_gitops_objects):
            raise AssertionError("GitOps Helm rendering must not render the runtime-owned connection Lease")
        cls.helm_replacement_operator_objects = documents(replacement_operator)
        cls.helm_objects = {
            "control-plane": cp_objects,
            "dashboard": dashboard_objects,
            "agent": agent_objects,
            "operator": operator_objects,
        }
        cls.helm_workloads = {
            "api": deployment_components(cp_objects)["api"],
            "scheduler": deployment_components(cp_objects)["scheduler"],
            "dashboard": deployment_components(dashboard_objects)["dashboard"],
            "agent": deployment_components(agent_objects)["agent"],
            "operator": deployment_components(operator_objects)["operator"],
        }
        cls.kustom_hub = documents(run([
            cls.kubectl, "kustomize", "deployments/kustomize/hub/overlays/self-hosted"]))
        cls.kustom_observe = documents(run([
            cls.kubectl, "kustomize", "deployments/kustomize/overlays/observe"]))
        cls.kustom_observe_logs = documents(run([
            cls.kubectl, "kustomize", "deployments/kustomize/overlays/observe-logs"]))
        cls.kustom_gke_inventory = documents(run([
            cls.kubectl, "kustomize", "deployments/kustomize/overlays/gke-inventory"]))
        cls.kustom_spoke = documents(render_spoke_kustomize(cls.kubectl))
        cls.kustom_maintenance_spoke = documents(
            render_spoke_kustomize(cls.kubectl, maintenance=True))
        cls.kustom_gke_fleet = documents(render_spoke_kustomize(cls.kubectl, overlay="gke-fleet"))
        cls.kustom_gke_production = documents(render_spoke_kustomize(
            cls.kubectl, overlay="self-managed-production"))
        cls.kustom_gke_restricted_egress = documents(render_spoke_kustomize(
            cls.kubectl, overlay="self-managed-restricted-egress"))
        cls.kustom_private_ca_spoke = documents(
            render_spoke_kustomize(cls.kubectl, private_ca=True))
        cls.kustom_workloads = {
            **deployment_components(cls.kustom_hub),
            **deployment_components(cls.kustom_spoke),
        }
        cls.helm_hub_objects = cp_objects + dashboard_objects
        cls.helm_hub_workloads = {
            "api": cls.helm_workloads["api"],
            "scheduler": cls.helm_workloads["scheduler"],
            "dashboard": cls.helm_workloads["dashboard"],
        }
        cls.kustom_hub_workloads = {
            component: cls.kustom_workloads[component]
            for component in ("api", "scheduler", "dashboard")
        }

    def test_shared_workload_contract_matches(self) -> None:
        for component in ("api", "scheduler", "dashboard", "agent", "operator"):
            with self.subTest(component=component):
                helm = canonical_workload(self.helm_workloads[component], component)
                kustomize = canonical_workload(self.kustom_workloads[component], component)
                assert_shared_contract_requirements(self, component, helm)
                assert_shared_contract_requirements(self, component, kustomize)
                self.assertEqual(kustomize, helm)

    def test_terminal_receipt_api_rollout_does_not_mix_protocol_versions(self) -> None:
        for name, deployment in (
            ("Helm API", self.helm_workloads["api"]),
            ("Kustomize API", self.kustom_workloads["api"]),
        ):
            with self.subTest(deployment=name):
                self.assertEqual(deployment["spec"].get("strategy"), {"type": "Recreate"})

        # The protocol constraint applies to terminal-report validation only;
        # leave the independent scheduler's existing availability behavior intact.
        self.assertNotEqual(
            self.helm_workloads["scheduler"]["spec"].get("strategy", {}).get("type"),
            "Recreate",
        )
        self.assertNotEqual(
            self.kustom_workloads["scheduler"]["spec"].get("strategy", {}).get("type"),
            "Recreate",
        )

    def test_gke_lab_postgres_identity_is_image_specific_and_configurable(self) -> None:
        overlay = ROOT / "deployments/kustomize/hub/overlays/gke-private-lab"
        rendered = documents(run([self.kubectl, "kustomize", str(overlay)]))
        postgres = next(item for item in rendered
                        if item.get("kind") == "StatefulSet"
                        and item.get("metadata", {}).get("name") == "kordex-postgres")
        pod_spec = postgres["spec"]["template"]["spec"]
        security = pod_spec["securityContext"]
        self.assertTrue(security["runAsNonRoot"])
        self.assertEqual((security["runAsUser"], security["runAsGroup"], security["fsGroup"]),
                         (999, 999, 999))
        self.assertEqual(security["fsGroupChangePolicy"], "OnRootMismatch")
        self.assertIn("@sha256:", pod_spec["containers"][0]["image"])
        self.assertEqual(postgres["spec"]["volumeClaimTemplates"][0]["metadata"]["name"], "data")

        # Kustomize's image-specific patch is the supported operator override point.
        with tempfile.TemporaryDirectory(prefix="kordex-postgres-identity-") as temp:
            copied = Path(temp) / "overlay"
            shutil.copytree(overlay, copied)
            lock = json.loads((ROOT / "scripts/quickstart-images.lock.json").read_text(encoding="utf-8"))
            locked_alpine_image = lock["images"]["postgres"]["reference"]
            kustomization_path = copied / "kustomization.yaml"
            kustomization = yaml.safe_load(kustomization_path.read_text(encoding="utf-8"))
            postgres_image = next(row for row in kustomization["images"]
                                  if row["name"] == "docker.io/library/postgres")
            postgres_image["newName"], digest = locked_alpine_image.split("@", 1)
            postgres_image.pop("digest", None)
            postgres_image["digest"] = digest
            kustomization_path.write_text(yaml.safe_dump(kustomization, sort_keys=False), encoding="utf-8")
            patch = copied / "postgres-security-context.patch.yaml"
            patch.write_text(patch.read_text(encoding="utf-8").replace("999", "70"), encoding="utf-8")
            variant = documents(run([self.kubectl, "kustomize", str(copied)]))
            alpine_postgres = next(item for item in variant
                                   if item.get("kind") == "StatefulSet"
                                   and item.get("metadata", {}).get("name") == "kordex-postgres")
            alpine_security = alpine_postgres["spec"]["template"]["spec"]["securityContext"]
            self.assertEqual(alpine_postgres["spec"]["template"]["spec"]["containers"][0]["image"],
                             locked_alpine_image)
            self.assertTrue(alpine_security["runAsNonRoot"])
            self.assertEqual((alpine_security["runAsUser"], alpine_security["runAsGroup"],
                              alpine_security["fsGroup"]), (70, 70, 70))
            self.assertEqual(alpine_security["fsGroupChangePolicy"], "OnRootMismatch")
            self.assertEqual(alpine_postgres["spec"]["volumeClaimTemplates"],
                             postgres["spec"]["volumeClaimTemplates"])

            # For CSI drivers that do not apply fsGroup, retain non-root
            # process identity and render the documented pre-provisioned-volume
            # form without ownership-changing fields.
            no_fs_group = Path(temp) / "no-fs-group"
            shutil.copytree(overlay, no_fs_group)
            no_fs_group_patch = no_fs_group / "postgres-security-context.patch.yaml"
            no_fs_group_doc = yaml.safe_load(no_fs_group_patch.read_text(encoding="utf-8"))
            no_fs_group_security = no_fs_group_doc["spec"]["template"]["spec"]["securityContext"]
            no_fs_group_security.pop("fsGroup")
            no_fs_group_security.pop("fsGroupChangePolicy")
            no_fs_group_patch.write_text(yaml.safe_dump(no_fs_group_doc, sort_keys=False), encoding="utf-8")
            no_fs_group_render = documents(run([self.kubectl, "kustomize", str(no_fs_group)]))
            no_fs_group_postgres = next(item for item in no_fs_group_render
                                        if item.get("kind") == "StatefulSet"
                                        and item.get("metadata", {}).get("name") == "kordex-postgres")
            no_fs_group_pod_security = no_fs_group_postgres["spec"]["template"]["spec"]["securityContext"]
            self.assertTrue(no_fs_group_pod_security["runAsNonRoot"])
            self.assertEqual((no_fs_group_pod_security["runAsUser"], no_fs_group_pod_security["runAsGroup"]),
                             (999, 999))
            self.assertNotIn("fsGroup", no_fs_group_pod_security)
            self.assertNotIn("fsGroupChangePolicy", no_fs_group_pod_security)

        # The production Helm profile owns no database pod; it binds to the
        # customer's database through the existing credentials Secret contract.
        helm_database_workloads = [item for item in self.helm_objects["control-plane"]
                                   if item.get("kind") in {"Deployment", "StatefulSet"}
                                   and "postgres" in str(item.get("metadata", {}).get("name", "")).lower()]
        self.assertEqual(helm_database_workloads, [])
        helm_values = yaml.safe_load(
            (ROOT / "deployments/helm/kordex-control-plane/values.yaml").read_text(encoding="utf-8")
        )
        self.assertIn("credentialsSecretName", helm_values)

    def test_management_services_and_disruption_budgets_match(self) -> None:
        helm_services = canonical_services(self.helm_hub_objects, self.helm_hub_workloads)
        kustom_services = canonical_services(self.kustom_hub, self.kustom_hub_workloads)
        self.assertEqual(set(helm_services), {"api", "dashboard"})
        self.assertEqual(helm_services, kustom_services)
        helm_pdbs = canonical_pdbs(self.helm_hub_objects, self.helm_hub_workloads)
        kustom_pdbs = canonical_pdbs(self.kustom_hub, self.kustom_hub_workloads)
        self.assertEqual(helm_pdbs, {"api": (1, None), "scheduler": (1, None), "dashboard": (1, None)})
        self.assertEqual(helm_pdbs, kustom_pdbs)

    def test_chart_app_versions_match_rendered_runtime_images(self) -> None:
        chart_components = {
            "api": "control-plane",
            "scheduler": "control-plane",
            "dashboard": "dashboard",
            "agent": "agent",
            "operator": "operator",
        }
        for component, chart in chart_components.items():
            with self.subTest(component=component):
                chart_path = ROOT / "deployments/helm" / f"kordex-{chart}" / "Chart.yaml"
                metadata = yaml.safe_load(chart_path.read_text(encoding="utf-8"))
                image = canonical_workload(self.helm_workloads[component], component)["imageTag"]
                self.assertEqual(metadata["appVersion"], image)

    def test_outbound_proxy_is_opt_in_and_helm_kustomize_secret_contract_matches(self) -> None:
        expected_keys = {
            "HTTP_PROXY": "http-proxy",
            "HTTPS_PROXY": "https-proxy",
            "NO_PROXY": "no-proxy",
        }

        def assert_secret_proxy(container: dict[str, Any]) -> None:
            env = proxy_env(container)
            self.assertEqual(set(env), set(expected_keys))
            self.assertEqual(env_values(container)["KORDEX_PROXY_REQUIRED"].get("value"), "true")
            for name, key in expected_keys.items():
                with self.subTest(variable=name):
                    reference = env[name]["valueFrom"]["secretKeyRef"]
                    self.assertEqual(reference["name"], "kordex-outbound-proxy")
                    self.assertEqual(reference["key"], key)
                    self.assertIsNot(reference.get("optional", False), True)

        for workloads in (self.helm_workloads, self.kustom_workloads):
            for component in ("api", "scheduler", "agent", "operator"):
                container = workloads[component]["spec"]["template"]["spec"]["containers"][0]
                self.assertFalse(proxy_env(container))
                self.assertNotIn("KORDEX_PROXY_REQUIRED", env_values(container))

        cp = documents(run([
            self.helm, "template", "kordex-prod", "deployments/helm/kordex-control-plane",
            "--namespace", "kordex-management",
            "--set", "credentialsSecretName=kordex-hub-credentials",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.audience=kordex",
            "--set", "proxy.secretName=kordex-outbound-proxy",
        ]))
        agent = documents(run([
            self.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
            "--set", "proxy.secretName=kordex-outbound-proxy",
        ]))
        operator = documents(run([
            self.helm, "template", "kordex-operator", "deployments/helm/kordex-operator",
            "--kube-version", "1.30.0",
            "--namespace", "kordex-system",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "hubPublicKeysConfigMap=kordex-hub-trust",
            "--set-string", "registrationRecoveryAdmission.caBundle=TEST_CA_PEM",
            "--set", "proxy.secretName=kordex-outbound-proxy",
        ]))
        for items, names in ((cp, ("api", "scheduler")), (agent, ("agent",)), (operator, ("operator",))):
            workloads = deployment_components(items)
            for name in names:
                with self.subTest(renderer="Helm", component=name):
                    container = workloads[name]["spec"]["template"]["spec"]["containers"][0]
                    assert_secret_proxy(container)

        kustom_hub = documents(render_hub_kustomize_with_proxy(self.kubectl))
        hub_workloads = deployment_components(kustom_hub)
        kustom_spoke = documents(render_spoke_kustomize(self.kubectl, outbound_proxy=True))
        spoke_workloads = deployment_components(kustom_spoke)
        for workloads, names in ((hub_workloads, ("api", "scheduler")),
                                 (spoke_workloads, ("agent", "operator"))):
            for name in names:
                with self.subTest(renderer="Kustomize", component=name):
                    container = workloads[name]["spec"]["template"]["spec"]["containers"][0]
                    assert_secret_proxy(container)

    def test_namespace_and_customer_ca_configuration_are_semantically_available(self) -> None:
        hub_ca = documents(run([
            self.helm, "template", "kordex-prod", "deployments/helm/kordex-control-plane",
            "--namespace", "kordex-management",
            "--set", "credentialsSecretName=kordex-hub-credentials",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.audience=kordex",
            "--set", "caSecretName=customer-management-ca",
        ]))
        dashboard_ca = documents(run([
            self.helm, "template", "kordex-dashboard", "deployments/helm/kordex-dashboard",
            "--namespace", "kordex-management",
            "--set", "image.repository=kordex/dashboard",
            "--set", "dashboardURL=https://dashboard.example",
            "--set", "apiURL=https://api.example",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.clientID=kordex",
            "--set", "oidc.secretName=kordex-dashboard-identity",
            "--set", "caSecretName=customer-management-ca",
        ]))
        for workload in [item for item in hub_ca if item.get("kind") == "Deployment"]:
            container = workload["spec"]["template"]["spec"]["containers"][0]
            self.assertIn({"name": "SSL_CERT_FILE", "value": "/var/run/kordex-ca/ca.crt"},
                          container["env"])
            self.assertTrue(any(volume.get("secret", {}).get("secretName")
                                == "customer-management-ca"
                                for volume in workload["spec"]["template"]["spec"]["volumes"]))
        migration = next(item for item in hub_ca if item.get("kind") == "Job")
        migration_container = migration["spec"]["template"]["spec"]["containers"][0]
        self.assertIn({"name": "SSL_CERT_FILE", "value": "/var/run/kordex-ca/ca.crt"},
                      migration_container["env"])
        self.assertTrue(any(volume.get("secret", {}).get("secretName")
                            == "customer-management-ca"
                            for volume in migration["spec"]["template"]["spec"]["volumes"]))
        dashboard_deployment = next(item for item in dashboard_ca if item.get("kind") == "Deployment")
        dashboard_container = dashboard_deployment["spec"]["template"]["spec"]["containers"][0]
        self.assertIn({"name": "NODE_EXTRA_CA_CERTS", "value": "/var/run/kordex-ca/ca.crt"},
                      dashboard_container["env"])
        self.assertTrue(any(volume.get("secret", {}).get("secretName")
                            == "customer-management-ca"
                            for volume in dashboard_deployment["spec"]["template"]["spec"]["volumes"]))

        for workload in list(deployment_components(self.helm_objects["control-plane"]).values()) \
                + [self.helm_workloads["dashboard"]]:
            container = workload["spec"]["template"]["spec"]["containers"][0]
            self.assertFalse(any(env.get("name") in {"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"}
                                 for env in container.get("env", [])))

        helm_ca = documents(run([
            self.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "customer-kordex",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
            "--set", "caSecretName=customer-management-ca",
        ]))
        helm_ca_agent = next(item for item in helm_ca
                             if item.get("kind") == "Deployment")
        helm_env = helm_ca_agent["spec"]["template"]["spec"]["containers"][0]["env"]
        self.assertIn({"name": "KORDEX_CA_FILE", "value": "/var/run/kordex/ca/ca.crt"}, helm_env)
        helm_volumes = helm_ca_agent["spec"]["template"]["spec"]["volumes"]
        self.assertTrue(any(volume.get("secret", {}).get("secretName") == "customer-management-ca"
                            for volume in helm_volumes))
        kustom_agent = next(item for item in self.kustom_private_ca_spoke
                            if item.get("kind") == "Deployment")
        kustom_env = kustom_agent["spec"]["template"]["spec"]["containers"][0]["env"]
        self.assertIn({"name": "KORDEX_CA_FILE", "value": "/var/run/kordex/ca/ca.crt"}, kustom_env)
        self.assertTrue(any(volume.get("secret", {}).get("secretName") == "kordex-management-ca"
                            for volume in kustom_agent["spec"]["template"]["spec"]["volumes"]))
        helm_recovery_objects = documents(run([
            self.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
        ]))
        helm_agent_role = next(item for item in helm_recovery_objects
                               if item.get("kind") == "Role"
                               and any("registrationrecoveries" in rule.get("resources", [])
                                       for rule in item.get("rules", [])))
        helm_agent_binding = next(item for item in helm_recovery_objects
                                  if item.get("kind") == "RoleBinding"
                                  and item.get("roleRef", {}).get("name") == helm_agent_role["metadata"]["name"])
        self.assertEqual(helm_agent_binding["subjects"][0]["namespace"], "kordex-system")
        kustom_agent_role = next(item for item in self.kustom_spoke
                                 if item.get("kind") == "Role"
                                 and any("registrationrecoveries" in rule.get("resources", [])
                                         for rule in item.get("rules", [])))
        self.assertEqual(kustom_agent_role["metadata"]["namespace"], "kordex-system")
        custom_helm = documents(run([
            self.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "customer-kordex",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
        ]))
        custom_deployment = next(item for item in custom_helm
                                 if item.get("kind") == "Deployment")
        custom_role = next(item for item in custom_helm
                           if item.get("kind") == "Role"
                           and any("registrationrecoveries" in rule.get("resources", [])
                                   for rule in item.get("rules", [])))
        custom_binding = next(item for item in custom_helm
                              if item.get("kind") == "RoleBinding"
                              and item.get("roleRef", {}).get("name") == custom_role["metadata"]["name"])
        self.assertEqual(custom_binding["subjects"][0]["namespace"], "customer-kordex")
        self.assertEqual(kustom_agent["metadata"]["namespace"], "kordex-system")
        ledger_namespace = next(item for item in self.kustom_spoke
                                if item.get("kind") == "Namespace"
                                and item.get("metadata", {}).get("name") == "kordex-operations-ledger")
        self.assertEqual(ledger_namespace["metadata"]["name"], "kordex-operations-ledger")

    def test_private_registry_relocation_preserves_the_digest_pin(self) -> None:
        digest = "sha256:" + "a" * 64
        per_chart = {
            "control-plane": ["credentialsSecretName=kordex-hub-credentials",
                              "oidc.issuer=https://identity.example", "oidc.audience=kordex"],
            "dashboard": ["dashboardURL=https://dashboard.example", "apiURL=https://api.example",
                          "oidc.issuer=https://identity.example", "oidc.clientID=kordex",
                          "oidc.secretName=kordex-dashboard-identity"],
            "agent": ["controlPlaneURL=https://hub.example", f"clusterID={CLUSTER_ID}",
                      "enrollmentSecretName=kordex-enrollment"],
            "agent-relay": ["api.upstream=http://api.kordex-system.svc:8080",
                            "api.namespace=kordex-system", "tls.serverName=relay.example",
                            "tls.serverSecretName=relay-server", "tls.clientCASecretName=relay-client-ca",
                            "clientMappings[0].identity=spiffe://kordex.test/relay",
                            f"clientMappings[0].clusterId={CLUSTER_ID}",
                            "clientMappings[0].enabled=true", "networkPolicy.allowedCIDRs[0]=10.1.0.0/16"],
            "operator": [f"clusterID={CLUSTER_ID}", "hubPublicKeysConfigMap=kordex-hub-trust",
                         "registrationRecoveryAdmission.caBundle=TEST_CA_PEM"],
        }
        for component, settings in per_chart.items():
            with self.subTest(component=component):
                chart = f"deployments/helm/kordex-{component}"
                name = f"kordex-{component}"
                args = [self.helm, "template", name, chart, "--namespace", "kordex-system"]
                for setting in settings:
                    args += ["--set", setting]
                args += ["--set", f"image.repository=registry.customer.invalid/mirror/kordex-{component}",
                         "--set", f"image.digest={digest}", "--set", "image.requireDigest=true"]
                if component == "operator":
                    args += ["--kube-version", "1.30.0"]
                rendered = run(args)
                workloads = [item for item in documents(rendered)
                             if item.get("kind") in {"Deployment", "StatefulSet", "DaemonSet", "Job"}]
                images = [container["image"] for workload in workloads
                          for container in workload.get("spec", {}).get("template", {}).get(
                              "spec", {}).get("containers", [])]
                self.assertTrue(images, f"{component} rendered no image-bearing workload")
                self.assertTrue(all(image == f"registry.customer.invalid/mirror/kordex-{component}@{digest}"
                                    for image in images), images)
                no_digest = [item for item in args if item != f"image.digest={digest}"]
                no_digest += ["--set", "image.digest="]
                rejected = subprocess.run(no_digest, cwd=ROOT, capture_output=True, text=True)
                self.assertNotEqual(rejected.returncode, 0,
                                    f"{component} private registry relocation accepted an empty digest")

    def test_helm_and_kustomize_bootstrap_contract_is_documented(self) -> None:
        helm_readme = (ROOT / "deployments/helm/README.md").read_text(encoding="utf-8")
        self.assertIn("initial organization bootstrap remain deployment responsibilities", helm_readme)
        self.assertIn("connectionLeaseBootstrap.enabled=false", helm_readme)
        self.assertIn("identitySecretBootstrap.enabled=false", helm_readme)
        bootstrap = documents(run([
            self.kubectl, "kustomize", "deployments/kustomize/hub/overlays/self-hosted-bootstrap",
        ]))
        self.assertTrue(any(item.get("kind") == "Job"
                            and item.get("metadata", {}).get("name") == "kordex-first-organization"
                            for item in bootstrap))

    def test_agent_bootstrap_controls_require_boolean_values(self) -> None:
        for control in ("identitySecretBootstrap.enabled", "connectionLeaseBootstrap.enabled"):
            with self.subTest(control=control):
                result = subprocess.run([
                    self.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
                    "--namespace", "kordex-system",
                    "--set", "controlPlaneURL=https://hub.example",
                    "--set", f"clusterID={CLUSTER_ID}",
                    "--set", "enrollmentSecretName=kordex-enrollment",
                    "--set-string", f"{control}=not-a-boolean",
                ], cwd=ROOT, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0,
                    f"Helm should reject a non-boolean bootstrap control: {control}")

    def test_host_and_provider_upgrade_gates_remain_off(self) -> None:
        def resolved_env(objects: list[dict[str, Any]], component: str) -> dict[str, str]:
            deployment = deployment_components(objects).get(component)
            self.assertIsNotNone(deployment)
            pod = deployment["spec"]["template"]["spec"]
            config_maps = {item["metadata"]["name"]: item.get("data", {})
                           for item in objects if item.get("kind") == "ConfigMap"}
            values: dict[str, str] = {}
            for env in pod["containers"][0].get("env", []):
                if env["name"] not in {"KORDEX_ENABLE_HOST_UPGRADES", "KORDEX_ENABLE_GKE_UPGRADES", "KORDEX_ENABLE_MAINTENANCE"}:
                    continue
                if "value" in env:
                    values[env["name"]] = env["value"]
                else:
                    ref = env["valueFrom"]["configMapKeyRef"]
                    values[env["name"]] = config_maps[ref["name"]][ref["key"]]
            return values

        for objects in (self.helm_objects["operator"], self.kustom_spoke):
            values = resolved_env(objects, "operator")
            self.assertEqual(values, {
                "KORDEX_ENABLE_HOST_UPGRADES": "false",
                "KORDEX_ENABLE_GKE_UPGRADES": "false",
            })
        for objects in (self.helm_objects["agent"], self.kustom_spoke):
            values = resolved_env(objects, "agent")
            self.assertEqual(values.get("KORDEX_ENABLE_MAINTENANCE", "false"), "false")

    def test_manual_independent_approval_policy_has_helm_kustomize_parity(self) -> None:
        variable = "KORDEX_REQUIRE_INDEPENDENT_MANUAL_MAINTENANCE_APPROVAL"

        def resolved_policy(objects: list[dict[str, Any]]) -> str:
            config_maps = {item["metadata"]["name"]: item.get("data", {})
                           for item in objects if item.get("kind") == "ConfigMap"}
            candidates = [env for deployment in objects if deployment.get("kind") == "Deployment"
                          for container in deployment.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
                          for env in container.get("env", []) if env.get("name") == variable]
            if len(candidates) != 1:
                raise AssertionError(f"expected one API setting for {variable}, found {len(candidates)}")
            env = candidates[0]
            if "value" in env:
                return env["value"]
            reference = env["valueFrom"]["configMapKeyRef"]
            return config_maps[reference["name"]][reference["key"]]

        self.assertEqual(resolved_policy(self.helm_objects["control-plane"]), "false")
        self.assertEqual(resolved_policy(self.kustom_hub), "false")
        production_helm = documents(run([
            self.helm, "template", "kordex-prod", "deployments/helm/kordex-control-plane",
            "--values", "deployments/helm/kordex-control-plane/values-production.yaml",
            "--namespace", "kordex-management",
            "--set", "credentialsSecretName=kordex-hub-credentials",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.audience=kordex",
            "--set", "image.digest=sha256:" + "0" * 64,
        ]))
        self.assertEqual(resolved_policy(production_helm), "true")
        production_kustomize = documents(run([
            self.kubectl, "kustomize", "deployments/kustomize/hub/overlays/self-hosted-production",
        ]))
        self.assertEqual(resolved_policy(production_kustomize), "true")
        kustom_gke_lab = documents(run([
            self.kubectl, "kustomize", "deployments/kustomize/hub/overlays/gke-private-lab",
        ]))
        self.assertEqual(resolved_policy(kustom_gke_lab), "false")

        def render_kustomize_with_policy_enabled(overlay: str) -> list[dict[str, Any]]:
            with tempfile.TemporaryDirectory() as temp:
                target = Path(temp) / "hub"
                shutil.copytree(ROOT / "deployments/kustomize/hub", target)
                settings = (target / "base/settings.yaml" if overlay == "self-hosted"
                            else target / f"overlays/{overlay}/settings.yaml")
                before = settings.read_text(encoding="utf-8")
                after = before.replace(
                    'requireIndependentManualMaintenanceApproval: "false"',
                    'requireIndependentManualMaintenanceApproval: "true"',
                )
                if before == after:
                    raise AssertionError(f"{overlay} has no explicit manual approval setting")
                settings.write_text(after, encoding="utf-8")
                return documents(run([
                    self.kubectl, "kustomize", str(target / f"overlays/{overlay}"),
                ]))

        self.assertEqual(resolved_policy(render_kustomize_with_policy_enabled("self-hosted")), "true")
        self.assertEqual(resolved_policy(render_kustomize_with_policy_enabled("gke-private-lab")), "true")

        enabled_helm = documents(run([
            self.helm, "template", "kordex-prod", "deployments/helm/kordex-control-plane",
            "--namespace", "kordex-management",
            "--set", "credentialsSecretName=kordex-hub-credentials",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.audience=kordex",
            "--set", "maintenance.requireIndependentManualApproval=true",
        ]))
        self.assertEqual(resolved_policy(enabled_helm), "true")

    def test_registration_replacement_keeps_permanent_cluster_identity(self) -> None:
        def selected_env(objects: list[dict[str, Any]], component: str, names: set[str]) -> dict[str, str]:
            deployment = deployment_components(objects).get(component)
            self.assertIsNotNone(deployment)
            config_maps = {item["metadata"]["name"]: item.get("data", {})
                           for item in objects if item.get("kind") == "ConfigMap"}
            result: dict[str, str] = {}
            for env in deployment["spec"]["template"]["spec"]["containers"][0].get("env", []):
                if env["name"] not in names:
                    continue
                if "value" in env:
                    result[env["name"]] = env["value"]
                else:
                    reference = env["valueFrom"]["configMapKeyRef"]
                    result[env["name"]] = config_maps[reference["name"]][reference["key"]]
            return result

        expected_agent = {
            "KORDEX_CLUSTER_ID": "b597ba54-6730-4ca4-add3-5ab7374fb1ed",
            "KORDEX_MANAGED_CLUSTER_ID": "a9fa8677-6480-4581-8cde-949b6577eb5c",
        }
        expected_operator = {
            "KORDEX_CLUSTER_ID": "a9fa8677-6480-4581-8cde-949b6577eb5c",
            "KORDEX_REGISTRATION_ID": "b597ba54-6730-4ca4-add3-5ab7374fb1ed",
        }
        for name, objects in (("helm", self.helm_replacement_agent_objects), ("kustomize", self.kustom_spoke)):
            with self.subTest(deployment=name, component="agent"):
                self.assertEqual(selected_env(objects, "agent", set(expected_agent)), expected_agent)
        for name, objects in (("helm", self.helm_replacement_operator_objects), ("kustomize", self.kustom_spoke)):
            with self.subTest(deployment=name, component="operator"):
                self.assertEqual(selected_env(objects, "operator", set(expected_operator)), expected_operator)

    def test_agent_recovery_rbac_is_available_without_maintenance(self) -> None:
        def role_rules(objects: list[dict[str, Any]]) -> list[dict[str, Any]]:
            agent = next(item for item in objects if item.get("kind") == "Deployment"
                         and any(container.get("name") == "agent"
                                 for container in item.get("spec", {}).get("template", {})
                                 .get("spec", {}).get("containers", [])))
            sa_name = agent.get("spec", {}).get("template", {}).get("spec", {}).get("serviceAccountName", "default")
            sa_namespace = agent.get("metadata", {}).get("namespace", "kordex-system")
            roles = {(item.get("kind"), item.get("metadata", {}).get("namespace")
                      or (sa_namespace if item.get("kind") == "Role" else ""),
                      item.get("metadata", {}).get("name")): item
                     for item in objects if item.get("kind") in {"Role", "ClusterRole"}}
            effective = []
            for binding in objects:
                if binding.get("kind") not in {"RoleBinding", "ClusterRoleBinding"}:
                    continue
                binding_namespace = binding.get("metadata", {}).get("namespace", sa_namespace)
                if not any(subject.get("kind") == "ServiceAccount"
                           and subject.get("name") == sa_name
                           and subject.get("namespace", binding_namespace) == sa_namespace
                           for subject in binding.get("subjects", [])):
                    continue
                ref = binding.get("roleRef", {})
                role_namespace = binding_namespace if ref.get("kind") == "Role" else ""
                role = roles.get((ref.get("kind"), role_namespace, ref.get("name")))
                if role is None:
                    continue
                for rule in role.get("rules", []):
                    effective.append({**rule, "__namespace": role_namespace})
            return effective

        def verbs_for(rules: list[dict[str, Any]], api_group: str, resource: str,
                      resource_name: str | None = None, namespace: str | None = None) -> set[str]:
            return {
                verb
                for rule in rules
                if api_group in rule.get("apiGroups", []) and resource in rule.get("resources", [])
                and (namespace is None or rule.get("__namespace") in {namespace, ""})
                and (resource_name is None or not rule.get("resourceNames")
                     or resource_name in rule.get("resourceNames", []))
                for verb in rule.get("verbs", [])
            }

        read_only_profiles = (
            ("helm-disabled", self.helm_objects["agent"], {"kordex-agent-agent", "kordex-hub-connection", "kordex-operator-capabilities"}),
            ("kustomize-observe", self.kustom_observe, {"kordex-agent", "kordex-hub-connection", "kordex-operator-capabilities"}),
            ("kustomize-observe-logs", self.kustom_observe_logs,
             {"kordex-agent", "kordex-hub-connection", "kordex-operator-capabilities"}),
            ("kustomize-self-managed", self.kustom_spoke,
             {"kordex-agent", "kordex-hub-connection", "kordex-operator-capabilities"}),
            ("kustomize-self-managed-private-ca", self.kustom_private_ca_spoke,
             {"kordex-agent", "kordex-hub-connection", "kordex-operator-capabilities"}),
            ("kustomize-production", self.kustom_gke_production,
             {"kordex-agent", "kordex-hub-connection", "kordex-operator-capabilities"}),
            ("kustomize-restricted-egress", self.kustom_gke_restricted_egress,
             {"kordex-agent", "kordex-hub-connection", "kordex-operator-capabilities"}),
        )
        for deployment, objects, expected_lease_names in read_only_profiles:
            with self.subTest(deployment=deployment):
                rules = role_rules(objects)
                recovery_verbs = verbs_for(rules, "operations.kordex.local", "registrationrecoveries")
                self.assertEqual(recovery_verbs, {"get", "list", "create"})
                self.assertEqual(verbs_for(rules, "operations.kordex.local", "nodemaintenances"),
                                 {"get", "list"})
                lease_verbs = verbs_for(rules, "coordination.k8s.io", "leases",
                                        namespace="kordex-system")
                self.assertEqual(lease_verbs, {"get", "update"})
                lease_rules = [rule for rule in rules
                               if rule.get("__namespace") in {"kordex-system", ""}
                               and "coordination.k8s.io" in rule.get("apiGroups", [])
                               and "leases" in rule.get("resources", [])]
                self.assertTrue(lease_rules)
                self.assertTrue(all(rule.get("resourceNames") for rule in lease_rules),
                                "agent Lease permissions must remain name-scoped")
                self.assertEqual(
                    {name for rule in rules
                     if rule.get("__namespace") == "kordex-system"
                     if "coordination.k8s.io" in rule.get("apiGroups", [])
                     and "leases" in rule.get("resources", [])
                     for name in rule.get("resourceNames", [])},
                    expected_lease_names,
                )
                self.assertEqual(
                    verbs_for(rules, "operations.kordex.local", "maintenancepolicies"),
                    {"get", "list"},
                    "maintenance-disabled profiles may read but not mutate policy catalog entries",
                )
                self.assertEqual(
                    verbs_for(rules, "coordination.k8s.io", "leases", "kordex-operator-capabilities"),
                    {"get"}, "read-only capability reporting must only get the exact operator capability Lease",
                )
                ledger_rules = [rule for rule in rules
                                if rule.get("__namespace") == "kordex-operations-ledger"
                                and "coordination.k8s.io" in rule.get("apiGroups", [])
                                and "leases" in rule.get("resources", [])]
                ledger_access_required = deployment not in {
                    "kustomize-observe", "kustomize-observe-logs",
                }
                if ledger_access_required:
                    self.assertEqual(len(ledger_rules), 1,
                                     f"{deployment} must bind only the recovery-ledger Lease rule")
                    self.assertEqual(ledger_rules[0].get("resourceNames"),
                                     ["kordex-maintenance-cluster-slot"])
                    self.assertEqual(set(ledger_rules[0].get("verbs", [])), {"get"})
                    self.assertEqual(
                        verbs_for(rules, "coordination.k8s.io", "leases",
                                  "kordex-maintenance-cluster-slot",
                                  namespace="kordex-operations-ledger"), {"get"},
                        "registration recovery requires the exact read-only reservation Lease",
                    )
                    for action in ("list", "watch", "create", "update", "patch", "delete"):
                        self.assertEqual(
                            verbs_for(rules, "coordination.k8s.io", "leases",
                                      "kordex-maintenance-cluster-slot",
                                      namespace="kordex-operations-ledger") & {action}, set(),
                            f"{deployment} must not {action} the recovery ledger Lease",
                        )
                else:
                    self.assertEqual(ledger_rules, [],
                                     f"{deployment} must not bind recovery-ledger access")
                    self.assertEqual(verbs_for(rules, "coordination.k8s.io", "leases",
                                               "kordex-maintenance-cluster-slot",
                                               namespace="kordex-operations-ledger"), set())
                self.assertEqual(
                    verbs_for(rules, "coordination.k8s.io", "leases",
                              "some-unrelated-ledger-lease",
                              namespace="kordex-operations-ledger"), set(),
                    "the recovery ledger Role must not authorize unrelated Lease names",
                )
                if deployment.startswith("kustomize-"):
                    self.assertFalse(any(item.get("kind") == "Lease"
                                         and item.get("metadata", {}).get("name") == "kordex-hub-connection"
                                         for item in objects),
                                     f"{deployment} must not manage the runtime-owned connection Lease")
                    self.assertFalse(any(item.get("kind") == "Lease"
                                         and item.get("metadata", {}).get("name") == "kordex-agent"
                                         for item in objects),
                                     f"{deployment} must not repeatedly apply the one-time agent Lease bootstrap")
                    self.assertFalse(any(item.get("kind") == "Secret"
                                         and item.get("metadata", {}).get("name") == "kordex-agent-identity"
                                         for item in objects),
                                     f"{deployment} must not reapply agent-owned identity state")
                elif deployment == "helm-disabled":
                    bootstrap_lease = next(
                        (item for item in objects if item.get("kind") == "Lease"
                         and item.get("metadata", {}).get("name") == "kordex-agent-agent"), None)
                    self.assertIsNotNone(bootstrap_lease, f"{deployment} omitted its Lease bootstrap")
                    self.assertEqual(bootstrap_lease.get("spec", {}), {},
                                     f"{deployment} must start bootstrap Lease without an owner")

        identity_bootstrap = list(yaml.safe_load_all(
            (ROOT / "deployments/kustomize/components/agent/identity.yaml").read_text(encoding="utf-8")))
        self.assertTrue(any(item and item.get("kind") == "Secret"
                            and item.get("metadata", {}).get("name") == "kordex-agent-identity"
                            for item in identity_bootstrap),
                        "clean Kustomize installation must retain its explicit one-time identity bootstrap")
        agent_lease_bootstrap = next(
            item for item in identity_bootstrap if item and item.get("kind") == "Lease"
            and item.get("metadata", {}).get("name") == "kordex-agent")
        self.assertEqual(agent_lease_bootstrap.get("spec", {}), {})

        helm_bootstrap = next(item for item in self.helm_objects["agent"]
                              if item.get("kind") == "Lease"
                              and item.get("metadata", {}).get("name") == "kordex-hub-connection")
        self.assertEqual(helm_bootstrap.get("metadata", {}).get("annotations", {}).get("helm.sh/resource-policy"),
                         "keep", "fresh live Helm installation must retain the Lease outside later release ownership")
        self.assertFalse(any(item.get("kind") == "Lease"
                             and item.get("metadata", {}).get("name") == "kordex-hub-connection"
                             for item in self.helm_agent_gitops_objects),
                         "static/GitOps Helm render must be able to exclude the one-time Lease bootstrap")
        bootstrap_file = ROOT / "deployments/kustomize/bootstrap/connection-lease.yaml"
        self.assertTrue(bootstrap_file.is_file(), "Kustomize must package the one-time Lease bootstrap separately")
        bootstrap = yaml.safe_load(bootstrap_file.read_text(encoding="utf-8"))
        annotations = bootstrap.get("metadata", {}).get("annotations", {})
        self.assertEqual(annotations.get("argocd.argoproj.io/sync-options"), "Prune=false")
        self.assertEqual(annotations.get("kustomize.toolkit.fluxcd.io/prune"), "disabled")

        inventory_rules = role_rules(self.kustom_gke_inventory)
        self.assertEqual(verbs_for(inventory_rules, "operations.kordex.local", "nodemaintenances"), set())
        self.assertEqual(verbs_for(inventory_rules, "operations.kordex.local", "registrationrecoveries"), set())
        self.assertEqual(verbs_for(inventory_rules, "operations.kordex.local", "maintenancepolicies"), set())
        inventory_ledger_rules = [rule for rule in inventory_rules
                                  if rule.get("__namespace") == "kordex-operations-ledger"
                                  and "coordination.k8s.io" in rule.get("apiGroups", [])
                                  and "leases" in rule.get("resources", [])]
        self.assertEqual(inventory_ledger_rules, [],
                         "inventory-only GKE profile must not bind operations-ledger access")
        self.assertEqual(verbs_for(inventory_rules, "coordination.k8s.io", "leases", namespace="kordex-system"),
                         {"get", "update"})
        inventory_lease_names = {name for rule in inventory_rules
                                 if rule.get("__namespace") in {"kordex-system", ""}
                                 and "coordination.k8s.io" in rule.get("apiGroups", [])
                                 and "leases" in rule.get("resources", [])
                                 for name in rule.get("resourceNames", [])}
        self.assertEqual(inventory_lease_names, {"kordex-agent"})

        helm_rules = role_rules(self.helm_objects["agent"])
        self.assertEqual(verbs_for(helm_rules, "operations.kordex.local", "registrationrecoveries"),
                         {"get", "list", "create"})
        self.assertFalse(
            verbs_for(helm_rules, "operations.kordex.local", "registrationrecoveries")
            & {"update", "patch", "delete"},
            "agent recovery RBAC must not authorize editing or deleting recovery records",
        )

        maintenance_agent = documents(run([
            self.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
            "--set", "maintenance.enabled=true",
        ]))
        enabled_rules = role_rules(maintenance_agent)
        self.assertEqual(verbs_for(enabled_rules, "coordination.k8s.io", "leases",
                                   "kordex-operator-capabilities", namespace="kordex-system"), {"get"})
        self.assertEqual(
            verbs_for(enabled_rules, "operations.kordex.local", "registrationrecoveries"),
            {"get", "list", "create"},
        )
        self.assertEqual(verbs_for(enabled_rules, "operations.kordex.local", "nodemaintenances"),
                         {"get", "list", "create", "patch"})
        self.assertEqual(verbs_for(enabled_rules, "coordination.k8s.io", "leases",
                                   "kordex-maintenance-cluster-slot",
                                   namespace="kordex-operations-ledger"), {"get"})

        kustom_maintenance_rules = role_rules(self.kustom_maintenance_spoke)
        self.assertEqual(verbs_for(kustom_maintenance_rules, "coordination.k8s.io", "leases",
                                   "kordex-operator-capabilities", namespace="kordex-system"), {"get"})
        self.assertEqual(verbs_for(kustom_maintenance_rules, "operations.kordex.local", "maintenancepolicies"),
                         {"get", "list"})
        self.assertEqual(verbs_for(kustom_maintenance_rules, "operations.kordex.local", "nodemaintenances"),
                         {"get", "list", "create", "patch"})
        gke_fleet_rules = role_rules(self.kustom_gke_fleet)
        self.assertEqual(verbs_for(gke_fleet_rules, "operations.kordex.local", "maintenancepolicies"),
                         {"get", "list"})
        self.assertEqual(verbs_for(gke_fleet_rules, "operations.kordex.local", "nodemaintenances"),
                         {"get", "list", "create", "patch"})
        self.assertEqual(verbs_for(gke_fleet_rules, "coordination.k8s.io", "leases",
                                   "kordex-operator-capabilities", namespace="kordex-system"), {"get"})
        self.assertEqual(verbs_for(kustom_maintenance_rules, "coordination.k8s.io", "leases",
                                   "kordex-maintenance-cluster-slot",
                                   namespace="kordex-operations-ledger"), {"get"})
        self.assertEqual(verbs_for(gke_fleet_rules, "coordination.k8s.io", "leases",
                                   "kordex-maintenance-cluster-slot",
                                   namespace="kordex-operations-ledger"), {"get"})
        self.assertTrue(any(item.get("kind") == "Role"
                            and item.get("metadata", {}).get("name") == "kordex-agent-recovery-ledger"
                            for item in self.kustom_maintenance_spoke),
                        "explicit Kustomize maintenance enablement must include ledger access")

    def test_otlp_tracing_is_wired_to_api_and_scheduler_but_default_off(self) -> None:
        def endpoint(workload: dict[str, Any], objects: list[dict[str, Any]]) -> str:
            envs = workload["spec"]["template"]["spec"]["containers"][0].get("env", [])
            setting = next((item for item in envs if item.get("name") == "OTEL_EXPORTER_OTLP_ENDPOINT"), None)
            self.assertIsNotNone(setting, "OTLP endpoint must be configurable")
            if "value" in setting:
                return setting["value"]
            reference = setting["valueFrom"]["configMapKeyRef"]
            config_maps = {item["metadata"]["name"]: item.get("data", {})
                           for item in objects if item.get("kind") == "ConfigMap"}
            return config_maps[reference["name"]][reference["key"]]

        for component in ("api", "scheduler"):
            with self.subTest(component=component, deployment="helm"):
                self.assertEqual(endpoint(self.helm_hub_workloads[component], self.helm_hub_objects), "")
            with self.subTest(component=component, deployment="kustomize"):
                self.assertEqual(endpoint(self.kustom_hub_workloads[component], self.kustom_hub), "")
            with self.subTest(component=component, deployment="helm-configured"):
                workload = deployment_components(self.helm_otel_objects)[component]
                self.assertEqual(endpoint(workload, self.helm_otel_objects), "https://otel.example:4318/v1/traces")

        rejected = subprocess.run([
            self.helm, "template", "kordex-prod", "deployments/helm/kordex-control-plane",
            "--namespace", "kordex-management",
            "--set", "credentialsSecretName=kordex-hub-credentials",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.audience=kordex",
            "--set", "telemetry.otlpEndpoint=https://user:secret@otel.example:4318/v1/traces",
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0, "OTLP endpoint credentials must be rejected by chart schema")

    def test_operator_otlp_tracing_is_configurable_and_default_off(self) -> None:
        def endpoint(objects: list[dict[str, Any]]) -> str:
            deployment = deployment_components(objects)["operator"]
            envs = deployment["spec"]["template"]["spec"]["containers"][0].get("env", [])
            setting = next((item for item in envs if item.get("name") == "OTEL_EXPORTER_OTLP_ENDPOINT"), None)
            self.assertIsNotNone(setting, "operator OTLP endpoint must be configurable")
            if "value" in setting:
                return setting["value"]
            reference = setting["valueFrom"]["configMapKeyRef"]
            config_maps = {item["metadata"]["name"]: item.get("data", {})
                           for item in objects if item.get("kind") == "ConfigMap"}
            return config_maps[reference["name"]][reference["key"]]

        self.assertEqual(endpoint(self.helm_objects["operator"]), "")
        self.assertEqual(endpoint(self.kustom_spoke), "")
        self.assertEqual(endpoint(self.helm_operator_otel_objects), "https://otel.example:4318/v1/traces")
        configured_kustom = deepcopy(self.kustom_spoke)
        settings = next(item for item in configured_kustom
                        if item.get("kind") == "ConfigMap"
                        and item.get("metadata", {}).get("name") == "kordex-operator-settings")
        settings["data"]["otelExporterOtlpEndpoint"] = "https://otel.example:4318/v1/traces"
        self.assertEqual(endpoint(configured_kustom), "https://otel.example:4318/v1/traces")

        rejected = subprocess.run([
            self.helm, "template", "kordex-operator", "deployments/helm/kordex-operator",
            "--kube-version", "1.30.0",
            "--namespace", "kordex-system",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "hubPublicKeysConfigMap=kordex-hub-trust",
            "--set-string", "registrationRecoveryAdmission.caBundle=TEST_CA_PEM",
            "--set", "telemetry.otlpEndpoint=https://user:secret@otel.example:4318/v1/traces",
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0, "operator OTLP endpoint credentials must be rejected by chart schema")

    def test_agent_otlp_tracing_is_configurable_and_default_off(self) -> None:
        def endpoint(objects: list[dict[str, Any]]) -> str:
            deployment = deployment_components(objects)["agent"]
            envs = deployment["spec"]["template"]["spec"]["containers"][0].get("env", [])
            setting = next((item for item in envs if item.get("name") == "OTEL_EXPORTER_OTLP_ENDPOINT"), None)
            self.assertIsNotNone(setting, "agent OTLP endpoint must be configurable")
            if "value" in setting:
                return setting["value"]
            reference = setting["valueFrom"]["configMapKeyRef"]
            config_maps = {item["metadata"]["name"]: item.get("data", {})
                           for item in objects if item.get("kind") == "ConfigMap"}
            return config_maps[reference["name"]][reference["key"]]

        self.assertEqual(endpoint(self.helm_objects["agent"]), "")
        self.assertEqual(endpoint(self.kustom_spoke), "")
        self.assertEqual(endpoint(self.helm_agent_otel_objects), "https://otel.example:4318/v1/traces")
        configured_kustom = deepcopy(self.kustom_spoke)
        settings = next(item for item in configured_kustom
                        if item.get("kind") == "ConfigMap"
                        and item.get("metadata", {}).get("name") == "kordex-agent-settings")
        settings["data"]["otelExporterOtlpEndpoint"] = "https://otel.example:4318/v1/traces"
        self.assertEqual(endpoint(configured_kustom), "https://otel.example:4318/v1/traces")

        rejected = subprocess.run([
            self.helm, "template", "kordex-agent", "deployments/helm/kordex-agent",
            "--namespace", "kordex-system",
            "--set", "controlPlaneURL=https://hub.example",
            "--set", f"clusterID={CLUSTER_ID}",
            "--set", "enrollmentSecretName=kordex-enrollment",
            "--set", "telemetry.otlpEndpoint=https://user:secret@otel.example:4318/v1/traces",
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0, "agent OTLP endpoint credentials must be rejected by chart schema")

    def test_dashboard_outbound_proxy_is_optional_and_fails_closed_when_enabled(self) -> None:
        default_env = self.helm_workloads["dashboard"]["spec"]["template"]["spec"]["containers"][0].get("env", [])
        self.assertFalse(
            any(env.get("name") in {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "KORDEX_PROXY_REQUIRED"} for env in default_env),
            "ordinary dashboard Helm deployment must not emit proxy env vars by default",
        )
        default_kustom_env = self.kustom_hub_workloads["dashboard"]["spec"]["template"]["spec"]["containers"][0].get("env", [])
        self.assertFalse(
            any(env.get("name") in {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "KORDEX_PROXY_REQUIRED"} for env in default_kustom_env),
            "ordinary dashboard Kustomize deployment must not require a proxy Secret by default",
        )

        base_args = [
            self.helm, "template", "kordex-dashboard", "deployments/helm/kordex-dashboard",
            "--namespace", "kordex-management",
            "--set", "image.repository=kordex/dashboard",
            "--set", "dashboardURL=https://dashboard.example",
            "--set", "apiURL=https://api.example",
            "--set", "oidc.issuer=https://identity.example",
            "--set", "oidc.clientID=kordex",
            "--set", "oidc.secretName=kordex-dashboard-identity",
        ]

        secret_docs = documents(run(base_args + [
            "--set", "proxy.secretName=kordex-outbound-proxy",
        ]))
        secret_env = deployment_components(secret_docs)["dashboard"]["spec"]["template"]["spec"]["containers"][0]["env"]
        for env_name, key in [("HTTP_PROXY", "http-proxy"), ("HTTPS_PROXY", "https-proxy"), ("NO_PROXY", "no-proxy")]:
            entry = next((item for item in secret_env if item.get("name") == env_name), None)
            self.assertEqual(
                entry,
                {"name": env_name, "valueFrom": {"secretKeyRef": {"name": "kordex-outbound-proxy", "key": key}}},
                f"Helm {env_name} must be a required secretKeyRef (no optional: true)",
            )
            self.assertNotIn("optional", entry["valueFrom"]["secretKeyRef"])
        self.assertIn({"name": "KORDEX_PROXY_REQUIRED", "value": "true"}, secret_env)

        for bad_args, reason in [
            (["--set", "proxy.httpsProxy=http://proxy.corp.example:3128"], "inline proxy values"),
            (["--set", "proxy.httpProxy=http://user:secret@proxy.corp.example:3128"], "inline proxy credentials"),
            (["--set", "proxy.secretName=INVALID_SECRET_NAME"], "invalid Secret name"),
        ]:
            rejected = subprocess.run(base_args + bad_args, cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(rejected.returncode, 0, f"dashboard chart must reject {reason}")

        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "kustomize"
            shutil.copytree(ROOT / "deployments/kustomize/hub", target / "hub")
            overlay = target / "hub/overlays/dashboard-proxy-test"
            overlay.mkdir(parents=True)
            (overlay / "kustomization.yaml").write_text(
                "apiVersion: kustomize.config.k8s.io/v1beta1\n"
                "kind: Kustomization\n"
                "resources:\n"
                "  - ../self-hosted-production\n"
                "components:\n"
                "  - ../../components/dashboard-outbound-proxy\n",
                encoding="utf-8",
            )
            kustom_proxy_docs = documents(run([self.kubectl, "kustomize", str(overlay)]))
            kustom_proxy_env = deployment_components(kustom_proxy_docs)["dashboard"]["spec"]["template"]["spec"]["containers"][0]["env"]
            for env_name, key in [("HTTP_PROXY", "http-proxy"), ("HTTPS_PROXY", "https-proxy"), ("NO_PROXY", "no-proxy")]:
                entry = next((item for item in kustom_proxy_env if item.get("name") == env_name), None)
                self.assertEqual(
                    entry,
                    {"name": env_name, "valueFrom": {"secretKeyRef": {"name": "kordex-outbound-proxy", "key": key}}},
                    f"Kustomize {env_name} must be a required secretKeyRef (no optional: true)",
                )
                self.assertNotIn("optional", entry["valueFrom"]["secretKeyRef"])
            self.assertIn({"name": "KORDEX_PROXY_REQUIRED", "value": "true"}, kustom_proxy_env)


if __name__ == "__main__":
    unittest.main()
