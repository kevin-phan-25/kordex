"""Real Kustomize (kubectl kustomize) + Helm + Compose + Fail-Closed Binary Deployment Tests (§7)."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
PRIVATE_REG = "oci-mirror.enclave.local:5000"


class TestM3TrustAndReplayDeployments(unittest.TestCase):
    def test_kubectl_kustomize_renders_hardened_trust_state_and_replay_registry_overlays(self) -> None:
        kubectl = shutil.which("kubectl")
        if kubectl is None:
            self.skipTest("kubectl not installed")

        for comp_name, image_name, expected_app in (
            ("trust-state", "kordex/trust-state", "kordex-trust-state"),
            ("replay-registry", "kordex/replay-registry", "kordex-replay-registry"),
        ):
            with self.subTest(component=comp_name), tempfile.TemporaryDirectory(prefix=f"kordex-kust-{comp_name}-") as td:
                overlay = Path(td) / "overlay"
                overlay.mkdir()
                comp_dst = Path(td) / "component"
                shutil.copytree(REPO_ROOT / "deployments" / "kustomize" / "components" / comp_name, comp_dst)
                digest = "a" * 64 if comp_name == "trust-state" else "b" * 64
                (overlay / "kustomization.yaml").write_text(
                    "\n".join(
                        [
                            "apiVersion: kustomize.config.k8s.io/v1beta1",
                            "kind: Kustomization",
                            "namespace: kordex-trust-system",
                            "components:",
                            "  - ../component",
                            "images:",
                            f"  - name: {image_name}",
                            f"    newName: {PRIVATE_REG}/{image_name}",
                            f"    digest: sha256:{digest}",
                            "",
                        ]
                    ),
                    encoding="utf-8",
                )
                rendered = subprocess.run(
                    [kubectl, "kustomize", str(overlay)],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
                docs = [d for d in yaml.safe_load_all(rendered) if d]
                expected_kinds = {"Deployment", "Service", "NetworkPolicy"}
                if comp_name == "trust-state":
                    expected_kinds.add("ServiceAccount")
                self.assertEqual({d["kind"] for d in docs}, expected_kinds)

                deployments = [d for d in docs if d["kind"] == "Deployment"]
                expected_deployments = {expected_app}
                if comp_name == "trust-state":
                    expected_deployments.add("kordex-recovery-signer")
                self.assertEqual({d["metadata"]["name"] for d in deployments}, expected_deployments)

                dep = next(d for d in deployments if d["metadata"]["name"] == expected_app)
                self.assertGreaterEqual(dep["spec"]["replicas"], 2)
                pod_spec = dep["spec"]["template"]["spec"]
                self.assertIs(pod_spec["automountServiceAccountToken"], False)
                self.assertIs(pod_spec["securityContext"]["runAsNonRoot"], True)
                self.assertEqual(pod_spec["securityContext"]["runAsUser"], 65532)
                container = pod_spec["containers"][0]
                self.assertEqual(container["image"], f"{PRIVATE_REG}/{image_name}@sha256:{digest}")
                self.assertIs(container["securityContext"]["readOnlyRootFilesystem"], True)
                self.assertIs(container["securityContext"]["allowPrivilegeEscalation"], False)
                self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])
                self.assertEqual(container["livenessProbe"]["httpGet"]["path"], "/healthz")
                self.assertEqual(container["readinessProbe"]["httpGet"]["path"], "/readyz")
                self.assertIn("--allow-projected-secret-key", container["args"])
                if comp_name == "replay-registry":
                    self.assertIn(
                        "--authorization-policy-file=/var/run/kordex-replay-registry/authz/policy.json",
                        container["args"],
                    )
                    authz_volume = next(v for v in pod_spec["volumes"] if v["name"] == "authz-policy")
                    self.assertEqual(
                        authz_volume["configMap"]["name"],
                        "REPLACE_WITH_REPLAY_REGISTRY_AUTHORIZATION_POLICY_CONFIGMAP",
                    )
                for vm in container["volumeMounts"]:
                    self.assertIs(vm["readOnly"], True)

                netpol = next(
                    d for d in docs
                    if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == expected_app
                )
                self.assertEqual(set(netpol["spec"]["policyTypes"]), {"Ingress", "Egress"})
                egress_ports = {
                    p["port"]
                    for rule in netpol["spec"]["egress"]
                    for p in rule.get("ports", [])
                }
                expected_egress_ports = {5432, 53, 8444, 8446} if comp_name == "trust-state" else {5432, 53}
                self.assertEqual(egress_ports, expected_egress_ports)

    def test_helm_charts_enforce_digest_pinning_pdb_probes_and_non_universal_networkpolicy(self) -> None:
        helm = shutil.which("helm")
        for chart_name, required_template_tokens in (
            (
                "kordex-trust-state",
                (
                    "^sha256:[a-f0-9]{64}$",
                    "0.0.0.0/0",
                    "runAsNonRoot: true",
                    "readOnlyRootFilesystem: true",
                    "/healthz",
                    "/readyz",
                    "PodDisruptionBudget",
                ),
            ),
            (
                "kordex-replay-registry",
                (
                    "^sha256:[a-f0-9]{64}$",
                    "0.0.0.0/0",
                    "runAsNonRoot: true",
                    "readOnlyRootFilesystem: true",
                    "/healthz",
                    "/readyz",
                    "PodDisruptionBudget",
                    "recoveryFloorConfigMapName",
                    "recoveryWitnessBindingConfigMapName",
                    "checkpointAuthorityKeySecretName",
                    "recoveryWitnessCIDRs",
                    "config.authorizationPolicyConfigMapName with explicit namespace/action grants is mandatory",
                    "--authorization-policy-file=/var/run/kordex-replay-registry/authz/policy.json",
                ),
            ),
        ):
            chart_dir = REPO_ROOT / "deployments" / "helm" / chart_name
            with self.subTest(chart=chart_name):
                chart_meta = yaml.safe_load((chart_dir / "Chart.yaml").read_text(encoding="utf-8"))
                values = yaml.safe_load((chart_dir / "values.yaml").read_text(encoding="utf-8"))
                self.assertEqual(chart_meta["name"], chart_name)
                self.assertGreaterEqual(values["replicas"], 2)
                self.assertEqual(values["image"]["digest"], "")
                self.assertTrue(values["podDisruptionBudget"]["enabled"])
                self.assertGreaterEqual(values["podDisruptionBudget"]["minAvailable"], 1)

                combined = "\n".join(
                    p.read_text(encoding="utf-8") for p in sorted((chart_dir / "templates").glob("*"))
                )
                for tok in required_template_tokens:
                    self.assertIn(tok, combined, f"{chart_name} templates missing {tok!r}")

                if helm is not None:
                    subprocess.run([helm, "lint", str(chart_dir)], check=True, capture_output=True)

    def test_compose_manifests_are_valid_yaml_and_hardened(self) -> None:
        for fname in ("compose.trust-services.yaml", "compose.replay-registry.yaml"):
            path = REPO_ROOT / "deployments" / "local" / fname
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertIn("services", doc)
            app_services = [
                (name, svc) for name, svc in doc["services"].items() if name.startswith("kordex-")
            ]
            expected_services = (
                {"kordex-trust-state", "kordex-recovery-signer"}
                if fname == "compose.trust-services.yaml"
                else {"kordex-replay-registry"}
            )
            self.assertEqual({name for name, _ in app_services}, expected_services)
            for _, svc in app_services:
                self.assertIs(svc["read_only"], True)
                self.assertEqual(svc["cap_drop"], ["ALL"])
                self.assertIn("no-new-privileges:true", svc["security_opt"])
            if fname == "compose.replay-registry.yaml":
                svc = dict(app_services)["kordex-replay-registry"]
                self.assertIn(
                    "--authorization-policy-file=/var/run/kordex-replay-registry/authorization-policy.json",
                    svc["command"],
                )

    def test_compiled_binaries_fail_closed_on_missing_required_credentials_or_config(self) -> None:
        if shutil.which("go") is None:
            self.skipTest("go not installed")
        with tempfile.TemporaryDirectory(prefix="kordex-failclosed-bin-") as td:
            root = Path(td)
            for cmd_name in ("kordex-trust-state", "kordex-replay-registry"):
                bin_path = root / cmd_name
                subprocess.run(
                    ["go", "build", "-C", str(REPO_ROOT / "control-plane"), "-o", str(bin_path), f"./cmd/{cmd_name}"],
                    check=True,
                )
                # Starting without database URL / TLS / signing keys must exit non-zero immediately.
                clean_env = {"PATH": os.environ.get("PATH", "")}
                res = subprocess.run([str(bin_path)], env=clean_env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, f"{cmd_name} unexpectedly succeeded with empty config")
                expected = r"authorization-policy-file is mandatory" if cmd_name == "kordex-replay-registry" else r"database URL is required"
                self.assertRegex(res.stderr, re.compile(expected, re.IGNORECASE))


if __name__ == "__main__":
    unittest.main()
