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
                by_kind = {d["kind"]: d for d in docs}
                self.assertEqual(set(by_kind), {"Deployment", "Service", "NetworkPolicy"})

                dep = by_kind["Deployment"]
                self.assertEqual(dep["metadata"]["name"], expected_app)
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
                for vm in container["volumeMounts"]:
                    self.assertIs(vm["readOnly"], True)

                netpol = by_kind["NetworkPolicy"]
                self.assertEqual(set(netpol["spec"]["policyTypes"]), {"Ingress", "Egress"})
                egress_ports = {
                    p["port"]
                    for rule in netpol["spec"]["egress"]
                    for p in rule.get("ports", [])
                }
                self.assertEqual(egress_ports, {5432, 53})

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
            self.assertEqual(len(app_services), 1)
            _, svc = app_services[0]
            self.assertIs(svc["read_only"], True)
            self.assertEqual(svc["cap_drop"], ["ALL"])
            self.assertIn("no-new-privileges:true", svc["security_opt"])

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
                self.assertRegex(res.stderr, re.compile(r"database URL is required", re.IGNORECASE))


if __name__ == "__main__":
    unittest.main()
