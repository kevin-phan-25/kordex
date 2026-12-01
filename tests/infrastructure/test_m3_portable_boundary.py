"""Deterministic core-vs-provider architectural boundary tests (M3-PORTABLE-BOUNDARY-AGY-001).

Proves that Kordex's portable Go core, trust-state service, replay registry, installable
Python adapters, and provider-neutral qualification scripts contain zero mandatory cloud
SDK imports, cloud metadata endpoints, or cloud CLI couplings.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]

PORTABLE_GO_ROOTS = (
    REPO_ROOT / "api",
    REPO_ROOT / "control-plane",
    REPO_ROOT / "agent",
    REPO_ROOT / "operator",
    REPO_ROOT / "integrations" / "agentrelay",
    REPO_ROOT / "integrations" / "cmd",
)

FORBIDDEN_GO_IMPORTS = (
    "cloud.google.com/go",
    "google.golang.org/api",
    "github.com/aws/aws-sdk-go",
    "github.com/Azure/azure-sdk-for-go",
)

FORBIDDEN_GO_RUNTIME_TOKENS = (
    "metadata.google.internal",
    "169.254.169.254",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
    "artifactregistry.googleapis.com",
)

PORTABLE_PYTHON_FILES = (
    REPO_ROOT / "integrations" / "m3-trust-state-adapter" / "src" / "kordex_m3_trust_state_adapter" / "client.py",
    REPO_ROOT / "integrations" / "m3-trust-state-adapter" / "src" / "kordex_m3_trust_state_adapter" / "entrypoint.py",
    REPO_ROOT / "integrations" / "m3-replay-registry-adapter" / "src" / "kordex_m3_replay_registry_adapter" / "client.py",
    REPO_ROOT / "scripts" / "m3_host_inventory.py",
    REPO_ROOT / "scripts" / "m3_bounded_fault_harness.py",
    REPO_ROOT / "scripts" / "verify_m3_airgap_runtime.py",
    REPO_ROOT / "scripts" / "m3_customer_trust.py",
    REPO_ROOT / "scripts" / "m3_trust_state.py",
    REPO_ROOT / "scripts" / "m3_trust_state_conformance.py",
    REPO_ROOT / "scripts" / "run_m3_trust_state_conformance.py",
    REPO_ROOT / "scripts" / "m3_replay_registry_conformance.py",
)

FORBIDDEN_PY_IMPORT_PREFIXES = (
    "google.cloud",
    "google.auth",
    "googleapiclient",
    "boto3",
    "botocore",
    "azure",
)

FORBIDDEN_PY_TOKENS = (
    "gcloud",
    "gsutil",
    "metadata.google.internal",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
)

GO_IMPORT_RE = re.compile(r'"([^"]+)"')


ISOLATED_GO_PROVIDER_ADAPTERS = (
    REPO_ROOT / "operator" / "internal" / "provider",
)


class TestM3PortableArchitectureBoundary(unittest.TestCase):
    def test_portable_go_modules_have_no_cloud_sdk_or_metadata_dependencies(self) -> None:
        checked = 0
        for root in PORTABLE_GO_ROOTS:
            if not root.exists():
                continue
            for go_file in sorted(root.rglob("*.go")):
                if go_file.name.endswith("_test.go"):
                    continue
                checked += 1
                text = go_file.read_text(encoding="utf-8")
                # No Go module anywhere may depend on vendor cloud SDKs.
                for bad_imp in FORBIDDEN_GO_IMPORTS:
                    self.assertNotIn(bad_imp, text, f"forbidden cloud SDK import {bad_imp!r} in {go_file}")
                # Cloud metadata/service endpoints are forbidden outside isolated provider adapters.
                in_provider_adapter = any(go_file.resolve().is_relative_to(p.resolve()) for p in ISOLATED_GO_PROVIDER_ADAPTERS)
                if not in_provider_adapter:
                    for bad_tok in FORBIDDEN_GO_RUNTIME_TOKENS:
                        self.assertNotIn(bad_tok, text, f"forbidden cloud endpoint {bad_tok!r} in {go_file}")
            for mod_file in sorted(root.rglob("go.mod")):
                text = mod_file.read_text(encoding="utf-8")
                for bad_imp in FORBIDDEN_GO_IMPORTS:
                    self.assertNotIn(bad_imp, text, f"forbidden cloud SDK in {mod_file}: {bad_imp!r}")
        self.assertGreater(checked, 20, "expected to scan portable Go source files")

        # Self-managed host-upgrade packages must never import cloud provider adapters.
        host_upgrade_dir = REPO_ROOT / "operator" / "internal" / "hostupgrade"
        if host_upgrade_dir.exists():
            for go_file in sorted(host_upgrade_dir.rglob("*.go")):
                text = go_file.read_text(encoding="utf-8")
                self.assertNotIn("internal/provider/", text, f"hostupgrade must remain provider-neutral: {go_file}")

    def test_portable_python_core_and_adapters_have_no_cloud_sdks_or_gcloud(self) -> None:
        for py_file in PORTABLE_PYTHON_FILES:
            self.assertTrue(py_file.is_file(), f"missing portable Python module: {py_file}")
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for prefix in FORBIDDEN_PY_IMPORT_PREFIXES:
                            self.assertFalse(
                                alias.name == prefix or alias.name.startswith(prefix + "."),
                                f"forbidden cloud import {alias.name!r} in {py_file}",
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    for prefix in FORBIDDEN_PY_IMPORT_PREFIXES:
                        self.assertFalse(
                            node.module == prefix or node.module.startswith(prefix + "."),
                            f"forbidden cloud import {node.module!r} in {py_file}",
                        )
            for token in FORBIDDEN_PY_TOKENS:
                # Allow metadata.google.internal ONLY inside m3_host_inventory's explicit rejection list.
                if py_file.name == "m3_host_inventory.py" and token == "metadata.google.internal":
                    continue
                self.assertNotIn(token, source, f"forbidden cloud token {token!r} in {py_file}")

    def test_portable_helm_and_kustomize_trust_services_have_no_cloud_annotations_or_images(self) -> None:
        manifest_roots = (
            REPO_ROOT / "deployments" / "helm" / "kordex-trust-state",
            REPO_ROOT / "deployments" / "helm" / "kordex-replay-registry",
            REPO_ROOT / "deployments" / "kustomize" / "components" / "trust-state",
            REPO_ROOT / "deployments" / "kustomize" / "components" / "replay-registry",
            REPO_ROOT / "deployments" / "local" / "compose.trust-services.yaml",
            REPO_ROOT / "deployments" / "local" / "compose.replay-registry.yaml",
        )
        forbidden = (
            "iam.gke.io",
            "cloud.google.com",
            "eks.amazonaws.com",
            "azure.workload.identity",
            "pkg.dev",
            "storage.googleapis.com",
        )
        for path in manifest_roots:
            files = [path] if path.is_file() else sorted(path.rglob("*.yaml"))
            self.assertTrue(files, f"no manifests found in {path}")
            for f in files:
                text = f.read_text(encoding="utf-8")
                for tok in forbidden:
                    self.assertNotIn(tok, text, f"cloud-specific coupling {tok!r} in portable manifest {f}")


if __name__ == "__main__":
    unittest.main()
