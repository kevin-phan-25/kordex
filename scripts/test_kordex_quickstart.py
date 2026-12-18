#!/usr/bin/env python3
"""Unit tests for scripts/kordex_quickstart.py (covering all 7 reconciliation findings)."""

from __future__ import annotations

import argparse
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import scripts.kordex_quickstart as qs


class TestKordexQuickstart(unittest.TestCase):
    def test_unique_per_install_0600_secrets_no_shared_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            s1 = qs.generate_unique_install_secrets(Path(td1))
            s2 = qs.generate_unique_install_secrets(Path(td2))
            self.assertEqual(set(s1.keys()), set(s2.keys()))
            for k in s1:
                self.assertEqual(stat.S_IMODE(s1[k].stat().st_mode), 0o600)
                v1 = s1[k].read_text(encoding="utf-8").strip()
                v2 = s2[k].read_text(encoding="utf-8").strip()
                self.assertGreaterEqual(len(v1), 32)
                self.assertNotEqual(v1, v2)

    def test_quickstart_up_plan_enforces_safe_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plan = qs.build_quickstart_up_plan(
                kube_context="kind-kordex-eval",
                namespace="kordex-management",
                release_name="kordex",
                state_dir=Path(td),
            )
            self.assertFalse(plan.maintenance_enabled)
            self.assertTrue(plan.tls_verification_enabled)
            self.assertEqual(plan.cloud_resources_created, 0)
            self.assertEqual(plan.manual_credentials_handled, 0)
            self.assertEqual(plan.commands_required, 1)
            helm_step = [s for s in plan.steps if s["id"] == "qs-04-helm-hub-install"][0]
            self.assertIn("credentialsSecretName=kordex-hub-credentials", helm_step["command"])
            self.assertIn("maintenance.enabled=false", helm_step["command"])

    def test_connect_rejects_http_and_defaults_to_observer(self) -> None:
        with self.assertRaises(ValueError):
            qs.build_connect_plan(
                spoke_context="kind-spoke",
                hub_url="http://insecure.local",
                ca_cert=Path("/tmp/ca.crt"),
                cluster_name="spoke-1",
            )
        plan = qs.build_connect_plan(
            spoke_context="kind-spoke",
            hub_url="https://hub.local:32444",
            ca_cert=Path("/tmp/ca.crt"),
            cluster_name="spoke-1",
        )
        self.assertEqual(plan["profile"], "observer")
        self.assertFalse(plan["maintenanceEnabled"])
        self.assertFalse(plan["manualCertOrTokenCopy"])
        self.assertIn("controlPlaneURL=https://hub.local:32444", plan["command"])

    def test_uninstall_preserves_crds_and_propagates_failures(self) -> None:
        plan = qs.build_uninstall_plan(kube_context="kind-eval", namespace="kordex-management", release_name="kordex")
        self.assertTrue(plan["preservesCRDs"])
        self.assertEqual(plan["commands"][0][0:2], ["helm", "uninstall"])

        args = argparse.Namespace(kubeconfig=None, kube_context="kind-eval", namespace="kordex-qs", release_name="kordex", state_dir=None)
        # Non-zero helm failure MUST propagate (not silently swallowed)
        def failing_runner(cmd, **kwargs):
            return SimpleNamespace(returncode=1, stdout="", stderr="Error: Kubernetes cluster unreachable")

        with self.assertRaises(RuntimeError) as ctx:
            qs.execute_down(args, runner_fn=failing_runner)
        self.assertIn("helm uninstall", str(ctx.exception))

        # Explicit "release: not found" is idempotent
        def not_found_runner(cmd, **kwargs):
            if cmd[0] == "helm":
                return SimpleNamespace(returncode=1, stdout="", stderr="Error: uninstall: Release not loaded: kordex: release: not found")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        res = qs.execute_down(args, runner_fn=not_found_runner)
        self.assertTrue(res["uninstalled"])

    def test_target_cluster_identity_verification_rejects_mismatch_and_colocated(self) -> None:
        uid = qs.verify_target_cluster_identity(["kubectl"], expected_uid="uid-1", runner_fn=lambda _: "uid-1\n")
        self.assertEqual(uid, "uid-1")
        with self.assertRaises(RuntimeError):
            qs.verify_target_cluster_identity(["kubectl"], expected_uid="uid-1", runner_fn=lambda _: "uid-WRONG\n")
        with self.assertRaises(RuntimeError):
            qs.verify_target_cluster_identity(["kubectl"], forbidden_uid="uid-hub", runner_fn=lambda _: "uid-hub\n")

    def test_unsafe_symlink_and_world_readable_paths_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(PermissionError):
                qs.generate_unique_install_secrets(link_dir)

            tok = root / "tok"
            tok.write_text("abc\n", encoding="utf-8")
            os.chmod(tok, 0o644)
            with self.assertRaises(PermissionError):
                qs.read_protected_token_file(tok)
            os.chmod(tok, 0o600)
            self.assertEqual(qs.read_protected_token_file(tok), "abc")

            tok_link = root / "tok-link"
            tok_link.symlink_to(tok)
            with self.assertRaises(PermissionError):
                qs.read_protected_token_file(tok_link)

    def test_collect_pod_image_ids_and_contract_invariants(self) -> None:
        sample = {"items": [{"metadata": {"name": "kordex-api-1"}, "status": {"containerStatuses": [{"name": "api", "image": "localhost/kordex-control-plane:dev-058cbe72", "imageID": "sha256:208f8359"}]}}]}
        ids = qs.collect_pod_image_ids(["kubectl"], "kordex-qs", runner_fn=lambda _: json.dumps(sample))
        self.assertEqual(len(ids), 1)
        self.assertEqual(ids[0]["imageID"], "sha256:208f8359")

        src = Path(qs.__file__).read_text(encoding="utf-8")
        self.assertIn("PersistentVolumeClaim", src)
        self.assertIn("-bootstrap-first-organization", src)
        self.assertIn('"directAccessGrantsEnabled": False', src)
        self.assertNotIn('"grant_type": "password"', src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
