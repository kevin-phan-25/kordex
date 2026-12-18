#!/usr/bin/env python3
"""Unit tests for scripts/kordex_quickstart.py."""

from __future__ import annotations

import stat
import tempfile
import unittest
from pathlib import Path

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

    def test_uninstall_preserves_crds(self) -> None:
        plan = qs.build_uninstall_plan(kube_context="kind-eval", namespace="kordex-management", release_name="kordex")
        self.assertTrue(plan["preservesCRDs"])
        self.assertEqual(plan["commands"][0][0:2], ["helm", "uninstall"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
