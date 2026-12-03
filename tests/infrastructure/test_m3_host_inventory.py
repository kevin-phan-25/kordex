"""Automated tests for provider-neutral M3 host qualification inventories."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "inventory"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import m3_host_inventory as inv  # noqa: E402


class TestM3PortableHostInventory(unittest.TestCase):
    def test_all_realistic_provider_neutral_fixtures_validate_and_render(self) -> None:
        fixture_files = sorted(FIXTURES_DIR.glob("*.json"))
        self.assertGreaterEqual(len(fixture_files), 4)
        for path in fixture_files:
            with self.subTest(fixture=path.name):
                doc, summary = inv.load_inventory(path, require_disposable=True)
                self.assertFalse(summary["cloudApiRequired"])
                self.assertEqual(summary["hostCount"], 3)
                self.assertEqual(summary["controlPlanes"], 1)
                self.assertEqual(summary["maintenanceTargets"], 1)
                self.assertEqual(summary["maintenancePeers"], 1)
                rendered = inv.render_ansible_inventory(doc)
                self.assertEqual(len(rendered["control_plane"]["hosts"]), 1)
                self.assertEqual(len(rendered["workers"]["hosts"]), 2)
                self.assertEqual(len(rendered["maintenance_targets"]["hosts"]), 1)
                self.assertEqual(len(rendered["maintenance_peers"]["hosts"]), 1)
                self.assertEqual(rendered["all"]["vars"]["kordex_inventory_sha256"], summary["inventorySha256"])

    def test_cli_runs_without_gcloud_or_cloud_env(self) -> None:
        # Execute CLI with empty PATH (except python executable) and zero cloud env vars.
        clean_env = {"PATH": str(Path(sys.executable).parent)}
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPTS_DIR / "m3_host_inventory.py"),
                "validate",
                "--inventory",
                str(FIXTURES_DIR / "bare-metal-debian138.json"),
                "--require-disposable",
            ],
            env=clean_env,
            check=True,
            capture_output=True,
            text=True,
        )
        result = json.loads(proc.stdout)
        self.assertEqual(result["environmentType"], "bare-metal")
        self.assertEqual(result["provisioningMode"], "existing-hosts")
        self.assertIs(result["cloudApiRequired"], False)

    def test_rejects_ubuntu_debian137_and_rhel_clones(self) -> None:
        debian_doc = json.loads((FIXTURES_DIR / "bare-metal-debian138.json").read_text(encoding="utf-8"))
        ubuntu = copy.deepcopy(debian_doc)
        ubuntu["hosts"][1]["operatingSystem"]["distribution"] = "Ubuntu 24.04 LTS"
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(ubuntu)

        deb137 = copy.deepcopy(debian_doc)
        deb137["hosts"][1]["operatingSystem"]["exactVersion"] = "13.7"
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(deb137)

        rhel_doc = json.loads((FIXTURES_DIR / "proxmox-airgapped-rhel98.json").read_text(encoding="utf-8"))
        for bad_distro in ("AlmaLinux 9.8", "Rocky Linux 9.8", "CentOS Stream 9"):
            mut = copy.deepcopy(rhel_doc)
            mut["hosts"][1]["operatingSystem"]["distribution"] = bad_distro
            with self.assertRaises(inv.InventoryError, msg=f"should reject {bad_distro}"):
                inv.validate_inventory(mut)

        rhel97 = copy.deepcopy(rhel_doc)
        rhel97["hosts"][1]["operatingSystem"]["exactVersion"] = "9.7"
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(rhel97)

    def test_rejects_airgap_public_endpoints_and_cloud_metadata(self) -> None:
        airgap_doc = json.loads((FIXTURES_DIR / "proxmox-airgapped-rhel98.json").read_text(encoding="utf-8"))

        bad_reg = copy.deepcopy(airgap_doc)
        bad_reg["artifactSources"]["ociRegistry"] = "ghcr.io/kevin-phan-25"
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(bad_reg)

        bad_pub_ip = copy.deepcopy(airgap_doc)
        bad_pub_ip["hosts"][1]["network"]["hasPublicIp"] = True
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(bad_pub_ip)

        bad_meta = copy.deepcopy(airgap_doc)
        bad_meta["hosts"][1]["network"]["managementAddress"] = "169.254.169.254"
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(bad_meta)

        bad_meta_url = copy.deepcopy(airgap_doc)
        bad_meta_url["connectivity"]["privateRegistryEndpoint"] = "https://metadata.google.internal"
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(bad_meta_url)

    def test_rejects_unsafe_topology_and_non_disposable_for_qualification(self) -> None:
        doc = json.loads((FIXTURES_DIR / "bare-metal-debian138.json").read_text(encoding="utf-8"))

        non_disp = copy.deepcopy(doc)
        non_disp["disposable"] = False
        inv.validate_inventory(non_disp, require_disposable=False)
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(non_disp, require_disposable=True)

        cp_target = copy.deepcopy(doc)
        cp_target["hosts"][0]["maintenanceRole"] = "maintenance-target"
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(cp_target)

        no_peer = copy.deepcopy(doc)
        no_peer["hosts"][2]["maintenanceRole"] = "maintenance-target"
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(no_peer)

        dup_ip = copy.deepcopy(doc)
        dup_ip["hosts"][2]["network"]["managementAddress"] = dup_ip["hosts"][1]["network"]["managementAddress"]
        with self.assertRaises(inv.InventoryError):
            inv.validate_inventory(dup_ip)


if __name__ == "__main__":
    unittest.main()
