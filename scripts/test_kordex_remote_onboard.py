#!/usr/bin/env python3
"""Tests for KORDEX Remote Multi-Site Cluster Onboarding Generator."""

from __future__ import annotations

import hashlib
import json
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import kordex_remote_onboard as onboard

AGENT_IMG = "registry.internal:5000/kordex/kordex-agent@sha256:" + ("a" * 64)
OP_IMG = "registry.internal:5000/kordex/kordex-operator@sha256:" + ("b" * 64)
CLUSTER_ID_1 = "11111111-1111-4111-8111-111111111111"
CLUSTER_ID_2 = "22222222-2222-4222-8222-222222222222"


class TestKordexRemoteOnboard(unittest.TestCase):
    def test_generates_isolated_multisite_bundle_with_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "remote-site-a"
            meta = onboard.generate_onboarding_bundle(
                output_dir=out,
                cluster_id=CLUSTER_ID_1,
                cluster_name="remote-prod-01",
                site_name="dc-west-02",
                environment="production",
                hub_relay_url="https://relay.kordex.internal:8443",
                agent_image=AGENT_IMG,
                operator_image=OP_IMG,
                transport="wireguard",
                control_plane_nodes=3,
                worker_nodes=4,
                pod_cidr="10.244.0.0/16",
                service_cidr="10.96.0.0/12",
                offline_oci_dir="/opt/kordex-oci",
                known_cluster_ids=[CLUSTER_ID_2],
            )
            self.assertEqual(meta["topology"]["controlPlaneNodes"], 3)
            self.assertTrue(meta["topology"]["overlappingCidrsSupported"])
            self.assertFalse(meta["topology"]["inboundRemoteApiRequired"])
            self.assertFalse(meta["secrets"]["plaintextTokenInManifests"])
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)

            # Verify bootstrap scripts pass bash -n
            for script in ("bootstrap-remote-site.sh", "import-offline-oci.sh"):
                p = out / script
                self.assertTrue(p.is_file())
                proc = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)

            # Verify SHA256SUMS matches every file
            sums = (out / "SHA256SUMS").read_text(encoding="utf-8").strip().splitlines()
            self.assertGreaterEqual(len(sums), 4)
            for line in sums:
                expected_hex, rel = line.split(None, 1)
                actual_hex = hashlib.sha256((out / rel).read_bytes()).hexdigest()
                self.assertEqual(actual_hex, expected_hex)

    def test_rejects_reused_cluster_id_across_sites(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(onboard.OnboardingError):
                onboard.generate_onboarding_bundle(
                    output_dir=Path(td) / "dup",
                    cluster_id=CLUSTER_ID_1,
                    cluster_name="remote-dup",
                    site_name="dc-east",
                    environment="lab",
                    hub_relay_url="https://relay.kordex.internal:8443",
                    agent_image=AGENT_IMG,
                    operator_image=OP_IMG,
                    known_cluster_ids=[CLUSTER_ID_1],
                )

    def test_rejects_unpinned_images_and_insecure_http_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(onboard.OnboardingError):
                onboard.generate_onboarding_bundle(
                    output_dir=Path(td) / "bad-img",
                    cluster_id=CLUSTER_ID_1,
                    cluster_name="remote-bad",
                    site_name="dc-east",
                    environment="lab",
                    hub_relay_url="https://relay.kordex.internal:8443",
                    agent_image="registry.internal:5000/kordex/kordex-agent:latest",
                    operator_image=OP_IMG,
                )
            with self.assertRaises(onboard.OnboardingError):
                onboard.generate_onboarding_bundle(
                    output_dir=Path(td) / "bad-url",
                    cluster_id=CLUSTER_ID_1,
                    cluster_name="remote-bad",
                    site_name="dc-east",
                    environment="lab",
                    hub_relay_url="http://relay.kordex.internal:8443",
                    agent_image=AGENT_IMG,
                    operator_image=OP_IMG,
                )


if __name__ == "__main__":
    unittest.main()
