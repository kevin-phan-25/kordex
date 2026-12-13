#!/usr/bin/env python3
"""Regression tests for KORDEX Portable Private Relay Exposure Profiles."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import kordex_relay_profile as relay


class TestKordexRelayProfile(unittest.TestCase):
    def test_all_four_supported_profiles_render_with_networkpolicy(self) -> None:
        for profile in relay.VALID_PROFILES:
            out = relay.render_relay_manifests(
                profile=profile,
                hostname="relay.kordex.internal",
                service_port=8443,
                target_port=8443,
                node_port=32443 if profile == "nodeport" else None,
            )
            self.assertIn("kind: Service", out)
            self.assertIn("kind: NetworkPolicy", out)
            self.assertIn("app.kubernetes.io/name: kordex-agent-relay", out)
            self.assertIn("relay.kordex.internal", out)
        gw = relay.render_relay_manifests(profile="gateway-tls-passthrough", hostname="relay.kordex.internal")
        self.assertIn("kind: TLSRoute", gw)
        ing = relay.render_relay_manifests(profile="ingress-tls-passthrough", hostname="relay.kordex.internal")
        self.assertIn('ssl-passthrough: "true"', ing)

    def test_refuses_tls_termination_at_intermediary(self) -> None:
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(
                profile="ingress-tls-passthrough",
                hostname="relay.kordex.internal",
                terminate_tls_at_proxy=True,
            )

    def test_refuses_raw_ip_and_invalid_nodeport(self) -> None:
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="loadbalancer", hostname="192.168.68.57")
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="nodeport", hostname="relay.kordex.internal", node_port=8443)

    def test_validates_x509_san_match_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert = root / "relay.crt"
            key = root / "relay.key"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                    "-days",
                    "30",
                    "-nodes",
                    "-subj",
                    "/CN=relay.kordex.internal",
                    "-addext",
                    "subjectAltName=DNS:relay.kordex.internal",
                ],
                check=True,
                capture_output=True,
            )
            ok, errs = relay.inspect_cert_san_and_expiry(cert, "relay.kordex.internal")
            self.assertTrue(ok, errs)
            ok_bad, errs_bad = relay.inspect_cert_san_and_expiry(cert, "wrong.kordex.internal")
            self.assertFalse(ok_bad)
            self.assertTrue(any("SANs" in e for e in errs_bad))


if __name__ == "__main__":
    unittest.main()
