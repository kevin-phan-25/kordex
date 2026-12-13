#!/usr/bin/env python3
"""Regression tests for KORDEX Portable Private Relay Exposure Profiles.

Verifies chart selector/port compatibility against deployments/helm/kordex-agent-relay,
explicit authorized ingress CIDRs (no unrestricted NetworkPolicy), TLS passthrough
enforcement, safe resource-name validation, and X.509 SAN validation.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import kordex_relay_profile as relay

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestKordexRelayProfile(unittest.TestCase):
    def test_all_four_supported_profiles_render_with_restricted_networkpolicy(self) -> None:
        for profile in relay.VALID_PROFILES:
            out = relay.render_relay_manifests(
                profile=profile,
                hostname="relay.kordex.internal",
                allowed_cidrs=["10.20.0.0/24"],
                release_name="my-relay",
                service_port=443,
                target_port=8443,
                node_port=32443 if profile == "nodeport" else None,
            )
            self.assertIn("kind: Service", out)
            self.assertIn("kind: NetworkPolicy", out)
            self.assertIn("app.kubernetes.io/name: kordex-agent-relay", out)
            self.assertIn("app.kubernetes.io/instance: my-relay", out)
            self.assertIn('cidr: "10.20.0.0/24"', out)
            self.assertIn("port: 8443", out)
        gw = relay.render_relay_manifests(profile="gateway-tls-passthrough", hostname="relay.kordex.internal", allowed_cidrs=["10.20.0.0/24"])
        self.assertIn("kind: TLSRoute", gw)
        ing = relay.render_relay_manifests(profile="ingress-tls-passthrough", hostname="relay.kordex.internal", allowed_cidrs=["10.20.0.0/24"])
        self.assertIn('ssl-passthrough: "true"', ing)

    def test_matches_actual_relay_helm_chart_selectors_and_ports(self) -> None:
        helm_bin = shutil.which("helm")
        self.assertIsNotNone(helm_bin)
        with tempfile.TemporaryDirectory() as td:
            vals = Path(td) / "relay-values.yaml"
            vals.write_text(
                """image:
  repository: registry.internal:5000/kordex/agent-relay
  digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  requireDigest: true
api:
  upstream: "http://kordex-control-plane.kordex-system.svc.cluster.local:8080"
tls:
  serverName: "relay.kordex.internal"
  serverSecretName: "kordex-relay-tls"
  clientCASecretName: "kordex-relay-client-ca"
clientMappings:
  - identity: "spiffe://kordex.internal/cluster/cluster-a"
    clusterId: "11111111-1111-4111-8111-111111111111"
    enabled: true
networkPolicy:
  allowedCIDRs:
    - "10.20.0.0/24"
""",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [helm_bin, "template", "my-relay", str(REPO_ROOT / "deployments/helm/kordex-agent-relay"), "-f", str(vals)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("app.kubernetes.io/name: kordex-agent-relay", proc.stdout)
            self.assertIn("app.kubernetes.io/instance: my-relay", proc.stdout)
            self.assertIn("port: 8443", proc.stdout)

    def test_refuses_unrestricted_or_missing_ingress_cidrs(self) -> None:
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="loadbalancer", hostname="relay.kordex.internal", allowed_cidrs=[])
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="loadbalancer", hostname="relay.kordex.internal", allowed_cidrs=["0.0.0.0/0"])
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="loadbalancer", hostname="relay.kordex.internal", allowed_cidrs=["::/0"])

    def test_refuses_tls_termination_raw_ip_bad_nodeport_and_unsafe_names(self) -> None:
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="ingress-tls-passthrough", hostname="relay.kordex.internal", allowed_cidrs=["10.0.0.0/24"], terminate_tls_at_proxy=True)
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="loadbalancer", hostname="192.168.68.57", allowed_cidrs=["10.0.0.0/24"])
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="nodeport", hostname="relay.kordex.internal", allowed_cidrs=["10.0.0.0/24"], node_port=8443)
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="loadbalancer", hostname="relay.kordex.internal", allowed_cidrs=["10.0.0.0/24"], namespace="bad\nname")
        with self.assertRaises(relay.RelayProfileError):
            relay.render_relay_manifests(profile="loadbalancer", hostname="relay.kordex.internal", allowed_cidrs=["10.0.0.0/24"], service_name="bad;svc")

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
