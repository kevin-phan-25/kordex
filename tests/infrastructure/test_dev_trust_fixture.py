from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "dev-trust-fixture.py"


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
class DevelopmentTrustFixtureTests(unittest.TestCase):
    def test_generates_separate_private_identities_and_role_bound_tls_certificates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-dev-fixture-test-") as parent:
            os.chmod(parent, 0o755)
            output = Path(parent) / "trust"
            result = subprocess.run(
                ["python3", str(SCRIPT), "--output-dir", str(output)],
                check=True, capture_output=True, text=True,
            )
            summary = json.loads(result.stdout)
            self.assertNotIn("PRIVATE KEY", result.stdout)
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(summary["environment"], "development-only")
            self.assertFalse(summary["privateKeyContentsPrinted"])
            self.assertFalse(summary["productionOrM3Trust"])
            self.assertEqual(manifest["schemaVersion"], 1)
            self.assertEqual(manifest["environment"], "development-only")
            signing = manifest["signingIdentities"]
            self.assertGreaterEqual(len(signing), 8)
            fingerprints = {entry["publicKeySha256"] for entry in signing.values()}
            self.assertEqual(len(fingerprints), len(signing))
            for entry in signing.values():
                private = output / entry["privateKey"]
                public = output / entry["publicKey"]
                self.assertEqual(private.stat().st_mode & 0o777, 0o600)
                self.assertEqual(public.stat().st_mode & 0o777, 0o644)
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            self.assertEqual(Path(parent).stat().st_mode & 0o777, 0o755)

            tls = manifest["tls"]
            ca = output / tls["caCertificate"]
            tls_identities = tls["identities"]
            self.assertIn("agent", tls_identities)
            self.assertIn("trust-state", tls_identities)
            self.assertNotEqual(
                tls_identities["agent"]["privateKey"],
                tls_identities["operator"]["privateKey"],
            )
            tls_public_keys = set()
            for name, identity in tls_identities.items():
                key = output / identity["privateKey"]
                cert = output / identity["certificate"]
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                self.assertEqual(cert.stat().st_mode & 0o777, 0o644)
                public_key = subprocess.run(
                    ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                    check=True, capture_output=True,
                ).stdout
                self.assertNotIn(public_key, tls_public_keys, f"duplicate TLS private key for {name}")
                tls_public_keys.add(public_key)
                verify = subprocess.run(
                    ["openssl", "verify", "-CAfile", str(ca), str(cert)],
                    capture_output=True, text=True,
                )
                self.assertEqual(verify.returncode, 0, f"{name}: {verify.stderr}")
                cert_info = subprocess.run(
                    ["openssl", "x509", "-in", str(cert), "-noout", "-ext", "extendedKeyUsage"],
                    check=True, capture_output=True, text=True,
                ).stdout
                self.assertIn("TLS Web", cert_info)
                required_usage = "TLS Web Client Authentication" if "clientAuth" in identity["extendedKeyUsage"] else "TLS Web Server Authentication"
                self.assertIn(required_usage, cert_info)
                san = identity["subjectAltNames"].split(",")[0]
                option = "-verify_hostname" if san.startswith("DNS:") else "-verify_ip"
                name = san.split(":", 1)[1]
                verify_name = subprocess.run(
                    ["openssl", "verify", "-CAfile", str(ca), option, name, str(cert)],
                    capture_output=True, text=True,
                )
                self.assertEqual(verify_name.returncode, 0, f"SAN mismatch: {verify_name.stderr}")
            self.assertIn("DEVELOPMENT-ONLY", {p.name for p in output.iterdir()})

    def test_refuses_overwrite_and_repository_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-dev-fixture-test-") as parent:
            output = Path(parent) / "existing"
            output.mkdir()
            marker = output / "keep"
            marker.write_text("preserve")
            result = subprocess.run(
                ["python3", str(SCRIPT), "--output-dir", str(output)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(marker.read_text(), "preserve")

        inside_repo = subprocess.run(
            ["python3", str(SCRIPT), "--output-dir", str(REPO_ROOT / ".dev-trust-test")],
            capture_output=True, text=True,
        )
        self.assertNotEqual(inside_repo.returncode, 0)
        self.assertIn("inside the repository", inside_repo.stderr)

        with tempfile.TemporaryDirectory(prefix="kordex-dev-fixture-test-") as parent:
            target = Path(parent) / "target"
            target.mkdir()
            (target / "keep").write_text("preserve")
            alias = Path(parent) / "alias"
            alias.symlink_to(target, target_is_directory=True)
            result = subprocess.run(
                ["python3", str(SCRIPT), "--output-dir", str(alias)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((target / "keep").read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
