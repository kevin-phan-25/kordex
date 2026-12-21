#!/usr/bin/env python3
"""Unit tests for scripts/kordex_recover_cluster.py."""

from __future__ import annotations

import json
import io
import os
import stat
import tempfile
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import scripts.kordex_recover_cluster as rec


class TestKordexRecoverCluster(unittest.TestCase):
    def test_rejects_world_readable_token_and_non_https(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok = Path(td) / "token"
            tok.write_text("secret-token\n", encoding="utf-8")
            os.chmod(tok, 0o644)
            with self.assertRaises(PermissionError):
                rec.read_protected_token(tok)
            os.chmod(tok, 0o600)
            self.assertEqual(rec.read_protected_token(tok), "secret-token")
            link = Path(td) / "token-link"
            link.symlink_to(tok)
            with self.assertRaises(PermissionError):
                rec.read_protected_token(link)
            oversized = Path(td) / "oversized-token"
            oversized.write_bytes(b"x" * 16385)
            os.chmod(oversized, 0o600)
            with self.assertRaises(ValueError):
                rec.read_protected_token(oversized)
            non_regular = Path(td) / "fifo"
            os.mkfifo(non_regular, 0o600)
            with self.assertRaises(PermissionError):
                rec.read_protected_token(non_regular)

            ca = Path(td) / "ca.crt"
            ca.write_text("CERT", encoding="utf-8")
            with self.assertRaises(ValueError):
                rec._http_json(method="POST", url="http://hub.local/v1", ca_cert=ca, token="t")

    def test_http_error_does_not_expose_response_body_or_endpoint_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca = Path(td) / "ca.crt"
            ca.write_text("CERT", encoding="utf-8")
            url = "https://hub.local:32444/v1/organizations/org/clusters/cluster/recoveries"
            response = urllib.error.HTTPError(
                url, 403, "Forbidden", {}, io.BytesIO(b"CANARY_BEARER_TOKEN and private details")
            )
            with mock.patch.object(rec.ssl, "create_default_context", return_value=object()), mock.patch.object(
                rec.urllib.request, "urlopen", side_effect=response
            ):
                with self.assertRaisesRegex(RuntimeError, "HTTP 403 from POST to hub.local:32444") as ctx:
                    rec._http_json(method="POST", url=url, ca_cert=ca, token="request-token")
            self.assertNotIn("CANARY", str(ctx.exception))
            self.assertNotIn("request-token", str(ctx.exception))
            self.assertNotIn("/v1/organizations", str(ctx.exception))

    def test_management_api_url_rejects_embedded_credentials_and_parameters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca = Path(td) / "ca.crt"
            ca.write_text("CERT", encoding="utf-8")
            unsafe_urls = (
                "https://user:CANARY_PASSWORD@hub.local/v1/recoveries",
                "https://hub.local/v1/recoveries?access_token=CANARY_TOKEN",
                "https://hub.local/v1/recoveries#CANARY_FRAGMENT",
            )
            for url in unsafe_urls:
                with self.subTest(url=url), mock.patch.object(rec.urllib.request, "urlopen") as open_request:
                    with self.assertRaisesRegex(ValueError, "no credentials, query, or fragment"):
                        rec._http_json(method="POST", url=url, ca_cert=ca, token="request-token")
                    open_request.assert_not_called()

    def test_urls_match_exact_api_contract(self) -> None:
        org = "97d99a54-8565-4283-802f-038995e826f2"
        cid = "ea22a5ed-88f8-42a7-89ab-a3baa9bc8c64"
        rid = "11111111-1111-4111-8111-111111111111"
        self.assertEqual(
            rec.build_rotation_url("https://hub:32444/", org, cid),
            f"https://hub:32444/v1/organizations/{org}/clusters/{cid}/registration-recovery-operator-key-rotations",
        )
        self.assertEqual(
            rec.build_rotation_url("https://hub:32444", org, cid, rid),
            f"https://hub:32444/v1/organizations/{org}/clusters/{cid}/registration-recovery-operator-key-rotations/{rid}/approve",
        )
        self.assertEqual(
            rec.build_recovery_url("https://hub:32444", org, cid, rid),
            f"https://hub:32444/v1/organizations/{org}/clusters/{cid}/registration-recoveries/{rid}/approve",
        )
        self.assertEqual(rec.build_transfer_url("https://hub:32444", org, cid), f"https://hub:32444/v1/organizations/{org}/clusters/{cid}/hub-registration-transfers")
        self.assertEqual(rec.build_transfer_url("https://hub:32444", org, cid, rid, "authorize"), f"https://hub:32444/v1/organizations/{org}/clusters/{cid}/hub-registration-transfers/{rid}/authorize")
        self.assertEqual(rec.build_transfer_url("https://hub:32444", org), f"https://hub:32444/v1/organizations/{org}/hub-registration-transfer-imports")

    def test_transfer_package_file_is_private_regular_non_symlink_and_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "transfer.json"
            package = {"sourceHubPublicKey": "public", "sourceRelease": {"signed": True}, "operatorConsent": {"independent": True}}
            rec.write_protected_json(path, package)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(rec.read_protected_json(path), package)
            with self.assertRaises(FileExistsError):
                rec.write_protected_json(path, package)
            public = Path(td) / "public.json"
            public.write_text(json.dumps(package), encoding="utf-8")
            os.chmod(public, 0o644)
            with self.assertRaises(PermissionError):
                rec.read_protected_json(public)
            link = Path(td) / "link.json"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                rec.read_protected_json(link)

    def test_verify_live_spoke_checks_agent_and_lease_continuity(self) -> None:
        cid = "ea22a5ed-88f8-42a7-89ab-a3baa9bc8c64"

        def ok_runner(cmd, **kwargs):
            if "deploy" in cmd:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"status": {"readyReplicas": 1}}), stderr="")
            return SimpleNamespace(returncode=0, stdout=json.dumps({"spec": {"holderIdentity": cid}}), stderr="")

        res = rec.verify_live_spoke(Path("/tmp/fake.yaml"), cid, runner_fn=ok_runner)
        self.assertTrue(res["verified"])
        self.assertTrue(res["leaseMatchesClusterId"])

        def bad_lease_runner(cmd, **kwargs):
            if "deploy" in cmd:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"status": {"readyReplicas": 1}}), stderr="")
            return SimpleNamespace(returncode=0, stdout=json.dumps({"spec": {"holderIdentity": "other-id"}}), stderr="")

        res_bad = rec.verify_live_spoke(Path("/tmp/fake.yaml"), cid, runner_fn=bad_lease_runner)
        self.assertFalse(res_bad["verified"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
