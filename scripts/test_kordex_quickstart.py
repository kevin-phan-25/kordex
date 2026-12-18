#!/usr/bin/env python3
"""Unit tests for scripts/kordex_quickstart.py (covering all 7 reconciliation findings)."""

from __future__ import annotations

import argparse
import json
import os
import stat
import tempfile
import threading
import time
import base64
import urllib.parse
import urllib.request
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import scripts.kordex_quickstart as qs
import scripts.kordex_recover_cluster as qsrec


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

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir(mode=0o700)
            state = {"namespace": "kordex-qs", "releaseName": "kordex", "hubClusterUid": "hub-uid"}
            (state_dir / "quickstart-state.json").write_text(json.dumps(state), encoding="utf-8")
            os.chmod(state_dir / "quickstart-state.json", 0o600)
            args = argparse.Namespace(kubeconfig=None, kube_context="kind-eval", namespace="kordex-qs", release_name="kordex", state_dir=state_dir)
            failed_commands = []

            def failing_runner(cmd, **kwargs):
                failed_commands.append(cmd)
                if "get" in cmd and "namespace" in cmd:
                    return SimpleNamespace(returncode=0, stdout="hub-uid\n", stderr="")
                if cmd[0] == "helm":
                    return SimpleNamespace(returncode=1, stdout="", stderr="Error: Kubernetes cluster unreachable")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with self.assertRaises(RuntimeError) as ctx:
                qs.execute_down(args, runner_fn=failing_runner)
            self.assertIn("helm uninstall", str(ctx.exception))
            self.assertEqual(sum(cmd[0] == "helm" for cmd in failed_commands), 1)
            self.assertFalse(any(cmd[0] == "kubectl" and "delete" in cmd for cmd in failed_commands))

            def not_found_runner(cmd, **kwargs):
                if "get" in cmd and "namespace" in cmd:
                    return SimpleNamespace(returncode=0, stdout="hub-uid\n", stderr="")
                if cmd[0] == "helm":
                    return SimpleNamespace(returncode=1, stdout="", stderr="Error: uninstall: Release not loaded: kordex: release: not found")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            res = qs.execute_down(args, runner_fn=not_found_runner)
            self.assertTrue(res["uninstalled"])

            args.expected_kube_system_uid = "different-uid"
            with self.assertRaisesRegex(RuntimeError, "differs from the recorded"):
                qs.execute_down(args, runner_fn=not_found_runner)

    def test_target_cluster_identity_verification_rejects_mismatch_and_colocated(self) -> None:
        uid = qs.verify_target_cluster_identity(["kubectl"], expected_uid="uid-1", runner_fn=lambda _: "uid-1\n")
        self.assertEqual(uid, "uid-1")
        with self.assertRaises(RuntimeError):
            qs.verify_target_cluster_identity(["kubectl"], expected_uid="uid-1", runner_fn=lambda _: "uid-WRONG\n")
        with self.assertRaises(RuntimeError):
            qs.verify_target_cluster_identity(["kubectl"], forbidden_uid="uid-hub", runner_fn=lambda _: "uid-hub\n")

    def test_noninteractive_target_requires_expected_cluster_identity(self) -> None:
        with mock.patch.object(qs.sys.stdin, "isatty", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "requires --expected-kube-system-uid"):
                qs.confirm_target_cluster_identity(["kubectl"], expected_uid="", label="managed-cluster", runner_fn=lambda _: "uid-1\n")

    def test_state_and_token_files_reject_symlink_fifo_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secret = root / "secret"
            secret.write_text("synthetic-only\n", encoding="utf-8")
            os.chmod(secret, 0o600)
            link = root / "link"
            link.symlink_to(secret)
            with self.assertRaises(PermissionError):
                qs.read_owner_private_file(link)
            token_link = root / "token-link"
            token_link.symlink_to(secret)
            with self.assertRaises(PermissionError):
                qsrec.read_protected_token(token_link)
            oversized = root / "oversized"
            oversized.write_bytes(b"x" * 16385)
            os.chmod(oversized, 0o600)
            with self.assertRaises(ValueError):
                qsrec.read_protected_token(oversized)

    def test_credential_paths_reject_writable_nonsticky_parent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            unsafe_parent = root / "unsafe"
            unsafe_parent.mkdir(mode=0o700)
            credential = unsafe_parent / "credential"
            credential.write_text("synthetic-only\n", encoding="utf-8")
            os.chmod(credential, 0o600)
            os.chmod(unsafe_parent, 0o777)
            try:
                with self.assertRaisesRegex(PermissionError, "group/world writable"):
                    qs.read_owner_private_file(credential)
                with self.assertRaisesRegex(PermissionError, "group/world writable"):
                    qs.validate_private_state_dir(unsafe_parent / "state")
            finally:
                os.chmod(unsafe_parent, 0o700)

    def test_pkce_browser_flow_uses_state_code_verifier_and_userinfo(self) -> None:
        issuer = "https://id.example.test/realms/kordex"
        ca = Path("/dev/null")
        captured: dict[str, str] = {}
        original_http = qs._http_json

        def browser_open(url: str, **_kwargs: object) -> bool:
            captured.update(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query))
            callback_done = threading.Event()

            def callback() -> None:
                try:
                    time.sleep(0.05)
                    query = urllib.parse.urlencode({"code": "synthetic-code", "state": captured["state"][0]})
                    urllib.request.urlopen(f"http://127.0.0.1:8765/callback?{query}", timeout=5).read()
                finally:
                    callback_done.set()

            threading.Thread(target=callback, daemon=True).start()
            # Simulate a browser backend that blocks while the browser process
            # stays open. The PKCE callback must still be served concurrently.
            callback_done.wait(timeout=3)
            return True

        def http_json(method: str, url: str, _ca: Path, **kwargs: object):
            if url.endswith("/protocol/openid-connect/token"):
                self.assertEqual(method, "POST")
                form = kwargs["form"]
                self.assertEqual(form["grant_type"], "authorization_code")
                self.assertEqual(form["code"], "synthetic-code")
                self.assertTrue(form["code_verifier"])
                self.assertNotIn("password", form)
                payload = {"iss": issuer, "aud": "kordex-dashboard", "exp": int(time.time()) + 60, "sub": "synthetic-subject"}
                encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
                return 200, {"id_token": f"e30.{encoded}.synthetic", "access_token": "synthetic-access"}
            self.assertTrue(url.endswith("/protocol/openid-connect/userinfo"))
            self.assertEqual(kwargs["token"], "synthetic-access")
            return 200, {"sub": "synthetic-subject"}

        try:
            with mock.patch.object(qs.webbrowser, "open", side_effect=browser_open), mock.patch.object(qs, "_http_json", side_effect=http_json):
                token, subject = qs._get_admin_id_token_via_pkce(issuer, ca)
        finally:
            qs._http_json = original_http
        self.assertTrue(token.startswith("e30."))
        self.assertEqual(subject, "synthetic-subject")
        self.assertEqual(captured["response_type"], ["code"])
        self.assertEqual(captured["code_challenge_method"], ["S256"])
        self.assertNotIn("password", captured)

    def test_bootstrap_job_and_pvc_use_supported_contract(self) -> None:
        src = Path(qs.__file__).read_text(encoding="utf-8")
        self.assertIn('"kind": "PersistentVolumeClaim"', src)
        self.assertIn('"type": "Recreate"', src)
        self.assertIn('"-bootstrap-first-organization"', src)
        self.assertIn('"-confirm-empty-database"', src)
        self.assertIn('"mountPath": "/var/run/kordex-ca"', src)
        self.assertIn("sslrootcert=/var/run/kordex-ca/ca.crt", src)
        self.assertIn('"--set", f"fullnameOverride={rel}-dashboard"', src)
        self.assertIn('"kordex.io/config-sha256": hashlib.sha256(nginx_conf.encode("utf-8")).hexdigest()', src)
        self.assertIn('"ttlSecondsAfterFinished": 86400', src)
        self.assertIn('bootstrap_job_name = f"{rel}-bootstrap-org-{secrets.token_hex(4)}"', src)
        self.assertIn('"auditedBootstrapJob": bootstrap_job_name if not existing_org_items', src)
        self.assertNotIn('"grant_type": "password"', src)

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
        sample = {"items": [{"metadata": {"name": "kordex-api-1"}, "spec": {"nodeName": "eval-worker"}, "status": {"containerStatuses": [{"name": "api", "image": "localhost/kordex-control-plane:dev-058cbe72", "imageID": "sha256:208f8359"}]}}]}
        ids = qs.collect_pod_image_ids(["kubectl"], "kordex-qs", runner_fn=lambda _: json.dumps(sample))
        self.assertEqual(len(ids), 1)
        self.assertEqual(ids[0]["imageID"], "sha256:208f8359")
        self.assertEqual(ids[0]["nodeName"], "eval-worker")
        sample["items"][0]["status"]["initContainerStatuses"] = [{"name": "migrate", "image": "cp", "imageID": "sha256:init"}]
        ids = qs.collect_pod_image_ids(["kubectl"], "kordex-qs", runner_fn=lambda _: json.dumps(sample))
        self.assertEqual({item["containerType"] for item in ids}, {"container", "initContainer"})

    def test_running_image_ids_must_match_protected_artifact_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            manifest_path = Path(td) / "artifact-manifest.json"
            manifest = {
                "sourceCommit": "0123456789abcdef",
                "artifacts": [{
                    "component": "dashboard",
                    "tag": "localhost/kordex-dashboard:test",
                    "ociManifestDigest": "sha256:" + "a" * 64,
                    "imageConfigDigest": "b" * 64,
                }],
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            os.chmod(manifest_path, 0o600)
            runtime = [{"image": "localhost/kordex-dashboard:test", "nodeName": "n1", "imageID": "docker-pullable://localhost/kordex-dashboard@sha256:" + "a" * 64}]
            result = qs.bind_running_images_to_manifest(runtime, manifest_path)
            self.assertTrue(result["matched"])
            self.assertFalse(result["signatureVerified"])
            self.assertFalse(result["ociArchiveContentsVerified"])
            self.assertEqual(result["verifiedSourceCommit"], "")
            runtime[0]["imageID"] = "sha256:" + "c" * 64
            mismatch = qs.bind_running_images_to_manifest(runtime, manifest_path)
            self.assertFalse(mismatch["matched"])
            self.assertEqual(len(mismatch["digestMismatches"]), 1)

        src = Path(qs.__file__).read_text(encoding="utf-8")
        self.assertIn("PersistentVolumeClaim", src)
        self.assertIn("-bootstrap-first-organization", src)
        self.assertIn('"directAccessGrantsEnabled": False', src)
        self.assertNotIn('"grant_type": "password"', src)
        self.assertNotIn("--runtime-identities-file", src)

    def test_cosign_skopeo_verification_and_adversarial_regressions(self) -> None:
        import hashlib
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cand_dir = root / "candidate"
            trust_dir = root / "trusted-keys"
            cand_dir.mkdir(mode=0o700)
            trust_dir.mkdir(mode=0o700)
            trusted_pub = trust_dir / "release.pub"
            trusted_pub.write_text("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n", encoding="utf-8")
            in_bundle_pub = cand_dir / "untrusted-inline.pub"
            in_bundle_pub.write_text("-----BEGIN PUBLIC KEY-----\nINLINE\n-----END PUBLIC KEY-----\n", encoding="utf-8")
            fake_cosign = trust_dir / "cosign"
            fake_cosign.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_cosign, 0o700)

            oci_path = cand_dir / "kordex-control-plane.oci"
            oci_path.write_bytes(b"deterministic-oci-archive-bytes")
            archive_sha = hashlib.sha256(oci_path.read_bytes()).hexdigest()

            config_hex = "b" * 64
            layer_diff = "sha256:" + "1" * 64
            raw_manifest = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{config_hex}"}}).encode("utf-8")
            manifest_digest = "sha256:" + hashlib.sha256(raw_manifest).hexdigest()
            cfg_json = json.dumps({
                "rootfs": {"diff_ids": [layer_diff]},
                "config": {"Labels": {"org.opencontainers.image.revision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69"}},
            })

            inv_path = cand_dir / "release-inventory.json"
            bundle_path = cand_dir / "release-inventory.json.cosign.bundle.json"
            bundle_path.write_text('{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}', encoding="utf-8")
            base_inv = {
                "sourceCommit": "058cbe720bb2bdd1d5cc0526556c4967ae387f69",
                "artifacts": [{
                    "component": "control-plane",
                    "tag": "localhost/kordex-control-plane:dev-058cbe72",
                    "archiveFile": "kordex-control-plane.oci",
                    "archiveSha256": archive_sha,
                    "ociManifestDigest": manifest_digest,
                    "imageConfigDigest": f"sha256:{config_hex}",
                    "layerDiffIDs": [layer_diff],
                    "sourceRevision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69",
                }],
            }
            inv_path.write_text(json.dumps(base_inv), encoding="utf-8")
            os.chmod(inv_path, 0o600)

            imported_id = "docker.io/library/import-2026-12-18@sha256:" + "9" * 64
            runtime_pods = [{"pod": "kordex-api-1", "nodeName": "eval-worker", "image": "localhost/kordex-control-plane:dev-058cbe72", "imageID": imported_id}]
            rt_identities = {("eval-worker", imported_id): {"imageConfigDigest": f"sha256:{config_hex}", "layerDiffIDs": [layer_diff], "sourceRevision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69"}}

            def make_runner(*, cosign_ok: bool = True, raw_out: bytes = raw_manifest, cfg_out: str = cfg_json):
                def _runner(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess:
                    if cmd[0] == str(fake_cosign):
                        return subprocess.CompletedProcess(cmd, 0 if cosign_ok else 1, "Verified OK\n" if cosign_ok else "", "" if cosign_ok else "signature mismatch")
                    if cmd[:3] == ["skopeo", "inspect", "--raw"]:
                        return subprocess.CompletedProcess(cmd, 0, raw_out, b"")
                    if cmd[:3] == ["skopeo", "inspect", "--config"]:
                        return subprocess.CompletedProcess(cmd, 0, cfg_out, "")
                    raise AssertionError(f"Unexpected tool call: {cmd}")
                return _runner

            # 1. Valid Cosign + skopeo + exact-node runtime identity -> PASS
            ok = qs.bind_running_images_to_manifest(
                runtime_pods, inv_path,
                runtime_image_identities=rt_identities,
                artifact_dir=cand_dir, public_key_path=trusted_pub,
                cosign_bin=fake_cosign, tool_runner_fn=make_runner(),
            )
            self.assertTrue(ok["matched"])
            self.assertTrue(ok["signatureVerified"])
            self.assertTrue(ok["ociArchiveContentsVerified"])
            self.assertEqual(ok["verifiedSourceCommit"], "058cbe720bb2bdd1d5cc0526556c4967ae387f69")

            # 2. Trusted signing key inside candidate directory -> REJECTED
            with self.assertRaises(PermissionError):
                qs.bind_running_images_to_manifest(
                    runtime_pods, inv_path, runtime_image_identities=rt_identities,
                    artifact_dir=cand_dir, public_key_path=in_bundle_pub,
                    cosign_bin=fake_cosign, tool_runner_fn=make_runner(),
                )

            # 3. Untrusted / invalid Cosign signature -> REJECTED
            with self.assertRaises(ValueError):
                qs.bind_running_images_to_manifest(
                    runtime_pods, inv_path, runtime_image_identities=rt_identities,
                    artifact_dir=cand_dir, public_key_path=trusted_pub,
                    cosign_bin=fake_cosign, tool_runner_fn=make_runner(cosign_ok=False),
                )

            # 4. Forged source revision (OCI config label != signed inventory) -> REJECTED
            forged_cfg = json.dumps({"rootfs": {"diff_ids": [layer_diff]}, "config": {"Labels": {"org.opencontainers.image.revision": "deadbeef"}}})
            res_forged_rev = qs.bind_running_images_to_manifest(
                runtime_pods, inv_path, runtime_image_identities=rt_identities,
                artifact_dir=cand_dir, public_key_path=trusted_pub,
                cosign_bin=fake_cosign, tool_runner_fn=make_runner(cfg_out=forged_cfg),
            )
            self.assertFalse(res_forged_rev["matched"])
            self.assertIn("sourceRevision mismatch", res_forged_rev["archiveMismatches"][0]["reason"])

            # 5. Substituted manifest digest -> REJECTED
            sub_raw = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + "f" * 64}}).encode("utf-8")
            res_sub = qs.bind_running_images_to_manifest(
                runtime_pods, inv_path, runtime_image_identities=rt_identities,
                artifact_dir=cand_dir, public_key_path=trusted_pub,
                cosign_bin=fake_cosign, tool_runner_fn=make_runner(raw_out=sub_raw),
            )
            self.assertFalse(res_sub["matched"])
            self.assertIn("OCI manifest digest mismatch", res_sub["archiveMismatches"][0]["reason"])

            # 6. Wrong-node runtime lookup (identities collected only for control-plane, Pod is on eval-worker) -> REJECTED
            wrong_node_rt = {("eval-control-plane", imported_id): rt_identities[("eval-worker", imported_id)]}
            res_wrong_node = qs.bind_running_images_to_manifest(
                runtime_pods, inv_path, runtime_image_identities=wrong_node_rt,
                artifact_dir=cand_dir, public_key_path=trusted_pub,
                cosign_bin=fake_cosign, tool_runner_fn=make_runner(),
            )
            self.assertFalse(res_wrong_node["matched"])
            self.assertEqual(len(res_wrong_node["digestMismatches"]), 1)

            # 7. Tampered archive bytes -> REJECTED
            oci_path.write_bytes(b"tampered-oci-archive-bytes")
            res_tampered = qs.bind_running_images_to_manifest(
                runtime_pods, inv_path, runtime_image_identities=rt_identities,
                artifact_dir=cand_dir, public_key_path=trusted_pub,
                cosign_bin=fake_cosign, tool_runner_fn=make_runner(),
            )
            self.assertFalse(res_tampered["matched"])
            self.assertIn("Archive SHA-256 mismatch", res_tampered["archiveMismatches"][0]["reason"])

    def test_collect_live_runtime_identities_uses_pod_node_name_and_active_runtime(self) -> None:
        import subprocess

        import_id = "docker.io/library/import-2026-12-18@sha256:" + "a" * 64
        img = "localhost/kordex-control-plane:dev-058cbe72"
        crictl_ok = json.dumps({
            "status": {"id": "sha256:" + "b" * 64, "repoDigests": [import_id]},
            "info": {"imageSpec": {"rootfs": {"diff_ids": ["sha256:" + "1" * 64]}, "config": {"Labels": {"org.opencontainers.image.revision": "058cbe72"}}}},
        })
        seen_cmds: list[list[str]] = []

        def fake_probe(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess:
            ok = cmd[0] == "podman" and cmd[-1] == "eval-worker"
            return subprocess.CompletedProcess(cmd, 0 if ok else 1, "", "")

        def fake_runner(cmd: list[str]) -> str:
            seen_cmds.append(cmd)
            if cmd[-1] == import_id:
                raise RuntimeError("no such image")
            return crictl_ok

        res = qs.collect_live_runtime_identities(
            "kind-eval-hub",
            [{"pod": "kordex-api-1", "nodeName": "eval-worker", "image": img, "imageID": import_id}],
            runner_fn=fake_runner,
            probe_fn=fake_probe,
        )
        self.assertEqual(res[("eval-worker", import_id)]["imageConfigDigest"], "sha256:" + "b" * 64)
        self.assertTrue(all(cmd[2] == "eval-worker" for cmd in seen_cmds))

        # Missing nodeName must fail closed (never silently fall back to control-plane)
        with self.assertRaises(RuntimeError):
            qs.collect_live_runtime_identities(
                "kind-eval-hub",
                [{"pod": "kordex-api-1", "nodeName": "", "image": img, "imageID": import_id}],
                runner_fn=fake_runner,
                probe_fn=fake_probe,
            )

        # Wrong node container missing from runtime must fail closed
        with self.assertRaises(RuntimeError):
            qs.collect_live_runtime_identities(
                "kind-eval-hub",
                [{"pod": "kordex-api-1", "nodeName": "missing-worker", "image": img, "imageID": import_id}],
                runner_fn=fake_runner,
                probe_fn=fake_probe,
            )

        # Mismatched repoDigests on node must fail closed
        crictl_mismatch = json.dumps({
            "status": {"id": "sha256:" + "b" * 64, "repoDigests": ["docker.io/library/import-2026-12-18@sha256:" + "f" * 64]},
            "info": {"imageSpec": {"rootfs": {"diff_ids": ["sha256:" + "1" * 64]}, "config": {"Labels": {}}}},
        })
        with self.assertRaises(RuntimeError):
            qs.collect_live_runtime_identities(
                "kind-eval-hub",
                [{"pod": "kordex-api-1", "nodeName": "eval-worker", "image": img, "imageID": import_id}],
                runner_fn=lambda cmd: (_ for _ in ()).throw(RuntimeError("no such image")) if cmd[-1] == import_id else crictl_mismatch,
                probe_fn=fake_probe,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
