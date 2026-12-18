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
        sample = {"items": [{"metadata": {"name": "kordex-api-1"}, "status": {"containerStatuses": [{"name": "api", "image": "localhost/kordex-control-plane:dev-058cbe72", "imageID": "sha256:208f8359"}]}}]}
        ids = qs.collect_pod_image_ids(["kubectl"], "kordex-qs", runner_fn=lambda _: json.dumps(sample))
        self.assertEqual(len(ids), 1)
        self.assertEqual(ids[0]["imageID"], "sha256:208f8359")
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
                "qualification": {"signed": False},
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            os.chmod(manifest_path, 0o600)
            runtime = [{"image": "localhost/kordex-dashboard:test", "imageID": "docker-pullable://localhost/kordex-dashboard@sha256:" + "a" * 64}]
            result = qs.bind_running_images_to_manifest(runtime, manifest_path)
            self.assertTrue(result["matched"])
            self.assertFalse(result["manifestDeclaredSigned"])
            self.assertFalse(result["signatureVerified"])
            self.assertFalse(result["ociArchiveContentsVerified"])
            runtime[0]["imageID"] = "sha256:" + "c" * 64
            mismatch = qs.bind_running_images_to_manifest(runtime, manifest_path)
            self.assertFalse(mismatch["matched"])
            self.assertEqual(len(mismatch["digestMismatches"]), 1)

        src = Path(qs.__file__).read_text(encoding="utf-8")
        self.assertIn("PersistentVolumeClaim", src)
        self.assertIn("-bootstrap-first-organization", src)
        self.assertIn('"directAccessGrantsEnabled": False', src)
        self.assertNotIn('"grant_type": "password"', src)

    def test_runtime_identity_relationship_binding_and_fail_closed_mismatch(self) -> None:
        crictl_sample = json.dumps({
            "status": {
                "id": "sha256:" + "b" * 64,
                "repoDigests": ["localhost/kordex-control-plane@sha256:" + "d" * 64],
            },
            "info": {
                "imageSpec": {
                    "rootfs": {"diff_ids": ["sha256:" + "1" * 64, "sha256:" + "2" * 64]},
                    "config": {"Labels": {"org.opencontainers.image.revision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69"}},
                }
            },
        })
        parsed = qs.parse_crictl_inspecti_output(crictl_sample)
        self.assertEqual(parsed["imageConfigDigest"], "sha256:" + "b" * 64)
        self.assertEqual(parsed["layerDiffIDs"], ["sha256:" + "1" * 64, "sha256:" + "2" * 64])
        self.assertEqual(parsed["sourceRevision"], "058cbe720bb2bdd1d5cc0526556c4967ae387f69")

        with tempfile.TemporaryDirectory() as td:
            manifest_path = Path(td) / "artifact-manifest.json"
            manifest = {
                "sourceCommit": "058cbe720bb2bdd1d5cc0526556c4967ae387f69",
                "artifacts": [{
                    "component": "control-plane",
                    "tag": "localhost/kordex-control-plane:dev-058cbe72",
                    "ociManifestDigest": "sha256:" + "a" * 64,
                    "imageConfigDigest": "b" * 64,
                    "layerDiffIDs": ["sha256:" + "1" * 64, "sha256:" + "2" * 64],
                    "sourceRevision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69",
                }],
                "qualification": {"signed": True},
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            os.chmod(manifest_path, 0o600)

            imported_id = "sha256:" + "e" * 64
            runtime = [{"image": "localhost/kordex-control-plane:dev-058cbe72", "imageID": imported_id}]

            # Without verified runtime identity record, Kind import digest must NOT match
            no_rt = qs.bind_running_images_to_manifest(runtime, manifest_path)
            self.assertFalse(no_rt["matched"])
            self.assertEqual(len(no_rt["digestMismatches"]), 1)

            # With verified crictl inspecti config + ordered layerDiffIDs + sourceRevision -> MATCH
            # Without --artifact-dir/--artifact-pubkey, self-asserted signed=True MUST NOT set signatureVerified=True
            ok = qs.bind_running_images_to_manifest(runtime, manifest_path, runtime_image_identities={imported_id: parsed})
            self.assertTrue(ok["matched"])
            self.assertTrue(ok["manifestDeclaredSigned"])
            self.assertFalse(ok["signatureVerified"])
            self.assertFalse(ok["ociArchiveContentsVerified"])
            self.assertEqual(ok["matches"][0]["bindingMode"], "verified-runtime-config-digest")

            # Tampered layerDiffIDs must fail closed (zero suppression)
            bad_layers = dict(parsed, layerDiffIDs=["sha256:" + "1" * 64, "sha256:" + "f" * 64])
            fail_layers = qs.bind_running_images_to_manifest(runtime, manifest_path, runtime_image_identities={imported_id: bad_layers})
            self.assertFalse(fail_layers["matched"])
            self.assertIn("layerDiffIDs mismatch", fail_layers["digestMismatches"][0]["reason"])

            # Mismatched sourceRevision must fail closed (zero suppression)
            bad_rev = dict(parsed, sourceRevision="deadbeef")
            fail_rev = qs.bind_running_images_to_manifest(runtime, manifest_path, runtime_image_identities={imported_id: bad_rev})
            self.assertFalse(fail_rev["matched"])
            self.assertIn("sourceRevision mismatch", fail_rev["digestMismatches"][0]["reason"])

    def test_independent_oci_archive_and_cosign_signature_verification(self) -> None:
        import base64
        import hashlib
        import io
        import subprocess
        import tarfile

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            priv = base / "test.key"
            pub = base / "test.pub"
            wrong_priv = base / "wrong.key"
            wrong_pub = base / "wrong.pub"
            subprocess.check_call(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], stderr=subprocess.DEVNULL)
            subprocess.check_call(["openssl", "ec", "-in", str(priv), "-pubout", "-out", str(pub)], stderr=subprocess.DEVNULL)
            subprocess.check_call(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(wrong_priv)], stderr=subprocess.DEVNULL)
            subprocess.check_call(["openssl", "ec", "-in", str(wrong_priv), "-pubout", "-out", str(wrong_pub)], stderr=subprocess.DEVNULL)

            layer_bytes = b"synthetic-layer-payload"
            layer_hex = hashlib.sha256(layer_bytes).hexdigest()
            config_bytes = json.dumps({
                "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer_hex}"]},
                "config": {"Labels": {"org.opencontainers.image.revision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69"}},
            }).encode("utf-8")
            config_hex = hashlib.sha256(config_bytes).hexdigest()
            manifest_bytes = json.dumps({
                "schemaVersion": 2,
                "config": {"digest": f"sha256:{config_hex}", "size": len(config_bytes)},
                "layers": [{"digest": f"sha256:{layer_hex}", "size": len(layer_bytes)}],
            }).encode("utf-8")
            manifest_hex = hashlib.sha256(manifest_bytes).hexdigest()
            index_bytes = json.dumps({"schemaVersion": 2, "manifests": [{"digest": f"sha256:{manifest_hex}", "size": len(manifest_bytes)}]}).encode("utf-8")

            oci_path = base / "kordex-control-plane.oci"
            with tarfile.open(oci_path, "w") as tf:
                for name, data in (
                    ("index.json", index_bytes),
                    (f"blobs/sha256/{manifest_hex}", manifest_bytes),
                    (f"blobs/sha256/{config_hex}", config_bytes),
                    (f"blobs/sha256/{layer_hex}", layer_bytes),
                ):
                    ti = tarfile.TarInfo(name=name)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))

            oci_sha = hashlib.sha256(oci_path.read_bytes()).hexdigest()
            sums_path = base / "SHA256SUMS"
            sums_path.write_text(f"{oci_sha}  kordex-control-plane.oci\n", encoding="utf-8")
            sig_bin = base / "sums.sig"
            subprocess.check_call(["openssl", "dgst", "-sha256", "-sign", str(priv), "-out", str(sig_bin), str(sums_path)])
            bundle_path = base / "SHA256SUMS.cosign.bundle.json"
            bundle_path.write_text(json.dumps({
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "messageSignature": {
                    "messageDigest": {"algorithm": "SHA2_256", "digest": base64.b64encode(hashlib.sha256(sums_path.read_bytes()).digest()).decode("ascii")},
                    "signature": base64.b64encode(sig_bin.read_bytes()).decode("ascii"),
                },
            }), encoding="utf-8")

            art_manifest = base / "artifact-manifest.json"
            art_manifest.write_text(json.dumps({
                "sourceCommit": "058cbe720bb2bdd1d5cc0526556c4967ae387f69",
                "artifacts": [{
                    "component": "control-plane",
                    "tag": "localhost/kordex-control-plane:dev-058cbe72",
                    "ociManifestDigest": f"sha256:{manifest_hex}",
                    "imageConfigDigest": config_hex,
                    "layerDiffIDs": [f"sha256:{layer_hex}"],
                    "sourceRevision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69",
                }],
                "qualification": {"signed": True},
            }), encoding="utf-8")
            os.chmod(art_manifest, 0o600)

            imported_id = "sha256:" + "9" * 64
            runtime = [{"image": "localhost/kordex-control-plane:dev-058cbe72", "imageID": imported_id}]
            rt_ids = {imported_id: {"imageConfigDigest": f"sha256:{config_hex}", "layerDiffIDs": [f"sha256:{layer_hex}"], "sourceRevision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69"}}

            res = qs.bind_running_images_to_manifest(runtime, art_manifest, runtime_image_identities=rt_ids, artifact_dir=base, public_key_path=pub)
            self.assertTrue(res["matched"])
            self.assertTrue(res["signatureVerified"])
            self.assertTrue(res["ociArchiveContentsVerified"])

            # Wrong public key must fail closed
            with self.assertRaises(ValueError):
                qs.bind_running_images_to_manifest(runtime, art_manifest, runtime_image_identities=rt_ids, artifact_dir=base, public_key_path=wrong_pub)

            # Tampered SHA256SUMS must fail closed
            sums_path.write_text(f"{'0' * 64}  kordex-control-plane.oci\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                qs.bind_running_images_to_manifest(runtime, art_manifest, runtime_image_identities=rt_ids, artifact_dir=base, public_key_path=pub)

    def test_collect_live_runtime_identities_kind_import_fallback_verifies_repo_digest(self) -> None:
        import_id = "docker.io/library/import-2026-12-18@sha256:" + "a" * 64
        img = "localhost/kordex-control-plane:dev-058cbe72"
        crictl_ok = json.dumps({
            "status": {"id": "sha256:" + "b" * 64, "repoDigests": [import_id]},
            "info": {"imageSpec": {"rootfs": {"diff_ids": ["sha256:" + "1" * 64]}, "config": {"Labels": {"org.opencontainers.image.revision": "058cbe72"}}}},
        })

        def fake_runner(cmd: list[str]) -> str:
            if cmd[-1] == import_id:
                raise RuntimeError("no such image")
            return crictl_ok

        res = qs.collect_live_runtime_identities("kind-eval-hub", [{"image": img, "imageID": import_id}], runner_fn=fake_runner)
        self.assertEqual(res[import_id]["imageConfigDigest"], "sha256:" + "b" * 64)

        crictl_mismatch = json.dumps({
            "status": {"id": "sha256:" + "b" * 64, "repoDigests": ["docker.io/library/import-2026-12-18@sha256:" + "f" * 64]},
            "info": {"imageSpec": {"rootfs": {"diff_ids": ["sha256:" + "1" * 64]}, "config": {"Labels": {}}}},
        })
        with self.assertRaises(RuntimeError):
            qs.collect_live_runtime_identities(
                "kind-eval-hub",
                [{"image": img, "imageID": import_id}],
                runner_fn=lambda cmd: (_ for _ in ()).throw(RuntimeError("no such image")) if cmd[-1] == import_id else crictl_mismatch,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
