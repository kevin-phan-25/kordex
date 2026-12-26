#!/usr/bin/env python3
"""Unit tests for scripts/kordex_quickstart.py (covering all 7 reconciliation findings)."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import stat
import tempfile
import threading
import time
import base64
import urllib.parse
import urllib.request
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import scripts.kordex_quickstart as qs
import scripts.kordex_recover_cluster as qsrec


class TestKordexQuickstart(unittest.TestCase):
    @staticmethod
    def _gke_node(project: str, zone: str, *, region: str = "us-east1", pool: str = "default-pool") -> dict:
        return {
            "metadata": {"labels": {
                "cloud.google.com/gke-nodepool": pool,
                "topology.kubernetes.io/region": region,
                "topology.kubernetes.io/zone": zone,
            }},
            "spec": {"providerID": f"gce://{project}/{zone}/gke-test-{pool}-abc123"},
        }

    def test_gke_registration_provider_requires_consistent_node_identity(self) -> None:
        one_zone = {"items": [self._gke_node("kordex-project-123", "us-east1-b")]}
        inferred = qs.discover_cluster_registration_provider(
            "gke_kordex-project-123_us-east1-b_gke-test", one_zone,
        )
        self.assertEqual(inferred, {
            "provider": "gke",
            "providerMetadata": {"gcpProjectId": "kordex-project-123", "location": "us-east1-b"},
        })

        zonal_multi_zone = {"items": [
            self._gke_node("kordex-project-123", "us-east1-b"),
            self._gke_node("kordex-project-123", "us-east1-c", pool="batch"),
        ]}
        self.assertEqual(
            qs.discover_cluster_registration_provider("gke_kordex-project-123_us-east1-b_gke-test", zonal_multi_zone),
            {"provider": "gke", "providerMetadata": {"gcpProjectId": "kordex-project-123", "location": "us-east1-b"}},
        )
        self.assertEqual(
            qs.discover_cluster_registration_provider(
                "custom-context", zonal_multi_zone, gcp_project_id="kordex-project-123", gcp_location="us-east1-b",
            )["providerMetadata"]["location"],
            "us-east1-b",
        )
        regional_one_zone = {"items": [self._gke_node("kordex-project-123", "us-east1-b")]}
        self.assertEqual(
            qs.discover_cluster_registration_provider("gke_kordex-project-123_us-east1_gke-test", regional_one_zone),
            {"provider": "gke", "providerMetadata": {"gcpProjectId": "kordex-project-123", "location": "us-east1"}},
        )
        self.assertEqual(
            qs.discover_cluster_registration_provider(
                "custom-context", regional_one_zone, gcp_project_id="kordex-project-123", gcp_location="us-east1",
            )["providerMetadata"]["location"],
            "us-east1",
        )
        # Only the exact gcloud context shape is canonical. Extra suffixes are
        # aliases and cannot establish a zonal-versus-regional control plane.
        alias = "gke_kordex-project-123_us-east1_gke-test_alias"
        with self.assertRaisesRegex(RuntimeError, "zone or region is ambiguous"):
            qs.discover_cluster_registration_provider(alias, regional_one_zone)
        self.assertEqual(
            qs.discover_cluster_registration_provider(
                alias, regional_one_zone, gcp_project_id="kordex-project-123", gcp_location="us-east1",
            )["providerMetadata"]["location"],
            "us-east1",
        )

    def test_gke_registration_refuses_ambiguous_or_conflicting_provider_metadata(self) -> None:
        one_zone = {"items": [self._gke_node("kordex-project-123", "us-east1-b")]}
        with self.assertRaisesRegex(RuntimeError, "zone or region is ambiguous"):
            qs.discover_cluster_registration_provider("custom-context", one_zone)
        with self.assertRaisesRegex(RuntimeError, "conflicts with the canonical"):
            qs.discover_cluster_registration_provider(
                "gke_kordex-project-123_us-east1-b_gke-test", one_zone, gcp_location="us-east1",
            )
        with self.assertRaisesRegex(RuntimeError, "conflicts with the target nodes' region"):
            qs.discover_cluster_registration_provider(
                "gke_kordex-project-123_us-west1-b_gke-test", one_zone,
            )
        with self.assertRaisesRegex(RuntimeError, "does not match.*project"):
            qs.discover_cluster_registration_provider(
                "gke_kordex-project-123_us-east1-b_gke-test", one_zone,
                gcp_project_id="other-project-123",
            )
        with self.assertRaisesRegex(RuntimeError, "does not match.*verified GKE region"):
            qs.discover_cluster_registration_provider(
                "custom-context", one_zone, gcp_location="us-west1",
            )

        mixed = {"items": [one_zone["items"][0], {"metadata": {"labels": {}}, "status": {"nodeInfo": {"providerID": "aws:///us-east-1a/i-abc"}}}]}
        with self.assertRaisesRegex(RuntimeError, "incomplete or mixed GKE provider evidence"):
            qs.discover_cluster_registration_provider("custom-context", mixed, gcp_location="us-east1-b")

        mismatch = {"items": [self._gke_node("kordex-project-123", "us-east1-b"), self._gke_node("other-project-123", "us-east1-b")]}
        with self.assertRaisesRegex(RuntimeError, "disagree on GKE project"):
            qs.discover_cluster_registration_provider("custom-context", mismatch, gcp_location="us-east1-b")

        with self.assertRaisesRegex(RuntimeError, "has no nodes"):
            qs.discover_cluster_registration_provider("empty-cluster", {"items": []})

    def test_non_gke_provider_remains_provider_neutral_and_existing_registration_is_not_reclassified(self) -> None:
        generic = {"items": [{"metadata": {"labels": {}}, "status": {"nodeInfo": {"providerID": ""}}}]}
        self.assertEqual(qs.discover_cluster_registration_provider("private-context", generic), {"provider": "self-managed"})
        self_managed_gce = {"items": [{"metadata": {"labels": {}}, "spec": {"providerID": "gce://kordex-project-123/us-east1-b/k3s-node-1"}}]}
        self.assertEqual(qs.discover_cluster_registration_provider("private-context", self_managed_gce), {"provider": "self-managed"})
        with self.assertRaisesRegex(RuntimeError, "do not identify a GKE cluster"):
            qs.discover_cluster_registration_provider(
                "private-context", generic, gcp_project_id="kordex-project-123", gcp_location="us-east1-b",
            )

        discovered = {"provider": "gke", "providerMetadata": {"gcpProjectId": "kordex-project-123", "location": "us-east1-b"}}
        with self.assertRaisesRegex(RuntimeError, "different provider class"):
            qs.ensure_existing_registration_provider({"provider": "self-managed"}, discovered)
        with self.assertRaisesRegex(RuntimeError, "metadata differs"):
            qs.ensure_existing_registration_provider({"provider": "gke", "providerMetadata": {"gcpProjectId": "other-project-123", "location": "us-east1-b"}}, discovered)
        qs.ensure_existing_registration_provider({"provider": "gke", "providerMetadata": discovered["providerMetadata"]}, discovered)

    def test_runtime_image_container_state_contract(self) -> None:
        cases = (
            ("running application container", {
                "phase": "Running", "containerType": "container", "containerState": "running",
            }, True),
            ("successful init container", {
                "phase": "Running", "containerType": "initContainer", "containerState": "terminated",
                "containerExitCode": 0,
            }, True),
            ("successful completed bootstrap Job", {
                "podOwnerKind": "Job", "phase": "Succeeded", "containerType": "container",
                "containerState": "terminated", "containerExitCode": 0,
            }, True),
            ("failed Job", {
                "podOwnerKind": "Job", "phase": "Failed", "containerType": "container",
                "containerState": "terminated", "containerExitCode": 1,
            }, False),
            ("unexpectedly terminated application container", {
                "phase": "Running", "containerType": "container", "containerState": "terminated",
                "containerExitCode": 0,
            }, False),
        )
        for name, item, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(qs._is_collectable_runtime_image_container(item), expected)

    def test_runtime_image_classification_uses_podspec_digest_not_normalized_status_tag(self) -> None:
        pinned_image = "docker.io/nginxinc/nginx-unprivileged@sha256:" + "a" * 64
        pod = {
            "spec": {"containers": [{"name": "nginx", "image": pinned_image}]},
            "status": {"containerStatuses": [{
                "name": "nginx", "image": "docker.io/nginxinc/nginx-unprivileged:1.29.8-alpine",
            }]},
        }
        self.assertEqual(qs._declared_pod_container_image(pod, "containerStatuses", "nginx"), pinned_image)
        with self.assertRaisesRegex(RuntimeError, "does not identify exactly one"):
            qs._declared_pod_container_image(pod, "containerStatuses", "missing")
        with self.assertRaisesRegex(RuntimeError, "Unsupported Kubernetes container status"):
            qs._declared_pod_container_image(pod, "unknownStatuses", "nginx")

    def test_cri_image_resolution_uses_node_local_immutable_digests(self) -> None:
        imported_manifest = "sha256:" + "a" * 64
        imported_config = "sha256:" + "b" * 64
        imported_ref = f"docker.io/library/import-2026-12-20@{imported_manifest}"
        imported_inventory = {"images": [{
            "id": imported_config,
            "repoTags": ["registry.local/kordex-control-plane:ci"],
            "repoDigests": [imported_ref],
        }]}
        self.assertEqual(
            qs._resolve_cri_image_id(
                imported_inventory, runtime_image_ref=imported_ref, pod_image_id=imported_ref,
            ),
            imported_config,
        )
        self.assertTrue(qs._cri_image_metadata_matches_refs(
            {"imageConfigDigest": imported_config, "repoDigests": [imported_ref]},
            runtime_image_ref=imported_ref, pod_image_id=imported_ref,
        ))
        self.assertFalse(qs._cri_image_metadata_matches_refs(
            {"imageConfigDigest": imported_config, "repoDigests": [f"docker.io/library/import@{'sha256:' + 'e' * 64}"]},
            runtime_image_ref=imported_ref, pod_image_id=imported_ref,
        ))

        registry_manifest = "sha256:" + "c" * 64
        registry_config = "sha256:" + "d" * 64
        registry_ref = f"quay.io/example/agent@{registry_manifest}"
        registry_inventory = {"images": [{
            "id": registry_config, "repoTags": ["quay.io/example/agent:stable"],
            "repoDigests": [registry_ref],
        }]}
        self.assertEqual(
            qs._resolve_cri_image_id(
                registry_inventory, runtime_image_ref=registry_ref, pod_image_id=registry_ref,
            ),
            registry_config,
        )

        with self.assertRaisesRegex(RuntimeError, "missing immutable image identity"):
            qs._resolve_cri_image_id(
                {"images": []}, runtime_image_ref=imported_ref, pod_image_id=imported_ref,
            )
        with self.assertRaisesRegex(RuntimeError, "shared immutable image digest"):
            qs._resolve_cri_image_id(
                imported_inventory, runtime_image_ref=imported_ref,
                pod_image_id=f"registry.local/kordex-control-plane@{'sha256:' + 'e' * 64}",
            )
        with self.assertRaisesRegex(RuntimeError, "shared immutable image digest"):
            qs._resolve_cri_image_id(
                {"images": [{"id": imported_config, "repoTags": ["registry.local/kordex-control-plane:ci"]}]},
                runtime_image_ref="registry.local/kordex-control-plane:ci",
                pod_image_id="registry.local/kordex-control-plane:ci",
            )

    def test_postgres_startup_diagnostic_is_actionable_and_excludes_secret_fields(self) -> None:
        rendered = qs.summarize_postgres_startup_state(
            {
                "items": [{
                    "metadata": {"name": "kordex-postgres-abc"},
                    "spec": {"containers": [{"env": [{"name": "POSTGRES_PASSWORD", "value": "never-print"}]}]},
                    "status": {
                        "phase": "Pending",
                        "initContainerStatuses": [{"name": "copy-tls", "ready": False,
                                                    "state": {"waiting": {
                                                        "reason": "CreateContainerError",
                                                        "message": "runtime denied Bearer abcdef password=hunter2 https://ci-user:ci-pass@registry.example " + "z" * 64,
                                                    }} }],
                        "containerStatuses": [{"name": "postgres", "ready": False,
                                               "state": {"waiting": {"reason": "PodInitializing"}}}],
                    },
                }],
            },
            {"items": [{"metadata": {"name": "kordex-postgres-data"}, "status": {"phase": "Pending"}}]},
            {"items": [{"type": "Warning", "reason": "FailedScheduling",
                         "involvedObject": {"name": "kordex-postgres-abc"},
                         "message": "must not be emitted"}]},
        )
        state = json.loads(rendered)
        self.assertEqual(state["pods"][0]["phase"], "Pending")
        self.assertEqual(state["pods"][0]["containers"][0]["waitingReason"], "CreateContainerError")
        message = state["pods"][0]["containers"][0]["waitingMessage"]
        self.assertIn("runtime denied", message)
        for secret in ("abcdef", "hunter2", "ci-user", "ci-pass", "z" * 64):
            self.assertNotIn(secret, message)
        self.assertEqual(state["persistentVolumeClaims"][0]["phase"], "Pending")
        self.assertEqual(state["warningEventReasons"], {"FailedScheduling": 1})
        self.assertNotIn("never-print", rendered)
        self.assertNotIn("must not be emitted", rendered)

    def test_workload_startup_diagnostic_reports_pod_conditions_without_secrets_or_logs(self) -> None:
        rendered = qs.summarize_workload_startup_state(
            {
                "items": [{
                    "metadata": {"name": "kordex-keycloak-abc"},
                    "spec": {"containers": [{"env": [{"name": "KC_DB_PASSWORD", "value": "never-print"}]}]},
                    "status": {
                        "phase": "Running",
                        "containerStatuses": [{"name": "keycloak", "ready": False,
                                               "state": {"running": {"startedAt": "2026-12-20T12:00:00Z"}},
                                               "lastState": {"terminated": {"reason": "Error", "exitCode": 1}}}],
                        "conditions": [{"type": "Ready", "status": "False", "reason": "ContainersNotReady",
                                        "message": "password=hunter2"}],
                    },
                }],
            },
            {"items": [{"type": "Warning", "reason": "BackOff",
                         "involvedObject": {"name": "kordex-keycloak-abc"},
                         "message": "must not be emitted"}]},
        )
        state = json.loads(rendered)
        self.assertEqual(state["pods"][0]["phase"], "Running")
        self.assertEqual(state["pods"][0]["conditions"][0]["reason"], "ContainersNotReady")
        self.assertNotIn("hunter2", rendered)
        self.assertNotIn("never-print", rendered)
        self.assertNotIn("must not be emitted", rendered)
        self.assertEqual(state["warningEventReasons"], {"BackOff": 1})

    def test_customer_commands_accept_common_context_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            common = Path(td)
            cases = (
                (
                    "install --context",
                    ["install", "--context", "kind-hub", "--profile", "quickstart", "--state-dir", str(common / "install"), "--dry-run"],
                    "kind-hub",
                    "kube_context",
                ),
                (
                    "connect --context",
                    ["connect", "--context", "kind-spoke", "--cluster-name", "eval-spoke", "--hub-url", "https://hub.example:31444", "--ca-cert", str(common / "hub-ca.crt"), "--state-dir", str(common / "connect"), "--dry-run"],
                    "kind-spoke",
                    "spokeContext",
                ),
                (
                    "uninstall --context",
                    ["uninstall", "--context", "kind-hub", "--state-dir", str(common / "uninstall"), "--dry-run"],
                    "kind-hub",
                    "kubeContext",
                ),
                ("install --kube-context compatibility", ["install", "--kube-context", "kind-hub", "--profile", "quickstart", "--dry-run"], "kind-hub", "kube_context"),
                ("connect --spoke-context compatibility", ["connect", "--spoke-context", "kind-spoke", "--cluster-name", "eval-spoke", "--hub-url", "https://hub.example:31444", "--ca-cert", str(common / "hub-ca.crt"), "--dry-run"], "kind-spoke", "spokeContext"),
                ("uninstall --kube-context compatibility", ["uninstall", "--kube-context", "kind-hub", "--dry-run"], "kind-hub", "kubeContext"),
            )
            for name, argv, expected_context, context_key in cases:
                with self.subTest(command=name):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(qs.main(argv), 0)
                    result = json.loads(output.getvalue())
                    self.assertEqual(result["plan"][context_key], expected_context)

    def test_status_never_promotes_stale_or_unenrolled_cluster_to_connected(self) -> None:
        cases = (
            ({"id": "c1", "connected": True, "agentIdentityStatus": "Valid",
              "registrationLifecycleState": "Active"}, "connected", True),
            ({"id": "c2", "connected": False, "agentIdentityStatus": "Valid",
              "registrationLifecycleState": "Active", "lastHeartbeatAt": "2026-12-18T00:00:00Z"},
             "stale_or_disconnected", False),
            ({"id": "c3", "connected": False, "agentIdentityStatus": "Expired",
              "registrationLifecycleState": "Active"}, "expired", False),
            ({"id": "c4", "connected": False, "agentIdentityStatus": "Valid",
              "registrationLifecycleState": "Recovering"}, "recovering", False),
            ({"id": "c5", "connected": False, "agentIdentityStatus": "NotEnrolled"}, "not_enrolled", False),
            ({"id": "c6", "connected": True}, "unknown", False),
        )
        for source, want_state, want_connected in cases:
            with self.subTest(cluster=source["id"]):
                summary = qs.quickstart_status_cluster(source)
                self.assertEqual(summary["state"], want_state)
                self.assertIs(summary["connected"], want_connected)
                self.assertEqual(summary["id"], source["id"])

    def test_quickstart_supporting_images_are_immutable_multiarch_references(self) -> None:
        self.assertEqual(set(qs.QUICKSTART_IMAGES), {"postgres", "keycloak", "edge"})
        lock = json.loads((Path(qs.ROOT) / "scripts/quickstart-images.lock.json").read_text())
        for name, reference in qs.QUICKSTART_IMAGES.items():
            with self.subTest(name=name):
                self.assertRegex(reference, r"^[a-z0-9./:-]+@sha256:[0-9a-f]{64}$")
                entry = lock["images"][name]
                chain = qs._verify_quickstart_image_lock_entry(entry)
                self.assertEqual(chain["indexDigest"], reference.rsplit("@", 1)[1])
                self.assertEqual(set(chain["platforms"]), {"linux/amd64", "linux/arm64"})
                for platform, resolved in chain["platforms"].items():
                    with self.subTest(name=name, platform=platform):
                        self.assertRegex(resolved["manifestDigest"], r"^sha256:[0-9a-f]{64}$")
                        self.assertRegex(resolved["configDigest"], r"^sha256:[0-9a-f]{64}$")

    def test_quickstart_postgres_tls_ownership_uses_runtime_image_account(self) -> None:
        command = qs.quickstart_postgres_tls_copy_command()
        script = command[-1]
        self.assertIn("uid=$(id -u postgres)", script)
        self.assertIn("gid=$(id -g postgres)", script)
        self.assertIn('chown "$uid:$gid"', script)

        # Exercise the exact init-container shell path with harmless command
        # stubs. This proves the image account is used for either UID family
        # and that a root identity fails closed before changing file ownership.
        for uid, gid in (("70", "70"), ("999", "999")):
            with self.subTest(uid=uid, gid=gid), tempfile.TemporaryDirectory() as directory:
                bin_dir = Path(directory) / "bin"
                bin_dir.mkdir()
                calls = Path(directory) / "calls"
                id_script = bin_dir / "id"
                id_script.write_text(
                    "#!/bin/sh\n"
                    "case \"$1:$2\" in\n"
                    f"  -u:postgres) printf '%s\\n' '{uid}' ;;\n"
                    f"  -g:postgres) printf '%s\\n' '{gid}' ;;\n"
                    "  *) exit 2 ;;\n"
                    "esac\n",
                    encoding="utf-8",
                )
                for tool in ("cp", "chmod"):
                    path = bin_dir / tool
                    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    path.chmod(0o755)
                chown = bin_dir / "chown"
                chown.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALL_LOG\"\n", encoding="utf-8")
                for path in (id_script, chown):
                    path.chmod(0o755)
                result = subprocess.run(
                    ["/bin/sh", *command[1:]], check=False, capture_output=True, text=True,
                    env={"PATH": str(bin_dir), "CALL_LOG": str(calls)},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"{uid}:{gid} /tls/server.key /tls/server.crt", calls.read_text())

        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory) / "bin"
            bin_dir.mkdir()
            calls = Path(directory) / "calls"
            id_script = bin_dir / "id"
            id_script.write_text("#!/bin/sh\nprintf '0\\n'\n", encoding="utf-8")
            id_script.chmod(0o755)
            result = subprocess.run(
                ["/bin/sh", *command[1:]], check=False, capture_output=True, text=True,
                env={"PATH": str(bin_dir), "CALL_LOG": str(calls)},
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(calls.exists())

    def test_supporting_image_runtime_identity_binds_imported_alias_to_locked_oci_chain(self) -> None:
        lock = json.loads((Path(qs.ROOT) / "scripts/quickstart-images.lock.json").read_text())
        for name, entry in lock["images"].items():
            with self.subTest(image=name):
                expected = qs._verify_quickstart_image_lock_entry(entry)["platforms"]["linux/amd64"]
                imported_digest = "sha256:" + ("a" if name == "postgres" else "b" if name == "keycloak" else "c") * 64
                imported_ref = f"docker.io/library/import-2026-12-20@{imported_digest}"
                config = expected["configDigest"]
                repo_digests = [imported_ref, entry["reference"]]
                result = qs.verify_quickstart_supporting_image_runtime(
                    entry, declared_image=entry["reference"], node_architecture="amd64",
                    runtime_image_ref=imported_ref, kubernetes_image_id=imported_ref,
                    image_config_digest=config, repo_digests=repo_digests,
                )
                self.assertEqual(result["indexDigest"], entry["reference"].rsplit("@", 1)[1])
                self.assertEqual(result["manifestDigest"], expected["manifestDigest"])
                self.assertEqual(result["configDigest"], config)

                with self.subTest(image=name, rejection="wrong config"):
                    with self.assertRaisesRegex(RuntimeError, "config digest"):
                        qs.verify_quickstart_supporting_image_runtime(
                            entry, declared_image=entry["reference"], node_architecture="amd64",
                            runtime_image_ref=imported_ref, kubernetes_image_id=imported_ref,
                            image_config_digest="sha256:" + "f" * 64, repo_digests=repo_digests,
                        )
                with self.subTest(image=name, rejection="wrong platform config"):
                    with self.assertRaisesRegex(RuntimeError, "config digest"):
                        qs.verify_quickstart_supporting_image_runtime(
                            entry, declared_image=entry["reference"], node_architecture="arm64",
                            runtime_image_ref=imported_ref, kubernetes_image_id=imported_ref,
                            image_config_digest=config, repo_digests=repo_digests,
                        )
                with self.subTest(image=name, rejection="mutable PodSpec image"):
                    with self.assertRaisesRegex(RuntimeError, "exactly match"):
                        qs.verify_quickstart_supporting_image_runtime(
                            entry, declared_image=entry["reference"].split("@", 1)[0] + ":latest",
                            node_architecture="amd64", runtime_image_ref=imported_ref,
                            kubernetes_image_id=imported_ref, image_config_digest=config,
                            repo_digests=repo_digests,
                        )
                with self.subTest(image=name, rejection="different Kubernetes runtime digest"):
                    with self.assertRaisesRegex(RuntimeError, "same immutable runtime image"):
                        qs.verify_quickstart_supporting_image_runtime(
                            entry, declared_image=entry["reference"], node_architecture="amd64",
                            runtime_image_ref=imported_ref,
                            kubernetes_image_id="docker.io/library/import@sha256:" + "d" * 64,
                            image_config_digest=config, repo_digests=repo_digests,
                        )
                with self.subTest(image=name, rejection="missing locked digest ancestry"):
                    with self.assertRaisesRegex(RuntimeError, "no immutable digest linked"):
                        qs.verify_quickstart_supporting_image_runtime(
                            entry, declared_image=entry["reference"], node_architecture="amd64",
                            runtime_image_ref=imported_ref, kubernetes_image_id=imported_ref,
                            image_config_digest=config, repo_digests=[imported_ref],
                        )

    def test_supporting_image_lock_rejects_tampered_index_and_platform_manifest(self) -> None:
        lock = json.loads((Path(qs.ROOT) / "scripts/quickstart-images.lock.json").read_text())
        source = lock["images"]["edge"]
        tampered_index = json.loads(json.dumps(source))
        index_document = json.loads(base64.b64decode(tampered_index["indexManifestBase64"]))
        index_document["mediaType"] = "application/vnd.oci.image.index.v1+json;tampered"
        tampered_index["indexManifestBase64"] = base64.b64encode(
            json.dumps(index_document, separators=(",", ":")).encode()
        ).decode()
        with self.assertRaisesRegex(ValueError, "index bytes do not match"):
            qs._verify_quickstart_image_lock_entry(tampered_index)
        tampered_manifest = json.loads(json.dumps(source))
        platform_entry = tampered_manifest["platforms"]["linux/amd64"]
        manifest_document = json.loads(base64.b64decode(platform_entry["manifestBase64"]))
        manifest_document["mediaType"] = "application/vnd.oci.image.manifest.v1+json;tampered"
        platform_entry["manifestBase64"] = base64.b64encode(
            json.dumps(manifest_document, separators=(",", ":")).encode()
        ).decode()
        with self.assertRaisesRegex(ValueError, "manifest bytes do not match"):
            qs._verify_quickstart_image_lock_entry(tampered_manifest)

    def test_crictl_inspecti_runtime_platform_is_extracted(self) -> None:
        parsed = qs.parse_crictl_inspecti_output(json.dumps({
            "status": {"id": "a" * 64},
            "info": {"imageSpec": {"os": "linux", "architecture": "arm64"}},
        }))
        self.assertEqual(parsed["imageConfigDigest"], "sha256:" + "a" * 64)
        self.assertEqual((parsed["imageOS"], parsed["imageArchitecture"]), ("linux", "arm64"))

    def test_quickstart_oidc_client_allows_only_its_dashboard_logout_return(self) -> None:
        dashboard_url = "https://127.0.0.1:31443"
        realm = qs.build_quickstart_keycloak_realm(dashboard_url, "synthetic-test-password")
        client = realm["clients"][0]
        self.assertFalse(client["directAccessGrantsEnabled"])
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertEqual(client["attributes"]["post.logout.redirect.uris"], f"{dashboard_url}/login*")
        self.assertEqual(client["redirectUris"][-1], qs.OIDC_CALLBACK_URI)
        self.assertEqual(json.loads(realm["attributes"]["acr.loa.map"]), {qs.RECOVERY_REQUIRED_ACR: 2})
        self.assertEqual(realm["browserFlow"], "kordex-recovery-browser")
        loa_two = next(item for item in realm["authenticatorConfig"] if item["alias"] == "kordex-loa2-config")
        self.assertEqual(loa_two["config"], {"loa-condition-level": "2", "loa-max-age": "300"})
        otp_flow = next(item for item in realm["authenticationFlows"] if item["alias"] == "kordex-loa2-mfa")
        self.assertTrue(any(item.get("authenticator") == "auth-otp-form" and item.get("requirement") == "REQUIRED"
                            for item in otp_flow["authenticationExecutions"]))

    def test_postgres_quickstart_bootstrap_creates_separate_idp_database(self) -> None:
        sql = qs.build_quickstart_postgres_init_sql("a" * 48, "b" * 48, "c" * 48)
        self.assertIn("CREATE ROLE kordex_migrator LOGIN PASSWORD", sql)
        self.assertIn("CREATE ROLE kordex_runtime LOGIN PASSWORD", sql)
        self.assertIn("CREATE ROLE kordex_keycloak LOGIN PASSWORD", sql)
        self.assertIn("CREATE DATABASE keycloak OWNER kordex_keycloak", sql)
        self.assertIn("ALTER DATABASE kordex OWNER TO kordex_migrator", sql)
        with self.assertRaisesRegex(ValueError, "generated"):
            qs.build_quickstart_postgres_init_sql("a'; DROP ROLE postgres;--", "b" * 48, "c" * 48)

    def test_verified_release_bundle_uses_declared_digest_pinned_charts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            charts = root / "charts"
            charts.mkdir()
            component_rows = []
            chart_paths = []
            for component in ("control-plane", "dashboard", "agent"):
                relative = f"charts/kordex-{component}-0.7.0-rc.16.tgz"
                path = root / relative
                path.write_bytes(b"digest-pinned chart fixture")
                chart_paths.append(relative)
                image = f"registry.example/kordex/{component}"
                digest = "sha256:" + ("d" if component == "control-plane" else "e" if component == "dashboard" else "f") * 64
                component_rows.append({
                    "component": component, "helmChart": relative, "image": image,
                    "digest": digest, "reference": f"{image}@{digest}",
                })
            (root / "release-manifest.json").write_text(json.dumps({
                "release": "Kordex Community",
                "sourceRevision": "a" * 40,
                "components": component_rows,
                "installers": {"helmCharts": chart_paths},
            }), encoding="utf-8")
            with mock.patch.object(qs, "ROOT", root):
                self.assertEqual(qs._chart_path("control-plane"), root / chart_paths[0])
                self.assertEqual(qs._chart_path("dashboard"), root / chart_paths[1])
                self.assertEqual(qs._chart_path("agent"), root / chart_paths[2])
                self.assertEqual(
                    qs._release_image_reference("control-plane", "localhost/dev:tag"),
                    "registry.example/kordex/control-plane@sha256:" + "d" * 64,
                )
                args = argparse.Namespace(cp_image_repo=None, cp_image_tag=None)
                self.assertEqual(qs._release_image_args(args, "control-plane", "local/cp", "dev"), [])
                with self.assertRaisesRegex(ValueError, "digest-pinned"):
                    qs._release_image_args(
                        argparse.Namespace(cp_image_repo="local/cp", cp_image_tag=None),
                        "control-plane", "local/cp", "dev",
                    )

    def test_release_bundle_chart_path_rejects_manifest_traversal_and_missing_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest_path = root / "release-manifest.json"
            manifest = {
                "release": "Kordex Community", "sourceRevision": "b" * 40,
                "components": [{"component": "agent", "helmChart": "../outside.tgz"}],
                "installers": {"helmCharts": ["../outside.tgz"]},
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with mock.patch.object(qs, "ROOT", root):
                with self.assertRaisesRegex(ValueError, "unsafe"):
                    qs._chart_path("agent")
                manifest["components"][0]["helmChart"] = "charts/missing.tgz"
                manifest["installers"]["helmCharts"] = ["charts/missing.tgz"]
                manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaisesRegex(FileNotFoundError, "missing"):
                    qs._chart_path("agent")

    def test_unique_per_install_0600_secrets_no_shared_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            s1 = qs.generate_unique_install_secrets(Path(td1))
            s2 = qs.generate_unique_install_secrets(Path(td2))
            first_values = {name: path.read_bytes() for name, path in s1.items()}
            s1_retry = qs.generate_unique_install_secrets(Path(td1))
            self.assertEqual({name: path.read_bytes() for name, path in s1_retry.items()}, first_values)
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
            self.assertIn(f"oidc.issuer={qs.QUICKSTART_OIDC_ISSUER}", helm_step["command"])
            self.assertIn(f"recovery.requiredACR={qs.RECOVERY_REQUIRED_ACR}", helm_step["command"])
            install_source = Path(qs.__file__).read_text(encoding="utf-8")
            self.assertIn('"--set", f"recovery.requiredACR={RECOVERY_REQUIRED_ACR}"', install_source)
            self.assertIn('"--set", f"oidc.recoveryRequiredACR={RECOVERY_REQUIRED_ACR}"', install_source)
            self.assertEqual(qs.KEYCLOAK_NODE_PORT, 30443)
            kind_hub = (qs.ROOT / "tests/kind/quickstart-hub.yaml").read_text(encoding="utf-8")
            self.assertRegex(kind_hub, r"containerPort: 30443\n\s+hostPort: 30443")
            with self.assertRaisesRegex(ValueError, "Unsupported profile"):
                qs.build_quickstart_up_plan(
                    kube_context="kind-eval", namespace="kordex-management", release_name="kordex",
                    state_dir=Path(td), profile="production",
                )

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

    def test_target_cluster_identity_reports_context_api_and_tls_failures(self) -> None:
        cases = (
            (RuntimeError('error: context "main" does not exist'), "kubeconfig context is missing"),
            (RuntimeError("Unable to connect to the server: dial tcp 10.0.0.1:6443: i/o timeout"), "Kubernetes API is unreachable"),
            (RuntimeError("tls: failed to verify certificate: x509: certificate signed by unknown authority"), "TLS verification failed"),
            (subprocess.TimeoutExpired("kubectl", timeout=10), "Kubernetes API is unreachable"),
        )
        for error, expected in cases:
            with self.subTest(expected=expected), self.assertRaisesRegex(RuntimeError, expected) as caught:
                qs.verify_target_cluster_identity(
                    ["kubectl", "--context", "main"],
                    runner_fn=lambda _cmd, error=error: (_ for _ in ()).throw(error),
                )
            self.assertIn("no cluster changes were made", str(caught.exception))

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
                payload = {"iss": issuer, "aud": "kordex-dashboard", "exp": int(time.time()) + 60,
                           "sub": "synthetic-subject", "nonce": captured["nonce"][0]}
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
        self.assertEqual(len(captured["nonce"][0]), 32)
        self.assertNotIn("password", captured)

    def test_pkce_browser_flow_rejects_id_token_with_wrong_nonce(self) -> None:
        issuer = "https://id.example.test/realms/kordex"
        ca = Path("/dev/null")
        captured: dict[str, str] = {}

        def browser_open(url: str, **_kwargs: object) -> bool:
            captured.update(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query))
            query = urllib.parse.urlencode({"code": "synthetic-code", "state": captured["state"][0]})
            urllib.request.urlopen(f"http://127.0.0.1:8765/callback?{query}", timeout=5).read()
            return True

        def http_json(method: str, url: str, _ca: Path, **_kwargs: object):
            if url.endswith("/protocol/openid-connect/token"):
                payload = {"iss": issuer, "aud": "kordex-dashboard", "exp": int(time.time()) + 60,
                           "sub": "synthetic-subject", "nonce": "wrong-nonce"}
                encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
                return 200, {"id_token": f"e30.{encoded}.synthetic", "access_token": "synthetic-access"}
            return 200, {"sub": "synthetic-subject"}

        with mock.patch.object(qs.webbrowser, "open", side_effect=browser_open), \
                mock.patch.object(qs, "_http_json", side_effect=http_json), \
                self.assertRaisesRegex(RuntimeError, "nonce did not match"):
            qs._get_admin_id_token_via_pkce(issuer, ca)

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
        sample = {"items": [{"metadata": {"name": "kordex-api-1", "uid": "pod-uid", "labels": {"app.kubernetes.io/name": "kordex-api", "unrelated": "do-not-copy"}}, "spec": {"nodeName": "eval-worker"}, "status": {"containerStatuses": [{"name": "api", "containerID": "containerd://" + "a" * 64, "image": "localhost/kordex-control-plane:dev-058cbe72", "imageID": "sha256:208f8359"}]}}]}
        def run_kubectl(cmd: list[str]) -> str:
            if "namespace" in cmd:
                return json.dumps({"metadata": {"uid": "cluster-uid"}})
            if "get" in cmd and "nodes" in cmd:
                return json.dumps({"items": [{"metadata": {"name": "eval-worker", "uid": "node-uid"}, "status": {"nodeInfo": {"architecture": "amd64"}}}]})
            return json.dumps(sample)
        ids = qs.collect_pod_image_ids(["kubectl"], "kordex-qs", run_kubectl, expected_cluster_uid="cluster-uid")
        self.assertEqual(len(ids), 1)
        self.assertEqual(ids[0]["imageID"], "sha256:208f8359")
        self.assertEqual(ids[0]["nodeName"], "eval-worker")
        self.assertEqual(ids[0]["clusterUID"], "cluster-uid")
        self.assertEqual(ids[0]["podUID"], "pod-uid")
        self.assertEqual(ids[0]["nodeUID"], "node-uid")
        self.assertEqual(ids[0]["containerID"], "containerd://" + "a" * 64)
        self.assertEqual(ids[0]["podLabels"], {"app.kubernetes.io/name": "kordex-api"})
        sample["items"][0]["status"]["initContainerStatuses"] = [{"name": "migrate", "image": "cp", "imageID": "sha256:init"}]
        ids = qs.collect_pod_image_ids(["kubectl"], "kordex-qs", run_kubectl, expected_cluster_uid="cluster-uid")
        self.assertEqual({item["containerType"] for item in ids}, {"container", "initContainer"})
        with self.assertRaises(RuntimeError):
            qs.collect_pod_image_ids(["kubectl"], "kordex-qs", run_kubectl, expected_cluster_uid="other-cluster")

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
            with self.assertRaises(ValueError):
                qs.bind_running_images_to_manifest(
                    manifest_path, kubectl_command=["kubectl", "--context", "kind-test"],
                    namespace="kordex-system", kube_context="kind-test", expected_cluster_uid="cluster-uid",
                    required_components=("dashboard",),
                )

        src = Path(qs.__file__).read_text(encoding="utf-8")
        self.assertIn("PersistentVolumeClaim", src)
        self.assertIn("-bootstrap-first-organization", src)
        self.assertIn('"directAccessGrantsEnabled": False', src)
        self.assertNotIn('"grant_type": "password"', src)
        self.assertNotIn("--runtime-identities-file", src)
        self.assertNotIn("runtime_image_identities", src)

    def test_cosign_skopeo_verification_and_adversarial_regressions(self) -> None:
        import hashlib
        import subprocess
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cand_dir = root / "candidate"
            trust_dir = root / "trusted-keys"
            cand_dir.mkdir(mode=0o700)
            trust_dir.mkdir(mode=0o700)
            trusted_pub = trust_dir / "release.pub"
            trusted_pub.write_text("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n", encoding="utf-8")
            inline_pub = cand_dir / "untrusted-inline.pub"
            inline_pub.write_text("-----BEGIN PUBLIC KEY-----\nINLINE\n-----END PUBLIC KEY-----\n", encoding="utf-8")
            fake_cosign = trust_dir / "cosign"
            fake_cosign.write_text("#!/bin/sh\necho 'GitVersion: v3.1.4'\n", encoding="utf-8")
            os.chmod(fake_cosign, 0o700)
            fake_skopeo = trust_dir / "skopeo"
            fake_skopeo.write_text("#!/bin/sh\necho 'skopeo version 1.24.0'\n", encoding="utf-8")
            os.chmod(fake_skopeo, 0o700)
            fake_kubectl = trust_dir / "kubectl"
            fake_kubectl.write_text("#!/bin/sh\nprintf 'clientVersion:\\n  gitVersion: v1.36.4\\n'\n", encoding="utf-8")
            os.chmod(fake_kubectl, 0o700)
            pins = {
                "cosignVersion": "v3.1.4", "cosignSha256": qs._sha256_file(fake_cosign),
                "skopeoVersion": "1.24.0", "skopeoSha256": qs._sha256_file(fake_skopeo),
                "skopeoPath": str(fake_skopeo),
                "kubectlVersion": "v1.36.4", "kubectlSha256": qs._sha256_file(fake_kubectl),
                "kubectlPath": str(fake_kubectl),
            }

            archive = cand_dir / "kordex-control-plane.oci"
            archive_bytes = b"deterministic-oci-archive-bytes"
            archive.write_bytes(archive_bytes)
            archive_sha = hashlib.sha256(archive_bytes).hexdigest()
            config_digest = "sha256:" + "b" * 64
            layer_diff = "sha256:" + "1" * 64
            raw_manifest = json.dumps({"schemaVersion": 2, "config": {"digest": config_digest}}).encode()
            manifest_digest = "sha256:" + hashlib.sha256(raw_manifest).hexdigest()
            revision = "058cbe720bb2bdd1d5cc0526556c4967ae387f69"
            cfg_json = json.dumps({
                "os": "linux", "architecture": "amd64", "rootfs": {"diff_ids": [layer_diff]},
                "config": {"Labels": {"org.opencontainers.image.revision": revision}},
            })
            inventory = {
                "sourceCommit": revision,
                "artifacts": [{
                    "component": "control-plane", "tag": "localhost/kordex-control-plane:dev-058cbe72",
                    "archiveFile": archive.name, "archiveSha256": archive_sha,
                    "ociManifestDigest": manifest_digest, "imageConfigDigest": config_digest,
                    "layerDiffIDs": [layer_diff], "sourceRevision": revision, "platform": "linux/amd64",
                }],
            }
            inventory_path = cand_dir / "release-inventory.json"
            inventory_path.write_text(json.dumps(inventory), encoding="utf-8")
            os.chmod(inventory_path, 0o600)
            signed_payload_sha = hashlib.sha256(inventory_path.read_bytes()).hexdigest()
            bundle = cand_dir / "release-inventory.json.cosign.bundle.json"
            bundle.write_text('{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}', encoding="utf-8")

            image_ref = "docker.io/library/import-2026-12-20@" + manifest_digest
            container_id = "c" * 64
            pod = {
                "pod": "kordex-api-1", "podUID": "pod-123", "podNamespace": "kordex-system", "clusterUID": "cluster-456",
                "nodeUID": "node-789", "nodeArchitecture": "amd64", "containerID": "containerd://" + container_id,
                "nodeName": "eval-worker", "container": "api", "containerState": "running", "phase": "Running",
                "image": inventory["artifacts"][0]["tag"], "imageID": image_ref,
            }
            rt_key = ("eval-worker", "pod-123", container_id, image_ref)
            runtime_record = {
                "clusterUID": "cluster-456", "nodeName": "eval-worker", "nodeUID": "node-789", "nodeArchitecture": "amd64",
                "podUID": "pod-123", "containerID": container_id, "containerName": "api", "runtimeImageRef": image_ref,
                "runtimeProvider": "podman", "runtimeExecutable": "/usr/bin/podman",
                "imageConfigDigest": config_digest, "layerDiffIDs": [layer_diff], "sourceRevision": revision,
                "repoDigests": [image_ref],
            }
            staged_seen: list[Path] = []
            skopeo_calls: list[list[str]] = []
            mutate_candidate_during_cosign = {"enabled": False}

            def make_runner(*, signature_ok: bool = True, raw: bytes = raw_manifest,
                            copied_raw: bytes | None = None, config: str = cfg_json):
                def run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess:
                    actual = cmd[cmd.index("--") + 1:] if cmd and cmd[0] == "/usr/bin/unshare" else cmd
                    if actual[0] == str(fake_cosign):
                        self.assertEqual(actual[1], "verify-blob")
                        self.assertIn("--insecure-ignore-tlog=true", actual)
                        self.assertNotIn("--offline=true", actual)
                        self.assertEqual(actual[actual.index("--key") + 1], str(trusted_pub))
                        staged_bundle = Path(actual[actual.index("--bundle") + 1])
                        staged_inventory = Path(actual[-1])
                        self.assertNotEqual(staged_bundle, bundle)
                        self.assertNotEqual(staged_inventory, inventory_path)
                        self.assertEqual(staged_bundle.stat().st_mode & 0o777, 0o400)
                        self.assertEqual(staged_inventory.stat().st_mode & 0o777, 0o400)
                        self.assertNotIn("tcp://", str(kw.get("env", {})))
                        valid = signature_ok and hashlib.sha256(Path(actual[-1]).read_bytes()).hexdigest() == signed_payload_sha
                        if mutate_candidate_during_cosign["enabled"]:
                            inventory_path.write_text('{"sourceCommit":"' + "f" * 40 + '","artifacts":[]}', encoding="utf-8")
                            bundle.write_text('{"tampered":true}', encoding="utf-8")
                        return subprocess.CompletedProcess(cmd, 0 if valid else 1, "", "" if valid else "signature mismatch")
                    if actual[0] == str(fake_skopeo) and actual[1] == "copy":
                        skopeo_calls.append(actual)
                        self.assertIn("--preserve-digests", actual)
                        source_ref = next(arg for arg in actual if arg.startswith("oci-archive:"))
                        staged = Path(source_ref.split(":", 1)[1])
                        self.assertNotEqual(staged, archive)
                        self.assertEqual(staged.read_bytes(), archive.read_bytes())
                        self.assertEqual(staged.stat().st_mode & 0o777, 0o400)
                        staged_seen.append(staged)
                        return subprocess.CompletedProcess(cmd, 0, "", "")
                    if actual[0] == str(fake_skopeo) and actual[1:3] == ["inspect", "--raw"]:
                        skopeo_calls.append(actual)
                        inspected_raw = raw if actual[-1].startswith("oci-archive:") or copied_raw is None else copied_raw
                        return subprocess.CompletedProcess(cmd, 0, inspected_raw, "")
                    if actual[0] == str(fake_skopeo) and actual[1:3] == ["inspect", "--config"]:
                        return subprocess.CompletedProcess(cmd, 0, config, "")
                    raise AssertionError(f"Unexpected verification tool call: {cmd}")
                return run

            def bind(*, runner=None, runtime=None, pod_images=None, required_components=("control-plane",)):
                with patch.object(qs, "_verification_tool_lock", return_value=pins), \
                     patch.object(qs, "collect_live_runtime_identities", return_value={
                         "podImageIDs": [pod] if pod_images is None else pod_images,
                         "identities": runtime if runtime is not None else {rt_key: runtime_record},
                     }) as identity_collector:
                    result = qs.bind_running_images_to_manifest(
                        inventory_path, kubectl_command=["kubectl", "--context", "kind-eval-hub"],
                        namespace="kordex-system", kube_context="kind-eval-hub", expected_cluster_uid="cluster-456",
                        required_components=required_components,
                        artifact_dir=cand_dir, public_key_path=trusted_pub, cosign_bin=fake_cosign,
                        tool_runner_fn=runner or make_runner(),
                    )
                    identity_collector.assert_called_once()
                    self.assertEqual(identity_collector.call_args.kwargs["candidate_dirs"], (cand_dir, cand_dir, cand_dir))
                    return result

            # Valid signature and image content are bound to the exact Pod UID, node UID and CRI container ID.
            verified = bind()
            self.assertTrue(verified["matched"])
            self.assertTrue(verified["signatureVerified"])
            self.assertTrue(verified["ociArchiveContentsVerified"])
            self.assertEqual(verified["verifiedSourceCommit"], revision)
            self.assertEqual(verified["matches"][0]["podUID"], "pod-123")
            self.assertEqual(verified["matches"][0]["nodeUID"], "node-789")
            self.assertEqual(verified["matches"][0]["containerID"], container_id)
            self.assertEqual(verified["matches"][0]["verifiedManifestDigest"], manifest_digest)
            self.assertEqual(verified["matches"][0]["containerName"], "api")
            self.assertEqual(verified["matches"][0]["runtimeProvider"], "podman")
            self.assertEqual(verified["nonInventoryImages"], [])
            self.assertTrue(staged_seen)
            self.assertFalse(staged_seen[-1].exists(), "staged archive must be removed after verification")
            mismatched_manifest_runtime = dict(runtime_record, runtimeImageRef="docker.io/library/import@sha256:" + "e" * 64,
                                              repoDigests=["docker.io/library/import@sha256:" + "e" * 64])
            mismatched_manifest = bind(runtime={rt_key: mismatched_manifest_runtime})
            self.assertFalse(mismatched_manifest["matched"])
            self.assertIn("OCI manifest digest is absent", mismatched_manifest["digestMismatches"][0]["reason"])
            self.assertLess(skopeo_calls.index(next(call for call in skopeo_calls if call[1:3] == ["inspect", "--raw"])),
                            skopeo_calls.index(next(call for call in skopeo_calls if call[1] == "copy")),
                            "source archive manifest is inspected before Skopeo platform resolution")
            no_pods = bind(pod_images=[])
            self.assertFalse(no_pods["matched"])
            self.assertEqual(no_pods["missingRequiredComponents"], ["control-plane"])
            completed_bootstrap = dict(pod, pod="kordex-bootstrap-abc", podUID="bootstrap-uid",
                                       podOwnerKind="Job", phase="Succeeded", containerState="terminated",
                                       containerExitCode=0)
            with_completed_job = bind(pod_images=[pod, completed_bootstrap])
            self.assertTrue(with_completed_job["matched"])
            failed_job = dict(pod, pod="kordex-bootstrap-failed", podUID="failed-job-uid",
                              podOwnerKind="Job", phase="Failed", containerState="terminated", containerExitCode=1)
            with_failed_job = bind(pod_images=[pod, failed_job])
            self.assertFalse(with_failed_job["matched"])
            self.assertTrue(any("not an active Pod container" in item["reason"] for item in with_failed_job["digestMismatches"]))
            unknown_sidecar = dict(pod, image="docker.io/library/busybox:latest", container="sidecar",
                                   containerID="containerd://" + "d" * 64)
            with_unknown_sidecar = bind(pod_images=[pod, unknown_sidecar])
            self.assertFalse(with_unknown_sidecar["matched"])
            self.assertIn("docker.io/library/busybox:latest", with_unknown_sidecar["unmatchedKordexImages"])
            with self.assertRaises(ValueError):
                qs._validate_signed_inventory({**inventory, "artifacts": [{**inventory["artifacts"][0], "archiveFile": "../escape.oci"}]})
            arm_entry = {**inventory["artifacts"][0], "tag": "localhost/kordex-control-plane:arm64",
                         "archiveFile": "kordex-control-plane-arm64.oci", "platform": "linux/arm64"}
            qs._validate_signed_inventory({**inventory, "artifacts": [inventory["artifacts"][0], arm_entry]})
            with self.assertRaises(ValueError):
                qs._validate_signed_inventory({**inventory, "artifacts": [inventory["artifacts"][0], inventory["artifacts"][0]]})
            with self.assertRaisesRegex(ValueError, "missing required runtime components"):
                with patch.object(qs, "_verification_tool_lock", return_value=pins):
                    qs.bind_running_images_to_manifest(
                        inventory_path, kubectl_command=["kubectl", "--context", "kind-eval-hub"],
                        namespace="kordex-system", kube_context="kind-eval-hub", expected_cluster_uid="cluster-456",
                        required_components=("agent",), artifact_dir=cand_dir, public_key_path=trusted_pub,
                        cosign_bin=fake_cosign, tool_runner_fn=make_runner(),
                    )
            # Ambiguous index archives are rejected before Skopeo can select a platform.
            multi_index = json.dumps({"schemaVersion": 2, "manifests": [
                {"digest": manifest_digest, "platform": {"os": "linux", "architecture": "amd64"}},
                {"digest": "sha256:" + "e" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
            ]}).encode()
            mismatch = bind(runner=make_runner(raw=multi_index))
            self.assertFalse(mismatch["matched"])
            self.assertIn("unambiguous single-image manifest", mismatch["archiveMismatches"][0]["reason"])
            substituted_copy = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + "e" * 64}}).encode()
            mismatch = bind(runner=make_runner(copied_raw=substituted_copy))
            self.assertFalse(mismatch["matched"])
            self.assertIn("Skopeo changed OCI manifest content", mismatch["archiveMismatches"][0]["reason"])
            wrong_arch_config = json.dumps({"os": "linux", "architecture": "arm64", "rootfs": {"diff_ids": [layer_diff]},
                "config": {"Labels": {"org.opencontainers.image.revision": revision}}})
            mismatch = bind(runner=make_runner(config=wrong_arch_config))
            self.assertFalse(mismatch["matched"])
            self.assertIn("platform mismatch", mismatch["archiveMismatches"][0]["reason"])
            wrong_revision_config = json.dumps({"os": "linux", "architecture": "amd64", "rootfs": {"diff_ids": [layer_diff]},
                "config": {"Labels": {"org.opencontainers.image.revision": "f" * 40}}})
            mismatch = bind(runner=make_runner(config=wrong_revision_config))
            self.assertFalse(mismatch["matched"])
            self.assertIn("sourceRevision mismatch", mismatch["archiveMismatches"][0]["reason"])

            # Candidate-supplied trust key and invalid Cosign signature fail closed.
            with self.assertRaises(PermissionError):
                with patch.object(qs, "_verification_tool_lock", return_value=pins):
                    qs.bind_running_images_to_manifest(
                        inventory_path, kubectl_command=["kubectl", "--context", "kind-eval-hub"],
                        namespace="kordex-system", kube_context="kind-eval-hub", expected_cluster_uid="cluster-456",
                        required_components=("control-plane",),
                        artifact_dir=cand_dir, public_key_path=inline_pub, cosign_bin=fake_cosign,
                        tool_runner_fn=make_runner(),
                    )
            with self.assertRaises(ValueError):
                bind(runner=make_runner(signature_ok=False))
            key_link = cand_dir / "linked-trust.pub"
            key_link.symlink_to(trusted_pub)
            with self.assertRaisesRegex(PermissionError, "symlinked trusted signing key"):
                qs.verify_cosign_signed_inventory(inventory_path, bundle, key_link, artifact_dir=cand_dir,
                                                   cosign_bin=fake_cosign, runner_fn=make_runner())
            bad_tool_pins = dict(pins, cosignSha256="0" * 64)
            with patch.object(qs, "_verification_tool_lock", return_value=bad_tool_pins):
                with self.assertRaises(PermissionError):
                    qs.verify_cosign_signed_inventory(inventory_path, bundle, trusted_pub, artifact_dir=cand_dir, cosign_bin=fake_cosign)
            bad_skopeo_pins = dict(pins, skopeoSha256="0" * 64)
            with patch.object(qs, "_verification_tool_lock", return_value=bad_skopeo_pins):
                with self.assertRaisesRegex(PermissionError, "digest mismatch"):
                    qs.verify_oci_archive_with_skopeo(archive, inventory["artifacts"][0], runner_fn=make_runner(), skopeo_bin=fake_skopeo)

            # A forged source revision changes the signed inventory bytes and is rejected by Cosign.
            inventory_path.write_text(json.dumps({**inventory, "artifacts": [{**inventory["artifacts"][0], "sourceRevision": "f" * 40}]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                bind()
            inventory_path.write_text(json.dumps(inventory), encoding="utf-8")

            # The exact inventory that Cosign verified is parsed even if source paths change concurrently.
            mutate_candidate_during_cosign["enabled"] = True
            staged_result = bind()
            mutate_candidate_during_cosign["enabled"] = False
            self.assertTrue(staged_result["matched"])
            self.assertEqual(staged_result["verifiedSourceCommit"], revision)
            self.assertEqual(staged_result["inventorySha256"], signed_payload_sha)
            inventory_path.write_text(json.dumps(inventory), encoding="utf-8")
            bundle.write_text('{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}', encoding="utf-8")

            # Substituted OCI manifest, wrong-node CRI identity and tampered archive all fail closed.
            substituted = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + "f" * 64}}).encode()
            mismatch = bind(runner=make_runner(raw=substituted))
            self.assertFalse(mismatch["matched"])
            self.assertIn("OCI manifest digest mismatch", mismatch["archiveMismatches"][0]["reason"])
            wrong_node = {("eval-control-plane", "pod-123", container_id, image_ref): runtime_record}
            mismatch = bind(runtime=wrong_node)
            self.assertFalse(mismatch["matched"])
            self.assertEqual(len(mismatch["digestMismatches"]), 1)
            unrelated = dict(pod, pod="metrics-agent-0", podUID="metrics-pod-uid",
                             container="metrics", image="registry.example/metrics:v4",
                             imageID="sha256:" + "d" * 64, podOwnerName="metrics-agent",
                             podLabels={"app.kubernetes.io/name": "metrics-agent"})
            report = bind(pod_images=[pod, unrelated])
            self.assertTrue(report["matched"])
            self.assertEqual(len(report["matches"]), 1)
            self.assertEqual(report["nonInventoryImages"], [{
                "podNamespace": "kordex-system", "podName": "metrics-agent-0", "podUID": "metrics-pod-uid",
                "nodeName": "eval-worker", "containerName": "metrics", "image": "registry.example/metrics:v4",
                "imageID": "sha256:" + "d" * 64, "classification": "outside_kordex_component_inventory",
            }])
            archive.write_bytes(b"tampered-oci-archive-bytes")
            mismatch = bind()
            self.assertFalse(mismatch["matched"])
            self.assertIn("Archive SHA-256 mismatch", mismatch["archiveMismatches"][0]["reason"])
            archive.unlink()
            external_archive = root / "outside.oci"
            external_archive.write_bytes(archive_bytes)
            archive.symlink_to(external_archive)
            mismatch = bind()
            self.assertFalse(mismatch["matched"])
            self.assertTrue(mismatch["archiveMismatches"])
            with self.assertRaises(TypeError):
                qs.bind_running_images_to_manifest(
                    [pod], inventory_path, kubectl_command=["kubectl"], namespace="kordex-system",
                    kube_context="kind-eval-hub", expected_cluster_uid="cluster-456",
                    runtime_image_identities={rt_key: runtime_record},  # type: ignore[call-arg]
                )

    def test_collect_live_runtime_identities_binds_cluster_pod_node_and_container(self) -> None:
        import subprocess
        from unittest.mock import patch

        image_ref = "docker.io/library/import@sha256:" + "a" * 64
        container_id = "c" * 64
        config_id = "sha256:" + "b" * 64
        crictl_image = json.dumps({
            "status": {"id": config_id, "repoDigests": [image_ref]},
            "info": {"imageSpec": {"rootfs": {"diff_ids": ["sha256:" + "1" * 64]},
                "config": {"Labels": {"org.opencontainers.image.revision": "058cbe720bb2bdd1d5cc0526556c4967ae387f69"}}}},
        })
        crictl_images = json.dumps({"images": [{"id": config_id, "repoDigests": [image_ref]}]})
        crictl_container = json.dumps({"status": {
            "id": container_id, "imageRef": image_ref, "metadata": {"name": "api"},
            "labels": {
                "io.kubernetes.pod.name": "kordex-api-1", "io.kubernetes.pod.namespace": "kordex-system",
                "io.kubernetes.pod.uid": "pod-uid", "io.kubernetes.container.name": "api",
            },
        }})
        item = {
            "pod": "kordex-api-1", "podUID": "pod-uid", "podNamespace": "kordex-system", "clusterUID": "cluster-uid", "nodeUID": "node-uid", "nodeArchitecture": "amd64",
            "nodeName": "eval-worker", "containerID": "containerd://" + container_id,
            "container": "api", "containerState": "running", "phase": "Running",
            "image": "localhost/kordex-control-plane:dev", "imageID": image_ref,
            "podOwnerKind": "ReplicaSet", "podOwnerName": "kordex-api", "podLabels": {"app.kubernetes.io/name": "kordex-api"},
        }
        seen: list[list[str]] = []
        cluster_label = {"value": "eval-hub"}

        def fake_probe(cmd: list[str], **kw: object) -> subprocess.CompletedProcess:
            self.assertNotIn("CONTAINER_HOST", kw.get("env", {}))
            self.assertNotIn("DOCKER_HOST", kw.get("env", {}))
            self.assertNotIn("DOCKER_CONTEXT", kw.get("env", {}))
            if cmd[0] == "/usr/bin/podman" and cmd[1:4] == ["--remote=false", "container", "inspect"]:
                if cmd[-1] != "eval-worker":
                    return subprocess.CompletedProcess(cmd, 1, "", "missing")
                labels = {"io.x-k8s.kind.cluster": cluster_label["value"], "io.x-k8s.kind.role": "worker"}
                return subprocess.CompletedProcess(cmd, 0, json.dumps([{"Name": "/eval-worker", "Config": {"Labels": labels}}]), "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        def fake_runner(cmd: list[str]) -> str:
            seen.append(cmd)
            if cmd[-2:] == ["images", "--output=json"]:
                return crictl_images
            if len(cmd) >= 2 and cmd[-2] == "inspect" and "inspecti" not in cmd:
                return crictl_container
            if "inspecti" in cmd:
                self.assertEqual(cmd[-1], config_id)
                return crictl_image
            raise AssertionError(cmd)

        def trusted_runtime(name: str) -> str | None:
            return "/usr/bin/podman" if name == "podman" else None

        kubectl_dir = Path(tempfile.mkdtemp(prefix="kordex-test-kubectl-"))
        kubectl_dir.chmod(0o700)
        self.addCleanup(lambda: __import__("shutil").rmtree(kubectl_dir, ignore_errors=True))
        pinned_kubectl = kubectl_dir / "kubectl"
        pinned_kubectl.write_text("#!/bin/sh\nprintf 'clientVersion:\\n  gitVersion: v1.36.4\\n'\n", encoding="utf-8")
        os.chmod(pinned_kubectl, 0o700)
        kubectl_pins = {
            "kubectlVersion": "v1.36.4", "kubectlSha256": qs._sha256_file(pinned_kubectl),
            "kubectlPath": str(pinned_kubectl),
        }
        with patch.object(qs, "_verification_tool_lock", return_value=kubectl_pins), \
             patch.object(qs, "collect_pod_image_ids", return_value=[item]) as pod_collector, \
             patch.object(qs, "_trusted_local_runtime_binary", side_effect=trusted_runtime), \
             patch.object(qs, "_docker_local_socket", return_value=None), \
             patch.dict(os.environ, {
                 "CONTAINER_HOST": "ssh://attacker.invalid/run/podman/podman.sock",
                 "DOCKER_HOST": "tcp://attacker.invalid:2375",
                 "DOCKER_CONTEXT": "attacker",
                 "KIND_EXPERIMENTAL_PROVIDER": "docker",
             }, clear=False):
            evidence = qs.collect_live_runtime_identities(
                "kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "cluster-uid",
                runner_fn=fake_runner, probe_fn=fake_probe,
            )
            identities = evidence["identities"]
            self.assertEqual(evidence["podImageIDs"], [item])
            pod_collector.assert_called_once_with(
                [str(pinned_kubectl), "--context", "kind-eval-hub"], "kordex-system", expected_cluster_uid="cluster-uid",
            )
            record = identities[("eval-worker", "pod-uid", container_id, image_ref)]
            self.assertEqual(record["imageConfigDigest"], config_id)
            self.assertEqual(record["criImageID"], config_id)
            self.assertEqual(record["nodeUID"], "node-uid")
            self.assertEqual(record["podUID"], "pod-uid")
            self.assertEqual(record["containerID"], container_id)
            self.assertEqual(record["containerName"], "api")
            self.assertEqual(record["runtimeProvider"], "podman")
            self.assertIn(["/usr/bin/podman", "--remote=false", "exec", "eval-worker", "crictl", "inspect", container_id], seen)

            # Runtime labels must name the same Kind cluster as the selected Kubernetes context.
            cluster_label["value"] = "other-cluster"
            with self.assertRaisesRegex(RuntimeError, "not found in active container runtime"):
                qs.collect_live_runtime_identities("kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "cluster-uid", runner_fn=fake_runner, probe_fn=fake_probe)
            cluster_label["value"] = "eval-hub"

            with self.assertRaisesRegex(RuntimeError, "explicit kubectl context"):
                qs.collect_live_runtime_identities("kind-eval-hub", ["kubectl", "--context", "kind-other"], "kordex-system", "cluster-uid", runner_fn=fake_runner, probe_fn=fake_probe)

            with self.assertRaisesRegex(RuntimeError, "cluster UID"):
                qs.collect_live_runtime_identities("kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "wrong-cluster-uid", runner_fn=fake_runner, probe_fn=fake_probe)

            wrong_container = dict(item, containerID="containerd://" + "d" * 64)
            with self.assertRaisesRegex(RuntimeError, "CRI container identity"):
                with patch.object(qs, "collect_pod_image_ids", return_value=[wrong_container]):
                    qs.collect_live_runtime_identities("kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "cluster-uid", runner_fn=fake_runner, probe_fn=fake_probe)

            wrong_node = dict(item, nodeName="eval-control-plane")
            with self.assertRaisesRegex(RuntimeError, "not found in active container runtime"):
                with patch.object(qs, "collect_pod_image_ids", return_value=[wrong_node]):
                    qs.collect_live_runtime_identities("kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "cluster-uid", runner_fn=fake_runner, probe_fn=fake_probe)

            wrong_image = json.dumps({"status": {
                "id": container_id, "imageRef": "registry.invalid/image@sha256:" + "f" * 64,
                "metadata": {"name": "api"},
                "labels": json.loads(crictl_container)["status"]["labels"],
            }})
            with self.assertRaisesRegex(RuntimeError, "CRI image reference does not match"):
                qs.collect_live_runtime_identities(
                    "kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "cluster-uid",
                    runner_fn=lambda cmd: wrong_image if cmd[-2:] == ["inspect", container_id] else fake_runner(cmd),
                    probe_fn=fake_probe,
                )

            wrong_name = json.dumps({"status": {
                "id": container_id, "imageRef": image_ref, "metadata": {"name": "different-container"},
                "labels": crictl_container and json.loads(crictl_container)["status"]["labels"],
            }})
            with self.assertRaisesRegex(RuntimeError, "CRI container name"):
                qs.collect_live_runtime_identities(
                    "kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "cluster-uid",
                    runner_fn=lambda cmd: wrong_name if cmd[-2:] == ["inspect", container_id] else fake_runner(cmd),
                    probe_fn=fake_probe,
                )

        # A successful init container is verified through CRI; a failed Job is never silently omitted.
        init_item = dict(item, containerType="initContainer", containerState="terminated", containerExitCode=0)
        with patch.object(qs, "_verification_tool_lock", return_value=kubectl_pins), \
             patch.object(qs, "collect_pod_image_ids", return_value=[init_item]), \
             patch.object(qs, "_trusted_local_runtime_binary", side_effect=trusted_runtime), \
             patch.object(qs, "_docker_local_socket", return_value=None):
            init_evidence = qs.collect_live_runtime_identities(
                "kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "cluster-uid",
                runner_fn=fake_runner, probe_fn=fake_probe,
            )
            self.assertEqual(len(init_evidence["identities"]), 1)

        failed_job = dict(item, podOwnerKind="Job", podOwnerName="kordex-bootstrap", phase="Failed",
                          containerState="terminated", containerExitCode=1)
        with patch.object(qs, "_verification_tool_lock", return_value=kubectl_pins), \
             patch.object(qs, "collect_pod_image_ids", return_value=[failed_job]):
            with self.assertRaisesRegex(RuntimeError, "is not running"):
                qs.collect_live_runtime_identities(
                    "kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"], "kordex-system", "cluster-uid",
                    runner_fn=fake_runner, probe_fn=fake_probe,
                )

    def test_pinned_kubectl_binary_hash_version_and_location_are_enforced(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory(prefix="kordex-kubectl-pin-") as td:
            outside = Path(td) / "trusted"
            candidate = Path(td) / "candidate"
            outside.mkdir(mode=0o700)
            candidate.mkdir(mode=0o700)
            kubectl = outside / "kubectl"
            kubectl.write_text("#!/bin/sh\nprintf 'clientVersion:\\n  gitVersion: v1.36.4\\n'\n", encoding="utf-8")
            os.chmod(kubectl, 0o700)
            pins = {"kubectlVersion": "v1.36.4", "kubectlSha256": qs._sha256_file(kubectl), "kubectlPath": str(kubectl)}
            with patch.object(qs, "_verification_tool_lock", return_value=pins):
                command = qs._verified_kubectl_command(
                    ["kubectl", "--context", "kind-eval-hub"], expected_context="kind-eval-hub",
                )
                self.assertEqual(command, [str(kubectl), "--context", "kind-eval-hub"])
                kubectl.write_text("#!/bin/sh\necho substituted\n", encoding="utf-8")
                with self.assertRaisesRegex(PermissionError, "digest mismatch"):
                    qs._verified_kubectl_command(
                        ["kubectl", "--context", "kind-eval-hub"], expected_context="kind-eval-hub",
                    )
            packaged_in_candidate = candidate / "kubectl"
            packaged_in_candidate.write_text("#!/bin/sh\nprintf 'clientVersion:\\n  gitVersion: v1.36.4\\n'\n", encoding="utf-8")
            os.chmod(packaged_in_candidate, 0o700)
            candidate_pins = {"kubectlVersion": "v1.36.4", "kubectlSha256": qs._sha256_file(packaged_in_candidate),
                              "kubectlPath": str(packaged_in_candidate)}
            with patch.object(qs, "_verification_tool_lock", return_value=candidate_pins):
                with self.assertRaisesRegex(PermissionError, "outside the candidate bundle"):
                    qs._verified_kubectl_command(
                        ["kubectl", "--context", "kind-eval-hub"], expected_context="kind-eval-hub",
                        candidate_dirs=(candidate,),
                    )
                with self.assertRaisesRegex(PermissionError, "outside the candidate bundle"):
                    qs.collect_live_runtime_identities(
                        "kind-eval-hub", ["kubectl", "--context", "kind-eval-hub"],
                        "kordex-system", "cluster-uid", candidate_dirs=(candidate,),
                    )

    def test_kubectl_verifier_pin_is_arch_specific_and_fail_closed(self) -> None:
        from unittest.mock import patch

        build_lock = json.loads((Path(qs.__file__).resolve().parents[1] / "scripts" / "community-local-build-tools.json").read_text())
        skopeo_lock = json.loads((Path(qs.__file__).resolve().parents[1] / "tools" / "skopeo" / "rocky-10.json").read_text())
        with patch.object(qs.platform, "machine", return_value="x86_64"):
            amd64 = qs._verification_tool_lock()
        with patch.object(qs.platform, "machine", return_value="aarch64"):
            arm64 = qs._verification_tool_lock()
        self.assertEqual(amd64["kubectlVersion"], "v1.36.4")
        self.assertEqual(amd64["kubectlSha256"], "8b8f088da2dab964f853b38464033b1be15ede2839eca751482357c45abdd05a")
        self.assertEqual(arm64["kubectlVersion"], "v1.36.4")
        self.assertEqual(arm64["kubectlSha256"], "0ecf44450ee6063bf19dd166a103ee6df4a9034455c2abce626e6eea657d73fb")

        broken_build = json.loads(json.dumps(build_lock))
        del broken_build["quickstartVerifier"]["kubectl"]["linux-arm64"]
        with patch.object(qs.platform, "machine", return_value="aarch64"), \
             patch.object(qs.json, "loads", side_effect=[broken_build, skopeo_lock]):
            with self.assertRaisesRegex(RuntimeError, "artifact-verification tools are unavailable"):
                qs._verification_tool_lock()

        malformed_build = json.loads(json.dumps(build_lock))
        malformed_build["quickstartVerifier"]["kubectl"]["linux-arm64"]["sha256"] = "bad"
        with patch.object(qs.platform, "machine", return_value="aarch64"), \
             patch.object(qs.json, "loads", side_effect=[malformed_build, skopeo_lock]):
            with self.assertRaisesRegex(RuntimeError, "kubectl version or SHA-256 is invalid"):
                qs._verification_tool_lock()


if __name__ == "__main__":
    unittest.main(verbosity=2)
