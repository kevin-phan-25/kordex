from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml

from scripts import community_rc_release as release


ROOT = Path(__file__).resolve().parent.parent
SOURCE_ROOT = Path(os.environ.get("KORDEX_RELEASE_SOURCE_ROOT", ROOT)).resolve()
WORKFLOW_PATH = ROOT / ".github/workflows/community-rc-release.yaml"


def evidence_fixture(directory: Path) -> Path:
    root = directory / "evidence"
    root.mkdir()
    for index, component in enumerate(release.COMPONENTS, 1):
        folder = root / component
        folder.mkdir()
        sbom_name = f"{component}.cdx.json"
        sbom = folder / sbom_name
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": component}]}))
        digest = "sha256:" + f"{index:064x}"
        image = release.IMAGE_PREFIX + component
        row = {
            "component": component,
            "releaseTag": release.RELEASE_TAG,
            "sourceCommit": release.SOURCE_COMMIT,
            "sourceRef": release.SOURCE_REF,
            "platform": release.ARCHITECTURE,
            "image": image,
            "digest": digest,
            "imageReference": f"{image}@{digest}",
            "signatureVerified": True,
            "provenanceVerified": True,
            "sbomAttestationVerified": True,
            "visibilityVerified": True,
            "sbomFile": sbom_name,
            "sbomSha256": hashlib.sha256(sbom.read_bytes()).hexdigest(),
        }
        (folder / "component.json").write_text(json.dumps(row))
    return root


class CommunityReleaseContractTests(unittest.TestCase):
    def test_exact_five_community_images_only(self) -> None:
        self.assertEqual(
            release.COMPONENTS,
            ("control-plane", "dashboard", "agent", "agent-relay", "operator"),
        )
        self.assertEqual(len(set(release.COMPONENTS)), 5)

    def test_exact_semver_rc_tag_and_source_commit(self) -> None:
        release.validate_release("v0.7.0-rc.2", "819fd573a8438f6cd90322961f16781f2b12e2e7")
        for tag, sha in (("v0.7.0", release.SOURCE_COMMIT),
                         ("v0.7.0-rc.1", "cc131ab1b7a368457a3f328ba9675e29842e9722"),
                         (release.RELEASE_TAG, "0" * 40)):
            with self.subTest(tag=tag, sha=sha), self.assertRaises(release.ReleaseError):
                release.validate_release(tag, sha)

    def test_arm64_evidence_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = evidence_fixture(Path(temp))
            path = directory / "agent" / "component.json"
            row = json.loads(path.read_text())
            row["platform"] = "linux/arm64"
            path.write_text(json.dumps(row))
            with self.assertRaisesRegex(release.ReleaseError, "platform"):
                release.collect_evidence(directory, release.RELEASE_TAG, release.SOURCE_COMMIT)

    def test_extra_image_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = evidence_fixture(Path(temp))
            extra = directory / "ansible-ee"
            extra.mkdir()
            (extra / "component.json").write_text('{"component":"ansible-ee"}')
            with self.assertRaisesRegex(release.ReleaseError, "exactly five"):
                release.collect_evidence(directory, release.RELEASE_TAG, release.SOURCE_COMMIT)

    def test_missing_provenance_fails_installer_acceptance(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = evidence_fixture(Path(temp))
            path = directory / "agent" / "component.json"
            row = json.loads(path.read_text())
            row["provenanceVerified"] = False
            path.write_text(json.dumps(row))
            with self.assertRaisesRegex(release.ReleaseError, "provenanceVerified"):
                release.collect_evidence(directory, release.RELEASE_TAG, release.SOURCE_COMMIT)

    def test_cosign_verification_rejects_wrong_identity_and_digest(self) -> None:
        image = release.IMAGE_PREFIX + "agent"
        digest = "sha256:" + "a" * 64
        expected = "https://github.com/kevin-phan-25/kordex/.github/workflows/community-rc-release.yaml@refs/tags/v0.7.0-rc.2"
        valid = [{"critical": {"identity": {"docker-reference": image},
                               "image": {"docker-manifest-digest": digest}},
                  "optional": {"Subject": expected,
                               "Issuer": "https://token.actions.githubusercontent.com"}}]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "verified.json"
            path.write_text(json.dumps(valid))
            release.verify_cosign_output(path, image, digest, expected)
            wrong_identity = json.loads(json.dumps(valid))
            wrong_identity[0]["optional"]["Subject"] = "https://attacker.invalid/workflow"
            path.write_text(json.dumps(wrong_identity))
            with self.assertRaisesRegex(release.ReleaseError, "identity"):
                release.verify_cosign_output(path, image, digest, expected)
            wrong_digest = json.loads(json.dumps(valid))
            wrong_digest[0]["critical"]["image"]["docker-manifest-digest"] = "sha256:" + "b" * 64
            path.write_text(json.dumps(wrong_digest))
            with self.assertRaisesRegex(release.ReleaseError, "identity"):
                release.verify_cosign_output(path, image, digest, expected)

    def test_existing_or_ambiguous_registry_tags_are_never_overwritten(self) -> None:
        release.verify_tag_absent(False, "MANIFEST_UNKNOWN: manifest unknown")
        with self.assertRaisesRegex(release.ReleaseError, "already exists"):
            release.verify_tag_absent(True, "")
        with self.assertRaisesRegex(release.ReleaseError, "did not prove"):
            release.verify_tag_absent(False, "connection reset by peer")
        with self.assertRaisesRegex(release.ReleaseError, "did not prove"):
            release.verify_tag_absent(False, "some unrelated endpoint was not found in the response")

    def test_generated_helm_and_kustomize_installers_pin_exact_digests(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            temp_path = Path(temp)
            evidence = evidence_fixture(temp_path)
            output = temp_path / "release"
            manifest = release.build_release_package(SOURCE_ROOT, ROOT, evidence, output,
                                                    release.RELEASE_TAG, release.SOURCE_COMMIT)
            self.assertEqual({item["component"] for item in manifest["components"]}, set(release.COMPONENTS))
            self.assertEqual(manifest["architecture"], "linux/amd64")
            chart_test_values = {
                "control-plane": ["--set", "credentialsSecretName=test-credentials",
                                  "--set", "oidc.issuer=https://issuer.invalid",
                                  "--set", "oidc.audience=kordex"],
                "dashboard": ["--set", "controlPlaneURL=https://api.invalid",
                              "--set", "dashboardURL=https://dashboard.invalid",
                              "--set", "apiURL=https://api.invalid",
                              "--set", "oidc.issuer=https://issuer.invalid",
                              "--set", "oidc.clientID=kordex-dashboard"],
                "agent": ["--set", "controlPlaneURL=https://api.invalid",
                          "--set", "clusterID=test-cluster", "--set", "enrollmentSecretName=test-enrollment"],
                "agent-relay": ["--set", "api.upstream=http://kordex-api.kordex-system.svc:8080",
                                "--set", "tls.serverName=hub.invalid",
                                "--set", "tls.serverSecretName=test-server",
                                "--set", "tls.clientCASecretName=test-ca",
                                "--set", "clientMappings[0].identity=spiffe://hub.example/cluster/test",
                                "--set", "clientMappings[0].clusterId=00000000-0000-4000-8000-000000000001",
                                "--set", "clientMappings[0].enabled=true",
                                "--set", "networkPolicy.allowedCIDRs[0]=10.0.0.0/8"],
                "operator": ["--set", "clusterID=test-cluster",
                             "--set", "hubPublicKeysConfigMap=kordex-hub-public-keys"],
            }
            for item in manifest["components"]:
                chart_path = output / item["helmChart"]
                chart_name = f"kordex-{item['component']}"
                self.assertTrue(chart_path.is_file())
                with tarfile.open(chart_path, "r:gz") as chart:
                    values_name = next(name for name in chart.getnames() if name.endswith("/values.yaml"))
                    chart_values = yaml.safe_load(chart.extractfile(values_name).read())
                self.assertEqual(chart_values["image"]["repository"], item["image"])
                self.assertEqual(chart_values["image"]["digest"], item["digest"])
                if "requireDigest" in chart_values["image"]:
                    self.assertTrue(chart_values["image"]["requireDigest"])
                rendered = subprocess.run(
                    ["helm", "template", chart_name, str(chart_path), "--namespace", "kordex-system",
                     *chart_test_values[item["component"]]],
                    check=False, capture_output=True, text=True,
                )
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
                rendered = rendered.stdout
                self.assertIn(f"{item['image']}@{item['digest']}", rendered)
            archive_path = output / manifest["installers"]["kustomize"]
            with tarfile.open(archive_path, "r:gz") as archive:
                kustomization = yaml.safe_load(archive.extractfile(
                    "kustomize/overlays/self-managed/kustomization.yaml").read())
            image_map = {item["name"]: item for item in kustomization["images"]}
            evidence_by_component = release.collect_evidence(evidence, release.RELEASE_TAG, release.SOURCE_COMMIT)
            for name in ("agent", "operator"):
                self.assertEqual(image_map[f"kordex/{name}"]["newName"], evidence_by_component[name]["image"])
                self.assertEqual(image_map[f"kordex/{name}"]["digest"], evidence_by_component[name]["digest"])
                self.assertNotIn("newTag", image_map[f"kordex/{name}"])
            hub_archive_path = output / manifest["installers"]["hubKustomize"]
            with tarfile.open(hub_archive_path, "r:gz") as archive:
                production = yaml.safe_load(archive.extractfile(
                    "hub/overlays/self-hosted-production/kustomization.yaml").read())
                migration = yaml.safe_load(archive.extractfile(
                    "hub/overlays/self-hosted-migration/kustomization.yaml").read())
            hub_images = {item["name"].rsplit("/", 1)[-1]: item for item in production["images"]}
            for name in ("control-plane", "dashboard"):
                self.assertEqual(hub_images[name]["newName"], evidence_by_component[name]["image"])
                self.assertEqual(hub_images[name]["digest"], evidence_by_component[name]["digest"])
                self.assertNotIn("newTag", hub_images[name])
            self.assertEqual(migration["images"][0]["newName"], evidence_by_component["control-plane"]["image"])
            self.assertEqual(migration["images"][0]["digest"], evidence_by_component["control-plane"]["digest"])
            sums = (output / "SHA256SUMS").read_text().splitlines()
            self.assertTrue(any(row.endswith("release-manifest.json") for row in sums))
            self.assertTrue((output / "INSTALLATION.md").is_file())
            installation = (output / "INSTALLATION.md").read_text()
            self.assertIn("helm upgrade --install kordex-control-plane", installation)
            self.assertIn("kubectl kustomize overlays/self-managed > rendered.yaml", installation)
            self.assertIn("job/kordex-migrate", installation)
            self.assertTrue((output / "docs/kustomize-hub.md").is_file())
            self.assertFalse((output / ".helm-source").exists())
            for line in sums:
                digest, relative = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((output / relative).read_bytes()).hexdigest(), digest)


class CommunityReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = yaml.load(WORKFLOW_PATH.read_text(), Loader=yaml.BaseLoader)

    def test_dispatch_is_manual_and_publication_defaults_off(self) -> None:
        self.assertEqual(set(self.workflow["on"]), {"workflow_dispatch"})
        inputs = self.workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["publish_images"]["default"], "false")
        self.assertEqual(inputs["confirm_public_visibility"]["default"], "false")
        self.assertEqual(self.workflow["jobs"]["publication-approval"]["environment"]["name"],
                         "community-release-publication")
        self.assertIn("publication-approval", self.workflow["jobs"]["publish-community-images"]["needs"])

    def test_release_commit_component_set_arch_and_no_m3_images(self) -> None:
        workflow_text = WORKFLOW_PATH.read_text()
        release_job = self.workflow["jobs"]["publish-community-images"]
        self.assertEqual(release_job["strategy"]["matrix"]["component"],
                         ["control-plane", "dashboard", "agent", "agent-relay", "operator"])
        self.assertIn(release.SOURCE_COMMIT, workflow_text)
        self.assertIn("platforms: linux/amd64", workflow_text)
        for forbidden in ("ansible-ee", "postgres", "trust-state", "replay-registry"):
            self.assertNotIn(forbidden, release_job["strategy"]["matrix"]["component"])

    def test_existing_tag_visibility_signature_and_attestation_gates_exist(self) -> None:
        workflow_text = WORKFLOW_PATH.read_text()
        for required in (
            "imagetools inspect \"$IMAGE:$RELEASE_TAG\"",
            "community_rc_release.py verify-tag-absent",
            "GHCR package visibility could not be verified",
            "cosign verify",
            "--certificate-identity \"$identity\"",
            "gh attestation verify",
            "--predicate-type https://slsa.dev/provenance/v1",
            "--predicate-type https://cyclonedx.org/bom",
            "--source-digest \"$SOURCE_SHA\"",
            "community-release-publication",
        ):
            with self.subTest(required=required):
                self.assertIn(required, workflow_text)
        build_at = workflow_text.index("name: Build and publish AMD64 candidate image")
        initial_guard_at = workflow_text.index("name: Refuse existing release tags and check current GHCR visibility")
        promotion_guard_at = workflow_text.index("name: Promote the verified exact digest without overwriting its release tag")
        promote_at = workflow_text.index("docker buildx imagetools create --tag")
        self.assertLess(initial_guard_at, build_at)
        self.assertLess(promotion_guard_at, promote_at)


if __name__ == "__main__":
    unittest.main()
