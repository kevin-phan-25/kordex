from __future__ import annotations

import hashlib
import gzip
import io
import json
import tempfile
import tarfile
import unittest
import shutil
from pathlib import Path
from unittest.mock import patch

from scripts.community_compliance import (
    ComplianceError,
    PROFILE_DISTRIBUTION_MODELS,
    _validate_spdx_expression,
    _validate_virtual_metapackage_row,
    validate_distribution_evidence,
    validate_distribution_source_evidence,
)


SHA = "a" * 64
SOURCE = "b" * 40


def write_json(path: Path, value: dict) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, sort_keys=True).encode()
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def write_source_archive(path: Path, *, payload: bytes = b"source-code\n") -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as archive:
        member = tarfile.TarInfo("component-1.0.0/source.c")
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_single_platform_oci_archive(path: Path, platform: str = "linux/amd64") -> tuple[str, str]:
    os_name, architecture = platform.split("/", 1)
    layer_buffer = io.BytesIO()
    with tarfile.open(fileobj=layer_buffer, mode="w") as layer_tar:
        payload = b"test-layer\n"
        member = tarfile.TarInfo("etc/test-release")
        member.size = len(payload)
        layer_tar.addfile(member, io.BytesIO(payload))
    uncompressed_layer = layer_buffer.getvalue()
    compressed_layer = gzip.compress(uncompressed_layer, mtime=0)
    layer_digest = _digest(compressed_layer)
    config = json.dumps({
        "architecture": architecture,
        "os": os_name,
        "rootfs": {"type": "layers", "diff_ids": [_digest(uncompressed_layer)]},
    }, sort_keys=True, separators=(",", ":")).encode()
    config_digest = _digest(config)
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest, "size": len(config),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": layer_digest, "size": len(compressed_layer),
        }],
    }, sort_keys=True, separators=(",", ":")).encode()
    manifest_digest = _digest(manifest)
    index = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_digest, "size": len(manifest),
            "platform": {"os": os_name, "architecture": architecture},
        }],
    }, sort_keys=True, separators=(",", ":")).encode()
    entries = {
        "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
        "index.json": index,
        f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}": manifest,
        f"blobs/sha256/{config_digest.removeprefix('sha256:')}": config,
        f"blobs/sha256/{layer_digest.removeprefix('sha256:')}": compressed_layer,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w") as archive:
        for name, content in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return manifest_digest, config_digest


class CommunityComplianceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="kordex-compliance-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "scripts").mkdir()
        shutil.copyfile(
            Path(__file__).with_name("quickstart-images.lock.json"),
            self.root / "scripts/quickstart-images.lock.json",
        )
        for name, value in {
            "LICENSE": "Owner-selected license terms\n",
            "NOTICE": "Attributions and notices\n",
            "THIRD_PARTY_NOTICES.md": "Dependency notices\n",
        }.items():
            (self.root / name).write_text(value, encoding="utf-8")
        self.source_file = self.root / "compliance/sources/openssl-3.0.2.tar.gz"
        source_digest = write_source_archive(self.source_file)
        app_binding = {
            "scope": "application-image", "component": "control-plane",
            "reference": f"ghcr.io/kordex/control-plane@sha256:{SHA}", "platform": "linux/amd64",
            "digest": f"sha256:{SHA}", "sbomSha256": "c" * 64,
        }
        self.release_manifest = {
            "releaseTag": "v0.7.0-rc.17", "sourceRevision": SOURCE,
            "components": [{"component": "control-plane", "image": "ghcr.io/kordex/control-plane",
                            "reference": f"ghcr.io/kordex/control-plane@sha256:{SHA}",
                            "platform": "linux/amd64",
                            "digest": f"sha256:{SHA}", "sbomSha256": "c" * 64}],
            "redistributedSupportingImages": [],
            "distributionCompliance": {
                "profile": "A", "path": "compliance/COMPLIANCE-EVIDENCE.json",
                "distributionModel": PROFILE_DISTRIBUTION_MODELS["A"],
                "imageBindings": [app_binding],
            },
        }
        self.inventory = {
            "spdxVersion": "SPDX-2.3", "releaseTag": "v0.7.0-rc.17",
            "productSourceRevision": SOURCE, "summary": {"thirdPartyUnresolvedCount": 0},
            "components": [{
                "scope": "application-image", "image": "control-plane",
                "platforms": ["linux/amd64"], "name": "openssl", "version": "3.0.2",
                "purlNormalized": "pkg:generic/openssl@3.0.2", "spdxExpression": "Apache-2.0",
                "resolutionStatus": "resolved_from_upstream_repo",
                "correspondingSourceRequiredIfRedistributed": True,
            }],
            "imageBindings": [app_binding],
        }
        self.source_manifest = {
            "schemaVersion": 1, "status": "VERIFIED", "releaseTag": "v0.7.0-rc.17",
            "productSourceRevision": SOURCE,
            "sources": [{
                "scope": "application-image", "name": "openssl", "version": "3.0.2",
                "platform": "linux/amd64", "purl": "pkg:generic/openssl@3.0.2",
                "spdxExpression": "Apache-2.0",
                "profiles": ["A", "B", "C"], "path": "compliance/sources/openssl-3.0.2.tar.gz",
                "sha256": source_digest,
            }],
        }
        inventory_hash = write_json(self.root / "compliance/SPDX-INVENTORY.json", self.inventory)
        source_manifest_hash = write_json(
            self.root / "compliance/CORRESPONDING-SOURCE-MANIFEST.json", self.source_manifest,
        )
        third_party_notice_bindings = [{
            "scope": row["scope"], "image": row["image"], "platform": platform,
            "name": row["name"], "version": row["version"], "purl": row["purlNormalized"],
        } for row in self.inventory["components"] for platform in row["platforms"]]
        first_party_license_digest = hashlib.sha256((self.root / "LICENSE").read_bytes()).hexdigest()
        third_party_notices_digest = hashlib.sha256(
            (self.root / "THIRD_PARTY_NOTICES.md").read_bytes()).hexdigest()
        self.evidence = {
            "schemaVersion": 1, "status": "APPROVED_FOR_DISTRIBUTION",
            "releaseTag": "v0.7.0-rc.17", "productSourceRevision": SOURCE,
            "profiles": ["A", "B", "C"],
            "distributionModel": PROFILE_DISTRIBUTION_MODELS["A"],
            "redistributedSupportingImages": [],
            "firstPartyLicense": {
                "status": "OWNER_APPROVED",
                "path": "LICENSE", "sha256": first_party_license_digest,
                "spdxExpression": "MIT", "authorizationReference": "fixture-owner-approval",
            },
            "thirdPartyNotices": {
                "path": "THIRD_PARTY_NOTICES.md", "sha256": third_party_notices_digest,
            },
            "thirdPartyNoticeBindings": third_party_notice_bindings,
            "artifactSha256": {
                "LICENSE": hashlib.sha256((self.root / "LICENSE").read_bytes()).hexdigest(),
                "NOTICE": hashlib.sha256((self.root / "NOTICE").read_bytes()).hexdigest(),
                "THIRD_PARTY_NOTICES.md": hashlib.sha256(
                    (self.root / "THIRD_PARTY_NOTICES.md").read_bytes()).hexdigest(),
                "SPDX-INVENTORY.json": inventory_hash,
                "CORRESPONDING-SOURCE-MANIFEST.json": source_manifest_hash,
            },
        }
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash

    def validate(self, profile: str = "A") -> dict:
        return validate_distribution_evidence(
            self.root, self.release_manifest, release_tag="v0.7.0-rc.17",
            source_revision=SOURCE, profile=profile,
        )

    def test_exact_profile_source_and_image_evidence_passes(self) -> None:
        result = self.validate()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["imageBindingCount"], 1)

    def test_preflight_checks_exact_source_without_predicting_future_image_digests(self) -> None:
        result = validate_distribution_source_evidence(
            self.root, release_tag="v0.7.0-rc.17", source_revision=SOURCE, profile="A",
        )
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["sourceFiles"], ["compliance/sources/openssl-3.0.2.tar.gz"])

    def test_missing_license_and_notice_files_fail_closed(self) -> None:
        (self.root / "LICENSE").unlink()
        with self.assertRaisesRegex(ComplianceError, "LICENSE"):
            self.validate()

    def test_license_approval_and_notice_coverage_are_exactly_bound(self) -> None:
        self.evidence["firstPartyLicense"]["spdxExpression"] = "NOASSERTION"
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "SPDX license expression"):
            self.validate()

        self.evidence["firstPartyLicense"]["spdxExpression"] = "MIT"
        self.evidence["thirdPartyNoticeBindings"] = []
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "does not cover the exact distributed"):
            self.validate()

    def test_draft_or_wrong_source_authorization_is_rejected(self) -> None:
        self.evidence["status"] = "DRAFT_UNCOMMITTED_PENDING_OWNER_APPROVAL"
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "draft, unauthorized"):
            self.validate()

    def test_duplicate_fields_are_rejected_in_each_compliance_document(self) -> None:
        evidence_path = self.root / "compliance/COMPLIANCE-EVIDENCE.json"
        encoded = evidence_path.read_text()
        evidence_path.write_text(encoded[:-1] + ',"status":"DRAFT"}')
        with self.assertRaisesRegex(ComplianceError, "duplicate fields"):
            self.validate()

        # Reinitialize this fixture's approval file, then make the SPDX file
        # internally consistent by hash while retaining a duplicate field.
        write_json(evidence_path, self.evidence)
        inventory_path = self.root / "compliance/SPDX-INVENTORY.json"
        encoded_inventory = inventory_path.read_text()
        inventory_path.write_text(encoded_inventory[:-1] + ',"releaseTag":"v0.0.0"}')
        self.evidence["artifactSha256"]["SPDX-INVENTORY.json"] = hashlib.sha256(
            inventory_path.read_bytes()).hexdigest()
        evidence_hash = write_json(evidence_path, self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        with self.assertRaisesRegex(ComplianceError, "duplicate fields"):
            self.validate()

        # A valid SPDX document then exposes duplicate-key rejection on the
        # corresponding-source manifest itself.
        inventory_path.write_text(json.dumps(self.inventory, sort_keys=True), encoding="utf-8")
        self.evidence["artifactSha256"]["SPDX-INVENTORY.json"] = hashlib.sha256(
            inventory_path.read_bytes()).hexdigest()
        source_manifest_path = self.root / "compliance/CORRESPONDING-SOURCE-MANIFEST.json"
        encoded_source = source_manifest_path.read_text()
        source_manifest_path.write_text(encoded_source[:-1] + ',"status":"DRAFT"}')
        self.evidence["artifactSha256"]["CORRESPONDING-SOURCE-MANIFEST.json"] = hashlib.sha256(
            source_manifest_path.read_bytes()).hexdigest()
        evidence_hash = write_json(evidence_path, self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        with self.assertRaisesRegex(ComplianceError, "duplicate fields"):
            self.validate()

    def test_duplicate_fields_are_rejected_in_the_quickstart_lock(self) -> None:
        lock_path = self.root / "scripts/quickstart-images.lock.json"
        lock_path.write_text('{"schemaVersion":1,"schemaVersion":1,"images":{}}\n')
        self.evidence["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["B"]
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "duplicate fields"):
            validate_distribution_source_evidence(
                self.root, release_tag="v0.7.0-rc.17", source_revision=SOURCE, profile="B",
            )

    def test_virtual_metapackage_no_payload_exception_requires_bound_apk_proof(self) -> None:
        image_digest = "sha256:" + "d" * 64
        purl = "pkg:apk/alpine/.postgresql-rundeps@20261118.213219?arch=noarch&distro=3.24.4"
        source_reference = "official postgres Alpine Dockerfile apk add --virtual .postgresql-rundeps"
        row = {
            "scope": "supporting-image", "image": "postgres", "platforms": ["linux/amd64"],
            "name": ".postgresql-rundeps", "version": "20261118.213219", "purlNormalized": purl,
            "spdxExpression": "NOASSERTION", "resolutionStatus": "virtual_metapackage_no_payload",
            "correspondingSourceRequiredIfRedistributed": False, "sourceReference": source_reference,
        }
        image_bindings = {("supporting-image", "postgres", "linux/amd64"): image_digest}
        self.assertEqual(
            _validate_virtual_metapackage_row(row, image_bindings),
            {"name": ".postgresql-rundeps", "version": "20261118.213219"},
        )

        ordinary_package = json.loads(json.dumps(row))
        ordinary_package.update({"name": "zlib", "purlNormalized": "pkg:apk/alpine/zlib@1.3"})
        with self.assertRaisesRegex(ComplianceError, "virtual metapackage lacks"):
            _validate_virtual_metapackage_row(ordinary_package, image_bindings)

        missing_provenance = json.loads(json.dumps(row))
        missing_provenance.pop("sourceReference")
        with self.assertRaisesRegex(ComplianceError, "virtual metapackage lacks"):
            _validate_virtual_metapackage_row(missing_provenance, image_bindings)

        contradictory_source = json.loads(json.dumps(row))
        contradictory_source["correspondingSourceRequiredIfRedistributed"] = True
        with self.assertRaisesRegex(ComplianceError, "virtual metapackage lacks"):
            _validate_virtual_metapackage_row(contradictory_source, image_bindings)

        with self.assertRaisesRegex(ComplianceError, "SPDX license expression"):
            _validate_spdx_expression("NOASSERTION", "ordinary third-party package")

    def test_profile_must_be_explicitly_covered(self) -> None:
        with self.assertRaisesRegex(ComplianceError, "unknown Community distribution profile"):
            self.validate("Z")
        self.evidence["profiles"] = ["C"]
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "draft, unauthorized"):
            self.validate("A")

    def test_profile_ownership_models_are_distinct_and_enforced(self) -> None:
        self.assertEqual(PROFILE_DISTRIBUTION_MODELS["A"]["supportingImages"],
                         "customer-pulls-upstream-by-digest")
        self.assertEqual(PROFILE_DISTRIBUTION_MODELS["B"]["supportingImages"],
                         "per-exact-bundle-manifest")
        self.assertEqual(PROFILE_DISTRIBUTION_MODELS["C"]["supportingImages"],
                         "customer-manages-PostgreSQL-OIDC-and-TLS")
        self.evidence["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["C"]
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "draft, unauthorized"):
            self.validate("A")

    def test_artifact_and_corresponding_source_checksums_are_verified(self) -> None:
        (self.root / "NOTICE").write_text("changed notice\n", encoding="utf-8")
        with self.assertRaisesRegex(ComplianceError, "NOTICE"):
            self.validate()
        (self.root / "NOTICE").write_text("Attributions and notices\n", encoding="utf-8")
        self.source_file.write_bytes(b"tampered source")
        with self.assertRaisesRegex(ComplianceError, "source artifact checksum"):
            self.validate()

    def test_corresponding_source_must_be_a_real_safe_archive(self) -> None:
        self.source_file.write_bytes(b"checksum-valid but not a source archive")
        self.source_manifest["sources"][0]["sha256"] = hashlib.sha256(
            self.source_file.read_bytes()).hexdigest()
        source_manifest_hash = write_json(
            self.root / "compliance/CORRESPONDING-SOURCE-MANIFEST.json", self.source_manifest,
        )
        self.evidence["artifactSha256"]["CORRESPONDING-SOURCE-MANIFEST.json"] = source_manifest_hash
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        with self.assertRaisesRegex(ComplianceError, "not a supported tar or zip"):
            self.validate()

    def test_corresponding_source_archive_rejects_unsafe_member_paths(self) -> None:
        with tarfile.open(self.source_file, "w:gz") as archive:
            member = tarfile.TarInfo("../outside.c")
            payload = b"bad path\n"
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
        self.source_manifest["sources"][0]["sha256"] = hashlib.sha256(
            self.source_file.read_bytes()).hexdigest()
        source_manifest_hash = write_json(
            self.root / "compliance/CORRESPONDING-SOURCE-MANIFEST.json", self.source_manifest,
        )
        self.evidence["artifactSha256"]["CORRESPONDING-SOURCE-MANIFEST.json"] = source_manifest_hash
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        with self.assertRaisesRegex(ComplianceError, "unsafe or duplicate"):
            self.validate()

    def test_wrong_source_revision_and_tag_are_rejected(self) -> None:
        with self.assertRaisesRegex(ComplianceError, "bound to different release inputs"):
            validate_distribution_evidence(self.root, self.release_manifest,
                release_tag="v0.7.0-rc.17", source_revision="d" * 40, profile="A")

    def test_image_digest_or_sbom_binding_mismatch_is_rejected(self) -> None:
        self.release_manifest["distributionCompliance"]["imageBindings"][0]["digest"] = "sha256:" + "d" * 64
        with self.assertRaisesRegex(ComplianceError, "does not match exact image digests"):
            self.validate()

    def test_spdx_inventory_image_binding_must_match_release_artifact(self) -> None:
        self.inventory["imageBindings"][0]["sbomSha256"] = "d" * 64
        self._refresh_inventory_hashes()
        with self.assertRaisesRegex(ComplianceError, "SPDX inventory image bindings"):
            self.validate()

    def test_profile_a_and_c_reject_supporting_image_attribution_rows(self) -> None:
        support_row = dict(self.inventory["components"][0], scope="supporting-image")
        self.inventory["components"].append(support_row)
        self._refresh_inventory_hashes()
        with self.assertRaisesRegex(ComplianceError, "outside this distribution profile"):
            self.validate("A")

    def test_unresolved_attribution_or_missing_source_version_is_rejected(self) -> None:
        self.inventory["summary"]["thirdPartyUnresolvedCount"] = 1
        write_json(self.root / "compliance/SPDX-INVENTORY.json", self.inventory)
        self.evidence["artifactSha256"]["SPDX-INVENTORY.json"] = hashlib.sha256(
            (self.root / "compliance/SPDX-INVENTORY.json").read_bytes()).hexdigest()
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "unresolved third-party"):
            self.validate()

    def test_first_party_license_decision_and_noassertion_are_not_accepted(self) -> None:
        self.inventory["components"][0]["firstPartyStatus"] = "FIRST_PARTY_KORDEX_PENDING_OWNER_LICENSE"
        write_json(self.root / "compliance/SPDX-INVENTORY.json", self.inventory)
        self.evidence["artifactSha256"]["SPDX-INVENTORY.json"] = hashlib.sha256(
            (self.root / "compliance/SPDX-INVENTORY.json").read_bytes()).hexdigest()
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "owner-pending"):
            self.validate()

    def _refresh_inventory_hashes(self) -> None:
        write_json(self.root / "compliance/SPDX-INVENTORY.json", self.inventory)
        self.evidence["artifactSha256"]["SPDX-INVENTORY.json"] = hashlib.sha256(
            (self.root / "compliance/SPDX-INVENTORY.json").read_bytes()).hexdigest()
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)

    def test_invalid_or_unknown_spdx_expression_is_rejected(self) -> None:
        self.inventory["components"][0]["spdxExpression"] = "Definitely-Not-A-License"
        self._refresh_inventory_hashes()
        with self.assertRaisesRegex(ComplianceError, "invalid or unknown SPDX"):
            self.validate()

    def test_valid_compound_spdx_expression_is_accepted(self) -> None:
        expression = "(Apache-2.0 OR MIT) AND GPL-2.0-or-later"
        self.inventory["components"][0]["spdxExpression"] = expression
        self.source_manifest["sources"][0]["spdxExpression"] = expression
        self._refresh_inventory_hashes()
        source_hash = write_json(
            self.root / "compliance/CORRESPONDING-SOURCE-MANIFEST.json", self.source_manifest,
        )
        self.evidence["artifactSha256"]["CORRESPONDING-SOURCE-MANIFEST.json"] = source_hash
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = hashlib.sha256(
            (self.root / "compliance/COMPLIANCE-EVIDENCE.json").read_bytes()).hexdigest()
        self.assertEqual(self.validate()["status"], "PASS")

    def test_custom_spdx_license_ref_requires_hashed_text_and_authoritative_source(self) -> None:
        identifier = "LicenseRef-Debian-base-files-verbatim"
        expression = f"GPL-2.0-only AND {identifier}"
        self.inventory["components"][0]["spdxExpression"] = expression
        self.source_manifest["sources"][0]["spdxExpression"] = expression
        self.inventory["licenseRefs"] = {}
        self._refresh_inventory_hashes()
        with self.assertRaisesRegex(ComplianceError, "lack exact license-text evidence"):
            self.validate()

        license_text = self.root / "compliance/licenses/base-files-verbatim.txt"
        license_text.parent.mkdir(parents=True)
        license_text.write_text("Authoritative package license text\n", encoding="utf-8")
        self.inventory["licenseRefs"][identifier] = {
            "name": "Debian base-files verbatim licensing statement",
            "textPath": "compliance/licenses/base-files-verbatim.txt",
            "sha256": hashlib.sha256(license_text.read_bytes()).hexdigest(),
            "evidenceSource": "https://packages.debian.org/source/base-files",
        }
        inventory_hash = write_json(self.root / "compliance/SPDX-INVENTORY.json", self.inventory)
        source_manifest_hash = write_json(
            self.root / "compliance/CORRESPONDING-SOURCE-MANIFEST.json", self.source_manifest,
        )
        self.evidence["artifactSha256"]["SPDX-INVENTORY.json"] = inventory_hash
        self.evidence["artifactSha256"]["CORRESPONDING-SOURCE-MANIFEST.json"] = source_manifest_hash
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        result = self.validate()
        self.assertIn("compliance/licenses/base-files-verbatim.txt", result["distributionFiles"])

    def test_unknown_resolution_and_first_party_statuses_are_rejected(self) -> None:
        self.inventory["components"][0]["resolutionStatus"] = "approved_by_someone"
        self._refresh_inventory_hashes()
        with self.assertRaisesRegex(ComplianceError, "unknown attribution status"):
            self.validate()
        self.inventory["components"][0]["resolutionStatus"] = "resolved_from_upstream_repo"
        self.inventory["components"][0]["firstPartyStatus"] = "OWNER_APPROVED"
        self._refresh_inventory_hashes()
        with self.assertRaisesRegex(ComplianceError, "unknown first-party approval"):
            self.validate()

    def test_profile_b_declares_per_bundle_supporting_image_ownership(self) -> None:
        self.evidence["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["B"]
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["profile"] = "B"
        self.release_manifest["distributionCompliance"]["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["B"]
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        with self.assertRaisesRegex(ComplianceError, "every locked supporting image"):
            self.validate("B")
        self.assertEqual(PROFILE_DISTRIBUTION_MODELS["B"]["supportingImages"], "per-exact-bundle-manifest")

    def test_profile_b_rejects_support_lock_bytes_that_do_not_match_digest_chain(self) -> None:
        lock_path = self.root / "scripts/quickstart-images.lock.json"
        lock = json.loads(lock_path.read_text())
        lock["images"]["postgres"]["indexManifestBase64"] = "not-base64"
        write_json(lock_path, lock)
        self.evidence["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["B"]
        write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        with self.assertRaisesRegex(ComplianceError, "OCI digest chain is invalid"):
            validate_distribution_source_evidence(
                self.root, release_tag="v0.7.0-rc.17", source_revision=SOURCE, profile="B",
            )

    def test_redistributed_supporting_image_archive_is_digest_bound(self) -> None:
        archive = self.root / "compliance/supporting-images/postgres-amd64.oci.tar"
        platform_manifest_digest, config_digest = write_single_platform_oci_archive(archive)
        sbom_path = self.root / "sboms/supporting/postgres-amd64.cdx.json"
        sbom_path.parent.mkdir(parents=True)
        sbom_bytes = b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}'
        sbom_path.write_bytes(sbom_bytes)
        row = {
            "component": "postgres", "platform": "linux/amd64",
            "reference": f"docker.io/library/postgres@sha256:{'d' * 64}",
            "digest": f"sha256:{'d' * 64}",
            "platformManifestDigest": platform_manifest_digest,
            "configDigest": config_digest,
            "sbomSha256": hashlib.sha256(sbom_bytes).hexdigest(),
            "archivePath": "compliance/supporting-images/postgres-amd64.oci.tar",
            "archiveSha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        }
        binding = {
            "scope": "supporting-image", "component": "postgres", "reference": row["reference"],
            "platform": "linux/amd64", "digest": row["digest"], "sbomSha256": row["sbomSha256"],
        }
        self.evidence["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["B"]
        self.evidence["redistributedSupportingImages"] = [row]
        self.inventory["imageBindings"].append(binding)
        self.inventory["components"].append({
            "scope": "supporting-image", "image": "postgres", "platforms": ["linux/amd64"],
            "name": "postgres-server", "version": "17.12", "purlNormalized": "pkg:generic/postgres-server@17.12",
            "spdxExpression": "Apache-2.0", "resolutionStatus": "resolved_from_upstream_repo",
            "correspondingSourceRequiredIfRedistributed": False,
        })
        self.evidence["thirdPartyNoticeBindings"].append({
            "scope": "supporting-image", "image": "postgres", "platform": "linux/amd64",
            "name": "postgres-server", "version": "17.12",
            "purl": "pkg:generic/postgres-server@17.12",
        })
        inventory_hash = write_json(self.root / "compliance/SPDX-INVENTORY.json", self.inventory)
        self.evidence["artifactSha256"]["SPDX-INVENTORY.json"] = inventory_hash
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["redistributedSupportingImages"] = [row]
        self.release_manifest["distributionCompliance"]["profile"] = "B"
        self.release_manifest["distributionCompliance"]["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["B"]
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        self.release_manifest["distributionCompliance"]["imageBindings"].append(binding)
        self.release_manifest["supportingImageEvidence"] = {
            "policyResult": "PASS",
            "images": [{
                "component": "postgres", "reference": row["reference"],
                "indexDigest": row["digest"], "platform": row["platform"],
                "platformManifestDigest": platform_manifest_digest,
                "configDigest": config_digest, "sbomFile": "sboms/supporting/postgres-amd64.cdx.json",
                "sbomSha256": row["sbomSha256"],
            }],
        }
        synthetic_lock = {("postgres", "linux/amd64"): (
            row["reference"], platform_manifest_digest, config_digest,
        )}
        # Exercise the full Profile B evidence path using a single synthetic
        # lock entry; the separate negative test verifies the checked-in lock
        # still requires all six actual image/platform entries.
        with patch("scripts.community_compliance._locked_supporting_image_bindings",
                   return_value=synthetic_lock):
            result = self.validate("B")
        self.assertEqual(result["imageBindingCount"], 2)
        self.assertIn("compliance/supporting-images/postgres-amd64.oci.tar", result["distributionFiles"])

        # Rehashing arbitrary replacement bytes must not make them a valid OCI
        # archive or preserve the claimed image identity.
        archive.write_bytes(b"not an OCI archive")
        row["archiveSha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.evidence["redistributedSupportingImages"] = [row]
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        with patch("scripts.community_compliance._locked_supporting_image_bindings",
                   return_value=synthetic_lock):
            with self.assertRaisesRegex(ComplianceError, "supporting OCI archive"):
                self.validate("B")

        # A valid archive for the wrong architecture is rejected even when its
        # archive checksum and claimed manifest/config digests are updated.
        arm_archive = self.root / "compliance/supporting-images/postgres-arm64.oci.tar"
        arm_manifest, arm_config = write_single_platform_oci_archive(arm_archive, "linux/arm64")
        row.update({
            "platformManifestDigest": arm_manifest,
            "configDigest": arm_config,
            "archivePath": "compliance/supporting-images/postgres-arm64.oci.tar",
            "archiveSha256": hashlib.sha256(arm_archive.read_bytes()).hexdigest(),
        })
        self.evidence["redistributedSupportingImages"] = [row]
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        with patch("scripts.community_compliance._locked_supporting_image_bindings",
                   return_value=synthetic_lock):
            with self.assertRaisesRegex(ComplianceError, "exact locked platform identity"):
                self.validate("B")

        self.evidence["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["A"]
        self.release_manifest["distributionCompliance"]["profile"] = "A"
        self.release_manifest["distributionCompliance"]["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["A"]
        evidence_hash = write_json(self.root / "compliance/COMPLIANCE-EVIDENCE.json", self.evidence)
        self.release_manifest["distributionCompliance"]["sha256"] = evidence_hash
        with self.assertRaisesRegex(ComplianceError, "only for Profile B"):
            validate_distribution_source_evidence(
                self.root, release_tag="v0.7.0-rc.17", source_revision=SOURCE, profile="A",
            )


if __name__ == "__main__":
    unittest.main()
