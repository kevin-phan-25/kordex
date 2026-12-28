from __future__ import annotations

import hashlib
import base64
from datetime import datetime, timedelta, timezone
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import unittest
import io
import shutil
from pathlib import Path
from unittest import mock

import yaml

from scripts import community_rc_release as release
from scripts import build_community_local_candidate as local_candidate
from scripts import kordex_install_preflight as install_preflight
from scripts.community_compliance import (
    ComplianceError,
    PROFILE_DISTRIBUTION_MODELS,
    _verify_supporting_oci_archive,
)


ROOT = Path(__file__).resolve().parent.parent
SOURCE_ROOT = Path(os.environ.get("KORDEX_RELEASE_SOURCE_ROOT", ROOT)).resolve()
WORKFLOW_PATH = ROOT / ".github/workflows/community-rc-release.yaml"


def evidence_fixture(directory: Path) -> Path:
    root = directory / "evidence"
    root.mkdir(parents=True)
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


def compliance_fixture(directory: Path, *, status: str = "APPROVED_FOR_DISTRIBUTION",
                       profile: str = "A", image_lock_path: Path | None = None) -> Path:
    root = directory / "compliance-evidence"
    root.mkdir(parents=True)
    for name, value in (("LICENSE", "Owner-approved Community terms\n"),
                        ("NOTICE", "Required notices\n"),
                        ("THIRD_PARTY_NOTICES.md", "Third-party notices\n")):
        (root / name).write_text(value, encoding="utf-8")
    source = root / "compliance/sources/example/1.0/example-1.0.tar.gz"
    source.parent.mkdir(parents=True)
    with tarfile.open(source, "w:gz") as archive:
        payload = b"fixture source\n"
        member = tarfile.TarInfo("example-1.0/source.c")
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
    source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    inventory = {
        "spdxVersion": "SPDX-2.3", "releaseTag": release.RELEASE_TAG,
        "productSourceRevision": release.SOURCE_COMMIT,
        "summary": {"thirdPartyUnresolvedCount": 0},
        "imageBindings": [
            {
                "scope": "application-image", "component": component,
                "reference": f"{release.IMAGE_PREFIX + component}@sha256:{index:064x}",
                "platform": release.ARCHITECTURE, "digest": f"sha256:{index:064x}",
                "sbomSha256": hashlib.sha256(json.dumps(
                    {"bomFormat": "CycloneDX", "components": [{"name": component}]},
                ).encode()).hexdigest(),
            }
            for index, component in enumerate(release.COMPONENTS, 1)
        ],
        "components": [
            {"scope": "application-image", "image": component, "platforms": ["linux/amd64"],
             "name": "example" if component == "control-plane" else f"example-{component}",
             "version": "1.0", "purlNormalized": "pkg:generic/example@1.0",
             "spdxExpression": "Apache-2.0", "resolutionStatus": "resolved_from_upstream_repo",
             "correspondingSourceRequiredIfRedistributed": component == "control-plane"}
            for component in release.COMPONENTS
        ],
    }
    source_manifest = {
        "schemaVersion": 1, "status": "VERIFIED", "releaseTag": release.RELEASE_TAG,
        "productSourceRevision": release.SOURCE_COMMIT,
        "sources": [{"scope": "application-image", "name": "example", "version": "1.0",
                     "platform": "linux/amd64", "purl": "pkg:generic/example@1.0",
                     "spdxExpression": "Apache-2.0", "profiles": ["A", "B", "C"],
                     "path": source.relative_to(root).as_posix(), "sha256": source_hash}],
    }
    def save(path: Path, value: dict) -> str:
        data = json.dumps(value, sort_keys=True).encode()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()
    inventory_hash = save(root / "compliance/SPDX-INVENTORY.json", inventory)
    source_manifest_hash = save(root / "compliance/CORRESPONDING-SOURCE-MANIFEST.json", source_manifest)
    hashes = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
              for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")}
    hashes.update({"SPDX-INVENTORY.json": inventory_hash,
                   "CORRESPONDING-SOURCE-MANIFEST.json": source_manifest_hash})
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(image_lock_path or ROOT / "scripts/quickstart-images.lock.json",
                    root / "scripts/quickstart-images.lock.json")
    notice_bindings = [{
        "scope": row["scope"], "image": row["image"], "platform": platform,
        "name": row["name"], "version": row["version"], "purl": row["purlNormalized"],
    } for row in inventory["components"] for platform in row["platforms"]]
    save(root / "compliance/COMPLIANCE-EVIDENCE.json", {
        "schemaVersion": 1, "status": status, "releaseTag": release.RELEASE_TAG,
        "productSourceRevision": release.SOURCE_COMMIT, "profiles": ["A", "B", "C"],
        "distributionModel": PROFILE_DISTRIBUTION_MODELS[profile],
        "redistributedSupportingImages": [],
        "firstPartyLicense": {
            "status": "OWNER_APPROVED",
            "path": "LICENSE", "sha256": hashes["LICENSE"],
            "spdxExpression": "MIT", "authorizationReference": "fixture-owner-approval",
        },
        "thirdPartyNotices": {
            "path": "THIRD_PARTY_NOTICES.md", "sha256": hashes["THIRD_PARTY_NOTICES.md"],
        },
        "thirdPartyNoticeBindings": notice_bindings,
        "artifactSha256": hashes,
    })
    return root


def profile_b_lock_and_archives(directory: Path) -> tuple[Path, dict[tuple[str, str], dict]]:
    """Build digest-consistent synthetic locks and one-platform OCI exports."""
    root = directory / "profile-b-inputs"
    root.mkdir()
    lock_path = root / "quickstart-images.lock.json"
    images: dict[str, dict] = {}
    archive_rows: dict[tuple[str, str], dict] = {}
    for component in release.SUPPORT_COMPONENTS:
        platform_data = {}
        index_descriptors = []
        for platform in release.SUPPORT_PLATFORMS:
            arch = platform.removeprefix("linux/")
            if component == "postgres" and arch == "amd64":
                package_record = (
                    "P:.postgresql-rundeps\nV:20261118.213219\nA:noarch\n"
                    "T:PostgreSQL build dependencies\n"
                ).encode()
                layer_files = {"lib/apk/db/installed": package_record}
            else:
                layer_files = {f"usr/share/kordex-fixture/{component}-{arch}.txt": b"fixture payload\n"}
            layer_stream = io.BytesIO()
            with tarfile.open(fileobj=layer_stream, mode="w") as layer_archive:
                for name, payload in layer_files.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    layer_archive.addfile(member, io.BytesIO(payload))
            layer_bytes = layer_stream.getvalue()
            layer_digest = "sha256:" + hashlib.sha256(layer_bytes).hexdigest()
            config_bytes = json.dumps({"os": "linux", "architecture": arch},
                                      sort_keys=True, separators=(",", ":")).encode()
            config_digest = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
            manifest_bytes = json.dumps({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                           "digest": config_digest, "size": len(config_bytes)},
                "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                            "digest": layer_digest, "size": len(layer_bytes)}],
            }, sort_keys=True, separators=(",", ":")).encode()
            manifest_digest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
            platform_data[platform] = {
                "manifestDigest": manifest_digest,
                "configDigest": config_digest,
                "manifestBase64": base64.b64encode(manifest_bytes).decode("ascii"),
            }
            index_descriptors.append({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest, "size": len(manifest_bytes),
                "platform": {"os": "linux", "architecture": arch},
            })
            archive_index = json.dumps({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [index_descriptors[-1]],
            }, sort_keys=True, separators=(",", ":")).encode()
            archive_path = root / "oci" / component / arch / "image.oci.tar"
            archive_path.parent.mkdir(parents=True, exist_ok=True)
            with tarfile.open(archive_path, "w") as image_archive:
                entries = {
                    "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
                    "index.json": archive_index,
                    f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}": manifest_bytes,
                    f"blobs/sha256/{config_digest.removeprefix('sha256:')}": config_bytes,
                    f"blobs/sha256/{layer_digest.removeprefix('sha256:')}": layer_bytes,
                }
                for name, payload in entries.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    image_archive.addfile(member, io.BytesIO(payload))
            archive_rows[(component, platform)] = {
                "path": archive_path,
                "manifestDigest": manifest_digest,
                "configDigest": config_digest,
            }
        index_bytes = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": index_descriptors,
        }, sort_keys=True, separators=(",", ":")).encode()
        index_digest = "sha256:" + hashlib.sha256(index_bytes).hexdigest()
        images[component] = {
            "reference": f"registry.example/kordex-fixture/{component}@{index_digest}",
            "version": "17.12-fixture" if component == "postgres" else "fixture-1",
            "architectures": ["amd64", "arm64"],
            "indexManifestBase64": base64.b64encode(index_bytes).decode("ascii"),
            "platforms": platform_data,
        }
    lock_path.write_text(json.dumps({"schemaVersion": 1, "images": images},
                                    sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return lock_path, archive_rows


def apk_database_oci_archive(
    path: Path, layers: list[list[tuple[str, bytes] | tuple[str, bytes, str]]],
) -> tuple[str, str]:
    """Write a real two-layer OCI fixture and return its manifest/config digests."""
    config = json.dumps({"os": "linux", "architecture": "amd64"},
                        sort_keys=True, separators=(",", ":")).encode()
    config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
    layer_descriptors = []
    layer_blobs: list[tuple[str, bytes]] = []
    for entries in layers:
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as layer:
            for entry in entries:
                name, payload = entry[0], entry[1]
                entry_kind = entry[2] if len(entry) == 3 else "file"
                member = tarfile.TarInfo(name)
                if entry_kind == "symlink":
                    member.type = tarfile.SYMTYPE
                    member.linkname = "nonexistent"
                elif entry_kind == "hardlink":
                    member.type = tarfile.LNKTYPE
                    member.linkname = "nonexistent"
                elif entry_kind == "directory":
                    member.type = tarfile.DIRTYPE
                elif entry_kind != "file":
                    raise ValueError("unsupported OCI fixture member type")
                else:
                    member.size = len(payload)
                layer.addfile(member, io.BytesIO(payload) if entry_kind == "file" else None)
        blob = stream.getvalue()
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        layer_descriptors.append({
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": digest, "size": len(blob),
        })
        layer_blobs.append((digest, blob))
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": config_digest, "size": len(config)},
        "layers": layer_descriptors,
    }, sort_keys=True, separators=(",", ":")).encode()
    manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    index = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_digest, "size": len(manifest),
            "platform": {"os": "linux", "architecture": "amd64"},
        }],
    }, sort_keys=True, separators=(",", ":")).encode()
    blobs = [(manifest_digest, manifest), (config_digest, config), *layer_blobs]
    with tarfile.open(path, "w") as archive:
        entries = [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", index)]
        entries.extend((f"blobs/sha256/{digest.removeprefix('sha256:')}", blob)
                       for digest, blob in blobs)
        for name, payload in entries:
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return manifest_digest, config_digest


def add_profile_b_supporting_evidence(compliance_root: Path, lock_path: Path,
                                      archive_rows: dict[tuple[str, str], dict],
                                      support_evidence_dir: Path) -> None:
    """Bind synthetic owner-approved Profile B records to the exact OCI fixtures."""
    inventory_path = compliance_root / "compliance/SPDX-INVENTORY.json"
    evidence_path = compliance_root / "compliance/COMPLIANCE-EVIDENCE.json"
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    inventory["imageBindings"] = [row for row in inventory["imageBindings"]
                                  if row["scope"] != "supporting-image"]
    redistributed = []
    support_components = []
    for component in release.SUPPORT_COMPONENTS:
        image_lock = lock["images"][component]
        index_digest = image_lock["reference"].rsplit("@", 1)[1]
        for platform in release.SUPPORT_PLATFORMS:
            arch = platform.removeprefix("linux/")
            fixture = archive_rows[(component, platform)]
            sbom = support_evidence_dir / "locked-support-sboms" / f"{component}-{arch}.cdx.json"
            sbom_digest = hashlib.sha256(sbom.read_bytes()).hexdigest()
            archive_rel = f"compliance/supporting-images/{component}/{arch}/image.oci.tar"
            archive_target = compliance_root / archive_rel
            archive_target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fixture["path"], archive_target)
            archive_digest = hashlib.sha256(archive_target.read_bytes()).hexdigest()
            redistributed.append({
                "component": component, "platform": platform,
                "reference": image_lock["reference"], "digest": index_digest,
                "platformManifestDigest": fixture["manifestDigest"],
                "configDigest": fixture["configDigest"], "sbomSha256": sbom_digest,
                "archivePath": archive_rel, "archiveSha256": archive_digest,
            })
            inventory["imageBindings"].append({
                "scope": "supporting-image", "component": component,
                "reference": image_lock["reference"], "platform": platform,
                "digest": index_digest, "sbomSha256": sbom_digest,
            })
            if component == "postgres" and arch == "amd64":
                name, version = ".postgresql-rundeps", "20261118.213219"
                purl = "pkg:apk/alpine/.postgresql-rundeps@20261118.213219?arch=noarch&distro=3.24.4"
                source_reference = "official postgres Alpine Dockerfile apk add --virtual .postgresql-rundeps"
                record = (
                    f"P:{name}\nV:{version}\nA:noarch\nT:PostgreSQL build dependencies\n"
                ).encode()
                component_row = {
                    "scope": "supporting-image", "image": component, "platforms": [platform],
                    "name": name, "version": version, "purlNormalized": purl,
                    "spdxExpression": "NOASSERTION",
                    "resolutionStatus": "virtual_metapackage_no_payload",
                    "correspondingSourceRequiredIfRedistributed": False,
                    "sourceReference": source_reference,
                }
            else:
                name = f"fixture-{component}-{arch}"
                version = "1.0"
                purl = f"pkg:apk/alpine/{name}@{version}?arch={arch}"
                component_row = {
                    "scope": "supporting-image", "image": component, "platforms": [platform],
                    "name": name, "version": version, "purlNormalized": purl,
                    "spdxExpression": "Apache-2.0",
                    "resolutionStatus": "resolved_from_upstream_repo",
                    "correspondingSourceRequiredIfRedistributed": False,
                }
            support_components.append(component_row)
    inventory["components"].extend(support_components)
    inventory_path.write_text(json.dumps(inventory, sort_keys=True), encoding="utf-8")
    evidence["distributionModel"] = PROFILE_DISTRIBUTION_MODELS["B"]
    evidence["redistributedSupportingImages"] = redistributed
    evidence["thirdPartyNoticeBindings"] = [
        {"scope": row["scope"], "image": row["image"], "platform": platform,
         "name": row["name"], "version": row["version"], "purl": row["purlNormalized"]}
        for row in inventory["components"]
        if row.get("resolutionStatus") != "virtual_metapackage_no_payload"
        for platform in row["platforms"]
    ]
    evidence["artifactSha256"]["SPDX-INVENTORY.json"] = hashlib.sha256(
        inventory_path.read_bytes()).hexdigest()
    evidence_path.write_text(json.dumps(evidence, sort_keys=True), encoding="utf-8")


def candidate_evidence_fixture(directory: Path, *, private_layer_path: str | None = None) -> Path:
    root = directory / "candidate-evidence"
    root.mkdir(parents=True)
    for index, component in enumerate(release.COMPONENTS, 1):
        folder = root / component
        folder.mkdir()
        sbom_path = folder / f"{component}.cdx.json"
        sbom_path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": component}]}))
        config = json.dumps({
            "architecture": "amd64", "os": "linux",
            "config": {"Labels": {
                "org.opencontainers.image.revision": release.SOURCE_COMMIT,
                "org.opencontainers.image.version": release.RELEASE_TAG,
            }},
        }, separators=(",", ":")).encode()
        config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
        layer_stream = io.BytesIO()
        with tarfile.open(fileobj=layer_stream, mode="w") as layer:
            payload = b"fixture image payload"
            member = tarfile.TarInfo(private_layer_path or "usr/share/kordex-fixture/payload.txt")
            member.size = len(payload)
            layer.addfile(member, io.BytesIO(payload))
        layer_bytes = layer_stream.getvalue()
        layer_digest = "sha256:" + hashlib.sha256(layer_bytes).hexdigest()
        manifest = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": config_digest, "size": len(config)},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_digest,
                        "size": len(layer_bytes)}],
        }, separators=(",", ":")).encode()
        manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        index = json.dumps({
            "schemaVersion": 2,
            "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "digest": manifest_digest, "size": len(manifest),
                           "platform": {"architecture": "amd64", "os": "linux"}}],
        }).encode()
        archive_path = folder / "image.oci.tar"
        with tarfile.open(archive_path, "w") as archive:
            for name, content in (("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
                                  ("index.json", index),
                                  ("blobs/sha256/" + manifest_digest.removeprefix("sha256:"), manifest),
                                  ("blobs/sha256/" + config_digest.removeprefix("sha256:"), config),
                                  ("blobs/sha256/" + layer_digest.removeprefix("sha256:"), layer_bytes)):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
        image = release.IMAGE_PREFIX + component
        digest = release.oci_archive_digest(archive_path)
        scan_path = folder / "trivy.json"
        scan_path.write_text(json.dumps({"Metadata": {"ImageID": config_digest}, "Results": [{"Vulnerabilities": []}]}))
        statement_path = folder / "source-statement.json"
        digest_path = folder / "digest.txt"
        release.write_source_statement(component, release.RELEASE_TAG, release.SOURCE_COMMIT, image, digest,
                                       archive_path, SOURCE_ROOT, statement_path, digest_path)
        release.write_candidate_evidence(component, release.RELEASE_TAG, release.SOURCE_COMMIT, image, digest,
                                         sbom_path, scan_path, folder / "candidate.json")
        for proof in ("cosign-bundle.json", "provenance.bundle.jsonl",
                      "sbom-attestation.bundle.jsonl", "source-attestation.bundle.jsonl"):
            (folder / proof).write_text("test fixture; cryptographic verification is covered by the workflow")
    return root


def support_image_evidence_fixture(directory: Path, *, mutate: str | None = None,
                                   policy_fail: bool = True,
                                   database_now: datetime | None = None,
                                   image_lock_path: Path | None = None) -> Path:
    root = directory / "support-image-evidence"
    sbom_dir = root / "locked-support-sboms"
    sbom_dir.mkdir(parents=True)
    lock = json.loads((image_lock_path or SOURCE_ROOT / "scripts/quickstart-images.lock.json").read_text())
    index_rows = []
    scan_rows = []
    for component in release.SUPPORT_COMPONENTS:
        image = lock["images"][component]
        index_digest = image["reference"].split("@", 1)[1]
        for platform_name in release.SUPPORT_PLATFORMS:
            arch = platform_name.removeprefix("linux/")
            filename = f"{component}-{arch}.cdx.json"
            sbom_path = sbom_dir / filename
            sbom_document = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
                             "components": [{"type": "container", "name": component,
                                             "version": image["version"]}]}
            if mutate == "sbom-unsupported-version" and component == "postgres" and arch == "amd64":
                sbom_document["specVersion"] = "1.8"
            if mutate == "sbom-missing-required-field" and component == "postgres" and arch == "amd64":
                sbom_document["components"] = [{"name": component}]
            sbom_path.write_text(json.dumps(sbom_document))
            platform_digest = image["platforms"][platform_name]["manifestDigest"]
            if mutate == "index-digest" and component == "postgres" and arch == "amd64":
                index_digest = "sha256:" + "f" * 64
            if mutate == "platform-digest" and component == "postgres" and arch == "amd64":
                platform_digest = "sha256:" + "e" * 64
            sbom_hash = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
            index_rows.append({
                "component": component, "scope": "quickstart-support-image",
                "platform": platform_name, "indexDigest": index_digest,
                "platformManifestDigest": platform_digest,
                "sbomPath": str(sbom_path), "sbomSha256": sbom_hash,
            })
            scan_rows.append({
                "image": component, "platform": platform_name, "indexDigest": index_digest,
                "platformManifestDigest": platform_digest, "sbomFile": filename,
                "sbomSha256": sbom_hash, "scanExitCode": 0,
                "severityCounts": {"CRITICAL": 0, "HIGH": 1 if policy_fail and component == "postgres" else 0,
                                   "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
                "uniqueVulnerabilityCount": 1 if policy_fail and component == "postgres" else 0,
                "secretFindingCount": 0,
                "findings": ([{"id": "CVE-2099-0001", "package": "fixture-package",
                               "installedVersion": "1.0", "fixedVersion": "1.1",
                               "severity": "HIGH"}] if policy_fail and component == "postgres" else []),
            })
    if mutate == "missing-row":
        index_rows.pop()
    if mutate == "sbom-digest":
        index_rows[0]["sbomSha256"] = "0" * 64
    (root / "all-distributed-image-sbom-index.json").write_text(json.dumps({
        "schemaVersion": 1, "releaseIdentifier": release.RELEASE_TAG,
        "productSourceRevision": release.SOURCE_COMMIT, "components": index_rows,
    }))
    if mutate == "missing-scan-row":
        scan_rows.pop()
    if mutate == "extra-alternative-scan":
        scan_rows.append({"image": "postgres-alpine-current", "platform": "linux/amd64"})
    db_now = database_now or datetime.now(timezone.utc)
    db_metadata = {
        "UpdatedAt": (db_now - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
        "DownloadedAt": (db_now - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "NextUpdate": (db_now + timedelta(hours=23)).isoformat().replace("+00:00", "Z"),
    }
    java_db_metadata = {
        "UpdatedAt": (db_now - timedelta(hours=3)).isoformat().replace("+00:00", "Z"),
        "DownloadedAt": (db_now - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
        "NextUpdate": (db_now + timedelta(hours=48)).isoformat().replace("+00:00", "Z"),
    }
    if mutate == "missing-db-freshness":
        db_metadata = {}
    elif mutate == "malformed-db-freshness":
        db_metadata["UpdatedAt"] = "not-a-timestamp"
    elif mutate == "future-db-freshness":
        db_metadata["UpdatedAt"] = (db_now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    elif mutate == "expired-db-freshness":
        db_metadata["NextUpdate"] = (db_now - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    elif mutate == "unordered-db-freshness":
        db_metadata["DownloadedAt"] = (db_now - timedelta(hours=3)).isoformat().replace("+00:00", "Z")
    if mutate == "missing-java-db-freshness":
        java_db_metadata = {}
    elif mutate == "malformed-java-db-freshness":
        java_db_metadata["UpdatedAt"] = "not-a-timestamp"
    elif mutate == "expired-java-db-freshness":
        java_db_metadata["NextUpdate"] = (db_now - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    scan_evidence = {
        "schemaVersion": 1, "scannerVersion": "Trivy 0.77.0",
        "scannerImageDigest": "sha256:" + "a" * 64,
        "vulnerabilityDatabase": {"registryManifestDigest": "sha256:" + "b" * 64,
                                "fileSha256": "c" * 64, "metadata": db_metadata},
        "javaDatabase": {"registryManifestDigest": "sha256:" + "d" * 64,
                         "fileSha256": "e" * 64, "metadata": java_db_metadata},
        "scanPolicy": "all severities; no suppressions", "scans": scan_rows,
    }
    if mutate == "missing-java-database":
        scan_evidence.pop("javaDatabase")
    (root / "scan-evidence.json").write_text(json.dumps(scan_evidence))
    return root


class CommunityReleaseContractTests(unittest.TestCase):
    def test_release_json_reader_rejects_duplicate_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.json"
            path.write_text('{"sourceRevision":"a","sourceRevision":"b"}\n', encoding="utf-8")
            with self.assertRaisesRegex(release.ReleaseError, "invalid release evidence JSON"):
                release._read_json(path)

    def test_compliance_bindings_include_only_support_images_in_bundle(self) -> None:
        app = [{
            "component": "agent", "reference": "registry.example/agent@sha256:" + "a" * 64,
            "platform": "linux/amd64", "digest": "sha256:" + "a" * 64,
            "sbomSha256": "b" * 64,
        }]
        redistributed = [{
            "component": "postgres", "reference": "docker.io/library/postgres@sha256:" + "c" * 64,
            "platform": "linux/amd64", "digest": "sha256:" + "c" * 64,
            "sbomSha256": "d" * 64,
        }]

        bindings = release.distribution_compliance_image_bindings(app, redistributed)

        self.assertEqual([row["component"] for row in bindings], ["agent", "postgres"])
        self.assertEqual([row["scope"] for row in bindings], ["application-image", "supporting-image"])
        self.assertEqual(len(release.distribution_compliance_image_bindings(app, [])), 1)
        with self.assertRaisesRegex(release.ReleaseError, "incomplete compliance identity"):
            release.distribution_compliance_image_bindings(app, [{"component": "postgres"}])

    def test_source_tree_and_oci_layer_reject_private_material(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "README.md").write_text("community source")
            (source / "commercial").mkdir()
            (source / "commercial" / "private.py").write_text("private")
            with self.assertRaisesRegex(release.ReleaseError, "private or prohibited"):
                release.validate_community_source_tree(source)

            evidence = candidate_evidence_fixture(root / "fixture", private_layer_path="commercial/enterprise.py")
            archive = evidence / "agent" / "image.oci.tar"
            with self.assertRaisesRegex(release.ReleaseError, "private or prohibited"):
                release.validate_community_oci_archive(
                    archive, "agent", release.RELEASE_TAG, release.SOURCE_COMMIT
                )

    def test_helm_chart_allowlist_rejects_private_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            archive_path = Path(temp) / "kordex-agent.tgz"
            with tarfile.open(archive_path, "w:gz") as archive:
                for name, data in (
                    ("kordex-agent/Chart.yaml", b"name: kordex-agent\nversion: 0.7.0-rc.16\n"),
                    ("kordex-agent/values.yaml", b"image:\n  requireDigest: true\n"),
                    ("kordex-agent/templates/commercial/secret.yaml", b"private source probe\n"),
                ):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
            with self.assertRaisesRegex(release.ReleaseError, "private or prohibited"):
                release._validate_helm_chart_allowlist(archive_path, "agent", release.RELEASE_TAG)

    def test_exact_five_community_images_only(self) -> None:
        self.assertEqual(
            release.COMPONENTS,
            ("control-plane", "dashboard", "agent", "agent-relay", "operator"),
        )
        self.assertEqual(len(set(release.COMPONENTS)), 5)

    def test_exact_semver_rc_tag_and_source_commit(self) -> None:
        self.assertEqual(release.RELEASE_SOURCE_COMMITS, {
            "v0.7.0-rc.16": "e608d924f3b1ad26030f41cc65dbb9a33f060f2d",
        })
        release.validate_release("v0.7.0-rc.16", release.RELEASE_SOURCE_COMMITS["v0.7.0-rc.16"])
        self.assertEqual(release.RELEASE_TAG, "v0.7.0-rc.16")
        self.assertEqual(release.SOURCE_COMMIT, release.RELEASE_SOURCE_COMMITS[release.RELEASE_TAG])
        for tag, sha in (("v0.7.0", release.SOURCE_COMMIT),
                         ("v0.7.0-rc.8", "1f15538dc01c9fb1276c8cc0628e65e47e2cfcb4"),
                         ("v0.7.0-rc.17", release.SOURCE_COMMIT),
                         (release.RELEASE_TAG, "0" * 40)):
            with self.subTest(tag=tag, sha=sha), self.assertRaises(release.ReleaseError):
                release.validate_release(tag, sha)

    def test_development_source_requires_exact_full_sha_and_checkout(self) -> None:
        observed = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD^{commit}"],
            cwd=SOURCE_ROOT, check=True, capture_output=True, text=True,
        ).stdout.strip()
        release.validate_development_candidate(f"development-{observed}", observed, SOURCE_ROOT)
        for tag, sha in ((f"development-{observed[:12]}", observed),
                         (f"development-{observed}", observed.upper()),
                         (f"development-{'0' * 40}", observed)):
            with self.subTest(tag=tag, sha=sha), self.assertRaises(release.ReleaseError):
                release.validate_development_candidate(tag, sha, SOURCE_ROOT)

    def test_development_candidate_cannot_enter_release_evidence_or_package_paths(self) -> None:
        source_sha = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD^{commit}"],
            cwd=SOURCE_ROOT, check=True, capture_output=True, text=True,
        ).stdout.strip()
        development_tag = f"development-{source_sha}"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaises(release.ReleaseError):
                release.write_candidate_evidence(
                    "agent", development_tag, source_sha, release.IMAGE_PREFIX + "agent",
                    "sha256:" + "a" * 64, root / "missing-sbom.json", root / "missing-scan.json",
                    root / "candidate.json",
                )
            with self.assertRaises(release.ReleaseError):
                release.verify_candidate_set(root, development_tag, source_sha)
            with self.assertRaises(release.ReleaseError):
                release.build_release_package(
                    SOURCE_ROOT, ROOT, root / "evidence", root / "package", development_tag, source_sha,
                    candidate=True,
                )

    def test_release_notes_are_bound_to_the_exact_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "notes.md"
            path.write_text("# Kordex Community v0.7.0-rc.8\n\n## RC8 candidate changes\n")
            with self.assertRaisesRegex(release.ReleaseError, "exact candidate"):
                release._validate_release_notes(path, "v0.7.0-rc.14")
            path.write_text("# Kordex Community v0.7.0-rc.14\n\n## RC8 Candidate changes\n")
            with self.assertRaisesRegex(release.ReleaseError, "candidate-specific"):
                release._validate_release_notes(path, "v0.7.0-rc.14")
            path.write_text("# Kordex Community v0.7.0-rc.14\n\n## RC14 Candidate changes\n")
            release._validate_release_notes(path, "v0.7.0-rc.14")

    def test_packaged_release_notes_contain_only_current_candidate_sections(self) -> None:
        path = SOURCE_ROOT / "docs/releases/v0.7.0-rc.16.md"
        packaged = release._package_current_release_notes(path, "v0.7.0-rc.16")
        self.assertIn("## Candidate scope", packaged)
        self.assertIn("## RC16 Candidate changes", packaged)
        self.assertIn("## Qualification limits", packaged)
        self.assertNotIn("## RC8 candidate changes", packaged)
        self.assertNotIn("## RC7 candidate changes", packaged)
        self.assertNotIn("## RC6 candidate changes", packaged)
        self.assertNotIn("## RC5 candidate changes", packaged)
        self.assertNotIn("Upgrade infrastructure. Not your risk.", packaged)
        self.assertIn("Kubernetes Orchestrated Reliable Delegation with Enforced eXecution", packaged)
        with tempfile.TemporaryDirectory() as temp:
            altered = Path(temp) / "notes.md"
            altered.write_text(path.read_text().replace(
                "## Qualification limits", "## Unreviewed section\n\ntext\n\n## Qualification limits"
            ))
            with self.assertRaisesRegex(release.ReleaseError, "unexpected candidate sections"):
                release._package_current_release_notes(altered, "v0.7.0-rc.16")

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

    def test_private_candidate_package_needs_no_registry_visibility_claim(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            temp_path = Path(temp)
            evidence = candidate_evidence_fixture(temp_path)
            support_evidence = support_image_evidence_fixture(temp_path)
            previous_cwd = Path.cwd()
            try:
                os.chdir(temp_path)
                relative_output = Path("private-candidate")
                manifest = release.build_release_package(SOURCE_ROOT, ROOT, evidence, relative_output,
                                                         release.RELEASE_TAG, release.SOURCE_COMMIT,
                                                         candidate=True,
                                                         support_image_evidence_dir=support_evidence)
            finally:
                os.chdir(previous_cwd)
            output = temp_path / "private-candidate"
            self.assertEqual(manifest["artifactStage"], "private-candidate")
            self.assertEqual(len(manifest["components"]), 5)
            self.assertEqual(manifest["supportingImageEvidence"]["policyResult"], "FAIL_POLICY")
            self.assertEqual(len(list((output / "sboms/supporting").glob("*.cdx.json"))), 6)
            keygen = output / manifest["installers"]["keyGenerator"]
            self.assertTrue(keygen.is_file())
            identity_seed = output / manifest["tools"]["seed_agent_identity_secret"]["path"]
            self.assertTrue(identity_seed.is_file())
            self.assertEqual(identity_seed.read_bytes(),
                             (SOURCE_ROOT / "scripts/seed_agent_identity_secret.py").read_bytes())
            self.assertEqual(manifest["tools"]["seed_agent_identity_secret"]["sourceRevision"],
                             release.SOURCE_COMMIT)
            self.assertEqual(manifest["tools"]["seed_agent_identity_secret"]["sha256"],
                             hashlib.sha256(identity_seed.read_bytes()).hexdigest())
            self.assertEqual(manifest["tools"]["kordex-keygen"]["sourceRevision"], release.SOURCE_COMMIT)
            self.assertEqual(manifest["tools"]["kordex-keygen"]["sha256"],
                             hashlib.sha256(keygen.read_bytes()).hexdigest())
            with tempfile.TemporaryDirectory() as keydir:
                private = Path(keydir) / "maintenance.seed"
                public = Path(keydir) / "keys.json"
                subprocess.run([str(keygen), "--private-file", str(private), "--public-file", str(public)],
                               check=True, capture_output=True, text=True)
                self.assertEqual(private.stat().st_mode & 0o777, 0o600)
                self.assertEqual(public.stat().st_mode & 0o777, 0o644)
                trust = json.loads(public.read_text())
                self.assertEqual(len(trust), 1)
            for component in manifest["components"]:
                self.assertTrue(component["signatureVerified"])
                self.assertTrue(component["provenanceVerified"])
                self.assertTrue(component["sbomAttestationVerified"])
                self.assertNotIn("visibilityVerified", component)
                archive_path = output / component["candidateArchive"]
                self.assertTrue(archive_path.is_file())
                self.assertEqual(hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                                 component["candidateArchiveSha256"])
                proof_dir = output / component["candidateEvidence"].removesuffix("/candidate.json")
                self.assertTrue((proof_dir / "cosign-bundle.json").is_file())
                self.assertTrue((proof_dir / "provenance.bundle.jsonl").is_file())
                self.assertTrue((proof_dir / f"{component['component']}.cdx.json").is_file())
            installation = (output / "INSTALLATION.md").read_text()
            self.assertIn("this candidate has no GitHub OIDC attestation", installation)
            self.assertNotIn("GitHub provenance against its exact digest", installation)
            for line in (output / "SHA256SUMS").read_text().splitlines():
                digest, relative = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((output / relative).read_bytes()).hexdigest(), digest)
            isolation = json.loads((output / "community-artifact-isolation.json").read_text())
            metadata_paths = {"release-manifest.json", "release-manifest.sigstore.json",
                              "SHA256SUMS", "SHA256SUMS.sigstore.json"}
            observed_paths = sorted(path.relative_to(output).as_posix() for path in output.rglob("*")
                                    if path.is_file() and path.relative_to(output).as_posix() not in metadata_paths)
            self.assertEqual(isolation["fileCount"], len(observed_paths))
            self.assertEqual(isolation["pathsSha256"], hashlib.sha256(
                "\n".join(observed_paths).encode()).hexdigest())
            self.assertEqual(manifest["communityArtifactIsolation"]["inspectedPathSetSha256"],
                             isolation["pathsSha256"])
            with self.assertRaisesRegex(release.ReleaseError, "missing a signed"):
                release.validate_community_package(output, candidate=True, require_signatures=True)
            injected = output / "docs" / "unexpected-enterprise-source.md"
            injected.write_text("private Enterprise source probe")
            with self.assertRaisesRegex(release.ReleaseError, "strict allowlist"):
                release.validate_community_package(output, candidate=True)

    def test_cosign_verification_rejects_wrong_identity_and_digest(self) -> None:
        image = release.IMAGE_PREFIX + "agent"
        digest = "sha256:" + "a" * 64
        expected = "https://github.com/kevin-phan-25/kordex/.github/workflows/community-rc-release.yaml@refs/tags/v0.7.0-rc.16"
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

    def test_candidate_retry_accepts_same_digest_and_rejects_overwrite(self) -> None:
        digest = "sha256:" + "a" * 64
        release.verify_tag_digest(None, digest)
        release.verify_tag_digest(digest, digest)
        with self.assertRaisesRegex(release.ReleaseError, "different digest"):
            release.verify_tag_digest("sha256:" + "b" * 64, digest)

    def test_oci_archive_digest_hashes_exact_amd64_manifest(self) -> None:
        config = json.dumps({"architecture": "amd64", "os": "linux"},
                            separators=(",", ":")).encode()
        config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
        manifest = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": config_digest, "size": len(config)},
            "layers": [],
        }, separators=(",", ":")).encode()
        digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        index = json.dumps({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": digest,
                "size": len(manifest),
                "platform": {"architecture": "amd64", "os": "linux"},
            }],
        }).encode()
        with tempfile.TemporaryDirectory() as temp:
            archive_path = Path(temp) / "image.oci.tar"
            with tarfile.open(archive_path, "w") as archive:
                for name, content in (
                    ("index.json", index),
                    ("blobs/sha256/" + digest.removeprefix("sha256:"), manifest),
                    ("blobs/sha256/" + config_digest.removeprefix("sha256:"), config),
                ):
                    info = tarfile.TarInfo(name)
                    info.size = len(content)
                    archive.addfile(info, io.BytesIO(content))
            self.assertEqual(release.oci_archive_digest(archive_path), digest)
            self.assertEqual(release.oci_archive_config_digest(archive_path), config_digest)
            bad_index = json.loads(index)
            bad_index["manifests"][0]["platform"]["architecture"] = "arm64"
            bad_index_bytes = json.dumps(bad_index).encode()
            with tarfile.open(archive_path, "w") as archive:
                info = tarfile.TarInfo("index.json")
                info.size = len(bad_index_bytes)
                archive.addfile(info, io.BytesIO(bad_index_bytes))
                info = tarfile.TarInfo("blobs/sha256/" + digest.removeprefix("sha256:" ))
                info.size = len(manifest)
                archive.addfile(info, io.BytesIO(manifest))
                info = tarfile.TarInfo("blobs/sha256/" + config_digest.removeprefix("sha256:"))
                info.size = len(config)
                archive.addfile(info, io.BytesIO(config))
            with self.assertRaisesRegex(release.ReleaseError, "linux/amd64"):
                release.oci_archive_digest(archive_path)

    def test_trivy_release_policy_requires_results_and_rejects_high_critical(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "trivy.json"
            path.write_text(json.dumps({"Results": [{"Vulnerabilities": []}]}))
            release.validate_scan(path)
            path.write_text(json.dumps({"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]}))
            with self.assertRaisesRegex(release.ReleaseError, "HIGH/CRITICAL"):
                release.validate_scan(path)
            path.write_text(json.dumps({"Results": []}))
            with self.assertRaisesRegex(release.ReleaseError, "no image results"):
                release.validate_scan(path)

    def test_trivy_candidate_scan_must_match_oci_image_config(self) -> None:
        config = json.dumps({"architecture": "amd64", "os": "linux"},
                            separators=(",", ":")).encode()
        config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
        manifest = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": config_digest, "size": len(config)},
            "layers": [],
        }, separators=(",", ":")).encode()
        manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        index = json.dumps({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": len(manifest),
                "platform": {"architecture": "amd64", "os": "linux"},
            }],
        }).encode()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive_path = root / "candidate.oci.tar"
            with tarfile.open(archive_path, "w") as archive:
                for name, content in (
                    ("index.json", index),
                    ("blobs/sha256/" + manifest_digest.removeprefix("sha256:"), manifest),
                    ("blobs/sha256/" + config_digest.removeprefix("sha256:"), config),
                ):
                    info = tarfile.TarInfo(name)
                    info.size = len(content)
                    archive.addfile(info, io.BytesIO(content))
            report_path = root / "trivy.json"
            report = {"Metadata": {"ImageID": config_digest}, "Results": [{"Vulnerabilities": []}]}
            report_path.write_text(json.dumps(report))
            release.validate_scan(report_path, archive_path)
            report["Metadata"]["ImageID"] = "sha256:" + "0" * 64
            report_path.write_text(json.dumps(report))
            with self.assertRaisesRegex(release.ReleaseError, "does not match"):
                release.validate_scan(report_path, archive_path)
            report["Metadata"] = {}
            report_path.write_text(json.dumps(report))
            with self.assertRaisesRegex(release.ReleaseError, "does not match"):
                release.validate_scan(report_path, archive_path)

    def test_customer_kustomize_archive_renders_extracted_spoke_overlays(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-kustomize-build-") as build_temp:
            build_root = Path(build_temp)
            evidence = evidence_fixture(build_root)
            output = build_root / "release"
            output.mkdir()
            evidence_by_component = release.collect_evidence(
                evidence, release.RELEASE_TAG, release.SOURCE_COMMIT
            )
            release._build_kustomize(
                SOURCE_ROOT, output, evidence_by_component, release.RELEASE_TAG
            )
            archive_path = output / "installers" / f"kustomize-community-{release.RELEASE_TAG}.tar.gz"
            self.assertTrue(archive_path.is_file())

            external_temp_root = Path(tempfile.gettempdir()).resolve()
            self.assertNotEqual(
                os.path.commonpath((str(ROOT), str(external_temp_root))),
                str(ROOT),
                "archive rendering must happen outside the source repository",
            )
            with tempfile.TemporaryDirectory(
                prefix="kordex-kustomize-extracted-", dir=external_temp_root
            ) as extract_temp:
                isolated_root = Path(extract_temp).resolve()
                with tarfile.open(archive_path, "r:gz") as archive:
                    archive.extractall(isolated_root, filter="data")

                packaged_root = isolated_root / "kustomize"
                recovery_component = packaged_root / "components/agent-recovery-ledger"
                self.assertTrue(
                    (recovery_component / "kustomization.yaml").is_file(),
                    "customer archive omitted the registration-recovery ledger component",
                )
                self.assertFalse(
                    recovery_component.is_symlink(),
                    "packaged recovery component must be a real extracted directory",
                )
                bootstrap_lease = packaged_root / "bootstrap/connection-lease.yaml"
                self.assertTrue(bootstrap_lease.is_file(), "customer archive omitted the one-time Lease bootstrap")
                bootstrap_doc = yaml.safe_load(bootstrap_lease.read_text(encoding="utf-8"))
                self.assertIn("base/namespaces.yaml", (packaged_root / "README.md").read_text(encoding="utf-8"))
                self.assertIn("bootstrap/connection-lease.yaml", (packaged_root / "README.md").read_text(encoding="utf-8"))
                self.assertEqual(bootstrap_doc.get("kind"), "Lease")
                self.assertEqual(bootstrap_doc.get("metadata", {}).get("name"), "kordex-hub-connection")
                self.assertEqual(bootstrap_doc.get("metadata", {}).get("namespace"), "kordex-system")

                # The self-managed overlay's generator needs the customer public trust fixture.
                keys_path = packaged_root / "overlays/self-managed/keys.json"
                keys_path.write_text('{"test-key":"public-test-key-only"}\n', encoding="utf-8")

                for overlay in ("observe", "self-managed"):
                    overlay_path = (packaged_root / "overlays" / overlay).resolve()
                    self.assertTrue(overlay_path.is_relative_to(isolated_root))
                    self.assertTrue((overlay_path / "kustomization.yaml").is_file())
                    rendered = subprocess.run(
                        ["kubectl", "kustomize", str(overlay_path)],
                        cwd=isolated_root,
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(
                        rendered.returncode,
                        0,
                        f"kubectl kustomize failed for extracted archive overlay {overlay}:\n"
                        f"stdout:\n{rendered.stdout}\nstderr:\n{rendered.stderr}",
                    )
                    rendered_objects = list(yaml.safe_load_all(rendered.stdout))
                    self.assertFalse(
                        any(item and item.get("kind") == "Lease"
                            and item.get("metadata", {}).get("name") == "kordex-hub-connection"
                            for item in rendered_objects),
                        f"customer overlay {overlay} must not manage the runtime-owned connection Lease",
                    )
                    self.assertFalse(
                        any(item and item.get("kind") == "Secret"
                            and item.get("metadata", {}).get("name") == "kordex-agent-identity"
                            for item in rendered_objects),
                        f"customer overlay {overlay} must not reapply and clear the agent-owned identity Secret",
                    )

    def test_hub_archive_rejects_missing_documented_dashboard_proxy_component(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            archive_path = Path(temp) / "hub.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                content = b"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"
                member = tarfile.TarInfo("hub/base/kustomization.yaml")
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
            with self.assertRaisesRegex(
                release.ReleaseError, "missing the Dashboard outbound proxy component",
            ):
                release._validate_installer_archive(archive_path, "hub")

    def test_generated_helm_and_kustomize_installers_pin_exact_digests(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            temp_path = Path(temp)
            evidence = evidence_fixture(temp_path)
            support_evidence = support_image_evidence_fixture(temp_path, policy_fail=False)
            compliance = compliance_fixture(temp_path)
            output = temp_path / "release"
            manifest = release.build_release_package(SOURCE_ROOT, ROOT, evidence, output,
                                                    release.RELEASE_TAG, release.SOURCE_COMMIT,
                                                    support_image_evidence_dir=support_evidence,
                                                    compliance_root=compliance, distribution_profile="A")
            self.assertEqual({item["component"] for item in manifest["components"]}, set(release.COMPONENTS))
            self.assertEqual(manifest["architecture"], "linux/amd64")
            self.assertEqual(manifest["installers"]["startHere"], "START-HERE.md")
            self.assertEqual(manifest["installers"]["quickstartCommand"], "tools/kordex")
            quickstart = manifest["tools"]["quickstart"]
            self.assertEqual(quickstart["sourceRevision"], release.SOURCE_COMMIT)
            self.assertFalse(quickstart["maintenanceEnabledByDefault"])
            self.assertEqual(set(quickstart["supportingImages"]), {"postgres", "keycloak", "edge"})
            support_record = manifest["supportingImageEvidence"]
            self.assertEqual(support_record["policyResult"], "PASS")
            self.assertEqual(len(support_record["images"]), 6)
            self.assertTrue((output / "supporting-image-evidence.json").is_file())
            self.assertTrue((output / "LICENSE").is_file())
            self.assertTrue((output / "compliance/COMPLIANCE-EVIDENCE.json").is_file())
            self.assertEqual(manifest["distributionCompliance"]["profile"], "A")
            self.assertEqual(len(list((output / "sboms/supporting").glob("*.cdx.json"))), 6)
            self.assertEqual(
                hashlib.sha256((output / "tools/quickstart-images.lock.json").read_bytes()).hexdigest(),
                quickstart["supportingImagesSha256"],
            )
            self.assertEqual(
                hashlib.sha256((output / quickstart["path"]).read_bytes()).hexdigest(),
                quickstart["sha256"],
            )
            validated = release.validate_community_package(output)
            self.assertEqual(validated["privateEnterprisePathsFound"], 0)

            self.assertTrue((output / "START-HERE.md").is_file())
            start_here = (output / "START-HERE.md").read_text(encoding="utf-8")
            self.assertIn("sha256sum -c SHA256SUMS", start_here)
            self.assertIn("does not identify who produced the archive", " ".join(start_here.split()))
            self.assertIn("](docs/community-release-supply-chain.md)", start_here)
            self.assertIn("](docs/community-known-limitations.md)", start_here)
            self.assertIn("](docs/deployment-profiles.md)", start_here)
            self.assertTrue((output / "docs/deployment-profiles.md").is_file())
            profile_doc = (output / "docs/deployment-profiles.md").read_text(encoding="utf-8")
            self.assertIn("[Helm](../INSTALLATION.md)", profile_doc)
            self.assertNotIn("../deployments/helm/README.md", profile_doc)
            self.assertEqual(manifest["installers"]["deploymentProfiles"], "docs/deployment-profiles.md")
            self.assertTrue((output / "docs/community-release-supply-chain.md").is_file())
            self.assertTrue((output / "docs/community-compliance-evidence.md").is_file())
            self.assertIn("--cluster-name eval-cluster-2", start_here)
            self.assertNotIn("Within ~30 seconds", start_here)
            for relative in ("tools/kordex", "tools/kordex-quickstart", "tools/kordex_quickstart.py"):
                self.assertTrue((output / relative).is_file(), relative)
            self.assertTrue((output / "tools/kordex").stat().st_mode & 0o111)
            for command in (
                ["--help"], ["install", "--help"], ["connect", "--help"],
                ["status", "--help"], ["uninstall", "--help"], ["doctor", "--help"],
            ):
                invocation = subprocess.run(
                    [str(output / "tools/kordex"), *command], capture_output=True, text=True, check=False,
                )
                self.assertEqual(invocation.returncode, 0, invocation.stderr)
            install_dry_run = subprocess.run(
                [str(output / "tools/kordex"), "install", "--kube-context", "kind-eval", "--dry-run"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(install_dry_run.returncode, 0, install_dry_run.stderr)
            install_plan = json.loads(install_dry_run.stdout)["plan"]
            hub_step = next(step for step in install_plan["steps"] if step["id"] == "qs-04-helm-hub-install")
            self.assertEqual(hub_step["command"][4], str(output / manifest["components"][0]["helmChart"]))
            self.assertFalse(any("image.tag=" in argument for argument in hub_step["command"]))
            connect_dry_run = subprocess.run(
                [str(output / "tools/kordex"), "connect", "--spoke-context", "kind-spoke",
                 "--cluster-name", "eval-spoke", "--dry-run"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(connect_dry_run.returncode, 0, connect_dry_run.stderr)
            connect_plan = json.loads(connect_dry_run.stdout)["plan"]["command"]
            agent_chart = next(row["helmChart"] for row in manifest["components"] if row["component"] == "agent")
            self.assertEqual(connect_plan[4], str(output / agent_chart))
            self.assertTrue((output / "docs" / "START-HERE.md").is_file())
            packaged_quickstart = (output / "docs/community-quickstart.md").read_text(encoding="utf-8")
            self.assertIn("[START-HERE](START-HERE.md)", packaged_quickstart)
            self.assertFalse(any(output.rglob("__pycache__")), "packaged commands must not mutate the verified bundle")
            artifact_results = install_preflight.check_artifact_integrity(output, "linux/amd64")
            artifact_errors = [item for item in artifact_results if item.status == "ERROR"]
            self.assertEqual(artifact_errors, [], "\n".join(
                f"{item.check_id}: {item.actual or item.summary}" for item in artifact_errors
            ))
            with tempfile.TemporaryDirectory() as extracted:
                extracted_root = Path(extracted)
                for archive_rel, directory in (
                    (manifest["installers"]["kustomize"], "customer"),
                    (manifest["installers"]["hubKustomize"], "hub"),
                ):
                    destination = extracted_root / directory
                    destination.mkdir()
                    with tarfile.open(output / archive_rel, "r:gz") as archive:
                        archive.extractall(destination, filter="data")
                customer_overlay = extracted_root / "customer" / "kustomize"
                hub_overlay = extracted_root / "hub" / "hub"
                for overlay in (
                    customer_overlay / "overlays" / "self-managed",
                    hub_overlay / "overlays" / "self-hosted",
                ):
                    pin_results = install_preflight.check_registry_and_overlay_pins(
                        output, overlay, None
                    )
                    pin_errors = [item for item in pin_results if item.status == "ERROR"]
                    self.assertEqual(pin_errors, [], "\n".join(
                        f"{item.check_id}: {item.actual or item.summary}" for item in pin_errors
                    ))
            for source_rel, package_rel, executable in release.CUSTOMER_DIAGNOSTIC_TOOLS:
                packaged_tool = output / "tools" / package_rel
                self.assertEqual(packaged_tool.read_bytes(), (SOURCE_ROOT / source_rel).read_bytes())
                self.assertEqual(bool(packaged_tool.stat().st_mode & 0o111), executable)
            for tool in ("kordex-safe-diag", "kordex-install-preflight"):
                invocation = subprocess.run([str(output / "tools" / tool), "--help"],
                                            capture_output=True, text=True, check=False)
                self.assertEqual(invocation.returncode, 0, invocation.stderr)
            doctor_host = subprocess.run(
                [str(output / "tools" / "kordex-doctor"), "--offline", "--host-executor", "--output", "json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(doctor_host.returncode, 3, doctor_host.stderr)
            self.assertIn('"host.executor.installation"', doctor_host.stdout)
            installer_help = subprocess.run(
                [str(output / "tools" / "host-executor" / "install-host-executor.sh"), "--help"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(installer_help.returncode, 0, installer_help.stderr)
            installer_check = output / "tools" / "host-executor" / "sudoers" / "kordex-host-executor"
            self.assertTrue(installer_check.is_file())
            self.assertIn("tools/kordex_host_executor_config.py", manifest["tools"]["doctor"]["support"])
            self.assertFalse(manifest["tools"]["restrictedHostExecutorInstaller"]["executionEnabledByDefault"])
            fixture_public_key = bytes(range(32))
            fixture_key_id = hashlib.sha256(fixture_public_key).hexdigest()
            fixture_profile = {
                "schemaVersion": 1,
                "organizationId": "22222222-2222-4222-8222-222222222222",
                "clusterId": "11111111-1111-4111-8111-111111111111",
                "clusterUid": "fixture-cluster-uid",
                "nodeName": "debian-worker-01",
                "nodeUid": "fixture-node-uid",
                "machineId": "a" * 32,
                "minimumFencingGeneration": 4,
                "allowedDebianArtifacts": [{"name": "dbus-session-bus-common", "version": "1.16.6-0+deb13u1", "artifactSHA256": "b" * 64}],
                "trustedKeys": {fixture_key_id: base64.b64encode(fixture_public_key).decode("ascii")},
            }
            with tempfile.TemporaryDirectory() as fixture_dir:
                profile_path = Path(fixture_dir) / "profile.json"
                profile_path.write_text(json.dumps(fixture_profile), encoding="utf-8")
                packaged_config_check = subprocess.run(
                    [str(output / "tools" / "host-executor" / "install-host-executor.sh"), "check-config", str(profile_path)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(packaged_config_check.returncode, 0, packaged_config_check.stderr)
                self.assertNotIn(fixture_profile["organizationId"], packaged_config_check.stdout)
            helper_syntax = subprocess.run(["bash", "-n"],
                                          input=(output / "tools/lib/safe-diag.sh").read_text(),
                                          capture_output=True, text=True, check=False)
            self.assertEqual(helper_syntax.returncode, 0, helper_syntax.stderr)
            self.assertTrue((output / "docs/secure-diagnostics.md").is_file())
            self.assertTrue((output / "docs/installer-preflight.md").is_file())
            self.assertEqual(manifest["tools"]["safeDiagnostics"]["sourceRevision"], release.SOURCE_COMMIT)
            self.assertEqual(manifest["tools"]["installerPreflight"]["sourceRevision"], release.SOURCE_COMMIT)
            self.assertIn("tools/kordex_safe_diag.py", manifest["tools"]["installerPreflight"]["support"])
            for tool_name in ("safeDiagnostics", "installerPreflight"):
                tool = manifest["tools"][tool_name]
                self.assertEqual(
                    hashlib.sha256((output / tool["path"]).read_bytes()).hexdigest(),
                    tool["sha256"],
                )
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
                             "--set", "hubPublicKeysConfigMap=kordex-hub-public-keys",
                             "--set-string", "registrationRecoveryAdmission.caBundle=render-test-ca"],
            }
            for item in manifest["components"]:
                chart_path = output / item["helmChart"]
                chart_name = f"kordex-{item['component']}"
                self.assertTrue(chart_path.is_file())
                with tarfile.open(chart_path, "r:gz") as chart:
                    metadata_name = next(name for name in chart.getnames() if name.endswith("/Chart.yaml"))
                    values_name = next(name for name in chart.getnames() if name.endswith("/values.yaml"))
                    metadata = yaml.safe_load(chart.extractfile(metadata_name).read())
                    chart_values = yaml.safe_load(chart.extractfile(values_name).read())
                    helper_name = next(name for name in chart.getnames()
                                       if name.endswith("/templates/_helpers.tpl"))
                    helper_text = chart.extractfile(helper_name).read().decode("utf-8")
                self.assertEqual(metadata["version"], release.RELEASE_TAG.removeprefix("v"))
                self.assertEqual(metadata["appVersion"], release.RELEASE_TAG.removeprefix("v"))
                self.assertEqual(chart_values["image"]["repository"], item["image"])
                self.assertEqual(chart_values["image"]["digest"], item["digest"])
                self.assertIs(chart_values["image"]["requireDigest"], True)
                self.assertIn("image.requireDigest must remain true in a Community release", helper_text)
                rendered = subprocess.run(
                    ["helm", "template", chart_name, str(chart_path), "--namespace", "kordex-system",
                     *chart_test_values[item["component"]]],
                    check=False, capture_output=True, text=True,
                )
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
                rendered = rendered.stdout
                self.assertIn(f"{item['image']}@{item['digest']}", rendered)
                disabled = subprocess.run(
                    ["helm", "template", chart_name, str(chart_path), "--namespace", "kordex-system",
                     *chart_test_values[item["component"]], "--set", "image.requireDigest=false"],
                    check=False, capture_output=True, text=True,
                )
                self.assertNotEqual(disabled.returncode, 0,
                                    f"{chart_name} release artifact allowed digest verification to be disabled")
            archive_path = output / manifest["installers"]["kustomize"]
            with tarfile.open(archive_path, "r:gz") as archive:
                kustomization = yaml.safe_load(archive.extractfile(
                    "kustomize/overlays/self-managed/kustomization.yaml").read())
                identity_seed = archive.extractfile(
                    "kustomize/tools/seed_agent_identity_secret.py").read()
                packaged_diagnostics = {
                    target_rel: archive.extractfile(f"kustomize/tools/{target_rel}").read()
                    for _, target_rel, _ in release.CUSTOMER_DIAGNOSTIC_TOOLS
                }
                installer_readme = archive.extractfile("kustomize/README.md").read().decode()
            self.assertEqual(identity_seed,
                             (SOURCE_ROOT / "scripts/seed_agent_identity_secret.py").read_bytes())
            for source_rel, target_rel, _ in release.CUSTOMER_DIAGNOSTIC_TOOLS:
                self.assertEqual(packaged_diagnostics[target_rel], (SOURCE_ROOT / source_rel).read_bytes())
            self.assertIn("Python 3 is required", installer_readme)
            self.assertIn("tools/kordex-install-preflight", installer_readme)
            self.assertIn("tools/kordex-safe-diag", installer_readme)
            image_map = {item["name"]: item for item in kustomization["images"]}
            evidence_by_component = release.collect_evidence(evidence, release.RELEASE_TAG, release.SOURCE_COMMIT)
            for name in ("agent", "operator"):
                self.assertEqual(image_map[f"kordex/{name}"]["newName"], evidence_by_component[name]["image"])
                self.assertEqual(image_map[f"kordex/{name}"]["digest"], evidence_by_component[name]["digest"])
                self.assertNotIn("newTag", image_map[f"kordex/{name}"])
            with tarfile.open(archive_path, "r:gz") as archive:
                observe = yaml.safe_load(archive.extractfile(
                    "kustomize/overlays/observe/kustomization.yaml").read())
                observe_settings = yaml.safe_load(archive.extractfile(
                    "kustomize/overlays/observe/agent-settings.patch.yaml").read())
                ca_component = archive.extractfile(
                    "kustomize/components/private-management-ca/kustomization.yaml").read()
            self.assertEqual(len(observe["images"]), 1)
            self.assertEqual(observe["images"][0]["name"], "kordex/agent")
            self.assertEqual(observe["images"][0]["newName"], evidence_by_component["agent"]["image"])
            self.assertEqual(observe["images"][0]["digest"], evidence_by_component["agent"]["digest"])
            self.assertEqual(observe["components"], ["../../components/agent"])
            self.assertEqual(observe_settings["data"]["maintenanceEnabled"], "false")
            self.assertIn(b"management-ca", ca_component)
            hub_archive_path = output / manifest["installers"]["hubKustomize"]
            with tarfile.open(hub_archive_path, "r:gz") as archive:
                packaged_grants = archive.extractfile("hub/tools/postgres-runtime-grants.sql").read()
                production = yaml.safe_load(archive.extractfile(
                    "hub/overlays/self-hosted-production/kustomization.yaml").read())
                self_hosted = yaml.safe_load(archive.extractfile(
                    "hub/overlays/self-hosted/kustomization.yaml").read())
                migration = yaml.safe_load(archive.extractfile(
                    "hub/overlays/self-hosted-migration/kustomization.yaml").read())
                private_ca = yaml.safe_load(archive.extractfile(
                    "hub/overlays/self-hosted-private-ca/kustomization.yaml").read())
                migration_private_ca = yaml.safe_load(archive.extractfile(
                    "hub/overlays/self-hosted-migration-private-ca/kustomization.yaml").read())
                self.assertFalse(any(name.startswith("hub/overlays/gke-private-lab/")
                                     for name in archive.getnames()),
                                 "internal qualification overlay must not ship in customer hub bundle")
            self.assertNotIn("images", production,
                             "production overlay must inherit the generated digest-pinned base")
            hub_images = {item["name"].rsplit("/", 1)[-1]: item for item in self_hosted["images"]}
            for name in ("control-plane", "dashboard"):
                self.assertEqual(hub_images[name]["newName"], evidence_by_component[name]["image"])
                self.assertEqual(hub_images[name]["digest"], evidence_by_component[name]["digest"])
                self.assertNotIn("newTag", hub_images[name])
            rendered_production = subprocess.run(
                ["kubectl", "kustomize", str(output / "hub/overlays/self-hosted-production")],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(rendered_production.returncode, 0, rendered_production.stderr)
            for name in ("control-plane", "dashboard"):
                self.assertIn(evidence_by_component[name]["imageReference"], rendered_production.stdout)
            self.assertEqual(migration["images"][0]["newName"], evidence_by_component["control-plane"]["image"])
            self.assertEqual(migration["images"][0]["digest"], evidence_by_component["control-plane"]["digest"])
            self.assertEqual(private_ca["resources"], ["../self-hosted-production"])
            self.assertEqual(private_ca["components"], ["../../components/private-ca"])
            self.assertEqual(migration_private_ca["resources"], ["../self-hosted-migration"])
            self.assertEqual(migration_private_ca["components"], ["../../components/private-ca"])
            self.assertEqual(
                packaged_grants,
                (SOURCE_ROOT / "deployments/local/postgres-runtime-grants.sql").read_bytes(),
            )
            sums = (output / "SHA256SUMS").read_text().splitlines()
            self.assertTrue(any(row.endswith("release-manifest.json") for row in sums))
            self.assertTrue((output / "INSTALLATION.md").is_file())
            self.assertTrue((output / "RELEASE_NOTES.md").is_file())
            self.assertTrue((output / "docs/community-quickstart.md").is_file())
            self.assertTrue((output / "docs/community-uninstall.md").is_file())
            self.assertTrue((output / "docs/community-capability-matrix.md").is_file())
            self.assertTrue((output / "docs/outbound-proxy.md").is_file())
            for path in (
                "kustomize/components/agent-outbound-proxy/kustomization.yaml",
                "kustomize/components/operator-outbound-proxy/kustomization.yaml",
                "hub/components/outbound-proxy/kustomization.yaml",
                "hub/components/dashboard-outbound-proxy/kustomization.yaml",
            ):
                self.assertTrue((output / path).is_file(), path)
            with tarfile.open(output / manifest["installers"]["kustomize"], "r:gz") as archive:
                community_members = set(archive.getnames())
            with tarfile.open(output / manifest["installers"]["hubKustomize"], "r:gz") as archive:
                hub_members = set(archive.getnames())
            self.assertIn("kustomize/components/agent-outbound-proxy/kustomization.yaml", community_members)
            self.assertIn("kustomize/components/operator-outbound-proxy/kustomization.yaml", community_members)
            self.assertIn("hub/components/outbound-proxy/kustomization.yaml", hub_members)
            dashboard_proxy_component = "hub/components/dashboard-outbound-proxy/kustomization.yaml"
            self.assertIn(dashboard_proxy_component, hub_members)
            with tarfile.open(output / manifest["installers"]["hubKustomize"], "r:gz") as archive:
                packaged_component = archive.extractfile(dashboard_proxy_component).read()
                embedded_proxy_secret = any(
                    item.get("kind") == "Secret"
                    and item.get("metadata", {}).get("name") == "kordex-outbound-proxy"
                    for member in archive.getmembers()
                    if member.isfile() and member.name.endswith((".yaml", ".yml"))
                    for item in yaml.safe_load_all(archive.extractfile(member).read())
                    if isinstance(item, dict)
                )
            self.assertEqual(
                packaged_component,
                (SOURCE_ROOT / "deployments/kustomize/hub/components/dashboard-outbound-proxy/kustomization.yaml").read_bytes(),
            )
            self.assertFalse(embedded_proxy_secret, "proxy credentials must be provisioned outside the archive")
            render_cases = (
                ("kustomize", "overlays/self-managed/kustomization.yaml",
                 ("../../components/agent-outbound-proxy", "../../components/operator-outbound-proxy"),
                 {"kordex-agent": "agent", "kordex-operator": "operator"}),
                ("hub", "overlays/self-hosted/kustomization.yaml",
                 ("../../components/outbound-proxy", "../../components/dashboard-outbound-proxy"),
                 {"kordex-api": "api", "kordex-scheduler": "scheduler", "kordex-dashboard": "dashboard"}),
            )
            for bundle_root, overlay_relative, components, deployments in render_cases:
                render_root = temp_path / ("render-" + bundle_root)
                render_root.mkdir()
                archive_rel = (manifest["installers"]["kustomize"] if bundle_root == "kustomize"
                               else manifest["installers"]["hubKustomize"])
                with tarfile.open(output / archive_rel, "r:gz") as archive:
                    archive.extractall(render_root, filter="data")
                packaged_root = render_root / bundle_root
                overlay_path = packaged_root / overlay_relative
                if bundle_root == "kustomize":
                    # The signed public key file is site-specific and is not
                    # part of the Community archive. A harmless placeholder
                    # is sufficient to validate component rendering here.
                    (overlay_path.parent / "keys.json").write_text("{}\n", encoding="utf-8")
                overlay_data = yaml.safe_load(overlay_path.read_text(encoding="utf-8"))
                if bundle_root == "hub":
                    self.assertNotIn(
                        "../../components/dashboard-outbound-proxy", overlay_data.get("components", []),
                        "the packaged Hub default must keep direct egress unless the customer opts in",
                    )
                    default_rendered = subprocess.run(
                        ["kubectl", "kustomize", str(overlay_path.parent)],
                        check=False, capture_output=True, text=True,
                    )
                    self.assertEqual(default_rendered.returncode, 0, default_rendered.stderr)
                    default_objects = [item for item in yaml.safe_load_all(default_rendered.stdout)
                                       if isinstance(item, dict)]
                    default_dashboard = next(
                        item for item in default_objects
                        if item.get("kind") == "Deployment"
                        and item.get("metadata", {}).get("name") == "kordex-dashboard"
                    )
                    default_container = next(
                        item for item in default_dashboard["spec"]["template"]["spec"]["containers"]
                        if item["name"] == "dashboard"
                    )
                    self.assertFalse(
                        {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "KORDEX_PROXY_REQUIRED"}
                        & {entry["name"] for entry in default_container.get("env", [])},
                        "direct mode must not force proxy routing",
                    )
                overlay_data.setdefault("components", []).extend(components)
                overlay_path.write_text(yaml.safe_dump(overlay_data, sort_keys=False), encoding="utf-8")
                rendered = subprocess.run(
                    ["kubectl", "kustomize", str(overlay_path.parent)],
                    check=False, capture_output=True, text=True,
                )
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
                objects = [item for item in yaml.safe_load_all(rendered.stdout) if isinstance(item, dict)]
                for deployment_name, container_name in deployments.items():
                    deployment = next(
                        item for item in objects
                        if item.get("kind") == "Deployment" and item.get("metadata", {}).get("name") == deployment_name
                    )
                    container = next(
                        item for item in deployment["spec"]["template"]["spec"]["containers"]
                        if item["name"] == container_name
                    )
                    proxy_env = {entry["name"]: entry for entry in container.get("env", [])}
                    self.assertEqual(proxy_env["KORDEX_PROXY_REQUIRED"].get("value"), "true")
                    for variable, key in (("HTTP_PROXY", "http-proxy"),
                                          ("HTTPS_PROXY", "https-proxy"), ("NO_PROXY", "no-proxy")):
                        self.assertNotIn("value", proxy_env[variable])
                        self.assertEqual(
                            proxy_env[variable]["valueFrom"]["secretKeyRef"],
                            {"name": "kordex-outbound-proxy", "key": key},
                        )
                        self.assertNotEqual(
                            proxy_env[variable]["valueFrom"]["secretKeyRef"].get("optional"), True,
                            "explicit proxy mode must fail closed when required Secret keys are absent",
                        )
            packaged_status = output / "docs/product-status.json"
            pinned_status = subprocess.check_output(
                ["git", "-C", str(SOURCE_ROOT), "cat-file", "blob",
                 f"{release.SOURCE_COMMIT}:docs/public/product-status.json"]
            )
            self.assertEqual(
                packaged_status.read_bytes(),
                pinned_status,
            )
            for name in ("community-preview-readiness.md", "community-troubleshooting.md",
                         "community-upgrades.md", "community-backup-restore.md",
                         "community-known-limitations.md", "agent-registration-recovery.md"):
                self.assertTrue((output / "docs" / name).is_file(), name)
            for markdown in output.rglob("*.md"):
                for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", markdown.read_text(encoding="utf-8")):
                    target = target.split("#", 1)[0]
                    if not target or target.startswith(("https://", "http://", "mailto:")):
                        continue
                    self.assertTrue((markdown.parent / target).resolve().exists(),
                                    f"broken packaged link in {markdown.relative_to(output)}: {target}")
            self.assertTrue((output / "docs/secure-diagnostics.md").is_file())
            self.assertTrue((output / "docs/installer-preflight.md").is_file())
            self.assertTrue((output / "tools/backup-postgres.sh").is_file())
            self.assertTrue((output / "tools/restore-drill.sh").is_file())
            for script_name in ("backup-postgres.sh", "restore-drill.sh"):
                subprocess.run(["bash", "-n", str(output / "tools" / script_name)],
                               check=True, capture_output=True, text=True)
            self.assertEqual(manifest["tools"]["backupPostgres"]["sha256"],
                             hashlib.sha256((output / "tools/backup-postgres.sh").read_bytes()).hexdigest())
            migration_names = sorted(path.name for path in (output / "control-plane/migrations").glob("*.sql"))
            migration_versions = [int(name.split("_", 1)[0]) for name in migration_names]
            self.assertEqual(migration_versions, list(range(1, len(migration_names) + 1)))
            self.assertEqual(manifest["tools"]["restoreDrill"]["migrationCount"], len(migration_names))
            self.assertTrue((output / "control-plane/migrations/001_foundation.sql").is_file())
            self.assertEqual(manifest["installers"]["quickstart"], "docs/community-quickstart.md")
            self.assertEqual(manifest["installers"]["uninstall"], "docs/community-uninstall.md")
            self.assertEqual(manifest["installers"]["previewReadiness"], "docs/community-preview-readiness.md")
            self.assertEqual(manifest["installers"]["troubleshooting"], "docs/community-troubleshooting.md")
            self.assertEqual(manifest["installers"]["upgradeStatus"], "docs/community-upgrades.md")
            self.assertEqual(manifest["installers"]["backupRestore"], "docs/community-backup-restore.md")
            self.assertEqual(manifest["installers"]["knownLimitations"], "docs/community-known-limitations.md")
            capability_matrix = (output / "docs/community-capability-matrix.md").read_text()
            self.assertIn("](product-status.json)", capability_matrix)
            self.assertIn(f"Candidate: `{release.RELEASE_TAG}`", capability_matrix)
            self.assertIn(f"Source revision: `{release.SOURCE_COMMIT}`", capability_matrix)
            self.assertIn("Kubernetes Orchestrated Reliable Delegation with Enforced eXecution",
                          (output / "RELEASE_NOTES.md").read_text())
            installation = (output / "INSTALLATION.md").read_text()
            self.assertIn("helm upgrade --install kordex-control-plane", installation)
            self.assertIn("kubectl kustomize overlays/self-managed > rendered.yaml", installation)
            self.assertIn("job/kordex-migrate", installation)
            self.assertIn("tools/kordex-keygen", installation)
            self.assertIn("seed_agent_identity_secret.py", installation)
            self.assertIn("kubectl apply -f base/namespaces.yaml", installation)
            self.assertIn("kubectl apply -f components/agent/identity.yaml", installation)
            self.assertLess(installation.index("seed_agent_identity_secret.py"),
                            installation.index("kubectl apply -f rendered.yaml"))
            self.assertIn("self-hosted-bootstrap", installation)
            self.assertIn("--from-file=admin-subject=", installation)
            self.assertNotIn("--from-literal=admin-subject=", installation)
            self.assertNotIn("read -r -p", installation)
            self.assertIn("printf 'Initial organization name: ' >&2", installation)
            self.assertIn("IFS= read -r KORDEX_INITIAL_ORGANIZATION_NAME", installation)
            self.assertIn("printf 'Exact OIDC subject for the first administrator: ' >&2", installation)
            self.assertIn("IFS= read -r KORDEX_INITIAL_ADMIN_SUBJECT", installation)
            release_notes = (output / "RELEASE_NOTES.md").read_text()
            self.assertTrue(release_notes.startswith(f"# Kordex Community {release.RELEASE_TAG}\n"))
            candidate_number = release.RELEASE_TAG.rsplit(".", 1)[1]
            self.assertIn(f"RC{candidate_number} Candidate changes", release_notes)
            self.assertNotIn("## RC8 candidate changes", release_notes)
            self.assertNotIn("## RC7 candidate changes", release_notes)
            self.assertNotIn("## RC6 candidate changes", release_notes)
            self.assertNotIn("## RC5 candidate changes", release_notes)
            self.assertNotIn("Upgrade infrastructure. Not your risk.", release_notes)
            shell_blocks = installation.split("```sh\n")[1:]
            shell_blocks = [block.split("\n```", 1)[0] for block in shell_blocks]
            self.assertGreaterEqual(len(shell_blocks), 3)
            for block in shell_blocks:
                checked = subprocess.run(["bash", "-n"], input=block, check=False, capture_output=True, text=True)
                self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertTrue((output / "docs/kustomize-hub.md").is_file())
            grant_script = output / "tools/postgres-runtime-grants.sql"
            self.assertTrue(grant_script.is_file())
            self.assertEqual(
                grant_script.read_bytes(),
                (SOURCE_ROOT / "deployments/local/postgres-runtime-grants.sql").read_bytes(),
            )
            hub_guide = (output / "docs/kustomize-hub.md").read_text()
            self.assertIn("tools/postgres-runtime-grants.sql", hub_guide)
            self.assertNotIn("read -r -p", hub_guide)
            self.assertIn("IFS= read -r KORDEX_INITIAL_ORGANIZATION_NAME", hub_guide)
            self.assertIn("Do not replace this procedure with broad ad hoc", hub_guide)
            for protected_table in (
                "audit_events", "audit_chain_heads", "security_audit_events",
                "security_audit_chain_head", "oidc_token_revocations", "schema_migrations",
            ):
                self.assertRegex(
                    grant_script.read_text(),
                    rf"REVOKE[^;]*ON {protected_table} FROM kordex_runtime;",
                )
            self.assertNotIn(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO kordex_runtime;\n"
                "GRANT USAGE, SELECT ON ALL SEQUENCES",
                hub_guide,
            )
            self.assertIn(
                "GRANT UPDATE (consumed_at, superseded_at) ON registration_recovery_evidence TO kordex_runtime;",
                grant_script.read_text(),
                "runtime recovery must supersede stale evidence without granting broad table UPDATE",
            )
            bootstrap_manifest = output / "hub/overlays/self-hosted-bootstrap/kustomization.yaml"
            self.assertTrue(bootstrap_manifest.is_file())
            bootstrap_render = subprocess.run(
                ["kubectl", "kustomize", str(bootstrap_manifest.parent)],
                check=True, capture_output=True, text=True,
            ).stdout
            self.assertIn(
                evidence_by_component["control-plane"]["imageReference"],
                bootstrap_render,
            )
            bootstrap_objects = list(yaml.safe_load_all(bootstrap_render))
            bootstrap_job = next(item for item in bootstrap_objects if item["kind"] == "Job")
            bootstrap_pod = bootstrap_job["spec"]["template"]["spec"]
            self.assertFalse(bootstrap_pod["automountServiceAccountToken"])
            self.assertEqual(bootstrap_pod["restartPolicy"], "Never")
            self.assertIn("-bootstrap-first-organization", bootstrap_pod["containers"][0]["args"])
            self.assertFalse(any(item["kind"] == "Service" for item in bootstrap_objects))
            bootstrap_policy = next(item for item in bootstrap_objects if item["kind"] == "NetworkPolicy")
            self.assertEqual(bootstrap_policy["spec"]["policyTypes"], ["Egress"])
            self.assertEqual(len(bootstrap_policy["spec"]["egress"]), 2)
            self.assertFalse((output / ".helm-source").exists())
            for line in sums:
                digest, relative = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((output / relative).read_bytes()).hexdigest(), digest)


class SupportingImageEvidenceTests(unittest.TestCase):
    def test_virtual_apk_database_respects_ancestor_whiteouts_and_layer_order(self) -> None:
        installed = "lib/apk/db/installed"
        package = (
            "P:.postgresql-rundeps\nV:20261118.213219\nA:noarch\n"
            "T:PostgreSQL build dependencies\n"
        ).encode()
        binding = {"name": ".postgresql-rundeps", "version": "20261118.213219"}
        ancestor_markers = (
            ".wh.lib", "lib/.wh.apk", "lib/apk/.wh.db", "lib/apk/db/.wh.installed",
            ".wh..wh..opq", "lib/.wh..wh..opq", "lib/apk/.wh..wh..opq",
            "lib/apk/db/.wh..wh..opq",
        )
        with tempfile.TemporaryDirectory(prefix="kordex-apk-whiteout-") as temp:
            root = Path(temp)
            for index, marker in enumerate(ancestor_markers):
                with self.subTest(marker=marker):
                    archive = root / f"removed-{index}.oci.tar"
                    manifest, config = apk_database_oci_archive(
                        archive, [[(installed, package)], [(marker, b"")]],
                    )
                    with self.assertRaisesRegex(ComplianceError, "no final APK installed-package database"):
                        _verify_supporting_oci_archive(
                            archive, platform="linux/amd64", platform_manifest_digest=manifest,
                            config_digest=config, apk_virtual_package=binding,
                        )

            opaque = "lib/apk/.wh..wh..opq"
            for index, entries in enumerate((
                [(opaque, b""), (installed, package)],
                [(installed, package), (opaque, b"")],
            )):
                with self.subTest(same_layer_opaque_order=index):
                    archive = root / f"replacement-{index}.oci.tar"
                    manifest, config = apk_database_oci_archive(
                        archive, [[(installed, package)], entries],
                    )
                    _verify_supporting_oci_archive(
                        archive, platform="linux/amd64", platform_manifest_digest=manifest,
                        config_digest=config, apk_virtual_package=binding,
                    )

            for entry_kind in ("symlink", "directory"):
                with self.subTest(duplicate_installed_database=entry_kind):
                    archive = root / f"duplicate-{entry_kind}.oci.tar"
                    manifest, config = apk_database_oci_archive(
                        archive,
                        [[(installed, package)], [
                            (installed, package), (installed, b"", entry_kind),
                        ]],
                    )
                    with self.assertRaisesRegex(ComplianceError, "duplicate APK database path entries"):
                        _verify_supporting_oci_archive(
                            archive, platform="linux/amd64", platform_manifest_digest=manifest,
                            config_digest=config, apk_virtual_package=binding,
                        )

            for ancestor in ("lib", "lib/apk", "lib/apk/db"):
                for entry_kind in ("file", "symlink", "hardlink"):
                    ancestor_entry = (ancestor, b"not-a-directory", entry_kind)
                    database_entry = (installed, package)
                    for reverse in (False, True):
                        entries = ([database_entry, ancestor_entry] if reverse
                                   else [ancestor_entry, database_entry])
                        with self.subTest(ancestor=ancestor, kind=entry_kind, reverse=reverse):
                            archive = root / f"conflicting-{ancestor.replace('/', '-')}-{entry_kind}-{reverse}.oci.tar"
                            manifest, config = apk_database_oci_archive(archive, [entries])
                            with self.assertRaisesRegex(
                                ComplianceError, "non-directory APK database ancestor",
                            ):
                                _verify_supporting_oci_archive(
                                    archive, platform="linux/amd64", platform_manifest_digest=manifest,
                                    config_digest=config, apk_virtual_package=binding,
                                )

    def test_exact_locked_support_image_sboms_and_scans_are_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            evidence_dir = support_image_evidence_fixture(Path(temp))
            evidence = release.collect_support_image_evidence(
                evidence_dir, SOURCE_ROOT / "scripts/quickstart-images.lock.json",
                release.RELEASE_TAG, release.SOURCE_COMMIT,
            )
            self.assertEqual(len(evidence["images"]), 6)
            self.assertEqual(evidence["policyResult"], "FAIL_POLICY")
            self.assertIn("javaDatabase", evidence["scan"])
            postgres = next(row for row in evidence["images"]
                            if row["component"] == "postgres" and row["platform"] == "linux/amd64")
            self.assertEqual(postgres["findings"][0]["fixedVersion"], "1.1")

    def test_unlocked_alternative_image_scans_do_not_replace_or_duplicate_locked_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            evidence_dir = support_image_evidence_fixture(
                Path(temp), mutate="extra-alternative-scan", policy_fail=False,
            )
            evidence = release.collect_support_image_evidence(
                evidence_dir, SOURCE_ROOT / "scripts/quickstart-images.lock.json",
                release.RELEASE_TAG, release.SOURCE_COMMIT,
            )
            self.assertEqual(len(evidence["images"]), 6)
            self.assertFalse(any(row["component"] == "postgres-alpine-current" for row in evidence["images"]))

    def test_support_image_evidence_rejects_missing_or_mismatched_inputs(self) -> None:
        for mutation in ("missing-row", "missing-scan-row", "index-digest", "platform-digest", "sbom-digest"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                evidence_dir = support_image_evidence_fixture(Path(temp), mutate=mutation)
                with self.assertRaises(release.ReleaseError):
                    release.collect_support_image_evidence(
                        evidence_dir, SOURCE_ROOT / "scripts/quickstart-images.lock.json",
                        release.RELEASE_TAG, release.SOURCE_COMMIT,
                    )

    def test_support_image_evidence_requires_complete_supported_cyclonedx_schema(self) -> None:
        for mutation in ("sbom-unsupported-version", "sbom-missing-required-field"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                evidence_dir = support_image_evidence_fixture(Path(temp), mutate=mutation)
                with self.assertRaisesRegex(release.ReleaseError, "schema validation"):
                    release.collect_support_image_evidence(
                        evidence_dir, SOURCE_ROOT / "scripts/quickstart-images.lock.json",
                        release.RELEASE_TAG, release.SOURCE_COMMIT,
                    )

    def test_profile_b_assembled_package_uses_packaged_lock_and_verified_oci_archives(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-profile-b-package-") as temp:
            temp_root = Path(temp)
            lock_path, archive_rows = profile_b_lock_and_archives(temp_root)
            support_evidence = support_image_evidence_fixture(
                temp_root, policy_fail=False, image_lock_path=lock_path,
            )
            compliance = compliance_fixture(
                temp_root, profile="B", image_lock_path=lock_path,
            )
            add_profile_b_supporting_evidence(compliance, lock_path, archive_rows, support_evidence)
            output = temp_root / "profile-b-release"
            manifest = release.build_release_package(
                SOURCE_ROOT, ROOT, evidence_fixture(temp_root), output,
                release.RELEASE_TAG, release.SOURCE_COMMIT,
                support_image_evidence_dir=support_evidence,
                compliance_root=compliance, distribution_profile="B",
                image_lock_path=lock_path,
            )
            self.assertEqual(manifest["distributionCompliance"]["profile"], "B")
            packaged_lock = output / "tools/quickstart-images.lock.json"
            self.assertEqual(packaged_lock.read_bytes(), lock_path.read_bytes())
            self.assertFalse((output / "scripts").exists(), "release package must not gain a source scripts directory")
            self.assertEqual(len(manifest["redistributedSupportingImages"]), 6)
            self.assertEqual(release.validate_community_package(output)["privateEnterprisePathsFound"], 0)

            with self.subTest("missing packaged lock"):
                packaged_lock.unlink()
                with self.assertRaisesRegex(ComplianceError, "lock is missing or unsafe"):
                    release.validate_distribution_evidence(
                        output, manifest, release_tag=release.RELEASE_TAG,
                        source_revision=release.SOURCE_COMMIT, profile="B",
                        image_lock_path=packaged_lock,
                    )
                shutil.copyfile(lock_path, packaged_lock)

            with self.subTest("locked digest mismatch"):
                invalid_lock = json.loads(packaged_lock.read_text())
                invalid_lock["images"]["postgres"]["reference"] = (
                    invalid_lock["images"]["postgres"]["reference"][:-1] + "0"
                )
                packaged_lock.write_text(json.dumps(invalid_lock), encoding="utf-8")
                with self.assertRaisesRegex(ComplianceError, "OCI digest chain is invalid"):
                    release.validate_distribution_evidence(
                        output, manifest, release_tag=release.RELEASE_TAG,
                        source_revision=release.SOURCE_COMMIT, profile="B",
                        image_lock_path=packaged_lock,
                    )
                shutil.copyfile(lock_path, packaged_lock)

            with self.subTest("tampered supporting OCI archive"):
                archive = output / manifest["redistributedSupportingImages"][0]["archivePath"]
                archive.write_bytes(archive.read_bytes() + b"tamper")
                with self.assertRaisesRegex(ComplianceError, "archive checksum mismatch"):
                    release.validate_distribution_evidence(
                        output, manifest, release_tag=release.RELEASE_TAG,
                        source_revision=release.SOURCE_COMMIT, profile="B",
                        image_lock_path=packaged_lock,
                    )

    def test_profile_c_customer_managed_package_still_validates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-profile-c-package-") as temp:
            temp_root = Path(temp)
            output = temp_root / "profile-c-release"
            docs_checkout = temp_root / "workflow-source"
            shutil.copytree(ROOT / "docs", docs_checkout / "docs")
            status_source = docs_checkout / "docs/public/product-status.json"
            unbound_status = json.loads(status_source.read_text(encoding="utf-8"))
            unbound_status["qualification"].update({
                "authoritativeMatrix": "README.md",
                "acceptedRealHostRows": 1,
                "requiredRealHostRows": 1,
                "status": "COMPLETE",
            })
            status_source.write_text(json.dumps(unbound_status), encoding="utf-8")
            manifest = release.build_release_package(
                SOURCE_ROOT, docs_checkout, evidence_fixture(temp_root), output,
                release.RELEASE_TAG, release.SOURCE_COMMIT,
                support_image_evidence_dir=support_image_evidence_fixture(
                    temp_root, policy_fail=False,
                ),
                compliance_root=compliance_fixture(temp_root, profile="C"),
                distribution_profile="C",
            )
            self.assertEqual(manifest["distributionCompliance"]["profile"], "C")
            self.assertEqual(manifest["redistributedSupportingImages"], [])
            self.assertEqual(release.validate_community_package(output)["privateEnterprisePathsFound"], 0)
            packaged_status = output / "docs/product-status.json"
            pinned_status = subprocess.check_output(
                ["git", "-C", str(SOURCE_ROOT), "cat-file", "blob",
                 f"{release.SOURCE_COMMIT}:docs/public/product-status.json"]
            )
            self.assertEqual(packaged_status.read_bytes(), pinned_status)
            self.assertNotEqual(packaged_status.read_bytes(), status_source.read_bytes())
            unexpected = output / "compliance/unapproved/vendor"
            unexpected.mkdir(parents=True)
            with self.assertRaisesRegex(release.ReleaseError, "strict allowlist"):
                release.validate_community_package(output)

    def test_compliance_bundle_directory_allowlist_matches_nested_file_policy(self) -> None:
        for parts in (
            ("compliance", "sources", "vendor", "package"),
            ("compliance", "licenses", "upstream", "component"),
            ("compliance", "supporting-images", "postgres", "amd64"),
        ):
            with self.subTest(parts=parts):
                self.assertTrue(release._allowed_bundle_directory(parts, candidate=False))
        for parts in (
            ("compliance", "unexpected"),
            ("compliance", "sources", ".."),
            ("Enterprise", "sources"),
        ):
            with self.subTest(parts=parts):
                self.assertFalse(release._allowed_bundle_directory(parts, candidate=False))


    def test_support_image_scan_requires_java_database_identity_and_freshness(self) -> None:
        for mutation in ("missing-java-database", "missing-java-db-freshness",
                         "malformed-java-db-freshness", "expired-java-db-freshness"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                evidence_dir = support_image_evidence_fixture(Path(temp), mutate=mutation)
                with self.assertRaisesRegex(release.ReleaseError, "Java.*(identity|database)"):
                    release.collect_support_image_evidence(
                        evidence_dir, SOURCE_ROOT / "scripts/quickstart-images.lock.json",
                        release.RELEASE_TAG, release.SOURCE_COMMIT,
                    )

    def test_support_image_scan_rejects_missing_stale_future_and_malformed_database_freshness(self) -> None:
        for mutation in ("missing-db-freshness", "malformed-db-freshness", "future-db-freshness",
                         "expired-db-freshness", "unordered-db-freshness"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                evidence_dir = support_image_evidence_fixture(Path(temp), mutate=mutation)
                with self.assertRaisesRegex(release.ReleaseError, "vulnerability database"):
                    release.collect_support_image_evidence(
                        evidence_dir, SOURCE_ROOT / "scripts/quickstart-images.lock.json",
                        release.RELEASE_TAG, release.SOURCE_COMMIT,
                    )

    def test_support_image_scan_database_freshness_is_deterministic(self) -> None:
        now = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as temp:
            evidence_dir = support_image_evidence_fixture(Path(temp), database_now=now)
            evidence = release.collect_support_image_evidence(
                evidence_dir, SOURCE_ROOT / "scripts/quickstart-images.lock.json",
                release.RELEASE_TAG, release.SOURCE_COMMIT, now=now,
            )
            self.assertEqual(len(evidence["images"]), 6)
            self.assertTrue(evidence["scan"]["vulnerabilityDatabase"]["metadata"]["NextUpdate"])

    def test_public_release_fails_closed_without_complete_passing_support_scans(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            app_evidence = evidence_fixture(root)
            with self.assertRaisesRegex(release.ReleaseError, "requires SBOM and scan evidence"):
                release.build_release_package(
                    SOURCE_ROOT, ROOT, app_evidence, root / "missing-support",
                    release.RELEASE_TAG, release.SOURCE_COMMIT,
                )
            failing_support = support_image_evidence_fixture(root / "failure", policy_fail=True)
            with self.assertRaisesRegex(release.ReleaseError, "supporting-image scan findings"):
                release.build_release_package(
                    SOURCE_ROOT, ROOT, app_evidence, root / "failed-policy",
                    release.RELEASE_TAG, release.SOURCE_COMMIT,
                    support_image_evidence_dir=failing_support,
                )
            self.assertFalse((root / "missing-support").exists())
            self.assertFalse((root / "failed-policy").exists())

    def test_public_release_fails_closed_without_owner_approved_distribution_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            evidence = evidence_fixture(root)
            support = support_image_evidence_fixture(root, policy_fail=False)
            pending = compliance_fixture(root, status="DRAFT_UNCOMMITTED_PENDING_OWNER_APPROVAL")
            output = root / "blocked-public-release"
            with self.assertRaisesRegex(release.ReleaseError, "distribution compliance preflight failed"):
                release.build_release_package(
                    SOURCE_ROOT, ROOT, evidence, output, release.RELEASE_TAG, release.SOURCE_COMMIT,
                    support_image_evidence_dir=support, compliance_root=pending, distribution_profile="A",
                )
            self.assertFalse(output.exists())


class CommunityReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = yaml.load(WORKFLOW_PATH.read_text(), Loader=yaml.BaseLoader)

    def test_dispatch_is_manual_and_publication_defaults_off(self) -> None:
        self.assertEqual(set(self.workflow["on"]), {"workflow_dispatch"})
        inputs = self.workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["source_commit"]["required"], "true")
        self.assertIn("exact full source sha", inputs["source_commit"]["description"].lower())
        self.assertEqual(inputs["release_tag"]["required"], "true")
        self.assertNotIn("default", inputs["release_tag"])
        self.assertEqual(inputs["publish_images"]["default"], "false")
        self.assertEqual(inputs["confirm_public_visibility"]["default"], "false")
        self.assertEqual(inputs["support_image_evidence_run_id"]["required"], "false")
        self.assertNotIn("compliance_evidence_run_id", inputs)
        self.assertEqual(inputs["distribution_profile"]["required"], "false")
        preflight_text = "\n".join(step.get("run", "") for step in self.workflow["jobs"]["preflight"]["steps"])
        self.assertIn('[[ "$DISTRIBUTION_PROFILE" =~ ^(A|B|C)$ ]]', preflight_text)
        self.assertIn("validate-compliance-source", preflight_text)
        self.assertIn("--source-root release-source", preflight_text)
        self.assertEqual(self.workflow["jobs"]["publication-approval"]["environment"]["name"],
                         "community-release-publication")

    def test_public_assembly_downloads_and_passes_explicit_support_image_evidence(self) -> None:
        jobs = self.workflow["jobs"]
        preflight = jobs["preflight"]
        self.assertEqual(preflight["permissions"].get("actions"), "read")
        self.assertTrue(any(
            step.get("name") == "Require the supporting-image evidence producer run to have succeeded"
            and "SUPPORT_EVIDENCE_RUN_ID" in step.get("env", {})
            and "gh run view" in step.get("run", "")
            and "[[ \"$SUPPORT_EVIDENCE_RUN_ID\" =~ ^[0-9]+$ ]]" in step.get("run", "")
            for step in preflight["steps"]
        ))
        assembler = jobs["assemble-community-installer"]
        self.assertTrue(any(
            step.get("name") == "Install pinned package and SBOM validation dependencies"
            and "jsonschema==4.23.0 referencing==0.35.1" in step.get("run", "")
            for step in assembler["steps"]
        ))
        download = next(step for step in assembler["steps"]
                        if step.get("name") == "Download the explicitly selected supporting-image evidence")
        self.assertEqual(download["with"]["name"], "kordex-quickstart-support-image-evidence")
        self.assertEqual(download["with"]["run-id"], "${{ inputs.support_image_evidence_run_id }}")
        self.assertEqual(download["with"]["repository"], "${{ github.repository }}")
        package_step = next(step for step in assembler["steps"]
                            if step.get("name") == "Assemble digest-pinned installers after all registry images verify")
        self.assertIn("--support-image-evidence-dir \"$RUNNER_TEMP/support-image-evidence\"", package_step["run"])
        self.assertIn("--compliance-root release-source", package_step["run"])
        self.assertIn("--distribution-profile \"$DISTRIBUTION_PROFILE\"", package_step["run"])
        self.assertFalse(any("compliance evidence producer" in step.get("name", "").lower()
                             or "community-compliance-evidence" in step.get("with", {}).get("name", "")
                             for job in jobs.values() for step in job.get("steps", [])))
        self.assertEqual(assembler["permissions"].get("actions"), "read")

    def test_ci_helm_gate_installs_pinned_offline_sbom_validator_dependencies(self) -> None:
        ci_workflow = yaml.load(
            (ROOT / ".github/workflows/ci.yaml").read_text(), Loader=yaml.BaseLoader
        )
        helm_steps = ci_workflow["jobs"]["helm"]["steps"]
        install_step = next(
            step for step in helm_steps
            if step.get("name") == "Install pinned YAML and SBOM validation dependencies"
        )
        command = install_step["run"]
        self.assertIn("PyYAML==6.0.2", command)
        self.assertIn("jsonschema==4.23.0", command)
        self.assertIn("referencing==0.35.1", command)
        self.assertIn("packaging==24.2", command)

    def test_helm_ci_has_history_for_candidate_bound_status_validation(self) -> None:
        ci_workflow = yaml.load(
            (ROOT / ".github/workflows/ci.yaml").read_text(), Loader=yaml.BaseLoader
        )
        checkout = next(
            step for step in ci_workflow["jobs"]["helm"]["steps"]
            if step.get("uses", "").startswith("actions/checkout@")
        )
        self.assertEqual(checkout.get("with", {}).get("fetch-depth"), "0")

    def test_public_package_command_requires_support_image_evidence_input(self) -> None:
        import contextlib
        import io

        output = io.StringIO()
        args = ["package", "--release-tag", release.RELEASE_TAG,
                "--source-commit", release.SOURCE_COMMIT,
                "--source-root", str(SOURCE_ROOT), "--docs-root", str(ROOT),
                "--evidence-dir", "/missing/evidence", "--output-dir", "/tmp/kordex-missing-support"]
        with contextlib.redirect_stderr(output), self.assertRaises(SystemExit) as raised:
            release.main(args)
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--support-image-evidence-dir", output.getvalue())
        self.assertIn("--compliance-root", output.getvalue())

    def test_public_workflow_requires_two_explicit_gates_before_candidate_upload(self) -> None:
        jobs = self.workflow["jobs"]
        exposure = jobs["candidate-artifact-exposure-approval"]
        self.assertEqual(exposure["needs"], ["preflight"])
        self.assertEqual(exposure["environment"]["name"], "community-release-publication")
        validator = jobs["validate-community-images"]
        self.assertEqual(validator["needs"], ["preflight", "candidate-artifact-exposure-approval"])
        self.assertNotIn("assemble-private-community-installer", jobs)
        self.assertIn("publication-approval", jobs["publish-validated-images"]["needs"])
        self.assertIn("Stage candidate archive for explicitly approved public release",
                      WORKFLOW_PATH.read_text())

    def test_release_commit_component_set_arch_and_no_m3_images(self) -> None:
        workflow_text = WORKFLOW_PATH.read_text()
        release_job = self.workflow["jobs"]["validate-community-images"]
        self.assertEqual(release.RELEASE_SOURCE_COMMITS["v0.7.0-rc.16"],
                         "e608d924f3b1ad26030f41cc65dbb9a33f060f2d")
        self.assertEqual(release.RELEASE_TAG, "v0.7.0-rc.16")
        self.assertEqual(release.SOURCE_COMMIT, "e608d924f3b1ad26030f41cc65dbb9a33f060f2d")
        self.assertNotIn("6595b4a30773d18c3f689497d2b9f393d7dd8ad7", workflow_text)
        self.assertNotIn("v0.7.0-rc.8", workflow_text)
        self.assertNotIn("1f15538dc01c9fb1276c8cc0628e65e47e2cfcb4", workflow_text)
        self.assertIn("community_rc_release.py validate --release-tag", workflow_text)
        self.assertIn("SOURCE_SHA: ${{ inputs.source_commit }}", workflow_text)
        self.assertIn("ref: ${{ inputs.source_commit }}", workflow_text)
        self.assertEqual(release_job["strategy"]["matrix"]["component"],
                         ["control-plane", "dashboard", "agent", "agent-relay", "operator"])
        self.assertNotIn("1f15538dc01c9fb1276c8cc0628e65e47e2cfcb4", workflow_text)
        self.assertIn("ref: ${{ inputs.source_commit }}", workflow_text)
        self.assertIn("SOURCE_SHA: ${{ inputs.source_commit }}", workflow_text)
        self.assertIn("validate-development-source", workflow_text)
        self.assertIn("platforms: linux/amd64", workflow_text)
        for forbidden in ("ansible-ee", "postgres", "trust-state", "replay-registry"):
            self.assertNotIn(forbidden, release_job["strategy"]["matrix"]["component"])

    def test_rc16_source_contract_is_shared_and_obsolete_release_is_rejected(self) -> None:
        contract = json.loads(release.RELEASE_SOURCE_CONTRACT.read_text(encoding="utf-8"))
        self.assertEqual(contract["currentReleaseTag"], "v0.7.0-rc.16")
        self.assertEqual(contract["releases"], release.RELEASE_SOURCE_COMMITS)
        self.assertEqual(contract["releases"]["v0.7.0-rc.16"],
                         "e608d924f3b1ad26030f41cc65dbb9a33f060f2d")
        release.validate_release("v0.7.0-rc.16", "e608d924f3b1ad26030f41cc65dbb9a33f060f2d")
        with self.assertRaisesRegex(release.ReleaseError, "does not match"):
            release.validate_release("v0.7.0-rc.16", "1f15538dc01c9fb1276c8cc0628e65e47e2cfcb4")
        with self.assertRaisesRegex(release.ReleaseError, "not an explicitly pinned"):
            release.validate_release("v0.7.0-rc.8", "1f15538dc01c9fb1276c8cc0628e65e47e2cfcb4")
        workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertNotIn("v0.7.0-rc.8", workflow_text)
        self.assertNotIn("1f15538dc01c9fb1276c8cc0628e65e47e2cfcb4", workflow_text)
        self.assertIn("community_rc_release.py validate --release-tag", workflow_text)
        self.assertIn("SOURCE_SHA: ${{ inputs.source_commit }}", workflow_text)
        self.assertIn("ref: ${{ inputs.source_commit }}", workflow_text)
        self.assertIn("candidate-${{ inputs.release_tag }}-${{ github.run_id }}", workflow_text)

    def test_public_checksum_and_manifest_signing_is_keyless_and_gated(self) -> None:
        job = self.workflow["jobs"]["assemble-community-installer"]
        self.assertEqual(job["permissions"].get("id-token"), "write")
        signing_step = next(step for step in job["steps"]
                            if step.get("name") == "Sign and independently verify the manifest and checksum inventory")
        self.assertIn("cosign sign-blob", signing_step["run"])
        self.assertIn("SHA256SUMS.sigstore.json", signing_step["run"])
        self.assertIn("release-manifest.sigstore.json", signing_step["run"])
        self.assertIn("--certificate-identity \"$identity\"", signing_step["run"])
        self.assertIn("--certificate-oidc-issuer https://token.actions.githubusercontent.com", signing_step["run"])
        self.assertIn("--require-signatures", signing_step["run"])
        self.assertTrue(job["if"].find("inputs.publish_images == true") >= 0)
        self.assertTrue(job["if"].find("inputs.confirm_public_visibility == true") >= 0)

    def test_all_candidates_are_validated_before_registry_publication(self) -> None:
        workflow_text = WORKFLOW_PATH.read_text()
        jobs = self.workflow["jobs"]
        exposure = jobs["candidate-artifact-exposure-approval"]
        validator = jobs["validate-community-images"]
        self.assertNotIn("packages", validator["permissions"])
        self.assertNotIn("docker/login-action", yaml.safe_dump(validator))
        self.assertEqual(validator["strategy"]["matrix"]["component"],
                         ["control-plane", "dashboard", "agent", "agent-relay", "operator"])
        self.assertIn("push: false", workflow_text)
        self.assertIn("outputs: type=oci,dest=", workflow_text)
        self.assertIn("runner.temp", workflow_text)
        self.assertIn("cosign sign-blob", workflow_text)
        self.assertIn("cosign verify-blob", workflow_text)
        self.assertIn("push-to-registry: false", workflow_text)
        self.assertIn("predicate-type: https://kordex.dev/attestations/community-release-source/v1", workflow_text)
        self.assertIn("gh attestation verify", workflow_text)
        self.assertIn("--certificate-identity \"$identity\"", workflow_text)
        self.assertIn("community-release-publication", workflow_text)
        development = jobs["validate-development-community-images"]
        self.assertEqual(development["needs"], ["preflight"])
        self.assertEqual(development["permissions"], {"contents": "read"})
        self.assertEqual(development["strategy"]["matrix"]["component"], list(release.COMPONENTS))
        self.assertIn("inputs.publish_images == false", development["if"])
        self.assertIn("inputs.confirm_public_visibility == false", development["if"])
        self.assertNotIn("id-token", development["permissions"])
        self.assertNotIn("attestations", development["permissions"])
        self.assertNotIn("packages", development["permissions"])
        self.assertNotIn("actions/upload-artifact@", yaml.safe_dump(development))
        self.assertNotIn("cosign", yaml.safe_dump(development))
        development_steps = development["steps"]
        build = next(step for step in development_steps if step.get("name", "").startswith("Build AMD64"))
        self.assertEqual(build["with"]["push"], "false")
        self.assertTrue(any("validate-scan" in step.get("run", "") for step in development_steps))
        self.assertTrue(any("validate_image_sbom.py" in step.get("run", "") for step in development_steps))
        summary = next(step for step in development_steps
                       if step.get("name") == "Record non-publishing candidate validation result")
        self.assertIn("publication, package creation, signatures, and release evidence: not run", summary["run"])
        for job_name in ("validate-community-images", "publish-validated-images"):
            with self.subTest(job=job_name):
                self.assertTrue(any(
                    step.get("name") == "Install pinned SBOM schema validator dependencies"
                    and "jsonschema==4.23.0 referencing==0.35.1" in step.get("run", "")
                    for step in jobs[job_name]["steps"]
                ))

        build_at = workflow_text.index("name: Build AMD64 candidate into local OCI archive; do not upload")
        layout_at = workflow_text.index("name: Extract OCI layout for local scanning")
        scan_at = workflow_text.index("name: Scan exact candidate for HIGH and CRITICAL vulnerabilities")
        sbom_at = workflow_text.index("name: Generate CycloneDX SBOM from the exact candidate archive")
        signature_at = workflow_text.index("name: Sign candidate digest statement before registry publication")
        attest_at = workflow_text.index("name: Cryptographically verify local attestations against the OCI digest")
        publish_job_at = workflow_text.index("  publish-validated-images:")
        publish_copy_at = workflow_text.index("skopeo copy --preserve-digests")
        for left, right in ((build_at, layout_at), (layout_at, scan_at), (scan_at, sbom_at), (sbom_at, signature_at),
                            (signature_at, attest_at), (attest_at, publish_job_at),
                            (publish_job_at, publish_copy_at)):
            self.assertLess(left, right)
        self.assertIn("--archive \"$RUNNER_TEMP/$ARCHIVE_NAME\"", workflow_text)
        self.assertIn("tar -xf \"$RUNNER_TEMP/$ARCHIVE_NAME\" -C \"$layout\"", workflow_text)

        self.assertEqual(jobs["verify-five-candidates"]["needs"],
                         ["preflight", "validate-community-images"])
        self.assertIn("inputs.publish_images == true", jobs["verify-five-candidates"]["if"])
        self.assertIn("inputs.confirm_public_visibility == true", jobs["verify-five-candidates"]["if"])
        self.assertEqual(jobs["publication-approval"]["needs"], ["verify-five-candidates"])
        self.assertEqual(set(jobs["publish-validated-images"]["needs"]),
                         {"verify-five-candidates", "publication-approval"})
        self.assertIn("verify-candidate-set", workflow_text)
        self.assertIn("verify-tag-absent", workflow_text)
        self.assertIn("refusing overwrite", workflow_text)
        self.assertIn("Scan exact final registry digest", workflow_text)
        self.assertIn("Attest final source-to-registry-digest binding", workflow_text)
        self.assertIn("needs: [publish-validated-images]", workflow_text)
        self.assertIn("assemble-community-installer", workflow_text)
        for upload_job_name, upload_job in jobs.items():
            for step in upload_job.get("steps", []):
                if step.get("uses", "").startswith("actions/upload-artifact@"):
                    job_if = upload_job.get("if", "")
                    gated_by_environment = (
                        "candidate-artifact-exposure-approval" in upload_job.get("needs", [])
                        and "inputs.publish_images == true" in exposure["if"]
                        and "inputs.confirm_public_visibility == true" in exposure["if"]
                    )
                    gated_by_explicit_condition = (
                        "inputs.publish_images == true" in job_if
                        and "inputs.confirm_public_visibility == true" in job_if
                    )
                    self.assertTrue(gated_by_environment or gated_by_explicit_condition,
                                    f"{upload_job_name} uploads without explicit public publication approval")

    def test_public_release_installer_is_built_only_after_public_image_promotion(self) -> None:
        jobs = self.workflow["jobs"]
        public_installer = jobs["assemble-community-installer"]
        self.assertEqual(public_installer["needs"], ["publish-validated-images"])
        self.assertIn("inputs.publish_images == true", public_installer["if"])
        self.assertIn("inputs.confirm_public_visibility == true", public_installer["if"])
        self.assertEqual(jobs["publish-validated-images"]["needs"],
                         ["verify-five-candidates", "publication-approval"])


class LocalCommunityCandidateTests(unittest.TestCase):
    def test_tool_lock_is_added_to_existing_installer_tools_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            tools = bundle / "tools"
            tools.mkdir(parents=True)
            existing_helper = tools / "seed_agent_identity_secret.py"
            existing_helper.write_text("packaged helper", encoding="utf-8")

            lock = local_candidate.add_tool_lock(bundle)

            self.assertEqual(lock.read_bytes(), (ROOT / "scripts/community-local-build-tools.json").read_bytes())
            self.assertEqual(existing_helper.read_text(encoding="utf-8"), "packaged helper")
            with self.assertRaisesRegex(local_candidate.CandidateError, "already contains"):
                local_candidate.add_tool_lock(bundle)

    def test_buildah_archive_is_extracted_to_trivy_oci_layout_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive_path = root / "image.oci.tar"
            with tarfile.open(archive_path, "w") as archive:
                for name, data in (("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
                                   ("index.json", b'{"schemaVersion":2,"manifests":[]}'),
                                   ("blobs/sha256/abcd", b"layer")):
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
            layout = local_candidate.extract_oci_layout(archive_path, root / "layout")
            self.assertTrue((layout / "oci-layout").is_file())
            self.assertTrue((layout / "index.json").is_file())
            self.assertTrue((layout / "blobs/sha256/abcd").is_file())
            with self.assertRaisesRegex(local_candidate.CandidateError, "already exists"):
                local_candidate.extract_oci_layout(archive_path, layout)

    def test_build_path_prepends_the_verified_private_tool_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}):
            tools = Path(temp) / "tools"
            local_candidate.configure_tool_path(tools)
            self.assertEqual(os.environ["PATH"].split(os.pathsep)[0], str(tools.resolve()))
            self.assertEqual(os.environ["PATH"].split(os.pathsep)[1:], ["/usr/bin", "/bin"])

    def test_local_build_provenance_names_local_buildah_and_exact_materials(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "image.oci.tar"
            archive.write_bytes(b"private fixture archive")
            digest = "sha256:" + "a" * 64
            statement = local_candidate.make_provenance(
                "agent", release.SOURCE_COMMIT, archive, digest,
                ["docker.io/library/golang@sha256:" + "b" * 64],
                {"builderIdentity": "local://qualification-host/kordex-community-qualification",
                 "environmentSha256": "c" * 64, "toolLockSha256": "d" * 64,
                 "toolVersions": {"buildah": "1.45.2"}},
                "2026-12-08T00:00:00Z", "2026-12-08T00:01:00Z",
            )
            self.assertEqual(statement["predicateType"], "https://slsa.dev/provenance/v1")
            self.assertEqual(statement["predicate"]["buildDefinition"]["buildType"],
                             "https://kordex.dev/buildtypes/local-buildah/v1")
            resolved = statement["predicate"]["buildDefinition"]["resolvedDependencies"]
            self.assertEqual(resolved[0]["digest"]["gitCommit"], release.SOURCE_COMMIT)
            self.assertEqual(resolved[1]["digest"]["sha256"], "b" * 64)
            internal = statement["predicate"]["buildDefinition"]["internalParameters"]
            self.assertEqual(internal["builderEnvironmentSha256"], "c" * 64)
            self.assertEqual(internal["toolLockSha256"], "d" * 64)
            self.assertEqual(internal["toolVersions"], {"buildah": "1.45.2"})
            run_details = statement["predicate"]["runDetails"]
            self.assertEqual(run_details["builder"]["id"],
                             "local://qualification-host/kordex-community-qualification")

    def test_private_candidate_path_refuses_repository_and_external_output(self) -> None:
        private_root = Path.home() / ".local/state/kordex/private-candidates"
        for path in (ROOT, Path("/tmp/kordex-candidate"), private_root / "../candidate-escape"):
            with self.subTest(path=path), self.assertRaisesRegex(local_candidate.CandidateError, "owner-only"):
                local_candidate.check_private_output(path)

    def test_public_actions_workflow_does_not_run_uploads_without_environment_approval(self) -> None:
        workflow = yaml.load(WORKFLOW_PATH.read_text(), Loader=yaml.BaseLoader)
        jobs = workflow["jobs"]
        self.assertEqual(jobs["validate-community-images"]["needs"],
                         ["preflight", "candidate-artifact-exposure-approval"])
        approval = jobs["candidate-artifact-exposure-approval"]
        self.assertIn("inputs.publish_images == true", approval["if"])
        self.assertIn("inputs.confirm_public_visibility == true", approval["if"])
        self.assertNotIn("assemble-private-community-installer", jobs)
        self.assertNotIn("v0.7.0-rc.8", WORKFLOW_PATH.read_text())


if __name__ == "__main__":
    unittest.main()
