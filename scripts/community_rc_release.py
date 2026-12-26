#!/usr/bin/env python3
"""Validate and assemble pinned Community release and local-candidate artifacts."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile

try:
    from validate_image_sbom import SBOMError, validate_sbom
except ImportError:
    from scripts.validate_image_sbom import SBOMError, validate_sbom
try:
    from community_compliance import ComplianceError, validate_distribution_evidence, validate_distribution_source_evidence
except ImportError:
    from scripts.community_compliance import ComplianceError, validate_distribution_evidence, validate_distribution_source_evidence
try:
    from validate_public_product_status import StatusError as ProductStatusError, product_status_blob_at_revision
except ImportError:
    from scripts.validate_public_product_status import (
        StatusError as ProductStatusError,
        product_status_blob_at_revision,
    )

RELEASE_SOURCE_CONTRACT = Path(__file__).with_name("community-release-sources.json")
COMPONENTS = ("control-plane", "dashboard", "agent", "agent-relay", "operator")
SUPPORT_COMPONENTS = ("postgres", "keycloak", "edge")
SUPPORT_PLATFORMS = ("linux/amd64", "linux/arm64")
ARCHITECTURE = "linux/amd64"
IMAGE_PREFIX = "ghcr.io/kevin-phan-25/kordex-"
DIGEST_RE = re.compile(r"sha256:[a-f0-9]{64}\Z")
COMMIT_RE = re.compile(r"[a-f0-9]{40}\Z")


def _load_release_source_contract() -> tuple[str, dict[str, str]]:
    try:
        contract = json.loads(RELEASE_SOURCE_CONTRACT.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Community release source contract is unavailable or invalid") from exc
    releases = contract.get("releases") if isinstance(contract, dict) else None
    current = contract.get("currentReleaseTag") if isinstance(contract, dict) else None
    tag_pattern = r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.(0|[1-9][0-9]*)"
    if (not isinstance(contract, dict) or contract.get("schemaVersion") != 1
            or not isinstance(releases, dict) or not releases
            or not isinstance(current, str) or current not in releases
            or any(not isinstance(tag, str) or not re.fullmatch(tag_pattern, tag)
                   or not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit)
                   for tag, commit in releases.items())):
        raise RuntimeError("Community release source contract has invalid bindings")
    return current, dict(releases)


RELEASE_TAG, RELEASE_SOURCE_COMMITS = _load_release_source_contract()
SOURCE_COMMIT = RELEASE_SOURCE_COMMITS[RELEASE_TAG]
SOURCE_REF = f"commit:{SOURCE_COMMIT}"


class ReleaseError(ValueError):
    """Release input or artifact is invalid."""


def validate_release(tag: str, source_commit: str) -> None:
    if (tag not in RELEASE_SOURCE_COMMITS
            or not re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.(0|[1-9][0-9]*)", tag)):
        raise ReleaseError("release tag is not an explicitly pinned Community release candidate")
    if source_commit != RELEASE_SOURCE_COMMITS[tag]:
        raise ReleaseError("release source commit does not match the pinned Community candidate")


def validate_development_candidate(tag: str, source_commit: str, source_root: Path | None = None) -> None:
    """Validate an exact-source development build without making it publishable."""
    if not COMMIT_RE.fullmatch(source_commit) or tag != f"development-{source_commit}":
        raise ReleaseError("development candidate must bind its generated label to a full source commit SHA")
    if source_root is not None:
        try:
            observed = subprocess.run(
                ["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=source_root,
                check=True, capture_output=True, text=True,
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError) as exc:
            raise ReleaseError("development source checkout is not a valid Git commit") from exc
        if observed != source_commit:
            raise ReleaseError("development source checkout does not match the explicit commit SHA")


def source_ref(source_commit: str) -> str:
    if source_commit not in RELEASE_SOURCE_COMMITS.values():
        raise ReleaseError("source revision is not an explicitly pinned Community candidate")
    return f"commit:{source_commit}"


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON object contains duplicate fields")
        result[key] = value
    return result


def _read_json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128 * 1024 * 1024:
        raise ReleaseError(f"release evidence is missing, unsafe, or oversized: {path.name}")
    try:
        result = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_object)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ReleaseError(f"invalid release evidence JSON: {path.name}") from exc
    if not isinstance(result, dict):
        raise ReleaseError(f"release evidence must be a JSON object: {path.name}")
    return result


def collect_evidence(evidence_dir: Path, tag: str, source_commit: str) -> dict[str, dict]:
    validate_release(tag, source_commit)
    files = sorted(evidence_dir.rglob("component.json"))
    if len(files) != len(COMPONENTS):
        raise ReleaseError("release evidence must contain exactly five Community components")
    result: dict[str, dict] = {}
    for evidence_path in files:
        row = _read_json(evidence_path)
        name = row.get("component")
        if name not in COMPONENTS or name in result:
            raise ReleaseError("release evidence contains an unsupported or duplicate component")
        expected_image = IMAGE_PREFIX + name
        digest = row.get("digest")
        if (row.get("releaseTag") != tag or row.get("sourceCommit") != source_commit
                or row.get("sourceRef") != source_ref(source_commit) or row.get("platform") != ARCHITECTURE
                or row.get("image") != expected_image or not isinstance(digest, str)
                or not DIGEST_RE.fullmatch(digest)
                or row.get("imageReference") != f"{expected_image}@{digest}"):
            raise ReleaseError(f"{name} evidence does not bind the expected source, tag, platform, or image digest")
        for proof in ("signatureVerified", "provenanceVerified", "sbomAttestationVerified", "visibilityVerified"):
            if row.get(proof) is not True:
                raise ReleaseError(f"{name} is missing required verified release evidence: {proof}")
        sbom_name = row.get("sbomFile")
        sbom_digest = row.get("sbomSha256")
        if sbom_name != f"{name}.cdx.json" or not isinstance(sbom_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", sbom_digest):
            raise ReleaseError(f"{name} SBOM evidence is malformed")
        sbom_path = evidence_path.parent / sbom_name
        if sbom_path.is_symlink() or not sbom_path.is_file() or hashlib.sha256(sbom_path.read_bytes()).hexdigest() != sbom_digest:
            raise ReleaseError(f"{name} SBOM checksum does not match its attested evidence")
        result[name] = {**row, "_sbomPath": sbom_path}
    if set(result) != set(COMPONENTS):
        raise ReleaseError("release evidence component set is incomplete")
    return result


def collect_candidate_evidence(evidence_dir: Path, tag: str, source_commit: str) -> dict[str, dict]:
    """Collect locally verified private candidates without claiming registry visibility."""
    validate_release(tag, source_commit)
    files = sorted(evidence_dir.rglob("candidate.json"))
    if len(files) != len(COMPONENTS):
        raise ReleaseError("private installer requires exactly five verified Community candidates")
    result: dict[str, dict] = {}
    for path in files:
        candidate = _read_json(path)
        component = candidate.get("component")
        if component not in COMPONENTS or component in result:
            raise ReleaseError("private candidate evidence contains an unsupported or duplicate component")
        if candidate.get("visibilityVerified") is True:
            raise ReleaseError("private candidate evidence must not claim public registry visibility")
        row = verify_candidate(path, component, tag, source_commit, IMAGE_PREFIX + component)
        result[component] = {
            **row,
            "_sbomPath": path.parent / f"{component}.cdx.json",
            "_archivePath": path.parent / "image.oci.tar",
            "_evidenceDir": path.parent,
        }
    if set(result) != set(COMPONENTS):
        raise ReleaseError("private installer candidate set is incomplete")
    return result


def _validate_support_scan_database_freshness(database: dict, *, database_name: str,
                                               now: datetime | None = None) -> None:
    """Require each Trivy vulnerability database to be downloaded and unexpired."""
    metadata = database.get("metadata")
    if not isinstance(metadata, dict):
        raise ReleaseError(f"supporting-image {database_name} vulnerability database freshness metadata is missing")

    parsed: dict[str, datetime] = {}
    for field in ("UpdatedAt", "DownloadedAt", "NextUpdate"):
        value = metadata.get(field)
        if not isinstance(value, str) or not value:
            raise ReleaseError(f"supporting-image {database_name} vulnerability database {field} timestamp is missing")
        try:
            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ReleaseError(f"supporting-image {database_name} vulnerability database {field} timestamp is invalid") from exc
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ReleaseError(f"supporting-image {database_name} vulnerability database {field} timestamp has no timezone")
        parsed[field] = timestamp.astimezone(timezone.utc)

    reference_time = now or datetime.now(timezone.utc)
    if reference_time.tzinfo is None or reference_time.utcoffset() is None:
        raise ValueError("support-image scan validation time must be timezone-aware")
    reference_time = reference_time.astimezone(timezone.utc)
    if parsed["UpdatedAt"] > reference_time or parsed["DownloadedAt"] > reference_time:
        raise ReleaseError(f"supporting-image {database_name} vulnerability database timestamps are in the future")
    if parsed["DownloadedAt"] < parsed["UpdatedAt"]:
        raise ReleaseError(f"supporting-image {database_name} vulnerability database was downloaded before it was updated")
    if parsed["NextUpdate"] <= parsed["UpdatedAt"]:
        raise ReleaseError(f"supporting-image {database_name} vulnerability database update window is invalid")
    if parsed["NextUpdate"] <= reference_time:
        raise ReleaseError(f"supporting-image {database_name} vulnerability database is stale")


def collect_support_image_evidence(evidence_dir: Path, image_lock_path: Path,
                                   tag: str, source_commit: str,
                                   *, now: datetime | None = None) -> dict:
    """Validate and sanitize the SBOM/scan evidence for Quickstart's locked images."""
    if evidence_dir.is_symlink() or not evidence_dir.is_dir():
        raise ReleaseError("supporting-image evidence directory is missing or unsafe")
    index_path = evidence_dir / "all-distributed-image-sbom-index.json"
    scans_path = evidence_dir / "scan-evidence.json"
    index = _read_json(index_path)
    scans = _read_json(scans_path)
    lock = _read_json(image_lock_path)
    if (index.get("schemaVersion") != 1 or index.get("releaseIdentifier") != tag
            or index.get("productSourceRevision") != source_commit
            or lock.get("schemaVersion") != 1
            or not isinstance(lock.get("images"), dict)
            or set(lock["images"]) != set(SUPPORT_COMPONENTS)):
        raise ReleaseError("supporting-image evidence does not bind the exact release source and image lock")
    scanner = scans.get("scannerVersion")
    scanner_digest = scans.get("scannerImageDigest")
    vulnerability_db = scans.get("vulnerabilityDatabase")
    java_db = scans.get("javaDatabase")
    policy = scans.get("scanPolicy")
    if (not isinstance(scanner, str) or not scanner
            or not isinstance(scanner_digest, str) or not DIGEST_RE.fullmatch(scanner_digest)
            or not isinstance(vulnerability_db, dict)
            or not isinstance(policy, str) or not policy):
        raise ReleaseError("supporting-image scan identity or policy is incomplete")
    if not isinstance(java_db, dict):
        raise ReleaseError("supporting-image Java vulnerability database identity is incomplete")
    for database_name, database in (("OS", vulnerability_db), ("Java", java_db)):
        if (not isinstance(database.get("registryManifestDigest"), str)
                or not DIGEST_RE.fullmatch(database["registryManifestDigest"])
                or not isinstance(database.get("fileSha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", database["fileSha256"])):
            raise ReleaseError(f"supporting-image {database_name} vulnerability database identity is incomplete")
        _validate_support_scan_database_freshness(database, database_name=database_name, now=now)

    index_rows = [row for row in index.get("components", [])
                  if isinstance(row, dict) and row.get("scope") == "quickstart-support-image"]
    all_scan_rows = scans.get("scans")
    scan_rows = ([row for row in all_scan_rows if isinstance(row, dict)
                  and row.get("image") in SUPPORT_COMPONENTS
                  and row.get("platform") in SUPPORT_PLATFORMS]
                 if isinstance(all_scan_rows, list) else [])
    if (len(index_rows) != len(SUPPORT_COMPONENTS) * len(SUPPORT_PLATFORMS)
            or len(scan_rows) != len(SUPPORT_COMPONENTS) * len(SUPPORT_PLATFORMS)):
        raise ReleaseError("supporting-image evidence must cover every locked image on both platforms")

    indexed = {}
    for row in index_rows:
        key = (row.get("component"), row.get("platform"))
        if key in indexed or key[0] not in SUPPORT_COMPONENTS or key[1] not in SUPPORT_PLATFORMS:
            raise ReleaseError("supporting-image SBOM index has an unexpected or duplicate image platform")
        indexed[key] = row
    scanned = {}
    for row in scan_rows:
        if not isinstance(row, dict):
            raise ReleaseError("supporting-image scan evidence contains a malformed row")
        key = (row.get("image"), row.get("platform"))
        if key in scanned or key not in indexed:
            raise ReleaseError("supporting-image scan evidence has an unexpected or duplicate image platform")
        scanned[key] = row

    output = {
        "schemaVersion": 1,
        "releaseTag": tag,
        "productSourceRevision": source_commit,
        "scan": {
            "scanner": scanner,
            "scannerImageDigest": scanner_digest,
            "vulnerabilityDatabase": vulnerability_db,
            "javaDatabase": java_db,
            "policy": policy,
        },
        "images": [],
    }
    for component in SUPPORT_COMPONENTS:
        image = lock["images"][component]
        reference = image.get("reference") if isinstance(image, dict) else None
        match = re.fullmatch(r"([a-z0-9./:-]+)@(sha256:[a-f0-9]{64})", reference or "")
        platforms = image.get("platforms") if isinstance(image, dict) else None
        if not match or not isinstance(platforms, dict):
            raise ReleaseError(f"Quickstart supporting image lock is invalid: {component}")
        for platform_name in SUPPORT_PLATFORMS:
            arch = platform_name.removeprefix("linux/")
            key = (component, platform_name)
            row = scanned[key]
            indexed_row = indexed[key]
            platform_lock = platforms.get(platform_name)
            expected_sbom = f"{component}-{arch}.cdx.json"
            if (not isinstance(platform_lock, dict)
                    or platform_lock.get("manifestDigest") != row.get("platformManifestDigest")
                    or row.get("indexDigest") != match.group(2)
                    or indexed_row.get("indexDigest") != match.group(2)
                    or indexed_row.get("platformManifestDigest") != platform_lock.get("manifestDigest")
                    or indexed_row.get("sbomSha256") != row.get("sbomSha256")
                    or Path(str(indexed_row.get("sbomPath", ""))).name != expected_sbom
                    or row.get("sbomFile") != expected_sbom
                    or row.get("scanExitCode") != 0):
                raise ReleaseError(f"supporting-image SBOM/scan does not match the locked digest: {component}/{arch}")
            sbom_path = evidence_dir / "locked-support-sboms" / expected_sbom
            if (sbom_path.is_symlink() or not sbom_path.is_file()
                    or _hash(sbom_path) != row.get("sbomSha256")):
                raise ReleaseError(f"supporting-image SBOM checksum is invalid: {component}/{arch}")
            try:
                validate_sbom(sbom_path)
            except SBOMError as exc:
                raise ReleaseError(
                    f"supporting-image SBOM schema validation failed: {component}/{arch}"
                ) from exc
            sbom = _read_json(sbom_path)
            if sbom.get("bomFormat") != "CycloneDX":
                raise ReleaseError(f"supporting-image SBOM is not CycloneDX: {component}/{arch}")
            counts = row.get("severityCounts")
            findings = row.get("findings")
            secret_count = row.get("secretFindingCount")
            unique_count = row.get("uniqueVulnerabilityCount")
            severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
            if (not isinstance(counts, dict) or set(counts) != severities
                    or any(type(value) is not int or value < 0 for value in counts.values())
                    or not isinstance(findings, list)
                    or type(secret_count) is not int or secret_count < 0
                    or type(unique_count) is not int or unique_count != len(findings)):
                raise ReleaseError(f"supporting-image scan result is incomplete: {component}/{arch}")
            safe_findings = []
            for finding in findings:
                if (not isinstance(finding, dict)
                        or not all(isinstance(finding.get(key), str) for key in
                                   ("id", "package", "installedVersion", "severity"))
                        or finding["severity"] not in severities):
                    raise ReleaseError(f"supporting-image finding is malformed: {component}/{arch}")
                safe_findings.append({key: finding.get(key) for key in
                                      ("id", "package", "installedVersion", "fixedVersion", "severity")
                                      if finding.get(key) is not None})
            observed_counts = {severity: sum(1 for finding in safe_findings
                                             if finding["severity"] == severity)
                               for severity in severities}
            if observed_counts != counts:
                raise ReleaseError(f"supporting-image finding counts do not match the scan summary: {component}/{arch}")
            output["images"].append({
                "component": component,
                "reference": reference,
                "indexDigest": match.group(2),
                "platform": platform_name,
                "platformManifestDigest": platform_lock["manifestDigest"],
                "configDigest": platform_lock["configDigest"],
                "sbomFile": f"sboms/supporting/{expected_sbom}",
                "sbomSha256": _hash(sbom_path),
                "scanExitCode": 0,
                "severityCounts": counts,
                "uniqueVulnerabilityCount": unique_count,
                "secretFindingCount": secret_count,
                "findings": safe_findings,
            })
    output["policyResult"] = (
        "PASS" if all(row["severityCounts"].get("CRITICAL", 0) == 0
                       and row["severityCounts"].get("HIGH", 0) == 0
                       and row["secretFindingCount"] == 0 for row in output["images"])
        else "FAIL_POLICY"
    )
    return output


def verify_cosign_output(path: Path, image: str, digest: str, expected_identity: str) -> None:
    """Check cosign's already-cryptographically-verified JSON result."""
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReleaseError("Cosign verification output is missing or invalid") from exc
    if isinstance(rows, dict):
        rows = rows.get("signatures")
    if not isinstance(rows, list) or not rows:
        raise ReleaseError("Cosign returned no verified signatures")
    for row in rows:
        critical = row.get("critical", {}) if isinstance(row, dict) else {}
        image_data = critical.get("image", {})
        identity_data = critical.get("identity", {})
        optional = row.get("optional", {})
        if (image_data.get("docker-manifest-digest") == digest
                and identity_data.get("docker-reference") == image
                and optional.get("Subject") == expected_identity
                and optional.get("Issuer") == "https://token.actions.githubusercontent.com"):
            return
    raise ReleaseError("Cosign verification result does not bind the expected digest and GitHub workflow identity")


def verify_tag_absent(inspect_succeeded: bool, diagnostic: str) -> None:
    """Fail closed unless registry inspection proves the release tag is absent."""
    if inspect_succeeded:
        raise ReleaseError("release image tag already exists; refusing to overwrite it")
    absent_markers = ("manifest_unknown", "manifest unknown", "name_unknown", "name unknown", "404 not found")
    if not any(marker in diagnostic.lower() for marker in absent_markers):
        raise ReleaseError("registry inspection did not prove the release tag absent")


def verify_tag_digest(observed_digest: str | None, expected_digest: str) -> None:
    """Allow an idempotent retry only when the immutable registry tag matches."""
    if not DIGEST_RE.fullmatch(expected_digest):
        raise ReleaseError("expected registry digest is malformed")
    if observed_digest is not None and observed_digest != expected_digest:
        raise ReleaseError("existing candidate tag points to a different digest; refusing overwrite")


def _oci_archive_identity(path: Path) -> tuple[str, str]:
    """Read the manifest and config digests for a single linux/amd64 OCI archive."""
    try:
        with tarfile.open(path, "r:*") as archive:
            members = {member.name: member for member in archive.getmembers()}
            index_member = members.get("index.json")
            if index_member is None or not index_member.isfile():
                raise ReleaseError("candidate is not an OCI image archive")
            index = json.loads(archive.extractfile(index_member).read())
            manifests = index.get("manifests")
            if not isinstance(manifests, list) or len(manifests) != 1:
                raise ReleaseError("OCI archive must contain exactly one platform manifest")
            descriptor = manifests[0]
            platform = descriptor.get("platform", {})
            if platform and (platform.get("architecture") != "amd64" or platform.get("os") != "linux"):
                raise ReleaseError("OCI archive is not exactly linux/amd64")
            digest = descriptor.get("digest")
            if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
                raise ReleaseError("OCI manifest digest is malformed")
            blob_name = f"blobs/sha256/{digest.removeprefix('sha256:')}"
            blob_member = members.get(blob_name)
            if blob_member is None or not blob_member.isfile():
                raise ReleaseError("OCI archive is missing its referenced image manifest")
            manifest = archive.extractfile(blob_member).read()
            image_manifest = json.loads(manifest)
            config_descriptor = image_manifest.get("config", {})
            config_digest = config_descriptor.get("digest")
            if not isinstance(config_digest, str) or not DIGEST_RE.fullmatch(config_digest):
                raise ReleaseError("OCI image manifest has an invalid config descriptor")
            config_member = members.get(f"blobs/sha256/{config_digest.removeprefix('sha256:')}")
            if config_member is None or not config_member.isfile():
                raise ReleaseError("OCI archive is missing its image config")
            config_bytes = archive.extractfile(config_member).read()
            if hashlib.sha256(config_bytes).hexdigest() != config_digest.removeprefix("sha256:"):
                raise ReleaseError("OCI image config bytes do not match their declared digest")
            image_config = json.loads(config_bytes)
            if image_config.get("architecture") != "amd64" or image_config.get("os") != "linux":
                raise ReleaseError("OCI archive is not exactly linux/amd64")
    except (OSError, tarfile.TarError, json.JSONDecodeError, AttributeError, TypeError) as exc:
        raise ReleaseError("could not read OCI candidate archive") from exc
    actual = "sha256:" + hashlib.sha256(manifest).hexdigest()
    if actual != digest:
        raise ReleaseError("OCI image manifest bytes do not match their declared digest")
    return digest, config_digest


def oci_archive_digest(path: Path) -> str:
    return _oci_archive_identity(path)[0]


def oci_archive_config_digest(path: Path) -> str:
    return _oci_archive_identity(path)[1]


def validate_scan(path: Path, archive_path: Path | None = None) -> None:
    report = _read_json(path)
    if archive_path is not None:
        metadata = report.get("Metadata")
        observed_config = metadata.get("ImageID") if isinstance(metadata, dict) else None
        expected_config = oci_archive_config_digest(archive_path)
        if observed_config != expected_config:
            raise ReleaseError("Trivy scan image config does not match the candidate OCI archive")
    results = report.get("Results")
    if not isinstance(results, list) or not results:
        raise ReleaseError("Trivy scan has no image results")
    findings = []
    for result in results:
        if not isinstance(result, dict):
            raise ReleaseError("Trivy scan result is malformed")
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            raise ReleaseError("Trivy vulnerability list is malformed")
        findings.extend(item for item in vulnerabilities
                        if isinstance(item, dict) and item.get("Severity") in {"HIGH", "CRITICAL"})
    if findings:
        raise ReleaseError(f"Trivy policy rejected {len(findings)} HIGH/CRITICAL vulnerabilities")


def write_source_statement(component: str, tag: str, source_commit: str, image: str, digest: str,
                           archive_path: Path, source_root: Path, output_path: Path,
                           digest_path: Path) -> None:
    validate_release(tag, source_commit)
    if component not in COMPONENTS or image != IMAGE_PREFIX + component:
        raise ReleaseError("source statement names an unsupported Community image")
    candidate_digest = oci_archive_digest(archive_path)
    dockerfile = ("integrations/Containerfile.agent-relay" if component == "agent-relay"
                  else f"{component}/Dockerfile")
    dockerfile_text = (source_root / dockerfile).read_text(encoding="utf-8")
    base_images = sorted(re.findall(r"^ARG\s+KORDEX_[A-Z0-9_]*_BASE=([^\s#]+)\s*$",
                                    dockerfile_text, flags=re.MULTILINE))
    if not base_images or any("@sha256:" not in reference for reference in base_images):
        raise ReleaseError("source statement requires declared digest-pinned base images")
    statement = {
        "schemaVersion": 1,
        "releaseTag": tag,
        "sourceRepository": "https://github.com/kevin-phan-25/kordex",
        "sourceCommit": source_commit,
        "sourceRef": source_ref(source_commit),
        "component": component,
        "image": image,
        "imageDigest": digest,
        "candidateArchiveManifestDigest": candidate_digest,
        "platform": ARCHITECTURE,
        "dockerfile": dockerfile,
        "dockerfileSha256": hashlib.sha256(dockerfile_text.encode("utf-8")).hexdigest(),
        "baseImages": base_images,
        "ociArchiveSha256": _hash(archive_path),
        "baseImagePolicy": "all FROM references use declared sha256-pinned KORDEX base ARGs",
    }
    output_path.write_text(json.dumps(statement, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    digest_path.write_text(digest + "\n", encoding="ascii")


def verify_digest_statement(path: Path, image: str, digest: str, source_commit: str,
                            tag: str, component: str) -> None:
    statement = _read_json(path)
    validate_release(tag, source_commit)
    if (component not in COMPONENTS or image != IMAGE_PREFIX + component
            or statement.get("component") != component or statement.get("image") != image
            or statement.get("imageDigest") != digest
            or not DIGEST_RE.fullmatch(str(statement.get("candidateArchiveManifestDigest", "")))
            or statement.get("sourceCommit") != source_commit
            or statement.get("releaseTag") != tag or statement.get("platform") != ARCHITECTURE
            or statement.get("sourceRef") != source_ref(source_commit)
            or not re.fullmatch(r"[a-f0-9]{64}", str(statement.get("dockerfileSha256", "")))
            or not re.fullmatch(r"[a-f0-9]{64}", str(statement.get("ociArchiveSha256", "")))):
        raise ReleaseError("signed source statement does not bind the pinned source and candidate digest")
    bases = statement.get("baseImages")
    if (not isinstance(bases, list) or not bases
            or any(not isinstance(item, str) or not re.fullmatch(
                r"[a-z0-9][a-z0-9._/:+-]*@sha256:[a-f0-9]{64}", item) for item in bases)):
        raise ReleaseError("signed source statement lacks digest-pinned build materials")


def write_candidate_evidence(component: str, tag: str, source_commit: str, image: str, digest: str,
                             sbom_path: Path, scan_path: Path, output_path: Path) -> None:
    validate_release(tag, source_commit)
    validate_scan(scan_path)
    if component not in COMPONENTS or image != IMAGE_PREFIX + component or not DIGEST_RE.fullmatch(digest):
        raise ReleaseError("candidate evidence has an unexpected image or digest")
    if output_path.exists():
        raise ReleaseError("refusing to overwrite candidate evidence")
    sbom = _read_json(sbom_path)
    if sbom.get("bomFormat") != "CycloneDX":
        raise ReleaseError("candidate SBOM is not CycloneDX")
    row = {
        "component": component, "releaseTag": tag, "sourceCommit": source_commit,
        "sourceRef": source_ref(source_commit), "platform": ARCHITECTURE, "image": image,
        "digest": digest, "imageReference": f"{image}@{digest}",
        "sbomFile": f"{component}.cdx.json", "sbomSha256": _hash(sbom_path),
        "scanSha256": _hash(scan_path), "scanPassed": True,
        "signatureVerified": True, "provenanceVerified": True,
        "sbomAttestationVerified": True,
    }
    output_path.write_text(json.dumps(row, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def verify_candidate(path: Path, component: str, tag: str, source_commit: str, image: str,
                    archive_override: Path | None = None) -> dict:
    row = _read_json(path)
    validate_release(tag, source_commit)
    if (component not in COMPONENTS or row.get("component") != component
            or row.get("releaseTag") != tag or row.get("sourceCommit") != source_commit
            or row.get("sourceRef") != source_ref(source_commit) or row.get("platform") != ARCHITECTURE
            or row.get("image") != image or not DIGEST_RE.fullmatch(str(row.get("digest", "")))
            or row.get("imageReference") != f"{image}@{row.get('digest')}"
            or row.get("scanPassed") is not True or row.get("signatureVerified") is not True
            or row.get("provenanceVerified") is not True
            or row.get("sbomAttestationVerified") is not True):
        raise ReleaseError("candidate evidence does not satisfy the exact Community release contract")
    folder = path.parent
    sbom_path = folder / f"{component}.cdx.json"
    scan_path = folder / "trivy.json"
    archive_path = archive_override or folder / "image.oci.tar"
    if (_hash(sbom_path) != row.get("sbomSha256") or _hash(scan_path) != row.get("scanSha256")
            or validate_community_oci_archive(archive_path, component, tag, source_commit) != row.get("digest")):
        raise ReleaseError("candidate archive, scan, or SBOM differs from its evidence checksums")
    statement = folder / "source-statement.json"
    verify_digest_statement(statement, image, row["digest"], source_commit, tag, component)
    for proof in ("cosign-bundle.json", "provenance.bundle.jsonl",
                  "sbom-attestation.bundle.jsonl", "source-attestation.bundle.jsonl"):
        proof_path = folder / proof
        if proof_path.is_symlink() or not proof_path.is_file() or proof_path.stat().st_size == 0:
            raise ReleaseError(f"candidate is missing verified cryptographic evidence: {proof}")
    validate_scan(scan_path)
    return row


def verify_candidate_set(evidence_dir: Path, tag: str, source_commit: str) -> None:
    validate_release(tag, source_commit)
    files = list(evidence_dir.rglob("candidate.json"))
    if len(files) != len(COMPONENTS):
        raise ReleaseError("publication requires exactly five independently validated Community candidates")
    rows = [verify_candidate(path, _read_json(path).get("component"), tag, source_commit,
                             IMAGE_PREFIX + str(_read_json(path).get("component"))) for path in files]
    if {row["component"] for row in rows} != set(COMPONENTS):
        raise ReleaseError("candidate set is missing or duplicates a Community component")


def write_evidence(component: str, tag: str, source_commit: str, image: str, digest: str,
                   sbom_path: Path, output_path: Path) -> None:
    validate_release(tag, source_commit)
    if component not in COMPONENTS or image != IMAGE_PREFIX + component or not DIGEST_RE.fullmatch(digest):
        raise ReleaseError("component evidence has an unexpected image or digest")
    if output_path.exists():
        raise ReleaseError("refusing to overwrite component evidence")
    if sbom_path.is_symlink() or not sbom_path.is_file():
        raise ReleaseError("verified SBOM file is unavailable")
    row = {
        "component": component,
        "releaseTag": tag,
        "sourceCommit": source_commit,
        "sourceRef": source_ref(source_commit),
        "platform": ARCHITECTURE,
        "image": image,
        "digest": digest,
        "imageReference": f"{image}@{digest}",
        "signatureVerified": True,
        "provenanceVerified": True,
        "sbomAttestationVerified": True,
        "visibilityVerified": True,
        "sbomFile": f"{component}.cdx.json",
        "sbomSha256": _hash(sbom_path),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(row, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _dump_yaml(path: Path, document: dict) -> None:
    import yaml

    path.write_text(yaml.safe_dump(document, sort_keys=False, default_flow_style=False), encoding="utf-8")


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _validate_release_notes(path: Path, tag: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise ReleaseError(f"candidate release notes are missing: {path.name}")
    text = path.read_text(encoding="utf-8")
    if not text.startswith(f"# Kordex Community {tag}\n"):
        raise ReleaseError(f"release notes title must identify exact candidate v{tag.removeprefix('v')}")
    match = re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-rc\.([0-9]+)", tag)
    if not match:
        raise ReleaseError("release notes tag is not a candidate release")
    candidate_heading = f"## RC{match.group(1)} Candidate changes"
    if candidate_heading not in text.splitlines():
        raise ReleaseError("release notes must contain a candidate-specific changes section")


def _package_current_release_notes(path: Path, tag: str) -> str:
    """Keep the candidate bundle's notes specific to its exact release tag.

    Repository release notes may retain a historical narrative across RCs.
    The customer bundle must not present previous RC sections as changes in
    the current candidate. Preserve only the current scope, candidate changes,
    and qualification limits; fail closed on unexpected level-two sections.
    """
    _validate_release_notes(path, tag)
    text = path.read_text(encoding="utf-8")
    match = re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-rc\.([0-9]+)", tag)
    if not match:
        raise ReleaseError("release notes tag is not a candidate release")
    expected_heading = f"RC{match.group(1)} Candidate changes"
    lines = text.splitlines()
    if not lines or lines[0] != f"# Kordex Community {tag}":
        raise ReleaseError("release notes title does not match the candidate")
    sections: list[tuple[str, list[str]]] = []
    preamble: list[str] = []
    current_title = ""
    current_lines: list[str] = []
    for line in lines[1:]:
        if line.startswith("## "):
            if current_title:
                sections.append((current_title, current_lines))
            current_title = line[3:].strip()
            current_lines = []
        elif current_title:
            current_lines.append(line)
        elif line.strip():
            # Preserve factual product context but omit standalone marketing
            # taglines from the customer bundle.
            if not (line.startswith("**") and line.endswith("**")):
                preamble.append(line)
    if current_title:
        sections.append((current_title, current_lines))
    titles = [title for title, _ in sections]
    unexpected = [title for title in titles
                  if title not in {"Candidate scope", "Qualification limits"}
                  and not re.fullmatch(r"RC[0-9]+ Candidate changes", title, re.IGNORECASE)]
    if (unexpected
            or titles.count(expected_heading) != 1
            or titles.count("Candidate scope") != 1
            or titles.count("Qualification limits") != 1):
        raise ReleaseError("release notes contain missing, duplicate, or unexpected candidate sections")
    output = [f"# Kordex Community {tag}", ""]
    if preamble:
        output.extend(preamble)
        output.append("")
    for title, content in sections:
        if (re.fullmatch(r"RC[0-9]+ Candidate changes", title, re.IGNORECASE)
                and title != expected_heading):
            continue
        output.extend((f"## {title}", "", *content))
        if output[-1] != "":
            output.append("")
    return "\n".join(output).rstrip() + "\n"


def _validate_assembled_metadata(output_dir: Path, tag: str, source_commit: str,
                                 images: list[dict]) -> None:
    import yaml

    installation = (output_dir / "INSTALLATION.md").read_text(encoding="utf-8")
    manifest = _read_json(output_dir / "release-manifest.json")
    if not installation.startswith(f"# Kordex Community {tag}\n\nSource revision: `{source_commit}`"):
        raise ReleaseError("installation guide release identity does not match the candidate")
    capability_matrix = (output_dir / "docs" / "community-capability-matrix.md").read_text(encoding="utf-8")
    if (f"Candidate: `{tag}`" not in capability_matrix
            or f"Source revision: `{source_commit}`" not in capability_matrix):
        raise ReleaseError("capability matrix identity does not match the candidate")
    if manifest.get("releaseTag") != tag or manifest.get("sourceRevision") != source_commit:
        raise ReleaseError("release manifest identity does not match the candidate")
    records = manifest.get("components")
    expected = {row["component"]: row for row in images}
    if not isinstance(records, list) or {row.get("component") for row in records} != set(expected):
        raise ReleaseError("release manifest component set differs from candidate image set")
    for row in records:
        image = expected[row["component"]]
        if (row.get("image") != image["image"] or row.get("digest") != image["digest"]
                or row.get("reference") != image["reference"]
                or image["reference"] != f"{image['image']}@{image['digest']}"
                or f"{image['component']}`: `{image['reference']}`" not in installation):
            raise ReleaseError("installer image references and release manifest are inconsistent")
        chart_path = output_dir / row["helmChart"]
        expected_version = tag.removeprefix("v") + ".tgz"
        if not chart_path.is_file() or not chart_path.name.endswith(expected_version):
            raise ReleaseError("packaged Helm chart version does not match the candidate")
        with tarfile.open(chart_path, "r:gz") as chart_archive:
            chart_metadata = next((name for name in chart_archive.getnames()
                                   if name.endswith("/Chart.yaml")), None)
            chart_values = next((name for name in chart_archive.getnames()
                                 if name.endswith("/values.yaml")), None)
            if not chart_metadata or not chart_values:
                raise ReleaseError("packaged chart is missing its metadata or values")
            chart_meta = yaml.safe_load(chart_archive.extractfile(chart_metadata).read())
            chart_config = yaml.safe_load(chart_archive.extractfile(chart_values).read())
            chart_helper_name = next((name for name in chart_archive.getnames()
                                      if name.endswith("/templates/_helpers.tpl")), None)
            if not chart_helper_name:
                raise ReleaseError("packaged chart is missing its image enforcement helper")
            chart_helper = chart_archive.extractfile(chart_helper_name).read().decode("utf-8")
        expected_component = row["component"]
        expected_image = expected.get(expected_component)
        require_digest = chart_config.get("image", {}).get("requireDigest")
        mandatory_digest_guard = (
            '{{- if ne .Values.image.requireDigest true -}}{{ fail "image.requireDigest must remain true in a Community release" }}{{- end -}}'
        )
        if (chart_meta.get("version") != tag.removeprefix("v")
                or chart_meta.get("appVersion") != tag.removeprefix("v")
                or chart_config.get("image", {}).get("repository") != expected_image["image"]
                or chart_config.get("image", {}).get("digest") != expected_image["digest"]
                or require_digest is not True
                or mandatory_digest_guard not in chart_helper):
            raise ReleaseError(
                "packaged Helm metadata or immutable image identity is inconsistent: "
                f"{expected_component} version={chart_meta.get('version')!r}, "
                f"repository={chart_config.get('image', {}).get('repository')!r}, "
                f"digest={chart_config.get('image', {}).get('digest')!r}, "
                f"requireDigest={chart_config.get('image', {}).get('requireDigest')!r}"
            )


_BUNDLE_ROOT_FILES = {
    "INSTALLATION.md", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md",
    "RELEASE_NOTES.md", "SHA256SUMS", "SHA256SUMS.sigstore.json",
    "community-artifact-isolation.json",
    "START-HERE.md", "release-manifest.json", "release-manifest.sigstore.json",
    "supporting-image-evidence.json",
}
_BUNDLE_ROOT_DIRS = {"charts", "compliance", "control-plane", "docs", "hub", "installers", "kustomize", "sboms", "tools"}
_CANDIDATE_ROOT_FILES = {"builder-environment.json"}
_CANDIDATE_ROOT_DIRS = {"candidate-images", "signing"}
_BUNDLE_DOCUMENTS = {
    "START-HERE.md", "agent-registration-recovery.md", "air-gapped-deployment.md",
    "community-backup-restore.md", "community-capability-matrix.md",
    "community-compliance-evidence.md",
    "community-known-limitations.md", "community-preview-readiness.md",
    "community-private-registry.md", "community-quickstart.md",
    "deployment-profiles.md",
    "community-release-supply-chain.md", "community-troubleshooting.md",
    "community-uninstall.md", "community-upgrades.md", "installer-preflight.md",
    "kordex-doctor.md", "kustomize-hub.md", "portable-private-relay.md",
    "remote-multisite-onboarding.md", "secure-diagnostics.md", "product-status.json",
    "outbound-proxy.md",
}
_BUNDLE_TOOLS = {
    "backup-postgres.sh", "community-local-build-tools.json", "kordex", "kordex-doctor",
    "kordex-install-preflight", "kordex-keygen", "kordex-quickstart", "kordex-relay-profile",
    "kordex-remote-onboard", "kordex-safe-diag", "kordex_doctor.py",
    "kordex_host_executor_config.py", "kordex_install_preflight.py", "kordex_quickstart.py",
    "kordex_relay_profile.py", "kordex_remote_onboard.py", "kordex_safe_diag.py",
    "postgres-runtime-grants.sql", "quickstart-images.lock.json", "restore-drill.sh",
    "seed_agent_identity_secret.py",
}
_BUNDLE_HUB_OVERLAYS = {
    "self-hosted", "self-hosted-production", "self-hosted-migration", "self-hosted-bootstrap",
    "self-hosted-private-ca", "self-hosted-migration-private-ca", "self-hosted-ingress",
    "self-hosted-restricted-egress",
}
_FORBIDDEN_PACKAGE_SEGMENTS = {
    ".codex", ".gemini", ".git", ".worktrees", "checkpoints", "commercial",
    "credentials", "enterprise", "local-state", "private-checkpoint",
}
_FORBIDDEN_PACKAGE_NAMES = {
    ".env", ".netrc", "authorized_keys", "credentials.json", "id_ed25519", "id_rsa",
}
_PRIVATE_KEY_SUFFIXES = {".key", ".kdbx", ".p12", ".pfx", ".p8"}


def _normalized_archive_path(name: str) -> tuple[str, ...]:
    if not isinstance(name, str) or "\\" in name or name.startswith("/"):
        raise ReleaseError("archive contains an unsafe absolute or non-POSIX path")
    parts = tuple(part for part in PurePosixPath(name).parts if part not in {"", "."})
    if not parts or any(part == ".." for part in parts):
        raise ReleaseError("archive contains an unsafe traversal path")
    return parts


def _reject_private_path(parts: tuple[str, ...]) -> None:
    lowered = tuple(part.lower() for part in parts)
    if any(part in _FORBIDDEN_PACKAGE_SEGMENTS or part in _FORBIDDEN_PACKAGE_NAMES for part in lowered):
        raise ReleaseError("Community artifact contains a private or prohibited path")
    leaf = lowered[-1]
    if Path(leaf).suffix in _PRIVATE_KEY_SUFFIXES:
        raise ReleaseError("Community artifact contains a private credential file")


def _reject_private_key_payload(name: str, data: bytes) -> None:
    if b"-----BEGIN " in data and b" PRIVATE KEY-----" in data:
        raise ReleaseError(f"Community artifact contains private key material: {Path(name).name}")


def _allowed_bundle_file(parts: tuple[str, ...], release_tag: str, *, candidate: bool) -> bool:
    """Strict path allowlist for every distributed bundle file."""
    if len(parts) == 1:
        return parts[0] in (_BUNDLE_ROOT_FILES | (_CANDIDATE_ROOT_FILES if candidate else set()))
    root = parts[0]
    if root == "charts":
        return len(parts) == 2 and parts[1] in {
            f"kordex-{component}-{release_tag.removeprefix('v')}.tgz" for component in COMPONENTS
        }
    if root == "sboms":
        return ((len(parts) == 2 and parts[1] in {f"{component}.cdx.json" for component in COMPONENTS})
                or (len(parts) == 3 and parts[1] == "supporting"
                    and parts[2] in {f"{component}-{arch}.cdx.json"
                                     for component in SUPPORT_COMPONENTS for arch in ("amd64", "arm64")}))
    if root == "compliance":
        if len(parts) == 2:
            return parts[1] in {
                "SPDX-INVENTORY.json", "CORRESPONDING-SOURCE-MANIFEST.json", "COMPLIANCE-EVIDENCE.json",
            }
        return (len(parts) >= 3 and parts[1] == "sources"
                and all(part not in {"", ".", ".."} for part in parts[2:])
                and Path(parts[-1]).suffix.lower() in {".tar", ".gz", ".tgz", ".zip", ".whl", ".jar", ".json"}) \
            or (len(parts) >= 3 and parts[1] == "licenses"
                and all(part not in {"", ".", ".."} for part in parts[2:])
                and Path(parts[-1]).suffix.lower() in {".txt", ".md", ".html", ".pdf"}) \
            or (len(parts) >= 3 and parts[1] == "supporting-images"
                and all(part not in {"", ".", ".."} for part in parts[2:])
                and parts[-1].endswith(".oci.tar"))
    if root == "docs":
        return len(parts) == 2 and parts[1] in _BUNDLE_DOCUMENTS
    if root == "control-plane":
        return (len(parts) == 3 and parts[1] == "migrations"
                and re.fullmatch(r"[0-9]{3}_[a-z0-9_]+\.sql", parts[2]) is not None)
    if root == "installers":
        return len(parts) == 2 and parts[1] in {
            f"kustomize-community-{release_tag}.tar.gz", f"kustomize-hub-{release_tag}.tar.gz"
        }
    if root == "kustomize":
        if len(parts) == 2 and parts[1] == "README.md":
            return True
        allowed_roots = {
            "base", "base/crds", "bootstrap", "components/agent", "components/agent-maintenance",
            "components/agent-recovery-ledger", "components/agent-outbound-proxy",
            "components/operator", "components/operator-outbound-proxy",
            "components/private-management-ca", "overlays/observe", "overlays/self-managed",
            "tools", "tools/lib", "tools/host-executor", "tools/host-executor/sudoers",
        }
        relative = "/".join(parts[1:-1])
        known_extensionless = {
            ("kustomize", "tools", "kordex-safe-diag"),
            ("kustomize", "tools", "kordex-install-preflight"),
            ("kustomize", "tools", "kordex-remote-onboard"),
            ("kustomize", "tools", "kordex-relay-profile"),
            ("kustomize", "tools", "kordex-doctor"),
            ("kustomize", "tools", "host-executor", "install-host-executor.sh"),
            ("kustomize", "tools", "host-executor", "sudoers", "kordex-host-executor"),
        }
        return (parts in known_extensionless or (len(parts) >= 3
                and any(relative == base or relative.startswith(base + "/") for base in allowed_roots)
                and Path(parts[-1]).suffix.lower() in {".yaml", ".yml", ".json", ".py", ".sh", ".md", ".sql"}))
    if root == "tools":
        return ((len(parts) == 2 and parts[1] in _BUNDLE_TOOLS)
                or (len(parts) == 3 and parts[1:] == ("lib", "safe-diag.sh"))
                or (len(parts) == 3 and parts[1:] == ("host-executor", "install-host-executor.sh"))
                or (len(parts) == 4 and parts[1:] == ("host-executor", "sudoers", "kordex-host-executor")))
    if root == "signing" and candidate:
        return len(parts) == 2 and parts[1] == "community-local-candidate.pub"
    if root == "candidate-images" and candidate:
        allowed_evidence = {"candidate.json", "trivy.json", "source-statement.json", "digest.txt",
                            "cosign-bundle.json", "provenance.bundle.jsonl",
                            "sbom-attestation.bundle.jsonl", "source-attestation.bundle.jsonl",
                            "provenance.intoto.json"} | {f"{name}.cdx.json" for name in COMPONENTS}
        return ((len(parts) == 2 and parts[1] in {f"{name}.oci.tar" for name in COMPONENTS})
                or (len(parts) == 4 and parts[1] == "evidence" and parts[2] in COMPONENTS
                    and parts[3] in allowed_evidence))
    if root == "hub":
        if len(parts) == 3 and parts[1:] == ("tools", "postgres-runtime-grants.sql"):
            return True
        if len(parts) >= 3 and parts[1] in {"base", "components", "overlays"}:
            if parts[1] == "components" and parts[2] not in {
                "private-ca", "outbound-proxy", "dashboard-outbound-proxy",
            }:
                return False
            if parts[1] == "overlays" and parts[2] not in _BUNDLE_HUB_OVERLAYS:
                return False
            return Path(parts[-1]).suffix.lower() in {".yaml", ".yml"}
        return False
    return False


def _allowed_bundle_directory(parts: tuple[str, ...], *, candidate: bool) -> bool:
    root_dirs = _BUNDLE_ROOT_DIRS | (_CANDIDATE_ROOT_DIRS if candidate else set())
    if len(parts) == 1:
        return parts[0] in root_dirs
    if parts[0] == "control-plane":
        return parts == ("control-plane", "migrations")
    if parts[0] == "compliance":
        return (len(parts) >= 2 and parts[1] in {"sources", "licenses", "supporting-images"}
                and all(part not in {"", ".", ".."} for part in parts[2:]))
    if parts[0] == "sboms":
        return parts == ("sboms", "supporting")
    if parts[0] == "hub":
        return (parts in {("hub", "base"), ("hub", "base", "crds"),
                        ("hub", "components"), ("hub", "components", "private-ca"),
                        ("hub", "components", "outbound-proxy"),
                        ("hub", "components", "dashboard-outbound-proxy"),
                        ("hub", "overlays"), ("hub", "tools")}
                or (len(parts) == 3 and parts[1] == "overlays" and parts[2] in _BUNDLE_HUB_OVERLAYS))
    if parts[0] == "tools":
        return parts in {("tools", "lib"), ("tools", "host-executor"),
                         ("tools", "host-executor", "sudoers")}
    if parts[0] == "candidate-images" and candidate:
        return (parts == ("candidate-images", "evidence")
                or (len(parts) == 3 and parts[1] == "evidence" and parts[2] in COMPONENTS))
    if parts == ("signing",) and candidate:
        return True
    if parts[0] == "kustomize":
        permitted = {
            ("kustomize", "base"), ("kustomize", "base", "crds"),
            ("kustomize", "bootstrap"), ("kustomize", "components"),
            ("kustomize", "components", "agent"), ("kustomize", "components", "agent-maintenance"),
            ("kustomize", "components", "agent-recovery-ledger"),
            ("kustomize", "components", "agent-outbound-proxy"),
            ("kustomize", "components", "operator"),
            ("kustomize", "components", "operator-outbound-proxy"),
            ("kustomize", "components", "private-management-ca"),
            ("kustomize", "overlays"), ("kustomize", "overlays", "observe"),
            ("kustomize", "overlays", "self-managed"), ("kustomize", "tools"),
            ("kustomize", "tools", "lib"), ("kustomize", "tools", "host-executor"),
            ("kustomize", "tools", "host-executor", "sudoers"),
        }
        return parts in permitted
    return False


def _validate_installer_archive(path: Path, expected_root: str) -> dict:
    """Inspect Kustomize archives as shipped, including unsafe and private paths."""
    count = 0
    files: set[str] = set()
    try:
        with tarfile.open(path, "r:gz") as archive:
            for member in archive.getmembers():
                parts = _normalized_archive_path(member.name)
                _reject_private_path(parts)
                if parts[0] != expected_root or not (member.isfile() or member.isdir()):
                    raise ReleaseError("Kustomize installer archive has an unexpected path or file type")
                if len(parts) == 1 and member.isdir():
                    continue
                if expected_root == "kustomize":
                    allowed_roots = {
                        "base", "base/crds", "bootstrap", "components/agent", "components/agent-maintenance",
                        "components/agent-recovery-ledger", "components/agent-outbound-proxy",
                        "components/operator", "components/operator-outbound-proxy",
                        "components/private-management-ca", "overlays/observe", "overlays/self-managed",
                        "tools", "tools/lib", "tools/host-executor", "tools/host-executor/sudoers",
                    }
                    relative = "/".join(parts[1:] if member.isdir() else parts[1:-1])
                    if len(parts) == 2 and parts[1] == "README.md":
                        pass
                    elif member.isdir() and not any(base == relative or base.startswith(relative + "/")
                                                    for base in allowed_roots):
                        raise ReleaseError("Kustomize installer archive contains an unapproved directory")
                    elif not member.isdir() and not any(relative == base or relative.startswith(base + "/")
                                                        for base in allowed_roots):
                        raise ReleaseError("Kustomize installer archive contains an unapproved directory")
                elif expected_root == "hub":
                    allowed = (len(parts) >= 2 and parts[1] in {"base", "components", "overlays", "tools"})
                    if len(parts) >= 3 and parts[1] == "components":
                        allowed = parts[2] in {
                            "private-ca", "outbound-proxy", "dashboard-outbound-proxy",
                        }
                    if len(parts) >= 3 and parts[1] == "overlays":
                        allowed = parts[2] in _BUNDLE_HUB_OVERLAYS
                    if not allowed:
                        raise ReleaseError("Hub installer archive contains an unapproved directory")
                else:
                    raise ReleaseError("Kustomize installer archive root is not allowlisted")
                if member.isdir():
                    continue
                files.add("/".join(parts))
                extensionless = {"kordex-doctor", "kordex-install-preflight", "kordex-relay-profile",
                                "kordex-remote-onboard", "kordex-safe-diag", "kordex-host-executor"}
                if (Path(parts[-1]).suffix.lower() not in {".yaml", ".yml", ".json", ".py", ".sh", ".md", ".sql"}
                        and parts[-1] not in extensionless):
                    raise ReleaseError("Kustomize installer archive contains an unapproved file type")
                if member.size <= 1_048_576 and Path(parts[-1]).suffix.lower() in {
                    ".yaml", ".yml", ".json", ".sh", ".md", ".pem",
                }:
                    stream = archive.extractfile(member)
                    if stream is not None:
                        _reject_private_key_payload(member.name, stream.read())
                count += 1
    except (OSError, tarfile.TarError) as exc:
        raise ReleaseError("Kustomize installer archive is unreadable") from exc
    if count == 0:
        raise ReleaseError("Kustomize installer archive has no files")
    if expected_root == "hub" and "hub/components/dashboard-outbound-proxy/kustomization.yaml" not in files:
        raise ReleaseError("Hub installer archive is missing the Dashboard outbound proxy component")
    return {"path": path.name, "sha256": _hash(path), "fileCount": count}


def refresh_community_isolation_record(output_dir: Path, manifest: dict) -> dict:
    """Bind the isolation report to the final package path set after candidate-only additions."""
    path = output_dir / "community-artifact-isolation.json"
    if path.is_symlink() or not path.is_file():
        raise ReleaseError("Community artifact isolation report is missing")
    paths = _community_payload_paths(output_dir)
    record = _read_json(path)
    record.update({"fileCount": len(paths), "pathsSha256": hashlib.sha256("\n".join(paths).encode()).hexdigest(),
                   "sourceRevision": manifest.get("sourceRevision"),
                   "releaseTag": manifest.get("releaseTag")})
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest.setdefault("files", {})[path.name] = _hash(path)
    manifest["communityArtifactIsolation"] = {
        "path": path.name, "sha256": _hash(path), "inspectedPathSetSha256": record["pathsSha256"]
    }
    (output_dir / "release-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return record


def _community_payload_paths(output_dir: Path) -> list[str]:
    metadata = {"release-manifest.json", "release-manifest.sigstore.json",
                "SHA256SUMS", "SHA256SUMS.sigstore.json"}
    return sorted(item.relative_to(output_dir).as_posix() for item in output_dir.rglob("*")
                  if item.is_file() and item.relative_to(output_dir).as_posix() not in metadata)


def validate_community_source_tree(source_root: Path) -> dict:
    """Reject private or local-only paths in an immutable public source archive."""
    if source_root.is_symlink() or not source_root.is_dir():
        raise ReleaseError("Community source tree is missing or unsafe")
    files = 0
    for path in source_root.rglob("*"):
        relative = path.relative_to(source_root).as_posix()
        parts = _normalized_archive_path(relative)
        _reject_private_path(parts)
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ReleaseError("Community source archive contains a symlink or special file")
        if path.is_file():
            files += 1
            if path.stat().st_size <= 1_048_576 and path.suffix.lower() in {
                ".pem", ".key", ".json", ".yaml", ".yml", ".txt", ".conf",
            }:
                _reject_private_key_payload(relative, path.read_bytes())
    return {
        "fileCount": files,
        "pathsSha256": hashlib.sha256("\n".join(sorted(
            path.relative_to(source_root).as_posix() for path in source_root.rglob("*") if path.is_file()
        )).encode()).hexdigest(),
        "privateEnterprisePathsFound": 0,
        "privateStatePathsFound": 0,
    }


def _validate_helm_chart_source_allowlist(path: Path, component: str) -> None:
    if path.is_symlink() or not path.is_dir():
        raise ReleaseError(f"Community Helm chart source is missing or unsafe: {component}")
    for item in path.rglob("*"):
        relative = item.relative_to(path).as_posix()
        parts = _normalized_archive_path(relative)
        _reject_private_path(parts)
        if item.is_symlink() or not (item.is_file() or item.is_dir()):
            raise ReleaseError("Community Helm chart source contains a symlink or special file")
        if item.is_dir() and len(parts) == 1 and parts[0] in {"templates", "crds"}:
            continue
        if item.is_file() and len(parts) == 1 and parts[0] in {
            "Chart.yaml", "values.yaml", "values.schema.json", "values-production.yaml", "README.md",
        }:
            continue
        if item.is_file() and len(parts) == 2 and parts[0] in {"templates", "crds"}:
            valid_suffixes = {".yaml", ".yml", ".tpl"} if parts[0] == "templates" else {".yaml", ".yml"}
            if Path(parts[1]).suffix in valid_suffixes:
                continue
        raise ReleaseError(f"Community Helm chart source is outside its allowlist: {relative}")


def _validate_helm_chart_allowlist(path: Path, component: str, release_tag: str) -> dict:
    expected_root = f"kordex-{component}"
    seen: set[str] = set()
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            for member in members:
                parts = _normalized_archive_path(member.name)
                _reject_private_path(parts)
                if len(parts) == 1:
                    if parts[0] != expected_root or not member.isdir():
                        raise ReleaseError("Helm archive has an unexpected top-level entry")
                    continue
                if parts[0] != expected_root or not (member.isfile() or member.isdir()):
                    raise ReleaseError("Helm archive has an unexpected path or special file")
                if len(parts) == 2 and parts[1] in {
                    "Chart.yaml", "values.yaml", "values.schema.json", "values-production.yaml", "README.md",
                } and member.isfile():
                    seen.add(parts[1])
                    if parts[1] in {"Chart.yaml", "values.yaml"} and member.size > 128 * 1024:
                        raise ReleaseError("Helm archive metadata is oversized")
                    continue
                if len(parts) == 2 and parts[1] in {"templates", "crds"} and member.isdir():
                    continue
                if (len(parts) == 3 and parts[1] == "templates" and member.isfile()
                        and Path(parts[2]).suffix in {".yaml", ".yml", ".tpl"}):
                    continue
                if (len(parts) == 3 and parts[1] == "crds" and member.isfile()
                        and Path(parts[2]).suffix in {".yaml", ".yml"}):
                    continue
                raise ReleaseError("Helm archive contains a file outside the Community chart allowlist")
            if not {"Chart.yaml", "values.yaml"}.issubset(seen):
                raise ReleaseError("Helm archive is missing required chart metadata")
            chart_member = archive.extractfile(f"{expected_root}/Chart.yaml")
            if chart_member is None:
                raise ReleaseError("Helm archive metadata is unreadable")
            chart = _read_yaml_bytes(chart_member.read(), "Chart.yaml")
            if chart.get("name") != expected_root or chart.get("version") != release_tag.removeprefix("v"):
                raise ReleaseError("Helm archive name or version does not match the candidate")
    except (OSError, tarfile.TarError) as exc:
        raise ReleaseError("Community Helm archive is unreadable") from exc
    return {"path": path.name, "sha256": _hash(path), "chart": expected_root}


def _read_yaml_bytes(raw: bytes, label: str) -> dict:
    import yaml

    try:
        result = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeError, yaml.YAMLError) as exc:
        raise ReleaseError(f"invalid YAML in Community artifact: {label}") from exc
    if not isinstance(result, dict):
        raise ReleaseError(f"expected a YAML mapping in Community artifact: {label}")
    return result


def validate_community_oci_archive(path: Path, component: str, release_tag: str,
                                   source_commit: str) -> str:
    """Verify the exact OCI identity and reject private build-context material in image layers."""
    if component not in COMPONENTS:
        raise ReleaseError("OCI archive names an unsupported Community component")
    manifest_digest, config_digest = _oci_archive_identity(path)
    try:
        with tarfile.open(path, "r:*") as archive:
            members = {member.name: member for member in archive.getmembers()}
            for name, member in members.items():
                parts = _normalized_archive_path(name)
                _reject_private_path(parts)
                if not (member.isfile() or member.isdir()):
                    raise ReleaseError("OCI archive contains an unsupported special file")
                if (name not in {"oci-layout", "index.json", "blobs", "blobs/sha256"}
                        and not re.fullmatch(r"blobs/sha256/[a-f0-9]{64}", name)):
                    raise ReleaseError("OCI archive contains an entry outside the image layout allowlist")
            manifest_blob = members.get(f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}")
            if manifest_blob is None or not manifest_blob.isfile():
                raise ReleaseError("OCI archive is missing the selected image manifest")
            manifest_bytes = archive.extractfile(manifest_blob).read()
            manifest = json.loads(manifest_bytes)
            config_blob = members[f"blobs/sha256/{config_digest.removeprefix('sha256:')}"]
            config_bytes = archive.extractfile(config_blob).read()
            config = json.loads(config_bytes)
            labels = config.get("config", {}).get("Labels", {})
            if (config.get("architecture") != "amd64" or config.get("os") != "linux"
                    or labels.get("org.opencontainers.image.revision") != source_commit
                    or labels.get("org.opencontainers.image.version") != release_tag):
                raise ReleaseError("OCI image labels or platform do not match the authorized source")
            layers = manifest.get("layers")
            if not isinstance(layers, list) or not layers:
                raise ReleaseError("Community OCI image has no filesystem layers to inspect")
            inspected_layers = 0
            for descriptor in layers:
                digest = descriptor.get("digest") if isinstance(descriptor, dict) else None
                if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
                    raise ReleaseError("OCI layer digest is malformed")
                blob = members.get(f"blobs/sha256/{digest.removeprefix('sha256:')}")
                if blob is None or not blob.isfile():
                    raise ReleaseError("OCI archive is missing a referenced filesystem layer")
                raw = archive.extractfile(blob).read()
                if hashlib.sha256(raw).hexdigest() != digest.removeprefix("sha256:"):
                    raise ReleaseError("OCI filesystem layer failed digest verification")
                try:
                    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as layer:
                        layer_members = layer.getmembers()
                        if len(layer_members) > 100_000:
                            raise ReleaseError("OCI filesystem layer has too many entries")
                        for item in layer_members:
                            if item.name == "." and item.isdir():
                                continue
                            parts = _normalized_archive_path(item.name)
                            _reject_private_path(parts)
                            if not (item.isfile() or item.isdir() or item.issym() or item.islnk()):
                                raise ReleaseError("OCI filesystem layer contains a special file")
                            if item.isfile() and item.size <= 1_048_576 and Path(item.name).suffix.lower() in {
                                ".json", ".yaml", ".yml", ".conf", ".sh", ".txt", ".pem",
                            }:
                                content = layer.extractfile(item).read()
                                _reject_private_key_payload(item.name, content)
                        inspected_layers += len(layer_members)
                except (OSError, tarfile.TarError) as exc:
                    raise ReleaseError("OCI filesystem layer is not a readable tar archive") from exc
            if inspected_layers == 0:
                raise ReleaseError("OCI filesystem layer inspection produced no entries")
    except (OSError, tarfile.TarError, json.JSONDecodeError, KeyError, TypeError) as exc:
        if isinstance(exc, ReleaseError):
            raise
        raise ReleaseError("Community OCI archive is unreadable or malformed") from exc
    return manifest_digest


def validate_community_package(output_dir: Path, *, candidate: bool = False,
                               require_signatures: bool = False,
                               allow_incomplete_isolation: bool = False) -> dict:
    """Enforce the Community-only release bundle path allowlist and exact manifests."""
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise ReleaseError("Community package directory is missing or unsafe")
    manifest = _read_json(output_dir / "release-manifest.json")
    release_tag = manifest.get("releaseTag")
    if not isinstance(release_tag, str):
        raise ReleaseError("Community release manifest has no release identifier")
    root_files = _BUNDLE_ROOT_FILES | (_CANDIDATE_ROOT_FILES if candidate else set())
    root_dirs = _BUNDLE_ROOT_DIRS | (_CANDIDATE_ROOT_DIRS if candidate else set())
    actual: set[str] = set()
    for path in sorted(output_dir.rglob("*")):
        relative = path.relative_to(output_dir).as_posix()
        parts = _normalized_archive_path(relative)
        _reject_private_path(parts)
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ReleaseError("Community package contains a symlink or special file")
        if path.is_dir():
            if parts[0] not in root_dirs or not _allowed_bundle_directory(parts, candidate=candidate):
                raise ReleaseError(f"Community package directory is outside the strict allowlist: {relative}")
            continue
        if not _allowed_bundle_file(parts, release_tag, candidate=candidate):
            raise ReleaseError(f"Community package file is outside the strict allowlist: {relative}")
        if parts[0] == "candidate-images" and not candidate:
            raise ReleaseError("public release package must not contain private candidate archives")
        if parts[0] == "signing" and relative != "signing/community-local-candidate.pub":
            raise ReleaseError("Community package contains an unexpected signing file")
        if parts[0] == "candidate-images":
            valid = len(parts) == 2 and parts[1] in {f"{name}.oci.tar" for name in COMPONENTS}
            valid = valid or (len(parts) == 4 and parts[1] == "evidence" and parts[2] in COMPONENTS
                              and parts[3] in ({"candidate.json", "trivy.json", "source-statement.json",
                                               "digest.txt", "cosign-bundle.json", "provenance.bundle.jsonl",
                                               "sbom-attestation.bundle.jsonl", "source-attestation.bundle.jsonl",
                                               "provenance.intoto.json"} | {f"{name}.cdx.json" for name in COMPONENTS}))
            if not valid:
                raise ReleaseError("candidate archive bundle contains an unapproved path")
        actual.add(relative)
    required = {"release-manifest.json", "SHA256SUMS"}
    if not required.issubset(actual):
        raise ReleaseError("Community package is missing its release manifest or checksum inventory")
    if require_signatures and not {"release-manifest.sigstore.json", "SHA256SUMS.sigstore.json"}.issubset(actual):
        raise ReleaseError("Community package is missing a signed release manifest or checksum inventory")

    declared = manifest.get("files")
    if not isinstance(declared, dict):
        raise ReleaseError("Community release manifest has no file digest inventory")
    signature_paths = {"release-manifest.sigstore.json", "SHA256SUMS.sigstore.json"}
    expected_manifest_paths = actual - required - signature_paths
    if set(declared) != expected_manifest_paths:
        raise ReleaseError("release manifest does not cover the exact allowlisted package file set")
    for relative, digest in declared.items():
        if (not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                or _hash(output_dir / relative) != digest):
            raise ReleaseError("release manifest file digest does not match packaged content")

    supporting_evidence = manifest.get("supportingImageEvidence")
    support_sboms = sorted(path for path in actual if path.startswith("sboms/supporting/"))
    if supporting_evidence is None:
        if not candidate:
            raise ReleaseError("Community release is missing supporting-image SBOM and scan evidence")
        if support_sboms or "supporting-image-evidence.json" in actual:
            raise ReleaseError("supporting-image SBOMs are not bound by the release manifest")
    else:
        evidence_path = supporting_evidence.get("path") if isinstance(supporting_evidence, dict) else None
        evidence_rows = supporting_evidence.get("images") if isinstance(supporting_evidence, dict) else None
        if (evidence_path != "supporting-image-evidence.json"
                or evidence_path not in actual
                or not isinstance(evidence_rows, list)
                or len(evidence_rows) != len(SUPPORT_COMPONENTS) * len(SUPPORT_PLATFORMS)
                or supporting_evidence.get("sha256") != declared.get(evidence_path)):
            raise ReleaseError("supporting-image evidence manifest is incomplete or unbound")
        expected_support_paths = {
            f"sboms/supporting/{component}-{platform.removeprefix('linux/')}.cdx.json"
            for component in SUPPORT_COMPONENTS for platform in SUPPORT_PLATFORMS
        }
        if set(support_sboms) != expected_support_paths:
            raise ReleaseError("Community bundle does not contain the complete supporting-image SBOM set")
        evidence_doc = _read_json(output_dir / evidence_path)
        if evidence_doc.get("schemaVersion") != 1 or evidence_doc.get("releaseTag") != release_tag:
            raise ReleaseError("supporting-image evidence document has the wrong schema or release tag")
        if evidence_doc.get("productSourceRevision") != manifest.get("sourceRevision"):
            raise ReleaseError(
                "supporting-image evidence source revision differs from the release manifest "
                f"(evidence={evidence_doc.get('productSourceRevision')!r}, "
                f"manifest={manifest.get('sourceRevision')!r})"
            )
        if evidence_doc.get("images") != evidence_rows:
            raise ReleaseError("supporting-image evidence rows do not match the signed release manifest")
        if evidence_doc.get("policyResult") != supporting_evidence.get("policyResult"):
            raise ReleaseError("supporting-image policy result differs from the signed release manifest")
        if not candidate and supporting_evidence.get("policyResult") != "PASS":
            raise ReleaseError("Community release contains supporting-image scan findings above policy")
        for row in evidence_rows:
            if not isinstance(row, dict):
                raise ReleaseError("supporting-image evidence row is malformed")
            component, platform_name = row.get("component"), row.get("platform")
            expected_path = (f"sboms/supporting/{component}-{platform_name.removeprefix('linux/')}.cdx.json"
                             if component in SUPPORT_COMPONENTS and platform_name in SUPPORT_PLATFORMS else None)
            if (expected_path is None or row.get("sbomFile") != expected_path
                    or declared.get(expected_path) != row.get("sbomSha256")):
                raise ReleaseError("supporting-image SBOM digest is not bound to the signed manifest")
        observed_pairs = {(row.get("component"), row.get("platform")) for row in evidence_rows}
        expected_pairs = {(component, platform_name)
                          for component in SUPPORT_COMPONENTS for platform_name in SUPPORT_PLATFORMS}
        if observed_pairs != expected_pairs or len(observed_pairs) != len(evidence_rows):
            raise ReleaseError("supporting-image evidence has missing or duplicate component/platform rows")

    checksum_paths: set[str] = set()
    for line in (output_dir / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9._/-]+)", line)
        if not match:
            raise ReleaseError("Community checksum inventory has a malformed row")
        digest, relative = match.groups()
        if relative in checksum_paths or relative not in actual or relative == "SHA256SUMS":
            raise ReleaseError("Community checksum inventory includes an invalid or duplicate path")
        if _hash(output_dir / relative) != digest:
            raise ReleaseError("Community checksum inventory does not match packaged content")
        checksum_paths.add(relative)
    if checksum_paths != actual - {"SHA256SUMS", "SHA256SUMS.sigstore.json",
                                  "release-manifest.sigstore.json"}:
        raise ReleaseError("Community checksum inventory does not cover the exact package contents")

    isolation_path = output_dir / "community-artifact-isolation.json"
    if not (allow_incomplete_isolation and not isolation_path.exists()):
        isolation = _read_json(isolation_path)
        payload_paths = [relative for relative in sorted(actual) if relative not in {
            "release-manifest.json", "release-manifest.sigstore.json", "SHA256SUMS", "SHA256SUMS.sigstore.json"
        }]
        observed_paths_hash = hashlib.sha256("\n".join(payload_paths).encode()).hexdigest()
        isolation_binding = manifest.get("communityArtifactIsolation")
        if (isolation.get("inspectionResult") != "PASS"
                or isolation.get("privateEnterprisePathsFound") != 0
                or isolation.get("privateStatePathsFound") != 0
                or isolation.get("releaseTag") != release_tag
                or isolation.get("sourceRevision") != manifest.get("sourceRevision")
                or isolation.get("pathsSha256") != observed_paths_hash
                or isolation.get("fileCount") != len(payload_paths)
                or not isinstance(isolation_binding, dict)
                or isolation_binding.get("path") != isolation_path.name
                or isolation_binding.get("sha256") != _hash(isolation_path)
                or isolation_binding.get("inspectedPathSetSha256") != observed_paths_hash):
            raise ReleaseError("Community artifact isolation evidence does not bind the final package contents")

    chart_paths = sorted((output_dir / "charts").glob("*.tgz")) if (output_dir / "charts").is_dir() else []
    if len(chart_paths) != len(COMPONENTS):
        raise ReleaseError("Community package must contain exactly five Helm charts")
    expected_chart_names = {f"kordex-{name}-{str(manifest.get('releaseTag', '')).removeprefix('v')}.tgz"
                            for name in COMPONENTS}
    if {path.name for path in chart_paths} != expected_chart_names:
        raise ReleaseError("Community Helm chart set does not match the release components")
    charts = [_validate_helm_chart_allowlist(
        output_dir / "charts" / f"kordex-{component}-{str(manifest.get('releaseTag', '')).removeprefix('v')}.tgz",
        component, manifest.get("releaseTag", ""),
    ) for component in COMPONENTS]
    installers = [_validate_installer_archive(output_dir / "installers" / f"kustomize-community-{release_tag}.tar.gz",
                                               "kustomize"),
                  _validate_installer_archive(output_dir / "installers" / f"kustomize-hub-{release_tag}.tar.gz",
                                               "hub")]
    if candidate:
        validate_release(str(manifest.get("releaseTag", "")), str(manifest.get("sourceRevision", "")))
        manifest_components = {row.get("component"): row for row in manifest.get("components", [])
                               if isinstance(row, dict)}
        if set(manifest_components) != set(COMPONENTS):
            raise ReleaseError("candidate manifest component list is incomplete")
        for component in COMPONENTS:
            row = manifest_components[component]
            archive_path = output_dir / "candidate-images" / f"{component}.oci.tar"
            candidate_evidence = output_dir / "candidate-images" / "evidence" / component / "candidate.json"
            archive_digest = validate_community_oci_archive(
                archive_path, component, manifest["releaseTag"], manifest["sourceRevision"]
            )
            if (_hash(archive_path) != row.get("candidateArchiveSha256")
                    or row.get("candidateArchive") != f"candidate-images/{component}.oci.tar"
                    or row.get("digest") != archive_digest):
                raise ReleaseError("candidate archive digest differs from the signed manifest metadata")
            verify_candidate(candidate_evidence, component, manifest["releaseTag"],
                             manifest["sourceRevision"], IMAGE_PREFIX + component,
                             archive_override=archive_path)
    return {
        "schemaVersion": 1,
        "releaseTag": manifest.get("releaseTag"),
        "sourceRevision": manifest.get("sourceRevision"),
        "fileCount": len(actual),
        "pathsSha256": hashlib.sha256("\n".join(sorted(actual)).encode()).hexdigest(),
        "charts": charts,
        "installers": installers,
        "privateEnterprisePathsFound": 0,
        "privateStatePathsFound": 0,
        "signaturesRequired": require_signatures,
    }


def distribution_compliance_image_bindings(application_images: list[dict],
                                           redistributed_support: list[dict]) -> list[dict]:
    """Bind compliance evidence only to images actually included in this bundle."""
    bindings = [
        {"scope": "application-image", "component": row["component"],
         "reference": row["reference"], "platform": row["platform"],
         "digest": row["digest"], "sbomSha256": row["sbomSha256"]}
        for row in application_images
    ]
    for row in redistributed_support:
        required = ("component", "reference", "platform", "digest", "sbomSha256")
        if any(not isinstance(row.get(field), str) or not row[field] for field in required):
            raise ReleaseError("redistributed supporting image has incomplete compliance identity")
        bindings.append({"scope": "supporting-image", **{field: row[field] for field in required}})
    return bindings


def build_release_package(source_root: Path, docs_root: Path, evidence_dir: Path, output_dir: Path,
                          tag: str, source_commit: str, *, candidate: bool = False,
                          support_image_evidence_dir: Path | None = None,
                          compliance_root: Path | None = None,
                          distribution_profile: str | None = None,
                          image_lock_path: Path | None = None) -> dict:
    try:
        product_status_blob, _ = product_status_blob_at_revision(source_root, source_commit)
    except ProductStatusError as exc:
        raise ReleaseError(f"candidate product-status snapshot is not bound to its source: {exc}") from exc
    selected_image_lock = image_lock_path or (source_root / "scripts" / "quickstart-images.lock.json")
    if selected_image_lock.is_symlink() or not selected_image_lock.is_file():
        raise ReleaseError("Quickstart supporting-image lock is missing or unsafe")
    evidence = (collect_candidate_evidence(evidence_dir, tag, source_commit) if candidate
                else collect_evidence(evidence_dir, tag, source_commit))
    support_image_evidence = (collect_support_image_evidence(
        support_image_evidence_dir, selected_image_lock, tag, source_commit
    ) if support_image_evidence_dir is not None else None)
    if not candidate and support_image_evidence is None:
        raise ReleaseError("release package requires SBOM and scan evidence for all Quickstart supporting images")
    if (not candidate and support_image_evidence is not None
            and support_image_evidence["policyResult"] != "PASS"):
        raise ReleaseError("release package is blocked by Quickstart supporting-image scan findings")
    compliance_source = None
    if not candidate:
        if compliance_root is None or distribution_profile not in {"A", "B", "C"}:
            raise ReleaseError("public release packaging requires approved compliance evidence and an explicit profile")
        try:
            compliance_source = validate_distribution_source_evidence(
                compliance_root, release_tag=tag, source_revision=source_commit,
                profile=distribution_profile, image_lock_path=selected_image_lock,
            )
        except ComplianceError as exc:
            raise ReleaseError(f"distribution compliance preflight failed: {exc}") from exc
    if output_dir.exists():
        raise ReleaseError("output directory already exists; refusing to overwrite release artifacts")
    output_dir.mkdir(parents=True)
    charts_dir = output_dir / "charts"
    charts_dir.mkdir()
    sboms_dir = output_dir / "sboms"
    sboms_dir.mkdir()
    if compliance_source is not None:
        for relative in compliance_source["distributionFiles"]:
            source = compliance_root / relative
            target = output_dir / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
    if support_image_evidence is not None:
        supporting_sboms_dir = sboms_dir / "supporting"
        supporting_sboms_dir.mkdir()
        for component in SUPPORT_COMPONENTS:
            for platform_name in SUPPORT_PLATFORMS:
                arch = platform_name.removeprefix("linux/")
                filename = f"{component}-{arch}.cdx.json"
                shutil.copyfile(
                    support_image_evidence_dir / "locked-support-sboms" / filename,
                    supporting_sboms_dir / filename,
                )
        (output_dir / "supporting-image-evidence.json").write_text(
            json.dumps(support_image_evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    helm_source = output_dir / ".helm-source"
    helm_source.mkdir()

    images = []
    candidate_images_dir = output_dir / "candidate-images" if candidate else None
    if candidate_images_dir is not None:
        candidate_images_dir.mkdir()
    for name in COMPONENTS:
        row = evidence[name]
        chart_name = f"kordex-{name}"
        source_chart = source_root / "deployments" / "helm" / chart_name
        target_chart = helm_source / chart_name
        if not source_chart.is_dir() or source_chart.is_symlink():
            raise ReleaseError(f"Community Helm chart is missing: {chart_name}")
        _validate_helm_chart_source_allowlist(source_chart, name)
        shutil.copytree(source_chart, target_chart, symlinks=False)
        chart = _read_yaml(target_chart / "Chart.yaml")
        chart["version"] = tag.removeprefix("v")
        chart["appVersion"] = tag.removeprefix("v")
        _dump_yaml(target_chart / "Chart.yaml", chart)
        helper_path = target_chart / "templates" / "_helpers.tpl"
        if helper_path.is_symlink() or not helper_path.is_file():
            raise ReleaseError(f"Community chart is missing its image helper: {chart_name}")
        helper_text = helper_path.read_text(encoding="utf-8")
        image_helper = f'{{{{- define "kordex-{name}.image" -}}}}'
        if helper_text.count(image_helper) != 1:
            raise ReleaseError(f"Community chart image helper is not uniquely identifiable: {chart_name}")
        mandatory_digest_guard = (
            image_helper + '\n'
            + '{{- if ne .Values.image.requireDigest true -}}{{ fail "image.requireDigest must remain true in a Community release" }}{{- end -}}\n'
        )
        helper_path.write_text(helper_text.replace(image_helper, mandatory_digest_guard, 1), encoding="utf-8")
        values_path = target_chart / "values.yaml"
        values = _read_yaml(values_path)
        image_values = values.setdefault("image", {})
        image_values.update({"repository": row["image"], "digest": row["digest"]})
        image_values["requireDigest"] = True
        _dump_yaml(values_path, values)
        package = subprocess.run(["helm", "package", str(target_chart), "--destination", str(charts_dir)],
                                 check=False, capture_output=True, text=True)
        if package.returncode:
            raise ReleaseError(f"Helm packaging failed for {chart_name}: {package.stderr.strip()}")
        sbom_target = sboms_dir / f"{name}.cdx.json"
        shutil.copyfile(row["_sbomPath"], sbom_target)
        image_record = {
            "component": name,
            "image": row["image"],
            "digest": row["digest"],
            "reference": row["imageReference"],
            "platform": ARCHITECTURE,
            "signatureVerified": True,
            "provenanceVerified": True,
            "sbomAttestationVerified": True,
            "sbom": f"sboms/{sbom_target.name}",
            "sbomSha256": row["sbomSha256"],
            "helmChart": f"charts/{chart_name}-{tag.removeprefix('v')}.tgz",
        }
        if candidate:
            archive_name = f"{name}.oci.tar"
            archive_target = candidate_images_dir / archive_name
            shutil.copyfile(row["_archivePath"], archive_target)
            image_record["candidateArchive"] = f"candidate-images/{archive_name}"
            image_record["candidateArchiveSha256"] = _hash(archive_target)
            proof_dir = candidate_images_dir / "evidence" / name
            proof_dir.mkdir(parents=True)
            for proof_name in ("candidate.json", f"{name}.cdx.json", "trivy.json", "source-statement.json",
                               "digest.txt", "cosign-bundle.json", "provenance.bundle.jsonl",
                               "sbom-attestation.bundle.jsonl", "source-attestation.bundle.jsonl",
                               "provenance.intoto.json"):
                proof_source = row["_evidenceDir"] / proof_name
                if proof_source.is_file() and not proof_source.is_symlink():
                    shutil.copyfile(proof_source, proof_dir / proof_name)
            image_record["candidateEvidence"] = f"candidate-images/evidence/{name}/candidate.json"
            for field in ("builderIdentity", "builderMethod", "signingKeyPublicSha256"):
                if field in row:
                    image_record[field] = row[field]
        images.append(image_record)

    _build_kustomize(source_root, output_dir, evidence, tag)
    docs_dir = output_dir / "docs"
    docs_dir.mkdir()
    for name in ("community-quickstart.md", "community-preview-readiness.md",
                 "community-troubleshooting.md", "community-upgrades.md",
                 "community-backup-restore.md", "community-known-limitations.md",
                 "community-capability-matrix.md", "community-private-registry.md",
                 "community-release-supply-chain.md", "community-uninstall.md",
                 "air-gapped-deployment.md", "secure-diagnostics.md",
                 "installer-preflight.md", "remote-multisite-onboarding.md",
                 "portable-private-relay.md", "kordex-doctor.md",
                 "agent-registration-recovery.md", "deployment-profiles.md",
                 "community-compliance-evidence.md", "outbound-proxy.md"):
        source_doc = docs_root / "docs" / name
        if source_doc.is_symlink() or not source_doc.is_file():
            raise ReleaseError(f"customer-facing Community document is missing: {name}")
        shutil.copyfile(source_doc, docs_dir / name)
    # Package the status bytes from the exact candidate Git tree. Documentation
    # may come from the workflow checkout, but its newer snapshot cannot describe
    # images and source pinned to an older candidate revision.
    (docs_dir / "product-status.json").write_bytes(product_status_blob)
    profile_doc = docs_dir / "deployment-profiles.md"
    profile_text = profile_doc.read_text(encoding="utf-8")
    profile_doc.write_text(profile_text.replace(
        "[Helm](../deployments/helm/README.md)", "[Helm](../INSTALLATION.md)"
    ), encoding="utf-8")
    start_here_source = docs_root / "docs" / "START-HERE.md"
    if start_here_source.is_symlink() or not start_here_source.is_file():
        raise ReleaseError("customer-facing START-HERE quickstart is missing")
    start_here_text = start_here_source.read_text(encoding="utf-8")
    if not start_here_text.startswith("# Start Here"):
        raise ReleaseError("customer-facing START-HERE quickstart has an unexpected title")
    # The source document lives under docs/, but the packaged entrypoint lives
    # at the bundle root. Rewrite only known sibling-guide links for that copy.
    start_here_links = (
        "community-release-supply-chain.md", "community-uninstall.md",
        "community-troubleshooting.md", "kordex-doctor.md", "community-upgrades.md",
        "community-backup-restore.md", "community-known-limitations.md",
        "community-capability-matrix.md", "community-preview-readiness.md",
        "community-private-registry.md",
        "air-gapped-deployment.md", "agent-registration-recovery.md",
        "deployment-profiles.md", "installer-preflight.md",
    )
    packaged_start_here_text = start_here_text
    for name in start_here_links:
        packaged_start_here_text = packaged_start_here_text.replace(f"]({name})", f"](docs/{name})")
    start_here_target = output_dir / "START-HERE.md"
    start_here_target.write_text(packaged_start_here_text, encoding="utf-8")
    shutil.copyfile(start_here_source, docs_dir / "START-HERE.md")
    capability_source = docs_root / "docs" / "community-capability-matrix.md"
    if capability_source.is_symlink() or not capability_source.is_file():
        raise ReleaseError("customer-facing Community capability matrix is missing")
    capability_text = capability_source.read_text(encoding="utf-8")
    if not capability_text.startswith("# Community Preview capability matrix\n"):
        raise ReleaseError("Community capability matrix has an unexpected title")
    capability_text = capability_text.replace(
        "# Community Preview capability matrix\n",
        f"# Community Preview capability matrix\n\nCandidate: `{tag}`\n\n"
        f"Source revision: `{source_commit}`\n\n",
        1,
    )
    capability_text = capability_text.replace(
        "(public/product-status.json)", "(product-status.json)", 1
    )
    (docs_dir / "community-capability-matrix.md").write_text(capability_text, encoding="utf-8")
    hub_guide = docs_root / "docs" / "kustomize-hub.md"
    if hub_guide.is_symlink() or not hub_guide.is_file():
        raise ReleaseError("self-hosted hub installation guide is missing")
    shutil.copyfile(hub_guide, docs_dir / "kustomize-hub.md")
    grants_source = source_root / "deployments" / "local" / "postgres-runtime-grants.sql"
    if grants_source.is_symlink() or not grants_source.is_file():
        raise ReleaseError("verified PostgreSQL runtime grant script is missing")
    tools_dir = output_dir / "tools"
    tools_dir.mkdir(exist_ok=True)
    for source_name, package_name in (("backup-postgres.sh", "backup-postgres.sh"),
                                      ("restore-drill.sh", "restore-drill.sh")):
        source_script = source_root / "scripts" / source_name
        if source_script.is_symlink() or not source_script.is_file():
            raise ReleaseError(f"Community database recovery tool is missing or unsafe: {source_name}")
        target_script = tools_dir / package_name
        shutil.copyfile(source_script, target_script)
        target_script.chmod(0o755)
    migrations_source = source_root / "control-plane" / "migrations"
    if migrations_source.is_symlink() or not migrations_source.is_dir():
        raise ReleaseError("Community database migration source is missing or unsafe")
    migrations_target = output_dir / "control-plane" / "migrations"
    migrations_target.mkdir(parents=True)
    migration_files = sorted(migrations_source.glob("*.sql"))
    if not migration_files:
        raise ReleaseError("Community database migration source is empty")
    for migration in migration_files:
        if migration.is_symlink() or not migration.is_file():
            raise ReleaseError(f"Community database migration is missing or unsafe: {migration.name}")
        shutil.copyfile(migration, migrations_target / migration.name)
    shutil.copyfile(grants_source, tools_dir / "postgres-runtime-grants.sql")
    release_notes = docs_root / "docs" / "releases" / f"{tag}.md"
    packaged_release_notes = _package_current_release_notes(release_notes, tag)
    (output_dir / "RELEASE_NOTES.md").write_text(packaged_release_notes, encoding="utf-8")
    tools_dir = output_dir / "tools"
    tools_dir.mkdir(exist_ok=True)
    seed_source = source_root / "scripts" / "seed_agent_identity_secret.py"
    if seed_source.is_symlink() or not seed_source.is_file():
        raise ReleaseError("Community agent identity seed helper is missing from the pinned product source")
    seed_target = tools_dir / "seed_agent_identity_secret.py"
    shutil.copyfile(seed_source, seed_target)
    seed_target.chmod(0o755)
    _copy_customer_diagnostic_tools(source_root, tools_dir)
    quickstart_sources = (
        ("scripts/kordex", "kordex"),
        ("scripts/kordex-quickstart", "kordex-quickstart"),
        ("scripts/kordex_quickstart.py", "kordex_quickstart.py"),
    )
    for source_rel, package_name in quickstart_sources:
        source = source_root / source_rel
        if source.is_symlink() or not source.is_file():
            raise ReleaseError(f"source-free Quickstart file is missing or unsafe: {source_rel}")
        target = tools_dir / package_name
        shutil.copyfile(source, target)
        target.chmod(0o755)
    quickstart_image_lock = selected_image_lock
    quickstart_image_lock_target = tools_dir / "quickstart-images.lock.json"
    shutil.copyfile(quickstart_image_lock, quickstart_image_lock_target)
    try:
        quickstart_image_inventory = json.loads(quickstart_image_lock_target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReleaseError("Quickstart supporting-image lock is invalid") from exc
    if (not isinstance(quickstart_image_inventory, dict)
            or quickstart_image_inventory.get("schemaVersion") != 1
            or not isinstance(quickstart_image_inventory.get("images"), dict)
            or set(quickstart_image_inventory["images"]) != {"postgres", "keycloak", "edge"}):
        raise ReleaseError("Quickstart supporting-image lock has an invalid component inventory")
    for component, item in quickstart_image_inventory["images"].items():
        reference = str(item.get("reference", "")) if isinstance(item, dict) else ""
        if not re.fullmatch(r"[a-z0-9./:-]+@sha256:[0-9a-f]{64}", reference):
            raise ReleaseError(f"Quickstart supporting image is not digest-pinned: {component}")
    keygen_source = source_root / "api"
    if keygen_source.is_symlink() or not (keygen_source / "go.mod").is_file():
        raise ReleaseError("Community key-generation source is missing from the pinned product source")
    # The compiler runs with the API module as cwd, so its output path must
    # not be relative to the packaging process's cwd.
    keygen_target = (tools_dir / "kordex-keygen").resolve()
    build_env = os.environ.copy()
    build_env.update({"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64", "GOWORK": "off"})
    build = subprocess.run(["go", "build", "-trimpath", "-o", str(keygen_target), "./cmd/kordex-keygen"],
                           cwd=keygen_source, env=build_env, check=False, capture_output=True, text=True)
    if build.returncode or not keygen_target.is_file():
        diagnostics = "\n".join(part.strip() for part in (build.stderr, build.stdout) if part.strip())
        raise ReleaseError(f"could not build the source-pinned Community key generator: {diagnostics[-4000:]}")
    keygen_target.chmod(0o755)
    _write_installation(output_dir / "INSTALLATION.md", tag, source_commit, images, candidate=candidate)
    shutil.rmtree(helm_source)

    files = {}
    for path in sorted(p for p in output_dir.rglob("*") if p.is_file() and p.name != "release-manifest.json"):
        files[path.relative_to(output_dir).as_posix()] = _hash(path)
    manifest = {
        "schemaVersion": 1,
        "release": "Kordex Community",
        "artifactStage": "private-candidate" if candidate else "registry-verified",
        "releaseTag": tag,
        "sourceRevision": source_commit,
        "architecture": ARCHITECTURE,
        "components": images,
        **({"supportingImageEvidence": {
            "path": "supporting-image-evidence.json",
            "sha256": files["supporting-image-evidence.json"],
            "policyResult": support_image_evidence["policyResult"],
            "images": support_image_evidence["images"],
        }} if support_image_evidence is not None else {}),
        "redistributedSupportingImages": (
            compliance_source["redistributedSupportingImages"] if compliance_source is not None else []
        ),
        "installers": {
            "helmCharts": [entry["helmChart"] for entry in images],
            "kustomize": f"installers/kustomize-community-{tag}.tar.gz",
            "hubKustomize": f"installers/kustomize-hub-{tag}.tar.gz",
            "startHere": "START-HERE.md",
            "quickstartCommand": "tools/kordex",
            "quickstartSupportingImages": "tools/quickstart-images.lock.json",
            **({"quickstartSupportingImageEvidence": "supporting-image-evidence.json"}
               if support_image_evidence is not None else {}),
            "keyGenerator": "tools/kordex-keygen",
            "instructions": "INSTALLATION.md",
            "quickstart": "docs/community-quickstart.md",
            "uninstall": "docs/community-uninstall.md",
            "capabilityMatrix": "docs/community-capability-matrix.md",
            "previewReadiness": "docs/community-preview-readiness.md",
            "troubleshooting": "docs/community-troubleshooting.md",
            "upgradeStatus": "docs/community-upgrades.md",
            "backupRestore": "docs/community-backup-restore.md",
            "knownLimitations": "docs/community-known-limitations.md",
            "privateRegistryGuide": "docs/community-private-registry.md",
            "supplyChainGuide": "docs/community-release-supply-chain.md",
            "airGappedGuide": "docs/air-gapped-deployment.md",
            "deploymentProfiles": "docs/deployment-profiles.md",
            "secureDiagnosticsGuide": "docs/secure-diagnostics.md",
            "installerPreflightGuide": "docs/installer-preflight.md",
            "remoteOnboardingGuide": "docs/remote-multisite-onboarding.md",
            "portablePrivateRelayGuide": "docs/portable-private-relay.md",
            "doctorGuide": "docs/kordex-doctor.md",
        },
        "tools": {
            "backupPostgres": {
                "path": "tools/backup-postgres.sh",
                "sourceRevision": source_commit,
                "sha256": files["tools/backup-postgres.sh"],
            },
            "restoreDrill": {
                "path": "tools/restore-drill.sh",
                "sourceRevision": source_commit,
                "sha256": files["tools/restore-drill.sh"],
                "migrationDirectory": "control-plane/migrations",
                "migrationCount": len(migration_files),
            },
            "quickstart": {
                "path": "tools/kordex",
                "support": ["tools/kordex-quickstart", "tools/kordex_quickstart.py"],
                "sourceRevision": source_commit,
                "sha256": files["tools/kordex"],
                "defaultProfile": "quickstart",
                "maintenanceEnabledByDefault": False,
                "imageSelection": "digest-pinned-release-Helm-charts",
                "documentation": "START-HERE.md",
                "supportingImages": quickstart_image_inventory["images"],
                "supportingImagesSha256": files["tools/quickstart-images.lock.json"],
            },
            "seed_agent_identity_secret": {
                "path": "tools/seed_agent_identity_secret.py",
                "sourceRevision": source_commit,
                "sha256": files["tools/seed_agent_identity_secret.py"],
            },
            "kordex-keygen": {
                "path": "tools/kordex-keygen",
                "platform": "linux/amd64",
                "sourceRevision": source_commit,
                "sha256": files["tools/kordex-keygen"],
            },
            "safeDiagnostics": {
                "path": "tools/kordex-safe-diag",
                "sourceRevision": source_commit,
                "sha256": files["tools/kordex-safe-diag"],
                "support": ["tools/kordex_safe_diag.py", "tools/lib/safe-diag.sh"],
                "documentation": "docs/secure-diagnostics.md",
            },
            "installerPreflight": {
                "path": "tools/kordex-install-preflight",
                "sourceRevision": source_commit,
                "sha256": files["tools/kordex-install-preflight"],
                "support": ["tools/kordex_install_preflight.py", "tools/kordex_safe_diag.py"],
                "documentation": "docs/installer-preflight.md",
            },
            "remoteOnboard": {
                "path": "tools/kordex-remote-onboard",
                "sourceRevision": source_commit,
                "sha256": files["tools/kordex-remote-onboard"],
                "support": ["tools/kordex_remote_onboard.py"],
                "documentation": "docs/remote-multisite-onboarding.md",
            },
            "relayProfile": {
                "path": "tools/kordex-relay-profile",
                "sourceRevision": source_commit,
                "sha256": files["tools/kordex-relay-profile"],
                "support": ["tools/kordex_relay_profile.py"],
                "documentation": "docs/portable-private-relay.md",
            },
            "doctor": {
                "path": "tools/kordex-doctor",
                "sourceRevision": source_commit,
                "sha256": files["tools/kordex-doctor"],
                "support": ["tools/kordex_doctor.py", "tools/kordex_safe_diag.py", "tools/kordex_install_preflight.py", "tools/kordex_host_executor_config.py"],
                "documentation": "docs/kordex-doctor.md",
            },
            "restrictedHostExecutorInstaller": {
                "path": "tools/host-executor/install-host-executor.sh",
                "sourceRevision": source_commit,
                "sha256": files["tools/host-executor/install-host-executor.sh"],
                "support": ["tools/host-executor/sudoers/kordex-host-executor", "tools/kordex_host_executor_config.py"],
                "documentation": "docs/kordex-doctor.md",
                "executionEnabledByDefault": False,
            },
        },
        "files": files,
    }
    if compliance_source is not None:
        manifest["distributionCompliance"] = {
            "profile": distribution_profile,
            "distributionModel": compliance_source["distributionModel"],
            "path": "compliance/COMPLIANCE-EVIDENCE.json",
            "sha256": compliance_source["evidenceSha256"],
            "imageBindings": distribution_compliance_image_bindings(
                images,
                compliance_source["redistributedSupportingImages"]
                if distribution_profile == "B" else [],
            ),
        }
        try:
            validate_distribution_evidence(
                output_dir, manifest, release_tag=tag, source_revision=source_commit,
                profile=distribution_profile,
                image_lock_path=output_dir / "tools" / "quickstart-images.lock.json",
            )
        except ComplianceError as exc:
            raise ReleaseError(f"packaged distribution compliance validation failed: {exc}") from exc
    (output_dir / "release-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _validate_assembled_metadata(output_dir, tag, source_commit, images)
    checksum_rows = []
    for path in sorted(p for p in output_dir.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
        checksum_rows.append(f"{_hash(path)}  {path.relative_to(output_dir).as_posix()}")
    (output_dir / "SHA256SUMS").write_text("\n".join(checksum_rows) + "\n", encoding="ascii")
    isolation = validate_community_package(output_dir, candidate=candidate, require_signatures=False,
                                           allow_incomplete_isolation=True)
    isolation.update({"sourceRevision": source_commit, "releaseTag": tag,
                      "inspectionScope": "assembled Community package paths, Helm archives, and candidate OCI layers",
                      "inspectionResult": "PASS"})
    isolation_path = output_dir / "community-artifact-isolation.json"
    isolation_path.write_text(json.dumps(isolation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    refresh_community_isolation_record(output_dir, manifest)
    _validate_assembled_metadata(output_dir, tag, source_commit, images)
    checksum_rows = [
        f"{_hash(path)}  {path.relative_to(output_dir).as_posix()}"
        for path in sorted(output_dir.rglob("*"))
        if path.is_file() and path.name not in {"SHA256SUMS", "SHA256SUMS.sigstore.json"}
    ]
    (output_dir / "SHA256SUMS").write_text("\n".join(checksum_rows) + "\n", encoding="ascii")
    validate_community_package(output_dir, candidate=candidate, require_signatures=False)
    return manifest


def _read_yaml(path: Path) -> dict:
    import yaml

    if path.is_symlink() or not path.is_file():
        raise ReleaseError(f"required YAML file is missing or unsafe: {path}")
    try:
        result = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ReleaseError(f"invalid YAML: {path.name}") from exc
    if not isinstance(result, dict):
        raise ReleaseError(f"expected YAML mapping: {path.name}")
    return result


CUSTOMER_DIAGNOSTIC_TOOLS = (
    ("scripts/kordex-safe-diag", "kordex-safe-diag", True),
    ("scripts/kordex_safe_diag.py", "kordex_safe_diag.py", True),
    ("scripts/lib/safe-diag.sh", "lib/safe-diag.sh", False),
    ("scripts/kordex-install-preflight", "kordex-install-preflight", True),
    ("scripts/kordex_install_preflight.py", "kordex_install_preflight.py", True),
    ("scripts/kordex-remote-onboard", "kordex-remote-onboard", True),
    ("scripts/kordex_remote_onboard.py", "kordex_remote_onboard.py", True),
    ("scripts/kordex-relay-profile", "kordex-relay-profile", True),
    ("scripts/kordex_relay_profile.py", "kordex_relay_profile.py", True),
    ("scripts/kordex-doctor", "kordex-doctor", True),
    ("scripts/kordex_doctor.py", "kordex_doctor.py", True),
    ("scripts/kordex_host_executor_config.py", "kordex_host_executor_config.py", False),
    ("integrations/host-executor/install-host-executor.sh", "host-executor/install-host-executor.sh", True),
    ("integrations/host-executor/sudoers/kordex-host-executor", "host-executor/sudoers/kordex-host-executor", False),
)


def _copy_customer_diagnostic_tools(source_root: Path, destination: Path) -> None:
    """Copy reviewed read-only support tools into a customer package directory."""
    destination.mkdir(parents=True, exist_ok=True)
    for source_rel, target_rel, executable in CUSTOMER_DIAGNOSTIC_TOOLS:
        source = source_root / source_rel
        if source.is_symlink() or not source.is_file():
            raise ReleaseError(f"customer diagnostic tool is missing or unsafe: {source_rel}")
        target = destination / target_rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o755 if executable else 0o644)


def _build_kustomize(source_root: Path, output_dir: Path, evidence: dict[str, dict], tag: str) -> None:
    source = source_root / "deployments" / "kustomize"
    grants_source = source_root / "deployments" / "local" / "postgres-runtime-grants.sql"
    if grants_source.is_symlink() or not grants_source.is_file():
        raise ReleaseError("verified PostgreSQL runtime grant script is missing")
    destination = output_dir / "kustomize"
    destination.mkdir()
    for relative in (
        "base", "bootstrap", "components/agent", "components/agent-maintenance",
        "components/agent-recovery-ledger", "components/agent-outbound-proxy",
        "components/operator", "components/operator-outbound-proxy", "components/private-management-ca",
        "overlays/observe", "overlays/self-managed",
    ):
        shutil.copytree(source / relative, destination / relative, symlinks=False)
    seed_source = source_root / "scripts" / "seed_agent_identity_secret.py"
    if seed_source.is_symlink() or not seed_source.is_file():
        raise ReleaseError("Community agent identity seed helper is missing from the pinned product source")
    tools_destination = destination / "tools"
    tools_destination.mkdir()
    seed_destination = tools_destination / "seed_agent_identity_secret.py"
    shutil.copyfile(seed_source, seed_destination)
    seed_destination.chmod(0o755)
    _copy_customer_diagnostic_tools(source_root, tools_destination)
    overlay_path = destination / "overlays/self-managed/kustomization.yaml"
    overlay = _read_yaml(overlay_path)
    replacements = {"kordex/agent": "agent", "kordex/operator": "operator"}
    seen = set()
    for entry in overlay.get("images", []):
        component = replacements.get(entry.get("name"))
        if not component:
            raise ReleaseError("Kustomize release overlay contains an unsupported image")
        row = evidence[component]
        entry.clear()
        entry.update({"name": f"kordex/{component}", "newName": row["image"], "digest": row["digest"]})
        seen.add(component)
    if seen != {"agent", "operator"}:
        raise ReleaseError("Kustomize release overlay must pin the agent and operator images")
    _dump_yaml(overlay_path, overlay)
    observe_path = destination / "overlays/observe/kustomization.yaml"
    observe = _read_yaml(observe_path)
    observe_images = observe.get("images", [])
    if len(observe_images) != 1 or observe_images[0].get("name") != "kordex/agent":
        raise ReleaseError("Kustomize observation overlay must pin exactly the agent image")
    observe_images[0].update({"newName": evidence["agent"]["image"], "digest": evidence["agent"]["digest"]})
    observe_images[0].pop("newTag", None)
    _dump_yaml(observe_path, observe)
    installer = destination / "README.md"
    installer.write_text(
        "# Community managed-cluster Kustomize installer\n\n"
        "Before rendering, add the hub-exported public `keys.json` to "
        "`overlays/self-managed/keys.json` and review the site-specific patches. "
        "The overlay pins the agent and operator to the release-manifest digests. "
        "The default self-managed and observe profiles omit maintenance mutation permissions. "
        "On a clean cluster, first apply `base/namespaces.yaml`, then create the protected connection "
        "Lease exactly once with `kubectl create -f bootstrap/connection-lease.yaml` before installing "
        "the overlay; "
        "skip this when it already exists and never apply, delete, or recreate it. "
        "The agent component retains signed registration-recovery request access required by the "
        "existing recovery workflow; the fail-closed operator admission and signature validation remain "
        "the authority for Lease transfer. To explicitly enable maintenance, add "
        "`../../components/agent-maintenance` to the Kustomize `components` list and set "
        "`maintenanceEnabled: \"true\"` only after installing the matching operator, admission "
        "enforcement, and trust configuration. The base agent component is read-only for maintenance "
        "resources; it retains only identity and connection Lease renewal plus signed recovery request "
        "creation. "
        "Do not override the Kustomize namespace globally: the operations-ledger Role and Lease use the "
        "fixed `kordex-operations-ledger` namespace and cross-namespace bindings must remain aligned. "
        "It intentionally contains no "
        "private signing material or enrollment credentials.\n\n"
        "For guided read-only enrollment, `overlays/observe` contains the agent-only overlay. "
        "It pins the release agent image and leaves maintenance disabled. The optional "
        "private-management-CA component is included for private HTTPS endpoints. Python 3 is "
        "required for the packaged `tools/seed_agent_identity_secret.py` helper, which initializes "
        "only the agent identity Secret's public empty-state marker before the agent starts.\n\n"
        "The extracted customer package also includes `tools/kordex-install-preflight` and "
        "`tools/kordex-safe-diag` with their supporting files. Run preflight from the parent "
        "artifact directory before applying this overlay; use only documented allowlisted "
        "safe-inspection commands for credential-sensitive diagnostics.\n\n"
        "Render with `kubectl kustomize overlays/self-managed` from this directory. "
        "Apply only after reviewing the rendered resources and provisioning the "
        "short-lived enrollment secret using the documented onboarding workflow.\n",
        encoding="utf-8",
    )
    installer_dir = output_dir / "installers"
    installer_dir.mkdir()
    archive = installer_dir / f"kustomize-community-{tag}.tar.gz"
    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as archive_file:
        archive_file.add(destination, arcname="kustomize", recursive=True)

    # Include the self-hosted management plane, not only the spoke installer.
    hub_source = source_root / "deployments" / "kustomize" / "hub"
    hub_destination = output_dir / "hub"
    hub_destination.mkdir()
    shutil.copytree(hub_source / "base", hub_destination / "base", symlinks=False)
    shutil.copytree(hub_source / "components" / "private-ca",
                    hub_destination / "components" / "private-ca", symlinks=False)
    shutil.copytree(hub_source / "components" / "outbound-proxy",
                    hub_destination / "components" / "outbound-proxy", symlinks=False)
    shutil.copytree(hub_source / "components" / "dashboard-outbound-proxy",
                    hub_destination / "components" / "dashboard-outbound-proxy", symlinks=False)
    hub_overlays = hub_destination / "overlays"
    hub_overlays.mkdir()
    customer_hub_overlays = (
        "self-hosted", "self-hosted-production", "self-hosted-migration",
        "self-hosted-bootstrap", "self-hosted-private-ca",
        "self-hosted-migration-private-ca", "self-hosted-ingress",
        "self-hosted-restricted-egress",
    )
    for overlay_name in customer_hub_overlays:
        source_overlay = hub_source / "overlays" / overlay_name
        if source_overlay.is_symlink() or not source_overlay.is_dir():
            raise ReleaseError(f"supported self-hosted overlay is missing: {overlay_name}")
        shutil.copytree(source_overlay, hub_overlays / overlay_name, symlinks=False)
    hub_tools = hub_destination / "tools"
    hub_tools.mkdir()
    shutil.copyfile(grants_source, hub_tools / "postgres-runtime-grants.sql")
    self_hosted_path = hub_destination / "overlays" / "self-hosted" / "kustomization.yaml"
    self_hosted = _read_yaml(self_hosted_path)
    expected_hub_images = {"control-plane", "dashboard"}
    seen_hub_images = set()
    for entry in self_hosted.get("images", []):
        component = entry.get("name", "").rsplit("/", 1)[-1]
        if component not in expected_hub_images:
            raise ReleaseError("self-hosted base overlay contains an unsupported image")
        row = evidence[component]
        entry["newName"] = row["image"]
        entry.pop("newTag", None)
        entry["digest"] = row["digest"]
        seen_hub_images.add(component)
    if seen_hub_images != expected_hub_images:
        raise ReleaseError("self-hosted base overlay must pin control-plane and dashboard")
    _dump_yaml(self_hosted_path, self_hosted)

    # The release base now pins the verified images, so remove the source
    # overlay's placeholder remapping instead of shipping example digests.
    production_path = hub_destination / "overlays" / "self-hosted-production" / "kustomization.yaml"
    production = _read_yaml(production_path)
    production.pop("images", None)
    _dump_yaml(production_path, production)

    migration_path = hub_destination / "overlays" / "self-hosted-migration" / "kustomization.yaml"
    migration = _read_yaml(migration_path)
    migration_images = migration.get("images", [])
    if len(migration_images) != 1 or "control-plane" not in migration_images[0].get("name", ""):
        raise ReleaseError("self-hosted migration overlay must contain exactly one control-plane image")
    control_plane = evidence["control-plane"]
    migration_images[0].update({"newName": control_plane["image"], "digest": control_plane["digest"]})
    migration_images[0].pop("newTag", None)
    _dump_yaml(migration_path, migration)

    bootstrap_path = hub_destination / "overlays" / "self-hosted-bootstrap" / "kustomization.yaml"
    bootstrap = _read_yaml(bootstrap_path)
    bootstrap_images = bootstrap.get("images", [])
    if len(bootstrap_images) != 1 or "control-plane" not in bootstrap_images[0].get("name", ""):
        raise ReleaseError("self-hosted bootstrap overlay must contain exactly one control-plane image")
    bootstrap_images[0].update({"newName": control_plane["image"], "digest": control_plane["digest"]})
    bootstrap_images[0].pop("newTag", None)
    _dump_yaml(bootstrap_path, bootstrap)

    for overlay in (
        "self-hosted",
        "self-hosted-production",
        "self-hosted-migration",
        "self-hosted-bootstrap",
        "self-hosted-private-ca",
        "self-hosted-migration-private-ca",
        "self-hosted-ingress",
        "self-hosted-restricted-egress",
    ):
        rendered = subprocess.run(["kubectl", "kustomize", str(hub_destination / "overlays" / overlay)],
                                  check=False, capture_output=True, text=True)
        if rendered.returncode:
            raise ReleaseError(f"hub Kustomize overlay failed to render: {overlay}: {rendered.stderr.strip()}")
        components = (("control-plane", "dashboard")
                      if overlay in ("self-hosted", "self-hosted-production",
                                     "self-hosted-private-ca", "self-hosted-ingress",
                                     "self-hosted-restricted-egress")
                      else ("control-plane",))
        for component in components:
            row = evidence[component]
            if f"{row['image']}@{row['digest']}" not in rendered.stdout:
                raise ReleaseError(f"hub {overlay} does not reference the verified {component} digest")

    hub_archive = installer_dir / f"kustomize-hub-{tag}.tar.gz"
    with tarfile.open(hub_archive, "w:gz", format=tarfile.PAX_FORMAT) as archive_file:
        archive_file.add(hub_destination, arcname="hub", recursive=True)


def _write_installation(path: Path, tag: str, source_commit: str, images: list[dict], *, candidate: bool) -> None:
    lines = [
        f"# Kordex Community {tag}", "", f"Source revision: `{source_commit}`", "",
        "This archive contains five Linux/amd64 images, digest-pinned Helm charts, "
        "a management-hub Kustomize installer, and a managed-cluster agent/operator "
        "installer. PostgreSQL, the OIDC provider, HTTPS gateway, certificates, and "
        "secret management are site-provided prerequisites. Python 3 is required for the "
        "guided read-only Kustomize enrollment helper included with the spoke installer. "
        "The extracted package also contains diagnostic and installation preflight tools under tools/.", "",
        "## Recommended disposable Quickstart", "",
        "After verifying the release checksums and signature, follow `START-HERE.md`. "
        "The source-free `tools/kordex` command installs the bundled Quickstart profile "
        "using the digest-pinned charts in this package, connects clusters in observer "
        "mode, reports status, and performs a safe uninstall. This profile includes "
        "PostgreSQL and Keycloak; it does not enable maintenance by default.", "",
        "## Production or externally managed services", "",
        "The remaining instructions cover the manually managed self-hosted profile. "
        "Use customer-provided PostgreSQL, OIDC, HTTPS, certificates, and secret "
        "management there; do not use the disposable Quickstart profile for production.", "",
        "## Generate signing keys", "",
        "The source-pinned `tools/kordex-keygen` utility is included for Linux/amd64. "
        "It writes the maintenance key seed in the format expected by the API and its "
        "matching public operator trust bundle. Generate a distinct key pair for audit "
        "export signing. Keep both private seed files in your secret manager; distribute "
        "only the maintenance public `keys.json` to managed-cluster operators.", "",
        "```sh", "umask 077", "mkdir -p site-secrets",
        "./tools/kordex-keygen --private-file site-secrets/maintenance.seed --public-file site-secrets/keys.json",
        "./tools/kordex-keygen --private-file site-secrets/audit.seed --public-file site-secrets/audit-keys.json",
        "```", "",
        "## Preflight and safe diagnostics", "",
        "Run tools/kordex-install-preflight static against the extracted package and deployment inputs before installation. "
        "Its live mode checks only the supplied endpoints and local prerequisites; it does not mutate cluster resources. "
        "See docs/installer-preflight.md.", "",
        "Use tools/kordex-safe-diag k8s-inspect for the documented allowlisted Kubernetes metadata output. "
        "Redaction and safe-inspection tools are defense in depth; they do not make arbitrary commands that read "
        "credentials safe to display or log. See docs/secure-diagnostics.md.", "",
        "## Images", "",
    ]
    lines.extend(f"- `{item['component']}`: `{item['reference']}`" for item in images)
    lines += ["", "## Helm", "", "Each chart embeds the official image repository and exact digest in `values.yaml`. "
              "For an approved private registry, change only `image.repository`; retain the exact `image.digest` "
              "from `release-manifest.json`. Verify the upstream signature and provenance before copying. Copy "
              "the image and its signature/attestation evidence with the registry's supported OCI-preserving "
              "procedure. Inspect the destination manifest and require its digest to equal the release manifest. "
              "If the copy changes the digest or the signature and provenance cannot be verified, stop; that "
              "transfer method is unsupported. Follow `docs/community-private-registry.md`. For Kustomize, set "
              "each image entry's `newName` to the private repository and retain `digest`; do not set `newTag`. "
              "Skopeo copies the image graph only; it does not automatically copy detached Cosign/OCI referrers. "
              "Use the separately documented signature and provenance transfer procedure. Keep digest "
              "verification enabled in Helm and admission policy.", "",
              "```sh"]
    for item in images:
        chart_name = f"kordex-{item['component']}"
        lines.append(
            f"helm upgrade --install {chart_name} {item['helmChart']} "
            f"--namespace kordex-system --create-namespace --values site-values/{item['component']}.yaml"
        )
    lines += ["```", "", "## Self-hosted management hub", "", "The full hub manifests and migration Job are in "
              "`hub/` and `installers/kustomize-hub-" + tag + ".tar.gz`. Provision PostgreSQL, OIDC, TLS, "
              "and referenced Kubernetes Secrets first. Follow `docs/kustomize-hub.md`; apply the migration "
              "overlay and wait for it to complete, then complete the one-time first-organization bootstrap "
              "before applying `self-hosted-production`. These manifests "
              "pin API, scheduler, migration, and dashboard images to the exact release digests. No database, "
              "identity-provider, TLS private-key, or signing-key payload is included.", "",
              "```sh", "kubectl apply -f hub/overlays/self-hosted-migration/namespace.yaml",
              "kubectl apply -k hub/overlays/self-hosted-migration",
              "kubectl wait -n kordex-management --for=condition=complete job/kordex-migrate --timeout=10m",
              "set -eu", "umask 077", "bootstrap_input_dir=$(mktemp -d)",
              "bootstrap_secret_created=0",
              "cleanup_bootstrap_inputs() {",
              "  if [ \"$bootstrap_secret_created\" -eq 1 ]; then",
              "    kubectl delete secret -n kordex-management kordex-first-organization --ignore-not-found >/dev/null 2>&1 || true",
              "  fi",
              "  rm -rf \"$bootstrap_input_dir\"",
              "  unset KORDEX_INITIAL_ORGANIZATION_NAME KORDEX_INITIAL_ADMIN_SUBJECT",
              "}",
              "trap cleanup_bootstrap_inputs EXIT", "trap 'exit 129' HUP", "trap 'exit 130' INT", "trap 'exit 143' TERM",
              "printf 'Initial organization name: ' >&2",
              "IFS= read -r KORDEX_INITIAL_ORGANIZATION_NAME",
              "printf 'Exact OIDC subject for the first administrator: ' >&2",
              "IFS= read -r KORDEX_INITIAL_ADMIN_SUBJECT",
              "printf '%s' \"$KORDEX_INITIAL_ORGANIZATION_NAME\" > \"$bootstrap_input_dir/organization-name\"",
              "printf '%s' \"$KORDEX_INITIAL_ADMIN_SUBJECT\" > \"$bootstrap_input_dir/admin-subject\"",
              'kubectl create secret generic kordex-first-organization -n kordex-management --from-file=organization-name="$bootstrap_input_dir/organization-name" --from-file=admin-subject="$bootstrap_input_dir/admin-subject"',
              "bootstrap_secret_created=1",
              "unset KORDEX_INITIAL_ORGANIZATION_NAME KORDEX_INITIAL_ADMIN_SUBJECT",
              "kubectl apply -k hub/overlays/self-hosted-bootstrap",
              "kubectl wait -n kordex-management --for=condition=complete job/kordex-first-organization --timeout=5m",
              "kubectl delete secret -n kordex-management kordex-first-organization",
              "bootstrap_secret_created=0",
              "kubectl delete job -n kordex-management kordex-first-organization",
              "rm -rf \"$bootstrap_input_dir\"", "trap - EXIT HUP INT TERM",
              "kubectl apply -k hub/overlays/self-hosted-production",
              "kubectl rollout status -n kordex-management deployment/kordex-api --timeout=5m",
              "kubectl rollout status -n kordex-management deployment/kordex-scheduler --timeout=5m",
              "kubectl rollout status -n kordex-management deployment/kordex-dashboard --timeout=5m", "```", "",
              "## Managed cluster", "", "Extract the managed-cluster bundle, add the hub's public "
              "verification `keys.json`, and review the site-specific patches and short-lived enrollment secret.", "",
              "```sh",
              f"tar -xzf installers/kustomize-community-{tag}.tar.gz",
              "cp /secure/path/keys.json kustomize/overlays/self-managed/keys.json",
              "cd kustomize",
              "kubectl kustomize overlays/self-managed > rendered.yaml",
              "# Review rendered.yaml and provision enrollment credentials before applying.",
              "kubectl apply -f base/namespaces.yaml",
              "kubectl apply -f components/agent/identity.yaml",
              "python3 tools/seed_agent_identity_secret.py --context \"$(kubectl config current-context)\" --namespace kordex-system --name kordex-agent-identity",
              "kubectl apply -f rendered.yaml",
              "```", "", "Verify the release files with `sha256sum -c SHA256SUMS`. Verify each image's " +
              ("Cosign signature and GitHub provenance against its exact digest in `release-manifest.json`; follow "
               "the published verification commands in the Kordex Community release supply-chain documentation."
               if not candidate else
               "local Cosign signatures and signed in-toto provenance against the exact digests in "
               "`release-manifest.json`. The manifest identifies the local builder and its public verification "
               "key; this candidate has no GitHub OIDC attestation."), ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="validate the fixed release source and tag")
    validate.add_argument("--release-tag", required=True)
    validate.add_argument("--source-commit", required=True)
    compliance_preflight = sub.add_parser(
        "validate-compliance-source", help="validate exact-source distribution evidence before release builds"
    )
    compliance_preflight.add_argument("--release-tag", required=True)
    compliance_preflight.add_argument("--source-commit", required=True)
    compliance_preflight.add_argument("--source-root", type=Path, required=True)
    compliance_preflight.add_argument("--distribution-profile", choices=("A", "B", "C"), required=True)
    development_source = sub.add_parser(
        "validate-development-source", help="validate an exact-source non-publishing development candidate"
    )
    development_source.add_argument("--source-commit", required=True)
    development_source.add_argument("--source-root", type=Path, required=True)
    package = sub.add_parser("package", help="assemble installers from verified image evidence")
    package.add_argument("--release-tag", required=True)
    package.add_argument("--source-commit", required=True)
    package.add_argument("--source-root", type=Path, required=True)
    package.add_argument("--docs-root", type=Path, required=True)
    package.add_argument("--evidence-dir", type=Path, required=True)
    package.add_argument("--output-dir", type=Path, required=True)
    package.add_argument("--support-image-evidence-dir", type=Path, required=True)
    package.add_argument("--compliance-root", type=Path, required=True)
    package.add_argument("--distribution-profile", choices=("A", "B", "C"), required=True)
    candidate_package = sub.add_parser("package-candidate", help="assemble a nonpublic installer from verified private candidates")
    candidate_package.add_argument("--release-tag", required=True)
    candidate_package.add_argument("--source-commit", required=True)
    candidate_package.add_argument("--source-root", type=Path, required=True)
    candidate_package.add_argument("--docs-root", type=Path, required=True)
    candidate_package.add_argument("--evidence-dir", type=Path, required=True)
    candidate_package.add_argument("--output-dir", type=Path, required=True)
    candidate_package.add_argument("--support-image-evidence-dir", type=Path, required=True)
    package_check = sub.add_parser("verify-community-package", help="enforce package allowlist and integrity")
    package_check.add_argument("--output-dir", type=Path, required=True)
    package_check.add_argument("--candidate", action="store_true")
    package_check.add_argument("--require-signatures", action="store_true")
    source_check = sub.add_parser("verify-community-source-tree", help="reject private paths in source archive")
    source_check.add_argument("--source-root", type=Path, required=True)
    oci_check = sub.add_parser("verify-community-oci", help="validate exact Community OCI image contents")
    oci_check.add_argument("--archive", type=Path, required=True)
    oci_check.add_argument("--component", required=True)
    oci_check.add_argument("--release-tag", required=True)
    oci_check.add_argument("--source-commit", required=True)
    cosign = sub.add_parser("verify-cosign-output", help="check verified Cosign identity and digest")
    cosign.add_argument("--verification-json", type=Path, required=True)
    cosign.add_argument("--image", required=True)
    cosign.add_argument("--digest", required=True)
    cosign.add_argument("--expected-identity", required=True)
    evidence = sub.add_parser("write-evidence", help="record evidence after the cryptographic checks pass")
    evidence.add_argument("--component", required=True)
    evidence.add_argument("--release-tag", required=True)
    evidence.add_argument("--source-commit", required=True)
    evidence.add_argument("--image", required=True)
    evidence.add_argument("--digest", required=True)
    evidence.add_argument("--sbom", type=Path, required=True)
    evidence.add_argument("--output", type=Path, required=True)
    tag_guard = sub.add_parser("verify-tag-absent", help="accept only a known missing OCI manifest response")
    archive = sub.add_parser("archive-digest", help="extract the exact linux/amd64 OCI image manifest digest")
    archive.add_argument("archive", type=Path)
    scan = sub.add_parser("validate-scan", help="validate Trivy findings and optional candidate image identity")
    scan.add_argument("report", type=Path)
    scan.add_argument("--archive", type=Path, help="require the scanned image config to match this OCI archive")
    source = sub.add_parser("write-source-statement", help="bind pinned source materials to a candidate digest")
    source.add_argument("--component", required=True)
    source.add_argument("--release-tag", required=True)
    source.add_argument("--source-commit", required=True)
    source.add_argument("--image", required=True)
    source.add_argument("--digest", required=True)
    source.add_argument("--archive", type=Path, required=True)
    source.add_argument("--source-root", type=Path, required=True)
    source.add_argument("--output", type=Path, required=True)
    source.add_argument("--digest-file", type=Path, required=True)
    verify_statement = sub.add_parser("verify-digest-statement", help="verify source and digest statement fields")
    verify_statement.add_argument("--statement", type=Path, required=True)
    verify_statement.add_argument("--image", required=True)
    verify_statement.add_argument("--digest", required=True)
    verify_statement.add_argument("--source-commit", required=True)
    verify_statement.add_argument("--release-tag", required=True)
    verify_statement.add_argument("--component", required=True)
    candidate = sub.add_parser("write-candidate-evidence", help="record prepublication validations after verification")
    candidate.add_argument("--component", required=True)
    candidate.add_argument("--release-tag", required=True)
    candidate.add_argument("--source-commit", required=True)
    candidate.add_argument("--image", required=True)
    candidate.add_argument("--digest", required=True)
    candidate.add_argument("--sbom", type=Path, required=True)
    candidate.add_argument("--scan", type=Path, required=True)
    candidate.add_argument("--output", type=Path, required=True)
    verify_candidate_parser = sub.add_parser("verify-candidate", help="verify immutable candidate evidence")
    verify_candidate_parser.add_argument("--evidence", type=Path, required=True)
    verify_candidate_parser.add_argument("--component", required=True)
    verify_candidate_parser.add_argument("--release-tag", required=True)
    verify_candidate_parser.add_argument("--source-commit", required=True)
    verify_candidate_parser.add_argument("--image", required=True)
    candidate_set = sub.add_parser("verify-candidate-set", help="require exactly five validated candidates")
    candidate_set.add_argument("--evidence-dir", type=Path, required=True)
    candidate_set.add_argument("--release-tag", required=True)
    candidate_set.add_argument("--source-commit", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            validate_release(args.release_tag, args.source_commit)
            print("Community RC source/tag contract: PASS")
        elif args.command == "validate-compliance-source":
            report = validate_distribution_source_evidence(
                args.source_root, release_tag=args.release_tag, source_revision=args.source_commit,
                profile=args.distribution_profile,
            )
            print(json.dumps(report, sort_keys=True))
        elif args.command == "validate-development-source":
            validate_development_candidate(f"development-{args.source_commit}", args.source_commit, args.source_root)
            print("exact-source non-publishing development candidate: PASS")
        elif args.command == "package":
            manifest = build_release_package(args.source_root, args.docs_root, args.evidence_dir, args.output_dir,
                                             args.release_tag, args.source_commit,
                                             support_image_evidence_dir=args.support_image_evidence_dir,
                                             compliance_root=args.compliance_root,
                                             distribution_profile=args.distribution_profile)
            print(f"packaged {len(manifest['components'])} Community images for {manifest['architecture']}")
        elif args.command == "package-candidate":
            manifest = build_release_package(args.source_root, args.docs_root, args.evidence_dir, args.output_dir,
                                             args.release_tag, args.source_commit, candidate=True,
                                             support_image_evidence_dir=args.support_image_evidence_dir)
            print(f"packaged private candidate installers for {len(manifest['components'])} Community images")
        elif args.command == "verify-community-package":
            report = validate_community_package(args.output_dir, candidate=args.candidate,
                                                require_signatures=args.require_signatures)
            print(json.dumps(report, sort_keys=True))
        elif args.command == "verify-community-source-tree":
            print(json.dumps(validate_community_source_tree(args.source_root), sort_keys=True))
        elif args.command == "verify-community-oci":
            digest = validate_community_oci_archive(args.archive, args.component,
                                                    args.release_tag, args.source_commit)
            print(digest)
        elif args.command == "verify-cosign-output":
            verify_cosign_output(args.verification_json, args.image, args.digest, args.expected_identity)
            print("Cosign digest and workflow identity: PASS")
        elif args.command == "verify-tag-absent":
            verify_tag_absent(False, sys.stdin.read())
            print("release image tag is absent: PASS")
        elif args.command == "archive-digest":
            print(oci_archive_digest(args.archive))
        elif args.command == "validate-scan":
            validate_scan(args.report, args.archive)
            print("Trivy HIGH/CRITICAL policy: PASS")
        elif args.command == "write-source-statement":
            write_source_statement(args.component, args.release_tag, args.source_commit, args.image,
                                   args.digest, args.archive, args.source_root, args.output, args.digest_file)
            print("source and build-material statement written")
        elif args.command == "verify-digest-statement":
            verify_digest_statement(args.statement, args.image, args.digest, args.source_commit,
                                    args.release_tag, args.component)
            print("source and digest statement: PASS")
        elif args.command == "write-candidate-evidence":
            write_candidate_evidence(args.component, args.release_tag, args.source_commit, args.image,
                                     args.digest, args.sbom, args.scan, args.output)
            print(f"recorded prepublication evidence for {args.component}")
        elif args.command == "verify-candidate":
            verify_candidate(args.evidence, args.component, args.release_tag, args.source_commit, args.image)
            print(f"candidate evidence verified for {args.component}")
        elif args.command == "verify-candidate-set":
            verify_candidate_set(args.evidence_dir, args.release_tag, args.source_commit)
            print("exactly five Community candidates passed prepublication validation")
        else:
            write_evidence(args.component, args.release_tag, args.source_commit, args.image,
                           args.digest, args.sbom, args.output)
            print(f"recorded verified release evidence for {args.component}")
    except (ReleaseError, OSError, subprocess.SubprocessError) as exc:
        print(f"Community release rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
