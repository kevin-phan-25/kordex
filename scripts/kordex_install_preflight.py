#!/usr/bin/env python3
"""KORDEX Installer Preflight and Artifact Validation.

Provides two explicitly separated modes:
  - static: Offline static validation of customer packages, manifests, overlays,
            Helm charts, OCI payloads, TLS certificates, NetworkPolicies,
            protected connection Leases, and registration/enrollment state.
  - live:   Connectivity and runtime prerequisite checks (DNS, TCP/TLS, OIDC
            discovery, registry /v2/, PostgreSQL TCP, host inotify limits).

Never emits raw secrets, private keys, enrollment tokens, bearer tokens,
registry credentials, or database passwords in human or JSON output.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
IMAGE_REF_RE = re.compile(
    r"(?P<registry>[a-zA-Z0-9.-]+(?::\d+)?)/(?P<repo>[a-zA-Z0-9._/-]+)(?::(?P<tag>[a-zA-Z0-9._-]+))?(?:@(?P<digest>sha256:[0-9a-f]{64}))?"
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Redaction patterns for defense-in-depth against credential disclosure.
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)((?:password|passwd|secret|token|enrollment[_-]?token|api[_-]?key|auth|cookie)\s*[:=]\s*['\"]?)([^\s'\",;}{]+)"),
    re.compile(r"(?i)(postgres(?:ql)?://[^:\s/]+:)([^@\s/]+)(@)"),
    re.compile(r"\b(?:kordex_enr|kordex_tok|kdx_secret|ghp|sk|eyJ)[A-Za-z0-9._~+/=-]{10,}\b"),
]


def redact_text(value: str, extra_canaries: Sequence[str] = ()) -> str:
    """Scrub known credential formats and any caller-registered canary strings."""
    if not value:
        return value
    out = value
    out = SECRET_PATTERNS[0].sub("[REDACTED_PRIVATE_KEY]", out)
    out = SECRET_PATTERNS[1].sub(r"\1[REDACTED_TOKEN]", out)
    out = SECRET_PATTERNS[2].sub(r"\1[REDACTED]", out)
    out = SECRET_PATTERNS[3].sub(r"\1[REDACTED]\3", out)
    out = SECRET_PATTERNS[4].sub("[REDACTED_TOKEN]", out)
    for canary in extra_canaries:
        if canary and len(canary) >= 4:
            out = out.replace(canary, "[REDACTED]")
            b64 = base64.b64encode(canary.encode("utf-8")).decode("ascii")
            if len(b64) >= 6:
                out = out.replace(b64, "[REDACTED_B64]")
    return out


@dataclass
class CheckResult:
    check_id: str
    domain: str
    status: str  # PASS, WARN, ERROR
    summary: str
    expected: str = ""
    actual: str = ""
    action: str = ""
    file: str = ""

    def sanitized(self) -> "CheckResult":
        return CheckResult(
            check_id=self.check_id,
            domain=self.domain,
            status=self.status,
            summary=redact_text(self.summary),
            expected=redact_text(self.expected),
            actual=redact_text(self.actual),
            action=redact_text(self.action),
            file=redact_text(self.file),
        )


def _load_json(path: Path) -> Tuple[Optional[Any], Optional[str]]:
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except Exception as exc:
        return None, str(exc)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_package_manifest(package_dir: Path) -> Tuple[Optional[Dict[str, Any]], Optional[Path], Optional[str]]:
    """Load either the validator schema or the official Community release manifest."""
    custom_path = package_dir / "manifest.json"
    release_path = package_dir / "release-manifest.json"
    manifest_path = custom_path if custom_path.is_file() else release_path
    if not manifest_path.is_file():
        return None, None, "missing manifest.json or release-manifest.json"
    raw, err = _load_json(manifest_path)
    if err or not isinstance(raw, dict):
        return None, manifest_path, err or "manifest must be a JSON object"
    if manifest_path == custom_path:
        return raw, manifest_path, None

    # Normalize the supported customer artifact produced by
    # scripts/community_rc_release.py without rewriting its release identity.
    components = raw.get("components")
    installers = raw.get("installers")
    if not isinstance(components, list) or not isinstance(installers, dict):
        return None, manifest_path, "official release manifest lacks components or installers"
    images = []
    for row in components:
        if not isinstance(row, dict):
            return None, manifest_path, "official release manifest contains an invalid component"
        images.append({
            "name": row.get("component") or row.get("image") or "unknown",
            "digest": row.get("digest") or "",
            "ociPath": row.get("ociPath") or row.get("candidateArchive") or "",
            "archiveSha256": row.get("candidateArchiveSha256") or "",
        })
    architecture = raw.get("architecture")
    if not isinstance(architecture, str) or not architecture.strip():
        return None, manifest_path, "official release manifest lacks architecture"
    normalized = dict(raw)
    normalized["sourceIdentity"] = raw.get("sourceRevision")
    normalized["architectures"] = [architecture]
    normalized["images"] = images
    normalized["requiredSqlFiles"] = ["tools/postgres-runtime-grants.sql"]
    normalized["requiredBootstrapHelpers"] = ["tools/seed_agent_identity_secret.py"]
    normalized["helmCharts"] = [
        row["helmChart"] for row in components
        if isinstance(row, dict) and isinstance(row.get("helmChart"), str)
    ]
    normalized["kustomizePackage"] = installers.get("kustomize")
    return normalized, manifest_path, None


def _parse_simple_yaml_docs(text: str) -> List[Dict[str, Any]]:
    """Minimal dependency-free YAML/JSON document splitter for K8s manifests.

    Supports JSON documents directly and extracts key Kubernetes fields
    (kind, metadata.name, metadata.annotations, spec.ports, spec.podSelector,
    spec.holderIdentity, template.metadata.labels, image refs) from YAML without
    requiring PyYAML.
    """
    docs: List[Dict[str, Any]] = []
    for raw_doc in re.split(r"(?m)^---\s*$", text):
        chunk = raw_doc.strip()
        if not chunk:
            continue
        if chunk.startswith("{"):
            try:
                parsed = json.loads(chunk)
                if isinstance(parsed, dict):
                    docs.append(parsed)
                    continue
            except Exception:
                pass
        doc: Dict[str, Any] = {"_raw": chunk}
        kind_m = re.search(r"(?m)^kind:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?", chunk)
        if kind_m:
            doc["kind"] = kind_m.group(1)
        api_m = re.search(r"(?m)^apiVersion:\s*['\"]?([A-Za-z0-9_./-]+)['\"]?", chunk)
        if api_m:
            doc["apiVersion"] = api_m.group(1)
        name_m = re.search(r"(?m)^\s{2}name:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?", chunk)
        if name_m:
            doc.setdefault("metadata", {})["name"] = name_m.group(1)
        holder_m = re.search(r"(?m)^\s+holderIdentity:\s*['\"]?([^\s'\"]+)['\"]?", chunk)
        if holder_m:
            doc.setdefault("spec", {})["holderIdentity"] = holder_m.group(1)
        docs.append(doc)
    return docs


def _extract_k8s_labels_block(raw: str, header_regex: str) -> Dict[str, str]:
    """Extract simple key: value map immediately following a YAML block header."""
    m = re.search(header_regex, raw, flags=re.MULTILINE)
    if not m:
        return {}
    base_indent = len(m.group("indent"))
    labels: Dict[str, str] = {}
    for line in raw[m.end() :].splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= base_indent:
            break
        kv = re.match(r"^\s*([A-Za-z0-9_./-]+):\s*['\"]?([^'\"#\n]+?)['\"]?\s*$", line)
        if kv:
            labels[kv.group(1)] = kv.group(2).strip()
    return labels


def _collect_text_files(root: Path, suffixes: Tuple[str, ...] = (".yaml", ".yml", ".json", ".env", ".toml")) -> List[Path]:
    files: List[Path] = []
    if not root.exists():
        return files
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() in suffixes:
            files.append(p)
    return files


def check_artifact_integrity(package_dir: Path, target_arch: str) -> List[CheckResult]:
    results: List[CheckResult] = []
    manifest, manifest_path, load_error = _load_package_manifest(package_dir)
    if manifest is None or manifest_path is None:
        results.append(
            CheckResult(
                check_id="artifact.manifest.exists",
                domain="artifact",
                status="ERROR",
                summary="Supported customer artifact manifest is missing or invalid",
                expected="manifest.json or official release-manifest.json present and valid",
                actual=load_error or "invalid manifest",
                action="Use an authoritative KORDEX customer installer artifact with source and component identity",
                file=str(package_dir),
            )
        )
        return results

    # Source identity
    source_id = str(manifest.get("sourceIdentity") or "").strip()
    if not source_id:
        results.append(
            CheckResult(
                check_id="artifact.source_identity",
                domain="artifact",
                status="ERROR",
                summary="Manifest is missing sourceIdentity",
                expected="Non-empty sourceIdentity digest or commit SHA",
                actual="empty",
                action="Regenerate the release package with canonical source identity metadata",
                file=str(manifest_path),
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="artifact.source_identity",
                domain="artifact",
                status="PASS",
                summary="Manifest sourceIdentity is present",
                actual=source_id,
                file=str(manifest_path),
            )
        )

    # Architecture compatibility
    supported_archs = manifest.get("architectures") or []
    if supported_archs and target_arch not in supported_archs:
        results.append(
            CheckResult(
                check_id="artifact.architecture",
                domain="artifact",
                status="ERROR",
                summary=f"Target architecture {target_arch} is not included in package",
                expected=f"{target_arch} in manifest.architectures",
                actual=", ".join(str(a) for a in supported_archs),
                action=f"Obtain a KORDEX release bundle built for {target_arch}",
                file=str(manifest_path),
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="artifact.architecture",
                domain="artifact",
                status="PASS",
                summary=f"Target architecture {target_arch} is supported",
                file=str(manifest_path),
            )
        )

    # Checksums (SHA256SUMS)
    sums_path = package_dir / "SHA256SUMS"
    if sums_path.is_file():
        bad_checksums: List[str] = []
        checked = 0
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                bad_checksums.append(f"malformed line: {line[:40]}")
                continue
            expected_hex, rel_path = parts[0].strip(), parts[1].strip().lstrip("*")
            target_file = (package_dir / rel_path).resolve()
            try:
                target_file.relative_to(package_dir.resolve())
            except ValueError:
                bad_checksums.append(f"path escapes package dir: {rel_path}")
                continue
            if not target_file.is_file():
                bad_checksums.append(f"missing file: {rel_path}")
                continue
            actual_hex = _sha256_file(target_file)
            if actual_hex != expected_hex:
                bad_checksums.append(f"digest mismatch for {rel_path}")
            checked += 1
        if bad_checksums:
            results.append(
                CheckResult(
                    check_id="artifact.checksums",
                    domain="artifact",
                    status="ERROR",
                    summary="Package SHA256SUMS verification failed",
                    expected="All SHA256SUMS entries present and matching",
                    actual="; ".join(bad_checksums[:5]),
                    action="Re-download or re-copy the release package and re-verify SHA256SUMS",
                    file=str(sums_path),
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="artifact.checksums",
                    domain="artifact",
                    status="PASS",
                    summary=f"Verified {checked} SHA256SUMS entries",
                    file=str(sums_path),
                )
            )
    else:
        results.append(CheckResult(
            check_id="artifact.checksums",
            domain="artifact",
            status="ERROR",
            summary="Package SHA256SUMS is missing",
            expected="A checksum manifest covering packaged installer files",
            actual="missing",
            action="Use a complete customer package with its generated SHA256SUMS",
            file=str(sums_path),
        ))

    # Required SQL files (e.g. postgres-runtime-grants.sql)
    required_sql = manifest.get("requiredSqlFiles") or ["sql/postgres-runtime-grants.sql"]
    for rel in required_sql:
        p = package_dir / rel
        if not p.is_file() or p.stat().st_size == 0:
            results.append(
                CheckResult(
                    check_id="artifact.sql.required",
                    domain="artifact",
                    status="ERROR",
                    summary=f"Required SQL file missing or empty: {rel}",
                    expected=f"Non-empty SQL file at {rel}",
                    actual="missing or empty",
                    action="Ensure postgres-runtime-grants.sql and required SQL migrations are staged in the package",
                    file=str(p),
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="artifact.sql.required",
                    domain="artifact",
                    status="PASS",
                    summary=f"Required SQL file present: {rel}",
                    file=str(p),
                )
            )

    # Required bootstrap helpers
    required_helpers = manifest.get("requiredBootstrapHelpers") or ["bin/kordex-bootstrap"]
    for rel in required_helpers:
        p = package_dir / rel
        if not p.is_file() or p.stat().st_size == 0:
            results.append(
                CheckResult(
                    check_id="artifact.bootstrap.helper",
                    domain="artifact",
                    status="ERROR",
                    summary=f"Required bootstrap helper missing: {rel}",
                    expected=f"Bootstrap helper present at {rel}",
                    actual="missing",
                    action="Re-extract the complete KORDEX offline package including bootstrap helpers",
                    file=str(p),
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="artifact.bootstrap.helper",
                    domain="artifact",
                    status="PASS",
                    summary=f"Bootstrap helper present: {rel}",
                    file=str(p),
                )
            )

    # OCI payloads and digest consistency
    images = manifest.get("images") or []
    if not images:
        results.append(
            CheckResult(
                check_id="artifact.images.present",
                domain="artifact",
                status="ERROR",
                summary="Manifest lists no container images",
                expected="At least one digest-pinned image entry in manifest.images",
                actual="0 images",
                action="Rebuild the offline package with pinned container images",
                file=str(manifest_path),
            )
        )
    for img in images:
        name = str(img.get("name") or "unknown")
        digest = str(img.get("digest") or "")
        oci_rel = str(img.get("ociPath") or "")
        if not DIGEST_RE.fullmatch(digest):
            results.append(CheckResult(
                check_id="artifact.image.digest_format",
                domain="artifact",
                status="ERROR",
                summary=f"Image {name} has invalid or unpinned digest",
                expected="sha256:<64 hex chars>",
                actual=digest or "empty",
                action="Pin all KORDEX images by immutable sha256 digest in the package manifest",
                file=str(manifest_path),
            ))
        if not oci_rel:
            # Customer release bundles use registry-verified images and do not
            # necessarily embed OCI archives. Candidate bundles may include them.
            continue
        oci_path = package_dir / oci_rel
        if not oci_path.exists():
            results.append(CheckResult(
                check_id="artifact.oci.payload", domain="artifact", status="ERROR",
                summary=f"Missing OCI payload for image {name}: {oci_rel}",
                expected=f"OCI archive or layout directory at {oci_rel}", actual="missing",
                action="Include all required OCI image archives in the offline bundle before installation",
                file=str(oci_path),
            ))
        elif oci_path.is_dir():
            idx = oci_path / "index.json"
            if not idx.is_file():
                results.append(CheckResult(
                    check_id="artifact.oci.layout", domain="artifact", status="ERROR",
                    summary=f"Incomplete OCI layout for {name}: missing index.json",
                    expected=f"{idx} present", actual="missing",
                    action="Re-export the OCI layout directory using skopeo copy", file=str(idx),
                ))
                continue
            idx_data, idx_err = _load_json(idx)
            if idx_err or not isinstance(idx_data, dict):
                results.append(CheckResult(
                    check_id="artifact.oci.index", domain="artifact", status="ERROR",
                    summary=f"Invalid OCI index.json for {name}", expected="Valid OCI index JSON",
                    actual=idx_err or "invalid", action="Re-export the OCI layout for this image", file=str(idx),
                ))
                continue
            idx_digests = [m.get("digest") for m in idx_data.get("manifests", []) if isinstance(m, dict)]
            if digest and idx_digests and digest not in idx_digests:
                results.append(CheckResult(
                    check_id="artifact.image.digest_match", domain="artifact", status="ERROR",
                    summary=f"Image {name} digest pin does not match OCI index.json",
                    expected=digest, actual=", ".join(str(d) for d in idx_digests),
                    action="Align the manifest image digest with the staged OCI payload", file=str(idx),
                ))
            else:
                results.append(CheckResult(
                    check_id="artifact.oci.payload", domain="artifact", status="PASS",
                    summary=f"OCI layout verified for {name}", file=str(oci_path),
                ))
        elif oci_path.stat().st_size == 0:
            results.append(CheckResult(
                check_id="artifact.oci.payload", domain="artifact", status="ERROR",
                summary=f"OCI archive for {name} is empty: {oci_rel}",
                expected="Non-empty OCI archive", actual="0 bytes",
                action="Re-export the OCI archive into the offline package", file=str(oci_path),
            ))
        else:
            archive_digest = str(img.get("archiveSha256") or "")
            actual_digest = _sha256_file(oci_path)
            if archive_digest and actual_digest != archive_digest:
                results.append(CheckResult(
                    check_id="artifact.oci.archive_digest", domain="artifact", status="ERROR",
                    summary=f"OCI archive checksum does not match the release manifest for {name}",
                    expected=archive_digest, actual=actual_digest,
                    action="Regenerate and re-checksum the source-pinned OCI candidate archive",
                    file=str(oci_path),
                ))
            else:
                results.append(CheckResult(
                    check_id="artifact.oci.payload", domain="artifact", status="PASS",
                    summary=f"OCI archive present for {name}", file=str(oci_path),
                ))

    # Official Community installers store versioned Helm chart archives and
    # Kustomize tarballs at the paths recorded in release-manifest.json.
    for chart_rel in manifest.get("helmCharts") or []:
        chart_path = package_dir / str(chart_rel)
        valid = chart_path.is_file() and chart_path.stat().st_size > 0
        results.append(CheckResult(
            check_id="artifact.helm.release_chart", domain="artifact",
            status="PASS" if valid else "ERROR",
            summary="Versioned Helm chart archive is present" if valid else "Release manifest references a missing or empty Helm chart archive",
            expected="Non-empty chart archive at the path recorded by the release manifest",
            actual="present" if valid else "missing or empty",
            action="Regenerate the installer from the same source-pinned release package",
            file=str(chart_path),
        ))
    kustomize_rel = manifest.get("kustomizePackage")
    if kustomize_rel:
        kustomize_archive = package_dir / str(kustomize_rel)
        valid = kustomize_archive.is_file() and kustomize_archive.stat().st_size > 0
        results.append(CheckResult(
            check_id="artifact.kustomize.release_archive", domain="artifact",
            status="PASS" if valid else "ERROR",
            summary="Versioned Kustomize installer archive is present" if valid else "Release manifest references a missing or empty Kustomize installer archive",
            expected="Non-empty Kustomize archive at the path recorded by the release manifest",
            actual="present" if valid else "missing or empty",
            action="Regenerate the installer from the same source-pinned release package",
            file=str(kustomize_archive),
        ))
        if valid:
            required_members = {
                "kustomize/README.md",
                "kustomize/base/namespaces.yaml",
                "kustomize/overlays/self-managed/kustomization.yaml",
            }
            try:
                with tarfile.open(kustomize_archive, "r:gz") as archive:
                    member_names = set()
                    regular_members = set()
                    unsafe = []
                    total_size = 0
                    member_count = 0
                    for member in archive:
                        member_count += 1
                        path = Path(member.name)
                        if (path.is_absolute() or ".." in path.parts or "\\" in member.name
                                or member.issym() or member.islnk()):
                            unsafe.append(member.name)
                        if member.name in member_names:
                            unsafe.append(member.name)
                        member_names.add(member.name)
                        if member.isfile():
                            regular_members.add(member.name)
                        elif not member.isdir():
                            unsafe.append(member.name)
                        total_size += max(member.size, 0)
                        if member_count > 10000 or total_size > 128 * 1024 * 1024:
                            break
                missing = sorted(required_members - regular_members)
                archive_ok = not unsafe and not missing and member_count <= 10000 and total_size <= 128 * 1024 * 1024
                actual = "unsafe archive member paths or links" if unsafe else (
                    "missing: " + ", ".join(missing) if missing else
                    f"members={member_count} uncompressed_bytes={total_size}"
                )
                results.append(CheckResult(
                    check_id="artifact.kustomize.archive_structure",
                    domain="artifact",
                    status="PASS" if archive_ok else "ERROR",
                    summary="Kustomize installer archive has required customer files and safe paths" if archive_ok else "Kustomize installer archive is incomplete, oversized, or contains unsafe paths",
                    expected="Required customer manifests, no links or path traversal, at most 10,000 files and 128 MiB expanded",
                    actual=actual,
                    action="Regenerate and re-checksum the source-pinned Kustomize customer archive",
                    file=str(kustomize_archive),
                ))
            except (OSError, tarfile.TarError) as exc:
                results.append(CheckResult(
                    check_id="artifact.kustomize.archive_structure",
                    domain="artifact", status="ERROR",
                    summary="Kustomize installer archive cannot be read safely",
                    expected="Readable gzip tar archive with the required customer files",
                    actual=type(exc).__name__,
                    action="Regenerate and re-checksum the source-pinned Kustomize customer archive",
                    file=str(kustomize_archive),
                ))

    # Helm chart completeness (if present)
    helm_dir = package_dir / "charts" / "kordex"
    if helm_dir.exists():
        missing_helm = [
            rel for rel in ("Chart.yaml", "values.yaml", "templates") if not (helm_dir / rel).exists()
        ]
        if missing_helm:
            results.append(
                CheckResult(
                    check_id="artifact.helm.completeness",
                    domain="artifact",
                    status="ERROR",
                    summary="Helm chart is incomplete",
                    expected="Chart.yaml, values.yaml, templates/",
                    actual=f"missing: {', '.join(missing_helm)}",
                    action="Re-package the complete Helm chart before deploying",
                    file=str(helm_dir),
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="artifact.helm.completeness",
                    domain="artifact",
                    status="PASS",
                    summary="Helm chart structure is complete",
                    file=str(helm_dir),
                )
            )

    # Kustomize overlay completeness (if present)
    kustomize_dir = package_dir / "kustomize"
    if kustomize_dir.exists():
        kustomization_files = (
            kustomize_dir / "kustomization.yaml",
            kustomize_dir / "overlays" / "self-managed" / "kustomization.yaml",
            kustomize_dir / "overlays" / "observe" / "kustomization.yaml",
        )
        present = next((path for path in kustomization_files if path.is_file()), None)
        if present is None:
            results.append(
                CheckResult(
                    check_id="artifact.kustomize.completeness",
                    domain="artifact",
                    status="ERROR",
                    summary="Kustomize package is missing a supported overlay kustomization.yaml",
                    expected="Root, self-managed, or observe kustomization.yaml present",
                    actual="missing",
                    action="Include the supported customer overlay files in the extracted Kustomize package",
                    file=str(kustomize_dir),
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="artifact.kustomize.completeness",
                    domain="artifact",
                    status="PASS",
                    summary="Kustomize package contains a supported overlay kustomization.yaml",
                    file=str(present),
                )
            )

    return results


def check_registry_and_overlay_pins(
    package_dir: Path,
    overlay_dir: Optional[Path],
    expected_registry: Optional[str],
) -> List[CheckResult]:
    results: List[CheckResult] = []
    manifest, _, _ = _load_package_manifest(package_dir)
    expected_digests: Dict[str, str] = {}
    if isinstance(manifest, dict):
        for img in manifest.get("images") or []:
            if isinstance(img, dict) and img.get("name") and img.get("digest"):
                expected_digests[str(img["name"])] = str(img["digest"])

    scan_dirs: List[Path] = []
    if overlay_dir and overlay_dir.exists():
        scan_dirs.append(overlay_dir)
    else:
        for candidate in (package_dir / "kustomize", package_dir / "charts" / "kordex"):
            if candidate.exists():
                scan_dirs.append(candidate)

    expected_host = ""
    if expected_registry:
        expected_host = expected_registry.split("/")[0].split(":")[0].strip()

    stale_ip_hits: List[Tuple[str, str]] = []
    digest_mismatches: List[Tuple[str, str, str, str]] = []

    for root in scan_dirs:
        for path in _collect_text_files(root, (".yaml", ".yml", ".json")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for line in text.splitlines():
                if "image:" not in line and "newName:" not in line and "registry:" not in line:
                    continue
                # Detect stale registry IPs when expected_registry is set
                if expected_registry:
                    for ip_str in IPV4_RE.findall(line):
                        try:
                            ip_obj = ipaddress.ip_address(ip_str)
                        except ValueError:
                            continue
                        if ip_str != expected_host and not ip_obj.is_loopback:
                            stale_ip_hits.append((str(path), ip_str))
                # Check digest pin consistency against the package identity.
                for m in IMAGE_REF_RE.finditer(line):
                    repo = m.group("repo")
                    digest = m.group("digest")
                    for img_name, want_digest in expected_digests.items():
                        if repo.endswith(img_name) or repo.split("/")[-1] == img_name:
                            if not digest:
                                digest_mismatches.append((str(path), img_name, want_digest, "unpinned (no @sha256 digest)"))
                            elif digest != want_digest:
                                digest_mismatches.append((str(path), img_name, want_digest, digest))

    if stale_ip_hits:
        first_file, first_ip = stale_ip_hits[0]
        results.append(
            CheckResult(
                check_id="registry.stale_ip",
                domain="registry",
                status="ERROR",
                summary=f"Stale registry IP address {first_ip} found in deployment manifest",
                expected=f"Registry endpoint {expected_registry}",
                actual=f"Found IP {first_ip} ({len(stale_ip_hits)} occurrence(s))",
                action=f"Re-render overlay/values for registry {expected_registry} (e.g. configure-offline-kustomize.sh / configure-offline-helm.sh)",
                file=first_file,
            )
        )
    elif expected_registry:
        results.append(
            CheckResult(
                check_id="registry.stale_ip",
                domain="registry",
                status="PASS",
                summary=f"No stale registry IP addresses found (expected {expected_registry})",
            )
        )

    if digest_mismatches:
        f_path, img_name, want, got = digest_mismatches[0]
        results.append(
            CheckResult(
                check_id="registry.image_digest_pin",
                domain="registry",
                status="ERROR",
                summary=f"Image digest pin mismatch for {img_name}",
                expected=want,
                actual=got,
                action="Update deployment manifests to pin the exact digest from manifest.json",
                file=f_path,
            )
        )
    elif expected_digests:
        results.append(
            CheckResult(
                check_id="registry.image_digest_pin",
                domain="registry",
                status="PASS",
                summary="Overlay/chart image digest pins match manifest.json",
            )
        )

    return results


def _inspect_x509_cert(cert_path: Path) -> Tuple[Optional[datetime.datetime], Optional[str]]:
    """Return (not_after_utc, error) using openssl x509."""
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-in", str(cert_path), "-noout", "-enddate"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except FileNotFoundError:
        return None, "openssl binary not found"
    except Exception as exc:
        return None, str(exc)
    if proc.returncode != 0:
        return None, proc.stderr.strip() or f"openssl exit {proc.returncode}"
    m = re.search(r"notAfter=(.+)", proc.stdout)
    if not m:
        return None, "could not parse notAfter from openssl output"
    raw_date = m.group(1).strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            dt = datetime.datetime.strptime(raw_date, fmt).replace(tzinfo=datetime.timezone.utc)
            return dt, None
        except ValueError:
            continue
    return None, f"unrecognized certificate date format: {raw_date}"


def check_certificates(cert_paths: Sequence[Path], min_valid_hours: int = 24) -> List[CheckResult]:
    results: List[CheckResult] = []
    now = datetime.datetime.now(datetime.timezone.utc)
    for cert_path in cert_paths:
        if not cert_path.is_file():
            results.append(
                CheckResult(
                    check_id="tls.cert.exists",
                    domain="registry",
                    status="ERROR",
                    summary=f"TLS certificate file missing: {cert_path.name}",
                    expected=f"Readable PEM certificate at {cert_path}",
                    actual="missing",
                    action="Provision the required TLS certificate or CA bundle before installing",
                    file=str(cert_path),
                )
            )
            continue
        not_after, err = _inspect_x509_cert(cert_path)
        if err or not_after is None:
            results.append(
                CheckResult(
                    check_id="tls.cert.parse",
                    domain="registry",
                    status="ERROR",
                    summary=f"Failed to parse TLS certificate {cert_path.name}",
                    expected="Valid X.509 PEM certificate",
                    actual=err or "parse error",
                    action="Replace with a valid X.509 PEM certificate",
                    file=str(cert_path),
                )
            )
            continue
        remaining = not_after - now
        if remaining.total_seconds() <= 0:
            results.append(
                CheckResult(
                    check_id="tls.cert.expired",
                    domain="registry",
                    status="ERROR",
                    summary=f"TLS certificate {cert_path.name} is expired",
                    expected=f"Certificate valid beyond {now.isoformat()}",
                    actual=f"Expired at {not_after.isoformat()}",
                    action="Rotate and re-provision a valid TLS certificate before installation",
                    file=str(cert_path),
                )
            )
        elif remaining < datetime.timedelta(hours=min_valid_hours):
            results.append(
                CheckResult(
                    check_id="tls.cert.expiring",
                    domain="registry",
                    status="WARN",
                    summary=f"TLS certificate {cert_path.name} expires in less than {min_valid_hours}h",
                    expected=f"At least {min_valid_hours}h validity remaining",
                    actual=f"Expires at {not_after.isoformat()}",
                    action="Rotate the certificate before production deployment",
                    file=str(cert_path),
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="tls.cert.valid",
                    domain="registry",
                    status="PASS",
                    summary=f"TLS certificate {cert_path.name} is valid until {not_after.date().isoformat()}",
                    file=str(cert_path),
                )
            )
    return results


def check_enrollment_and_lease(
    enrollment_config_path: Optional[Path],
    overlay_dir: Optional[Path],
    lease_path: Optional[Path],
) -> List[CheckResult]:
    results: List[CheckResult] = []
    if not enrollment_config_path:
        return results
    cfg, err = _load_json(enrollment_config_path)
    if err or not isinstance(cfg, dict):
        results.append(
            CheckResult(
                check_id="enrollment.config.valid",
                domain="enrollment",
                status="ERROR",
                summary="Enrollment configuration file is invalid",
                expected="Valid JSON enrollment configuration",
                actual=err or "invalid",
                action="Regenerate the enrollment configuration from the control plane",
                file=str(enrollment_config_path),
            )
        )
        return results

    # Enrollment state is a security decision. Missing or malformed fields
    # must not silently take the safe-looking defaults used by older package
    # snapshots; require explicit state from the caller's authoritative source.
    required_fields = (
        ("registrationId", "clusterId"),
        ("registrationState",),
        ("relayIdentityEnabled",),
        ("enrollmentAuthorizationState",),
        ("retiredRegistrationIds",),
        ("abandonedRegistrationIds",),
        ("revokedRegistrationIds",),
    )
    missing = ["registrationId|clusterId" if len(names) > 1 else names[0]
               for names in required_fields if not any(name in cfg for name in names)]
    malformed = []
    for name in ("retiredRegistrationIds", "abandonedRegistrationIds", "revokedRegistrationIds"):
        if name in cfg and (not isinstance(cfg[name], list) or any(not isinstance(item, str) for item in cfg[name])):
            malformed.append(name)
    if "relayIdentityEnabled" in cfg and not isinstance(cfg["relayIdentityEnabled"], bool):
        malformed.append("relayIdentityEnabled")
    if str(cfg.get("clusterUid") or "").strip() and not isinstance(cfg.get("existingActiveClusterUids"), list):
        malformed.append("existingActiveClusterUids")
    if missing or malformed:
        fields = sorted(set(missing + malformed))
        results.append(
            CheckResult(
                check_id="enrollment.config.required_fields",
                domain="enrollment",
                status="ERROR",
                summary="Enrollment configuration is missing required explicit lifecycle state",
                expected="Registration, relay, authorization, and lifecycle-list fields with supported types",
                actual="missing or invalid fields: " + ", ".join(fields),
                action="Regenerate the enrollment preflight input from authoritative registration and relay state; do not infer missing security state",
                file=str(enrollment_config_path),
            )
        )
        return results

    reg_id = str(cfg.get("registrationId") or cfg.get("clusterId") or "").strip()
    reg_state = str(cfg.get("registrationState") or "").strip()
    relay_enabled = cfg.get("relayIdentityEnabled")
    enrollment_auth_state = str(cfg.get("enrollmentAuthorizationState") or "").strip()
    cluster_uid = str(cfg.get("clusterUid") or "").strip()
    existing_uids = set(str(u) for u in (cfg.get("existingActiveClusterUids") or []) if u)
    retired_ids = set(str(r) for r in (cfg.get("retiredRegistrationIds") or []) if r)
    abandoned_ids = set(str(r) for r in (cfg.get("abandonedRegistrationIds") or []) if r)
    revoked_ids = set(str(r) for r in (cfg.get("revokedRegistrationIds") or []) if r)

    # Registration state check
    if reg_state.lower() not in ("active", "neverenrolled") or reg_id in retired_ids or reg_id in abandoned_ids or reg_id in revoked_ids:
        results.append(
            CheckResult(
                check_id="enrollment.registration_state",
                domain="enrollment",
                status="ERROR",
                summary=f"Registration {reg_id or '<unset>'} is not eligible for enrollment (state={reg_state})",
                expected="Active or NeverEnrolled registration identity",
                actual=f"state={reg_state}",
                action="Create a fresh cluster registration or complete authorized recovery before installing",
                file=str(enrollment_config_path),
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="enrollment.registration_state",
                domain="enrollment",
                status="PASS",
                summary=f"Registration {reg_id or '<unset>'} state ({reg_state}) is eligible",
                file=str(enrollment_config_path),
            )
        )

    # Relay identity enabled check
    if relay_enabled is False:
        results.append(
            CheckResult(
                check_id="enrollment.relay_identity",
                domain="enrollment",
                status="ERROR",
                summary="Relay identity for this cluster registration is disabled or revoked",
                expected="relayIdentityEnabled=true",
                actual="relayIdentityEnabled=false",
                action="Provision or re-enable an authorized relay identity for the active registration",
                file=str(enrollment_config_path),
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="enrollment.relay_identity",
                domain="enrollment",
                status="PASS",
                summary="Relay identity is enabled",
                file=str(enrollment_config_path),
            )
        )

    # Enrollment authorization validity
    if enrollment_auth_state.lower() not in ("valid", "issued"):
        results.append(
            CheckResult(
                check_id="enrollment.authorization",
                domain="enrollment",
                status="ERROR",
                summary=f"Enrollment authorization is {enrollment_auth_state}",
                expected="Unconsumed, non-expired, non-revoked enrollment authorization",
                actual=f"state={enrollment_auth_state}",
                action="Issue a fresh single-use enrollment token from the control plane",
                file=str(enrollment_config_path),
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="enrollment.authorization",
                domain="enrollment",
                status="PASS",
                summary="Enrollment authorization state is valid",
                file=str(enrollment_config_path),
            )
        )

    # Duplicate cluster UID check
    if cluster_uid and cluster_uid in existing_uids:
        results.append(
            CheckResult(
                check_id="enrollment.duplicate_cluster_uid",
                domain="enrollment",
                status="ERROR",
                summary=f"Cluster UID {cluster_uid} already has an active maintenance authority",
                expected="Unique Kubernetes cluster UID with at most one active registration",
                actual=f"clusterUid={cluster_uid} already active",
                action="Retire the existing registration via two-person retirement or run authorized recovery instead of duplicate enrollment",
                file=str(enrollment_config_path),
            )
        )

    # Check overlay for embedded retired/abandoned/revoked registration IDs
    forbidden_ids = retired_ids | abandoned_ids | revoked_ids
    if overlay_dir and overlay_dir.exists() and forbidden_ids:
        found_forbidden: List[Tuple[str, str]] = []
        for path in _collect_text_files(overlay_dir, (".yaml", ".yml", ".json", ".env")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for fid in forbidden_ids:
                if fid in text:
                    found_forbidden.append((str(path), fid))
        if found_forbidden:
            f_path, fid = found_forbidden[0]
            results.append(
                CheckResult(
                    check_id="enrollment.overlay_retired_id",
                    domain="enrollment",
                    status="ERROR",
                    summary=f"Overlay references retired/revoked/abandoned registration ID {fid}",
                    expected=f"Only active registration ID {reg_id}",
                    actual=f"Found forbidden ID {fid} in {Path(f_path).name}",
                    action="Remove stale registration IDs from Kustomize/Helm overlays and re-render with the fresh registration ID",
                    file=f_path,
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="enrollment.overlay_retired_id",
                    domain="enrollment",
                    status="PASS",
                    summary="Overlay contains no retired, revoked, or abandoned registration IDs",
                )
            )

    # Protected connection Lease check
    if lease_path and lease_path.is_file():
        lease_text = lease_path.read_text(encoding="utf-8", errors="replace")
        docs = _parse_simple_yaml_docs(lease_text)
        lease_doc = next((d for d in docs if d.get("kind") == "Lease"), docs[0] if docs else {})
        holder = ""
        if isinstance(lease_doc.get("spec"), dict):
            holder = str(lease_doc["spec"].get("holderIdentity") or "")
        ann_reg = ""
        if isinstance(lease_doc.get("metadata"), dict) and isinstance(lease_doc["metadata"].get("annotations"), dict):
            ann_reg = str(lease_doc["metadata"]["annotations"].get("kordex.io/registration-id") or "")
        if not ann_reg:
            m = re.search(r"kordex\.io/registration-id:\s*['\"]?([A-Za-z0-9-]+)['\"]?", lease_text)
            if m:
                ann_reg = m.group(1)
        lease_ref = ann_reg or holder
        if reg_id and lease_ref and reg_id not in lease_ref:
            results.append(
                CheckResult(
                    check_id="enrollment.protected_lease_conflict",
                    domain="enrollment",
                    status="ERROR",
                    summary="Protected connection Lease references a foreign registration identity",
                    expected=f"Lease bound to registration {reg_id}",
                    actual=f"Lease references {lease_ref}",
                    action="Do not delete or manually edit the protected Lease; run the supported KORDEX registration recovery or authorized retirement workflow",
                    file=str(lease_path),
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="enrollment.protected_lease_conflict",
                    domain="enrollment",
                    status="PASS",
                    summary="Protected connection Lease matches target registration identity",
                    file=str(lease_path),
                )
            )

    return results


def check_network_manifests(overlay_dir: Optional[Path], expected_relay_port: Optional[int] = None) -> List[CheckResult]:
    results: List[CheckResult] = []
    if not overlay_dir or not overlay_dir.exists():
        return results

    workload_labels: List[Tuple[str, Dict[str, str]]] = []
    netpols: List[Tuple[str, str, Dict[str, str]]] = []
    service_ports: List[Tuple[str, str, int]] = []
    relay_url_ports: List[Tuple[str, int]] = []

    for path in _collect_text_files(overlay_dir, (".yaml", ".yml", ".json")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for doc in _parse_simple_yaml_docs(text):
            kind = str(doc.get("kind") or "")
            raw = str(doc.get("_raw") or json.dumps(doc))
            name = str((doc.get("metadata") or {}).get("name") or path.name)

            if kind in ("Deployment", "StatefulSet", "DaemonSet"):
                labels: Dict[str, str] = {}
                if "_raw" in doc:
                    labels = _extract_k8s_labels_block(raw, r"^(?P<indent>\s*)labels:\s*$")
                    # Prefer template.metadata.labels if present
                    tpl_idx = raw.find("template:")
                    if tpl_idx != -1:
                        tpl_labels = _extract_k8s_labels_block(raw[tpl_idx:], r"^(?P<indent>\s*)labels:\s*$")
                        if tpl_labels:
                            labels = tpl_labels
                else:
                    labels = (((doc.get("spec") or {}).get("template") or {}).get("metadata") or {}).get("labels") or {}
                if labels:
                    workload_labels.append((name, labels))

            elif kind == "NetworkPolicy":
                match_labels: Dict[str, str] = {}
                if "_raw" in doc:
                    ps_idx = raw.find("podSelector:")
                    if ps_idx != -1:
                        match_labels = _extract_k8s_labels_block(raw[ps_idx:], r"^(?P<indent>\s*)matchLabels:\s*$")
                else:
                    match_labels = ((doc.get("spec") or {}).get("podSelector") or {}).get("matchLabels") or {}
                netpols.append((str(path), name, match_labels))

            elif kind == "Service":
                if "relay" in name.lower():
                    if "_raw" in doc:
                        for pm in re.finditer(r"(?m)^\s*-?\s*(?:port|targetPort):\s*(\d+)\b", raw):
                            service_ports.append((str(path), name, int(pm.group(1))))
                    else:
                        for p in (doc.get("spec") or {}).get("ports") or []:
                            if isinstance(p, dict) and isinstance(p.get("port"), int):
                                service_ports.append((str(path), name, int(p["port"])))

            # Inspect relay endpoint URLs in ConfigMaps/Deployments
            for um in re.finditer(r"(?i)relay[_a-z0-9-]*\s*[:=]\s*['\"]?https?://[^:\s/'\"]+:(\d+)", raw):
                relay_url_ports.append((str(path), int(um.group(1))))

    # Validate NetworkPolicy podSelector against workload labels
    for np_file, np_name, selector in netpols:
        if not selector:
            continue
        matched = False
        for _, wlabels in workload_labels:
            if all(wlabels.get(k) == v for k, v in selector.items()):
                matched = True
                break
        if workload_labels and not matched:
            results.append(
                CheckResult(
                    check_id="network.netpol_selector",
                    domain="network",
                    status="ERROR",
                    summary=f"NetworkPolicy {np_name} podSelector matches no workload labels in overlay",
                    expected=f"At least one workload matching {selector}",
                    actual=f"0 matching workloads out of {len(workload_labels)}",
                    action="Align NetworkPolicy spec.podSelector.matchLabels with the actual KORDEX pod template labels",
                    file=np_file,
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="network.netpol_selector",
                    domain="network",
                    status="PASS",
                    summary=f"NetworkPolicy {np_name} selector matches workload labels",
                    file=np_file,
                )
            )

    # Validate relay port consistency
    all_relay_ports = {p for _, _, p in service_ports} | {p for _, p in relay_url_ports}
    if expected_relay_port is not None:
        mismatched = [p for p in sorted(all_relay_ports) if p != expected_relay_port]
        if mismatched:
            first_file = service_ports[0][0] if service_ports else (relay_url_ports[0][0] if relay_url_ports else str(overlay_dir))
            results.append(
                CheckResult(
                    check_id="network.relay_port",
                    domain="network",
                    status="ERROR",
                    summary=f"Relay service/endpoint port mismatch detected ({mismatched})",
                    expected=f"Relay port {expected_relay_port}",
                    actual=f"Configured port(s): {sorted(all_relay_ports)}",
                    action=f"Update relay Service ports and agent/control-plane relay URLs to use port {expected_relay_port}",
                    file=first_file,
                )
            )
        elif all_relay_ports:
            results.append(
                CheckResult(
                    check_id="network.relay_port",
                    domain="network",
                    status="PASS",
                    summary=f"Relay service and endpoint ports consistently use {expected_relay_port}",
                )
            )
    elif len(all_relay_ports) > 1:
        first_file = service_ports[0][0] if service_ports else relay_url_ports[0][0]
        results.append(
            CheckResult(
                check_id="network.relay_port",
                domain="network",
                status="ERROR",
                summary="Inconsistent relay ports across Service and workload manifests",
                expected="Single consistent relay port across Service and endpoint config",
                actual=f"Conflicting ports: {sorted(all_relay_ports)}",
                action="Align relay Service port/targetPort with the configured relay endpoint URL",
                file=first_file,
            )
        )

    return results


def run_live_checks(
    registry_url: Optional[str],
    ca_bundle: Optional[Path],
    oidc_issuer: Optional[str],
    postgres_endpoint: Optional[str],
    min_inotify_instances: int = 256,
    timeout_sec: float = 5.0,
) -> List[CheckResult]:
    results: List[CheckResult] = []

    ssl_ctx = ssl.create_default_context()
    if ca_bundle and ca_bundle.is_file():
        ssl_ctx.load_verify_locations(cafile=str(ca_bundle))

    # 1. Registry DNS + TLS + /v2/ reachability
    if registry_url:
        parsed = urllib.parse.urlparse(registry_url if "://" in registry_url else f"https://{registry_url}")
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            socket.getaddrinfo(host, port)
            results.append(
                CheckResult(
                    check_id="live.registry.dns",
                    domain="registry",
                    status="PASS",
                    summary=f"Resolved registry host {host}",
                )
            )
        except OSError as exc:
            results.append(
                CheckResult(
                    check_id="live.registry.dns",
                    domain="registry",
                    status="ERROR",
                    summary=f"Cannot resolve registry host {host}",
                    expected=f"DNS resolution for {host}",
                    actual=str(exc),
                    action="Verify DNS or /etc/hosts entry for the private registry",
                )
            )
        else:
            v2_url = f"{parsed.scheme}://{host}:{port}/v2/"
            req = urllib.request.Request(v2_url, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=timeout_sec, context=ssl_ctx if parsed.scheme == "https" else None) as resp:
                    results.append(
                        CheckResult(
                            check_id="live.registry.http",
                            domain="registry",
                            status="PASS",
                            summary=f"Registry /v2/ reachable (HTTP {resp.status})",
                        )
                    )
            except urllib.error.HTTPError as exc:
                if exc.code in (200, 401):
                    results.append(
                        CheckResult(
                            check_id="live.registry.http",
                            domain="registry",
                            status="PASS",
                            summary=f"Registry /v2/ reachable with TLS verified (HTTP {exc.code})",
                        )
                    )
                else:
                    results.append(
                        CheckResult(
                            check_id="live.registry.http",
                            domain="registry",
                            status="ERROR",
                            summary=f"Registry /v2/ returned HTTP {exc.code}",
                            expected="HTTP 200 or 401 from OCI registry /v2/",
                            actual=f"HTTP {exc.code}",
                            action="Verify registry health and reverse proxy routing",
                        )
                    )
            except Exception as exc:
                results.append(
                    CheckResult(
                        check_id="live.registry.http",
                        domain="registry",
                        status="ERROR",
                        summary=f"Registry connection/TLS check failed for {host}:{port}",
                        expected="Reachable registry with trusted TLS certificate",
                        actual=str(exc),
                        action="Verify registry port, firewall rules, and --ca-bundle trust chain",
                    )
                )

    # 2. OIDC discovery check
    if oidc_issuer:
        disc_url = oidc_issuer.rstrip("/") + "/.well-known/openid-configuration"
        try:
            with urllib.request.urlopen(disc_url, timeout=timeout_sec, context=ssl_ctx if disc_url.startswith("https://") else None) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("issuer") and data.get("jwks_uri"):
                    results.append(
                        CheckResult(
                            check_id="live.oidc.discovery",
                            domain="network",
                            status="PASS",
                            summary="OIDC discovery document verified",
                        )
                    )
                else:
                    results.append(
                        CheckResult(
                            check_id="live.oidc.discovery",
                            domain="network",
                            status="ERROR",
                            summary="OIDC discovery document missing issuer or jwks_uri",
                            expected="Valid OpenID Connect discovery JSON",
                            actual="missing required fields",
                            action="Verify OIDC issuer URL and Keycloak/IdP realm configuration",
                        )
                    )
        except Exception as exc:
            results.append(
                CheckResult(
                    check_id="live.oidc.discovery",
                    domain="network",
                    status="ERROR",
                    summary="OIDC discovery check failed",
                    expected=f"HTTP 200 JSON from {disc_url}",
                    actual=str(exc),
                    action="Verify OIDC endpoint reachability and CA trust bundle",
                )
            )

    # 3. PostgreSQL TCP reachability (host:port only; never logs credentials)
    if postgres_endpoint:
        host_port = postgres_endpoint
        if "://" in host_port:
            p = urllib.parse.urlparse(host_port)
            pg_host = p.hostname or ""
            pg_port = p.port or 5432
        else:
            pg_host, _, port_str = host_port.partition(":")
            pg_port = int(port_str) if port_str else 5432
        try:
            with socket.create_connection((pg_host, pg_port), timeout=timeout_sec):
                results.append(
                    CheckResult(
                        check_id="live.postgres.tcp",
                        domain="network",
                        status="PASS",
                        summary=f"PostgreSQL TCP endpoint {pg_host}:{pg_port} is reachable",
                    )
                )
        except OSError as exc:
            results.append(
                CheckResult(
                    check_id="live.postgres.tcp",
                    domain="network",
                    status="ERROR",
                    summary=f"Cannot connect to PostgreSQL endpoint {pg_host}:{pg_port}",
                    expected=f"TCP connectivity to {pg_host}:{pg_port}",
                    actual=str(exc),
                    action="Verify PostgreSQL service status, NetworkPolicies, and firewall rules",
                )
            )

    # 4. Linux host inotify prerequisite
    inotify_path = Path("/proc/sys/fs/inotify/max_user_instances")
    if inotify_path.is_file():
        try:
            val = int(inotify_path.read_text(encoding="utf-8").strip())
            if val < min_inotify_instances:
                results.append(
                    CheckResult(
                        check_id="live.runtime.inotify",
                        domain="runtime",
                        status="WARN",
                        summary=f"Host fs.inotify.max_user_instances ({val}) is below recommended minimum ({min_inotify_instances})",
                        expected=f">= {min_inotify_instances}",
                        actual=str(val),
                        action=f"Increase fs.inotify.max_user_instances (e.g. sysctl fs.inotify.max_user_instances={min_inotify_instances})",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        check_id="live.runtime.inotify",
                        domain="runtime",
                        status="PASS",
                        summary=f"Host fs.inotify.max_user_instances={val} meets minimum ({min_inotify_instances})",
                    )
                )
        except Exception:
            pass

    return results


def format_human(results: Sequence[CheckResult]) -> str:
    lines: List[str] = []
    for raw in results:
        r = raw.sanitized()
        if r.status == "ERROR":
            lines.append(f"ERROR [{r.check_id}]: {r.summary}")
            if r.expected:
                lines.append(f"  Expected: {r.expected}")
            if r.actual:
                lines.append(f"  Actual:   {r.actual}")
            if r.file:
                lines.append(f"  File:     {r.file}")
            if r.action:
                lines.append(f"  Action:   {r.action}")
        elif r.status == "WARN":
            lines.append(f"WARN  [{r.check_id}]: {r.summary}")
            if r.action:
                lines.append(f"  Action:   {r.action}")
        else:
            lines.append(f"OK    [{r.check_id}]: {r.summary}")
    errors = sum(1 for r in results if r.status == "ERROR")
    warns = sum(1 for r in results if r.status == "WARN")
    passes = sum(1 for r in results if r.status == "PASS")
    verdict = "PASS" if errors == 0 else "FAIL"
    lines.append(f"Summary: {verdict} ({passes} passed, {warns} warnings, {errors} errors)")
    return "\n".join(lines)


def format_json(mode: str, results: Sequence[CheckResult]) -> str:
    sanitized = [asdict(r.sanitized()) for r in results]
    errors = sum(1 for r in results if r.status == "ERROR")
    warns = sum(1 for r in results if r.status == "WARN")
    passes = sum(1 for r in results if r.status == "PASS")
    payload = {
        "mode": mode,
        "verdict": "PASS" if errors == 0 else "FAIL",
        "counts": {"pass": passes, "warn": warns, "error": errors},
        "checks": sanitized,
    }
    return redact_text(json.dumps(payload, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kordex-install-preflight",
        description="KORDEX installer preflight and artifact validation (static offline & live connectivity modes).",
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    sp_static = sub.add_parser("static", help="Run offline static validation of package, overlays, certs, enrollment, and network manifests")
    sp_static.add_argument("--package-dir", required=True, type=Path, help="Extracted KORDEX release package directory")
    sp_static.add_argument("--overlay-dir", type=Path, help="Deployment overlay directory (Kustomize or rendered Helm manifests)")
    sp_static.add_argument("--expected-registry", help="Expected private registry host[:port] (flags stale registry IPs)")
    sp_static.add_argument("--target-arch", default="linux/amd64", help="Target cluster architecture (default: linux/amd64)")
    sp_static.add_argument("--cert", dest="certs", action="append", type=Path, default=[], help="PEM TLS certificate file to check for validity/expiry (repeatable)")
    sp_static.add_argument("--enrollment-config", type=Path, help="JSON file describing cluster registration, relay identity, and enrollment authorization state")
    sp_static.add_argument("--lease-file", type=Path, help="Existing protected connection Lease YAML/JSON snapshot to check for foreign registration conflicts")
    sp_static.add_argument("--expected-relay-port", type=int, help="Expected relay service/endpoint port")
    sp_static.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")

    sp_live = sub.add_parser("live", help="Run live connectivity and host runtime prerequisite checks")
    sp_live.add_argument("--registry-url", help="Private OCI registry URL (e.g. https://registry.internal:5000)")
    sp_live.add_argument("--ca-bundle", type=Path, help="Custom internal CA bundle PEM path")
    sp_live.add_argument("--oidc-issuer", help="OIDC issuer base URL")
    sp_live.add_argument("--postgres-endpoint", help="PostgreSQL host:port (or URL; credentials are never logged)")
    sp_live.add_argument("--min-inotify-instances", type=int, default=256, help="Minimum recommended fs.inotify.max_user_instances")
    sp_live.add_argument("--timeout", type=float, default=5.0, help="Per-check network timeout in seconds")
    sp_live.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    results: List[CheckResult] = []
    if args.mode == "static":
        results.extend(check_artifact_integrity(args.package_dir, args.target_arch))
        results.extend(check_registry_and_overlay_pins(args.package_dir, args.overlay_dir, args.expected_registry))
        results.extend(check_certificates(args.certs))
        results.extend(check_enrollment_and_lease(args.enrollment_config, args.overlay_dir, args.lease_file))
        results.extend(check_network_manifests(args.overlay_dir, args.expected_relay_port))
    elif args.mode == "live":
        results.extend(
            run_live_checks(
                registry_url=args.registry_url,
                ca_bundle=args.ca_bundle,
                oidc_issuer=args.oidc_issuer,
                postgres_endpoint=args.postgres_endpoint,
                min_inotify_instances=args.min_inotify_instances,
                timeout_sec=args.timeout,
            )
        )
    else:
        return EXIT_USAGE

    output = format_json(args.mode, results) if args.json else format_human(results)
    print(output)
    return EXIT_OK if all(r.status != "ERROR" for r in results) else EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
