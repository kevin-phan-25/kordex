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
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:
    from .kordex_safe_diag import sanitize_text as _sanitize_diagnostic_text
except ImportError:  # direct execution from an extracted customer tools directory
    from kordex_safe_diag import sanitize_text as _sanitize_diagnostic_text

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
MAX_OIDC_DISCOVERY_BYTES = 1024 * 1024
IMAGE_REF_RE = re.compile(
    r"(?P<registry>[a-zA-Z0-9.-]+(?::\d+)?)/(?P<repo>[a-zA-Z0-9._/-]+)(?::(?P<tag>[a-zA-Z0-9._-]+))?(?:@(?P<digest>sha256:[0-9a-f]{64}))?"
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow path redirects only; preflight probes must not leave their endpoint origin."""

    @staticmethod
    def _origin(url: str) -> Tuple[str, str, int]:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        return scheme, host, port

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old_scheme, old_host, old_port = self._origin(req.full_url)
        new_scheme, new_host, new_port = self._origin(newurl)
        if (not old_host or old_scheme != new_scheme or old_host != new_host or old_port != new_port):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _safe_urlopen(url: str, *, timeout: float, context: Optional[ssl.SSLContext] = None):
    handlers: List[Any] = [_SameOriginRedirectHandler()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers).open(url, timeout=timeout)

def redact_text(value: str, extra_canaries: Sequence[str] = ()) -> str:
    """Use the shared diagnostic sanitizer for all preflight result text."""
    return _sanitize_diagnostic_text(value, extra_secrets=extra_canaries)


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


def _safe_package_path(package_dir: Path, relative_path: Any) -> Path:
    """Resolve a manifest path without permitting absolute, traversal, or symlink escapes."""
    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        raise ValueError("manifest path must be a non-empty relative string")
    if "\\" in relative_path:
        raise ValueError("manifest path must use normalized POSIX separators")
    posix_path = PurePosixPath(relative_path)
    windows_path = PureWindowsPath(relative_path)
    if posix_path.is_absolute() or windows_path.is_absolute() or windows_path.drive:
        raise ValueError("manifest path must be relative")
    if any(part in ("..", ".") for part in posix_path.parts) or not posix_path.parts:
        raise ValueError("manifest path must not contain traversal or empty components")
    if package_dir.is_symlink():
        raise ValueError("package directory must not be a symlink")
    root = package_dir.resolve(strict=True)
    candidate = root
    for part in posix_path.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError("manifest path must not traverse symlinks")
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("manifest path escapes the package directory") from exc
    return resolved


def _inspect_tar_archive(
    archive_path: Path,
    *,
    required_files: Sequence[str] = (),
    chart_layout: bool = False,
    max_members: int = 10000,
    max_uncompressed: int = 128 * 1024 * 1024,
) -> Tuple[bool, str]:
    """Inspect tar paths and structure without extracting untrusted archive data."""
    try:
        if archive_path.is_symlink() or archive_path.stat().st_size > max_uncompressed:
            return False, "archive is a symlink or exceeds compressed-size limit"
    except OSError:
        return False, "archive cannot be inspected"
    seen: set[str] = set()
    regular: set[str] = set()
    total_size = 0
    member_count = 0
    try:
        with tarfile.open(archive_path, "r:*") as archive:
            for member in archive:
                member_count += 1
                name = member.name
                path = PurePosixPath(name)
                normalized = path.as_posix()
                windows_path = PureWindowsPath(name)
                if (not name or "\x00" in name or "\\" in name or path.is_absolute()
                        or windows_path.is_absolute() or windows_path.drive
                        or any(part in ("..", ".") for part in path.parts)
                        or normalized in seen or member.issym() or member.islnk()):
                    return False, "unsafe or duplicate archive member path/link"
                seen.add(normalized)
                if member.isfile():
                    regular.add(normalized)
                    total_size += max(member.size, 0)
                elif not member.isdir():
                    return False, "unsupported archive member type"
                if member_count > max_members or total_size > max_uncompressed:
                    return False, "archive exceeds member or expanded-size limit"
    except (OSError, tarfile.TarError):
        return False, "archive cannot be read as a tar archive"

    missing = [item for item in required_files if item not in regular]
    if chart_layout:
        chart_files = {PurePosixPath(item) for item in regular}
        has_chart = any(item.name == "Chart.yaml" for item in chart_files)
        has_values = any(item.name == "values.yaml" for item in chart_files)
        has_templates = any("templates" in item.parts[:-1] for item in chart_files)
        if not (has_chart and has_values and has_templates):
            missing.extend(name for name, ok in (
                ("Chart.yaml", has_chart), ("values.yaml", has_values), ("templates/", has_templates)
            ) if not ok)
    if missing:
        return False, "archive missing required files: " + ", ".join(missing)
    return True, f"members={member_count} uncompressed_bytes={total_size}"


def _load_package_manifest(package_dir: Path) -> Tuple[Optional[Dict[str, Any]], Optional[Path], Optional[str]]:
    """Load either the validator schema or the official Community release manifest."""
    try:
        custom_path = _safe_package_path(package_dir, "manifest.json")
        release_path = _safe_package_path(package_dir, "release-manifest.json")
    except (OSError, ValueError) as exc:
        return None, None, str(exc)
    if custom_path.is_symlink() or release_path.is_symlink():
        return None, None, "manifest must not be a symlink"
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
            "image": row.get("image") or "",
            "digest": row.get("digest") or "",
            "ociPath": row.get("ociPath") or row.get("candidateArchive") or "",
            "archiveSha256": row.get("candidateArchiveSha256") or "",
        })
    component_charts = [row.get("helmChart") for row in components if row.get("helmChart") is not None]
    installer_charts = installers.get("helmCharts")
    if (not isinstance(installer_charts, list) or not installer_charts
            or any(not isinstance(path, str) or not path for path in installer_charts)
            or len(set(installer_charts)) != len(installer_charts)
            or installer_charts != component_charts):
        return None, manifest_path, "official release manifest Helm chart list does not match component chart paths"
    architecture = raw.get("architecture")
    if not isinstance(architecture, str) or not architecture.strip():
        return None, manifest_path, "official release manifest lacks architecture"
    kustomize_package = installers.get("kustomize")
    hub_kustomize_package = installers.get("hubKustomize")
    if (not isinstance(kustomize_package, str) or not kustomize_package.strip()
            or not isinstance(hub_kustomize_package, str) or not hub_kustomize_package.strip()):
        return None, manifest_path, "official release manifest lacks a Kustomize or Hub Kustomize installer archive"
    normalized = dict(raw)
    normalized["sourceIdentity"] = raw.get("sourceRevision")
    normalized["architectures"] = [architecture]
    normalized["images"] = images
    normalized["requiredSqlFiles"] = ["tools/postgres-runtime-grants.sql"]
    normalized["requiredBootstrapHelpers"] = ["tools/seed_agent_identity_secret.py"]
    normalized["helmCharts"] = installer_charts
    normalized["kustomizePackage"] = kustomize_package
    normalized["hubKustomizePackage"] = hub_kustomize_package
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


def _extract_network_policy_pod_selector(raw: str) -> Optional[Dict[str, str]]:
    """Read only spec.podSelector.matchLabels; None means unsupported or malformed."""
    lines = raw.splitlines()
    spec_index = next(
        (i for i, line in enumerate(lines) if re.match(r"^spec:\s*(?:#.*)?$", line)),
        None,
    )
    if spec_index is None:
        return None
    spec_indent = len(lines[spec_index]) - len(lines[spec_index].lstrip(" "))
    spec_child_indent: Optional[int] = None
    for index in range(spec_index + 1, len(lines)):
        line = lines[index]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= spec_indent:
            break
        if spec_child_indent is None:
            spec_child_indent = indent
        if indent != spec_child_indent:
            continue
        selector_match = re.match(r"^\s*podSelector:\s*(.*?)\s*(?:#.*)?$", line)
        if not selector_match:
            continue
        inline = selector_match.group(1).strip()
        if inline == "{}":
            return {}
        if inline:
            inline_match = re.fullmatch(r"\{(.*)\}", inline)
            if not inline_match:
                return None
            labels: Dict[str, str] = {}
            for pair in inline_match.group(1).split(","):
                key, separator, value = pair.partition(":")
                if not separator or not key.strip() or not value.strip():
                    return None
                labels[key.strip().strip("'\"")] = value.strip().strip("'\"")
            return labels

        selector_indent = indent
        children: List[Tuple[int, str]] = []
        for label_index in range(index + 1, len(lines)):
            label_line = lines[label_index]
            if not label_line.strip() or label_line.lstrip().startswith("#"):
                continue
            label_indent = len(label_line) - len(label_line.lstrip(" "))
            if label_indent <= selector_indent:
                break
            children.append((label_indent, label_line))
        if not children:
            return {}
        child_indent = min(child[0] for child in children)
        direct_children = [line.strip() for child_level, line in children if child_level == child_indent]
        if len(direct_children) != 1 or not direct_children[0].startswith("matchLabels:"):
            return None
        label_header = re.match(r"^\s*matchLabels:\s*(.*?)\s*$", next(
            line for child_level, line in children if child_level == child_indent
        ))
        if not label_header:
            return None
        inline_labels = label_header.group(1).strip()
        if inline_labels == "{}":
            return {}
        if inline_labels:
            inline_map = re.fullmatch(r"\{(.*)\}", inline_labels)
            if not inline_map:
                return None
            labels: Dict[str, str] = {}
            for pair in inline_map.group(1).split(","):
                key, separator, value = pair.partition(":")
                if not separator or not key.strip() or not value.strip():
                    return None
                labels[key.strip().strip("'\"")] = value.strip().strip("'\"")
            return labels
        return _extract_k8s_labels_block(
            "\n".join(lines[index + 1:]),
            r"^(?P<indent>\s*)matchLabels:\s*$",
        )
    return None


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
    supported_archs = manifest.get("architectures")
    if (not isinstance(supported_archs, list) or not supported_archs
            or any(not isinstance(item, str) or not item for item in supported_archs)):
        results.append(CheckResult(
            check_id="artifact.architecture", domain="artifact", status="ERROR",
            summary="Manifest has no valid supported architecture list",
            expected="A non-empty list of supported platform identifiers",
            actual="missing or invalid architectures",
            action="Regenerate the customer package with explicit architecture metadata",
            file=str(manifest_path),
        ))
    elif target_arch not in supported_archs:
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
    try:
        sums_path = _safe_package_path(package_dir, "SHA256SUMS")
    except (OSError, ValueError):
        sums_path = package_dir / "SHA256SUMS"
    if sums_path.is_file() and not sums_path.is_symlink():
        bad_checksums: List[str] = []
        checked = 0
        covered_paths: set[str] = set()
        package_root = package_dir.resolve(strict=True)
        manifest_rel = manifest_path.resolve(strict=True).relative_to(package_root).as_posix()
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                bad_checksums.append(f"malformed line: {line[:40]}")
                continue
            expected_hex, rel_path = parts[0].strip(), parts[1].strip().lstrip("*")
            if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hex):
                bad_checksums.append("invalid SHA-256 digest entry")
                continue
            try:
                target_file = _safe_package_path(package_dir, rel_path)
            except (OSError, ValueError):
                bad_checksums.append("unsafe checksum path")
                continue
            if not target_file.is_file():
                bad_checksums.append(f"missing file: {rel_path}")
                continue
            normalized_path = target_file.relative_to(package_root).as_posix()
            if normalized_path in covered_paths:
                bad_checksums.append(f"duplicate checksum entry for {normalized_path}")
                continue
            covered_paths.add(normalized_path)
            actual_hex = _sha256_file(target_file)
            if actual_hex != expected_hex.lower():
                bad_checksums.append(f"digest mismatch for {rel_path}")
            checked += 1
        if not checked:
            bad_checksums.append("checksum manifest contains no file entries")

        package_files: set[str] = set()
        for path in package_root.rglob("*"):
            if path.is_symlink():
                bad_checksums.append("package contains a symlinked file or directory")
                continue
            if path.is_file():
                relative = path.relative_to(package_root).as_posix()
                if relative != "SHA256SUMS":
                    package_files.add(relative)
        for relative in sorted(package_files - covered_paths):
            bad_checksums.append(f"file is not covered by SHA256SUMS: {relative}")

        # Official package manifests carry a second file map. Verify it against
        # the extracted package and require it to cover every payload file
        # except the manifest itself and SHA256SUMS.
        if manifest_path.name == "release-manifest.json":
            declared_files = manifest.get("files")
            if not isinstance(declared_files, dict):
                bad_checksums.append("release manifest files map is missing or invalid")
            else:
                declared_paths: set[str] = set()
                for relative, expected_hex in declared_files.items():
                    try:
                        target_file = _safe_package_path(package_dir, relative)
                    except (OSError, ValueError):
                        bad_checksums.append("release manifest contains an unsafe file path")
                        continue
                    normalized_path = target_file.relative_to(package_root).as_posix()
                    declared_paths.add(normalized_path)
                    if not re.fullmatch(r"[0-9a-fA-F]{64}", str(expected_hex)) or not target_file.is_file():
                        bad_checksums.append(f"release manifest file entry is invalid: {normalized_path}")
                        continue
                    if _sha256_file(target_file) != str(expected_hex).lower():
                        bad_checksums.append(f"release manifest file digest mismatch: {normalized_path}")
                expected_declared = package_files - {manifest_rel}
                if declared_paths != expected_declared:
                    bad_checksums.append("release manifest files map does not cover the exact package payload")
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
    required_sql = manifest.get("requiredSqlFiles")
    if required_sql is None:
        required_sql = ["sql/postgres-runtime-grants.sql"]
    if not isinstance(required_sql, list) or not required_sql:
        required_sql = [None]
    for rel in required_sql:
        try:
            p = _safe_package_path(package_dir, rel)
            valid_path = True
        except (OSError, ValueError):
            p = package_dir
            valid_path = False
        if not valid_path or not p.is_file() or p.stat().st_size == 0:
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
    required_helpers = manifest.get("requiredBootstrapHelpers")
    if required_helpers is None:
        required_helpers = ["bin/kordex-bootstrap"]
    if not isinstance(required_helpers, list) or not required_helpers:
        required_helpers = [None]
    for rel in required_helpers:
        try:
            p = _safe_package_path(package_dir, rel)
            valid_path = True
        except (OSError, ValueError):
            p = package_dir
            valid_path = False
        if not valid_path or not p.is_file() or p.stat().st_size == 0:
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
    images = manifest.get("images")
    if not isinstance(images, list) or any(not isinstance(img, dict) for img in images):
        results.append(CheckResult(
            check_id="artifact.images.present", domain="artifact", status="ERROR",
            summary="Manifest image list is missing or malformed",
            expected="A non-empty list of image metadata objects",
            actual="missing or invalid images field",
            action="Regenerate the customer package with the complete image manifest",
            file=str(manifest_path),
        ))
        images = []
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
        try:
            oci_path = _safe_package_path(package_dir, oci_rel)
            valid_oci_path = True
        except (OSError, ValueError):
            oci_path = package_dir
            valid_oci_path = False
        if not valid_oci_path or not oci_path.exists():
            results.append(CheckResult(
                check_id="artifact.oci.payload", domain="artifact", status="ERROR",
                summary=f"Missing OCI payload for image {name}: {oci_rel}",
                expected=f"OCI archive or layout directory at {oci_rel}", actual="missing",
                action="Include all required OCI image archives in the offline bundle before installation",
                file=str(oci_path),
            ))
        elif oci_path.is_dir():
            try:
                idx = _safe_package_path(package_dir, f"{oci_rel}/index.json")
            except (OSError, ValueError):
                results.append(CheckResult(
                    check_id="artifact.oci.index", domain="artifact", status="ERROR",
                    summary=f"OCI index path is unsafe for {name}",
                    expected="index.json within the verified OCI package directory",
                    actual="unsafe package path",
                    action="Re-export the OCI layout into the package without symlinks or path traversal",
                    file=str(oci_path),
                ))
                continue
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
            raw_manifests = idx_data.get("manifests")
            idx_digests = [m.get("digest") for m in raw_manifests if isinstance(m, dict)] if isinstance(raw_manifests, list) else []
            if not idx_digests:
                results.append(CheckResult(
                    check_id="artifact.oci.index", domain="artifact", status="ERROR",
                    summary=f"OCI index has no usable image manifests for {name}",
                    expected="Non-empty OCI manifests list with digest entries",
                    actual="empty or invalid manifests list",
                    action="Re-export the OCI layout with its image manifest descriptor",
                    file=str(idx),
                ))
            elif digest and digest not in idx_digests:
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
    helm_charts = manifest.get("helmCharts")
    if helm_charts is not None and (not isinstance(helm_charts, list) or not helm_charts):
        helm_charts = [None]
    for chart_rel in helm_charts or []:
        try:
            chart_path = _safe_package_path(package_dir, chart_rel)
            valid = chart_path.is_file() and chart_path.stat().st_size > 0
        except (OSError, ValueError):
            chart_path = package_dir
            valid = False
        results.append(CheckResult(
            check_id="artifact.helm.release_chart", domain="artifact",
            status="PASS" if valid else "ERROR",
            summary="Versioned Helm chart archive is present" if valid else "Release manifest references a missing or empty Helm chart archive",
            expected="Non-empty chart archive at the path recorded by the release manifest",
            actual="present" if valid else "missing or empty",
            action="Regenerate the installer from the same source-pinned release package",
            file=str(chart_path),
        ))
        if valid:
            chart_ok, chart_actual = _inspect_tar_archive(chart_path, chart_layout=True)
            results.append(CheckResult(
                check_id="artifact.helm.archive_structure", domain="artifact",
                status="PASS" if chart_ok else "ERROR",
                summary="Helm chart archive is readable and structurally complete" if chart_ok else "Helm chart archive is unsafe or incomplete",
                expected="Safe tar archive with Chart.yaml, values.yaml and templates/",
                actual=chart_actual,
                action="Rebuild and re-checksum the Helm chart archive",
                file=str(chart_path),
            ))
    kustomize_rel = manifest.get("kustomizePackage")
    if kustomize_rel:
        try:
            kustomize_archive = _safe_package_path(package_dir, kustomize_rel)
            valid = kustomize_archive.is_file() and kustomize_archive.stat().st_size > 0
        except (OSError, ValueError):
            kustomize_archive = package_dir
            valid = False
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
            archive_ok, actual = _inspect_tar_archive(kustomize_archive, required_files=sorted(required_members))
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

    hub_kustomize_rel = manifest.get("hubKustomizePackage")
    if hub_kustomize_rel:
        try:
            hub_kustomize_archive = _safe_package_path(package_dir, hub_kustomize_rel)
            hub_archive_valid = hub_kustomize_archive.is_file() and hub_kustomize_archive.stat().st_size > 0
        except (OSError, ValueError):
            hub_kustomize_archive = package_dir
            hub_archive_valid = False
        results.append(CheckResult(
            check_id="artifact.kustomize.hub_release_archive", domain="artifact",
            status="PASS" if hub_archive_valid else "ERROR",
            summary="Versioned Hub Kustomize installer archive is present" if hub_archive_valid else "Release manifest references a missing or empty Hub Kustomize archive",
            expected="Non-empty Hub Kustomize archive at the path recorded by the release manifest",
            actual="present" if hub_archive_valid else "missing or empty",
            action="Regenerate the installer from the same source-pinned release package",
            file=str(hub_kustomize_archive),
        ))
        if hub_archive_valid:
            hub_required = [
                "hub/overlays/self-hosted/kustomization.yaml",
                "hub/tools/postgres-runtime-grants.sql",
            ]
            hub_archive_ok, hub_actual = _inspect_tar_archive(
                hub_kustomize_archive, required_files=hub_required
            )
            results.append(CheckResult(
                check_id="artifact.kustomize.hub_archive_structure", domain="artifact",
                status="PASS" if hub_archive_ok else "ERROR",
                summary="Hub Kustomize archive has required customer files and safe paths" if hub_archive_ok else "Hub Kustomize archive is incomplete, oversized, or contains unsafe paths",
                expected="Hub self-hosted overlay and runtime-grants SQL, no links or path traversal, at most 10,000 files and 128 MiB expanded",
                actual=hub_actual,
                action="Regenerate and re-checksum the source-pinned Hub Kustomize archive",
                file=str(hub_kustomize_archive),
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


def _kustomize_image_entries(text: str) -> List[Tuple[str, str]]:
    """Pair Kustomize images[].newName with its sibling digest field."""
    lines = text.splitlines()
    entries: List[Tuple[str, str]] = []
    for index, line in enumerate(lines):
        header = re.match(r"^(?P<indent> *)images:\s*(?:#.*)?$", line)
        if not header:
            continue
        block_indent = len(header.group("indent"))
        item_indent: Optional[int] = None
        current: Dict[str, str] = {}

        def flush() -> None:
            repo = current.get("newName") or current.get("name") or ""
            if repo:
                entries.append((repo, current.get("digest", "")))

        for item_line in lines[index + 1:]:
            if not item_line.strip() or item_line.lstrip().startswith("#"):
                continue
            indent = len(item_line) - len(item_line.lstrip(" "))
            if indent < block_indent or (
                indent == block_indent and not item_line.lstrip().startswith("-")
            ):
                break
            item = re.match(r"^(?P<indent> *)-\s*(?P<key>name|newName|digest|newTag):\s*(?P<value>.*?)\s*$", item_line)
            if item:
                this_item_indent = len(item.group("indent"))
                if item_indent is None:
                    item_indent = this_item_indent
                if this_item_indent == item_indent and current:
                    flush()
                    current = {}
                if this_item_indent == item_indent:
                    current[item.group("key")] = item.group("value").strip("'\"")
                continue
            value = re.match(r"^\s+(?P<key>name|newName|digest|newTag):\s*(?P<value>.*?)\s*$", item_line)
            if value and item_indent is not None:
                current[value.group("key")] = value.group("value").strip("'\"")
        if current:
            flush()
    return entries


def _image_matches_component(repo: str, component: str, expected_image: str = "") -> bool:
    repo_leaf = repo.rsplit("/", 1)[-1].lower()
    expected_leaf = expected_image.split("@", 1)[0].rsplit("/", 1)[-1].lower()
    component_leaf = component.rsplit("/", 1)[-1].lower()
    candidates = {component_leaf}
    if not component_leaf.startswith("kordex-"):
        candidates.add("kordex-" + component_leaf)
    if expected_leaf:
        candidates.add(expected_leaf)
    return repo_leaf in candidates


def check_registry_and_overlay_pins(
    package_dir: Path,
    overlay_dir: Optional[Path],
    expected_registry: Optional[str],
) -> List[CheckResult]:
    results: List[CheckResult] = []
    manifest, _, _ = _load_package_manifest(package_dir)
    expected_digests: Dict[str, Tuple[str, str]] = {}
    if isinstance(manifest, dict):
        for img in manifest.get("images") or []:
            if isinstance(img, dict) and img.get("name") and img.get("digest"):
                expected_digests[str(img["name"])] = (str(img["digest"]), str(img.get("image") or ""))

    scan_dirs: List[Path] = []
    if overlay_dir is not None:
        if overlay_dir.is_dir():
            scan_dirs.append(overlay_dir)
        else:
            results.append(CheckResult(
                check_id="registry.overlay.exists", domain="registry", status="ERROR",
                summary="Explicit deployment overlay is missing or not a directory",
                expected="An existing extracted deployment overlay directory",
                actual="missing or invalid overlay directory",
                action="Provide the exact extracted customer overlay used for installation",
                file=str(overlay_dir),
            ))
    else:
        for candidate in (package_dir / "kustomize", package_dir / "charts" / "kordex"):
            if candidate.is_dir():
                scan_dirs.append(candidate)

    expected_host = ""
    if expected_registry:
        expected_host = expected_registry.split("/")[0].split(":")[0].strip()

    stale_ip_hits: List[Tuple[str, str]] = []
    digest_mismatches: List[Tuple[str, str, str, str]] = []
    seen_image_pins: set[str] = set()

    if not scan_dirs and expected_registry:
        results.append(CheckResult(
            check_id="registry.overlay.exists", domain="registry", status="ERROR",
            summary="No supported deployment overlay or chart directory was available to inspect",
            expected="At least one exact extracted Kustomize overlay or Helm chart directory",
            actual="no scan directories",
            action="Extract and provide the deployment overlay used by the installer",
            file=str(package_dir),
        ))

    for root in scan_dirs:
        for path in _collect_text_files(root, (".yaml", ".yml", ".json")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for line in text.splitlines():
                # Detect stale registry IPs when expected_registry is set
                registry_context = bool(re.search(r"(?i)(?:image|registry|oci|mirror)", line))
                if expected_registry and registry_context:
                    for ip_str in IPV4_RE.findall(line):
                        try:
                            ip_obj = ipaddress.ip_address(ip_str)
                        except ValueError:
                            continue
                        if ip_str != expected_host and not ip_obj.is_loopback:
                            stale_ip_hits.append((str(path), ip_str))
                # Check ordinary Kubernetes image fields. Kustomize image
                # remaps are paired separately because digest is a sibling key.
                if not re.search(r"(?i)(?:^|[\s,{])['\"]?image['\"]?\s*:", line):
                    continue
                for m in IMAGE_REF_RE.finditer(line):
                    repo = m.group("repo")
                    digest = m.group("digest")
                    for img_name, (want_digest, expected_image) in expected_digests.items():
                        if _image_matches_component(repo, img_name, expected_image):
                            seen_image_pins.add(img_name)
                            if not digest:
                                digest_mismatches.append((str(path), img_name, want_digest, "unpinned (no @sha256 digest)"))
                            elif digest != want_digest:
                                digest_mismatches.append((str(path), img_name, want_digest, digest))
            if path.name in ("kustomization.yaml", "kustomization.yml"):
                for repo, digest in _kustomize_image_entries(text):
                    if expected_registry:
                        for ip_str in IPV4_RE.findall(repo):
                            try:
                                ip_obj = ipaddress.ip_address(ip_str)
                            except ValueError:
                                continue
                            if ip_str != expected_host and not ip_obj.is_loopback:
                                stale_ip_hits.append((str(path), ip_str))
                    for img_name, (want_digest, expected_image) in expected_digests.items():
                        if _image_matches_component(repo, img_name, expected_image):
                            seen_image_pins.add(img_name)
                            if not DIGEST_RE.fullmatch(digest):
                                digest_mismatches.append((str(path), img_name, want_digest, "unpinned (missing sibling digest)"))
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
    elif expected_digests and seen_image_pins:
        results.append(
            CheckResult(
                check_id="registry.image_digest_pin",
                domain="registry",
                status="PASS",
                summary="Overlay/chart image digest pins match manifest.json",
            )
        )
    elif expected_digests:
        results.append(CheckResult(
            check_id="registry.image_digest_pin", domain="registry", status="ERROR",
            summary="No image digest references were found in the supplied deployment overlay",
            expected="At least one image reference matching a packaged component digest",
            actual="zero matching image references scanned",
            action="Provide the exact rendered overlay or chart directory and pin its image references",
            file=str(overlay_dir or package_dir),
        ))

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
        if lease_path is not None:
            results.append(CheckResult(
                check_id="enrollment.protected_lease_conflict", domain="enrollment", status="ERROR",
                summary="A Lease snapshot cannot be checked without an enrollment identity",
                expected="Both enrollment configuration and the explicitly requested Lease snapshot",
                actual="enrollment configuration missing",
                action="Provide authoritative enrollment state with the Lease snapshot or omit the optional Lease check",
                file=str(lease_path),
            ))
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
    raw_registration_id = cfg.get("registrationId", cfg.get("clusterId"))
    if not isinstance(raw_registration_id, str) or not raw_registration_id.strip():
        malformed.append("registrationId|clusterId")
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

    reg_id = raw_registration_id.strip() if isinstance(raw_registration_id, str) else ""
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
    if lease_path is not None:
        if not lease_path.is_file() or lease_path.is_symlink():
            results.append(
                CheckResult(
                    check_id="enrollment.protected_lease_conflict", domain="enrollment", status="ERROR",
                    summary="Explicit protected Lease snapshot is missing, unreadable, or a symlink",
                    expected="An existing regular Lease snapshot file",
                    actual="missing or unsafe Lease snapshot",
                    action="Provide the authoritative Lease snapshot; do not infer that the Lease is absent",
                    file=str(lease_path),
                )
            )
        else:
            try:
                lease_text = lease_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                results.append(CheckResult(
                    check_id="enrollment.protected_lease_conflict", domain="enrollment", status="ERROR",
                    summary="Explicit protected Lease snapshot cannot be read",
                    expected="Readable Lease snapshot file",
                    actual="read failed",
                    action="Provide a readable authoritative Lease snapshot",
                    file=str(lease_path),
                ))
                return results
            docs = _parse_simple_yaml_docs(lease_text)
            lease_doc = next((d for d in docs if d.get("kind") == "Lease"), None)
            holder = ""
            ann_reg = ""
            if lease_doc and isinstance(lease_doc.get("spec"), dict):
                raw_holder = lease_doc["spec"].get("holderIdentity")
                holder = raw_holder.strip() if isinstance(raw_holder, str) else ""
            if lease_doc and isinstance(lease_doc.get("metadata"), dict):
                annotations = lease_doc["metadata"].get("annotations")
                if isinstance(annotations, dict):
                    raw_annotation = annotations.get("kordex.io/registration-id")
                    ann_reg = raw_annotation.strip() if isinstance(raw_annotation, str) else ""
            if not ann_reg:
                annotation_match = re.search(
                    r"(?m)^\s*kordex\.io/registration-id:\s*['\"]?([^\s'\"#]+)['\"]?\s*(?:#.*)?$",
                    lease_text,
                )
                if annotation_match:
                    ann_reg = annotation_match.group(1).strip()
            holder_tokens = set(re.split(r"[/\s:@=]", holder)) if holder else set()
            reference_present = bool(ann_reg or holder)
            annotation_match = not ann_reg or ann_reg == reg_id
            holder_match = not holder or holder == reg_id or reg_id in holder_tokens
            valid_lease = bool(lease_doc and reg_id and reference_present and annotation_match and holder_match)
            results.append(CheckResult(
                check_id="enrollment.protected_lease_conflict", domain="enrollment",
                status="PASS" if valid_lease else "ERROR",
                summary="Protected connection Lease matches target registration identity" if valid_lease
                        else "Protected connection Lease is malformed, unbound, or references a different registration identity",
                expected="An exact registration identity reference with no conflicting holder/annotation values",
                actual="matching reference present" if valid_lease else "missing or mismatching Lease identity reference",
                action="Do not delete or manually edit the protected Lease; use supported recovery or authorized retirement",
                file=str(lease_path),
            ))

    return results


def check_network_manifests(overlay_dir: Optional[Path], expected_relay_port: Optional[int] = None) -> List[CheckResult]:
    results: List[CheckResult] = []
    if not overlay_dir or not overlay_dir.exists():
        return results

    workload_labels: List[Tuple[str, Dict[str, str]]] = []
    netpols: List[Tuple[str, str, Optional[Dict[str, str]]]] = []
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
                if path.name.endswith((".patch.yaml", ".patch.yml")):
                    results.append(CheckResult(
                        check_id="network.netpol_selector", domain="network", status="WARN",
                        summary=f"NetworkPolicy patch {name} is partial and requires rendered-manifest validation",
                        expected="Validate spec.podSelector on the fully rendered NetworkPolicy",
                        actual="Kustomize strategic-merge patch does not contain the complete policy",
                        action="Run preflight against the rendered deployment before installation",
                        file=str(path),
                    ))
                    continue
                match_labels: Optional[Dict[str, str]] = None
                if "_raw" in doc:
                    match_labels = _extract_network_policy_pod_selector(raw)
                else:
                    spec = doc.get("spec") or {}
                    selector = spec.get("podSelector") if isinstance(spec, dict) else None
                    if isinstance(selector, dict):
                        if not selector:
                            match_labels = {}
                        elif set(selector) == {"matchLabels"} and isinstance(selector["matchLabels"], dict):
                            match_labels = selector["matchLabels"]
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
        if selector is None:
            results.append(CheckResult(
                check_id="network.netpol_selector", domain="network", status="ERROR",
                summary=f"NetworkPolicy {np_name} podSelector is missing, malformed, or uses unsupported matchExpressions",
                expected="A parseable spec.podSelector with supported matchLabels or an explicit empty selector",
                actual="selector could not be safely interpreted",
                action="Use a supported matchLabels selector and provide the complete extracted overlay",
                file=np_file,
            ))
            continue
        if not selector:
            results.append(CheckResult(
                check_id="network.netpol_selector", domain="network", status="PASS",
                summary=f"NetworkPolicy {np_name} has an empty podSelector that selects all namespace pods",
                file=np_file,
            ))
            continue
        if not workload_labels:
            results.append(CheckResult(
                check_id="network.netpol_selector", domain="network", status="WARN",
                summary=f"NetworkPolicy {np_name} selector could not be compared because no workload labels were found",
                expected=f"At least one workload matching {selector}",
                actual="0 workloads inspected",
                action="Provide the complete extracted overlay so policy selectors can be checked against workload templates",
                file=np_file,
            ))
            continue
        matched = False
        for _, wlabels in workload_labels:
            if all(wlabels.get(k) == v for k, v in selector.items()):
                matched = True
                break
        if not matched:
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
    ca_bundle_valid = True
    if ca_bundle:
        try:
            if ca_bundle.is_symlink() or not ca_bundle.is_file() or not os.access(ca_bundle, os.R_OK):
                raise OSError("missing, unreadable, or unsafe CA bundle")
            ssl_ctx.load_verify_locations(cafile=str(ca_bundle))
        except (OSError, ssl.SSLError) as exc:
            ca_bundle_valid = False
            results.append(CheckResult(
                check_id="live.tls.ca_bundle", domain="tls", status="ERROR",
                summary="Explicit CA bundle is missing, unreadable, or invalid",
                expected="A readable regular CA bundle file with valid certificates",
                actual=type(exc).__name__,
                action="Provide a valid customer CA bundle or omit the option to use the system trust store",
                file=str(ca_bundle),
            ))

    # 1. Registry DNS + TLS + /v2/ reachability
    if registry_url:
        raw_registry = registry_url if "://" in registry_url else f"https://{registry_url}"
        try:
            parsed_registry = urllib.parse.urlsplit(raw_registry)
            registry_host = parsed_registry.hostname or ""
            registry_port = parsed_registry.port or (443 if parsed_registry.scheme == "https" else 80)
            valid_registry = (
                parsed_registry.scheme in ("http", "https")
                and bool(registry_host)
                and not parsed_registry.username
                and not parsed_registry.password
                and 1 <= registry_port <= 65535
                and parsed_registry.path in ("", "/")
                and not parsed_registry.query
                and not parsed_registry.fragment
            )
        except ValueError:
            parsed_registry, registry_host, registry_port, valid_registry = None, "", 0, False
        if not valid_registry:
            results.append(CheckResult(
                check_id="live.registry.url", domain="registry", status="ERROR",
                summary="Registry URL is malformed or uses an unsupported scheme or credentials",
                expected="HTTP or HTTPS registry host and valid port, without URL user information",
                actual="invalid registry URL",
                action="Provide a host-only private registry endpoint and configure trust separately",
            ))
        elif parsed_registry.scheme == "https" and not ca_bundle_valid:
            results.append(CheckResult(
                check_id="live.registry.http", domain="registry", status="ERROR",
                summary="Registry TLS check was not attempted because the explicit CA bundle is invalid",
                expected="A valid explicit CA bundle before TLS connectivity checks",
                actual="CA validation failed",
                action="Correct the CA bundle and rerun the live preflight",
            ))
        else:
            try:
                socket.getaddrinfo(registry_host, registry_port)
                results.append(CheckResult(
                    check_id="live.registry.dns", domain="registry", status="PASS",
                    summary=f"Resolved registry host {registry_host}",
                ))
            except OSError as exc:
                results.append(CheckResult(
                    check_id="live.registry.dns", domain="registry", status="ERROR",
                    summary=f"Cannot resolve registry host {registry_host}",
                    expected=f"DNS resolution for {registry_host}",
                    actual=str(exc),
                    action="Verify DNS or /etc/hosts entry for the private registry",
                ))
            else:
                registry_authority = f"[{registry_host}]" if ":" in registry_host else registry_host
                v2_url = f"{parsed_registry.scheme}://{registry_authority}:{registry_port}/v2/"
                req = urllib.request.Request(v2_url, method="GET")
                try:
                    with _safe_urlopen(
                        req.full_url,
                        timeout=timeout_sec,
                        context=ssl_ctx if parsed_registry.scheme == "https" else None,
                    ) as resp:
                        results.append(CheckResult(
                            check_id="live.registry.http", domain="registry", status="PASS",
                            summary=f"Registry /v2/ reachable (HTTP {resp.status})",
                        ))
                except urllib.error.HTTPError as exc:
                    if exc.code in (200, 401):
                        results.append(CheckResult(
                            check_id="live.registry.http", domain="registry", status="PASS",
                            summary=f"Registry /v2/ reachable (HTTP {exc.code})",
                        ))
                    else:
                        results.append(CheckResult(
                            check_id="live.registry.http", domain="registry", status="ERROR",
                            summary=f"Registry /v2/ returned HTTP {exc.code}",
                            expected="HTTP 200 or 401 from OCI registry /v2/",
                            actual=f"HTTP {exc.code}",
                            action="Verify registry health and reverse proxy routing",
                        ))
                except Exception as exc:
                    results.append(CheckResult(
                        check_id="live.registry.http", domain="registry", status="ERROR",
                        summary=f"Registry connection/TLS check failed for {registry_host}:{registry_port}",
                        expected="Reachable registry with trusted TLS certificate",
                        actual=str(exc),
                        action="Verify registry port, firewall rules, and --ca-bundle trust chain",
                    ))

    # 2. OIDC discovery check
    if oidc_issuer:
        try:
            parsed_issuer = urllib.parse.urlsplit(oidc_issuer)
            valid_issuer = (
                parsed_issuer.scheme in ("http", "https")
                and bool(parsed_issuer.hostname)
                and not parsed_issuer.username
                and not parsed_issuer.password
                and not parsed_issuer.query
                and not parsed_issuer.fragment
            )
            # Accessing .port also validates malformed/non-numeric port syntax.
            _ = parsed_issuer.port
        except ValueError:
            parsed_issuer, valid_issuer = None, False
        if not valid_issuer:
            results.append(CheckResult(
                check_id="live.oidc.url", domain="network", status="ERROR",
                summary="OIDC issuer URL is malformed or uses an unsupported scheme or credentials",
                expected="HTTP or HTTPS issuer URL without user information, query, or fragment",
                actual="invalid OIDC issuer URL",
                action="Provide a browser/API issuer URL without embedded credentials",
            ))
        elif parsed_issuer.scheme == "https" and not ca_bundle_valid:
            results.append(CheckResult(
                check_id="live.oidc.discovery", domain="network", status="ERROR",
                summary="OIDC TLS check was not attempted because the explicit CA bundle is invalid",
                expected="A valid explicit CA bundle before TLS connectivity checks",
                actual="CA validation failed",
                action="Correct the CA bundle and rerun the live preflight",
            ))
        else:
            issuer_root = urllib.parse.urlunsplit((
                parsed_issuer.scheme, parsed_issuer.netloc, parsed_issuer.path.rstrip("/"), "", ""
            ))
            disc_url = issuer_root + "/.well-known/openid-configuration"
            try:
                with _safe_urlopen(
                    disc_url,
                    timeout=timeout_sec,
                    context=ssl_ctx if parsed_issuer.scheme == "https" else None,
                ) as resp:
                    raw = resp.read(MAX_OIDC_DISCOVERY_BYTES + 1)
                    if len(raw) > MAX_OIDC_DISCOVERY_BYTES:
                        raise ValueError("OIDC discovery response exceeds 1 MiB limit")
                    data = json.loads(raw.decode("utf-8"))
                    if isinstance(data, dict) and data.get("issuer") and data.get("jwks_uri"):
                        results.append(CheckResult(
                            check_id="live.oidc.discovery", domain="network", status="PASS",
                            summary="OIDC discovery document verified",
                        ))
                    else:
                        results.append(CheckResult(
                            check_id="live.oidc.discovery", domain="network", status="ERROR",
                            summary="OIDC discovery document missing issuer or jwks_uri",
                            expected="Valid OpenID Connect discovery JSON",
                            actual="missing required fields",
                            action="Verify OIDC issuer URL and Keycloak/IdP realm configuration",
                        ))
            except Exception as exc:
                results.append(CheckResult(
                    check_id="live.oidc.discovery", domain="network", status="ERROR",
                    summary="OIDC discovery check failed",
                    expected=f"HTTP 200 JSON from {disc_url}",
                    actual=str(exc),
                    action="Verify OIDC endpoint reachability and CA trust bundle",
                ))

    # 3. PostgreSQL TCP reachability (host:port only; never logs credentials)
    if postgres_endpoint:
        try:
            if "://" in postgres_endpoint:
                parsed_pg = urllib.parse.urlsplit(postgres_endpoint)
                if parsed_pg.scheme not in ("postgres", "postgresql"):
                    raise ValueError("unsupported scheme")
            else:
                parsed_pg = urllib.parse.urlsplit("//" + postgres_endpoint)
            pg_host = parsed_pg.hostname or ""
            pg_port = parsed_pg.port or 5432
            if not pg_host or not 1 <= pg_port <= 65535:
                raise ValueError("invalid host or port")
        except ValueError:
            results.append(CheckResult(
                check_id="live.postgres.endpoint", domain="network", status="ERROR",
                summary="PostgreSQL endpoint has invalid host, scheme, or port syntax",
                expected="Host:port, bracketed IPv6 host:port, or postgres:// URL with a valid port",
                actual="invalid PostgreSQL endpoint",
                action="Provide a valid PostgreSQL host and port without relying on an unparsed connection string",
            ))
        else:
            try:
                with socket.create_connection((pg_host, pg_port), timeout=timeout_sec):
                    results.append(CheckResult(
                        check_id="live.postgres.tcp", domain="network", status="PASS",
                        summary=f"PostgreSQL TCP endpoint {pg_host}:{pg_port} is reachable",
                    ))
            except OSError as exc:
                results.append(CheckResult(
                    check_id="live.postgres.tcp", domain="network", status="ERROR",
                    summary=f"Cannot connect to PostgreSQL endpoint {pg_host}:{pg_port}",
                    expected=f"TCP connectivity to {pg_host}:{pg_port}",
                    actual=str(exc),
                    action="Verify PostgreSQL service status, NetworkPolicies, and firewall rules",
                ))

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
