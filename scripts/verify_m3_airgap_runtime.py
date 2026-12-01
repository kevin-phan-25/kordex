#!/usr/bin/env python3
"""Offline and air-gapped runtime bundle validator for Kordex M3.

Verifies that a complete disconnected Kordex deployment bundle has zero public internet
dependencies, preserves the six-image M3 qualification lock separately from supporting
services (trust-state, replay-registry), validates digest-pinned private registry refs,
offline OCI archives, K3s air-gap artifacts, OS package mirror metadata, trust roots,
and reproducible Python adapter wheels.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import m3_host_inventory as host_inventory  # noqa: E402

REQUIRED_SIX_IMAGES = (
    "control-plane",
    "agent",
    "operator",
    "dashboard",
    "ansible-ee",
    "postgres",
)
ALLOWED_SUPPORTING_IMAGES = frozenset({"trust-state", "replay-registry"})
DIGEST_IMAGE_RE = re.compile(r"^([a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?)/([a-z0-9._/-]+)@sha256:([a-f0-9]{64})$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
PUBLIC_REGISTRIES = (
    "docker.io",
    "index.docker.io",
    "registry-1.docker.io",
    "ghcr.io",
    "gcr.io",
    "quay.io",
    "registry.k8s.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
)


class AirgapValidationError(ValueError):
    """Raised when an offline/air-gapped runtime bundle fails closed."""


def _sha256_regular_no_follow(path: Path, limit: int = 16 * 1024 * 1024 * 1024) -> str:
    if path.is_symlink():
        raise AirgapValidationError(f"air-gap bundle artifact must not be a symlink: {path}")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size <= 0 or before.st_size > limit:
                raise AirgapValidationError(f"air-gap artifact is empty, oversized, or not a regular file: {path.name}")
            digest = hashlib.sha256()
            seen = 0
            while chunk := stream.read(1024 * 1024):
                seen += len(chunk)
                digest.update(chunk)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise AirgapValidationError(f"air-gap artifact missing or unreadable: {path}") from exc
    if seen != before.st_size or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise AirgapValidationError(f"air-gap artifact changed during verification: {path.name}")
    return digest.hexdigest()


def _parse_digest_lock(path: Path, *, expected_registry: str) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise AirgapValidationError(f"digest lock file is missing or unsafe: {path}")
    entries: dict[str, str] = {}
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 2:
            raise AirgapValidationError(f"{path.name}:{line_no}: expected '<component>\\t<image@sha256:...>'")
        name, ref = parts
        if name in entries:
            raise AirgapValidationError(f"{path.name}:{line_no}: duplicate component {name!r}")
        match = DIGEST_IMAGE_RE.fullmatch(ref)
        if match is None:
            raise AirgapValidationError(f"{path.name}:{line_no}: image ref must be immutable registry/repo@sha256:<64hex>: {ref!r}")
        reg_host = match.group(1).split(":", 1)[0].lower()
        for pub in PUBLIC_REGISTRIES:
            if reg_host == pub or reg_host.endswith("." + pub):
                raise AirgapValidationError(f"{path.name}:{line_no}: air-gapped image cannot reference public registry {reg_host!r}")
        if match.group(1) != expected_registry:
            raise AirgapValidationError(
                f"{path.name}:{line_no}: image registry {match.group(1)!r} differs from inventory private registry {expected_registry!r}"
            )
        entries[name] = ref
    return entries


def validate_airgap_bundle(bundle_dir: Path, inventory_path: Path) -> dict[str, object]:
    """Validate a complete disconnected Kordex M3 runtime bundle with zero network calls."""
    if bundle_dir.is_symlink() or not bundle_dir.is_dir():
        raise AirgapValidationError(f"bundle directory must be a real directory: {bundle_dir}")

    inv_doc, inv_summary = host_inventory.load_inventory(inventory_path, require_disposable=False)
    if not inv_summary["airGapped"]:
        raise AirgapValidationError("air-gap validation requires an inventory with airGapped=true")
    expected_registry = str(inv_doc["artifactSources"]["ociRegistry"])  # type: ignore[index]

    manifest_path = bundle_dir / "airgap-manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise AirgapValidationError("airgap-manifest.json is missing from bundle")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AirgapValidationError("airgap-manifest.json is malformed JSON") from exc

    required_keys = {
        "schemaVersion",
        "sixImageLockFile",
        "supportingImageLockFile",
        "ociArchives",
        "k3sArtifacts",
        "osMirrorMetadata",
        "adapterWheels",
        "trustRoots",
    }
    if not isinstance(manifest, dict) or not required_keys.issubset(manifest) or manifest.get("schemaVersion") != 1:
        raise AirgapValidationError("airgap-manifest.json is incomplete or unsupported")

    # 1. Verify exact 6-image M3 qualification lock (never altered by supporting services!).
    six_lock_path = bundle_dir / str(manifest["sixImageLockFile"])
    six_images = _parse_digest_lock(six_lock_path, expected_registry=expected_registry)
    if set(six_images) != set(REQUIRED_SIX_IMAGES):
        raise AirgapValidationError(
            f"six-image M3 qualification lock must contain exactly {sorted(REQUIRED_SIX_IMAGES)}, got {sorted(six_images)}"
        )

    # 2. Verify separate supporting-image lock (trust-state, replay-registry).
    support_lock_path = bundle_dir / str(manifest["supportingImageLockFile"])
    supporting_images = _parse_digest_lock(support_lock_path, expected_registry=expected_registry)
    if not supporting_images or not set(supporting_images).issubset(ALLOWED_SUPPORTING_IMAGES):
        raise AirgapValidationError(
            f"supporting-image lock may only reference {sorted(ALLOWED_SUPPORTING_IMAGES)}, got {sorted(supporting_images)}"
        )

    # 3. Verify all declared offline files exist with exact SHA-256 checksums and safe relative paths.
    verified_files = 0

    def verify_file_map(section: str, items: object, *, min_count: int = 1) -> list[str]:
        nonlocal verified_files
        if not isinstance(items, list) or len(items) < min_count:
            raise AirgapValidationError(f"{section} must contain at least {min_count} verified artifact(s)")
        names: list[str] = []
        for row in items:
            if not isinstance(row, dict):
                raise AirgapValidationError(f"{section}: item must be an object")
            rel = str(row.get("path", ""))
            expected_sha = str(row.get("sha256", ""))
            rel_p = Path(rel)
            if not rel or rel_p.is_absolute() or ".." in rel_p.parts or not SHA256_RE.fullmatch(expected_sha):
                raise AirgapValidationError(f"{section}: invalid relative path or sha256: {row!r}")
            full = bundle_dir / rel_p
            if not full.resolve(strict=False).is_relative_to(bundle_dir.resolve(strict=True)):
                raise AirgapValidationError(f"{section}: artifact escapes bundle root: {rel}")
            actual = _sha256_regular_no_follow(full)
            if actual != expected_sha:
                raise AirgapValidationError(f"{section}: SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual}")
            verified_files += 1
            names.append(rel)
        return names

    oci_files = verify_file_map("ociArchives", manifest["ociArchives"], min_count=len(REQUIRED_SIX_IMAGES))
    k3s_files = verify_file_map("k3sArtifacts", manifest["k3sArtifacts"], min_count=2)
    mirror_files = verify_file_map("osMirrorMetadata", manifest["osMirrorMetadata"], min_count=1)
    wheel_files = verify_file_map("adapterWheels", manifest["adapterWheels"], min_count=2)
    root_files = verify_file_map("trustRoots", manifest["trustRoots"], min_count=1)

    return {
        "status": "VERIFIED_OFFLINE",
        "inventoryId": inv_summary["inventoryId"],
        "osFamily": inv_summary["osFamily"],
        "privateRegistry": expected_registry,
        "sixImageLockComponents": sorted(six_images),
        "supportingImageComponents": sorted(supporting_images),
        "verifiedArtifactCount": verified_files,
        "ociArchiveCount": len(oci_files),
        "k3sArtifactCount": len(k3s_files),
        "osMirrorMetadataCount": len(mirror_files),
        "adapterWheelCount": len(wheel_files),
        "trustRootCount": len(root_files),
        "publicInternetRequired": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = validate_airgap_bundle(args.bundle_dir, args.inventory)
    except (AirgapValidationError, host_inventory.InventoryError) as exc:
        print(json.dumps({"status": "BLOCKED", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
