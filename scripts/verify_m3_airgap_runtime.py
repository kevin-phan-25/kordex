#!/usr/bin/env python3
"""Cryptographic offline artifact and OCI archive verifier for Kordex M3.

Security controls (remediating Event 307):
- Never trusts self-declared checksum manifests or archive filenames.
- Requires root-anchored customer trust verifying detached Ed25519 signatures on:
    1. The frozen six-image release lock (role='release-lock-signer').
    2. The separate supporting-image lock containing BOTH required supporting
       components ('trust-state' and 'replay-registry', role='release-lock-signer').
    3. The release verification manifest (role='release-lock-verifier') binding
       the exact lock digests, platform requirements, OS mirror metadata, K3s
       artifacts, adapter wheels, and attestation status.
- Inspects every declared OCI archive's actual oci-layout, index.json, image
  index / platform manifests, config blobs, and layer blobs, recomputing SHA-256
  digests and sizes directly from archive contents.
- Rejects reused/duplicate image digests across distinct components and rejects
  missing required platforms. Supports legitimate multi-image OCI archives by
  verifying each image descriptor independently.
- Emits an honest artifact verification status (ARTIFACTS_CRYPTOGRAPHICALLY_VERIFIED_OFFLINE)
  with platformAirGapQualified=False; static artifact verification never claims
  full platform air-gap runtime qualification.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import m3_customer_trust as customer_trust  # noqa: E402
import m3_host_inventory as host_inventory  # noqa: E402

REQUIRED_SIX_IMAGES = (
    "control-plane",
    "agent",
    "operator",
    "dashboard",
    "ansible-ee",
    "postgres",
)
REQUIRED_SUPPORTING_IMAGES = ("trust-state", "replay-registry")
DIGEST_IMAGE_RE = re.compile(r"^([a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?)/([a-z0-9._/-]+)@sha256:([a-f0-9]{64})$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
INDEX_MEDIA_TYPES = frozenset({
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
})
MANIFEST_MEDIA_TYPES = frozenset({
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
})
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


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise AirgapValidationError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


def _read_regular_no_follow(path: Path, limit: int = 16 * 1024 * 1024) -> bytes:
    if path.is_symlink():
        raise AirgapValidationError(f"air-gap artifact must not be a symlink: {path}")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size <= 0 or before.st_size > limit:
                raise AirgapValidationError(f"air-gap artifact is empty, oversized, or not a regular file: {path.name}")
            data = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise AirgapValidationError(f"air-gap artifact missing or unreadable: {path}") from exc
    if len(data) != before.st_size or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
    ):
        raise AirgapValidationError(f"air-gap artifact changed during verification: {path.name}")
    return data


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
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
    ):
        raise AirgapValidationError(f"air-gap artifact changed during verification: {path.name}")
    return digest.hexdigest()


def _safe_bundle_path(bundle_dir: Path, rel: str, section: str) -> Path:
    rel_p = Path(rel)
    if not rel or rel_p.is_absolute() or ".." in rel_p.parts:
        raise AirgapValidationError(f"{section}: invalid relative path {rel!r}")
    full = bundle_dir / rel_p
    if full.is_symlink():
        raise AirgapValidationError(f"{section}: symlink disallowed: {rel}")
    if not full.resolve(strict=False).is_relative_to(bundle_dir.resolve(strict=True)):
        raise AirgapValidationError(f"{section}: path escapes bundle root: {rel}")
    return full


def _parse_digest_lock(raw_bytes: bytes, label: str, *, expected_registry: str) -> dict[str, tuple[str, str]]:
    """Parse '<component>\\t<registry/repo@sha256:hex>' -> {component: (ref, digest_hex)}."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeError as exc:
        raise AirgapValidationError(f"{label} is not valid UTF-8") from exc
    entries: dict[str, tuple[str, str]] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 2:
            raise AirgapValidationError(f"{label}:{line_no}: expected '<component>\\t<image@sha256:...>'")
        name, ref = parts
        if name in entries:
            raise AirgapValidationError(f"{label}:{line_no}: duplicate component {name!r}")
        match = DIGEST_IMAGE_RE.fullmatch(ref)
        if match is None:
            raise AirgapValidationError(f"{label}:{line_no}: image ref must be registry/repo@sha256:<64hex>: {ref!r}")
        reg_host = match.group(1).split(":", 1)[0].lower()
        for pub in PUBLIC_REGISTRIES:
            if reg_host == pub or reg_host.endswith("." + pub):
                raise AirgapValidationError(f"{label}:{line_no}: air-gapped image cannot reference public registry {reg_host!r}")
        if match.group(1) != expected_registry:
            raise AirgapValidationError(
                f"{label}:{line_no}: image registry {match.group(1)!r} differs from inventory private registry {expected_registry!r}"
            )
        entries[name] = (ref, match.group(3))
    return entries


def inspect_oci_archive(archive_path: Path) -> dict[str, dict[str, object]]:
    """Inspect a real OCI layout tar archive and verify all manifests, platforms, configs, and layer blobs.

    Returns {top_level_digest_hex: {"platforms": sorted_platforms, "archive": archive_path.name, "mediaType": ...}}.
    Supports legitimate multi-image OCI archives by validating every top-level manifest descriptor independently.
    """
    if archive_path.is_symlink() or not archive_path.is_file():
        raise AirgapValidationError(f"OCI archive missing or unsafe: {archive_path}")

    members_by_name: dict[str, tarfile.TarInfo] = {}
    try:
        with tarfile.open(archive_path, mode="r:*") as tf:
            for member in tf.getmembers():
                norm = member.name.lstrip("./")
                if not norm:
                    continue
                if member.name.startswith("/") or ".." in Path(norm).parts:
                    raise AirgapValidationError(f"OCI archive {archive_path.name} contains path traversal: {member.name}")
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise AirgapValidationError(f"OCI archive {archive_path.name} contains unsafe non-regular entry: {member.name}")
                if member.isdir():
                    continue
                if not member.isfile():
                    raise AirgapValidationError(f"OCI archive {archive_path.name} contains unsupported entry: {member.name}")
                if norm in members_by_name:
                    raise AirgapValidationError(f"OCI archive {archive_path.name} contains duplicate entry: {norm}")
                members_by_name[norm] = member

            def read_tar_member(name: str, limit: int = 16 * 1024 * 1024) -> bytes:
                info = members_by_name.get(name)
                if info is None:
                    raise AirgapValidationError(f"OCI archive {archive_path.name} missing required member: {name}")
                if info.size > limit:
                    raise AirgapValidationError(f"OCI archive {archive_path.name} member exceeds limit: {name}")
                fh = tf.extractfile(info)
                if fh is None:
                    raise AirgapValidationError(f"OCI archive {archive_path.name} unreadable member: {name}")
                return fh.read()

            def verify_blob(descriptor: dict[str, object], label: str) -> bytes | None:
                dig = str(descriptor.get("digest", ""))
                size = descriptor.get("size")
                if not dig.startswith("sha256:") or not SHA256_RE.fullmatch(dig.removeprefix("sha256:")) or type(size) is not int or size < 0:
                    raise AirgapValidationError(f"OCI archive {archive_path.name}: malformed {label} descriptor")
                hex_dig = dig.removeprefix("sha256:")
                blob_name = f"blobs/sha256/{hex_dig}"
                info = members_by_name.get(blob_name)
                if info is None:
                    raise AirgapValidationError(f"OCI archive {archive_path.name} missing {label} blob {blob_name}")
                if info.size != size:
                    raise AirgapValidationError(
                        f"OCI archive {archive_path.name} {label} blob size mismatch for {hex_dig}: {info.size} != {size}"
                    )
                fh = tf.extractfile(info)
                if fh is None:
                    raise AirgapValidationError(f"OCI archive {archive_path.name} unreadable blob {blob_name}")
                h = hashlib.sha256()
                buf = bytearray() if size <= 4 * 1024 * 1024 else None
                while chunk := fh.read(1024 * 1024):
                    h.update(chunk)
                    if buf is not None:
                        buf.extend(chunk)
                if h.hexdigest() != hex_dig:
                    raise AirgapValidationError(
                        f"OCI archive {archive_path.name} {label} SHA-256 mismatch: expected {hex_dig}, got {h.hexdigest()}"
                    )
                return bytes(buf) if buf is not None else None

            def verify_single_manifest(manifest_doc: dict[str, object], expected_platform: str | None) -> str:
                cfg_desc = manifest_doc.get("config")
                layers = manifest_doc.get("layers")
                if not isinstance(cfg_desc, dict) or not isinstance(layers, list) or not layers:
                    raise AirgapValidationError(f"OCI archive {archive_path.name}: manifest missing config or layers")
                cfg_bytes = verify_blob(cfg_desc, "config")
                if cfg_bytes is None:
                    raise AirgapValidationError(f"OCI archive {archive_path.name}: config blob too large")
                cfg = json.loads(cfg_bytes.decode("utf-8"), object_pairs_hook=_unique_object)
                os_name = str(cfg.get("os", ""))
                arch = str(cfg.get("architecture", ""))
                if not os_name or not arch:
                    raise AirgapValidationError(f"OCI archive {archive_path.name}: config missing os/architecture")
                platform = f"{os_name}/{arch}"
                if expected_platform is not None and platform != expected_platform:
                    raise AirgapValidationError(
                        f"OCI archive {archive_path.name}: platform manifest mismatch ({platform} != {expected_platform})"
                    )
                for idx, layer in enumerate(layers):
                    if not isinstance(layer, dict):
                        raise AirgapValidationError(f"OCI archive {archive_path.name}: malformed layer {idx}")
                    verify_blob(layer, f"layer[{idx}]")
                return platform

            layout = json.loads(read_tar_member("oci-layout", 4096).decode("utf-8"), object_pairs_hook=_unique_object)
            if not isinstance(layout, dict) or layout.get("imageLayoutVersion") != "1.0.0":
                raise AirgapValidationError(f"OCI archive {archive_path.name}: invalid oci-layout")

            index_doc = json.loads(read_tar_member("index.json", 4 * 1024 * 1024).decode("utf-8"), object_pairs_hook=_unique_object)
            top_manifests = index_doc.get("manifests")
            if not isinstance(top_manifests, list) or not top_manifests:
                raise AirgapValidationError(f"OCI archive {archive_path.name}: index.json has no manifests")

            verified_images: dict[str, dict[str, object]] = {}
            for entry in top_manifests:
                if not isinstance(entry, dict):
                    raise AirgapValidationError(f"OCI archive {archive_path.name}: malformed index manifest entry")
                blob = verify_blob(entry, "top-level manifest")
                if blob is None:
                    raise AirgapValidationError(f"OCI archive {archive_path.name}: manifest blob oversized")
                top_hex = str(entry["digest"]).removeprefix("sha256:")
                doc = json.loads(blob.decode("utf-8"), object_pairs_hook=_unique_object)
                media_type = str(doc.get("mediaType") or entry.get("mediaType") or "")
                platforms: set[str] = set()
                if media_type in INDEX_MEDIA_TYPES or ("manifests" in doc and "layers" not in doc):
                    children = doc.get("manifests")
                    if not isinstance(children, list) or not children:
                        raise AirgapValidationError(f"OCI archive {archive_path.name}: image index has no child manifests")
                    for child in children:
                        if not isinstance(child, dict):
                            raise AirgapValidationError(f"OCI archive {archive_path.name}: malformed child manifest")
                        plat_obj = child.get("platform")
                        exp_plat = None
                        if isinstance(plat_obj, dict) and plat_obj.get("os") and plat_obj.get("architecture"):
                            if plat_obj.get("os") == "unknown" or plat_obj.get("architecture") == "unknown":
                                # Skip attestation/provenance descriptor if present in multi-arch index.
                                verify_blob(child, "attestation-manifest")
                                continue
                            exp_plat = f"{plat_obj['os']}/{plat_obj['architecture']}"
                        child_blob = verify_blob(child, "platform-manifest")
                        if child_blob is None:
                            raise AirgapValidationError(f"OCI archive {archive_path.name}: child manifest oversized")
                        child_doc = json.loads(child_blob.decode("utf-8"), object_pairs_hook=_unique_object)
                        platforms.add(verify_single_manifest(child_doc, exp_plat))
                elif media_type in MANIFEST_MEDIA_TYPES or ("config" in doc and "layers" in doc):
                    platforms.add(verify_single_manifest(doc, None))
                else:
                    raise AirgapValidationError(f"OCI archive {archive_path.name}: unsupported OCI mediaType {media_type!r}")
                if not platforms:
                    raise AirgapValidationError(f"OCI archive {archive_path.name}: image {top_hex} resolved no platforms")
                verified_images[top_hex] = {
                    "platforms": sorted(platforms),
                    "archive": archive_path.name,
                    "mediaType": media_type,
                }
            return verified_images
    except (tarfile.TarError, UnicodeError, json.JSONDecodeError, OSError) as exc:
        if isinstance(exc, AirgapValidationError):
            raise
        raise AirgapValidationError(f"failed inspecting OCI archive {archive_path.name}: {exc}") from exc


def validate_airgap_bundle(
    bundle_dir: Path,
    inventory_path: Path,
    *,
    trust_doc: dict[str, object],
    trust_digest: str,
    now: dt.datetime | None = None,
) -> dict[str, object]:
    """Cryptographically verify signed release locks, verified release evidence, and actual OCI archives."""
    if bundle_dir.is_symlink() or not bundle_dir.is_dir():
        raise AirgapValidationError(f"bundle directory must be a real directory: {bundle_dir}")

    current = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    try:
        customer_trust.validate_document(trust_doc, now=current)
        expected_trust_digest = hashlib.sha256(customer_trust.canonical_json(trust_doc)).hexdigest()
        if trust_digest != expected_trust_digest:
            raise AirgapValidationError("verified customer trust digest mismatch")
        lock_signing = trust_doc.get("releaseLockSigning")
        lock_verifying = trust_doc.get("releaseLockVerification")
        if not isinstance(lock_signing, dict) or not isinstance(lock_verifying, dict):
            raise AirgapValidationError("customer trust must configure releaseLockSigning and releaseLockVerification roles")
        signer_pub, signer_fp = customer_trust.authorized_key(
            trust_doc, str(lock_signing["signerIdentity"]), "release-lock-signer", now=current
        )
        verifier_pub, verifier_fp = customer_trust.authorized_key(
            trust_doc, str(lock_verifying["verifierIdentity"]), "release-lock-verifier", now=current
        )
    except customer_trust.TrustError as exc:
        raise AirgapValidationError(f"root-anchored release trust validation failed: {exc}") from exc

    inv_doc, inv_summary = host_inventory.load_inventory(inventory_path, require_disposable=False)
    if not inv_summary["airGapped"]:
        raise AirgapValidationError("air-gap validation requires an inventory with airGapped=true")
    expected_registry = str(inv_doc["artifactSources"]["ociRegistry"])  # type: ignore[index]
    inv_arches = {f"linux/{h['architecture']}" for h in inv_doc["hosts"]}  # type: ignore[index]

    manifest_path = _safe_bundle_path(bundle_dir, "airgap-manifest.json", "manifest")
    manifest_raw = _read_regular_no_follow(manifest_path, 2 * 1024 * 1024)
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AirgapValidationError("airgap-manifest.json is malformed JSON") from exc

    required_keys = {
        "schemaVersion",
        "sixImageLockFile",
        "sixImageLockSignatureFile",
        "supportingImageLockFile",
        "supportingImageLockSignatureFile",
        "releaseEvidenceFile",
        "releaseEvidenceSignatureFile",
        "ociArchives",
        "k3sArtifacts",
        "osMirrorMetadata",
        "adapterWheels",
        "trustRoots",
    }
    if not isinstance(manifest, dict) or not required_keys.issubset(manifest) or manifest.get("schemaVersion") != 1:
        raise AirgapValidationError("airgap-manifest.json is incomplete; signed locks and verified release evidence are required")

    # 1. Verify signed six-image lock (frozen 6-image M3 contract).
    six_lock_bytes = _read_regular_no_follow(_safe_bundle_path(bundle_dir, str(manifest["sixImageLockFile"]), "sixImageLock"))
    six_lock_sig = _read_regular_no_follow(_safe_bundle_path(bundle_dir, str(manifest["sixImageLockSignatureFile"]), "sixImageLockSig"), 128)
    try:
        customer_trust.verify_signature(six_lock_bytes, six_lock_sig, signer_pub)
    except customer_trust.TrustError as exc:
        raise AirgapValidationError("six-image release lock Ed25519 signature verification failed") from exc
    six_images = _parse_digest_lock(six_lock_bytes, "sixImageLock", expected_registry=expected_registry)
    if set(six_images) != set(REQUIRED_SIX_IMAGES):
        raise AirgapValidationError(
            f"six-image M3 qualification lock must contain exactly {sorted(REQUIRED_SIX_IMAGES)}, got {sorted(six_images)}"
        )

    # 2. Verify signed supporting-image lock containing BOTH required supporting services.
    sup_lock_bytes = _read_regular_no_follow(_safe_bundle_path(bundle_dir, str(manifest["supportingImageLockFile"]), "supportingImageLock"))
    sup_lock_sig = _read_regular_no_follow(_safe_bundle_path(bundle_dir, str(manifest["supportingImageLockSignatureFile"]), "supportingImageLockSig"), 128)
    try:
        customer_trust.verify_signature(sup_lock_bytes, sup_lock_sig, signer_pub)
    except customer_trust.TrustError as exc:
        raise AirgapValidationError("supporting-image release lock Ed25519 signature verification failed") from exc
    supporting_images = _parse_digest_lock(sup_lock_bytes, "supportingImageLock", expected_registry=expected_registry)
    if set(supporting_images) != set(REQUIRED_SUPPORTING_IMAGES):
        raise AirgapValidationError(
            f"supporting-image lock must contain BOTH required components {sorted(REQUIRED_SUPPORTING_IMAGES)}, got {sorted(supporting_images)}"
        )

    # 3. Verify signed release verification evidence (role='release-lock-verifier').
    ev_bytes = _read_regular_no_follow(_safe_bundle_path(bundle_dir, str(manifest["releaseEvidenceFile"]), "releaseEvidence"))
    ev_sig = _read_regular_no_follow(_safe_bundle_path(bundle_dir, str(manifest["releaseEvidenceSignatureFile"]), "releaseEvidenceSig"), 128)
    try:
        customer_trust.verify_signature(ev_bytes, ev_sig, verifier_pub)
    except customer_trust.TrustError as exc:
        raise AirgapValidationError("release verification evidence Ed25519 signature verification failed") from exc
    try:
        release_ev = json.loads(ev_bytes.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AirgapValidationError("release evidence file is malformed JSON") from exc
    if not isinstance(release_ev, dict) or ev_bytes != customer_trust.canonical_json(release_ev):
        raise AirgapValidationError("release evidence file must be canonical JSON")
    if (
        release_ev.get("schemaVersion") != 1
        or release_ev.get("attestationVerified") is not True
        or release_ev.get("trustConfigurationSha256") != trust_digest
        or release_ev.get("sixImageLockSha256") != hashlib.sha256(six_lock_bytes).hexdigest()
        or release_ev.get("supportingImageLockSha256") != hashlib.sha256(sup_lock_bytes).hexdigest()
        or release_ev.get("osFamily") != inv_summary["osFamily"]
    ):
        raise AirgapValidationError("signed release evidence does not match locks, trust digest, or inventory OS family")
    verified_at = customer_trust.parse_time(str(release_ev.get("verifiedAt", "")), "releaseEvidence.verifiedAt")
    if verified_at > current + dt.timedelta(minutes=2) or current - verified_at > dt.timedelta(days=30):
        raise AirgapValidationError("signed release evidence is stale or future-dated")
    expected_platforms = release_ev.get("expectedPlatforms")
    if not isinstance(expected_platforms, list) or not expected_platforms or not all(isinstance(p, str) for p in expected_platforms):
        raise AirgapValidationError("signed release evidence missing expectedPlatforms")
    required_platforms = set(expected_platforms) | inv_arches

    # 4. Require ALL 8 image digests (6 core + 2 supporting) to be globally distinct!
    all_required: dict[str, str] = {}
    for comp, (_, dig) in six_images.items():
        all_required[comp] = dig
    for comp, (_, dig) in supporting_images.items():
        all_required[comp] = dig
    if len(set(all_required.values())) != len(REQUIRED_SIX_IMAGES) + len(REQUIRED_SUPPORTING_IMAGES):
        raise AirgapValidationError("all 6 core and 2 supporting image components must have distinct immutable digests")

    # 5. Inspect ACTUAL OCI archive contents (never trust filenames or duplicate archive paths!).
    oci_list = manifest["ociArchives"]
    if not isinstance(oci_list, list) or not oci_list:
        raise AirgapValidationError("ociArchives must list at least one OCI archive")
    seen_archive_paths: set[str] = set()
    verified_oci_digests: dict[str, dict[str, object]] = {}
    for row in oci_list:
        if not isinstance(row, dict):
            raise AirgapValidationError("ociArchives entry must be an object")
        rel = str(row.get("path", ""))
        expected_sha = str(row.get("sha256", ""))
        if not SHA256_RE.fullmatch(expected_sha):
            raise AirgapValidationError(f"ociArchives: invalid archive sha256 for {rel!r}")
        if rel in seen_archive_paths:
            raise AirgapValidationError(f"ociArchives: duplicate archive path {rel!r} rejected")
        seen_archive_paths.add(rel)
        full = _safe_bundle_path(bundle_dir, rel, "ociArchives")
        actual_archive_sha = _sha256_regular_no_follow(full)
        if actual_archive_sha != expected_sha:
            raise AirgapValidationError(f"ociArchives: archive SHA-256 mismatch for {rel}")
        inspected = inspect_oci_archive(full)
        for digest_hex, meta in inspected.items():
            if digest_hex in verified_oci_digests:
                # Merge platforms if split archives carry different platforms for same image, otherwise keep verified.
                existing_plats = set(verified_oci_digests[digest_hex]["platforms"])  # type: ignore[arg-type]
                existing_plats.update(meta["platforms"])  # type: ignore[arg-type]
                verified_oci_digests[digest_hex]["platforms"] = sorted(existing_plats)
            else:
                verified_oci_digests[digest_hex] = dict(meta)

    # Every single one of the 8 distinct required component digests must be verified in OCI archives
    # WITH every required platform manifest!
    verified_component_map: dict[str, dict[str, object]] = {}
    for comp, dig in sorted(all_required.items()):
        meta = verified_oci_digests.get(dig)
        if meta is None:
            raise AirgapValidationError(
                f"required component {comp!r} digest sha256:{dig} was not found in any verified OCI archive"
            )
        found_plats = set(meta["platforms"])  # type: ignore[arg-type]
        missing_plats = sorted(required_platforms - found_plats)
        if missing_plats:
            raise AirgapValidationError(
                f"required component {comp!r} missing platform manifest(s) {missing_plats} (found {sorted(found_plats)})"
            )
        verified_component_map[comp] = {"digest": f"sha256:{dig}", "platforms": sorted(found_plats), "archive": meta["archive"]}

    # 6. Verify K3s artifacts, OS mirror metadata, adapter wheels, and trust roots against signed release evidence!
    def verify_signed_artifact_section(section: str, items: object, expected_map_key: str, *, min_count: int) -> list[str]:
        expected_digests = release_ev.get(expected_map_key)
        if not isinstance(expected_digests, dict) or len(expected_digests) < min_count:
            raise AirgapValidationError(f"signed release evidence missing {expected_map_key}")
        if not isinstance(items, list) or len(items) < min_count:
            raise AirgapValidationError(f"{section} must contain at least {min_count} verified artifact(s)")
        observed: dict[str, str] = {}
        for row in items:
            if not isinstance(row, dict):
                raise AirgapValidationError(f"{section}: item must be an object")
            rel = str(row.get("path", ""))
            declared_sha = str(row.get("sha256", ""))
            if not SHA256_RE.fullmatch(declared_sha) or rel in observed:
                raise AirgapValidationError(f"{section}: invalid or duplicate entry {rel!r}")
            full = _safe_bundle_path(bundle_dir, rel, section)
            actual = _sha256_regular_no_follow(full)
            if actual != declared_sha:
                raise AirgapValidationError(f"{section}: SHA-256 mismatch for {rel}")
            observed[rel] = actual
        if observed != expected_digests:
            raise AirgapValidationError(f"{section}: bundle files/digests do not match signed release evidence {expected_map_key}")
        return sorted(observed)

    k3s_files = verify_signed_artifact_section("k3sArtifacts", manifest["k3sArtifacts"], "k3sArtifacts", min_count=2)
    mirror_files = verify_signed_artifact_section("osMirrorMetadata", manifest["osMirrorMetadata"], "osMirrorMetadata", min_count=1)
    wheel_files = verify_signed_artifact_section("adapterWheels", manifest["adapterWheels"], "adapterWheels", min_count=2)
    root_files = verify_signed_artifact_section("trustRoots", manifest["trustRoots"], "trustRoots", min_count=1)

    return {
        "status": "ARTIFACTS_CRYPTOGRAPHICALLY_VERIFIED_OFFLINE",
        "offlineRuntimeExecuted": False,
        "platformAirGapQualified": False,
        "inventoryId": inv_summary["inventoryId"],
        "osFamily": inv_summary["osFamily"],
        "privateRegistry": expected_registry,
        "releaseLockSignerFingerprint": signer_fp,
        "releaseLockVerifierFingerprint": verifier_fp,
        "sixImageLockComponents": sorted(six_images),
        "supportingImageComponents": sorted(supporting_images),
        "verifiedComponents": verified_component_map,
        "ociArchiveCount": len(seen_archive_paths),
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
    parser.add_argument("--trust-config", type=Path, required=True)
    parser.add_argument("--trust-signature", type=Path, required=True)
    parser.add_argument("--trust-root", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        trust_doc, trust_digest = customer_trust.load_signed_trust_candidate(
            config_path=args.trust_config,
            signature_path=args.trust_signature,
            root_path=args.trust_root,
            require_root_owned=False,
        )
        report = validate_airgap_bundle(args.bundle_dir, args.inventory, trust_doc=trust_doc, trust_digest=trust_digest)
    except (AirgapValidationError, host_inventory.InventoryError, customer_trust.TrustError) as exc:
        print(json.dumps({"status": "BLOCKED", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
