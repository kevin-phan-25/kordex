"""Fail-closed validation for owner-approved Community distribution evidence.

This verifies package contents and evidence bindings. It does not determine
legal rights, choose a license, or replace a protected human publication gate.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any


class ComplianceError(ValueError):
    """Raised when a Community distribution evidence packet is incomplete."""


PROFILE_SCOPES = {
    "A": {"application-image"},
    "B": {"application-image", "supporting-image"},
    "C": {"application-image"},
}
PROFILE_DISTRIBUTION_MODELS = {
    "A": {
        "applicationImages": "kordex-distributes",
        "supportingImages": "customer-pulls-upstream-by-digest",
        "customerManagedServices": ["Kubernetes", "network-and-ingress", "storage", "backups"],
    },
    "B": {
        "applicationImages": "kordex-distributes",
        "supportingImages": "per-exact-bundle-manifest",
        "customerManagedServices": [
            "air-gapped-Kubernetes", "private-registry", "DNS-and-time", "TLS-trust",
            "PostgreSQL-and-OIDC-unless-bundled", "storage", "backups",
        ],
    },
    "C": {
        "applicationImages": "kordex-distributes",
        "supportingImages": "customer-manages-PostgreSQL-OIDC-and-TLS",
        "customerManagedServices": [
            "PostgreSQL", "OIDC-provider", "TLS-and-PKI", "Kubernetes",
            "network-and-ingress", "storage", "backups",
        ],
    },
}
REQUIRED_DISTRIBUTION_FILES = {
    "LICENSE": "LICENSE",
    "NOTICE": "NOTICE",
    "THIRD_PARTY_NOTICES.md": "THIRD_PARTY_NOTICES.md",
    "SPDX-INVENTORY.json": "compliance/SPDX-INVENTORY.json",
    "CORRESPONDING-SOURCE-MANIFEST.json": "compliance/CORRESPONDING-SOURCE-MANIFEST.json",
    "COMPLIANCE-EVIDENCE.json": "compliance/COMPLIANCE-EVIDENCE.json",
}
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
SOURCE_SHA_RE = re.compile(r"^[a-f0-9]{40}$")
OCI_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
OCI_ARCHITECTURES = {"linux/amd64": "amd64", "linux/arm64": "arm64"}
OCI_ARCHIVE_MAX_BYTES = 16 * 1024 * 1024 * 1024
OCI_BLOB_MAX_BYTES = 8 * 1024 * 1024 * 1024
OCI_METADATA_MAX_BYTES = 16 * 1024 * 1024
OCI_LAYER_EXPANDED_SCAN_MAX_BYTES = 8 * 1024 * 1024 * 1024
SOURCE_ARCHIVE_MAX_BYTES = 2 * 1024 * 1024 * 1024
SOURCE_ARCHIVE_MAX_ENTRIES = 100_000
SOURCE_ARCHIVE_MAX_EXPANDED_BYTES = 8 * 1024 * 1024 * 1024


def _verify_source_delivery_archive(path: Path) -> None:
    """Require a real, bounded source archive rather than checksum-labeled bytes.

    The checksum binds the exact delivered archive. This structural check does
    not assert that upstream authorship or license obligations are legally met.
    Those remain separately reviewed inputs.
    """
    try:
        size = path.stat().st_size
        if size <= 0 or size > SOURCE_ARCHIVE_MAX_BYTES:
            raise ComplianceError("corresponding-source archive is empty or exceeds the size limit")
        if tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as archive:
                seen: set[str] = set()
                files = 0
                expanded = 0
                for member in archive:
                    name = member.name.rstrip("/") if member.isdir() else member.name
                    posix = PurePosixPath(name)
                    if (not name or "\\" in name or posix.is_absolute()
                            or posix.as_posix() != name
                            or any(part in {"", ".", ".."} for part in posix.parts)
                            or name in seen or not (member.isdir() or member.isfile())):
                        raise ComplianceError("corresponding-source archive has unsafe or duplicate entries")
                    seen.add(name)
                    if member.isfile():
                        files += 1
                        expanded += member.size
                        if member.size < 0 or expanded > SOURCE_ARCHIVE_MAX_EXPANDED_BYTES:
                            raise ComplianceError("corresponding-source archive exceeds expanded-size limit")
                    if len(seen) > SOURCE_ARCHIVE_MAX_ENTRIES:
                        raise ComplianceError("corresponding-source archive has too many entries")
                if files == 0:
                    raise ComplianceError("corresponding-source archive contains no source files")
            return
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                seen = set()
                files = 0
                expanded = 0
                for member in archive.infolist():
                    name = member.filename.rstrip("/") if member.is_dir() else member.filename
                    posix = PurePosixPath(name)
                    mode = member.external_attr >> 16
                    if (not name or "\\" in name or posix.is_absolute()
                            or posix.as_posix() != name
                            or any(part in {"", ".", ".."} for part in posix.parts)
                            or name in seen or (mode and (mode & 0o170000) not in {0, 0o040000, 0o100000})):
                        raise ComplianceError("corresponding-source archive has unsafe or duplicate entries")
                    seen.add(name)
                    if not member.is_dir():
                        files += 1
                        expanded += member.file_size
                        if (member.file_size < 0 or member.compress_size < 0
                                or expanded > SOURCE_ARCHIVE_MAX_EXPANDED_BYTES):
                            raise ComplianceError("corresponding-source archive exceeds expanded-size limit")
                    if len(seen) > SOURCE_ARCHIVE_MAX_ENTRIES:
                        raise ComplianceError("corresponding-source archive has too many entries")
                if files == 0:
                    raise ComplianceError("corresponding-source archive contains no source files")
            return
        raise ComplianceError("corresponding-source artifact is not a supported tar or zip source archive")
    except ComplianceError:
        raise
    except (OSError, tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
        raise ComplianceError("corresponding-source archive is malformed or unreadable") from exc


def _locked_supporting_image_bindings(image_lock_path: Path) -> dict[tuple[str, str], tuple[str, str, str]]:
    """Read exact locked index, platform-manifest, and config identities."""
    try:
        from kordex_quickstart import _verify_quickstart_image_lock_entry
    except ImportError:
        from scripts.kordex_quickstart import _verify_quickstart_image_lock_entry

    if image_lock_path.is_symlink() or not image_lock_path.is_file():
        raise ComplianceError("Quickstart image lock is missing or unsafe")
    lock = _read_json(image_lock_path, "Quickstart image lock")
    images = lock.get("images")
    if lock.get("schemaVersion") != 1 or not isinstance(images, dict) or set(images) != {"postgres", "keycloak", "edge"}:
        raise ComplianceError("Quickstart supporting-image lock is missing or incomplete")
    expected: dict[tuple[str, str], tuple[str, str, str]] = {}
    for component, image in images.items():
        reference = image.get("reference") if isinstance(image, dict) else None
        platforms = image.get("platforms") if isinstance(image, dict) else None
        if (not isinstance(reference, str) or reference.count("@") != 1
                or not isinstance(platforms, dict) or set(platforms) != {"linux/amd64", "linux/arm64"}):
            raise ComplianceError("Quickstart supporting-image lock has incomplete platform identities")
        index_digest = reference.rsplit("@", 1)[1]
        if not OCI_DIGEST_RE.fullmatch(index_digest):
            raise ComplianceError("Quickstart supporting-image lock has an invalid index digest")
        try:
            verified_chain = _verify_quickstart_image_lock_entry(image)
        except (TypeError, ValueError) as exc:
            raise ComplianceError("Quickstart supporting-image lock OCI digest chain is invalid") from exc
        if verified_chain.get("indexDigest") != index_digest:
            raise ComplianceError("Quickstart supporting-image lock index bytes differ from its immutable reference")
        for platform, row in platforms.items():
            manifest = row.get("manifestDigest") if isinstance(row, dict) else None
            config = row.get("configDigest") if isinstance(row, dict) else None
            if not isinstance(manifest, str) or not OCI_DIGEST_RE.fullmatch(manifest):
                raise ComplianceError("Quickstart supporting-image lock has an invalid platform manifest digest")
            if not isinstance(config, str) or not OCI_DIGEST_RE.fullmatch(config):
                raise ComplianceError("Quickstart supporting-image lock has an invalid config digest")
            verified_platform = verified_chain.get("platforms", {}).get(platform)
            if (not isinstance(verified_platform, dict)
                    or verified_platform.get("manifestDigest") != manifest
                    or verified_platform.get("configDigest") != config):
                raise ComplianceError("Quickstart supporting-image lock platform chain is inconsistent")
            expected[(component, platform)] = (reference, manifest, config)
    return expected


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ComplianceError("JSON object contains duplicate fields")
        value[key] = item
    return value


def _verify_supporting_oci_archive(path: Path, *, platform: str,
                                   platform_manifest_digest: str,
                                   config_digest: str,
                                   apk_virtual_package: dict[str, str] | None = None) -> None:
    """Verify the single-platform OCI archive graph against pinned scan evidence."""
    architecture = OCI_ARCHITECTURES.get(platform)
    if (architecture is None or not OCI_DIGEST_RE.fullmatch(platform_manifest_digest)
            or not OCI_DIGEST_RE.fullmatch(config_digest)):
        raise ComplianceError("supporting OCI archive platform or digest binding is invalid")
    try:
        if path.stat().st_size <= 0 or path.stat().st_size > OCI_ARCHIVE_MAX_BYTES:
            raise ComplianceError("supporting OCI archive is empty or exceeds the size limit")
        with tarfile.open(path, "r:*") as archive:
            members: dict[str, tarfile.TarInfo] = {}
            blob_names: set[str] = set()
            for member in archive:
                if len(members) >= 100_000:
                    raise ComplianceError("supporting OCI archive has too many entries")
                name = member.name.rstrip("/") if member.isdir() else member.name
                posix = PurePosixPath(name)
                if (not name or "\\" in name or posix.is_absolute()
                        or any(part in {"", ".", ".."} for part in posix.parts)
                        or name in members or not (member.isfile() or member.isdir())):
                    raise ComplianceError("supporting OCI archive contains an unsafe or duplicate entry")
                if name not in {"oci-layout", "index.json", "blobs", "blobs/sha256"}:
                    match = re.fullmatch(r"blobs/sha256/([a-f0-9]{64})", name)
                    if not match or not member.isfile():
                        raise ComplianceError("supporting OCI archive contains an entry outside its OCI layout")
                    blob_names.add(name)
                elif name in {"oci-layout", "index.json"} and not member.isfile():
                    raise ComplianceError("supporting OCI archive layout metadata is not a regular file")
                members[name] = member

            def read_metadata(name: str) -> bytes:
                member = members.get(name)
                if member is None or not member.isfile() or member.size > OCI_METADATA_MAX_BYTES:
                    raise ComplianceError(f"supporting OCI archive metadata is missing or oversized: {name}")
                stream = archive.extractfile(member)
                if stream is None:
                    raise ComplianceError(f"supporting OCI archive metadata is unreadable: {name}")
                raw = stream.read(OCI_METADATA_MAX_BYTES + 1)
                if len(raw) != member.size or len(raw) > OCI_METADATA_MAX_BYTES:
                    raise ComplianceError(f"supporting OCI archive metadata is truncated: {name}")
                return raw

            def read_blob(digest: str, expected_size: Any = None, *, limit: int) -> bytes:
                if not OCI_DIGEST_RE.fullmatch(digest):
                    raise ComplianceError("supporting OCI archive contains a malformed blob digest")
                name = f"blobs/sha256/{digest.removeprefix('sha256:')}"
                member = members.get(name)
                if (member is None or not member.isfile() or member.size > limit
                        or (expected_size is not None and expected_size != member.size)):
                    raise ComplianceError("supporting OCI archive is missing a bounded referenced blob")
                stream = archive.extractfile(member)
                if stream is None:
                    raise ComplianceError("supporting OCI archive blob is unreadable")
                if limit == OCI_METADATA_MAX_BYTES:
                    raw = stream.read(limit + 1)
                    if len(raw) != member.size or len(raw) > limit:
                        raise ComplianceError("supporting OCI archive metadata blob is truncated")
                else:
                    digest_state = hashlib.sha256()
                    size = 0
                    while chunk := stream.read(1024 * 1024):
                        size += len(chunk)
                        if size > limit:
                            raise ComplianceError("supporting OCI archive layer exceeds the size limit")
                        digest_state.update(chunk)
                    if size != member.size:
                        raise ComplianceError("supporting OCI archive layer is truncated")
                    if digest_state.hexdigest() != digest.removeprefix("sha256:"):
                        raise ComplianceError("supporting OCI archive layer digest mismatch")
                    return b""
                if hashlib.sha256(raw).hexdigest() != digest.removeprefix("sha256:"):
                    raise ComplianceError("supporting OCI archive blob digest mismatch")
                return raw

            layout = json.loads(read_metadata("oci-layout"), object_pairs_hook=_unique_json_object)
            index = json.loads(read_metadata("index.json"), object_pairs_hook=_unique_json_object)
            if (layout != {"imageLayoutVersion": "1.0.0"}
                    or index.get("schemaVersion") != 2
                    or index.get("mediaType") != "application/vnd.oci.image.index.v1+json"
                    or not isinstance(index.get("manifests"), list)
                    or len(index["manifests"]) != 1):
                raise ComplianceError("supporting OCI archive must contain one OCI image manifest")
            descriptor = index["manifests"][0]
            descriptor_platform = descriptor.get("platform") if isinstance(descriptor, dict) else None
            descriptor_size = descriptor.get("size") if isinstance(descriptor, dict) else None
            if (not isinstance(descriptor_platform, dict)
                    or descriptor_platform.get("os") != "linux"
                    or descriptor_platform.get("architecture") != architecture
                    or descriptor.get("digest") != platform_manifest_digest
                    or type(descriptor_size) is not int or descriptor_size <= 0
                    or descriptor.get("mediaType") != "application/vnd.oci.image.manifest.v1+json"):
                raise ComplianceError("supporting OCI archive image digest or platform differs from scan evidence")
            manifest_bytes = read_blob(platform_manifest_digest, descriptor_size, limit=OCI_METADATA_MAX_BYTES)
            manifest = json.loads(manifest_bytes, object_pairs_hook=_unique_json_object)
            if (manifest.get("schemaVersion") != 2
                    or manifest.get("mediaType") != "application/vnd.oci.image.manifest.v1+json"):
                raise ComplianceError("supporting OCI archive image manifest is invalid")
            config = manifest.get("config")
            layers = manifest.get("layers")
            config_size = config.get("size") if isinstance(config, dict) else None
            if (not isinstance(config, dict) or config.get("digest") != config_digest
                    or config.get("mediaType") != "application/vnd.oci.image.config.v1+json"
                    or type(config_size) is not int or config_size <= 0
                    or not isinstance(layers, list) or not layers):
                raise ComplianceError("supporting OCI archive config or filesystem layers are incomplete")
            config_bytes = read_blob(config_digest, config_size, limit=OCI_METADATA_MAX_BYTES)
            config_value = json.loads(config_bytes, object_pairs_hook=_unique_json_object)
            if config_value.get("os") != "linux" or config_value.get("architecture") != architecture:
                raise ComplianceError("supporting OCI archive config platform differs from scan evidence")
            referenced_blobs = {f"blobs/sha256/{platform_manifest_digest.removeprefix('sha256:')}",
                                f"blobs/sha256/{config_digest.removeprefix('sha256:')}"}
            apk_database: bytes | None = None
            apk_scan_expanded_bytes = 0
            apk_scan_entry_count = 0
            apk_database_path = ("lib", "apk", "db", "installed")
            apk_database_ancestors = {
                apk_database_path[:index] for index in range(len(apk_database_path))
            }
            for layer in layers:
                layer_size = layer.get("size") if isinstance(layer, dict) else None
                if (not isinstance(layer, dict) or not isinstance(layer.get("digest"), str)
                        or type(layer_size) is not int or layer_size < 0
                        or not isinstance(layer.get("mediaType"), str)
                        or not layer["mediaType"].startswith("application/vnd.oci.image.layer.v1.tar")):
                    raise ComplianceError("supporting OCI archive layer descriptor is malformed")
                read_blob(layer["digest"], layer_size, limit=OCI_BLOB_MAX_BYTES)
                referenced_blobs.add(f"blobs/sha256/{layer['digest'].removeprefix('sha256:')}")
                if apk_virtual_package is not None:
                    layer_member = members[f"blobs/sha256/{layer['digest'].removeprefix('sha256:')}"]
                    layer_stream = archive.extractfile(layer_member)
                    if layer_stream is None:
                        raise ComplianceError("supporting OCI layer cannot be reopened for APK metadata verification")
                    layer_apk_database: bytes | None = None
                    layer_replaces_database = False
                    layer_masks_lower_database = False
                    layer_non_directory_database_ancestors: set[tuple[str, ...]] = set()
                    seen_apk_sensitive_paths: set[tuple[str, ...]] = set()
                    with tarfile.open(fileobj=layer_stream, mode="r|*") as layer_tar:
                        for layer_entry in layer_tar:
                            apk_scan_entry_count += 1
                            apk_scan_expanded_bytes += max(layer_entry.size, 0)
                            if (apk_scan_entry_count > 100_000
                                    or apk_scan_expanded_bytes > OCI_LAYER_EXPANDED_SCAN_MAX_BYTES):
                                raise ComplianceError("supporting OCI layer exceeds APK metadata scan limits")
                            raw_layer_path = layer_entry.name
                            if (not raw_layer_path or raw_layer_path.startswith("/")
                                    or "\\" in raw_layer_path
                                    or any(part == ".." for part in raw_layer_path.split("/"))):
                                raise ComplianceError("supporting OCI layer contains an unsafe path")
                            layer_parts = tuple(part for part in raw_layer_path.split("/") if part not in {"", "."})
                            affects_apk_database = (
                                layer_parts == apk_database_path
                                or bool(layer_parts) and layer_parts in apk_database_ancestors
                            )
                            if layer_parts == apk_database_path:
                                layer_replaces_database = True
                                if layer_entry.isfile():
                                    if layer_entry.size > OCI_METADATA_MAX_BYTES:
                                        raise ComplianceError("APK installed database exceeds its metadata limit")
                                    db_stream = layer_tar.extractfile(layer_entry)
                                    if db_stream is None:
                                        raise ComplianceError("APK installed database layer entry is unreadable")
                                    layer_apk_database = db_stream.read(OCI_METADATA_MAX_BYTES + 1)
                                    if len(layer_apk_database) > OCI_METADATA_MAX_BYTES:
                                        raise ComplianceError("APK installed database exceeds its metadata limit")
                            if layer_parts and layer_parts[-1] == ".wh..wh..opq":
                                opaque_directory = layer_parts[:-1]
                                if opaque_directory in apk_database_ancestors:
                                    layer_masks_lower_database = True
                                    affects_apk_database = True
                            elif layer_parts and layer_parts[-1].startswith(".wh."):
                                deleted_name = layer_parts[-1][4:]
                                deleted_path = (*layer_parts[:-1], deleted_name)
                                if deleted_name and deleted_path in apk_database_ancestors | {apk_database_path}:
                                    layer_masks_lower_database = True
                                    affects_apk_database = True
                            if affects_apk_database:
                                if layer_parts in seen_apk_sensitive_paths:
                                    raise ComplianceError(
                                        "supporting OCI layer has duplicate APK database path entries"
                                    )
                                seen_apk_sensitive_paths.add(layer_parts)
                            if layer_parts in apk_database_ancestors and layer_parts and not layer_entry.isdir():
                                layer_masks_lower_database = True
                                layer_non_directory_database_ancestors.add(layer_parts)
                    if layer_replaces_database and layer_non_directory_database_ancestors:
                        raise ComplianceError(
                            "supporting OCI layer has a non-directory APK database ancestor alongside its descendant"
                        )
                    # OCI whiteouts and opaque markers affect only lower layers.
                    # Process them after the whole layer so tar entry order cannot
                    # erase a replacement database from this same layer.
                    if layer_masks_lower_database:
                        apk_database = None
                    if layer_replaces_database:
                        apk_database = layer_apk_database
            if blob_names != referenced_blobs:
                raise ComplianceError("supporting OCI archive contains missing or unreferenced image blobs")
            if apk_virtual_package is not None:
                if apk_database is None:
                    raise ComplianceError("supporting OCI archive has no final APK installed-package database")
                package_name = apk_virtual_package["name"]
                package_version = apk_virtual_package["version"]
                records = [record for record in apk_database.decode("utf-8").strip().split("\n\n")
                           if record]
                matching = [record for record in records
                            if f"P:{package_name}" in record.splitlines()]
                if len(matching) != 1:
                    raise ComplianceError("APK package database does not uniquely prove the virtual package")
                record_lines = matching[0].splitlines()
                if (sum(line.startswith("P:") for line in record_lines) != 1
                        or sum(line.startswith("V:") for line in record_lines) != 1
                        or sum(line.startswith("A:") for line in record_lines) != 1
                        or f"V:{package_version}" not in record_lines
                        or "A:noarch" not in record_lines
                        or any(line.startswith(("F:", "R:")) for line in record_lines)):
                    raise ComplianceError("APK package database does not prove an empty virtual metapackage")
    except ComplianceError:
        raise
    except (OSError, tarfile.TarError, json.JSONDecodeError, UnicodeError, AttributeError, TypeError, KeyError) as exc:
        raise ComplianceError("supporting OCI archive is malformed or unreadable") from exc

# Keep this set aligned with the SPDX-2.3 inventory producer. Unknown state
# strings are rejected so typos or invented approval states cannot pass.
RESOLUTION_STATUSES = {
    "sbom_present",
    "resolved_from_authoritative_maven_parent_pom",
    "resolved_from_go_mod_cache",
    "resolved_from_locked_jar_metadata",
    "resolved_from_upstream_stdlib",
    "resolved_from_upstream_repo",
    "normalized_malformed_sbom",
    "virtual_metapackage_no_payload",
    "first_party_kordex_owned",
    "structural_non_package_node",
}
FIRST_PARTY_STATUSES = {
    "FIRST_PARTY_KORDEX_PENDING_OWNER_LICENSE",
    "FIRST_PARTY_KORDEX_LICENSE_APPROVED",
}


def _validate_spdx_expression(value: Any, description: str) -> str:
    if not isinstance(value, str) or not value.strip() or value.strip().upper() == "NOASSERTION":
        raise ComplianceError(f"{description} is missing its SPDX license expression")
    try:
        # packaging bundles an SPDX identifier list and an expression parser;
        # release tooling pins its version and runs without network access.
        from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression
        canonicalize_license_expression(value)
    except ImportError as exc:
        raise ComplianceError("pinned packaging SPDX expression validator is unavailable") from exc
    except InvalidLicenseExpression as exc:
        raise ComplianceError(f"{description} has an invalid or unknown SPDX license expression") from exc
    return value.strip()


def _license_refs(expression: str) -> set[str]:
    return set(re.findall(r"\bLicenseRef-[A-Za-z0-9.-]+\b", expression))


def _validate_virtual_metapackage_row(
    row: dict[str, Any], image_binding_digests: dict[tuple[str, str, str], str],
) -> dict[str, str]:
    """Validate the inventory identity; the digest-bound OCI APK database proves no payload."""
    name, purl, image = row.get("name"), row.get("purlNormalized"), row.get("image")
    platforms = row.get("platforms")
    version = row.get("version")
    if (row.get("scope") != "supporting-image" or not isinstance(name, str) or not name.startswith(".")
            or not isinstance(purl, str) or not purl.startswith(f"pkg:apk/alpine/{name}@")
            or not isinstance(version, str) or not version
            or purl.split("@", 1)[-1].split("?", 1)[0] != version
            or not isinstance(image, str) or not image
            or row.get("spdxExpression") != "NOASSERTION"
            or row.get("correspondingSourceRequiredIfRedistributed") is not False
            or not isinstance(row.get("sourceReference"), str)
            or f"apk add --virtual {name}" not in row["sourceReference"]
            or not isinstance(platforms, list) or len(platforms) != 1
            or platforms[0] not in OCI_ARCHITECTURES):
        raise ComplianceError("virtual metapackage lacks a supported no-payload identity or provenance")
    platform = platforms[0]
    image_digest = image_binding_digests.get(("supporting-image", image, platform))
    if not isinstance(image_digest, str) or not OCI_DIGEST_RE.fullmatch(image_digest):
        raise ComplianceError("virtual metapackage lacks an exact supporting-image digest binding")
    # Keep this compatible with the actual SPDX inventory contract. The
    # authoritative no-payload proof is read from the locked, digest-verified
    # image's lib/apk/db/installed record below, not asserted by inventory JSON.
    return {"name": name, "version": version}


def _read_json(path: Path, description: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_object)
    except ComplianceError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ComplianceError(f"{description} is missing or invalid JSON") from exc
    if not isinstance(value, dict):
        raise ComplianceError(f"{description} must be a JSON object")
    return value


def _safe_file(root: Path, relative: str, description: str) -> Path:
    if (not isinstance(relative, str) or not relative or "\\" in relative
            or PurePosixPath(relative).is_absolute()
            or any(part in {"", ".", ".."} for part in PurePosixPath(relative).parts)):
        raise ComplianceError(f"{description} has an unsafe artifact path")
    if root.is_symlink() or not root.is_dir():
        raise ComplianceError("compliance source root is missing or unsafe")
    path = root
    for part in PurePosixPath(relative).parts:
        path = path / part
        if path.is_symlink():
            raise ComplianceError(f"{description} artifact traverses a symbolic link")
    try:
        path.resolve(strict=True).relative_to(root.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise ComplianceError(f"{description} artifact is missing or escapes the source tree") from exc
    if path.is_symlink() or not path.is_file():
        raise ComplianceError(f"{description} artifact is not a regular file")
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _binding_rows(manifest: dict[str, Any], profile: str) -> set[tuple[str, str, str, str, str, str]]:
    app = manifest.get("components")
    if not isinstance(app, list) or not app:
        raise ComplianceError("release manifest has no application image inventory")
    result: set[tuple[str, str, str, str, str, str]] = set()
    for row in app:
        if not isinstance(row, dict):
            raise ComplianceError("release manifest image row is malformed")
        component, image, digest, reference, sbom = (
            row.get("component"), row.get("image"), row.get("digest"), row.get("reference"), row.get("sbomSha256")
        )
        platform = row.get("platform")
        if (not isinstance(component, str) or not component or not isinstance(image, str) or not image
                or not isinstance(reference, str) or reference != f"{image}@{digest}"
                or not isinstance(platform, str)
                or not isinstance(digest, str) or not digest.startswith("sha256:")
                or not SHA256_RE.fullmatch(digest.removeprefix("sha256:"))
                or not isinstance(sbom, str) or not SHA256_RE.fullmatch(sbom)):
            raise ComplianceError("release manifest image digest or SBOM binding is malformed")
        result.add(("application-image", component, reference, platform, digest, sbom))
    if len(result) != len(app):
        raise ComplianceError("release manifest has duplicate application image bindings")
    distributed_support = manifest.get("redistributedSupportingImages")
    if not isinstance(distributed_support, list):
        raise ComplianceError("release manifest must explicitly list redistributed supporting images")
    if profile != "B" and distributed_support:
        raise ComplianceError("only Profile B may redistribute supporting images")
    for row in distributed_support:
        if not isinstance(row, dict):
            raise ComplianceError("redistributed supporting-image binding is malformed")
        component, platform = row.get("component"), row.get("platform")
        digest = row.get("digest")
        reference, sbom = row.get("reference"), row.get("sbomSha256")
        archive, archive_digest = row.get("archivePath"), row.get("archiveSha256")
        if (not isinstance(component, str) or not component
                or not isinstance(platform, str) or not platform
                or not isinstance(reference, str) or not isinstance(digest, str)
                or reference.count("@") != 1 or not reference.endswith(f"@{digest}")
                or not digest.startswith("sha256:")
                or not SHA256_RE.fullmatch(digest.removeprefix("sha256:"))
                or not isinstance(sbom, str) or not SHA256_RE.fullmatch(sbom)
                or not isinstance(archive, str) or not archive
                or not isinstance(archive_digest, str) or not SHA256_RE.fullmatch(archive_digest)):
            raise ComplianceError("redistributed supporting-image digest, archive, or SBOM binding is malformed")
        result.add(("supporting-image", component, reference, platform, digest, sbom))
    if len(result) != len(app) + len(distributed_support):
        raise ComplianceError("release has duplicate application or redistributed supporting-image bindings")
    return result


def _inventory_binding_rows(inventory: dict[str, Any], profile: str) -> set[tuple[str, str, str, str, str, str]]:
    rows = inventory.get("imageBindings")
    if not isinstance(rows, list) or not rows:
        raise ComplianceError("SPDX inventory is missing image/SBOM digest bindings")
    result: set[tuple[str, str, str, str, str, str]] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ComplianceError("SPDX image binding is malformed")
        scope, component, reference, platform, digest, sbom = (
            row.get("scope"), row.get("component"), row.get("reference"), row.get("platform"),
            row.get("digest"), row.get("sbomSha256"),
        )
        if (not isinstance(scope, str) or scope not in PROFILE_SCOPES[profile]
                or not all(isinstance(value, str) and value for value in
                           (component, reference, platform, digest, sbom))
                or not digest.startswith("sha256:")
                or not SHA256_RE.fullmatch(digest.removeprefix("sha256:"))
                or reference.count("@") != 1 or not reference.endswith(f"@{digest}")
                or not SHA256_RE.fullmatch(sbom)):
            raise ComplianceError("SPDX image binding has an unsupported scope or invalid digest")
        result.add((scope, component, reference, platform, digest, sbom))
    if len(result) != len(rows):
        raise ComplianceError("SPDX inventory has duplicate image/SBOM bindings")
    return result


def validate_distribution_source_evidence(source_root: Path, *, release_tag: str,
                                         source_revision: str, profile: str,
                                         image_lock_path: Path | None = None) -> dict[str, Any]:
    """Validate legal, attribution, and source inputs before expensive image builds.

    The evidence manifest must carry owner-approved status. This function only
    validates the declaration and its hashes; the protected release environment
    remains responsible for real human publication authorization.
    """
    if profile not in PROFILE_SCOPES:
        raise ComplianceError("unknown Community distribution profile")
    if not SOURCE_SHA_RE.fullmatch(source_revision):
        raise ComplianceError("source revision must be a full lowercase commit SHA")

    artifacts: dict[str, Path] = {}
    for name, relative in REQUIRED_DISTRIBUTION_FILES.items():
        path = _safe_file(source_root, relative, name)
        if path.stat().st_size == 0:
            raise ComplianceError(f"required distribution artifact is empty: {name}")
        artifacts[name] = path

    evidence_path = _safe_file(source_root, "compliance/COMPLIANCE-EVIDENCE.json", "compliance evidence")
    evidence = _read_json(evidence_path, "compliance evidence")
    if (evidence.get("schemaVersion") != 1
            or evidence.get("status") != "APPROVED_FOR_DISTRIBUTION"
            or evidence.get("releaseTag") != release_tag
            or evidence.get("productSourceRevision") != source_revision
            or evidence.get("distributionModel") != PROFILE_DISTRIBUTION_MODELS[profile]
            or not isinstance(evidence.get("profiles"), list)
            or profile not in evidence["profiles"]):
        raise ComplianceError("compliance evidence is draft, unauthorized, or bound to different release inputs")

    declared_hashes = evidence.get("artifactSha256")
    if not isinstance(declared_hashes, dict):
        raise ComplianceError("compliance evidence has no artifact checksum inventory")
    for name, path in artifacts.items():
        # The evidence document cannot contain a checksum of itself. Its
        # immutable digest is bound separately by release-manifest.json.
        if name == "COMPLIANCE-EVIDENCE.json":
            continue
        digest = declared_hashes.get(name)
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest) or digest != _sha256(path):
            raise ComplianceError(f"distribution artifact checksum is missing or mismatched: {name}")

    inventory = _read_json(artifacts["SPDX-INVENTORY.json"], "SPDX inventory")
    if (inventory.get("spdxVersion") != "SPDX-2.3"
            or inventory.get("productSourceRevision") != source_revision
            or inventory.get("releaseTag") != release_tag
            or "DRAFT" in str(inventory.get("draftStatus", "")).upper()):
        raise ComplianceError("SPDX inventory version, approval state, tag, or source binding is invalid")
    redistributed_support = evidence.get("redistributedSupportingImages")
    if (not isinstance(redistributed_support, list)
            or (profile != "B" and redistributed_support)):
        raise ComplianceError("supporting-image redistribution must be explicit and is allowed only for Profile B")
    first_party_license = evidence.get("firstPartyLicense")
    if (not isinstance(first_party_license, dict)
            or first_party_license.get("status") != "OWNER_APPROVED"
            or first_party_license.get("path") != "LICENSE"
            or not isinstance(first_party_license.get("authorizationReference"), str)
            or not first_party_license["authorizationReference"].strip()):
        raise ComplianceError("first-party license lacks an explicit owner authorization reference")
    approved_expression = _validate_spdx_expression(
        first_party_license.get("spdxExpression"), "approved first-party license",
    )
    license_digest = first_party_license.get("sha256")
    if (not isinstance(license_digest, str) or not SHA256_RE.fullmatch(license_digest)
            or license_digest != _sha256(artifacts["LICENSE"])):
        raise ComplianceError("first-party license approval does not bind the exact LICENSE artifact")
    notice_bindings = evidence.get("thirdPartyNoticeBindings")
    components_for_notices = inventory.get("components")
    if not isinstance(components_for_notices, list) or not isinstance(notice_bindings, list):
        raise ComplianceError("third-party notice evidence is missing its component inventory")
    inventory_bindings = _inventory_binding_rows(inventory, profile)
    image_binding_digests = {
        (scope, component, platform): digest
        for scope, component, _reference, platform, digest, _sbom in inventory_bindings
    }
    virtual_packages: dict[tuple[str, str], dict[str, str]] = {}
    for component_row in components_for_notices:
        if not isinstance(component_row, dict):
            raise ComplianceError("SPDX inventory contains a malformed component")
        if component_row.get("resolutionStatus") == "virtual_metapackage_no_payload":
            proof = _validate_virtual_metapackage_row(component_row, image_binding_digests)
            key = (component_row["image"], component_row["platforms"][0])
            if key in virtual_packages:
                raise ComplianceError("SPDX inventory duplicates a virtual-package proof for one image platform")
            virtual_packages[key] = proof
    required_notice_keys: set[tuple[str, str, str, str, str, str]] = set()
    for component_row in components_for_notices:
        if not isinstance(component_row, dict):
            raise ComplianceError("SPDX inventory contains a malformed component")
        if (component_row.get("resolutionStatus") in {
                    "structural_non_package_node", "first_party_kordex_owned",
                    "virtual_metapackage_no_payload",
                }
                or component_row.get("firstPartyStatus") == "FIRST_PARTY_KORDEX_LICENSE_APPROVED"
                or component_row.get("scope") not in PROFILE_SCOPES[profile]):
            continue
        platforms = component_row.get("platforms")
        if not isinstance(platforms, list) or not platforms:
            raise ComplianceError("third-party component has no platform inventory for notice evidence")
        for platform in platforms:
            key = (component_row.get("scope"), component_row.get("image"), platform,
                   component_row.get("name"), component_row.get("version"),
                   component_row.get("purlNormalized"))
            if not all(isinstance(value, str) and value for value in key):
                raise ComplianceError("third-party notice component binding is incomplete")
            required_notice_keys.add(key)
    observed_notice_keys: set[tuple[str, str, str, str, str, str]] = set()
    for notice_row in notice_bindings:
        if not isinstance(notice_row, dict):
            raise ComplianceError("third-party notice component binding is malformed")
        key = (notice_row.get("scope"), notice_row.get("image"), notice_row.get("platform"),
               notice_row.get("name"), notice_row.get("version"), notice_row.get("purl"))
        if not all(isinstance(value, str) and value for value in key) or key in observed_notice_keys:
            raise ComplianceError("third-party notice component binding is incomplete or duplicated")
        observed_notice_keys.add(key)
    if observed_notice_keys != required_notice_keys:
        raise ComplianceError("third-party notice evidence does not cover the exact distributed component versions")
    notice_artifact = evidence.get("thirdPartyNotices")
    if (not isinstance(notice_artifact, dict)
            or notice_artifact.get("path") != "THIRD_PARTY_NOTICES.md"
            or notice_artifact.get("sha256") != _sha256(artifacts["THIRD_PARTY_NOTICES.md"])):
        raise ComplianceError("third-party notices are not bound to the exact compliance inventory")
    support_archive_files: set[str] = set()
    # Source preflight has one deterministic default. Assembled packages must
    # pass their packaged tools/ lock explicitly; never discover a fallback.
    selected_image_lock = image_lock_path or (source_root / "scripts" / "quickstart-images.lock.json")
    locked_support = _locked_supporting_image_bindings(selected_image_lock) if profile == "B" else {}
    observed_support: set[tuple[str, str]] = set()
    for row in redistributed_support:
        if not isinstance(row, dict):
            raise ComplianceError("redistributed supporting-image evidence is malformed")
        component, platform, image_ref, image_digest, platform_manifest_digest, config_digest, sbom_digest, archive_path, archive_digest = (
            row.get("component"), row.get("platform"), row.get("reference"), row.get("digest"),
            row.get("platformManifestDigest"), row.get("configDigest"), row.get("sbomSha256"),
            row.get("archivePath"), row.get("archiveSha256"),
        )
        if (not isinstance(component, str) or not component
                or not isinstance(platform, str) or not platform
                or not isinstance(image_ref, str) or not isinstance(image_digest, str)
                or image_ref.count("@") != 1 or not image_ref.endswith(f"@{image_digest}")
                or not image_digest.startswith("sha256:")
                or not SHA256_RE.fullmatch(image_digest.removeprefix("sha256:"))
                or not isinstance(platform_manifest_digest, str)
                or not OCI_DIGEST_RE.fullmatch(platform_manifest_digest)
                or not isinstance(config_digest, str) or not OCI_DIGEST_RE.fullmatch(config_digest)
                or not isinstance(sbom_digest, str) or not SHA256_RE.fullmatch(sbom_digest)
                or not isinstance(archive_digest, str) or not SHA256_RE.fullmatch(archive_digest)):
            raise ComplianceError("redistributed supporting-image digest or archive binding is malformed")
        binding_key = (component, platform)
        locked = locked_support.get(binding_key)
        if profile == "B" and (locked is None or (image_ref, platform_manifest_digest, config_digest) != locked):
            raise ComplianceError("redistributed supporting image differs from its exact locked platform identity")
        if binding_key in observed_support:
            raise ComplianceError("redistributed supporting-image evidence has duplicate platform entries")
        observed_support.add(binding_key)
        archive = _safe_file(source_root, archive_path, "redistributed supporting-image archive")
        if _sha256(archive) != archive_digest:
            raise ComplianceError("redistributed supporting-image archive checksum mismatch")
        _verify_supporting_oci_archive(
            archive, platform=platform, platform_manifest_digest=platform_manifest_digest,
            config_digest=config_digest,
            apk_virtual_package=virtual_packages.get(binding_key),
        )
        support_archive_files.add(archive.relative_to(source_root).as_posix())
    if profile == "B" and observed_support != set(locked_support):
        raise ComplianceError("Profile B requires OCI archives for every locked supporting image and platform")
    summary = inventory.get("summary")
    components = inventory.get("components")
    if (not isinstance(summary, dict) or summary.get("thirdPartyUnresolvedCount") != 0
            or not isinstance(components, list) or not components):
        raise ComplianceError("SPDX inventory is empty or has unresolved third-party attribution")
    referenced_license_refs: set[str] = set()
    for row in components:
        if not isinstance(row, dict):
            raise ComplianceError("SPDX inventory contains a malformed component")
        status = row.get("resolutionStatus")
        if not isinstance(status, str) or status not in RESOLUTION_STATUSES:
            raise ComplianceError("SPDX inventory contains an unknown attribution status")
        if row.get("scope") not in PROFILE_SCOPES[profile]:
            raise ComplianceError("SPDX inventory contains a component outside this distribution profile")
        first_party = row.get("firstPartyStatus")
        if (first_party is not None
                and (not isinstance(first_party, str) or first_party not in FIRST_PARTY_STATUSES)):
            raise ComplianceError("SPDX inventory contains an unknown first-party approval status")
        if first_party == "FIRST_PARTY_KORDEX_PENDING_OWNER_LICENSE":
            raise ComplianceError("SPDX inventory contains owner-pending first-party licensing")
        if status == "first_party_kordex_owned" and first_party != "FIRST_PARTY_KORDEX_LICENSE_APPROVED":
            raise ComplianceError("SPDX inventory has no approved first-party license decision")
        if status == "first_party_kordex_owned" and row.get("spdxExpression") != approved_expression:
            raise ComplianceError("SPDX first-party component license differs from owner-approved LICENSE")
        if status == "virtual_metapackage_no_payload":
            _validate_virtual_metapackage_row(row, image_binding_digests)
            continue
        if status == "structural_non_package_node":
            continue
        if (not isinstance(row.get("image"), str) or not row["image"]
                or not isinstance(row.get("version"), str) or not row["version"]
                or not isinstance(row.get("purlNormalized"), str)
                or (status != "first_party_kordex_owned" and not row["purlNormalized"].startswith("pkg:"))):
            raise ComplianceError("SPDX component is missing its exact image, version, or package URL")
        referenced_license_refs.update(_license_refs(
            _validate_spdx_expression(row.get("spdxExpression"), "SPDX component")
        ))

    source_manifest = _read_json(artifacts["CORRESPONDING-SOURCE-MANIFEST.json"],
                                 "corresponding-source manifest")
    if (source_manifest.get("schemaVersion") != 1
            or source_manifest.get("status") != "VERIFIED"
            or source_manifest.get("productSourceRevision") != source_revision
            or source_manifest.get("releaseTag") != release_tag):
        raise ComplianceError("corresponding-source manifest is draft or bound to different release inputs")
    source_rows = source_manifest.get("sources")
    if not isinstance(source_rows, list) or not source_rows:
        raise ComplianceError("corresponding-source manifest has no versioned source artifacts")
    source_keys: set[tuple[str, str, str, str, str, str]] = set()
    for row in source_rows:
        if not isinstance(row, dict):
            raise ComplianceError("corresponding-source row is malformed")
        scope, name, version, platform, purl = (
            row.get("scope"), row.get("name"), row.get("version"), row.get("platform"), row.get("purl")
        )
        license_expression = row.get("spdxExpression")
        profiles = row.get("profiles")
        if (scope not in PROFILE_SCOPES[profile]
                or not all(isinstance(x, str) and x for x in (name, version, platform, purl, license_expression))
                or not isinstance(profiles, list) or profile not in profiles):
            raise ComplianceError("corresponding-source row is missing an exact version or profile obligation")
        referenced_license_refs.update(_license_refs(
            _validate_spdx_expression(license_expression, "corresponding-source row")
        ))
        checksum, path_value = row.get("sha256"), row.get("path")
        if not isinstance(checksum, str) or not SHA256_RE.fullmatch(checksum):
            raise ComplianceError("corresponding-source row has an invalid source checksum")
        source_path = _safe_file(source_root, path_value, "corresponding source")
        if _sha256(source_path) != checksum:
            raise ComplianceError("corresponding-source artifact checksum mismatch")
        _verify_source_delivery_archive(source_path)
        source_keys.add((scope, name, version, platform, purl, license_expression))
    if len(source_keys) != len(source_rows):
        raise ComplianceError("corresponding-source manifest contains duplicate component/version rows")

    license_refs = inventory.get("licenseRefs", {})
    if not isinstance(license_refs, dict):
        raise ComplianceError("SPDX inventory custom license references are malformed")
    if set(license_refs) != referenced_license_refs:
        raise ComplianceError("SPDX LicenseRef identifiers lack exact license-text evidence or are unused")
    license_ref_files: set[str] = set()
    for identifier, record in license_refs.items():
        if (not re.fullmatch(r"LicenseRef-[A-Za-z0-9.-]+", identifier)
                or not isinstance(record, dict)
                or not isinstance(record.get("name"), str) or not record["name"].strip()
                or not isinstance(record.get("evidenceSource"), str) or not record["evidenceSource"].strip()):
            raise ComplianceError("SPDX LicenseRef evidence must identify its text and authoritative source")
        text_path_value, text_digest = record.get("textPath"), record.get("sha256")
        if not isinstance(text_digest, str) or not SHA256_RE.fullmatch(text_digest):
            raise ComplianceError("SPDX LicenseRef text checksum is malformed")
        text_path = _safe_file(source_root, text_path_value, "SPDX LicenseRef text")
        if _sha256(text_path) != text_digest:
            raise ComplianceError("SPDX LicenseRef text checksum mismatch")
        license_ref_files.add(text_path.relative_to(source_root).as_posix())

    required_source_keys: set[tuple[str, str, str, str, str, str]] = set()
    for row in components:
        if (row.get("scope") not in PROFILE_SCOPES[profile]
                or row.get("correspondingSourceRequiredIfRedistributed") is not True):
            continue
        image = row.get("image")
        platforms = row.get("platforms")
        purl, name, version = row.get("purlNormalized"), row.get("name"), row.get("version")
        if not isinstance(platforms, list) or not platforms:
            raise ComplianceError("source-required SPDX component has no platform inventory")
        for platform in platforms:
            key = (row["scope"], name, version, platform, purl, row.get("spdxExpression"))
            required_source_keys.add(key)
            if key not in source_keys:
                raise ComplianceError(
                    f"corresponding-source coverage is missing for {image}/{platform}/{name}@{version}"
                )
    if source_keys != required_source_keys:
        raise ComplianceError("corresponding-source manifest contains rows not required by the exact profile inventory")

    return {
        "status": "PASS",
        "releaseTag": release_tag,
        "productSourceRevision": source_revision,
        "profile": profile,
        "distributionModel": PROFILE_DISTRIBUTION_MODELS[profile],
        "redistributedSupportingImages": redistributed_support,
        "componentCount": len(components),
        "correspondingSourceCount": len(source_rows),
        "evidenceSha256": _sha256(evidence_path),
        "distributionFiles": sorted({path.relative_to(source_root).as_posix()
                                     for path in [*artifacts.values(), evidence_path]}
                                    | {row["path"] for row in source_rows}
                                    | license_ref_files | support_archive_files),
        "sourceFiles": sorted({row["path"] for row in source_rows}),
    }


def validate_distribution_evidence(source_root: Path, release_manifest: dict[str, Any], *,
                                   release_tag: str, source_revision: str, profile: str,
                                   image_lock_path: Path | None = None) -> dict[str, Any]:
    """Bind validated compliance inputs to the exact built OCI digests and SBOMs."""
    source_result = validate_distribution_source_evidence(
        source_root, release_tag=release_tag, source_revision=source_revision, profile=profile,
        image_lock_path=image_lock_path,
    )
    if (release_manifest.get("releaseTag") != release_tag
            or release_manifest.get("sourceRevision") != source_revision):
        raise ComplianceError("release manifest does not match the requested tag and exact source revision")
    support_evidence = release_manifest.get("supportingImageEvidence")
    if isinstance(support_evidence, dict) and support_evidence.get("policyResult") != "PASS":
        raise ComplianceError("supporting-image scan policy is not passing")
    redistributed = source_result["redistributedSupportingImages"]
    if redistributed:
        support_rows = support_evidence.get("images") if isinstance(support_evidence, dict) else None
        if not isinstance(support_rows, list):
            raise ComplianceError("redistributed supporting images have no matching verified scan evidence")
        support_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for row in support_rows:
            if not isinstance(row, dict):
                raise ComplianceError("supporting-image scan evidence row is malformed")
            key = (row.get("component"), row.get("platform"))
            if not all(isinstance(value, str) and value for value in key) or key in support_by_key:
                raise ComplianceError("supporting-image scan evidence has duplicate or invalid image platforms")
            support_by_key[key] = row
        for image in redistributed:
            key = (image["component"], image["platform"])
            support = support_by_key.get(key)
            if (support is None
                    or support.get("reference") != image["reference"]
                    or support.get("indexDigest") != image["digest"]
                    or support.get("platformManifestDigest") != image["platformManifestDigest"]
                    or support.get("configDigest") != image["configDigest"]
                    or support.get("sbomSha256") != image["sbomSha256"]):
                raise ComplianceError("redistributed OCI archive differs from its locked scan and SBOM identity")
            sbom_path = _safe_file(source_root, support.get("sbomFile"), "supporting-image SBOM")
            if _sha256(sbom_path) != image["sbomSha256"]:
                raise ComplianceError("redistributed supporting-image SBOM checksum mismatch")
    expected = _binding_rows(release_manifest, profile)
    inventory_bindings = _inventory_binding_rows(
        _read_json(source_root / "compliance" / "SPDX-INVENTORY.json", "SPDX inventory"), profile,
    )
    if inventory_bindings != expected:
        raise ComplianceError("SPDX inventory image bindings do not match exact release image digests and SBOM checksums")
    inventory = _read_json(source_root / "compliance" / "SPDX-INVENTORY.json", "SPDX inventory")
    expected_components = {(scope, component, platform) for scope, component, _, platform, _, _ in expected}
    observed_components: set[tuple[str, str, str]] = set()
    for row in inventory.get("components", []):
        if not isinstance(row, dict) or not isinstance(row.get("platforms"), list):
            raise ComplianceError("SPDX component has no exact image-platform inventory")
        for platform in row["platforms"]:
            observed_components.add((row.get("scope"), row.get("image"), platform))
    if observed_components != expected_components:
        raise ComplianceError("SPDX component inventory does not cover the exact distributed image/platform set")
    compliance_binding = release_manifest.get("distributionCompliance")
    if (not isinstance(compliance_binding, dict)
            or compliance_binding.get("profile") != profile
            or compliance_binding.get("distributionModel") != PROFILE_DISTRIBUTION_MODELS[profile]
            or compliance_binding.get("path") != "compliance/COMPLIANCE-EVIDENCE.json"
            or compliance_binding.get("sha256") != source_result["evidenceSha256"]):
        raise ComplianceError("release manifest does not bind the approved compliance packet")
    rows = compliance_binding.get("imageBindings")
    if not isinstance(rows, list):
        raise ComplianceError("release manifest has no exact image/SBOM compliance bindings")
    observed = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ComplianceError("release compliance image binding is malformed")
        binding = (row.get("scope"), row.get("component"), row.get("reference"), row.get("platform"),
                   row.get("digest"), row.get("sbomSha256"))
        if (binding[0] not in {"application-image", "supporting-image"}
                or not all(isinstance(value, str) and value for value in binding[1:])):
            raise ComplianceError("release compliance image binding is incomplete")
        observed.add(binding)
    if len(observed) != len(rows) or observed != expected:
        raise ComplianceError("release compliance binding does not match exact image digests and SBOM checksums")
    return {
        **source_result,
        "imageBindingCount": len(expected),
    }
