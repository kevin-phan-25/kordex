#!/usr/bin/env python3
"""One-command Kubernetes-native Quickstart entry point for KORDEX.

Wraps the existing Helm/Kustomize KORDEX architecture (no Docker Compose, no
second architecture). Automatically configures bundled PostgreSQL (TLS
verify-full + automatic migrator/runtime grants), bundled Keycloak OIDC (TLS +
realm/client/admin bootstrap), unique per-install 0600 secrets (never printed),
private TLS CA, Ed25519 signing keys, database migrations, default org/site/fleet,
and Hub + Dashboard Helm releases with maintenance DISABLED by default.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import errno
import getpass
import hashlib
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
HUB_CHART = ROOT / "deployments/helm/kordex-control-plane"
DASH_CHART = ROOT / "deployments/helm/kordex-dashboard"
AGENT_CHART = ROOT / "deployments/helm/kordex-agent"
SOURCE_CHARTS = {
    "control-plane": HUB_CHART,
    "dashboard": DASH_CHART,
    "agent": AGENT_CHART,
}

ALLOWED_PROFILES = ("quickstart",)
OIDC_CALLBACK_URI = "http://127.0.0.1:8765/callback"
KEYCLOAK_NODE_PORT = 30443
QUICKSTART_OIDC_ISSUER = f"https://keycloak.localhost:{KEYCLOAK_NODE_PORT}/realms/kordex"
RECOVERY_REQUIRED_ACR = "urn:kordex:recovery:mfa"


def build_keycloak_recovery_authentication() -> Dict[str, Any]:
    """Return Keycloak's real password/OTP LoA flow and exact recovery ACR map."""
    return {
        "browserFlow": "kordex-recovery-browser",
        "attributes": {"acr.loa.map": json.dumps({RECOVERY_REQUIRED_ACR: 2}, separators=(",", ":"))},
        "otpPolicyType": "totp",
        "otpPolicyAlgorithm": "HmacSHA1",
        "otpPolicyDigits": 6,
        "otpPolicyPeriod": 30,
        "authenticationFlows": [
            {
                "alias": "kordex-recovery-browser",
                "description": "Browser sign-in with a separately requested recent MFA level",
                "providerId": "basic-flow", "topLevel": True, "builtIn": False,
                "authenticationExecutions": [
                    {"authenticator": "auth-cookie", "authenticatorFlow": False, "requirement": "ALTERNATIVE", "priority": 10},
                    {"authenticatorFlow": True, "requirement": "ALTERNATIVE", "flowAlias": "kordex-recovery-browser forms", "priority": 30},
                ],
            },
            {
                "alias": "kordex-recovery-browser forms",
                "description": "Password at LoA 1 and OTP only when recent LoA 2 is requested",
                "providerId": "basic-flow", "topLevel": False, "builtIn": False,
                "authenticationExecutions": [
                    {"authenticatorFlow": True, "requirement": "CONDITIONAL", "flowAlias": "kordex-loa1-password", "priority": 10},
                    {"authenticatorFlow": True, "requirement": "CONDITIONAL", "flowAlias": "kordex-loa2-mfa", "priority": 20},
                ],
            },
            {
                "alias": "kordex-loa1-password", "description": "LoA 1 password",
                "providerId": "basic-flow", "topLevel": False, "builtIn": False,
                "authenticationExecutions": [
                    {"authenticator": "conditional-level-of-authentication", "authenticatorFlow": False, "authenticatorConfig": "kordex-loa1-config", "requirement": "REQUIRED", "priority": 10},
                    {"authenticator": "auth-username-password-form", "authenticatorFlow": False, "requirement": "REQUIRED", "priority": 20},
                ],
            },
            {
                "alias": "kordex-loa2-mfa", "description": "LoA 2 OTP MFA",
                "providerId": "basic-flow", "topLevel": False, "builtIn": False,
                "authenticationExecutions": [
                    {"authenticator": "conditional-level-of-authentication", "authenticatorFlow": False, "authenticatorConfig": "kordex-loa2-config", "requirement": "REQUIRED", "priority": 10},
                    {"authenticator": "auth-otp-form", "authenticatorFlow": False, "requirement": "REQUIRED", "priority": 20},
                ],
            },
        ],
        "authenticatorConfig": [
            {"alias": "kordex-loa1-config", "config": {"loa-condition-level": "1", "loa-max-age": "36000"}},
            {"alias": "kordex-loa2-config", "config": {"loa-condition-level": "2", "loa-max-age": "300"}},
        ],
    }


def _load_quickstart_images() -> Dict[str, str]:
    if (ROOT / "release-manifest.json").is_file():
        path = ROOT / "tools" / "quickstart-images.lock.json"
    else:
        path = ROOT / "scripts" / "quickstart-images.lock.json"
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError("Quickstart's digest-pinned supporting-image lock is missing")
    raw = json.loads(path.read_text(encoding="utf-8"))
    rows = raw.get("images") if isinstance(raw, dict) and raw.get("schemaVersion") == 1 else None
    required = {"postgres", "keycloak", "edge"}
    if not isinstance(rows, dict) or set(rows) != required:
        raise ValueError("Quickstart supporting-image lock has an invalid component set")
    result: Dict[str, str] = {}
    for name, row in rows.items():
        reference = str(row.get("reference", "")) if isinstance(row, dict) else ""
        architectures = row.get("architectures") if isinstance(row, dict) else None
        if (not re.fullmatch(r"[a-z0-9./:-]+@sha256:[0-9a-f]{64}", reference)
                or not isinstance(architectures, list) or not {"amd64", "arm64"}.issubset(architectures)):
            raise ValueError(f"Quickstart {name} supporting image is not digest-pinned for amd64 and arm64")
        _verify_quickstart_image_lock_entry(row)
        result[name] = reference
    return result


def quickstart_postgres_tls_copy_command() -> List[str]:
    """Copy TLS files to the actual locked image's postgres account at runtime."""
    return [
        "sh", "-c",
        "set -eu; uid=$(id -u postgres); gid=$(id -g postgres); "
        "test \"$uid\" -gt 0 || exit 1; test \"$gid\" -gt 0 || exit 1; "
        "cp /tls-src/tls.crt /tls/server.crt && cp /tls-src/tls.key /tls/server.key "
        "&& chmod 0600 /tls/server.key && chown \"$uid:$gid\" /tls/server.key /tls/server.crt",
    ]


def _verify_quickstart_image_lock_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Verify the embedded OCI index -> platform manifest -> config digest chain."""
    def normalize(value: str) -> str:
        value = value.strip().lower()
        return f"sha256:{value}" if re.fullmatch(r"[0-9a-f]{64}", value) else value

    reference = str(entry.get("reference", ""))
    match = re.fullmatch(r"[a-z0-9./:-]+@(sha256:[0-9a-f]{64})", reference)
    if match is None:
        raise ValueError("Quickstart supporting image reference is not digest-pinned")
    architectures = entry.get("architectures")
    if (not isinstance(architectures, list) or not architectures
            or any(arch not in {"amd64", "arm64"} for arch in architectures)
            or len(set(architectures)) != len(architectures)):
        raise ValueError("Quickstart supporting image architecture list is invalid")

    def decode_manifest(encoded: Any, description: str) -> Tuple[bytes, Dict[str, Any]]:
        if not isinstance(encoded, str) or len(encoded) > 2_000_000:
            raise ValueError(f"Quickstart {description} metadata is missing or oversized")
        try:
            raw = base64.b64decode(encoded, validate=True)
            document = json.loads(raw)
        except (ValueError, json.JSONDecodeError, TypeError):
            raise ValueError(f"Quickstart {description} metadata is invalid") from None
        if not isinstance(document, dict):
            raise ValueError(f"Quickstart {description} is not a JSON object")
        return raw, document

    index_raw, index_document = decode_manifest(entry.get("indexManifestBase64"), "OCI index")
    index_digest = f"sha256:{hashlib.sha256(index_raw).hexdigest()}"
    if index_digest != match.group(1):
        raise ValueError("Quickstart OCI index bytes do not match the locked index digest")
    descriptors = index_document.get("manifests")
    platform_locks = entry.get("platforms")
    expected_platforms = {f"linux/{arch}" for arch in architectures}
    if not isinstance(descriptors, list) or not isinstance(platform_locks, dict) or set(platform_locks) != expected_platforms:
        raise ValueError("Quickstart OCI index platform metadata is incomplete")

    verified: Dict[str, Dict[str, str]] = {}
    for platform_id in sorted(expected_platforms):
        arch = platform_id.split("/", 1)[1]
        matches = [descriptor for descriptor in descriptors
                   if isinstance(descriptor, dict)
                   and descriptor.get("platform", {}).get("os") == "linux"
                   and descriptor.get("platform", {}).get("architecture") == arch]
        platform_lock = platform_locks[platform_id]
        if len(matches) != 1 or not isinstance(platform_lock, dict):
            raise ValueError(f"Quickstart OCI index does not contain one {platform_id} manifest")
        descriptor_digest = normalize(str(matches[0].get("digest", "")))
        manifest_digest = normalize(str(platform_lock.get("manifestDigest", "")))
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", descriptor_digest) or manifest_digest != descriptor_digest:
            raise ValueError(f"Quickstart {platform_id} manifest is not bound by the locked OCI index")
        manifest_raw, manifest_document = decode_manifest(platform_lock.get("manifestBase64"), f"{platform_id} manifest")
        if f"sha256:{hashlib.sha256(manifest_raw).hexdigest()}" != descriptor_digest:
            raise ValueError(f"Quickstart {platform_id} manifest bytes do not match the index descriptor")
        config_digest = normalize(str(manifest_document.get("config", {}).get("digest", "")))
        locked_config = normalize(str(platform_lock.get("configDigest", "")))
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", config_digest) or locked_config != config_digest:
            raise ValueError(f"Quickstart {platform_id} config digest is not bound by its platform manifest")
        verified[platform_id] = {"manifestDigest": descriptor_digest, "configDigest": config_digest}
    return {"indexDigest": index_digest, "platforms": verified}


def verify_quickstart_supporting_image_runtime(
    entry: Dict[str, Any], *, declared_image: str, node_architecture: str,
    runtime_image_ref: str, kubernetes_image_id: str, image_config_digest: str,
    repo_digests: Sequence[str],
) -> Dict[str, str]:
    """Bind a running CRI image config to its locked index and selected platform manifest."""
    if declared_image != str(entry.get("reference", "")):
        raise RuntimeError("PodSpec supporting image does not exactly match its digest-pinned lock reference")
    chain = _verify_quickstart_image_lock_entry(entry)
    platform_id = f"linux/{node_architecture}"
    expected = chain["platforms"].get(platform_id)
    if expected is None:
        raise RuntimeError(f"Quickstart supporting image has no locked platform for {platform_id}")
    if not _image_ids_refer_to_same_digest(runtime_image_ref, kubernetes_image_id):
        raise RuntimeError("Kubernetes and CRI do not report the same immutable runtime image identity")
    if not _cri_image_metadata_matches_refs(
        {"imageConfigDigest": image_config_digest, "repoDigests": list(repo_digests)},
        runtime_image_ref=runtime_image_ref, pod_image_id=kubernetes_image_id,
    ):
        raise RuntimeError("Node-local CRI metadata is not bound to the Kubernetes runtime image identity")
    if _normalize_sha256_digest(image_config_digest) != expected["configDigest"]:
        raise RuntimeError(f"Runtime image config digest does not match locked {platform_id} manifest")
    observed_digests = {
        digest.lower()
        for reference in [runtime_image_ref, kubernetes_image_id, *(str(value) for value in repo_digests)]
        for digest in re.findall(r"sha256:[0-9a-f]{64}", reference, re.IGNORECASE)
    }
    if not observed_digests.intersection({chain["indexDigest"], expected["manifestDigest"], expected["configDigest"]}):
        raise RuntimeError("CRI image references have no immutable digest linked to the locked OCI chain")
    return {"indexDigest": chain["indexDigest"], **expected}


QUICKSTART_IMAGES = _load_quickstart_images()


def _release_bundle_manifest() -> Optional[Dict[str, Any]]:
    """Return the local Community release manifest when running from an installer bundle."""
    path = ROOT / "release-manifest.json"
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise PermissionError("Refusing an unsafe Community release manifest")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Community release manifest is invalid") from exc
    if (not isinstance(manifest, dict) or manifest.get("release") != "Kordex Community"
            or not re.fullmatch(r"[0-9a-f]{40,64}", str(manifest.get("sourceRevision", "")))):
        raise ValueError("Community release manifest has an invalid product or source identity")
    return manifest


def _chart_path(component: str) -> Path:
    """Use the exact chart from a verified release bundle, or the source chart in development."""
    if component not in SOURCE_CHARTS:
        raise ValueError(f"Unsupported Quickstart chart component: {component}")
    manifest = _release_bundle_manifest()
    if manifest is None:
        chart = SOURCE_CHARTS[component]
        if not chart.is_dir():
            raise FileNotFoundError(f"KORDEX Helm chart missing at {chart}")
        return chart

    rows = manifest.get("components")
    installers = manifest.get("installers")
    if not isinstance(rows, list) or not isinstance(installers, dict):
        raise ValueError("Community release manifest has no component chart inventory")
    row = next((item for item in rows if isinstance(item, dict) and item.get("component") == component), None)
    chart_rel = row.get("helmChart") if isinstance(row, dict) else None
    if not isinstance(chart_rel, str) or chart_rel not in installers.get("helmCharts", []):
        raise ValueError(f"Community release bundle does not declare the {component} Helm chart")
    relative = Path(chart_rel)
    if relative.is_absolute() or ".." in relative.parts or relative.parts[:1] != ("charts",):
        raise ValueError(f"Community release manifest has an unsafe {component} chart path")
    chart = ROOT / relative
    if chart.is_symlink() or not chart.is_file():
        raise FileNotFoundError(f"Pinned Community {component} chart is missing from the release bundle")
    return chart


def _release_image_args(args: argparse.Namespace, component: str, default_repository: str,
                        default_tag: str) -> List[str]:
    """Keep candidate charts' digest pins intact; use mutable tags only in source development."""
    manifest = _release_bundle_manifest()
    repo_attr, tag_attr = {
        "control-plane": ("cp_image_repo", "cp_image_tag"),
        "dashboard": ("dash_image_repo", "dash_image_tag"),
        "agent": ("agent_image_repo", "agent_image_tag"),
    }[component]
    repository = getattr(args, repo_attr, None)
    tag = getattr(args, tag_attr, None)
    if manifest is not None:
        if repository or tag:
            raise ValueError("Image tag overrides are disabled for a digest-pinned Community release bundle")
        return []
    return ["--set", f"image.repository={repository or default_repository}",
            "--set", f"image.tag={tag or default_tag}"]


def _release_image_reference(component: str, development_reference: str) -> str:
    manifest = _release_bundle_manifest()
    if manifest is None:
        return development_reference
    rows = manifest.get("components")
    if not isinstance(rows, list):
        raise ValueError("Community release manifest has no image inventory")
    row = next((item for item in rows if isinstance(item, dict) and item.get("component") == component), None)
    if not isinstance(row, dict):
        raise ValueError(f"Community release bundle does not declare the {component} image")
    image = str(row.get("image", ""))
    digest = str(row.get("digest", ""))
    reference = str(row.get("reference", ""))
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest) or reference != f"{image}@{digest}":
        raise ValueError(f"Community release manifest has an invalid {component} image reference")
    return reference


@dataclasses.dataclass(frozen=True)
class QuickstartPlan:
    profile: str
    kube_context: str
    namespace: str
    release_name: str
    state_dir: str
    maintenance_enabled: bool
    tls_verification_enabled: bool
    cloud_resources_created: int
    manual_credentials_handled: int
    commands_required: int
    steps: List[Dict[str, Any]]


def validate_private_state_dir(state_dir: Path) -> None:
    """Reject symlinked or group/world-writable state directories (fail-closed)."""
    absolute = state_dir.absolute()
    for ancestor in reversed(absolute.parents):
        if ancestor.is_symlink():
            raise PermissionError(f"Refusing state path beneath symlinked directory: {ancestor}")
        if ancestor.exists():
            st = ancestor.lstat()
            if not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"State parent {ancestor} is not a directory")
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o022 and not (st.st_uid == 0 and mode & stat.S_ISVTX):
                raise PermissionError(f"State parent {ancestor} is group/world writable")
    for candidate in (state_dir, state_dir / "secrets", state_dir / "pki"):
        if candidate.is_symlink():
            raise PermissionError(f"Refusing symlinked credential/state path: {candidate}")
        if candidate.exists():
            st = candidate.lstat()
            if not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"State path {candidate} is not a directory")
            if st.st_uid != os.getuid():
                raise PermissionError(f"State path {candidate} is not owned by current user")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise PermissionError(f"State path {candidate} must be 0700 (found {oct(stat.S_IMODE(st.st_mode))})")


def _validate_private_file_parents(path: Path) -> None:
    """Require every existing parent to be a real, non-hostile directory."""
    for parent in reversed(path.absolute().parents):
        if parent.is_symlink():
            raise PermissionError(f"Refusing credential path beneath symlinked directory: {parent}")
        if not parent.exists():
            continue
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Credential path parent {parent} is not a directory")
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o022 and not (st.st_uid == 0 and mode & stat.S_ISVTX):
            raise PermissionError(f"Credential path parent {parent} is group/world writable")


def read_owner_private_file(path: Path, *, maximum_bytes: int = 16384) -> bytes:
    """Read a bounded owner-only regular file without following symlinks."""
    _validate_private_file_parents(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError(f"Refusing symlinked credential file: {path}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise PermissionError(f"Credential file {path} must be a regular file owned by the current user")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise PermissionError(f"Credential file {path} must not be group/world accessible")
        if st.st_size <= 0 or st.st_size > maximum_bytes:
            raise ValueError(f"Credential file {path} has an invalid size")
        data = bytearray()
        while len(data) <= maximum_bytes:
            chunk = os.read(fd, min(4096, maximum_bytes + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > maximum_bytes:
            raise ValueError(f"Credential file {path} exceeds the size limit")
        return bytes(data)
    finally:
        os.close(fd)


def _write_atomic_secret_file(path: Path, content: str) -> None:
    """Create a 0600 secret file atomically with O_NOFOLLOW (never world-readable even briefly)."""
    _validate_private_file_parents(path)
    try:
        existing = read_owner_private_file(path, maximum_bytes=4096)
    except FileNotFoundError:
        existing = b""
    if existing:
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        view = memoryview(content.encode("utf-8"))
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def read_protected_token_file(path: Path) -> str:
    """Read an OIDC bearer token from a regular, non-symlink, owner-only 0600 file."""
    tok = read_owner_private_file(path, maximum_bytes=16384).decode("utf-8").strip()
    if not tok:
        raise ValueError(f"Token file {path} is empty")
    return tok


def generate_unique_install_secrets(state_dir: Path) -> Dict[str, Path]:
    """Generate unique per-install secrets atomically with 0600 permissions; NEVER print values."""
    if state_dir.is_symlink():
        raise PermissionError(f"Refusing symlinked state_dir: {state_dir}")
    sec_dir = state_dir / "secrets"
    if sec_dir.is_symlink():
        raise PermissionError(f"Refusing symlinked secrets dir: {sec_dir}")
    validate_private_state_dir(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    validate_private_state_dir(state_dir)
    os.chmod(state_dir, 0o700)
    sec_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    validate_private_state_dir(state_dir)
    os.chmod(sec_dir, 0o700)
    validate_private_state_dir(state_dir)
    password_names = (
        "postgres-superuser-password",
        "postgres-migrator-password",
        "postgres-runtime-password",
        "keycloak-admin-password",
        "keycloak-database-password",
        "dashboard-session-secret",
    )
    seed_names = (
        "hub-maintenance-signing-seed",
        "hub-audit-signing-seed",
    )
    paths: Dict[str, Path] = {}
    for name in password_names:
        p = sec_dir / name
        _write_atomic_secret_file(p, secrets.token_hex(24) + "\n")
        paths[name] = p
    for name in seed_names:
        p = sec_dir / name
        _write_atomic_secret_file(p, base64.b64encode(os.urandom(32)).decode("ascii").rstrip("=") + "\n")
        paths[name] = p
    return paths


def build_quickstart_postgres_init_sql(migrator_password: str, runtime_password: str,
                                      keycloak_password: str) -> str:
    """Create isolated Hub and IdP databases with generated password material only."""
    passwords = (migrator_password, runtime_password, keycloak_password)
    if any(not re.fullmatch(r"[0-9a-f]{48}", value) for value in passwords):
        raise ValueError("Quickstart database credentials must be generated 48-character lowercase hex values")
    return (
        "DO $$ BEGIN\n"
        f"  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kordex_migrator') THEN CREATE ROLE kordex_migrator LOGIN PASSWORD '{migrator_password}'; END IF;\n"
        f"  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kordex_runtime') THEN CREATE ROLE kordex_runtime LOGIN PASSWORD '{runtime_password}'; END IF;\n"
        f"  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kordex_keycloak') THEN CREATE ROLE kordex_keycloak LOGIN PASSWORD '{keycloak_password}'; END IF;\n"
        "END $$;\n"
        "CREATE DATABASE keycloak OWNER kordex_keycloak;\n"
        "ALTER DATABASE kordex OWNER TO kordex_migrator;\n"
        "GRANT CONNECT ON DATABASE kordex TO kordex_runtime;\n"
        "GRANT USAGE ON SCHEMA public TO kordex_runtime;\n"
        "ALTER DEFAULT PRIVILEGES FOR ROLE kordex_migrator IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO kordex_runtime;\n"
        "ALTER DEFAULT PRIVILEGES FOR ROLE kordex_migrator IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO kordex_runtime;\n"
    )


def build_quickstart_keycloak_realm(dashboard_url: str, admin_password: str) -> Dict[str, Any]:
    """Build the isolated PKCE client and recent-OTP recovery assurance flow."""
    return {
        "realm": "kordex", "enabled": True, "sslRequired": "external",
        **build_keycloak_recovery_authentication(),
        "clients": [{
            "clientId": "kordex-dashboard", "enabled": True, "publicClient": True,
            "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
            "redirectUris": [f"{dashboard_url}/*", f"{dashboard_url}/api/auth/callback", OIDC_CALLBACK_URI],
            "webOrigins": [dashboard_url],
            "attributes": {
                "pkce.code.challenge.method": "S256",
                # Keycloak's post-logout URI validator rejects query strings.
                # The Dashboard itself restricts the return to /login and its
                # single approved status query; keep the provider wildcard on
                # that path only.
                "post.logout.redirect.uris": f"{dashboard_url}/login*",
            },
        }],
        "users": [{
            "username": "kordex-admin", "enabled": True, "emailVerified": True,
            "email": "admin@kordex.local", "firstName": "Kordex", "lastName": "Admin",
            "credentials": [{"type": "password", "value": admin_password, "temporary": False}],
        }],
    }


def _ensure_initial_admin_password(state_dir: Path) -> Tuple[str, bool]:
    """Prompt once for the initial administrator password; never display or log it."""
    path = state_dir / "secrets" / "kordex-admin-password"
    try:
        saved = read_owner_private_file(path, maximum_bytes=512).decode("utf-8").strip()
        if len(saved) < 16:
            raise ValueError("Stored Quickstart administrator password is too short")
        return saved, False
    except FileNotFoundError:
        pass
    if not sys.stdin.isatty():
        raise RuntimeError("First Quickstart install requires an interactive administrator-password setup")
    first = getpass.getpass("Choose the initial KORDEX administrator password (16+ characters): ")
    second = getpass.getpass("Confirm the initial KORDEX administrator password: ")
    if len(first) < 16 or first != second:
        raise ValueError("Administrator password confirmation failed or did not meet the minimum length")
    _write_atomic_secret_file(path, first + "\n")
    return first, True


def check_prerequisites(which_fn: Any = shutil.which) -> Dict[str, bool]:
    return {
        "kubectl": bool(which_fn("kubectl")),
        "helm": bool(which_fn("helm")),
        "openssl": bool(which_fn("openssl")),
    }


def build_quickstart_up_plan(
    *,
    kube_context: str,
    namespace: str,
    release_name: str,
    state_dir: Path,
    profile: str = "quickstart",
    image_registry: str = "",
) -> QuickstartPlan:
    if profile not in ALLOWED_PROFILES:
        raise ValueError(f"Unsupported profile {profile!r}; allowed: {ALLOWED_PROFILES}")
    if not kube_context.strip():
        raise ValueError("Explicit --kube-context is required to prevent accidental deployment to the wrong cluster")
    hub_chart = _chart_path("control-plane")

    steps: List[Dict[str, Any]] = [
        {
            "id": "qs-01-preflight",
            "description": "Verify kubectl, helm, openssl, and target Kubernetes context",
            "command": ["kubectl", "--context", kube_context, "cluster-info"],
        },
        {
            "id": "qs-02-namespace-and-secrets",
            "description": "Create namespace, private TLS CA, Ed25519 signing keys, and unique 0600 Kubernetes Secrets (never printed)",
            "command": ["kubectl", "--context", kube_context, "create", "namespace", namespace, "--dry-run=client", "-o", "yaml"],
        },
        {
            "id": "qs-03-bundled-dependencies",
            "description": "Deploy bundled PostgreSQL 17 and bundled Keycloak OIDC with strict private TLS",
            "command": ["kubectl", "--context", kube_context, "-n", namespace, "get", "pods"],
        },
        {
            "id": "qs-04-helm-hub-install",
            "description": "Install KORDEX Hub (API, scheduler, dashboard, edge, migrations) via existing Helm charts with maintenance disabled by default",
            "command": [
                "helm", "upgrade", "--install", release_name, str(hub_chart),
                "--kube-context", kube_context,
                "--namespace", namespace,
                "--wait", "--timeout", "10m",
                "--set", "credentialsSecretName=kordex-hub-credentials",
                "--set", "caSecretName=kordex-ca",
                "--set", f"oidc.issuer={QUICKSTART_OIDC_ISSUER}",
                "--set", "oidc.audience=kordex-dashboard",
                "--set", f"recovery.requiredACR={RECOVERY_REQUIRED_ACR}",
                "--set", "maintenance.enabled=false",
            ] + (["--set", f"global.imageRegistry={image_registry}"] if image_registry else []),
        },
        {
            "id": "qs-05-health-and-readiness",
            "description": "Verify /healthz, /readyz, and default org/site/fleet bootstrap",
            "command": ["kubectl", "--context", kube_context, "-n", namespace, "get", "deploy"],
        },
    ]
    return QuickstartPlan(
        profile=profile,
        kube_context=kube_context,
        namespace=namespace,
        release_name=release_name,
        state_dir=str(state_dir),
        maintenance_enabled=False,
        tls_verification_enabled=True,
        cloud_resources_created=0,
        manual_credentials_handled=0,
        commands_required=1,
        steps=steps,
    )


def build_connect_plan(
    *,
    spoke_context: str,
    hub_url: str,
    ca_cert: Path,
    cluster_name: str,
    profile: str = "observer",
) -> Dict[str, Any]:
    if not hub_url.startswith("https://"):
        raise ValueError("Refusing non-HTTPS Hub URL; TLS verification is mandatory")
    if profile not in ("observer", "maintenance"):
        raise ValueError("Enrollment profile must be 'observer' (default) or 'maintenance'")
    return {
        "spokeContext": spoke_context,
        "hubUrl": hub_url,
        "caCert": str(ca_cert),
        "clusterName": cluster_name,
        "profile": profile,
        "maintenanceEnabled": profile == "maintenance",
        "manualCertOrTokenCopy": False,
        "command": [
            "helm", "upgrade", "--install", "kordex-agent", str(_chart_path("agent")),
            "--kube-context", spoke_context,
            "--namespace", "kordex-system", "--create-namespace",
            "--set", f"controlPlaneURL={hub_url}",
            "--set", f"clusterID={cluster_name}",
            "--set", "caSecretName=kordex-agent-ca",
            "--set", "enrollmentSecretName=kordex-agent-enrollment",
            "--set", f"maintenance.enabled={'true' if profile == 'maintenance' else 'false'}",
            "--wait", "--timeout", "5m",
        ],
    }


def build_uninstall_plan(*, kube_context: str, namespace: str, release_name: str) -> Dict[str, Any]:
    """Safe uninstall preserving CRDs and cluster-scoped safety state (never blanket kubectl delete -k)."""
    return {
        "kubeContext": kube_context,
        "namespace": namespace,
        "releaseName": release_name,
        "preservesCRDs": True,
        "commands": [
            ["helm", "uninstall", release_name, "--kube-context", kube_context, "--namespace", namespace],
        ],
    }


def _kc_base(kubeconfig: Optional[Path], kube_context: str) -> List[str]:
    cmd = ["kubectl"]
    if kubeconfig:
        cmd.append(f"--kubeconfig={kubeconfig}")
    if kube_context:
        cmd.extend(["--context", kube_context])
    return cmd


def _helm_base(kubeconfig: Optional[Path], kube_context: str) -> List[str]:
    cmd = ["helm"]
    if kubeconfig:
        cmd.append(f"--kubeconfig={kubeconfig}")
    if kube_context:
        cmd.extend(["--kube-context", kube_context])
    return cmd


def _run(cmd: List[str], *, input_text: Optional[str] = None, timeout: int = 300) -> str:
    proc = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(cmd[:6])}\n{proc.stderr.strip()[:600]}")
    return proc.stdout


def _safe_kubernetes_status_message(value: Any) -> str:
    """Keep a short runtime diagnosis while stripping credential-shaped data."""
    if not isinstance(value, str):
        return ""
    message = re.sub(r"[\x00-\x1f\x7f]+", " ", value)
    message = re.sub(r"(?i)\b(bearer|basic)\s+[^\s,;]+", r"\1 [REDACTED]", message)
    message = re.sub(r"(?i)\b(password|passwd|token|secret|credential|authorization|api[_-]?key)\s*[=:]\s*[^\s,;]+",
                     r"\1=[REDACTED]", message)
    message = re.sub(r"(?i)(https?://)[^/\s@]+@", r"\1[REDACTED]@", message)
    message = re.sub(r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "[JWT REDACTED]", message)
    message = re.sub(r"(?<![A-Za-z0-9])[A-Za-z0-9_-]{48,}(?![A-Za-z0-9])", "[LONG VALUE REDACTED]", message)
    return message[:500]


def summarize_workload_startup_state(pods: Dict[str, Any], events: Dict[str, Any]) -> str:
    """Return bounded pod readiness facts without logs, environment, or secret data."""
    pod_rows = []
    for pod in pods.get("items", [])[:10]:
        status = pod.get("status", {})
        containers = []
        for kind in ("initContainerStatuses", "containerStatuses"):
            for container in status.get(kind, [])[:10]:
                state = container.get("state", {})
                waiting = state.get("waiting", {})
                terminated = state.get("terminated", {})
                last_terminated = container.get("lastState", {}).get("terminated", {})
                running = state.get("running", {})
                containers.append({
                    "name": container.get("name", "unknown"),
                    "ready": bool(container.get("ready", False)),
                    "waitingReason": waiting.get("reason", ""),
                    "waitingMessage": _safe_kubernetes_status_message(waiting.get("message", "")),
                    "terminatedReason": terminated.get("reason", ""),
                    "exitCode": terminated.get("exitCode"),
                    "lastTerminationReason": last_terminated.get("reason", ""),
                    "lastTerminationExitCode": last_terminated.get("exitCode"),
                    "startedAt": running.get("startedAt", ""),
                })
        pod_rows.append({
            "name": pod.get("metadata", {}).get("name", "unknown"),
            "phase": status.get("phase", "Unknown"),
            "containers": containers,
            "conditions": [{
                "type": condition.get("type", "unknown"),
                "status": condition.get("status", "Unknown"),
                "reason": condition.get("reason", ""),
                "message": _safe_kubernetes_status_message(condition.get("message", "")),
            } for condition in status.get("conditions", [])[:10]],
        })
    related_names = {row["name"] for row in pod_rows}
    event_reasons: Dict[str, int] = {}
    for event in events.get("items", []):
        if (event.get("type") == "Warning"
                and event.get("involvedObject", {}).get("name") in related_names):
            reason = event.get("reason", "Warning")
            event_reasons[reason] = min(event_reasons.get(reason, 0) + 1, 100)
    return json.dumps({"pods": pod_rows, "warningEventReasons": event_reasons},
                      sort_keys=True, separators=(",", ":"))


def summarize_postgres_startup_state(pods: Dict[str, Any], pvcs: Dict[str, Any], events: Dict[str, Any]) -> str:
    """Return bounded PostgreSQL readiness facts without including secret data."""
    state = json.loads(summarize_workload_startup_state(pods, events))
    state["persistentVolumeClaims"] = [{
        "name": claim.get("metadata", {}).get("name", "unknown"),
        "phase": claim.get("status", {}).get("phase", "Unknown"),
    } for claim in pvcs.get("items", [])[:10]]
    return json.dumps(state, sort_keys=True, separators=(",", ":"))


def _kapply(kc: List[str], obj: Dict[str, Any]) -> None:
    _run(kc + ["apply", "-f", "-"], input_text=json.dumps(obj))


def _ensure_pki(state_dir: Path, hub_ip: str, namespace: str) -> Dict[str, Path]:
    pki_dir = state_dir / "pki"
    if pki_dir.is_symlink():
        raise PermissionError(f"Refusing symlinked PKI directory: {pki_dir}")
    pki_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(pki_dir, 0o700)
    ca_key = pki_dir / "ca.key"
    ca_crt = pki_dir / "ca.crt"
    def publish_new_file(staged: Path, destination: Path) -> None:
        os.chmod(staged, 0o600)
        try:
            os.link(staged, destination, follow_symlinks=False)
        except FileExistsError:
            # Another invocation may have won the race. The installed path is
            # validated by read_owner_private_file before it is used.
            read_owner_private_file(destination, maximum_bytes=65536)
        staged.unlink(missing_ok=True)

    if ca_key.exists() != ca_crt.exists():
        raise RuntimeError("Quickstart CA key and certificate are incomplete; refusing implicit replacement")
    if ca_key.exists():
        read_owner_private_file(ca_key, maximum_bytes=65536)
        read_owner_private_file(ca_crt, maximum_bytes=65536)
    else:
        with tempfile.TemporaryDirectory(prefix=".kordex-pki-", dir=pki_dir) as tmp:
            tmp_dir = Path(tmp)
            staged_key, staged_crt = tmp_dir / "ca.key", tmp_dir / "ca.crt"
            _run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(staged_key), "-out", str(staged_crt), "-days", "30",
                "-subj", "/CN=Kordex Quickstart Private CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            ])
            publish_new_file(staged_key, ca_key)
            try:
                publish_new_file(staged_crt, ca_crt)
            except Exception:
                ca_key.unlink(missing_ok=True)
                raise

    def _issue(name: str, cn: str, sans: str) -> Tuple[Path, Path]:
        key = pki_dir / f"{name}.key"
        crt = pki_dir / f"{name}.crt"
        if crt.exists() != key.exists():
            raise RuntimeError(f"Quickstart {name} certificate/key pair is incomplete; refusing implicit replacement")
        if crt.exists():
            read_owner_private_file(key, maximum_bytes=65536)
            read_owner_private_file(crt, maximum_bytes=65536)
            return crt, key
        with tempfile.TemporaryDirectory(prefix=f".kordex-{name}-", dir=pki_dir) as tmp:
            tmp_dir = Path(tmp)
            staged_key, staged_crt = tmp_dir / f"{name}.key", tmp_dir / f"{name}.crt"
            csr, ext = tmp_dir / f"{name}.csr", tmp_dir / f"{name}.ext"
            ext.write_text(f"subjectAltName={sans}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
            os.chmod(ext, 0o600)
            _run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(staged_key), "-out", str(csr), "-subj", f"/CN={cn}"])
            _run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(staged_crt), "-days", "30", "-extfile", str(ext)])
            publish_new_file(staged_key, key)
            try:
                publish_new_file(staged_crt, crt)
            except Exception:
                key.unlink(missing_ok=True)
                raise
        return crt, key

    pg_crt, pg_key = _issue("postgres", f"kordex-postgres.{namespace}.svc.cluster.local", f"DNS:kordex-postgres,DNS:kordex-postgres.{namespace}.svc,DNS:kordex-postgres.{namespace}.svc.cluster.local")
    kc_crt, kc_key = _issue("keycloak", "keycloak.localhost", f"DNS:keycloak.localhost,DNS:keycloak,DNS:keycloak.{namespace}.svc,DNS:keycloak.{namespace}.svc.cluster.local,DNS:localhost,IP:127.0.0.1,IP:{hub_ip}")
    edge_crt, edge_key = _issue("edge", "kordex-edge", f"DNS:kordex-edge,DNS:kordex-edge.{namespace}.svc.cluster.local,DNS:localhost,IP:127.0.0.1,IP:{hub_ip}")
    return {
        "ca_crt": ca_crt, "pg_crt": pg_crt, "pg_key": pg_key,
        "kc_crt": kc_crt, "kc_key": kc_key, "edge_crt": edge_crt, "edge_key": edge_key,
    }


def _wait_tcp(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for local port-forward {host}:{port}")


def _http_json(method: str, url: str, ca_crt: Path, *, token: str = "", body: Any = None, form: Optional[Dict[str, str]] = None, timeout: int = 20) -> Tuple[int, Any]:
    ctx = ssl.create_default_context(cafile=str(ca_crt))
    headers: Dict[str, str] = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data: Optional[bytes] = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urllib.parse.urlencode(form).encode("utf-8")
    elif body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8") or "{}"
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        # Sanitized error: never reflect raw HTTP response body (may contain echoed tokens/PII)
        parsed_url = urllib.parse.urlsplit(url)
        raise RuntimeError(f"HTTP {exc.code} from {method} {parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}") from None


def verify_target_cluster_identity(
    kc: List[str],
    *,
    expected_uid: str = "",
    forbidden_uid: str = "",
    runner_fn: Any = _run,
) -> str:
    """Verify target Kubernetes cluster kube-system UID before any mutation."""
    try:
        actual_uid = runner_fn(kc + ["get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"]).strip()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        detail = str(exc).lower()
        if (
            any(marker in detail for marker in ("context does not exist", "context not found", "no context exists", "cannot find context"))
            or ("context" in detail and "does not exist" in detail)
        ):
            raise RuntimeError("The selected kubeconfig context is missing. Use the existing kubeconfig that contains the intended context; no cluster changes were made.") from None
        if any(marker in detail for marker in ("x509:", "certificate signed by unknown authority", "certificate has expired", "tls: failed to verify certificate", "certificate is valid for")):
            raise RuntimeError("Kubernetes API TLS verification failed. Check the selected API hostname, certificate validity, and trusted CA; TLS verification remains enabled and no cluster changes were made.") from None
        if isinstance(exc, subprocess.TimeoutExpired) or any(marker in detail for marker in (
            "unable to connect to the server", "context deadline exceeded", "i/o timeout",
            "connection refused", "no route to host", "network is unreachable", "dial tcp",
            "connection timed out", "operation timed out",
        )):
            raise RuntimeError("Kubernetes API is unreachable from this execution environment. Check the existing private route, VPN, SSH/IAP tunnel, or API endpoint; no cluster changes were made.") from None
        if any(marker in detail for marker in ("unauthorized", "forbidden", "authentication required", "you must be logged in")):
            raise RuntimeError("Kubernetes API was reached but the selected identity lacks read permission for the cluster UID; use an authorized read-only context. No cluster changes were made.") from None
        raise RuntimeError("Kubernetes target identity could not be verified; no cluster changes were made. Check the explicit kubeconfig, context, API reachability, and read-only permissions.") from None
    if not actual_uid:
        raise RuntimeError("Target Kubernetes cluster identity (kube-system UID) could not be verified; no cluster changes were made")
    if expected_uid and actual_uid != expected_uid:
        raise RuntimeError(f"Target cluster UID mismatch: expected {expected_uid}, got {actual_uid}")
    if forbidden_uid and actual_uid == forbidden_uid:
        raise RuntimeError(f"Refusing to enroll Hub cluster ({actual_uid}) as a separate spoke without --allow-colocated-hub")
    return actual_uid


def confirm_target_cluster_identity(kc: List[str], *, expected_uid: str, label: str, runner_fn: Any = _run) -> str:
    """Require a recorded or typed cluster UID before mutating a cluster."""
    actual_uid = verify_target_cluster_identity(kc, expected_uid=expected_uid, runner_fn=runner_fn)
    if expected_uid:
        return actual_uid
    if not sys.stdin.isatty():
        raise RuntimeError(f"Non-interactive {label} requires --expected-kube-system-uid")
    print(f"Target {label} Kubernetes kube-system UID: {actual_uid}", file=sys.stderr)
    typed = input("Type that UID to confirm the target cluster: ").strip()
    if typed != actual_uid:
        raise RuntimeError(f"{label} target identity confirmation did not match")
    return actual_uid


def discover_cluster_registration_provider(
    kube_context: str,
    nodes: Dict[str, Any],
    *,
    gcp_project_id: str = "",
    gcp_location: str = "",
) -> Dict[str, Any]:
    """Return conservative registration metadata from consistent Kubernetes node evidence.

    GKE registration is useful metadata for provider-plan matching, but does not
    authorize provider operations. Regional-versus-zonal location cannot always
    be inferred from a single node, so custom/ambiguous contexts require the
    operator to provide the exact GKE location explicitly.
    """
    items = nodes.get("items") if isinstance(nodes, dict) else None
    if not isinstance(items, list):
        raise RuntimeError("Target Kubernetes node inventory is invalid; provider metadata was not inferred")
    if not items:
        raise RuntimeError("Target Kubernetes cluster has no nodes to verify provider metadata; no cluster changes were made")

    observed: List[Dict[str, str]] = []
    gke_markers = 0
    for item in items:
        if not isinstance(item, dict):
            raise RuntimeError("Target Kubernetes node inventory contains an invalid entry")
        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        labels = metadata.get("labels") if isinstance(metadata.get("labels"), dict) else {}
        spec = item.get("spec") if isinstance(item.get("spec"), dict) else {}
        provider_id = str(spec.get("providerID", ""))
        pool = str(labels.get("cloud.google.com/gke-nodepool", ""))
        # A GCE provider ID alone is not a GKE signal: self-managed kubeadm,
        # K3s, and RKE2 clusters on Compute Engine use the same ID form.
        if pool:
            gke_markers += 1
        match = re.fullmatch(r"gce://([a-z][a-z0-9-]{4,28}[a-z0-9])/([a-z]+-[a-z]+[0-9]+-[a-z])/([^/]+)", provider_id)
        zone = str(labels.get("topology.kubernetes.io/zone", ""))
        region = str(labels.get("topology.kubernetes.io/region", ""))
        if match is None or not pool:
            observed.append({"complete": "false", "providerId": provider_id, "pool": pool, "zone": zone, "region": region})
            continue
        project, provider_zone, _instance = match.groups()
        if zone and zone != provider_zone:
            raise RuntimeError("GKE node zone label conflicts with provider ID; provider metadata was not inferred")
        if not region:
            region_match = re.fullmatch(r"([a-z]+-[a-z]+[0-9]+)-[a-z]", provider_zone)
            region = region_match.group(1) if region_match else ""
        if not region or not re.fullmatch(r"[a-z]+-[a-z]+[0-9]+", region) or not provider_zone.startswith(region + "-"):
            raise RuntimeError("GKE node region and zone could not be verified; provider metadata was not inferred")
        observed.append({"complete": "true", "project": project, "zone": provider_zone, "region": region, "pool": pool})

    if gke_markers == 0:
        if gcp_project_id or gcp_location:
            raise RuntimeError("GKE metadata was supplied but the target nodes do not identify a GKE cluster")
        return {"provider": "self-managed"}
    if gke_markers != len(items) or any(row.get("complete") != "true" for row in observed):
        raise RuntimeError("Target nodes contain incomplete or mixed GKE provider evidence; provider metadata was not inferred")

    projects = {row["project"] for row in observed}
    regions = {row["region"] for row in observed}
    if len(projects) != 1 or len(regions) != 1:
        raise RuntimeError("Target nodes disagree on GKE project or region; provider metadata was not inferred")
    project = next(iter(projects))
    region = next(iter(regions))
    if gcp_project_id and gcp_project_id != project:
        raise RuntimeError("--gcp-project-id does not match the target nodes' verified GKE project")

    # Node locations cannot distinguish a regional control plane from a zonal
    # control plane with multi-zone node locations (or the reverse with a
    # single-zone pool). Require the canonical gcloud context or explicit
    # operator-supplied location, and only use Node evidence to validate region.
    context_location = ""
    parts = kube_context.split("_")
    if len(parts) == 4 and parts[0] == "gke" and parts[1] == project:
        context_location = parts[2]

    def location_region(value: str) -> str:
        zone_match = re.fullmatch(r"([a-z]+-[a-z]+[0-9]+)-[a-z]", value)
        if zone_match:
            return zone_match.group(1)
        if re.fullmatch(r"[a-z]+-[a-z]+[0-9]+", value):
            return value
        return ""

    if context_location and location_region(context_location) != region:
        raise RuntimeError("Canonical GKE kube-context location conflicts with the target nodes' region")
    if gcp_location and location_region(gcp_location) != region:
        raise RuntimeError("--gcp-location does not match the target nodes' verified GKE region")
    if context_location and gcp_location and context_location != gcp_location:
        raise RuntimeError("--gcp-location conflicts with the canonical GKE kube-context location")
    location = gcp_location or context_location
    if not location:
        raise RuntimeError("GKE was detected but its control-plane zone or region is ambiguous; rerun connect with --gcp-location")
    return {"provider": "gke", "providerMetadata": {"gcpProjectId": project, "location": location}}


def ensure_existing_registration_provider(existing: Dict[str, Any], discovered: Dict[str, Any]) -> None:
    """Never silently reclassify or rewrite metadata on a permanent registration."""
    if existing.get("provider") != discovered.get("provider"):
        raise RuntimeError("Existing cluster registration has a different provider class; no registration was changed. Resolve the existing provider metadata with an authorized Hub administrator before reconnecting")
    actual_metadata = existing.get("providerMetadata") or None
    expected_metadata = discovered.get("providerMetadata") or None
    if actual_metadata != expected_metadata:
        raise RuntimeError("Existing cluster registration provider metadata differs from the target; no registration was changed. Resolve the metadata with an authorized Hub administrator before reconnecting")


def write_private_json(path: Path, value: Dict[str, Any]) -> None:
    """Atomically persist non-secret installer identity without following a target symlink."""
    _validate_private_file_parents(path)
    if path.is_symlink():
        raise PermissionError(f"Refusing symlinked installer state file: {path}")
    encoded = (json.dumps(value, indent=2) + "\n").encode("utf-8")
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        view = memoryview(encoded)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def collect_pod_image_ids(
    kc: List[str], namespace: str, runner_fn: Any = _run, *, expected_cluster_uid: str = ""
) -> List[Dict[str, str]]:
    """Collect Pod, container, node and cluster identities from the selected API server."""
    kube_system = json.loads(runner_fn(kc + ["get", "namespace", "kube-system", "-o", "json"]))
    cluster_uid = str(kube_system.get("metadata", {}).get("uid", "")).strip()
    if not cluster_uid:
        raise RuntimeError("Selected Kubernetes API did not return the kube-system namespace UID")
    if expected_cluster_uid and cluster_uid != expected_cluster_uid:
        raise RuntimeError("Selected Kubernetes context does not match the recorded cluster identity")
    nodes = json.loads(runner_fn(kc + ["get", "nodes", "-o", "json"]))
    node_index = {
        str(node.get("metadata", {}).get("name", "")): {
            "uid": str(node.get("metadata", {}).get("uid", "")),
            "architecture": str(node.get("status", {}).get("nodeInfo", {}).get("architecture", "")),
        }
        for node in nodes.get("items", [])
    }
    raw = runner_fn(kc + ["-n", namespace, "get", "pods", "-o", "json"])
    pods = json.loads(raw).get("items", [])
    out: List[Dict[str, str]] = []
    for pod in pods:
        metadata = pod.get("metadata", {})
        pname = metadata.get("name", "")
        pod_uid = str(metadata.get("uid", ""))
        owners = metadata.get("ownerReferences", [])
        owner = next((item for item in owners if item.get("controller")), owners[0] if owners else {})
        node_name = pod.get("spec", {}).get("nodeName", "")
        status = pod.get("status", {})
        for container_type, statuses in (
            ("container", status.get("containerStatuses", [])),
            ("initContainer", status.get("initContainerStatuses", [])),
            ("ephemeralContainer", status.get("ephemeralContainerStatuses", [])),
        ):
            for cs in statuses:
                pod_labels = metadata.get("labels", {}) or {}
                selected_labels = {
                    key: str(pod_labels[key])[:256]
                    for key in (
                        "app.kubernetes.io/name", "app.kubernetes.io/instance",
                        "app.kubernetes.io/part-of", "app.kubernetes.io/component",
                        "app.kubernetes.io/managed-by", "kordex.io/component",
                        "kordex.io/managed-by",
                    )
                    if isinstance(pod_labels.get(key), str)
                }
                out.append({
                    "pod": pname,
                    "podUID": pod_uid,
                    "podNamespace": namespace,
                    "podOwnerKind": str(owner.get("kind", "")),
                    "podOwnerName": str(owner.get("name", "")),
                    "podLabels": selected_labels,
                    "clusterUID": cluster_uid,
                    "nodeName": node_name,
                    "nodeUID": node_index.get(node_name, {}).get("uid", ""),
                    "nodeArchitecture": node_index.get(node_name, {}).get("architecture", ""),
                    "phase": status.get("phase", ""),
                    "containerType": container_type,
                    "container": cs.get("name", ""),
                    "containerID": str(cs.get("containerID", "")),
                    "image": cs.get("image", ""),
                    "imageID": cs.get("imageID", ""),
                    "containerState": next((name for name, value in cs.get("state", {}).items() if value), "unknown"),
                    "containerExitCode": cs.get("state", {}).get("terminated", {}).get("exitCode"),
                })
    return out


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 of a regular non-symlink file in bounded chunks."""
    if path.is_symlink() or not path.is_file():
        raise PermissionError(f"Refusing non-regular or symlinked artifact file: {path}")
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _resolve_cosign_binary(explicit_path: Optional[Path] = None) -> str:
    if explicit_path is not None:
        if explicit_path.is_symlink() or not explicit_path.is_file():
            raise FileNotFoundError(f"Configured cosign binary not found: {explicit_path}")
        return str(explicit_path)
    env_bin = os.environ.get("KORDEX_COSIGN_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    arch = {"x86_64": "linux-amd64", "aarch64": "linux-arm64"}.get(platform.machine(), "")
    packaged = ROOT / "bin" / "tools" / arch / "cosign" if arch else Path("/nonexistent")
    if packaged.is_file():
        return str(packaged)
    packaged = Path.home() / ".local/state/kordex/private-candidates/tools/bin/cosign"
    if packaged.is_file():
        return str(packaged)
    found = shutil.which("cosign")
    if found:
        return found
    raise FileNotFoundError("Pinned Cosign binary is unavailable; install the KORDEX verification tools bundle")


def _verification_tool_lock(*candidate_dirs: Path) -> Dict[str, Any]:
    """Load tool pins from the trusted KORDEX installer source, never from candidate artifacts."""
    root = Path(__file__).resolve().parents[1]
    build_lock = root / "scripts" / "community-local-build-tools.json"
    skopeo_lock = root / "tools" / "skopeo" / "rocky-10.json"
    for path in (build_lock, skopeo_lock):
        if path.is_symlink() or not path.is_file():
            raise PermissionError("Trusted verifier tool lock is missing or not a regular file")
        info = path.stat()
        if info.st_mode & 0o022:
            raise PermissionError("Trusted verifier tool lock has unsafe write permissions")
        resolved_path = path.resolve()
        for candidate_dir in candidate_dirs:
            if resolved_path.is_relative_to(candidate_dir.resolve()):
                raise PermissionError("Verifier tool pins must be installed outside the candidate bundle")
    build = json.loads(build_lock.read_text(encoding="utf-8"))
    skopeo = json.loads(skopeo_lock.read_text(encoding="utf-8"))
    machine = platform.machine()
    cosign_pins = build.get("quickstartVerifier", {}).get("cosign", {})
    kubectl_pins = build.get("quickstartVerifier", {}).get("kubectl", {})
    skopeo_arch = {"x86_64": "linux-amd64", "aarch64": "linux-arm64"}.get(machine, "")
    cosign_pin = cosign_pins.get(skopeo_arch)
    kubectl_pin = kubectl_pins.get(skopeo_arch)
    skopeo_pin = skopeo.get("profiles", {}).get(skopeo_arch)
    if (not isinstance(cosign_pin, dict) or not isinstance(kubectl_pin, dict)
            or not isinstance(skopeo_pin, dict)):
        raise RuntimeError(f"Pinned Quickstart artifact-verification tools are unavailable for {machine}")
    kubectl_version = str(kubectl_pin.get("version", ""))
    kubectl_sha256 = str(kubectl_pin.get("sha256", "")).lower()
    if not re.fullmatch(r"v\d+\.\d+\.\d+", kubectl_version) or not re.fullmatch(r"[0-9a-f]{64}", kubectl_sha256):
        raise RuntimeError(f"Pinned Quickstart kubectl version or SHA-256 is invalid for {machine}")
    return {
        "cosignVersion": str(cosign_pin.get("version", "")),
        "cosignSha256": str(cosign_pin.get("sha256", "")).lower(),
        "skopeoVersion": str(skopeo_pin.get("version", "")),
        "skopeoSha256": str(skopeo_pin.get("binarySha256", "")).lower(),
        "skopeoPath": str((root / "bin" / "tools" / "skopeo") if (root / "bin" / "tools" / "skopeo").is_file() else skopeo_pin.get("binaryPath", "/usr/bin/skopeo")),
        "kubectlVersion": kubectl_version,
        "kubectlSha256": kubectl_sha256,
        "kubectlPath": str((root / "bin" / "tools" / skopeo_arch / "kubectl")
                            if (root / "bin" / "tools" / skopeo_arch / "kubectl").is_file()
                            else os.environ.get("KORDEX_KUBECTL_BIN", "/usr/bin/kubectl")),
    }


def _verify_pinned_executable(
    path: Path, expected_sha256: str, version_cmd: Sequence[str], version_pattern: str,
    *, candidate_dirs: Sequence[Path] = (),
) -> str:
    if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
        raise PermissionError(f"Pinned verifier tool is unavailable: {path.name}")
    resolved_path = path.resolve()
    for candidate_dir in candidate_dirs:
        if resolved_path.is_relative_to(candidate_dir.resolve()):
            raise PermissionError("Verifier executable must be installed outside the candidate bundle")
    parent = path.parent.lstat()
    if path.parent.is_symlink() or parent.st_mode & 0o022:
        raise PermissionError(f"Pinned verifier tool directory is unsafe: {path.parent}")
    if _sha256_file(path).lower() != expected_sha256:
        raise PermissionError(f"Pinned verifier tool digest mismatch: {path.name}")
    result = subprocess.run(
        [str(path), *version_cmd], capture_output=True, text=True, timeout=10,
        env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C"},
        stdin=subprocess.DEVNULL,
    )
    if result.returncode != 0 or not re.search(version_pattern, f"{result.stdout}\n{result.stderr}"):
        raise PermissionError(f"Pinned verifier tool version mismatch: {path.name}")
    return str(path)


def _rootless_oci_tool_command(command: Sequence[str]) -> List[str]:
    """Use a disposable user namespace so upstream OCI tools can unpack root-owned archive entries safely."""
    if os.geteuid() == 0:
        return list(command)
    unshare = Path("/usr/bin/unshare")
    if unshare.is_symlink() or not unshare.is_file() or not os.access(unshare, os.X_OK):
        raise RuntimeError("Rootless OCI archive verification requires the system unshare utility")
    info = unshare.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError("The system unshare utility is not protected by root ownership and permissions")
    return [str(unshare), "--user", "--map-root-user", "--", *command]


def _ensure_independent_signing_key(public_key_path: Path, *candidate_dirs: Path) -> None:
    """Ensure the trusted public key is provisioned outside every candidate-controlled input directory."""
    if public_key_path.is_symlink() or not public_key_path.is_file():
        raise PermissionError(f"Refusing non-regular or symlinked trusted signing key: {public_key_path}")
    resolved_key = public_key_path.resolve()
    for candidate_dir in candidate_dirs:
        if candidate_dir.is_symlink() or not candidate_dir.is_dir():
            raise PermissionError("Candidate inputs must be stored under regular directories")
        resolved_dir = candidate_dir.resolve()
        try:
            resolved_key.relative_to(resolved_dir)
        except ValueError:
            continue
        raise PermissionError(f"Trusted signing key {public_key_path} must be provisioned outside candidate directory {candidate_dir}")


def _stage_candidate_file(source: Path, destination: Path, *, maximum_bytes: int) -> Tuple[int, str]:
    """Copy one candidate file without following links into a verifier-owned directory."""
    if source.parent.is_symlink() or not source.parent.is_dir():
        raise PermissionError(f"Candidate input directory is not a regular directory: {source.parent}")
    source_dir = source.parent.resolve(strict=True)
    dir_fd = os.open(source_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    source_fd = -1
    try:
        before = os.stat(source.name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_size < 0 or before.st_size > maximum_bytes:
            raise PermissionError(f"Candidate input is not a bounded regular file: {source.name}")
        source_fd = os.open(source.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
        opened = os.fstat(source_fd)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise PermissionError(f"Candidate input changed while opening: {source.name}")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(source_fd, "rb", closefd=False) as reader, destination.open("xb") as writer:
            os.chmod(destination, 0o600)
            while True:
                chunk = reader.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > maximum_bytes:
                    raise ValueError(f"Candidate input exceeds size limit: {source.name}")
                digest.update(chunk)
                writer.write(chunk)
            writer.flush()
            os.fsync(writer.fileno())
        after = os.fstat(source_fd)
        if (after.st_dev, after.st_ino, after.st_size) != (opened.st_dev, opened.st_ino, total):
            raise PermissionError(f"Candidate input changed while staging: {source.name}")
        destination.chmod(0o400)
        return total, digest.hexdigest()
    finally:
        if source_fd >= 0:
            os.close(source_fd)
        os.close(dir_fd)


def verify_cosign_signed_inventory(
    inventory_path: Path,
    bundle_path: Path,
    public_key_path: Path,
    *,
    artifact_dir: Path,
    cosign_bin: Optional[Path] = None,
    runner_fn: Any = subprocess.run,
) -> Tuple[Dict[str, Any], str]:
    """Verify an authoritative release inventory JSON using upstream cosign verify-blob (offline/air-gapped)."""
    _ensure_independent_signing_key(public_key_path, artifact_dir, inventory_path.parent, bundle_path.parent)
    for p in (inventory_path, bundle_path):
        if p.is_symlink() or not p.is_file():
            raise PermissionError(f"Refusing non-regular or symlinked inventory input: {p}")
    pins = _verification_tool_lock(artifact_dir, inventory_path.parent, bundle_path.parent)
    cosign = _verify_pinned_executable(
        Path(_resolve_cosign_binary(cosign_bin)), pins["cosignSha256"], ["version"],
        rf"GitVersion:\s*{re.escape(pins['cosignVersion'])}(?:\s|$)",
        candidate_dirs=(artifact_dir, inventory_path.parent, bundle_path.parent),
    )
    with tempfile.TemporaryDirectory(prefix="kordex-inventory-verify-") as temp:
        tempdir = Path(temp)
        tempdir.chmod(0o700)
        staged_inventory = tempdir / "release-inventory.json"
        staged_bundle = tempdir / "release-inventory.cosign.bundle.json"
        _, inventory_sha256 = _stage_candidate_file(inventory_path, staged_inventory, maximum_bytes=2 * 1024 * 1024)
        _stage_candidate_file(bundle_path, staged_bundle, maximum_bytes=16 * 1024 * 1024)
        cmd = [
            cosign, "verify-blob",
            "--key", str(public_key_path),
            "--bundle", str(staged_bundle),
            "--insecure-ignore-tlog=true",
            str(staged_inventory),
        ]
        proc = runner_fn(
            cmd, capture_output=True, text=True, timeout=30,
            env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C", "NO_PROXY": "*", "no_proxy": "*"},
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            raise ValueError(f"Cosign signature verification failed for {inventory_path.name}")
        raw = read_owner_private_file(staged_inventory, maximum_bytes=2 * 1024 * 1024)
        if hashlib.sha256(raw).hexdigest() != inventory_sha256:
            raise ValueError("Staged release inventory changed after signature verification")
        manifest = json.loads(raw.decode("utf-8"))
        _validate_signed_inventory(manifest)
        return manifest, inventory_sha256


def _validate_signed_inventory(manifest: Dict[str, Any]) -> None:
    source = str(manifest.get("sourceCommit", ""))
    artifacts = manifest.get("artifacts")
    if not re.fullmatch(r"[0-9a-f]{40,64}", source) or not isinstance(artifacts, list) or not artifacts:
        raise ValueError("Signed release inventory has an invalid source identity or empty artifact list")
    seen_component_platforms: set[Tuple[str, str]] = set()
    seen_tags: set[str] = set()
    for entry in artifacts:
        if not isinstance(entry, dict):
            raise ValueError("Signed release inventory contains an invalid artifact entry")
        component = str(entry.get("component", ""))
        tag = str(entry.get("tag", ""))
        archive = str(entry.get("archiveFile", ""))
        revision = str(entry.get("sourceRevision", ""))
        platform_id = str(entry.get("platform", ""))
        component_platform = (component, platform_id)
        if (not component or component_platform in seen_component_platforms or not tag or tag in seen_tags
                or Path(archive).name != archive or archive in (".", "..")
                or not re.fullmatch(r"[0-9a-f]{40,64}", revision)):
            raise ValueError("Signed release inventory has duplicate identities or unsafe artifact fields")
        for field in ("archiveSha256", "ociManifestDigest", "imageConfigDigest"):
            digest = _normalize_sha256_digest(str(entry.get(field, "")))
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                raise ValueError(f"Signed release inventory has an invalid {field}")
        if not isinstance(entry.get("layerDiffIDs"), list) or not entry["layerDiffIDs"]:
            raise ValueError("Signed release inventory is missing OCI layer diffIDs")
        if not re.fullmatch(r"linux/(amd64|arm64)", platform_id):
            raise ValueError("Signed release inventory is missing a supported single-platform identity")
        seen_component_platforms.add(component_platform)
        seen_tags.add(tag)


def verify_oci_archive_with_skopeo(
    archive_path: Path,
    expected_entry: Dict[str, Any],
    *,
    runner_fn: Any = subprocess.run,
    skopeo_bin: Optional[Path] = None,
) -> Dict[str, Any]:
    """Stage an immutable archive copy, then use pinned Skopeo to verify its full OCI graph."""
    expected_archive_sha = str(expected_entry.get("archiveSha256", "")).strip().lower()
    expected_manifest = _normalize_sha256_digest(str(expected_entry.get("ociManifestDigest", "")))
    expected_config = _normalize_sha256_digest(str(expected_entry.get("imageConfigDigest", "")))
    expected_diffs = [str(d).strip().lower() for d in expected_entry.get("layerDiffIDs", []) if str(d).strip()]
    expected_rev = str(expected_entry.get("sourceRevision", "")).strip()
    expected_platform = str(expected_entry.get("platform", ""))
    if not (expected_archive_sha and expected_manifest and expected_config and expected_diffs and expected_rev and expected_platform):
        raise ValueError(f"Signed inventory entry for {expected_entry.get('component', 'unknown')} is missing required digest/revision fields")
    if archive_path.parent.is_symlink() or not archive_path.parent.is_dir():
        raise PermissionError("OCI archive directory must be a regular directory")
    source_dir = archive_path.parent.resolve(strict=True)
    pins = _verification_tool_lock(archive_path.parent)
    skopeo_path = skopeo_bin or Path(pins["skopeoPath"])
    skopeo = _verify_pinned_executable(
        skopeo_path, pins["skopeoSha256"], ["--version"],
        rf"skopeo version {re.escape(pins['skopeoVersion'])}(?:\s|$)",
        candidate_dirs=(archive_path.parent,),
    )
    platform_os, platform_arch = expected_platform.split("/", 1)
    with tempfile.TemporaryDirectory(prefix="kordex-oci-verify-") as temp:
        tempdir = Path(temp)
        tempdir.chmod(0o700)
        staged = tempdir / "candidate.oci"
        digest = hashlib.sha256()
        dir_fd = os.open(source_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        source_fd = -1
        try:
            source_info = os.stat(archive_path.name, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(source_info.st_mode):
                raise PermissionError(f"Refusing non-regular or symlinked OCI archive: {archive_path.name}")
            source_fd = os.open(archive_path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
            opened_info = os.fstat(source_fd)
            if opened_info.st_dev != source_info.st_dev or opened_info.st_ino != source_info.st_ino:
                raise ValueError(f"OCI archive changed while opening: {archive_path.name}")
            with os.fdopen(source_fd, "rb", closefd=False) as source, staged.open("xb") as target:
                os.chmod(staged, 0o600)
                while True:
                    block = source.read(1024 * 1024)
                    if not block:
                        break
                    digest.update(block)
                    target.write(block)
                target.flush()
                os.fsync(target.fileno())
            after = os.fstat(source_fd)
        finally:
            if source_fd >= 0:
                os.close(source_fd)
            os.close(dir_fd)
        actual_archive_sha = digest.hexdigest()
        if actual_archive_sha != expected_archive_sha:
            raise ValueError(f"Archive SHA-256 mismatch for {archive_path.name}")
        if (after.st_ino != source_info.st_ino or after.st_dev != source_info.st_dev
                or after.st_size != source_info.st_size):
            raise ValueError(f"OCI archive changed during secure staging: {archive_path.name}")
        staged.chmod(0o400)
        layout = tempdir / "layout"
        dest_ref = f"oci:{layout}:verified"
        source_ref = f"oci-archive:{staged}"
        raw_proc = runner_fn(_rootless_oci_tool_command([skopeo, "inspect", "--raw", source_ref]), capture_output=True, timeout=30,
                             env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C"},
                             stdin=subprocess.DEVNULL)
        if raw_proc.returncode != 0:
            raise ValueError(f"Skopeo could not inspect the staged OCI archive for {archive_path.name}")
        raw_manifest_bytes = raw_proc.stdout if isinstance(raw_proc.stdout, bytes) else str(raw_proc.stdout).encode("utf-8")
        manifest_obj = json.loads(raw_manifest_bytes.decode("utf-8"))
        if "manifests" in manifest_obj or "config" not in manifest_obj:
            raise ValueError(f"OCI archive must contain one unambiguous single-image manifest: {archive_path.name}")
        source_manifest_digest = f"sha256:{hashlib.sha256(raw_manifest_bytes).hexdigest()}"
        if source_manifest_digest != expected_manifest:
            raise ValueError(f"OCI manifest digest mismatch for {archive_path.name}: expected {expected_manifest}, got {source_manifest_digest}")

        copy_proc = runner_fn(_rootless_oci_tool_command([
            skopeo, "copy", "--preserve-digests", "--override-os", platform_os,
            "--override-arch", platform_arch, source_ref, dest_ref,
        ]), capture_output=True, text=True, timeout=120,
           env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C", "NO_PROXY": "*", "no_proxy": "*"},
           stdin=subprocess.DEVNULL)
        if copy_proc.returncode != 0:
            detail = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(copy_proc.stderr or "")).strip()[:300]
            suffix = f": {detail}" if detail else ""
            raise ValueError(f"Skopeo could not copy the staged OCI graph for {archive_path.name}{suffix}")
        copied_proc = runner_fn(_rootless_oci_tool_command([skopeo, "inspect", "--raw", dest_ref]), capture_output=True, timeout=30,
                                env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C"},
                                stdin=subprocess.DEVNULL)
        if copied_proc.returncode != 0:
            raise ValueError(f"Skopeo could not inspect the staged OCI layout for {archive_path.name}")
        copied_bytes = copied_proc.stdout if isinstance(copied_proc.stdout, bytes) else str(copied_proc.stdout).encode("utf-8")
        copied_manifest = json.loads(copied_bytes.decode("utf-8"))
        if "manifests" in copied_manifest or "config" not in copied_manifest:
            raise ValueError(f"Skopeo produced an ambiguous OCI image layout for {archive_path.name}")
        actual_manifest_digest = f"sha256:{hashlib.sha256(copied_bytes).hexdigest()}"
        if actual_manifest_digest != source_manifest_digest:
            raise ValueError(f"Skopeo changed OCI manifest content for {archive_path.name}")
        actual_config_digest = _normalize_sha256_digest(str(copied_manifest.get("config", {}).get("digest", "")))
        if actual_config_digest != expected_config:
            raise ValueError(f"OCI config digest mismatch for {archive_path.name}: expected {expected_config}, got {actual_config_digest}")

        cfg_proc = runner_fn(_rootless_oci_tool_command([skopeo, "inspect", "--config", dest_ref]), capture_output=True, text=True, timeout=30,
                             env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C"},
                             stdin=subprocess.DEVNULL)
        if cfg_proc.returncode != 0:
            raise ValueError(f"Skopeo could not inspect OCI config for {archive_path.name}")
        cfg_obj = json.loads(cfg_proc.stdout)
        if cfg_obj.get("os") != platform_os or cfg_obj.get("architecture") != platform_arch:
            raise ValueError(f"OCI config platform mismatch for {archive_path.name}")
    actual_diffs = [str(d).strip().lower() for d in cfg_obj.get("rootfs", {}).get("diff_ids", []) if str(d).strip()]
    if actual_diffs != expected_diffs:
        raise ValueError(f"OCI layerDiffIDs mismatch for {archive_path.name}")
    actual_rev = str((cfg_obj.get("config", {}).get("Labels") or {}).get("org.opencontainers.image.revision", "")).strip()
    if actual_rev != expected_rev:
        raise ValueError(f"OCI sourceRevision mismatch for {archive_path.name}: expected {expected_rev}, got {actual_rev}")

    return {
        "archivePath": archive_path.name,
        "archiveSha256": actual_archive_sha,
        "ociManifestDigest": actual_manifest_digest,
        "imageConfigDigest": actual_config_digest,
        "layerDiffIDs": actual_diffs,
        "layerCount": len(actual_diffs),
        "sourceRevision": actual_rev,
    }


def _local_runtime_environment() -> Dict[str, str]:
    """Remove caller-controlled remote runtime/context settings before local identity checks."""
    env = {"PATH": "/usr/bin:/bin", "HOME": str(Path.home()), "LC_ALL": "C"}
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime:
        runtime_dir = Path(xdg_runtime)
        if runtime_dir.is_symlink() or not runtime_dir.is_dir():
            raise PermissionError("XDG_RUNTIME_DIR must be a real private directory for local runtime inspection")
        info = runtime_dir.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError("XDG_RUNTIME_DIR must be owned by the current user with mode 0700")
        env["XDG_RUNTIME_DIR"] = str(runtime_dir)
    return env


def _trusted_local_runtime_binary(name: str) -> Optional[str]:
    """Resolve only a protected system runtime executable, not PATH or shell aliases."""
    for candidate in (Path("/usr/bin") / name, Path("/usr/local/bin") / name):
        if candidate.is_symlink() or not candidate.is_file() or not os.access(candidate, os.X_OK):
            continue
        info = candidate.stat()
        if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            continue
        return str(candidate)
    return None


def _docker_local_socket() -> Optional[Path]:
    """Choose an existing local Docker Unix socket; never use Docker context/host settings."""
    candidates = [Path("/run/docker.sock")]
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime:
        candidates.append(Path(xdg_runtime) / "docker.sock")
    candidates.append(Path.home() / ".docker/run/docker.sock")
    for candidate in candidates:
        if candidate.is_symlink():
            continue
        try:
            info = candidate.stat()
            parent = candidate.parent.stat()
        except OSError:
            continue
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o007:
            continue
        if parent.st_uid not in (0, os.geteuid()) or parent.st_mode & 0o022:
            continue
        return candidate
    return None


def _resolve_kind_node_runtime(
    node_name: str, cluster_name: str, *, probe_fn: Any = subprocess.run
) -> Tuple[str, List[str]]:
    """Resolve a local Kind runtime only when its labels bind the exact cluster and node."""
    candidates: List[Tuple[str, List[str]]] = []
    podman = _trusted_local_runtime_binary("podman")
    if podman:
        # --remote=false prevents CONTAINER_HOST, stored connections, and remote Podman service use.
        candidates.append(("podman", [podman, "--remote=false"]))
    docker = _trusted_local_runtime_binary("docker")
    docker_socket = _docker_local_socket() if docker else None
    if docker and docker_socket:
        # Pin the local Unix endpoint; ignore DOCKER_HOST and DOCKER_CONTEXT entirely.
        candidates.append(("docker", [docker, "--host", f"unix://{docker_socket}"]))
    found: List[Tuple[str, List[str]]] = []
    for rt, prefix in candidates:
        check_cmd = prefix + ["container", "inspect", node_name]
        proc = probe_fn(check_cmd, capture_output=True, text=True, timeout=10,
                        env=_local_runtime_environment(), stdin=subprocess.DEVNULL)
        if proc.returncode != 0:
            continue
        try:
            decoded = json.loads(proc.stdout or "[]")
            inspected = decoded[0] if isinstance(decoded, list) else decoded
            labels = inspected.get("Config", {}).get("Labels", {}) or {}
            inspected_name = str(inspected.get("Name", "")).lstrip("/")
        except (IndexError, AttributeError, json.JSONDecodeError):
            continue
        if (inspected_name == node_name
                and labels.get("io.x-k8s.kind.cluster") == cluster_name
                and labels.get("io.x-k8s.kind.role") in ("control-plane", "worker")):
            found.append((rt, prefix))
    if len(found) == 1:
        return found[0]
    if len(found) > 1:
        raise RuntimeError(f"Ambiguous Kind runtime for node {node_name}: found in both podman and docker")
    raise RuntimeError(f"Kind node container '{node_name}' was not found in active container runtime")


def _run_local_runtime(command: List[str]) -> str:
    """Run local Podman/Docker inspection with remote-runtime environment stripped."""
    proc = subprocess.run(command, capture_output=True, text=True, timeout=60,
                          env=_local_runtime_environment(), stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise RuntimeError(f"Local container runtime inspection failed (rc={proc.returncode})")
    return proc.stdout


def _require_explicit_kube_context(kubectl_command: Sequence[str], expected_context: str) -> None:
    """Ensure API reads use the same explicit context whose local Kind runtime is inspected."""
    contexts: List[str] = []
    for index, argument in enumerate(kubectl_command):
        if argument == "--context":
            if index + 1 >= len(kubectl_command):
                raise ValueError("kubectl --context is missing its value")
            contexts.append(str(kubectl_command[index + 1]))
        elif argument.startswith("--context="):
            contexts.append(argument.split("=", 1)[1])
    if not expected_context or contexts != [expected_context]:
        raise RuntimeError("Runtime verification requires one explicit kubectl context matching the selected Kind context")


def _verified_kubectl_command(
    kubectl_command: Sequence[str], *, expected_context: str, candidate_dirs: Sequence[Path] = (),
) -> List[str]:
    """Validate the externally pinned kubectl and execute that exact binary for API proof."""
    _require_explicit_kube_context(kubectl_command, expected_context)
    if not kubectl_command or Path(str(kubectl_command[0])).name != "kubectl":
        raise RuntimeError("Runtime verification requires the pinned kubectl executable")
    pins = _verification_tool_lock(*candidate_dirs)
    executable = _verify_pinned_executable(
        Path(pins["kubectlPath"]), pins["kubectlSha256"], ["version", "--client", "--output=yaml"],
        rf"gitVersion:\s*{re.escape(pins['kubectlVersion'])}(?:\s|$)",
        candidate_dirs=candidate_dirs,
    )
    return [executable, *[str(argument) for argument in kubectl_command[1:]]]


def _is_completed_job_container(item: Dict[str, Any]) -> bool:
    """Only a Job container that actually terminated successfully is inactive."""
    return (
        item.get("podOwnerKind") == "Job"
        and item.get("phase") == "Succeeded"
        and item.get("containerState") == "terminated"
        and str(item.get("containerExitCode", "")) == "0"
    )


def _is_kordex_workload(item: Dict[str, Any], expected_images: Sequence[str]) -> bool:
    """Identify KORDEX Pods by signed image reference or bounded Kubernetes metadata."""
    if str(item.get("image", "")) in expected_images:
        return True
    metadata_values = [
        str(item.get("pod", "")), str(item.get("podOwnerName", "")),
        *(str(value) for value in (item.get("podLabels", {}) or {}).values()),
    ]
    return any("kordex" in value.lower() for value in metadata_values)


def _is_verifiable_container_state(item: Dict[str, Any]) -> bool:
    if item.get("phase") != "Running":
        return False
    if item.get("containerState") == "running":
        return True
    return (
        item.get("containerType") == "initContainer"
        and item.get("containerState") == "terminated"
        and str(item.get("containerExitCode", "")) == "0"
    )


def _is_collectable_runtime_image_container(item: Dict[str, Any]) -> bool:
    """Allow active workloads, successful init containers, and successful completed Jobs."""
    return _is_verifiable_container_state(item) or _is_completed_job_container(item)


def _declared_pod_container_image(pod: Dict[str, Any], status_kind: str, container_name: str) -> str:
    """Read the declared image from PodSpec, not the CRI-normalized status image name."""
    spec_key = {
        "initContainerStatuses": "initContainers",
        "containerStatuses": "containers",
        "ephemeralContainerStatuses": "ephemeralContainers",
    }.get(status_kind)
    if spec_key is None:
        raise RuntimeError(f"Unsupported Kubernetes container status collection: {status_kind}")
    spec = pod.get("spec", {}) if isinstance(pod, dict) else {}
    containers = spec.get(spec_key, []) if isinstance(spec, dict) else []
    if not isinstance(containers, list):
        raise RuntimeError(f"PodSpec {spec_key} is not a valid container list")
    matches = [item for item in containers if isinstance(item, dict) and item.get("name") == container_name]
    if len(matches) != 1:
        raise RuntimeError(f"PodSpec does not identify exactly one {spec_key} entry for container {container_name}")
    image = str(matches[0].get("image", "")).strip()
    if not image:
        raise RuntimeError(f"PodSpec has no declared image for container {container_name}")
    return image


def collect_live_runtime_identities(
    kube_context: str,
    kubectl_command: List[str],
    namespace: str,
    expected_cluster_uid: str,
    *,
    expected_images: Sequence[str] = (),
    candidate_dirs: Sequence[Path] = (),
    runner_fn: Any = _run_local_runtime,
    probe_fn: Any = subprocess.run,
) -> Dict[str, Any]:
    """Query Kubernetes and local CRI directly; no supplied Pod identity records are authoritative."""
    verified_kubectl = _verified_kubectl_command(
        kubectl_command, expected_context=kube_context, candidate_dirs=candidate_dirs,
    )
    if not kube_context.startswith("kind-"):
        raise RuntimeError("Live runtime identity verification currently requires a supported Kind node runtime")
    cluster = kube_context[len("kind-"):]
    if not re.fullmatch(r"[a-z0-9-]+", cluster):
        raise ValueError(f"Refusing unsafe Kind cluster name: {cluster}")
    if not expected_cluster_uid:
        raise RuntimeError("Expected Kubernetes cluster UID is required for runtime identity verification")
    image_ids = collect_pod_image_ids(
        verified_kubectl, namespace, expected_cluster_uid=expected_cluster_uid,
    )
    kordex_pods = {
        (str(item.get("podNamespace", "")), str(item.get("podUID", "")))
        for item in image_ids if _is_kordex_workload(item, expected_images)
    }
    kordex_items = [
        item for item in image_ids
        if (str(item.get("podNamespace", "")), str(item.get("podUID", ""))) in kordex_pods
        and not _is_completed_job_container(item)
    ]
    if not kordex_items:
        return {"podImageIDs": image_ids, "identities": {}}
    cluster_uids = {str(item.get("clusterUID", "")) for item in kordex_items}
    if cluster_uids != {expected_cluster_uid}:
        raise RuntimeError("Pod inventory cluster UID does not match the selected and expected Kubernetes cluster")
    collected: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    runtime_by_node: Dict[str, Tuple[str, List[str]]] = {}
    image_inventory_by_node: Dict[str, Dict[str, Any]] = {}
    seen: set[Tuple[str, str, str, str, str]] = set()
    for item in kordex_items:
        iid = item.get("imageID", "")
        node_name = str(item.get("nodeName", "")).strip()
        if not iid:
            raise RuntimeError(f"KORDEX container {item.get('pod', 'unknown')}/{item.get('container', 'unknown')} has no API-reported imageID")
        if not node_name or not re.fullmatch(r"[a-z0-9.-]+", node_name):
            raise RuntimeError(f"Pod {item.get('pod', 'unknown')} is missing a valid spec.nodeName for runtime identity lookup")
        pod_uid = str(item.get("podUID", ""))
        node_uid = str(item.get("nodeUID", ""))
        node_architecture = str(item.get("nodeArchitecture", ""))
        pod_name = str(item.get("pod", ""))
        pod_namespace = str(item.get("podNamespace", ""))
        container_name = str(item.get("container", ""))
        container_id = str(item.get("containerID", ""))
        if not pod_uid or not node_uid or not pod_name or not pod_namespace or not container_name or not container_id:
            raise RuntimeError(f"Pod {item.get('pod', 'unknown')} lacks Pod, namespace, container, Node UID, or runtime container identity")
        if not _is_verifiable_container_state(item):
            raise RuntimeError(f"KORDEX container {pod_namespace}/{pod_name}/{container_name} is not running")
        cid = container_id.split("://", 1)[-1]
        if not re.fullmatch(r"[a-fA-F0-9]{32,128}", cid):
            raise RuntimeError(f"Pod {item.get('pod', 'unknown')} has an invalid runtime container ID")
        key = (node_name, pod_uid, container_name, cid, iid)
        if key in seen:
            continue
        seen.add(key)
        if node_name not in runtime_by_node:
            runtime_by_node[node_name] = _resolve_kind_node_runtime(node_name, cluster, probe_fn=probe_fn)
        runtime_provider, runtime_prefix = runtime_by_node[node_name]
        container_raw = runner_fn(runtime_prefix + ["exec", node_name, "crictl", "inspect", cid])
        container_payload = json.loads(container_raw)
        container_status = container_payload.get("status", {})
        if str(container_status.get("id", "")).lower() != cid.lower():
            raise RuntimeError(f"CRI container identity did not match Pod {item.get('pod', 'unknown')} on node {node_name}")
        if str(container_status.get("metadata", {}).get("name", "")) != container_name:
            raise RuntimeError(f"CRI container name did not match Pod {pod_name} on node {node_name}")
        cri_labels = container_status.get("labels", {}) or {}
        expected_cri_labels = {
            "io.kubernetes.pod.name": pod_name,
            "io.kubernetes.pod.namespace": pod_namespace,
            "io.kubernetes.pod.uid": pod_uid,
            "io.kubernetes.container.name": container_name,
        }
        if any(str(cri_labels.get(label, "")) != value for label, value in expected_cri_labels.items()):
            raise RuntimeError(f"CRI Pod/container labels did not match Kubernetes identity for {pod_namespace}/{pod_name}/{container_name}")
        image_ref = str(container_status.get("imageRef", "")).strip()
        if not image_ref or not _image_ids_refer_to_same_digest(image_ref, iid):
            raise RuntimeError(f"CRI image reference does not match the image reported for Pod {item.get('pod', 'unknown')}")
        if node_name not in image_inventory_by_node:
            image_inventory_by_node[node_name] = json.loads(
                runner_fn(runtime_prefix + ["exec", node_name, "crictl", "images", "--output=json"])
            )
        cri_image_id = _resolve_cri_image_id(
            image_inventory_by_node[node_name], runtime_image_ref=image_ref, pod_image_id=iid,
        )
        image_raw = runner_fn(
            runtime_prefix + ["exec", node_name, "crictl", "inspecti", "--output", "json", cri_image_id]
        )
        parsed = parse_crictl_inspecti_output(image_raw)
        if _normalize_sha256_digest(parsed.get("imageConfigDigest", "")) != cri_image_id:
            raise RuntimeError(f"CRI image config digest did not match the node-local image ID for Pod {pod_name}")
        if not _cri_image_metadata_matches_refs(parsed, runtime_image_ref=image_ref, pod_image_id=iid):
            raise RuntimeError(f"CRI image metadata did not retain the immutable image identity for Pod {pod_name}")
        collected[(node_name, pod_uid, cid, iid)] = {
            **parsed,
            "clusterUID": expected_cluster_uid,
            "nodeName": node_name,
            "nodeUID": node_uid,
            "nodeArchitecture": node_architecture,
            "podUID": pod_uid,
            "podNamespace": pod_namespace,
            "podName": pod_name,
            "containerName": container_name,
            "containerID": cid,
            "imageID": iid,
            "runtimeImageRef": image_ref,
            "criImageID": cri_image_id,
            "runtimeProvider": runtime_provider,
            "runtimeExecutable": runtime_prefix[0],
        }
    return {"podImageIDs": image_ids, "identities": collected}


def _image_ids_refer_to_same_digest(left: str, right: str) -> bool:
    digest_re = re.compile(r"sha256:[0-9a-f]{64}", re.IGNORECASE)
    left_digests = {d.lower() for d in digest_re.findall(left)}
    right_digests = {d.lower() for d in digest_re.findall(right)}
    return bool(left_digests and right_digests and left_digests.intersection(right_digests))


def _resolve_cri_image_id(image_inventory: Any, *, runtime_image_ref: str, pod_image_id: str) -> str:
    """Resolve an immutable CRI reference to its node-local config ID, never by mutable tag."""
    digest_re = re.compile(r"sha256:[0-9a-f]{64}", re.IGNORECASE)
    runtime_digests = {value.lower() for value in digest_re.findall(runtime_image_ref)}
    pod_digests = {value.lower() for value in digest_re.findall(pod_image_id)}
    shared_digests = runtime_digests & pod_digests
    if not shared_digests:
        raise RuntimeError("Kubernetes and CRI do not report a shared immutable image digest")
    images = image_inventory.get("images", []) if isinstance(image_inventory, dict) else []
    if not isinstance(images, list):
        raise RuntimeError("CRI node image inventory has an invalid format")
    matches: Dict[str, Dict[str, Any]] = {}
    for image in images:
        if not isinstance(image, dict):
            continue
        image_id = str(image.get("id", "")).strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", image_id):
            image_id = f"sha256:{image_id}"
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            continue
        image_digests = {image_id}
        repo_digests = image.get("repoDigests", [])
        if isinstance(repo_digests, list):
            image_digests.update(
                value.lower() for ref in repo_digests for value in digest_re.findall(str(ref))
            )
        if image_digests & shared_digests:
            matches[image_id] = image
    if len(matches) != 1:
        reason = "missing" if not matches else "ambiguous"
        raise RuntimeError(f"CRI node image inventory has {reason} immutable image identity")
    return next(iter(matches))


def _cri_image_metadata_matches_refs(image_metadata: Dict[str, Any], *, runtime_image_ref: str, pod_image_id: str) -> bool:
    """Require inspecti metadata to retain the same immutable identity seen by CRI and Kubernetes."""
    digest_re = re.compile(r"sha256:[0-9a-f]{64}", re.IGNORECASE)
    shared_refs = ({value.lower() for value in digest_re.findall(runtime_image_ref)}
                   & {value.lower() for value in digest_re.findall(pod_image_id)})
    inspected = {value.lower() for value in digest_re.findall(str(image_metadata.get("imageConfigDigest", "")))}
    repo_digests = image_metadata.get("repoDigests", [])
    if isinstance(repo_digests, list):
        inspected.update(value.lower() for ref in repo_digests for value in digest_re.findall(str(ref)))
    return bool(shared_refs and shared_refs & inspected)


def parse_crictl_inspecti_output(raw: str) -> Dict[str, Any]:
    """Extract verified OCI config digest, rootfs layer diffIDs, and source revision from crictl inspecti JSON."""
    payload = json.loads(raw)
    status = payload.get("status", {}) if isinstance(payload, dict) else {}
    info = payload.get("info", {}) if isinstance(payload, dict) else {}
    image_spec = info.get("imageSpec", {}) if isinstance(info, dict) else {}
    rootfs = image_spec.get("rootfs", {}) if isinstance(image_spec, dict) else {}
    config = image_spec.get("config", {}) if isinstance(image_spec, dict) else {}
    labels = config.get("Labels", {}) if isinstance(config, dict) else {}
    config_id = str(status.get("id", "")).strip()
    if config_id and not config_id.startswith("sha256:"):
        config_id = f"sha256:{config_id}"
    diff_ids = [str(d).strip() for d in rootfs.get("diff_ids", []) if str(d).strip()]
    return {
        "imageConfigDigest": config_id,
        "imageOS": str(image_spec.get("os", "")).strip().lower(),
        "imageArchitecture": str(image_spec.get("architecture", "")).strip().lower(),
        "layerDiffIDs": diff_ids,
        "sourceRevision": str(labels.get("org.opencontainers.image.revision", "")).strip(),
        "repoDigests": [str(d).strip() for d in status.get("repoDigests", []) if str(d).strip()],
    }


def _normalize_sha256_digest(value: str) -> str:
    cleaned = value.strip().lower()
    if not cleaned:
        return ""
    if cleaned.startswith("sha256:"):
        return cleaned
    if re.fullmatch(r"[0-9a-f]{64}", cleaned):
        return f"sha256:{cleaned}"
    return cleaned


def bind_running_images_to_manifest(
    manifest_path: Optional[Path],
    *,
    kubectl_command: List[str],
    namespace: str,
    kube_context: str,
    expected_cluster_uid: str,
    required_components: Sequence[str],
    artifact_dir: Optional[Path] = None,
    public_key_path: Optional[Path] = None,
    cosign_bin: Optional[Path] = None,
    tool_runner_fn: Any = subprocess.run,
) -> Dict[str, Any]:
    """Verify live Kubernetes Pod image IDs against a Cosign-signed release inventory and skopeo-verified OCI archives."""
    if manifest_path is None:
        return {"matched": False, "signatureVerified": False, "ociArchiveContentsVerified": False, "reason": "No artifact manifest was supplied", "matches": []}

    if artifact_dir is None or public_key_path is None:
        raise ValueError("A signed release inventory, artifact directory, and independent trust key are required")
    required_component_list = [str(component).strip() for component in required_components]
    required_component_set = {component for component in required_component_list if component}
    if not required_component_set or len(required_component_set) != len(required_component_list):
        raise ValueError("Runtime artifact verification requires a non-empty, unique component set")
    archive_mismatches: List[Dict[str, str]] = []
    verified_archives: Dict[Tuple[str, str], Dict[str, Any]] = {}
    bundle_path = manifest_path.with_name(f"{manifest_path.name}.cosign.bundle.json")
    manifest, inventory_sha256 = verify_cosign_signed_inventory(
        manifest_path, bundle_path, public_key_path,
        artifact_dir=artifact_dir, cosign_bin=cosign_bin, runner_fn=tool_runner_fn,
    )
    signature_verified = True

    by_tag = {entry.get("tag", ""): entry for entry in manifest.get("artifacts", []) if entry.get("tag")}
    inventory_components = {str(entry.get("component", "")) for entry in manifest.get("artifacts", [])}
    missing_inventory_components = sorted(required_component_set - inventory_components)
    if missing_inventory_components:
        raise ValueError("Signed release inventory is missing required runtime components: " + ", ".join(missing_inventory_components))
    matches: List[Dict[str, Any]] = []
    unmatched_kordex: List[str] = []
    digest_mismatches: List[Dict[str, str]] = []
    matched_components: set[str] = set()
    runtime_evidence = collect_live_runtime_identities(
        kube_context, kubectl_command, namespace, expected_cluster_uid,
        expected_images=tuple(by_tag),
        candidate_dirs=(artifact_dir, manifest_path.parent, bundle_path.parent),
    )
    image_ids = runtime_evidence["podImageIDs"]
    rt_map = runtime_evidence["identities"]
    kordex_pod_keys = {
        (str(item.get("podNamespace", "")), str(item.get("podUID", "")))
        for item in image_ids if _is_kordex_workload(item, tuple(by_tag))
    }
    non_inventory_images = [
        {
            "podNamespace": str(item.get("podNamespace", "")),
            "podName": str(item.get("pod", "")),
            "podUID": str(item.get("podUID", "")),
            "nodeName": str(item.get("nodeName", "")),
            "containerName": str(item.get("container", "")),
            "image": str(item.get("image", "")),
            "imageID": str(item.get("imageID", "")),
            "classification": "outside_kordex_component_inventory",
        }
        for item in image_ids
        if (str(item.get("podNamespace", "")), str(item.get("podUID", ""))) not in kordex_pod_keys
    ]

    for running in image_ids:
        pod_key = (str(running.get("podNamespace", "")), str(running.get("podUID", "")))
        if pod_key not in kordex_pod_keys:
            continue
        image = running.get("image", "")
        image_id = running.get("imageID", "")
        node_name = str(running.get("nodeName", "")).strip()
        if _is_completed_job_container(running):
            continue
        entry = by_tag.get(image)
        if entry is None:
            unmatched_kordex.append(image or f"{running.get('podNamespace', '')}/{running.get('pod', '')}:{running.get('container', '')}")
            continue
        if not _is_verifiable_container_state(running):
            digest_mismatches.append({"image": image, "imageID": image_id, "nodeName": node_name,
                                      "reason": "KORDEX container is not an active Pod container or successful init container"})
            continue
        comp = str(entry.get("component", "")).strip()
        comp_key = (comp, str(entry.get("platform", "")))
        expected_manifest = _normalize_sha256_digest(str(entry.get("ociManifestDigest", "")))
        expected_config = _normalize_sha256_digest(str(entry.get("imageConfigDigest", "")))
        exp_diffs = [str(d).strip().lower() for d in entry.get("layerDiffIDs", []) if str(d).strip()]
        exp_rev = str(entry.get("sourceRevision", "")).strip()
        node_architecture = str(running.get("nodeArchitecture", "")).strip()
        if not node_architecture or f"linux/{node_architecture}" != str(entry.get("platform", "")):
            digest_mismatches.append({"image": image, "imageID": image_id, "nodeName": node_name, "reason": "artifact platform does not match the Kubernetes node architecture"})
            continue

        if comp_key not in verified_archives:
            archive_file = str(entry.get("archiveFile", "")).strip()
            if not archive_file or Path(archive_file).name != archive_file:
                archive_mismatches.append({"component": comp, "image": image, "reason": "signed inventory has unsafe archiveFile path"})
                continue
            try:
                candidate_path = artifact_dir / archive_file
                if candidate_path.resolve().parent != artifact_dir.resolve():
                    raise PermissionError("Archive path escapes the verified artifact directory")
                verified_archives[comp_key] = verify_oci_archive_with_skopeo(candidate_path, entry, runner_fn=tool_runner_fn)
            except (ValueError, PermissionError, FileNotFoundError, OSError) as exc:
                archive_mismatches.append({"component": comp, "image": image, "reason": str(exc)})
                continue
        arch = verified_archives[comp_key]
        expected_manifest = arch["ociManifestDigest"]
        expected_config = arch["imageConfigDigest"]
        exp_diffs = arch["layerDiffIDs"]
        exp_rev = arch["sourceRevision"]
        rt_key = (node_name, str(running.get("podUID", "")),
                  str(running.get("containerID", "")).split("://", 1)[-1], image_id)
        rt_record = rt_map.get(rt_key)
        if isinstance(rt_record, dict) and expected_config:
            rt_cfg = _normalize_sha256_digest(str(rt_record.get("imageConfigDigest", "")))
            rt_diffs = [str(d).strip().lower() for d in rt_record.get("layerDiffIDs", []) if str(d).strip()]
            rt_rev = str(rt_record.get("sourceRevision", "")).strip()
            runtime_manifest_digests = {
                value.lower()
                for reference in [str(rt_record.get("runtimeImageRef", "")),
                                  *(str(value) for value in rt_record.get("repoDigests", []))]
                for value in re.findall(r"sha256:[0-9a-f]{64}", reference, re.IGNORECASE)
            }
            cfg_ok = bool(rt_cfg) and rt_cfg == expected_config
            diffs_ok = (not exp_diffs) or (rt_diffs == exp_diffs)
            rev_ok = (not exp_rev) or (rt_rev == exp_rev)
            manifest_ok = expected_manifest.lower() in runtime_manifest_digests
            if cfg_ok and diffs_ok and rev_ok and manifest_ok:
                matches.append({
                    "image": image,
                    "imageID": image_id,
                    "nodeName": node_name,
                    "clusterUID": rt_record["clusterUID"],
                    "podUID": rt_record["podUID"],
                    "nodeUID": rt_record["nodeUID"],
                    "nodeArchitecture": rt_record["nodeArchitecture"],
                    "containerID": rt_record["containerID"],
                    "containerName": rt_record["containerName"],
                    "runtimeImageRef": rt_record["runtimeImageRef"],
                    "runtimeProvider": rt_record["runtimeProvider"],
                    "runtimeExecutable": rt_record["runtimeExecutable"],
                    "bindingMode": "verified-runtime-config-digest",
                    "verifiedManifestDigest": expected_manifest,
                    "verifiedConfigDigest": rt_cfg,
                    "layerCount": len(rt_diffs),
                    "sourceRevision": rt_rev,
                    "component": comp,
                    "ociArchiveVerified": comp_key in verified_archives,
                })
                matched_components.add(comp)
                continue
            reasons = []
            if not cfg_ok:
                reasons.append("imageConfigDigest mismatch")
            if not diffs_ok:
                reasons.append("layerDiffIDs mismatch")
            if not rev_ok:
                reasons.append("sourceRevision mismatch")
            if not manifest_ok:
                reasons.append("OCI manifest digest is absent from node-local CRI metadata")
            digest_mismatches.append({"image": image, "imageID": image_id, "nodeName": node_name, "reason": "; ".join(reasons)})
            continue
        digest_mismatches.append({"image": image, "imageID": image_id, "nodeName": node_name, "reason": "imageID digest does not match inventory and no verified node runtime identity matched"})

    missing_required_components = sorted(required_component_set - matched_components)
    return {
        "matched": bool(matches) and not unmatched_kordex and not digest_mismatches and not archive_mismatches and not missing_required_components,
        "inventorySha256": inventory_sha256,
        "verifiedSourceCommit": str(manifest.get("sourceCommit", "")),
        "signatureVerified": signature_verified,
        "ociArchiveContentsVerified": bool(verified_archives) and not archive_mismatches,
        "podImageIDs": image_ids,
        "matches": matches,
        "unmatchedKordexImages": sorted(set(unmatched_kordex)),
        "nonInventoryImages": non_inventory_images,
        "missingRequiredComponents": missing_required_components,
        "digestMismatches": digest_mismatches,
        "archiveMismatches": archive_mismatches,
    }


def _get_admin_id_token_via_pkce(oidc_issuer: str, ca_crt: Path, redirect_uri: str = OIDC_CALLBACK_URI) -> Tuple[str, str]:
    """Open a real browser for Authorization Code + PKCE and receive only the code on loopback."""
    import hashlib
    import time as _time
    from http.server import BaseHTTPRequestHandler, HTTPServer

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    callback: Dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib callback API
            parsed = urllib.parse.urlsplit(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            received_state = params.get("state", [""])[0]
            code = params.get("code", [""])[0]
            error = params.get("error", [""])[0]
            if parsed.path != "/callback" or received_state != state or not code or error:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"KORDEX sign-in was not completed. You may close this tab.")
                callback["error"] = "state, callback, or authorization code validation failed"
                return
            callback["code"] = code
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"KORDEX sign-in completed. You may close this tab.")

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    auth_qs = urllib.parse.urlencode({
        "client_id": "kordex-dashboard",
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": redirect_uri,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    auth_url = f"{oidc_issuer.rstrip('/')}/protocol/openid-connect/auth?{auth_qs}"
    try:
        server = HTTPServer(("127.0.0.1", 8765), Handler)
    except OSError as exc:
        raise RuntimeError("The loopback OIDC callback port 8765 is unavailable; stop the conflicting local listener and retry") from exc
    server.timeout = 300
    def launch_browser() -> None:
        try:
            opened = webbrowser.open(auth_url, new=1, autoraise=True)
        except Exception:
            opened = False
        if not opened:
            print(f"Open this sign-in URL in your browser: {auth_url}", file=sys.stderr)

    try:
        # Some browser backends block until the browser process exits. Launch
        # off-thread so the loopback callback is serviced while that process is
        # still open on the completion page.
        threading.Thread(
            target=launch_browser,
            name="kordex-oidc-browser-launch",
            daemon=True,
        ).start()
        print("Waiting for browser sign-in on 127.0.0.1:8765 ...", file=sys.stderr)
        server.handle_request()
    finally:
        server.server_close()
    if "error" in callback or "code" not in callback:
        raise RuntimeError(callback.get("error", "Browser sign-in timed out"))

    token_url = f"{oidc_issuer.rstrip('/')}/protocol/openid-connect/token"
    _, tok = _http_json(
        "POST", token_url, ca_crt,
        form={
            "grant_type": "authorization_code",
            "client_id": "kordex-dashboard",
            "code": callback["code"],
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    id_token = tok["id_token"]
    payload_b64 = id_token.split(".")[1]
    payload_b64 += "=" * (-len(payload_b64) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
    audience = claims.get("aud", [])
    if isinstance(audience, str):
        audience = [audience]
    if claims.get("iss", "").rstrip("/") != oidc_issuer.rstrip("/") or "kordex-dashboard" not in audience:
        raise RuntimeError("OIDC ID token issuer or audience did not match the configured Quickstart client")
    if not isinstance(claims.get("nonce"), str) or not secrets.compare_digest(claims["nonce"], nonce):
        raise RuntimeError("OIDC ID token nonce did not match the Quickstart authorization request")
    if int(claims.get("exp", 0)) <= int(_time.time()) or not claims.get("sub"):
        raise RuntimeError("OIDC ID token expiry or subject validation failed")
    access_token = tok.get("access_token", "")
    if not access_token:
        raise RuntimeError("OIDC token endpoint did not return an access token")
    _, userinfo = _http_json("GET", f"{oidc_issuer.rstrip('/')}/protocol/openid-connect/userinfo", ca_crt, token=access_token)
    if userinfo.get("sub") != claims["sub"]:
        raise RuntimeError("OIDC authenticated subject did not match the ID token subject")
    return id_token, userinfo["sub"]


def execute_up(args: argparse.Namespace) -> Dict[str, Any]:
    t0 = time.monotonic()
    kc = _kc_base(args.kubeconfig, args.kube_context)
    hb = _helm_base(args.kubeconfig, args.kube_context)
    ns = args.namespace
    rel = args.release_name
    state_dir: Path = args.state_dir

    validate_private_state_dir(state_dir)
    # A first install requires a caller-confirmed UID; repeat installs are bound
    # to the UID persisted by the previous successful install.
    meta_path = state_dir / "quickstart-state.json"
    expected_uid = getattr(args, "expected_kube_system_uid", "")
    if meta_path.exists():
        prior = json.loads(read_owner_private_file(meta_path, maximum_bytes=65536).decode("utf-8"))
        if (prior.get("quickstartSchemaVersion") != 2 or prior.get("keycloakDatabase") != "keycloak"):
            raise RuntimeError(
                "Existing Quickstart data predates the separate PostgreSQL-backed Keycloak database; "
                "preserve this data and follow an explicit migration before reinstalling"
            )
        saved_uid = prior.get("hubClusterUid", "")
        if expected_uid and saved_uid and expected_uid != saved_uid:
            raise RuntimeError("Provided target UID differs from the saved Quickstart cluster identity")
        expected_uid = expected_uid or saved_uid
    target_cluster_uid = confirm_target_cluster_identity(kc, expected_uid=expected_uid, label="Hub")

    def run_hub(cmd: List[str], **kwargs: Any) -> str:
        verify_target_cluster_identity(kc, expected_uid=target_cluster_uid)
        return _run(cmd, **kwargs)

    def apply_hub(obj: Dict[str, Any]) -> None:
        verify_target_cluster_identity(kc, expected_uid=target_cluster_uid)
        _kapply(kc, obj)

    # Discover Hub Node IP for verified private HTTPS NodePort access
    hub_ip = run_hub(kc + ["get", "nodes", "-o", "jsonpath={.items[0].status.addresses[?(@.type==\"InternalIP\")].address}"]).strip()
    if not hub_ip:
        raise RuntimeError("Could not determine Kubernetes node InternalIP")

    sec_paths = generate_unique_install_secrets(state_dir)
    read_sec = lambda k: read_owner_private_file(sec_paths[k], maximum_bytes=4096).decode("utf-8").strip()
    kordex_admin_pw, admin_password_prompted = _ensure_initial_admin_password(state_dir)
    pg_super = read_sec("postgres-superuser-password")
    pg_mig = read_sec("postgres-migrator-password")
    pg_run = read_sec("postgres-runtime-password")
    kc_admin_pw = read_sec("keycloak-admin-password")
    kc_db_pw = read_sec("keycloak-database-password")
    dash_sess = read_sec("dashboard-session-secret")
    maint_seed = read_sec("hub-maintenance-signing-seed")
    audit_seed = read_sec("hub-audit-signing-seed")

    pki = _ensure_pki(state_dir, hub_ip, ns)
    ca_pem = read_owner_private_file(pki["ca_crt"], maximum_bytes=65536).decode("utf-8")
    oidc_issuer = QUICKSTART_OIDC_ISSUER
    dashboard_url = "https://127.0.0.1:31443"
    api_url = "https://127.0.0.1:31444"
    spoke_api_url = f"https://{hub_ip}:31444"

    # Ensure CoreDNS inside the Quickstart cluster resolves keycloak.localhost -> keycloak.<ns>.svc.cluster.local
    corefile = run_hub(kc + ["-n", "kube-system", "get", "cm", "coredns", "-o", "jsonpath={.data.Corefile}"])
    rewrite_rule = f"rewrite name keycloak.localhost keycloak.{ns}.svc.cluster.local"
    if rewrite_rule not in corefile:
        patched = corefile.replace("ready\n", f"ready\n        {rewrite_rule}\n", 1)
        run_hub(kc + ["-n", "kube-system", "patch", "cm", "coredns", "--type=merge", "-p", json.dumps({"data": {"Corefile": patched}})])
        run_hub(kc + ["-n", "kube-system", "rollout", "restart", "deploy/coredns"])
        run_hub(kc + ["-n", "kube-system", "rollout", "status", "deploy/coredns", "--timeout=60s"])

    # 1. Namespace + Secrets (idempotent apply)
    apply_hub({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
    for name, data in (
        ("kordex-ca", {"ca.crt": ca_pem}),
        ("kordex-postgres-tls", {"tls.crt": read_owner_private_file(pki["pg_crt"], maximum_bytes=65536).decode(), "tls.key": read_owner_private_file(pki["pg_key"], maximum_bytes=65536).decode()}),
        ("kordex-keycloak-tls", {"tls.crt": read_owner_private_file(pki["kc_crt"], maximum_bytes=65536).decode(), "tls.key": read_owner_private_file(pki["kc_key"], maximum_bytes=65536).decode()}),
        ("kordex-edge-tls", {"tls.crt": read_owner_private_file(pki["edge_crt"], maximum_bytes=65536).decode(), "tls.key": read_owner_private_file(pki["edge_key"], maximum_bytes=65536).decode()}),
        ("kordex-hub-credentials", {
            "databaseURL": f"postgres://kordex_runtime:{pg_run}@kordex-postgres.{ns}.svc.cluster.local:5432/kordex?sslmode=verify-full&sslrootcert=/var/run/kordex-ca/ca.crt",
            "migrationDatabaseURL": f"postgres://kordex_migrator:{pg_mig}@kordex-postgres.{ns}.svc.cluster.local:5432/kordex?sslmode=verify-full&sslrootcert=/var/run/kordex-ca/ca.crt",
            "maintenanceSigningKey": maint_seed,
            "auditSigningKey": audit_seed,
        }),
        ("kordex-dashboard-identity", {"session-secret": dash_sess}),
        ("kordex-postgres-admin", {"POSTGRES_PASSWORD": pg_super}),
        ("kordex-keycloak-admin", {"KC_BOOTSTRAP_ADMIN_USERNAME": "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD": kc_admin_pw}),
        ("kordex-keycloak-db", {"KC_DB_USERNAME": "kordex_keycloak", "KC_DB_PASSWORD": kc_db_pw}),
    ):
        apply_hub({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": ns}, "type": "Opaque", "stringData": data})

    # 2. Bundled PostgreSQL 17 with PersistentVolumeClaim + TLS + automatic migrator/runtime role/grant init
    init_sql = build_quickstart_postgres_init_sql(pg_mig, pg_run, kc_db_pw)
    apply_hub({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kordex-postgres-init", "namespace": ns}, "stringData": {"01-roles.sql": init_sql}})
    apply_hub({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "kordex-postgres-data", "namespace": ns},
        "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "2Gi"}}},
    })
    apply_hub({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "kordex-postgres", "namespace": ns, "labels": {"app": "kordex-postgres"}},
        "spec": {
            "replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": {"app": "kordex-postgres"}},
            "template": {
                "metadata": {"labels": {"app": "kordex-postgres"}},
                "spec": {
                    "initContainers": [{
                        "name": "copy-tls", "image": QUICKSTART_IMAGES["postgres"], "imagePullPolicy": "IfNotPresent",
                        "command": quickstart_postgres_tls_copy_command(),
                        "volumeMounts": [{"name": "tls-src", "mountPath": "/tls-src"}, {"name": "tls", "mountPath": "/tls"}],
                    }],
                    "containers": [{
                        "name": "postgres", "image": QUICKSTART_IMAGES["postgres"], "imagePullPolicy": "IfNotPresent",
                        "args": ["-c", "ssl=on", "-c", "ssl_cert_file=/tls/server.crt", "-c", "ssl_key_file=/tls/server.key"],
                        "env": [
                            {"name": "POSTGRES_DB", "value": "kordex"},
                            {"name": "PGDATA", "value": "/var/lib/postgresql/data/pgdata"},
                            {"name": "POSTGRES_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "kordex-postgres-admin", "key": "POSTGRES_PASSWORD"}}},
                        ],
                        "ports": [{"containerPort": 5432}],
                        "readinessProbe": {"exec": {"command": ["pg_isready", "-U", "postgres", "-d", "kordex"]}, "initialDelaySeconds": 3, "periodSeconds": 3},
                        "volumeMounts": [
                            {"name": "tls", "mountPath": "/tls", "readOnly": True},
                            {"name": "init", "mountPath": "/docker-entrypoint-initdb.d", "readOnly": True},
                            {"name": "pgdata", "mountPath": "/var/lib/postgresql/data"},
                        ],
                    }],
                    "volumes": [
                        {"name": "tls-src", "secret": {"secretName": "kordex-postgres-tls"}},
                        {"name": "tls", "emptyDir": {}},
                        {"name": "init", "secret": {"secretName": "kordex-postgres-init"}},
                        {"name": "pgdata", "persistentVolumeClaim": {"claimName": "kordex-postgres-data"}},
                    ],
                },
            },
        },
    })
    apply_hub({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "kordex-postgres", "namespace": ns},
        "spec": {"selector": {"app": "kordex-postgres"}, "ports": [{"port": 5432, "targetPort": 5432}]},
    })

    # 3. Bundled Keycloak OIDC (strict Authorization Code + PKCE S256 ONLY; directAccessGrantsEnabled=False)
    realm_json = build_quickstart_keycloak_realm(dashboard_url, kordex_admin_pw)
    apply_hub({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kordex-keycloak-realm", "namespace": ns}, "stringData": {"kordex-realm.json": json.dumps(realm_json)}})
    apply_hub({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "kordex-keycloak", "namespace": ns, "labels": {"app": "kordex-keycloak"}},
        "spec": {
            "replicas": 1, "selector": {"matchLabels": {"app": "kordex-keycloak"}},
            "template": {
                "metadata": {"labels": {"app": "kordex-keycloak"}},
                "spec": {
                    "containers": [{
                        "name": "keycloak", "image": QUICKSTART_IMAGES["keycloak"], "imagePullPolicy": "IfNotPresent",
                        "args": ["start-dev", "--db=postgres", "--import-realm", "--https-certificate-file=/tls/tls.crt", "--https-certificate-key-file=/tls/tls.key", "--https-port=8443", "--http-enabled=false", f"--hostname=https://keycloak.localhost:{KEYCLOAK_NODE_PORT}"],
                        "envFrom": [{"secretRef": {"name": "kordex-keycloak-admin"}}, {"secretRef": {"name": "kordex-keycloak-db"}}],
                        "env": [
                            {"name": "KC_DB_URL", "value": f"jdbc:postgresql://kordex-postgres.{ns}.svc.cluster.local:5432/keycloak?sslmode=verify-full&sslrootcert=/var/run/kordex-ca/ca.crt"},
                            {"name": "KC_HEALTH_ENABLED", "value": "true"},
                            {"name": "KC_METRICS_ENABLED", "value": "true"},
                        ],
                        "ports": [{"name": "https", "containerPort": 8443}, {"name": "management", "containerPort": 9000}],
                        "startupProbe": {"httpGet": {"path": "/health/started", "port": "management", "scheme": "HTTPS"}, "periodSeconds": 5, "failureThreshold": 60},
                        "readinessProbe": {"httpGet": {"path": "/health/ready", "port": "management", "scheme": "HTTPS"}, "periodSeconds": 5, "failureThreshold": 3},
                        "livenessProbe": {"httpGet": {"path": "/health/live", "port": "management", "scheme": "HTTPS"}, "periodSeconds": 10, "failureThreshold": 3},
                        "volumeMounts": [
                            {"name": "tls", "mountPath": "/tls", "readOnly": True},
                            {"name": "management-ca", "mountPath": "/var/run/kordex-ca", "readOnly": True},
                            {"name": "realm", "mountPath": "/opt/keycloak/data/import", "readOnly": True},
                        ],
                    }],
                    "volumes": [
                        {"name": "tls", "secret": {"secretName": "kordex-keycloak-tls"}},
                        {"name": "management-ca", "secret": {"secretName": "kordex-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                        {"name": "realm", "secret": {"secretName": "kordex-keycloak-realm"}},
                    ],
                },
            },
        },
    })
    apply_hub({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "keycloak", "namespace": ns},
        "spec": {"type": "NodePort", "selector": {"app": "kordex-keycloak"}, "ports": [{"port": KEYCLOAK_NODE_PORT, "targetPort": 8443, "nodePort": KEYCLOAK_NODE_PORT}]},
    })

    # Wait for PostgreSQL and verify Keycloak through its persistent client-reachable NodePort.
    # Initial database creation on a cold, single-node cluster can take several minutes;
    # keep the wait bounded while preserving the overall ten-minute install target.
    try:
        run_hub(kc + ["-n", ns, "rollout", "status", "deploy/kordex-postgres", "--timeout=240s"], timeout=270)
    except RuntimeError as readiness_error:
        # Include only lifecycle states and warning reasons. Never emit container logs,
        # environment variables, Secret data, or database connection strings.
        snapshots: Dict[str, Dict[str, Any]] = {}
        for name, args in (
            ("pods", ["get", "pods", "-l", "app=kordex-postgres", "-o", "json"]),
            ("persistentVolumeClaims", ["get", "pvc", "-o", "json"]),
            ("events", ["get", "events", "--field-selector=type=Warning", "-o", "json"]),
        ):
            try:
                snapshots[name] = json.loads(run_hub(kc + ["-n", ns] + args, timeout=15))
            except Exception:
                snapshots[name] = {}
        state = summarize_postgres_startup_state(
            snapshots.get("pods", {}), snapshots.get("persistentVolumeClaims", {}), snapshots.get("events", {}),
        )
        raise RuntimeError(
            f"Bundled PostgreSQL did not become Ready within 240 seconds. "
            f"Check storage provisioning, node capacity, and the reported pod state: {state}"
        ) from readiness_error
    try:
        run_hub(kc + ["-n", ns, "rollout", "status", "deploy/kordex-keycloak", "--timeout=180s"])
    except RuntimeError as readiness_error:
        # Capture only bounded Pod status and warning reasons; never emit logs,
        # environment values, Secret data, or database connection strings.
        snapshots: Dict[str, Dict[str, Any]] = {}
        for name, args in (
            ("pods", ["get", "pods", "-l", "app=kordex-keycloak", "-o", "json"]),
            ("events", ["get", "events", "--field-selector=type=Warning", "-o", "json"]),
        ):
            try:
                snapshots[name] = json.loads(run_hub(kc + ["-n", ns] + args, timeout=15))
            except Exception:
                snapshots[name] = {}
        state = summarize_workload_startup_state(
            snapshots.get("pods", {}), snapshots.get("events", {}),
        )
        raise RuntimeError(
            f"Bundled Keycloak did not become Ready within 180 seconds. "
            f"Check node capacity, image availability, and the reported pod state: {state}"
        ) from readiness_error
    _wait_tcp("127.0.0.1", KEYCLOAK_NODE_PORT, timeout=120)
    deadline = time.monotonic() + 120
    while True:
        try:
            st, _ = _http_json("GET", f"{oidc_issuer}/.well-known/openid-configuration", pki["ca_crt"], timeout=5)
            if st == 200:
                break
        except Exception:
            pass
        if time.monotonic() > deadline:
            raise RuntimeError("Timed out waiting for bundled Keycloak OIDC discovery on its exposed NodePort")
        time.sleep(2)

    # 4. Install KORDEX Control Plane & Dashboard via existing Helm charts (idempotent)
    verify_target_cluster_identity(kc, expected_uid=target_cluster_uid)
    _run(hb + [
        "upgrade", "--install", rel, str(_chart_path("control-plane")),
        "--namespace", ns, "--wait", "--timeout", "5m",
        *_release_image_args(args, "control-plane", "localhost/kordex-control-plane", "dev-058cbe72"),
        "--set", "image.pullPolicy=IfNotPresent",
        "--set", "apiReplicas=1",
        "--set", "schedulerReplicas=1",
        "--set", "credentialsSecretName=kordex-hub-credentials",
        "--set", "caSecretName=kordex-ca",
        "--set", "auditExport.enabled=true",
        "--set", f"oidc.issuer={oidc_issuer}",
        "--set", "oidc.audience=kordex-dashboard",
        "--set", f"recovery.requiredACR={RECOVERY_REQUIRED_ACR}",
    ], timeout=360)

    api_svc = f"http://{rel}-api.{ns}.svc.cluster.local:8080"
    verify_target_cluster_identity(kc, expected_uid=target_cluster_uid)
    _run(hb + [
        "upgrade", "--install", f"{rel}-dashboard", str(_chart_path("dashboard")),
        "--namespace", ns, "--wait", "--timeout", "5m",
        *_release_image_args(args, "dashboard", "localhost/kordex-dashboard", "develop-0333a96282fd"),
        "--set", "image.pullPolicy=IfNotPresent",
        "--set", "replicaCount=1",
        "--set", f"fullnameOverride={rel}-dashboard",
        "--set", f"apiURL={api_svc}",
        "--set", f"dashboardURL={dashboard_url}",
        "--set", f"oidc.issuer={oidc_issuer}",
        "--set", "oidc.clientID=kordex-dashboard",
        "--set", f"oidc.recoveryRequiredACR={RECOVERY_REQUIRED_ACR}",
        "--set", "oidc.secretName=kordex-dashboard-identity",
        "--set", "caSecretName=kordex-ca",
    ], timeout=360)

    # 5. Private TLS Edge Proxy (nginx-unprivileged) on NodePorts 31443 (Dashboard) and 31444 (API)
    dash_svc = f"http://{rel}-dashboard.{ns}.svc.cluster.local:3000"
    nginx_conf = (
        f"server {{\n"
        f"  listen 8443 ssl;\n"
        f"  ssl_certificate /tls/tls.crt; ssl_certificate_key /tls/tls.key;\n"
        f"  location / {{ proxy_pass {dash_svc}; proxy_set_header Host $http_host; proxy_set_header X-Forwarded-Proto https; proxy_set_header X-Forwarded-Host $http_host; }}\n"
        f"}}\n"
        f"server {{\n"
        f"  listen 9443 ssl;\n"
        f"  ssl_certificate /tls/tls.crt; ssl_certificate_key /tls/tls.key;\n"
        f"  location / {{ proxy_pass {api_svc}; proxy_set_header Host $http_host; proxy_set_header X-Forwarded-Proto https; }}\n"
        f"}}\n"
    )
    apply_hub({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "kordex-edge-conf", "namespace": ns}, "data": {"default.conf": nginx_conf}})
    apply_hub({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "kordex-edge", "namespace": ns, "labels": {"app": "kordex-edge"}},
        "spec": {
            "replicas": 1, "selector": {"matchLabels": {"app": "kordex-edge"}},
            "template": {
                "metadata": {
                    "labels": {"app": "kordex-edge"},
                    "annotations": {"kordex.io/config-sha256": hashlib.sha256(nginx_conf.encode("utf-8")).hexdigest()},
                },
                "spec": {
                    "containers": [{
                        "name": "nginx", "image": QUICKSTART_IMAGES["edge"], "imagePullPolicy": "IfNotPresent",
                        "ports": [{"containerPort": 8443}, {"containerPort": 9443}],
                        "volumeMounts": [
                            {"name": "conf", "mountPath": "/etc/nginx/conf.d", "readOnly": True},
                            {"name": "tls", "mountPath": "/tls", "readOnly": True},
                        ],
                    }],
                    "volumes": [
                        {"name": "conf", "configMap": {"name": "kordex-edge-conf"}},
                        {"name": "tls", "secret": {"secretName": "kordex-edge-tls"}},
                    ],
                },
            },
        },
    })
    apply_hub({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "kordex-edge", "namespace": ns},
        "spec": {
            "type": "NodePort", "selector": {"app": "kordex-edge"},
            "ports": [
                {"name": "dashboard", "port": 8443, "targetPort": 8443, "nodePort": 31443},
                {"name": "api", "port": 9443, "targetPort": 9443, "nodePort": 31444},
            ],
        },
    })
    run_hub(kc + ["-n", ns, "rollout", "status", "deploy/kordex-edge", "--timeout=60s"])

    # 6. Supported audited first-organization bootstrap Job (/kordex -bootstrap-first-organization)
    #    Only runs when no prior orgId exists; creates Site & Fleet via audited Hub API!
    # Authenticate to the local Hub first, then rely on the Hub's JWT verifier to
    # validate the Keycloak signature/issuer/audience before using the exact sub.
    run_hub(kc + ["get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"])
    pf_edge_bootstrap = subprocess.Popen(kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", KEYCLOAK_NODE_PORT)
        _wait_tcp("127.0.0.1", 31444)
        id_token, admin_sub = _get_admin_id_token_via_pkce(oidc_issuer, pki["ca_crt"])
        _, existing_orgs = _http_json("GET", f"{api_url}/v1/organizations?limit=10", pki["ca_crt"], token=id_token)
    finally:
        pf_edge_bootstrap.terminate()
        pf_edge_bootstrap.wait(timeout=5)
    existing_org_items = existing_orgs.get("items", [])
    if len(existing_org_items) > 1:
        raise RuntimeError("Quickstart found multiple organizations; refusing to select one implicitly")
    prior_meta = json.loads(read_owner_private_file(meta_path, maximum_bytes=65536).decode("utf-8")) if meta_path.exists() else {}
    if prior_meta.get("orgId") and existing_org_items and prior_meta["orgId"] != existing_org_items[0].get("id"):
        raise RuntimeError("Saved Quickstart organization does not match the authenticated Hub organization")
    if not existing_org_items:
        bootstrap_job_name = f"{rel}-bootstrap-org-{secrets.token_hex(4)}"
        bootstrap_secret_name = f"{bootstrap_job_name}-input"
        boot_job = {
            "apiVersion": "batch/v1", "kind": "Job",
            "metadata": {"name": bootstrap_job_name, "namespace": ns},
            "spec": {
                "backoffLimit": 0, "activeDeadlineSeconds": 300, "ttlSecondsAfterFinished": 86400,
                "template": {
                    "spec": {
                        "restartPolicy": "Never", "automountServiceAccountToken": False,
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [{
                            "name": "bootstrap", "image": _release_image_reference(
                                "control-plane",
                                f"{args.cp_image_repo or 'localhost/kordex-control-plane'}:{args.cp_image_tag or 'dev-058cbe72'}",
                            ), "imagePullPolicy": "IfNotPresent",
                            "command": [
                                "/kordex", "-bootstrap-first-organization", "-confirm-empty-database",
                                "-bootstrap-organization-name=$(KORDEX_BOOTSTRAP_ORGANIZATION_NAME)",
                                "-bootstrap-admin-subject=$(KORDEX_BOOTSTRAP_ADMIN_SUBJECT)",
                            ],
                            "env": [
                                {"name": "DATABASE_URL", "valueFrom": {"secretKeyRef": {"name": "kordex-hub-credentials", "key": "databaseURL"}}},
                                {"name": "KORDEX_BOOTSTRAP_ORGANIZATION_NAME", "valueFrom": {"secretKeyRef": {"name": bootstrap_secret_name, "key": "organization-name"}}},
                                {"name": "KORDEX_BOOTSTRAP_ADMIN_SUBJECT", "valueFrom": {"secretKeyRef": {"name": bootstrap_secret_name, "key": "admin-subject"}}},
                            ],
                            "securityContext": {"readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                            "volumeMounts": [{"name": "management-ca", "mountPath": "/var/run/kordex-ca", "readOnly": True}],
                        }],
                        "volumes": [{"name": "management-ca", "secret": {"secretName": "kordex-ca", "defaultMode": 0o444, "items": [{"key": "ca.crt", "path": "ca.crt"}]}}],
                    }
                },
            },
        }
        apply_hub({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": bootstrap_secret_name, "namespace": ns}, "type": "Opaque", "stringData": {"organization-name": "Quickstart Organization", "admin-subject": admin_sub}})
        try:
            apply_hub(boot_job)
            run_hub(kc + ["-n", ns, "wait", "--for=condition=complete", f"job/{bootstrap_job_name}", "--timeout=300s"])
        finally:
            run_hub(kc + ["-n", ns, "delete", "secret", bootstrap_secret_name, "--ignore-not-found=true"])

    # Verify /healthz, /readyz, and ensure Default Site & Fleet via audited Hub API
    pf_edge = subprocess.Popen(kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", 31444)
        _, hz = _http_json("GET", f"{api_url}/healthz", pki["ca_crt"])
        _, rz = _http_json("GET", f"{api_url}/readyz", pki["ca_crt"])
        _, orgs = _http_json("GET", f"{api_url}/v1/organizations?limit=10", pki["ca_crt"], token=id_token)
        org_items = orgs.get("items", [])
        if not org_items:
            raise RuntimeError("Audited bootstrap Job succeeded but no organization was returned by Hub API")
        org_id = existing_org_items[0]["id"] if existing_org_items else org_items[0]["id"]
        _, sites = _http_json("GET", f"{api_url}/v1/organizations/{org_id}/sites?limit=50", pki["ca_crt"], token=id_token)
        site_id = sites["items"][0]["id"] if sites.get("items") else _http_json("POST", f"{api_url}/v1/organizations/{org_id}/sites", pki["ca_crt"], token=id_token, body={"name": "Default Site", "region": "local"})[1]["id"]
        _, fleets = _http_json("GET", f"{api_url}/v1/organizations/{org_id}/fleets?limit=50", pki["ca_crt"], token=id_token)
        fleet_id = fleets["items"][0]["id"] if fleets.get("items") else _http_json("POST", f"{api_url}/v1/organizations/{org_id}/fleets", pki["ca_crt"], token=id_token, body={"name": "Default Fleet"})[1]["id"]
    finally:
        pf_edge.terminate()
        pf_edge.wait(timeout=5)

    artifact_manifest = getattr(args, "artifact_manifest", None)
    artifact_dir = getattr(args, "artifact_dir", None)
    artifact_pubkey = getattr(args, "artifact_pubkey", None)
    artifact_binding = bind_running_images_to_manifest(
        artifact_manifest,
        kubectl_command=kc,
        namespace=ns,
        kube_context=args.kube_context,
        expected_cluster_uid=target_cluster_uid,
        required_components=("control-plane", "dashboard"),
        artifact_dir=artifact_dir,
        public_key_path=artifact_pubkey,
    )
    pod_images = artifact_binding.get("podImageIDs")
    if not isinstance(pod_images, list):
        pod_images = collect_pod_image_ids(kc, ns, expected_cluster_uid=target_cluster_uid)
    meta = {
        "quickstartSchemaVersion": 2,
        "keycloakDatabase": "keycloak",
        "namespace": ns, "releaseName": rel, "hubIp": hub_ip, "hubClusterUid": target_cluster_uid,
        "hubKubeconfig": str(args.kubeconfig) if args.kubeconfig else "", "hubContext": args.kube_context,
        "oidcIssuer": oidc_issuer, "dashboardUrl": dashboard_url, "apiUrl": api_url, "spokeApiUrl": spoke_api_url,
        "caCert": str(pki["ca_crt"]), "orgId": org_id, "siteId": site_id, "fleetId": fleet_id,
        "healthz": hz, "readyz": rz, "runningPodImageIDs": pod_images,
        "artifactManifest": str(artifact_manifest) if artifact_manifest else "",
        "artifactDir": str(artifact_dir) if artifact_dir else "",
        "artifactPubkey": str(artifact_pubkey) if artifact_pubkey else "",
        "runtimeArtifactBinding": artifact_binding,
        "postgresPersistentVolumeClaim": "kordex-postgres-data",
        "auditedBootstrapJob": bootstrap_job_name if not existing_org_items else prior_meta.get("auditedBootstrapJob", ""),
        "keycloakDirectAccessGrantsEnabled": False,
        "oidcBrowserAuthorizationCodePKCE": True,
        "maintenanceEnabled": False, "manualCredentialsHandled": int(admin_password_prompted),
        "elapsedSeconds": round(time.monotonic() - t0, 2),
    }
    meta_path = state_dir / "quickstart-state.json"
    write_private_json(meta_path, meta)
    return meta


def execute_connect(args: argparse.Namespace) -> Dict[str, Any]:
    t0 = time.monotonic()
    state_dir: Path = args.state_dir
    validate_private_state_dir(state_dir)
    meta = json.loads(read_owner_private_file(state_dir / "quickstart-state.json", maximum_bytes=65536).decode("utf-8"))
    ca_crt = Path(meta["caCert"])
    hub_kc = _kc_base(Path(meta["hubKubeconfig"]) if meta.get("hubKubeconfig") else None, meta.get("hubContext", ""))
    ns = meta["namespace"]
    hub_uid = verify_target_cluster_identity(hub_kc, expected_uid=meta.get("hubClusterUid", ""))

    spoke_kc = _kc_base(args.spoke_kubeconfig, args.spoke_context)
    spoke_hb = _helm_base(args.spoke_kubeconfig, args.spoke_context)
    spoke_uid = confirm_target_cluster_identity(
        spoke_kc,
        expected_uid=getattr(args, "expected_spoke_kube_system_uid", ""),
        label="managed-cluster",
    )
    if spoke_uid == hub_uid:
        raise RuntimeError("Refusing to enroll the Hub cluster as a separate managed cluster")
    try:
        target_nodes = json.loads(_run(spoke_kc + ["get", "nodes", "-o", "json"], timeout=60))
    except (RuntimeError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        raise RuntimeError("Could not read target Kubernetes nodes to verify provider metadata; check cluster-wide node read permission. No cluster changes were made.") from None
    provider_registration = discover_cluster_registration_provider(
        args.spoke_context,
        target_nodes,
        gcp_project_id=getattr(args, "gcp_project_id", ""),
        gcp_location=getattr(args, "gcp_location", ""),
    )

    def apply_spoke(obj: Dict[str, Any]) -> None:
        verify_target_cluster_identity(spoke_kc, expected_uid=spoke_uid)
        _kapply(spoke_kc, obj)

    pf_edge = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", KEYCLOAK_NODE_PORT)
        _wait_tcp("127.0.0.1", 31444)
        id_token, authenticated_sub = _get_admin_id_token_via_pkce(meta["oidcIssuer"], ca_crt)
        if not authenticated_sub:
            raise RuntimeError("OIDC browser login returned no subject")
        org_id = meta["orgId"]
        api_url = meta["apiUrl"]
        spoke_api_url = meta["spokeApiUrl"]
        cname = args.cluster_name

        # Lookup or create cluster via Hub API (idempotent)
        _, existing = _http_json("GET", f"{api_url}/v1/organizations/{org_id}/clusters?limit=200", ca_crt, token=id_token)
        cluster_id = ""
        for c in existing.get("items", []):
            if c.get("name") == cname:
                ensure_existing_registration_provider(c, provider_registration)
                cluster_id = c["id"]
                break
        if not cluster_id:
            verify_target_cluster_identity(hub_kc, expected_uid=hub_uid)
            registration_body = {
                "name": cname,
                "siteId": meta["siteId"],
                "fleetId": meta["fleetId"],
                **provider_registration,
            }
            _, created = _http_json(
                "POST", f"{api_url}/v1/organizations/{org_id}/clusters", ca_crt, token=id_token,
                body=registration_body,
            )
            cluster_id = created["id"]

        # Mint one-time enrollment token via Hub API (retry-safe: reuse existing spoke Secret on 409)
        enrollment_token: Optional[str] = None
        try:
            verify_target_cluster_identity(hub_kc, expected_uid=hub_uid)
            _, tok_resp = _http_json(
                "POST", f"{api_url}/v1/organizations/{org_id}/clusters/{cluster_id}/enrollment-tokens",
                ca_crt, token=id_token, body={"ttlSeconds": 900},
            )
            enrollment_token = tok_resp["token"]
        except RuntimeError as exc:
            if "HTTP 409" not in str(exc):
                raise

        apply_spoke({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kordex-system"}})
        apply_spoke({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kordex-operations-ledger"}})
        apply_spoke({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kordex-agent-ca", "namespace": "kordex-system"}, "stringData": {"ca.crt": read_owner_private_file(ca_crt, maximum_bytes=65536).decode("utf-8")}})
        if enrollment_token is not None:
            apply_spoke({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kordex-agent-enrollment", "namespace": "kordex-system"}, "stringData": {"token": enrollment_token}})

        verify_target_cluster_identity(spoke_kc, expected_uid=spoke_uid)
        _run(spoke_hb + [
            "upgrade", "--install", "kordex-agent", str(_chart_path("agent")),
            "--namespace", "kordex-system", "--wait", "--timeout", "5m",
            *_release_image_args(args, "agent", "localhost/kordex-agent", "dev-058cbe72"),
            "--set", "image.pullPolicy=IfNotPresent",
            "--set", f"controlPlaneURL={spoke_api_url}",
            "--set", f"clusterID={cluster_id}",
            "--set", "caSecretName=kordex-agent-ca",
            "--set", "enrollmentSecretName=kordex-agent-enrollment",
            "--set", f"maintenance.enabled={'true' if args.profile == 'maintenance' else 'false'}",
        ], timeout=360)

        # Wait for fresh authenticated inventory in Hub API
        deadline = time.monotonic() + 90
        connected = False
        nodes_count = 0
        while time.monotonic() < deadline:
            _, cl = _http_json("GET", f"{api_url}/v1/organizations/{org_id}/dashboard/clusters?limit=200", ca_crt, token=id_token)
            for item in cl.get("items", []):
                if item.get("id") == cluster_id and item.get("connected"):
                    _, nodes = _http_json("GET", f"{api_url}/v1/organizations/{org_id}/clusters/{cluster_id}/nodes?limit=200", ca_crt, token=id_token)
                    nodes_count = len(nodes.get("items", []))
                    if nodes_count >= 1:
                        connected = True
                        break
            if connected:
                break
            time.sleep(3)
    finally:
        pf_edge.terminate()
        pf_edge.wait(timeout=5)

    if not connected:
        raise RuntimeError(f"Cluster {cname} ({cluster_id}) did not report fresh inventory within 90s")
    artifact_manifest = getattr(args, "artifact_manifest", None) or (Path(meta["artifactManifest"]) if meta.get("artifactManifest") else None)
    artifact_dir = getattr(args, "artifact_dir", None) or (Path(meta["artifactDir"]) if meta.get("artifactDir") else None)
    artifact_pubkey = getattr(args, "artifact_pubkey", None) or (Path(meta["artifactPubkey"]) if meta.get("artifactPubkey") else None)
    artifact_binding = bind_running_images_to_manifest(
        artifact_manifest,
        kubectl_command=spoke_kc,
        namespace="kordex-system",
        kube_context=args.spoke_context,
        expected_cluster_uid=spoke_uid,
        required_components=("agent",),
        artifact_dir=artifact_dir,
        public_key_path=artifact_pubkey,
    )
    agent_images = artifact_binding.get("podImageIDs")
    if not isinstance(agent_images, list):
        agent_images = collect_pod_image_ids(spoke_kc, "kordex-system", expected_cluster_uid=spoke_uid)
    return {
        "clusterName": cname, "clusterId": cluster_id, "spokeClusterUid": spoke_uid,
        "profile": args.profile, "connected": True, "nodesReported": nodes_count,
        "runningAgentImageIDs": agent_images, "runtimeArtifactBinding": artifact_binding,
        "manualTokenCopy": False, "elapsedSeconds": round(time.monotonic() - t0, 2),
    }


def execute_status(args: argparse.Namespace) -> Dict[str, Any]:
    state_dir: Path = args.state_dir
    validate_private_state_dir(state_dir)
    meta = json.loads(read_owner_private_file(state_dir / "quickstart-state.json").decode("utf-8"))
    ca_crt = Path(meta["caCert"])
    hub_kc = _kc_base(Path(meta["hubKubeconfig"]) if meta.get("hubKubeconfig") else None, meta.get("hubContext", ""))
    verify_target_cluster_identity(hub_kc, expected_uid=meta.get("hubClusterUid", ""))
    ns = meta["namespace"]
    pf_edge = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", KEYCLOAK_NODE_PORT)
        _wait_tcp("127.0.0.1", 31444)
        id_token, _ = _get_admin_id_token_via_pkce(meta["oidcIssuer"], ca_crt)
        _, hz = _http_json("GET", f"{meta['apiUrl']}/healthz", ca_crt)
        _, rz = _http_json("GET", f"{meta['apiUrl']}/readyz", ca_crt)
        _, cl = _http_json("GET", f"{meta['apiUrl']}/v1/organizations/{meta['orgId']}/dashboard/clusters?limit=200", ca_crt, token=id_token)
        clusters = [quickstart_status_cluster(c) for c in cl.get("items", []) if isinstance(c, dict)]
    finally:
        pf_edge.terminate()
        pf_edge.wait(timeout=5)
    artifact_manifest = getattr(args, "artifact_manifest", None) or (Path(meta["artifactManifest"]) if meta.get("artifactManifest") else None)
    artifact_dir = getattr(args, "artifact_dir", None) or (Path(meta["artifactDir"]) if meta.get("artifactDir") else None)
    artifact_pubkey = getattr(args, "artifact_pubkey", None) or (Path(meta["artifactPubkey"]) if meta.get("artifactPubkey") else None)
    hub_ctx = str(meta.get("hubContext", ""))
    artifact_binding = bind_running_images_to_manifest(
        artifact_manifest,
        kubectl_command=hub_kc,
        namespace=ns,
        kube_context=hub_ctx,
        expected_cluster_uid=str(meta.get("hubClusterUid", "")),
        required_components=("control-plane", "dashboard"),
        artifact_dir=artifact_dir,
        public_key_path=artifact_pubkey,
    )
    pod_images = artifact_binding.get("podImageIDs")
    if not isinstance(pod_images, list):
        pod_images = collect_pod_image_ids(hub_kc, ns, expected_cluster_uid=str(meta.get("hubClusterUid", "")))
    return {"dashboardUrl": meta["dashboardUrl"], "apiUrl": meta["apiUrl"], "healthz": hz, "readyz": rz, "clusters": clusters, "runningPodImageIDs": pod_images, "runtimeArtifactBinding": artifact_binding}


def quickstart_status_cluster(cluster: Dict[str, Any]) -> Dict[str, Any]:
    """Keep status tied to the API's freshness decision and retain recovery context."""
    api_connected = cluster.get("connected") is True
    lifecycle = cluster.get("registrationLifecycleState") or "Unknown"
    identity = cluster.get("agentIdentityStatus") or "Unknown"
    if lifecycle in {"Recovering", "Retired", "Abandoned"}:
        state = lifecycle.lower()
    elif identity in {"Expired", "Revoked", "NeverEnrolled", "NotEnrolled", "Unknown"}:
        state = {
            "NeverEnrolled": "not_enrolled",
            "NotEnrolled": "not_enrolled",
        }.get(identity, identity.lower())
    elif api_connected and lifecycle == "Active" and identity == "Valid":
        state = "connected"
    elif api_connected:
        # Contradictory or incomplete server state must remain unknown, even if
        # one field alone says connected.
        state = "status_inconsistent"
    else:
        # The API's `connected` value already requires a fresh heartbeat and
        # inventory plus a currently valid identity. Do not infer health from
        # a historical timestamp when that authoritative decision is false.
        state = "stale_or_disconnected"
    return {
        "name": cluster.get("name", ""),
        "id": cluster.get("id", ""),
        "state": state,
        "connected": state == "connected",
        "apiConnected": api_connected,
        "kubernetesVersion": cluster.get("kubernetesVersion", ""),
        "registrationLifecycleState": lifecycle,
        "agentIdentityStatus": identity,
        "agentIdentityExpiresAt": cluster.get("agentIdentityExpiresAt"),
        "observedAt": cluster.get("observedAt"),
        "lastHeartbeatAt": cluster.get("lastHeartbeatAt"),
    }


def execute_down(args: argparse.Namespace, *, runner_fn: Any = subprocess.run) -> Dict[str, Any]:
    t0 = time.monotonic()
    kc = _kc_base(args.kubeconfig, args.kube_context)
    hb = _helm_base(args.kubeconfig, args.kube_context)
    ns = args.namespace
    rel = args.release_name
    state_dir: Path = args.state_dir or (Path.home() / ".local/state/kordex/quickstart")
    validate_private_state_dir(state_dir)
    state_file = state_dir / "quickstart-state.json"
    prior = json.loads(read_owner_private_file(state_file, maximum_bytes=65536).decode("utf-8"))
    if prior.get("namespace") != ns or prior.get("releaseName") != rel or not prior.get("hubClusterUid"):
        raise RuntimeError("Quickstart state does not match the requested namespace/release or lacks target identity")
    supplied_uid = getattr(args, "expected_kube_system_uid", "")
    if supplied_uid and supplied_uid != prior["hubClusterUid"]:
        raise RuntimeError("Requested uninstall UID differs from the recorded Quickstart cluster identity")
    expected_uid = prior["hubClusterUid"]
    verify = lambda: verify_target_cluster_identity(kc, expected_uid=expected_uid, runner_fn=lambda cmd: _run_with_fn(cmd, runner_fn))
    verify()

    failures: List[str] = []
    for r in (f"{rel}-dashboard", rel):
        verify()
        proc = runner_fn(hb + ["uninstall", r, "--namespace", ns], capture_output=True, text=True)
        if proc.returncode != 0 and "release: not found" not in (proc.stderr or "").lower():
            # Stop at the first failure. Continuing could remove another
            # release while leaving this one active and hard to diagnose.
            raise RuntimeError(f"Quickstart uninstall stopped before further release or resource cleanup: helm uninstall {r}: rc={proc.returncode}")
    cleanup_resources = ["deploy/kordex-edge", "deploy/kordex-keycloak", "deploy/kordex-postgres", "svc/kordex-edge", "svc/keycloak", "svc/kordex-postgres"]
    bootstrap_job = prior.get("auditedBootstrapJob", "")
    if bootstrap_job and re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", bootstrap_job):
        cleanup_resources.append(f"job/{bootstrap_job}")
    for kind_name in cleanup_resources:
        verify()
        proc = runner_fn(kc + ["-n", ns, "delete", kind_name, "--ignore-not-found=true"], capture_output=True, text=True)
        if proc.returncode != 0:
            failures.append(f"kubectl delete {kind_name}: rc={proc.returncode}")
    if failures:
        raise RuntimeError(f"Quickstart uninstall encountered errors: {'; '.join(failures)}")
    return {"uninstalled": True, "namespace": ns, "preservesCRDs": True, "preservesPostgresPVC": True, "preservesLocalCredentials": True, "elapsedSeconds": round(time.monotonic() - t0, 2)}


def _run_with_fn(cmd: List[str], runner_fn: Any) -> str:
    proc = runner_fn(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(cmd[:6])}")
    return proc.stdout


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="KORDEX One-Command Quickstart CLI (Kubernetes-native)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_up = sub.add_parser("up", aliases=["install"], help="Install KORDEX Quickstart Hub on a target Kubernetes context")
    p_up.add_argument("--kubeconfig", type=Path, default=None)
    p_up.add_argument("--kube-context", "--context", dest="kube_context", required=True)
    p_up.add_argument("--expected-kube-system-uid", default="", help="Expected target cluster UID; interactive installs prompt if omitted")
    p_up.add_argument("--namespace", default="kordex-management")
    p_up.add_argument("--release-name", default="kordex")
    p_up.add_argument("--profile", choices=ALLOWED_PROFILES, default="quickstart")
    p_up.add_argument("--image-registry", default="")
    p_up.add_argument("--cp-image-repo", default=None, help=argparse.SUPPRESS)
    p_up.add_argument("--cp-image-tag", default=None, help=argparse.SUPPRESS)
    p_up.add_argument("--dash-image-repo", default=None, help=argparse.SUPPRESS)
    p_up.add_argument("--dash-image-tag", default=None, help=argparse.SUPPRESS)
    p_up.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_up.add_argument("--artifact-manifest", type=Path, default=None, help="Cosign-signed authoritative release inventory JSON for digest-binding live Pod image IDs")
    p_up.add_argument("--artifact-dir", type=Path, default=None, help="Directory containing OCI archives verified by skopeo against the Cosign-signed inventory")
    p_up.add_argument("--artifact-pubkey", type=Path, default=None, help="Independently provisioned public key PEM for cosign verify-blob")
    p_up.add_argument("--dry-run", action="store_true")

    p_conn = sub.add_parser("connect", help="Enroll a managed cluster (Observer read-only by default)")
    p_conn.add_argument("--spoke-kubeconfig", type=Path, default=None)
    p_conn.add_argument("--spoke-context", "--context", dest="spoke_context", required=True)
    p_conn.add_argument("--expected-spoke-kube-system-uid", default="", help="Expected managed-cluster UID; interactive use prompts if omitted")
    p_conn.add_argument("--hub-url", default="")
    p_conn.add_argument("--ca-cert", type=Path, default=None)
    p_conn.add_argument("--cluster-name", required=True)
    p_conn.add_argument("--gcp-project-id", default="", help="Assert the detected GKE project when connecting a GKE cluster")
    p_conn.add_argument("--gcp-location", default="", help="GKE zone or region; required when node metadata and a canonical gcloud context cannot distinguish it")
    p_conn.add_argument("--profile", choices=("observer", "maintenance"), default="observer")
    p_conn.add_argument("--agent-image-repo", default=None, help=argparse.SUPPRESS)
    p_conn.add_argument("--agent-image-tag", default=None, help=argparse.SUPPRESS)
    p_conn.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_conn.add_argument("--artifact-manifest", type=Path, default=None, help="Cosign-signed authoritative release inventory JSON for digest-binding live Agent image IDs")
    p_conn.add_argument("--artifact-dir", type=Path, default=None, help="Directory containing OCI archives verified by skopeo against the Cosign-signed inventory")
    p_conn.add_argument("--artifact-pubkey", type=Path, default=None, help="Independently provisioned public key PEM for cosign verify-blob")
    p_conn.add_argument("--dry-run", action="store_true")

    p_st = sub.add_parser("status", help="Check Quickstart Hub and enrolled clusters status")
    p_st.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_st.add_argument("--artifact-manifest", type=Path, default=None, help="Cosign-signed authoritative release inventory JSON to verify live Pod image IDs")
    p_st.add_argument("--artifact-dir", type=Path, default=None, help="Directory containing OCI archives verified by skopeo against the Cosign-signed inventory")
    p_st.add_argument("--artifact-pubkey", type=Path, default=None, help="Independently provisioned public key PEM for cosign verify-blob")

    p_down = sub.add_parser("down", aliases=["uninstall"], help="Safely uninstall KORDEX Quickstart (preserves CRDs)")
    p_down.add_argument("--kubeconfig", type=Path, default=None)
    p_down.add_argument("--kube-context", "--context", dest="kube_context", required=True)
    p_down.add_argument("--namespace", default="kordex-management")
    p_down.add_argument("--release-name", default="kordex")
    p_down.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_down.add_argument("--expected-kube-system-uid", default="", help="Must match the recorded Hub UID when supplied")
    p_down.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    t0 = time.monotonic()
    if args.cmd in ("up", "install"):
        prereqs = check_prerequisites()
        plan = build_quickstart_up_plan(
            kube_context=args.kube_context, namespace=args.namespace, release_name=args.release_name,
            state_dir=args.state_dir, profile=args.profile, image_registry=args.image_registry,
        )
        if args.dry_run:
            print(json.dumps({"mode": "dry-run", "prerequisites": prereqs, "plan": dataclasses.asdict(plan), "elapsedMs": round((time.monotonic() - t0) * 1000, 1)}, indent=2))
            return 0
        if not all(prereqs.values()):
            print(f"ERROR: missing required tools: {[k for k, v in prereqs.items() if not v]}", file=sys.stderr)
            return 1
        print(json.dumps(execute_up(args), indent=2))
        return 0
    if args.cmd == "connect":
        if args.dry_run:
            plan = build_connect_plan(
                spoke_context=args.spoke_context, hub_url=args.hub_url or "https://hub.local:31444",
                ca_cert=args.ca_cert or Path("/tmp/ca.crt"), cluster_name=args.cluster_name, profile=args.profile,
            )
            print(json.dumps({"mode": "dry-run", "plan": plan}, indent=2))
            return 0
        print(json.dumps(execute_connect(args), indent=2))
        return 0
    if args.cmd == "status":
        print(json.dumps(execute_status(args), indent=2))
        return 0
    if args.cmd in ("down", "uninstall"):
        if args.dry_run:
            print(json.dumps({"mode": "dry-run", "plan": build_uninstall_plan(kube_context=args.kube_context, namespace=args.namespace, release_name=args.release_name)}, indent=2))
            return 0
        print(json.dumps(execute_down(args), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
