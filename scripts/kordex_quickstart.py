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
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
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

ALLOWED_PROFILES = ("quickstart", "production", "airgap", "observer")
OIDC_CALLBACK_URI = "http://127.0.0.1:8765/callback"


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
    if not HUB_CHART.is_dir():
        raise FileNotFoundError(f"KORDEX Helm chart missing at {HUB_CHART}")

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
            "description": "Deploy bundled PostgreSQL 17 and bundled Keycloak OIDC with strict private TLS (skipped in external-DB production mode)",
            "command": ["kubectl", "--context", kube_context, "-n", namespace, "get", "pods"],
        },
        {
            "id": "qs-04-helm-hub-install",
            "description": "Install KORDEX Hub (API, scheduler, dashboard, edge, migrations) via existing Helm charts with maintenance disabled by default",
            "command": [
                "helm", "upgrade", "--install", release_name, str(HUB_CHART),
                "--kube-context", kube_context,
                "--namespace", namespace,
                "--wait", "--timeout", "10m",
                "--set", "credentialsSecretName=kordex-hub-credentials",
                "--set", "caSecretName=kordex-ca",
                "--set", "oidc.issuer=https://keycloak.localhost:28443/realms/kordex",
                "--set", "oidc.audience=kordex-dashboard",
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
            "helm", "upgrade", "--install", "kordex-agent", str(AGENT_CHART),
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
    actual_uid = runner_fn(kc + ["get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"]).strip()
    if not actual_uid:
        raise RuntimeError("Target Kubernetes cluster identity (kube-system UID) could not be verified")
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


def collect_pod_image_ids(kc: List[str], namespace: str, runner_fn: Any = _run) -> List[Dict[str, str]]:
    """Collect actual Pod image identities, including init containers."""
    raw = runner_fn(kc + ["-n", namespace, "get", "pods", "-o", "json"])
    pods = json.loads(raw).get("items", [])
    out: List[Dict[str, str]] = []
    for pod in pods:
        pname = pod.get("metadata", {}).get("name", "")
        status = pod.get("status", {})
        for container_type, statuses in (
            ("container", status.get("containerStatuses", [])),
            ("initContainer", status.get("initContainerStatuses", [])),
            ("ephemeralContainer", status.get("ephemeralContainerStatuses", [])),
        ):
            for cs in statuses:
                out.append({
                    "pod": pname,
                    "phase": status.get("phase", ""),
                    "containerType": container_type,
                    "container": cs.get("name", ""),
                    "image": cs.get("image", ""),
                    "imageID": cs.get("imageID", ""),
                    "containerState": next((name for name, value in cs.get("state", {}).items() if value), "unknown"),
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


def verify_cosign_bundle_signature(target_path: Path, bundle_path: Path, public_key_path: Path) -> Dict[str, Any]:
    """Independently verify a Sigstore v0.3 Cosign blob bundle against a public key using openssl."""
    for p in (target_path, bundle_path, public_key_path):
        if p.is_symlink() or not p.is_file():
            raise PermissionError(f"Refusing non-regular or symlinked signature verification input: {p}")
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    media_type = str(bundle.get("mediaType", ""))
    if media_type != "application/vnd.dev.sigstore.bundle.v0.3+json":
        raise ValueError(f"Unsupported Cosign bundle mediaType: {media_type}")
    msg_sig = bundle.get("messageSignature", {})
    if not isinstance(msg_sig, dict):
        raise ValueError("Cosign bundle missing messageSignature")
    expected_digest = base64.b64decode(str(msg_sig.get("messageDigest", {}).get("digest", "")))
    actual_digest_hex = _sha256_file(target_path)
    if bytes.fromhex(actual_digest_hex) != expected_digest:
        raise ValueError("Target file SHA-256 does not match Cosign bundle messageDigest")
    sig_bytes = base64.b64decode(str(msg_sig.get("signature", "")))
    if not sig_bytes:
        raise ValueError("Cosign bundle signature is empty")
    with tempfile.NamedTemporaryFile(prefix="kordex-sig-", suffix=".bin", delete=True) as sf:
        sf.write(sig_bytes)
        sf.flush()
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(public_key_path), "-signature", sf.name, str(target_path)],
            capture_output=True, text=True, timeout=30,
        )
    if proc.returncode != 0 or "verified ok" not in (proc.stdout or "").lower():
        raise ValueError(f"Cryptographic signature verification failed for {target_path.name}")
    return {
        "verified": True,
        "targetSha256": actual_digest_hex,
        "bundleSha256": _sha256_file(bundle_path),
        "publicKeySha256": _sha256_file(public_key_path),
        "mediaType": media_type,
    }


def verify_oci_archive_contents(oci_archive_path: Path) -> Dict[str, Any]:
    """Independently hash and verify an OCI archive tar (index.json -> manifest -> config -> layer blobs)."""
    archive_sha256 = _sha256_file(oci_archive_path)
    with tarfile.open(oci_archive_path, mode="r:*") as tf:
        members: Dict[str, tarfile.TarInfo] = {}
        for m in tf.getmembers():
            norm = m.name.lstrip("./")
            if ".." in Path(norm).parts or m.issym() or m.islnk():
                raise ValueError(f"Unsafe member in OCI archive {oci_archive_path.name}: {m.name}")
            if m.isfile():
                members[norm] = m

        def _read_member(name: str) -> bytes:
            info = members.get(name)
            if info is None:
                raise ValueError(f"Missing required OCI archive member: {name}")
            fh = tf.extractfile(info)
            if fh is None:
                raise ValueError(f"Unable to read OCI archive member: {name}")
            return fh.read()

        index = json.loads(_read_member("index.json").decode("utf-8"))
        manifests = index.get("manifests", [])
        if not manifests:
            raise ValueError(f"OCI archive {oci_archive_path.name} index.json has no manifests")
        manifest_digest = _normalize_sha256_digest(str(manifests[0].get("digest", "")))
        if not manifest_digest.startswith("sha256:"):
            raise ValueError(f"Invalid manifest digest in OCI archive: {manifest_digest}")
        manifest_hex = manifest_digest.split(":", 1)[1]
        manifest_bytes = _read_member(f"blobs/sha256/{manifest_hex}")
        if hashlib.sha256(manifest_bytes).hexdigest() != manifest_hex:
            raise ValueError(f"OCI manifest blob hash mismatch in {oci_archive_path.name}")
        manifest_obj = json.loads(manifest_bytes.decode("utf-8"))

        config_digest = _normalize_sha256_digest(str(manifest_obj.get("config", {}).get("digest", "")))
        if not config_digest.startswith("sha256:"):
            raise ValueError(f"Invalid config digest in OCI archive: {config_digest}")
        config_hex = config_digest.split(":", 1)[1]
        config_bytes = _read_member(f"blobs/sha256/{config_hex}")
        if hashlib.sha256(config_bytes).hexdigest() != config_hex:
            raise ValueError(f"OCI config blob hash mismatch in {oci_archive_path.name}")
        config_obj = json.loads(config_bytes.decode("utf-8"))

        layers = manifest_obj.get("layers", [])
        if not layers:
            raise ValueError(f"OCI manifest in {oci_archive_path.name} has no layers")
        for layer in layers:
            ldig = _normalize_sha256_digest(str(layer.get("digest", "")))
            if not ldig.startswith("sha256:"):
                raise ValueError(f"Invalid layer digest in OCI archive: {ldig}")
            lhex = ldig.split(":", 1)[1]
            info = members.get(f"blobs/sha256/{lhex}")
            if info is None:
                raise ValueError(f"Missing OCI layer blob blobs/sha256/{lhex}")
            fh = tf.extractfile(info)
            if fh is None:
                raise ValueError(f"Unable to read OCI layer blob blobs/sha256/{lhex}")
            lh = hashlib.sha256()
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                lh.update(chunk)
            if lh.hexdigest() != lhex:
                raise ValueError(f"OCI layer blob hash mismatch for {ldig}")

        diff_ids = [str(d).strip().lower() for d in config_obj.get("rootfs", {}).get("diff_ids", []) if str(d).strip()]
        labels = config_obj.get("config", {}).get("Labels") or {}
        source_revision = str(labels.get("org.opencontainers.image.revision", "")).strip()
        return {
            "archivePath": str(oci_archive_path),
            "archiveSha256": archive_sha256,
            "ociManifestDigest": manifest_digest,
            "imageConfigDigest": config_digest,
            "layerDiffIDs": diff_ids,
            "layerCount": len(layers),
            "sourceRevision": source_revision,
        }


def verify_signed_oci_artifact_bundle(
    artifact_dir: Path,
    *,
    public_key_path: Path,
    component_tags: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Verify SHA256SUMS Cosign bundle signature, archive hashes, and OCI archive blob contents."""
    sums_path = artifact_dir / "SHA256SUMS"
    bundle_path = artifact_dir / "SHA256SUMS.cosign.bundle.json"
    sig_info = verify_cosign_bundle_signature(sums_path, bundle_path, public_key_path)

    expected_sums: Dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            expected_sums[parts[1].lstrip("*")] = parts[0].lower()

    comp_map = component_tags or {
        "control-plane": "kordex-control-plane.oci",
        "agent": "kordex-agent.oci",
        "dashboard": "kordex-dashboard.oci",
        "operator": "kordex-operator.oci",
    }
    verified_archives: Dict[str, Dict[str, Any]] = {}
    for comp, filename in comp_map.items():
        archive_path = artifact_dir / filename
        if not archive_path.exists():
            continue
        if filename not in expected_sums:
            raise ValueError(f"OCI archive {filename} is not listed in signed SHA256SUMS")
        verified = verify_oci_archive_contents(archive_path)
        if verified["archiveSha256"].lower() != expected_sums[filename]:
            raise ValueError(f"SHA256SUMS mismatch for {filename}")
        verified["component"] = comp
        verified_archives[comp] = verified

    if not verified_archives:
        raise ValueError(f"No signed OCI archives were found in {artifact_dir}")
    return {
        "signatureVerified": True,
        "signature": sig_info,
        "verifiedArchives": verified_archives,
    }


def collect_live_runtime_identities(
    kube_context: str,
    image_ids: Sequence[Dict[str, str]],
    *,
    runner_fn: Any = _run,
) -> Dict[str, Dict[str, Any]]:
    """Collect actual crictl inspecti OCI config/layer identities from a live Kind node runtime."""
    if not kube_context.startswith("kind-"):
        return {}
    cluster = kube_context[len("kind-"):]
    if not re.fullmatch(r"[a-z0-9-]+", cluster):
        raise ValueError(f"Refusing unsafe Kind cluster name: {cluster}")
    node_container = f"{cluster}-control-plane"
    runtime_bin = "podman" if shutil.which("podman") else "docker"
    collected: Dict[str, Dict[str, Any]] = {}
    seen: set[str] = set()
    for item in image_ids:
        img = item.get("image", "")
        iid = item.get("imageID", "")
        if "kordex" not in img.lower() or not iid or iid in seen:
            continue
        seen.add(iid)
        # Kind containerd records pod imageID as docker.io/library/import-YYYY-MM-DD@sha256:...,
        # which crictl inspecti resolves via the image ref while exposing iid in status.repoDigests.
        try:
            raw = runner_fn([runtime_bin, "exec", node_container, "crictl", "inspecti", "--output", "json", iid])
            parsed = parse_crictl_inspecti_output(raw)
        except RuntimeError:
            raw = runner_fn([runtime_bin, "exec", node_container, "crictl", "inspecti", "--output", "json", img])
            parsed = parse_crictl_inspecti_output(raw)
            repo_digests = parsed.get("repoDigests", [])
            norm_iid = iid.removeprefix("docker-pullable://")
            if norm_iid not in repo_digests and iid not in repo_digests:
                raise RuntimeError(f"Runtime image {img} repoDigests do not contain running Pod imageID {iid}")
        collected[iid] = parsed
    return collected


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


def _load_runtime_image_identities(path: Optional[Path]) -> Optional[Dict[str, Dict[str, Any]]]:
    if path is None:
        return None
    raw = read_owner_private_file(path, maximum_bytes=2 * 1024 * 1024)
    loaded = json.loads(raw.decode("utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("Runtime image identities file must be a JSON object keyed by Pod imageID")
    return loaded


def bind_running_images_to_manifest(
    image_ids: List[Dict[str, str]],
    manifest_path: Optional[Path],
    *,
    runtime_image_identities: Optional[Dict[str, Dict[str, Any]]] = None,
    artifact_dir: Optional[Path] = None,
    public_key_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Compare live Kubernetes image IDs with a protected local OCI artifact manifest.

    Supports:
    1. Independent cryptographic signature + SHA256SUMS + OCI archive blob verification
       when artifact_dir and public_key_path are supplied (never trusts self-asserted JSON booleans).
    2. Direct OCI manifest/config digest match on pod.status.containerStatuses[].imageID.
    3. Verified runtime identity relationship (e.g., Kind containerd import digest mapped
       via live crictl inspecti to exact OCI imageConfigDigest, ordered layerDiffIDs, and
       org.opencontainers.image.revision). Mismatches are never suppressed.
    """
    if manifest_path is None:
        return {"matched": False, "signatureVerified": False, "ociArchiveContentsVerified": False, "reason": "No artifact manifest was supplied", "matches": []}
    raw = read_owner_private_file(manifest_path, maximum_bytes=2 * 1024 * 1024)
    manifest = json.loads(raw.decode("utf-8"))

    verified_bundle: Optional[Dict[str, Any]] = None
    signature_verified = False
    oci_contents_verified = False
    archive_mismatches: List[Dict[str, str]] = []
    if artifact_dir is not None or public_key_path is not None:
        if artifact_dir is None or public_key_path is None:
            raise ValueError("Both --artifact-dir and --artifact-pubkey are required for independent archive/signature verification")
        verified_bundle = verify_signed_oci_artifact_bundle(artifact_dir, public_key_path=public_key_path)
        signature_verified = bool(verified_bundle.get("signatureVerified", False))
        oci_contents_verified = True

    by_tag = {entry.get("tag", ""): entry for entry in manifest.get("artifacts", []) if entry.get("tag")}
    digest_pattern = re.compile(r"sha256:[0-9a-f]{64}")
    matches: List[Dict[str, Any]] = []
    unmatched_kordex: List[str] = []
    digest_mismatches: List[Dict[str, str]] = []
    rt_map = runtime_image_identities or {}
    for running in image_ids:
        image = running.get("image", "")
        image_id = running.get("imageID", "")
        entry = by_tag.get(image)
        if entry is None:
            if "kordex" in image.lower():
                unmatched_kordex.append(image)
            continue
        comp = str(entry.get("component", "")).strip()
        expected_manifest = _normalize_sha256_digest(str(entry.get("ociManifestDigest", "")))
        expected_config = _normalize_sha256_digest(str(entry.get("imageConfigDigest", "")))
        exp_diffs = [str(d).strip().lower() for d in entry.get("layerDiffIDs", []) if str(d).strip()]
        exp_rev = str(entry.get("sourceRevision", "")).strip()

        # If signed OCI archive bundle was independently verified, override/cross-check against actual hashed OCI blobs!
        if verified_bundle is not None:
            arch = verified_bundle["verifiedArchives"].get(comp)
            if arch is None:
                archive_mismatches.append({"component": comp, "image": image, "reason": f"signed OCI archive for component '{comp}' not found"})
                continue
            # Config digest, layer diffIDs, and sourceRevision MUST match the independently hashed OCI archive!
            if expected_config and arch["imageConfigDigest"] != expected_config:
                archive_mismatches.append({"component": comp, "image": image, "reason": "manifest imageConfigDigest does not match independently hashed OCI archive config"})
                continue
            if exp_diffs and arch["layerDiffIDs"] != exp_diffs:
                archive_mismatches.append({"component": comp, "image": image, "reason": "manifest layerDiffIDs do not match independently hashed OCI archive config"})
                continue
            if exp_rev and arch["sourceRevision"] != exp_rev:
                archive_mismatches.append({"component": comp, "image": image, "reason": "manifest sourceRevision does not match independently hashed OCI archive config"})
                continue
            # Use the independently hashed archive values as ground truth
            expected_config = arch["imageConfigDigest"]
            exp_diffs = arch["layerDiffIDs"]
            exp_rev = arch["sourceRevision"]
            expected_direct = {d for d in (expected_manifest, arch["ociManifestDigest"], expected_config) if d}
        else:
            expected_direct = {d for d in (expected_manifest, expected_config) if d}

        actual = set(digest_pattern.findall(image_id.lower()))
        if image_id and actual.intersection(expected_direct):
            matches.append({
                "image": image,
                "imageID": image_id,
                "bindingMode": "direct-oci-digest",
                "component": comp,
                "sourceCommit": manifest.get("sourceCommit", ""),
                "ociArchiveVerified": verified_bundle is not None,
            })
            continue
        # Check verified runtime identity relationship (e.g., containerd crictl inspecti for imported archive)
        rt_record = rt_map.get(image_id) if image_id else None
        if isinstance(rt_record, dict) and expected_config:
            rt_cfg = _normalize_sha256_digest(str(rt_record.get("imageConfigDigest", "")))
            rt_diffs = [str(d).strip().lower() for d in rt_record.get("layerDiffIDs", []) if str(d).strip()]
            rt_rev = str(rt_record.get("sourceRevision", "")).strip()
            cfg_ok = bool(rt_cfg) and rt_cfg == expected_config
            diffs_ok = (not exp_diffs) or (rt_diffs == exp_diffs)
            rev_ok = (not exp_rev) or (rt_rev == exp_rev)
            if cfg_ok and diffs_ok and rev_ok:
                matches.append({
                    "image": image,
                    "imageID": image_id,
                    "bindingMode": "verified-runtime-config-digest",
                    "verifiedConfigDigest": rt_cfg,
                    "layerCount": len(rt_diffs),
                    "sourceRevision": rt_rev,
                    "component": comp,
                    "sourceCommit": manifest.get("sourceCommit", ""),
                    "ociArchiveVerified": verified_bundle is not None,
                })
                continue
            reasons = []
            if not cfg_ok:
                reasons.append("imageConfigDigest mismatch")
            if not diffs_ok:
                reasons.append("layerDiffIDs mismatch")
            if not rev_ok:
                reasons.append("sourceRevision mismatch")
            digest_mismatches.append({"image": image, "imageID": image_id, "reason": "; ".join(reasons)})
            continue
        digest_mismatches.append({"image": image, "imageID": image_id, "reason": "imageID digest does not match manifest and no verified runtime identity record matched"})
    return {
        "matched": bool(matches) and not unmatched_kordex and not digest_mismatches and not archive_mismatches,
        "manifestSha256": hashlib.sha256(raw).hexdigest(),
        "sourceCommit": manifest.get("sourceCommit", ""),
        "manifestDeclaredSigned": bool(manifest.get("qualification", {}).get("signed", False)),
        "signatureVerified": signature_verified,
        "ociArchiveContentsVerified": oci_contents_verified and not archive_mismatches,
        "matches": matches,
        "unmatchedKordexImages": sorted(set(unmatched_kordex)),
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
    dash_sess = read_sec("dashboard-session-secret")
    maint_seed = read_sec("hub-maintenance-signing-seed")
    audit_seed = read_sec("hub-audit-signing-seed")

    pki = _ensure_pki(state_dir, hub_ip, ns)
    ca_pem = read_owner_private_file(pki["ca_crt"], maximum_bytes=65536).decode("utf-8")
    oidc_issuer = "https://keycloak.localhost:28443/realms/kordex"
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
    ):
        apply_hub({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": ns}, "type": "Opaque", "stringData": data})

    # 2. Bundled PostgreSQL 17 with PersistentVolumeClaim + TLS + automatic migrator/runtime role/grant init
    init_sql = (
        f"DO $$ BEGIN\n"
        f"  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kordex_migrator') THEN CREATE ROLE kordex_migrator LOGIN PASSWORD '{pg_mig}'; END IF;\n"
        f"  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kordex_runtime') THEN CREATE ROLE kordex_runtime LOGIN PASSWORD '{pg_run}'; END IF;\n"
        f"END $$;\n"
        f"ALTER DATABASE kordex OWNER TO kordex_migrator;\n"
        f"GRANT CONNECT ON DATABASE kordex TO kordex_runtime;\n"
        f"GRANT USAGE ON SCHEMA public TO kordex_runtime;\n"
        f"ALTER DEFAULT PRIVILEGES FOR ROLE kordex_migrator IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO kordex_runtime;\n"
        f"ALTER DEFAULT PRIVILEGES FOR ROLE kordex_migrator IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO kordex_runtime;\n"
    )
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
                        "name": "copy-tls", "image": "docker.io/library/postgres:17-alpine", "imagePullPolicy": "IfNotPresent",
                        "command": ["sh", "-c", "cp /tls-src/tls.crt /tls/server.crt && cp /tls-src/tls.key /tls/server.key && chmod 0600 /tls/server.key && chown 70:70 /tls/server.key /tls/server.crt"],
                        "volumeMounts": [{"name": "tls-src", "mountPath": "/tls-src"}, {"name": "tls", "mountPath": "/tls"}],
                    }],
                    "containers": [{
                        "name": "postgres", "image": "docker.io/library/postgres:17-alpine", "imagePullPolicy": "IfNotPresent",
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
    realm_json = {
        "realm": "kordex", "enabled": True, "sslRequired": "external",
        "clients": [{
            "clientId": "kordex-dashboard", "enabled": True, "publicClient": True,
            "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
            "redirectUris": [f"{dashboard_url}/*", f"{dashboard_url}/api/auth/callback", OIDC_CALLBACK_URI],
            "webOrigins": [dashboard_url],
            "attributes": {"pkce.code.challenge.method": "S256"},
        }],
        "users": [{
            "username": "kordex-admin", "enabled": True, "emailVerified": True,
            "email": "admin@kordex.local", "firstName": "Kordex", "lastName": "Admin",
            "credentials": [{"type": "password", "value": kordex_admin_pw, "temporary": False}],
        }],
    }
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
                        "name": "keycloak", "image": "localhost/kordex-keycloak:local", "imagePullPolicy": "IfNotPresent",
                        "args": ["start-dev", "--import-realm", "--https-certificate-file=/tls/tls.crt", "--https-certificate-key-file=/tls/tls.key", "--https-port=8443", "--http-enabled=false", "--hostname=https://keycloak.localhost:28443"],
                        "envFrom": [{"secretRef": {"name": "kordex-keycloak-admin"}}],
                        "ports": [{"containerPort": 8443}],
                        "readinessProbe": {"tcpSocket": {"port": 8443}, "initialDelaySeconds": 10, "periodSeconds": 5, "failureThreshold": 36},
                        "volumeMounts": [
                            {"name": "tls", "mountPath": "/tls", "readOnly": True},
                            {"name": "realm", "mountPath": "/opt/keycloak/data/import", "readOnly": True},
                        ],
                    }],
                    "volumes": [
                        {"name": "tls", "secret": {"secretName": "kordex-keycloak-tls"}},
                        {"name": "realm", "secret": {"secretName": "kordex-keycloak-realm"}},
                    ],
                },
            },
        },
    })
    apply_hub({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "keycloak", "namespace": ns},
        "spec": {"type": "NodePort", "selector": {"app": "kordex-keycloak"}, "ports": [{"port": 28443, "targetPort": 8443, "nodePort": 30443}]},
    })

    # Wait for PostgreSQL & Keycloak (verified via short-lived port-forward on 28443)
    run_hub(kc + ["-n", ns, "rollout", "status", "deploy/kordex-postgres", "--timeout=90s"])
    run_hub(kc + ["-n", ns, "rollout", "status", "deploy/kordex-keycloak", "--timeout=180s"])
    pf_kc = subprocess.Popen(kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/keycloak", "28443:28443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 120
        while True:
            try:
                st, _ = _http_json("GET", f"{oidc_issuer}/.well-known/openid-configuration", pki["ca_crt"], timeout=5)
                if st == 200:
                    break
            except Exception:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError("Timed out waiting for bundled Keycloak OIDC discovery")
            time.sleep(2)
    finally:
        pf_kc.terminate()
        pf_kc.wait(timeout=5)

    # 4. Install KORDEX Control Plane & Dashboard via existing Helm charts (idempotent)
    verify_target_cluster_identity(kc, expected_uid=target_cluster_uid)
    _run(hb + [
        "upgrade", "--install", rel, str(HUB_CHART),
        "--namespace", ns, "--wait", "--timeout", "5m",
        "--set", f"image.repository={args.cp_image_repo}",
        "--set", f"image.tag={args.cp_image_tag}",
        "--set", "image.pullPolicy=IfNotPresent",
        "--set", "apiReplicas=1",
        "--set", "schedulerReplicas=1",
        "--set", "credentialsSecretName=kordex-hub-credentials",
        "--set", "caSecretName=kordex-ca",
        "--set", "auditExport.enabled=true",
        "--set", f"oidc.issuer={oidc_issuer}",
        "--set", "oidc.audience=kordex-dashboard",
    ], timeout=360)

    api_svc = f"http://{rel}-api.{ns}.svc.cluster.local:8080"
    verify_target_cluster_identity(kc, expected_uid=target_cluster_uid)
    _run(hb + [
        "upgrade", "--install", f"{rel}-dashboard", str(DASH_CHART),
        "--namespace", ns, "--wait", "--timeout", "5m",
        "--set", f"image.repository={args.dash_image_repo}",
        "--set", f"image.tag={args.dash_image_tag}",
        "--set", "image.pullPolicy=IfNotPresent",
        "--set", "replicaCount=1",
        "--set", f"fullnameOverride={rel}-dashboard",
        "--set", f"apiURL={api_svc}",
        "--set", f"dashboardURL={dashboard_url}",
        "--set", f"oidc.issuer={oidc_issuer}",
        "--set", "oidc.clientID=kordex-dashboard",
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
                        "name": "nginx", "image": "docker.io/nginxinc/nginx-unprivileged:1.29-alpine", "imagePullPolicy": "IfNotPresent",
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
    pf_kc_bootstrap = subprocess.Popen(kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/keycloak", "28443:28443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pf_edge_bootstrap = subprocess.Popen(kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", 28443)
        _wait_tcp("127.0.0.1", 31444)
        id_token, admin_sub = _get_admin_id_token_via_pkce(oidc_issuer, pki["ca_crt"])
        _, existing_orgs = _http_json("GET", f"{api_url}/v1/organizations?limit=10", pki["ca_crt"], token=id_token)
    finally:
        pf_kc_bootstrap.terminate()
        pf_kc_bootstrap.wait(timeout=5)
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
                            "name": "bootstrap", "image": f"{args.cp_image_repo}:{args.cp_image_tag}", "imagePullPolicy": "IfNotPresent",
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

    pod_images = collect_pod_image_ids(kc, ns)
    artifact_manifest = getattr(args, "artifact_manifest", None)
    artifact_dir = getattr(args, "artifact_dir", None)
    artifact_pubkey = getattr(args, "artifact_pubkey", None)
    runtime_ids = _load_runtime_image_identities(getattr(args, "runtime_identities_file", None))
    if runtime_ids is None and artifact_manifest is not None and args.kube_context.startswith("kind-"):
        runtime_ids = collect_live_runtime_identities(args.kube_context, pod_images)
    artifact_binding = bind_running_images_to_manifest(
        pod_images, artifact_manifest,
        runtime_image_identities=runtime_ids,
        artifact_dir=artifact_dir,
        public_key_path=artifact_pubkey,
    )
    meta = {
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

    def apply_spoke(obj: Dict[str, Any]) -> None:
        verify_target_cluster_identity(spoke_kc, expected_uid=spoke_uid)
        _kapply(spoke_kc, obj)

    pf_kc = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/keycloak", "28443:28443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pf_edge = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", 28443)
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
                cluster_id = c["id"]
                break
        if not cluster_id:
            verify_target_cluster_identity(hub_kc, expected_uid=hub_uid)
            _, created = _http_json(
                "POST", f"{api_url}/v1/organizations/{org_id}/clusters", ca_crt, token=id_token,
                body={"name": cname, "siteId": meta["siteId"], "fleetId": meta["fleetId"], "provider": "self-managed"},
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
            "upgrade", "--install", "kordex-agent", str(AGENT_CHART),
            "--namespace", "kordex-system", "--wait", "--timeout", "5m",
            "--set", f"image.repository={args.agent_image_repo}",
            "--set", f"image.tag={args.agent_image_tag}",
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
        pf_kc.terminate()
        pf_edge.terminate()
        pf_kc.wait(timeout=5)
        pf_edge.wait(timeout=5)

    if not connected:
        raise RuntimeError(f"Cluster {cname} ({cluster_id}) did not report fresh inventory within 90s")
    agent_images = collect_pod_image_ids(spoke_kc, "kordex-system")
    artifact_manifest = getattr(args, "artifact_manifest", None) or (Path(meta["artifactManifest"]) if meta.get("artifactManifest") else None)
    artifact_dir = getattr(args, "artifact_dir", None) or (Path(meta["artifactDir"]) if meta.get("artifactDir") else None)
    artifact_pubkey = getattr(args, "artifact_pubkey", None) or (Path(meta["artifactPubkey"]) if meta.get("artifactPubkey") else None)
    runtime_ids = _load_runtime_image_identities(getattr(args, "runtime_identities_file", None))
    if runtime_ids is None and artifact_manifest is not None and args.spoke_context.startswith("kind-"):
        runtime_ids = collect_live_runtime_identities(args.spoke_context, agent_images)
    artifact_binding = bind_running_images_to_manifest(
        agent_images, artifact_manifest,
        runtime_image_identities=runtime_ids,
        artifact_dir=artifact_dir,
        public_key_path=artifact_pubkey,
    )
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
    pf_kc = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/keycloak", "28443:28443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pf_edge = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", 28443)
        _wait_tcp("127.0.0.1", 31444)
        id_token, _ = _get_admin_id_token_via_pkce(meta["oidcIssuer"], ca_crt)
        _, hz = _http_json("GET", f"{meta['apiUrl']}/healthz", ca_crt)
        _, rz = _http_json("GET", f"{meta['apiUrl']}/readyz", ca_crt)
        _, cl = _http_json("GET", f"{meta['apiUrl']}/v1/organizations/{meta['orgId']}/dashboard/clusters?limit=200", ca_crt, token=id_token)
        clusters = [{"name": c["name"], "id": c["id"], "connected": c.get("connected", False), "kubernetesVersion": c.get("kubernetesVersion", "")} for c in cl.get("items", [])]
    finally:
        pf_kc.terminate()
        pf_edge.terminate()
        pf_kc.wait(timeout=5)
        pf_edge.wait(timeout=5)
    pod_images = collect_pod_image_ids(hub_kc, ns)
    artifact_manifest = getattr(args, "artifact_manifest", None) or (Path(meta["artifactManifest"]) if meta.get("artifactManifest") else None)
    artifact_dir = getattr(args, "artifact_dir", None) or (Path(meta["artifactDir"]) if meta.get("artifactDir") else None)
    artifact_pubkey = getattr(args, "artifact_pubkey", None) or (Path(meta["artifactPubkey"]) if meta.get("artifactPubkey") else None)
    runtime_ids = _load_runtime_image_identities(getattr(args, "runtime_identities_file", None))
    hub_ctx = str(meta.get("hubContext", ""))
    if runtime_ids is None and artifact_manifest is not None and hub_ctx.startswith("kind-"):
        runtime_ids = collect_live_runtime_identities(hub_ctx, pod_images)
    artifact_binding = bind_running_images_to_manifest(
        pod_images, artifact_manifest,
        runtime_image_identities=runtime_ids,
        artifact_dir=artifact_dir,
        public_key_path=artifact_pubkey,
    )
    return {"dashboardUrl": meta["dashboardUrl"], "apiUrl": meta["apiUrl"], "healthz": hz, "readyz": rz, "clusters": clusters, "runningPodImageIDs": pod_images, "runtimeArtifactBinding": artifact_binding}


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

    p_up = sub.add_parser("up", help="Install KORDEX Quickstart Hub on a target Kubernetes context")
    p_up.add_argument("--kubeconfig", type=Path, default=None)
    p_up.add_argument("--kube-context", required=True)
    p_up.add_argument("--expected-kube-system-uid", default="", help="Expected target cluster UID; interactive installs prompt if omitted")
    p_up.add_argument("--namespace", default="kordex-management")
    p_up.add_argument("--release-name", default="kordex")
    p_up.add_argument("--profile", choices=ALLOWED_PROFILES, default="quickstart")
    p_up.add_argument("--image-registry", default="")
    p_up.add_argument("--cp-image-repo", default="localhost/kordex-control-plane")
    p_up.add_argument("--cp-image-tag", default="dev-058cbe72")
    p_up.add_argument("--dash-image-repo", default="localhost/kordex-dashboard")
    p_up.add_argument("--dash-image-tag", default="develop-0333a96282fd")
    p_up.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_up.add_argument("--artifact-manifest", type=Path, default=None, help="Protected OCI artifact manifest for digest-binding live Pod image IDs")
    p_up.add_argument("--artifact-dir", type=Path, default=None, help="Directory containing signed SHA256SUMS, SHA256SUMS.cosign.bundle.json, and .oci archives")
    p_up.add_argument("--artifact-pubkey", type=Path, default=None, help="Public key PEM for independent Cosign bundle signature verification")
    p_up.add_argument("--runtime-identities-file", type=Path, default=None, help="Optional protected JSON mapping imported Pod imageIDs to crictl inspecti OCI config/layer identities")
    p_up.add_argument("--dry-run", action="store_true")

    p_conn = sub.add_parser("connect", help="Enroll a managed cluster (Observer read-only by default)")
    p_conn.add_argument("--spoke-kubeconfig", type=Path, default=None)
    p_conn.add_argument("--spoke-context", required=True)
    p_conn.add_argument("--expected-spoke-kube-system-uid", default="", help="Expected managed-cluster UID; interactive use prompts if omitted")
    p_conn.add_argument("--hub-url", default="")
    p_conn.add_argument("--ca-cert", type=Path, default=None)
    p_conn.add_argument("--cluster-name", required=True)
    p_conn.add_argument("--profile", choices=("observer", "maintenance"), default="observer")
    p_conn.add_argument("--agent-image-repo", default="localhost/kordex-agent")
    p_conn.add_argument("--agent-image-tag", default="dev-058cbe72")
    p_conn.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_conn.add_argument("--artifact-manifest", type=Path, default=None, help="Protected OCI artifact manifest for digest-binding live Agent image IDs")
    p_conn.add_argument("--artifact-dir", type=Path, default=None, help="Directory containing signed SHA256SUMS, SHA256SUMS.cosign.bundle.json, and .oci archives")
    p_conn.add_argument("--artifact-pubkey", type=Path, default=None, help="Public key PEM for independent Cosign bundle signature verification")
    p_conn.add_argument("--runtime-identities-file", type=Path, default=None, help="Optional protected JSON mapping imported Agent imageIDs to crictl inspecti OCI config/layer identities")
    p_conn.add_argument("--dry-run", action="store_true")

    p_st = sub.add_parser("status", help="Check Quickstart Hub and enrolled clusters status")
    p_st.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_st.add_argument("--artifact-manifest", type=Path, default=None, help="Protected OCI artifact manifest to verify live Pod image IDs")
    p_st.add_argument("--artifact-dir", type=Path, default=None, help="Directory containing signed SHA256SUMS, SHA256SUMS.cosign.bundle.json, and .oci archives")
    p_st.add_argument("--artifact-pubkey", type=Path, default=None, help="Public key PEM for independent Cosign bundle signature verification")
    p_st.add_argument("--runtime-identities-file", type=Path, default=None, help="Optional protected JSON mapping imported Pod imageIDs to crictl inspecti OCI config/layer identities")

    p_down = sub.add_parser("down", help="Safely uninstall KORDEX Quickstart (preserves CRDs)")
    p_down.add_argument("--kubeconfig", type=Path, default=None)
    p_down.add_argument("--kube-context", required=True)
    p_down.add_argument("--namespace", default="kordex-management")
    p_down.add_argument("--release-name", default="kordex")
    p_down.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_down.add_argument("--expected-kube-system-uid", default="", help="Must match the recorded Hub UID when supplied")
    p_down.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    t0 = time.monotonic()
    if args.cmd == "up":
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
    if args.cmd == "down":
        if args.dry_run:
            print(json.dumps({"mode": "dry-run", "plan": build_uninstall_plan(kube_context=args.kube_context, namespace=args.namespace, release_name=args.release_name)}, indent=2))
            return 0
        print(json.dumps(execute_down(args), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
