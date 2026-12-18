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
import json
import os
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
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
    for candidate in (state_dir, state_dir / "secrets", state_dir / "pki"):
        if candidate.is_symlink():
            raise PermissionError(f"Refusing symlinked credential/state path: {candidate}")
        if candidate.exists():
            st = candidate.lstat()
            if st.st_uid != os.getuid():
                raise PermissionError(f"State path {candidate} is not owned by current user")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise PermissionError(f"State path {candidate} must be 0700 (found {oct(stat.S_IMODE(st.st_mode))})")


def _write_atomic_secret_file(path: Path, content: str) -> None:
    """Create a 0600 secret file atomically with O_NOFOLLOW (never world-readable even briefly)."""
    if path.is_symlink():
        raise PermissionError(f"Refusing symlinked secret file: {path}")
    if path.exists():
        st = path.lstat()
        if st.st_uid != os.getuid() or not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Existing secret path {path} is not a regular user-owned file")
        os.chmod(path, 0o600)
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def read_protected_token_file(path: Path) -> str:
    """Read an OIDC bearer token from a regular, non-symlink, owner-only 0600 file."""
    if path.is_symlink():
        raise PermissionError(f"Refusing symlinked token file: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"Token file not found: {path}")
    st = path.lstat()
    if st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o077):
        raise PermissionError(f"Token file {path} must be owner-only 0600 (found {oct(stat.S_IMODE(st.st_mode))})")
    tok = path.read_text(encoding="utf-8").strip()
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
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    sec_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(sec_dir, 0o700)
    validate_private_state_dir(state_dir)
    password_names = (
        "postgres-superuser-password",
        "postgres-migrator-password",
        "postgres-runtime-password",
        "keycloak-admin-password",
        "kordex-admin-password",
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
    pki_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(pki_dir, 0o700)
    ca_key = pki_dir / "ca.key"
    ca_crt = pki_dir / "ca.crt"
    if not ca_crt.exists():
        _run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "30",
            "-subj", "/CN=Kordex Quickstart Private CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ])
        os.chmod(ca_key, 0o600)

    def _issue(name: str, cn: str, sans: str) -> Tuple[Path, Path]:
        key = pki_dir / f"{name}.key"
        crt = pki_dir / f"{name}.crt"
        if crt.exists() and key.exists():
            return crt, key
        csr = pki_dir / f"{name}.csr"
        ext = pki_dir / f"{name}.ext"
        ext.write_text(f"subjectAltName={sans}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
        _run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={cn}"])
        _run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(crt), "-days", "30", "-extfile", str(ext)])
        os.chmod(key, 0o600)
        csr.unlink(missing_ok=True)
        ext.unlink(missing_ok=True)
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


def collect_pod_image_ids(kc: List[str], namespace: str, runner_fn: Any = _run) -> List[Dict[str, str]]:
    """Collect actual running Pod names, images, and containerStatuses[].imageID."""
    raw = runner_fn(kc + ["-n", namespace, "get", "pods", "-o", "json"])
    pods = json.loads(raw).get("items", [])
    out: List[Dict[str, str]] = []
    for pod in pods:
        pname = pod.get("metadata", {}).get("name", "")
        for cs in pod.get("status", {}).get("containerStatuses", []):
            out.append({
                "pod": pname,
                "container": cs.get("name", ""),
                "image": cs.get("image", ""),
                "imageID": cs.get("imageID", ""),
            })
    return out


def _get_admin_id_token_via_pkce(oidc_issuer: str, ca_crt: Path, username: str, password: str, redirect_uri: str) -> Tuple[str, str]:
    """Perform standard OAuth2 Authorization Code + PKCE S256 login against Keycloak (no password grant)."""
    import hashlib
    import http.cookiejar
    import re as _re

    ctx = ssl.create_default_context(cafile=str(ca_crt))
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), urllib.request.HTTPSHandler(context=ctx))

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)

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
    with opener.open(auth_url, timeout=20) as resp:
        html = resp.read().decode("utf-8", errors="replace")
    m = _re.search(r'action="([^"]+)"', html)
    if not m:
        raise RuntimeError("Could not locate Keycloak OIDC login form action URL")
    action_url = m.group(1).replace("&amp;", "&")

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    no_redir_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    form_data = urllib.parse.urlencode({"username": username, "password": password, "credentialId": ""}).encode("utf-8")
    req = urllib.request.Request(action_url, data=form_data, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    location = ""
    try:
        no_redir_opener.open(req, timeout=20)
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            location = exc.headers.get("Location", "")
        else:
            raise RuntimeError(f"Keycloak PKCE login failed with HTTP {exc.code}") from None
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
    if qs.get("state", [""])[0] != state or not qs.get("code"):
        raise RuntimeError("Keycloak PKCE authorization callback missing valid state or code")
    code = qs["code"][0]

    token_url = f"{oidc_issuer.rstrip('/')}/protocol/openid-connect/token"
    _, tok = _http_json(
        "POST", token_url, ca_crt,
        form={
            "grant_type": "authorization_code",
            "client_id": "kordex-dashboard",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    id_token = tok["id_token"]
    payload_b64 = id_token.split(".")[1]
    payload_b64 += "=" * (-len(payload_b64) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
    return id_token, claims["sub"]


def execute_up(args: argparse.Namespace) -> Dict[str, Any]:
    t0 = time.monotonic()
    kc = _kc_base(args.kubeconfig, args.kube_context)
    hb = _helm_base(args.kubeconfig, args.kube_context)
    ns = args.namespace
    rel = args.release_name
    state_dir: Path = args.state_dir

    # Verify target Kubernetes cluster identity (kube-system UID) before any mutation
    meta_path = state_dir / "quickstart-state.json"
    expected_uid = ""
    if meta_path.is_file():
        prior = json.loads(meta_path.read_text(encoding="utf-8"))
        expected_uid = prior.get("hubClusterUid", "")
    target_cluster_uid = verify_target_cluster_identity(kc, expected_uid=expected_uid)

    # Discover Hub Node IP for verified private HTTPS NodePort access
    hub_ip = _run(kc + ["get", "nodes", "-o", "jsonpath={.items[0].status.addresses[?(@.type==\"InternalIP\")].address}"]).strip()
    if not hub_ip:
        raise RuntimeError("Could not determine Kubernetes node InternalIP")

    sec_paths = generate_unique_install_secrets(state_dir)
    read_sec = lambda k: sec_paths[k].read_text(encoding="utf-8").strip()
    pg_super = read_sec("postgres-superuser-password")
    pg_mig = read_sec("postgres-migrator-password")
    pg_run = read_sec("postgres-runtime-password")
    kc_admin_pw = read_sec("keycloak-admin-password")
    kordex_admin_pw = read_sec("kordex-admin-password")
    dash_sess = read_sec("dashboard-session-secret")
    maint_seed = read_sec("hub-maintenance-signing-seed")
    audit_seed = read_sec("hub-audit-signing-seed")

    pki = _ensure_pki(state_dir, hub_ip, ns)
    ca_pem = pki["ca_crt"].read_text(encoding="utf-8")
    oidc_issuer = "https://keycloak.localhost:28443/realms/kordex"
    dashboard_url = "https://127.0.0.1:31443"
    api_url = "https://127.0.0.1:31444"
    spoke_api_url = f"https://{hub_ip}:31444"

    # Ensure CoreDNS inside the Quickstart cluster resolves keycloak.localhost -> keycloak.<ns>.svc.cluster.local
    corefile = _run(kc + ["-n", "kube-system", "get", "cm", "coredns", "-o", "jsonpath={.data.Corefile}"])
    rewrite_rule = f"rewrite name keycloak.localhost keycloak.{ns}.svc.cluster.local"
    if rewrite_rule not in corefile:
        patched = corefile.replace("ready\n", f"ready\n        {rewrite_rule}\n", 1)
        _run(kc + ["-n", "kube-system", "patch", "cm", "coredns", "--type=merge", "-p", json.dumps({"data": {"Corefile": patched}})])
        _run(kc + ["-n", "kube-system", "rollout", "restart", "deploy/coredns"])
        _run(kc + ["-n", "kube-system", "rollout", "status", "deploy/coredns", "--timeout=60s"])

    # 1. Namespace + Secrets (idempotent apply)
    _kapply(kc, {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
    for name, data in (
        ("kordex-ca", {"ca.crt": ca_pem}),
        ("kordex-postgres-tls", {"tls.crt": pki["pg_crt"].read_text(), "tls.key": pki["pg_key"].read_text()}),
        ("kordex-keycloak-tls", {"tls.crt": pki["kc_crt"].read_text(), "tls.key": pki["kc_key"].read_text()}),
        ("kordex-edge-tls", {"tls.crt": pki["edge_crt"].read_text(), "tls.key": pki["edge_key"].read_text()}),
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
        _kapply(kc, {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": ns}, "type": "Opaque", "stringData": data})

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
    _kapply(kc, {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kordex-postgres-init", "namespace": ns}, "stringData": {"01-roles.sql": init_sql}})
    _kapply(kc, {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "kordex-postgres-data", "namespace": ns},
        "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "2Gi"}}},
    })
    _kapply(kc, {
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
    _kapply(kc, {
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
            "redirectUris": [f"{dashboard_url}/*", f"{dashboard_url}/api/auth/callback"],
            "webOrigins": [dashboard_url],
            "attributes": {"pkce.code.challenge.method": "S256"},
        }],
        "users": [{
            "username": "kordex-admin", "enabled": True, "emailVerified": True,
            "email": "admin@kordex.local", "firstName": "Kordex", "lastName": "Admin",
            "credentials": [{"type": "password", "value": kordex_admin_pw, "temporary": False}],
        }],
    }
    _kapply(kc, {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kordex-keycloak-realm", "namespace": ns}, "stringData": {"kordex-realm.json": json.dumps(realm_json)}})
    _kapply(kc, {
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
    _kapply(kc, {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "keycloak", "namespace": ns},
        "spec": {"type": "NodePort", "selector": {"app": "kordex-keycloak"}, "ports": [{"port": 28443, "targetPort": 8443, "nodePort": 30443}]},
    })

    # Wait for PostgreSQL & Keycloak (verified via short-lived port-forward on 28443)
    _run(kc + ["-n", ns, "rollout", "status", "deploy/kordex-postgres", "--timeout=90s"])
    _run(kc + ["-n", ns, "rollout", "status", "deploy/kordex-keycloak", "--timeout=180s"])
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
        id_token, admin_sub = _get_admin_id_token_via_pkce(oidc_issuer, pki["ca_crt"], "kordex-admin", kordex_admin_pw, f"{dashboard_url}/api/auth/callback")
    finally:
        pf_kc.terminate()
        pf_kc.wait(timeout=5)

    # 4. Install KORDEX Control Plane & Dashboard via existing Helm charts (idempotent)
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
    _run(hb + [
        "upgrade", "--install", f"{rel}-dashboard", str(DASH_CHART),
        "--namespace", ns, "--wait", "--timeout", "5m",
        "--set", f"image.repository={args.dash_image_repo}",
        "--set", f"image.tag={args.dash_image_tag}",
        "--set", "image.pullPolicy=IfNotPresent",
        "--set", "replicaCount=1",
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
    _kapply(kc, {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "kordex-edge-conf", "namespace": ns}, "data": {"default.conf": nginx_conf}})
    _kapply(kc, {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "kordex-edge", "namespace": ns, "labels": {"app": "kordex-edge"}},
        "spec": {
            "replicas": 1, "selector": {"matchLabels": {"app": "kordex-edge"}},
            "template": {
                "metadata": {"labels": {"app": "kordex-edge"}},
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
    _kapply(kc, {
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
    _run(kc + ["-n", ns, "rollout", "status", "deploy/kordex-edge", "--timeout=60s"])

    # 6. Supported audited first-organization bootstrap Job (/kordex -bootstrap-first-organization)
    #    Only runs when no prior orgId exists; creates Site & Fleet via audited Hub API!
    prior_meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
    if not prior_meta.get("orgId"):
        boot_job = {
            "apiVersion": "batch/v1", "kind": "Job",
            "metadata": {"name": f"{rel}-bootstrap-org", "namespace": ns},
            "spec": {
                "backoffLimit": 0, "activeDeadlineSeconds": 120,
                "template": {
                    "spec": {
                        "restartPolicy": "Never", "automountServiceAccountToken": False,
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [{
                            "name": "bootstrap", "image": f"{args.cp_image_repo}:{args.cp_image_tag}", "imagePullPolicy": "IfNotPresent",
                            "command": [
                                "/kordex", "-bootstrap-first-organization", "-confirm-empty-database",
                                "-bootstrap-organization-name", "Quickstart Organization",
                                "-bootstrap-admin-subject", admin_sub,
                            ],
                            "env": [
                                {"name": "DATABASE_URL", "valueFrom": {"secretKeyRef": {"name": "kordex-hub-credentials", "key": "databaseURL"}}},
                                {"name": "SSL_CERT_FILE", "value": "/var/run/kordex-ca/ca.crt"},
                            ],
                            "securityContext": {"readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                            "volumeMounts": [{"name": "management-ca", "mountPath": "/var/run/kordex-ca", "readOnly": True}],
                        }],
                        "volumes": [{"name": "management-ca", "secret": {"secretName": "kordex-ca", "defaultMode": 0o444, "items": [{"key": "ca.crt", "path": "ca.crt"}]}}],
                    }
                },
            },
        }
        subprocess.run(kc + ["-n", ns, "delete", "job", f"{rel}-bootstrap-org", "--ignore-not-found=true"], capture_output=True, text=True)
        _kapply(kc, boot_job)
        _run(kc + ["-n", ns, "wait", "--for=condition=complete", f"job/{rel}-bootstrap-org", "--timeout=120s"])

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
        org_id = org_items[0]["id"]
        _, sites = _http_json("GET", f"{api_url}/v1/organizations/{org_id}/sites?limit=50", pki["ca_crt"], token=id_token)
        site_id = sites["items"][0]["id"] if sites.get("items") else _http_json("POST", f"{api_url}/v1/organizations/{org_id}/sites", pki["ca_crt"], token=id_token, body={"name": "Default Site", "region": "local"})[1]["id"]
        _, fleets = _http_json("GET", f"{api_url}/v1/organizations/{org_id}/fleets?limit=50", pki["ca_crt"], token=id_token)
        fleet_id = fleets["items"][0]["id"] if fleets.get("items") else _http_json("POST", f"{api_url}/v1/organizations/{org_id}/fleets", pki["ca_crt"], token=id_token, body={"name": "Default Fleet"})[1]["id"]
    finally:
        pf_edge.terminate()
        pf_edge.wait(timeout=5)

    pod_images = collect_pod_image_ids(kc, ns)
    meta = {
        "namespace": ns, "releaseName": rel, "hubIp": hub_ip, "hubClusterUid": target_cluster_uid,
        "hubKubeconfig": str(args.kubeconfig) if args.kubeconfig else "", "hubContext": args.kube_context,
        "oidcIssuer": oidc_issuer, "dashboardUrl": dashboard_url, "apiUrl": api_url, "spokeApiUrl": spoke_api_url,
        "caCert": str(pki["ca_crt"]), "orgId": org_id, "siteId": site_id, "fleetId": fleet_id,
        "healthz": hz, "readyz": rz, "runningPodImageIDs": pod_images,
        "postgresPersistentVolumeClaim": "kordex-postgres-data",
        "auditedBootstrapJob": f"{rel}-bootstrap-org",
        "keycloakDirectAccessGrantsEnabled": False,
        "maintenanceEnabled": False, "manualCredentialsHandled": 0,
        "elapsedSeconds": round(time.monotonic() - t0, 2),
    }
    meta_path = state_dir / "quickstart-state.json"
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    os.chmod(meta_path, 0o600)
    return meta


def execute_connect(args: argparse.Namespace) -> Dict[str, Any]:
    t0 = time.monotonic()
    state_dir: Path = args.state_dir
    validate_private_state_dir(state_dir)
    meta = json.loads((state_dir / "quickstart-state.json").read_text(encoding="utf-8"))
    ca_crt = Path(meta["caCert"])
    admin_pw = (state_dir / "secrets/kordex-admin-password").read_text(encoding="utf-8").strip()
    hub_kc = _kc_base(Path(meta["hubKubeconfig"]) if meta.get("hubKubeconfig") else None, meta.get("hubContext", ""))
    ns = meta["namespace"]

    spoke_kc = _kc_base(args.spoke_kubeconfig, args.spoke_context)
    spoke_hb = _helm_base(args.spoke_kubeconfig, args.spoke_context)
    # Verify spoke cluster identity != Hub cluster UID unless explicitly allowed
    spoke_uid = verify_target_cluster_identity(
        spoke_kc,
        forbidden_uid="" if getattr(args, "allow_colocated_hub", False) else meta.get("hubClusterUid", ""),
    )

    pf_kc = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/keycloak", "28443:28443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pf_edge = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", 28443)
        _wait_tcp("127.0.0.1", 31444)
        id_token = (
            read_protected_token_file(args.id_token_file)
            if getattr(args, "id_token_file", None)
            else _get_admin_id_token_via_pkce(meta["oidcIssuer"], ca_crt, "kordex-admin", admin_pw, f"{meta['dashboardUrl']}/api/auth/callback")[0]
        )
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
            _, created = _http_json(
                "POST", f"{api_url}/v1/organizations/{org_id}/clusters", ca_crt, token=id_token,
                body={"name": cname, "siteId": meta["siteId"], "fleetId": meta["fleetId"], "provider": "self-managed"},
            )
            cluster_id = created["id"]

        # Mint one-time enrollment token via Hub API (retry-safe: reuse existing spoke Secret on 409)
        enrollment_token: Optional[str] = None
        try:
            _, tok_resp = _http_json(
                "POST", f"{api_url}/v1/organizations/{org_id}/clusters/{cluster_id}/enrollment-tokens",
                ca_crt, token=id_token, body={"ttlSeconds": 900},
            )
            enrollment_token = tok_resp["token"]
        except RuntimeError as exc:
            if "HTTP 409" not in str(exc):
                raise

        _kapply(spoke_kc, {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kordex-system"}})
        _kapply(spoke_kc, {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kordex-operations-ledger"}})
        _kapply(spoke_kc, {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kordex-agent-ca", "namespace": "kordex-system"}, "stringData": {"ca.crt": ca_crt.read_text(encoding="utf-8")}})
        if enrollment_token is not None:
            _kapply(spoke_kc, {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kordex-agent-enrollment", "namespace": "kordex-system"}, "stringData": {"token": enrollment_token}})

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
    return {
        "clusterName": cname, "clusterId": cluster_id, "spokeClusterUid": spoke_uid,
        "profile": args.profile, "connected": True, "nodesReported": nodes_count,
        "runningAgentImageIDs": agent_images,
        "manualTokenCopy": False, "elapsedSeconds": round(time.monotonic() - t0, 2),
    }


def execute_status(args: argparse.Namespace) -> Dict[str, Any]:
    state_dir: Path = args.state_dir
    validate_private_state_dir(state_dir)
    meta = json.loads((state_dir / "quickstart-state.json").read_text(encoding="utf-8"))
    ca_crt = Path(meta["caCert"])
    admin_pw = (state_dir / "secrets/kordex-admin-password").read_text(encoding="utf-8").strip()
    hub_kc = _kc_base(Path(meta["hubKubeconfig"]) if meta.get("hubKubeconfig") else None, meta.get("hubContext", ""))
    ns = meta["namespace"]
    pf_kc = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/keycloak", "28443:28443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pf_edge = subprocess.Popen(hub_kc + ["-n", ns, "port-forward", "--address", "127.0.0.1,::1", "svc/kordex-edge", "31444:9443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_tcp("127.0.0.1", 28443)
        _wait_tcp("127.0.0.1", 31444)
        id_token = (
            read_protected_token_file(args.id_token_file)
            if getattr(args, "id_token_file", None)
            else _get_admin_id_token_via_pkce(meta["oidcIssuer"], ca_crt, "kordex-admin", admin_pw, f"{meta['dashboardUrl']}/api/auth/callback")[0]
        )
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
    return {"dashboardUrl": meta["dashboardUrl"], "apiUrl": meta["apiUrl"], "healthz": hz, "readyz": rz, "clusters": clusters, "runningPodImageIDs": pod_images}


def execute_down(args: argparse.Namespace, *, runner_fn: Any = subprocess.run) -> Dict[str, Any]:
    t0 = time.monotonic()
    kc = _kc_base(args.kubeconfig, args.kube_context)
    hb = _helm_base(args.kubeconfig, args.kube_context)
    ns = args.namespace
    rel = args.release_name
    state_dir: Optional[Path] = getattr(args, "state_dir", None)
    if state_dir and (state_dir / "quickstart-state.json").is_file():
        prior = json.loads((state_dir / "quickstart-state.json").read_text(encoding="utf-8"))
        verify_target_cluster_identity(kc, expected_uid=prior.get("hubClusterUid", ""), runner_fn=lambda cmd: _run_with_fn(cmd, runner_fn))

    failures: List[str] = []
    for r in (f"{rel}-dashboard", rel):
        proc = runner_fn(hb + ["uninstall", r, "--namespace", ns], capture_output=True, text=True)
        if proc.returncode != 0 and "release: not found" not in (proc.stderr or "").lower():
            failures.append(f"helm uninstall {r}: rc={proc.returncode}")
    for kind_name in ("deploy/kordex-edge", "deploy/kordex-keycloak", "deploy/kordex-postgres", "svc/kordex-edge", "svc/keycloak", "svc/kordex-postgres", f"job/{rel}-bootstrap-org"):
        proc = runner_fn(kc + ["-n", ns, "delete", kind_name, "--ignore-not-found=true"], capture_output=True, text=True)
        if proc.returncode != 0:
            failures.append(f"kubectl delete {kind_name}: rc={proc.returncode}")
    if failures:
        raise RuntimeError(f"Quickstart uninstall encountered errors: {'; '.join(failures)}")
    return {"uninstalled": True, "namespace": ns, "preservesCRDs": True, "elapsedSeconds": round(time.monotonic() - t0, 2)}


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
    p_up.add_argument("--namespace", default="kordex-management")
    p_up.add_argument("--release-name", default="kordex")
    p_up.add_argument("--profile", choices=ALLOWED_PROFILES, default="quickstart")
    p_up.add_argument("--image-registry", default="")
    p_up.add_argument("--cp-image-repo", default="localhost/kordex-control-plane")
    p_up.add_argument("--cp-image-tag", default="dev-058cbe72")
    p_up.add_argument("--dash-image-repo", default="localhost/kordex-dashboard")
    p_up.add_argument("--dash-image-tag", default="develop-0333a96282fd")
    p_up.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_up.add_argument("--dry-run", action="store_true")

    p_conn = sub.add_parser("connect", help="Enroll a managed cluster (Observer read-only by default)")
    p_conn.add_argument("--spoke-kubeconfig", type=Path, default=None)
    p_conn.add_argument("--spoke-context", required=True)
    p_conn.add_argument("--hub-url", default="")
    p_conn.add_argument("--ca-cert", type=Path, default=None)
    p_conn.add_argument("--cluster-name", required=True)
    p_conn.add_argument("--profile", choices=("observer", "maintenance"), default="observer")
    p_conn.add_argument("--agent-image-repo", default="localhost/kordex-agent")
    p_conn.add_argument("--agent-image-tag", default="dev-058cbe72")
    p_conn.add_argument("--id-token-file", type=Path, default=None)
    p_conn.add_argument("--allow-colocated-hub", action="store_true")
    p_conn.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")
    p_conn.add_argument("--dry-run", action="store_true")

    p_st = sub.add_parser("status", help="Check Quickstart Hub and enrolled clusters status")
    p_st.add_argument("--id-token-file", type=Path, default=None)
    p_st.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/kordex/quickstart")

    p_down = sub.add_parser("down", help="Safely uninstall KORDEX Quickstart (preserves CRDs)")
    p_down.add_argument("--kubeconfig", type=Path, default=None)
    p_down.add_argument("--kube-context", required=True)
    p_down.add_argument("--namespace", default="kordex-management")
    p_down.add_argument("--release-name", default="kordex")
    p_down.add_argument("--state-dir", type=Path, default=None)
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
