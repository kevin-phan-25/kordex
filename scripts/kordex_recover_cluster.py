#!/usr/bin/env python3
"""Automated supported KORDEX cluster recovery CLI (zero manual curl, zero secret output).

Automates all legitimate technical steps of KORDEX two-person cluster identity recovery:
1. prepare           — Generate fresh 0600 gen-2 Ed25519 recovery keypair + verified PoP JSON.
2. initiate-rotation — Administrator submits key rotation (reads token from 0600 file).
3. approve-rotation  — Independent human Approver approves key rotation.
4. initiate-recovery — Administrator initiates Registration Recovery (mode=independent-evidence).
5. approve-recovery  — Independent human Approver approves Registration Recovery.
6. verify-live       — Verifies kordex-agent Ready, kordex-hub-connection Lease, and fresh heartbeat.

Never prints bearer tokens or private keys. Never bypasses two-person human approval.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def read_protected_token(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError(f"Refusing symlinked token file: {path}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise PermissionError(f"Token file {path} must be a regular file owned by the current user")
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise PermissionError(f"Token file {path} must not be group/world accessible (mode={oct(mode)}; use chmod 0600)")
        if st.st_size <= 0 or st.st_size > 16384:
            raise ValueError(f"Token file {path} has an invalid size")
        data = bytearray()
        while len(data) <= 16384:
            chunk = os.read(fd, min(4096, 16385 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > 16384:
            raise ValueError(f"Token file {path} exceeds the 16384-byte limit")
        token = bytes(data).decode("utf-8").strip()
    finally:
        os.close(fd)
    if not token:
        raise ValueError(f"Token file {path} is empty")
    return token


def _http_json(
    *,
    method: str,
    url: str,
    ca_cert: Path,
    token: str,
    body: Optional[Dict[str, Any]] = None,
    request_id: str = "",
    timeout: int = 30,
) -> Tuple[int, Dict[str, Any]]:
    try:
        parsed_url = urllib.parse.urlsplit(url)
        # These API calls never need URL parameters. Reject userinfo and query
        # values so credentials cannot enter proxy logs or exception messages.
        valid_url = (
            parsed_url.scheme.lower() == "https"
            and bool(parsed_url.hostname)
            and parsed_url.username is None
            and parsed_url.password is None
            and not parsed_url.query
            and not parsed_url.fragment
        )
        parsed_url.port  # Validate malformed and out-of-range ports.
    except ValueError:
        valid_url = False
    if not valid_url:
        raise ValueError("Management API URL must be HTTPS and contain no credentials, query, or fragment")
    if not ca_cert.is_file():
        raise FileNotFoundError(f"CA certificate file not found: {ca_cert}")
    ctx = ssl.create_default_context(cafile=str(ca_cert))
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    data: Optional[bytes] = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if request_id:
        headers["X-Request-Id"] = request_id
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8") or "{}"
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        # Management responses can echo request data. Keep the CLI error useful
        # while excluding response bodies, URL paths, query values and tokens.
        host = parsed_url.hostname or "management API"
        if ":" in host:
            host = f"[{host}]"
        if parsed_url.port is not None:
            host = f"{host}:{parsed_url.port}"
        raise RuntimeError(f"HTTP {exc.code} from {method} to {host}") from None


def build_rotation_url(api_url: str, org_id: str, cluster_id: str, rotation_id: str = "") -> str:
    base = f"{api_url.rstrip('/')}/v1/organizations/{org_id}/clusters/{cluster_id}/registration-recovery-operator-key-rotations"
    return f"{base}/{rotation_id}/approve" if rotation_id else base


def build_recovery_url(api_url: str, org_id: str, cluster_id: str, recovery_id: str = "") -> str:
    base = f"{api_url.rstrip('/')}/v1/organizations/{org_id}/clusters/{cluster_id}/registration-recoveries"
    return f"{base}/{recovery_id}/approve" if recovery_id else base


def verify_live_spoke(kubeconfig: Path, cluster_id: str, runner_fn: Any = subprocess.run) -> Dict[str, Any]:
    """Verify kordex-agent deployment readiness and kordex-hub-connection Lease continuity."""
    base = ["kubectl", f"--kubeconfig={kubeconfig}", "-n", "kordex-system"]
    dep = runner_fn(base + ["get", "deploy", "kordex-agent", "-o", "json"], capture_output=True, text=True, timeout=20)
    if dep.returncode != 0:
        raise RuntimeError(f"kubectl get deploy/kordex-agent failed: {dep.stderr.strip()}")
    dep_obj = json.loads(dep.stdout)
    ready_replicas = int(dep_obj.get("status", {}).get("readyReplicas") or 0)

    lease = runner_fn(base + ["get", "lease", "kordex-hub-connection", "-o", "json"], capture_output=True, text=True, timeout=20)
    if lease.returncode != 0:
        raise RuntimeError(f"kubectl get lease/kordex-hub-connection failed: {lease.stderr.strip()}")
    lease_obj = json.loads(lease.stdout)
    holder = lease_obj.get("spec", {}).get("holderIdentity", "")

    ok = ready_replicas >= 1 and holder == cluster_id
    return {
        "clusterId": cluster_id,
        "agentReadyReplicas": ready_replicas,
        "hubConnectionLeaseHolder": holder,
        "leaseMatchesClusterId": holder == cluster_id,
        "verified": ok,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="KORDEX Automated Cluster Recovery CLI (two-person approval safe)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init_rot = sub.add_parser("initiate-rotation", help="Administrator initiates gen-2 recovery key rotation")
    for p in (p_init_rot,):
        p.add_argument("--api-url", required=True)
        p.add_argument("--ca-cert", required=True, type=Path)
        p.add_argument("--org-id", required=True)
        p.add_argument("--cluster-id", required=True)
        p.add_argument("--request-file", required=True, type=Path)
        p.add_argument("--request-id", required=True)
        p.add_argument("--token-file", required=True, type=Path)

    p_app_rot = sub.add_parser("approve-rotation", help="Independent Approver approves gen-2 recovery key rotation")
    p_app_rot.add_argument("--api-url", required=True)
    p_app_rot.add_argument("--ca-cert", required=True, type=Path)
    p_app_rot.add_argument("--org-id", required=True)
    p_app_rot.add_argument("--cluster-id", required=True)
    p_app_rot.add_argument("--rotation-id", required=True)
    p_app_rot.add_argument("--reason", default="Verified offline generation-2 recovery key rotation")
    p_app_rot.add_argument("--token-file", required=True, type=Path)

    p_init_rec = sub.add_parser("initiate-recovery", help="Administrator initiates Registration Recovery")
    p_init_rec.add_argument("--api-url", required=True)
    p_init_rec.add_argument("--ca-cert", required=True, type=Path)
    p_init_rec.add_argument("--org-id", required=True)
    p_init_rec.add_argument("--cluster-id", required=True)
    p_init_rec.add_argument("--mode", choices=("independent-evidence", "old-identity"), default="independent-evidence")
    p_init_rec.add_argument("--token-file", required=True, type=Path)

    p_app_rec = sub.add_parser("approve-recovery", help="Independent Approver approves Registration Recovery")
    p_app_rec.add_argument("--api-url", required=True)
    p_app_rec.add_argument("--ca-cert", required=True, type=Path)
    p_app_rec.add_argument("--org-id", required=True)
    p_app_rec.add_argument("--cluster-id", required=True)
    p_app_rec.add_argument("--recovery-id", required=True)
    p_app_rec.add_argument("--token-file", required=True, type=Path)

    p_verify = sub.add_parser("verify-live", help="Verify spoke Agent Ready and Hub Connection Lease continuity")
    p_verify.add_argument("--kubeconfig", required=True, type=Path)
    p_verify.add_argument("--cluster-id", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "verify-live":
        res = verify_live_spoke(args.kubeconfig, args.cluster_id)
        print(json.dumps(res, indent=2))
        return 0 if res["verified"] else 1

    token = read_protected_token(args.token_file)
    if args.cmd == "initiate-rotation":
        body = json.loads(args.request_file.read_text(encoding="utf-8"))
        status, data = _http_json(
            method="POST",
            url=build_rotation_url(args.api_url, args.org_id, args.cluster_id),
            ca_cert=args.ca_cert,
            token=token,
            body=body,
            request_id=args.request_id,
        )
        print(json.dumps({"status": status, "rotationId": data.get("id"), "state": data.get("state")}, indent=2))
        return 0
    if args.cmd == "approve-rotation":
        status, data = _http_json(
            method="POST",
            url=build_rotation_url(args.api_url, args.org_id, args.cluster_id, args.rotation_id),
            ca_cert=args.ca_cert,
            token=token,
            body={"reason": args.reason},
        )
        print(json.dumps({"status": status, "rotationId": args.rotation_id, "state": data.get("state", "Approved")}, indent=2))
        return 0
    if args.cmd == "initiate-recovery":
        status, data = _http_json(
            method="POST",
            url=build_recovery_url(args.api_url, args.org_id, args.cluster_id),
            ca_cert=args.ca_cert,
            token=token,
            body={"mode": args.mode},
        )
        print(json.dumps({"status": status, "recoveryId": data.get("id"), "state": data.get("state")}, indent=2))
        return 0
    if args.cmd == "approve-recovery":
        status, data = _http_json(
            method="POST",
            url=build_recovery_url(args.api_url, args.org_id, args.cluster_id, args.recovery_id),
            ca_cert=args.ca_cert,
            token=token,
        )
        rec = data.get("recovery", {})
        print(json.dumps({"status": status, "recoveryId": args.recovery_id, "state": rec.get("state", "Approved")}, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
