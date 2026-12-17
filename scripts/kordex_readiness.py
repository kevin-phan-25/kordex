#!/usr/bin/env python3
"""Read-only KORDEX Maintenance Readiness CLI.

Provides CLI parity with GET /v1/organizations/{org}/clusters/{cluster}/maintenance-readiness
and supports offline JSON report rendering without requiring maintenance mode.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

ALLOWED_OPERATIONS = (
    "DrainAndVerify",
    "NodeReboot",
    "UpgradePackages",
    "UpgradeKernel",
    "UpgradeK3s",
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_token_file(path: Path) -> str:
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("token file must be an absolute non-symlink path")
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or (stat.S_IMODE(info.st_mode) & 0o077):
            raise ValueError("token file must be a user-owned regular file with mode 0600 or stricter")
        raw = os.read(fd, 16 * 1024 + 1)
    finally:
        os.close(fd)
    token = raw.decode("utf-8").strip()
    if not token or any(ch.isspace() for ch in token):
        raise ValueError("token file must contain a single bearer token")
    return token


def fetch_readiness(
    api_url: str,
    org_id: str,
    cluster_id: Optional[str],
    token_file: Path,
    ca_file: Optional[Path] = None,
    operation: Optional[str] = None,
    fleet: bool = False,
) -> Dict[str, Any]:
    parsed = urllib.parse.urlsplit(api_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("API URL must be an HTTPS origin without embedded credentials")
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", org_id):
        raise ValueError("organization ID must be a UUID")
    if not fleet and (not cluster_id or not re.fullmatch(r"[0-9a-fA-F-]{36}", cluster_id)):
        raise ValueError("cluster ID must be a UUID unless --fleet is set")
    if operation and operation not in ALLOWED_OPERATIONS:
        raise ValueError(f"unsupported operation: {operation}")
    token = _read_token_file(token_file)
    if fleet:
        path = f"/v1/organizations/{org_id}/maintenance-readiness"
    else:
        path = f"/v1/organizations/{org_id}/clusters/{cluster_id}/maintenance-readiness"
    if operation:
        path += "?operation=" + urllib.parse.quote(operation, safe="")
    ctx = ssl.create_default_context()
    if ca_file is not None:
        ctx.load_verify_locations(cafile=str(ca_file))
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    req = urllib.request.Request(
        api_url.rstrip("/") + path,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
        method="GET",
    )
    with opener.open(req, timeout=15) as resp:
        raw = resp.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("readiness response exceeded size limit")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("unexpected readiness payload")
    return data


def format_text(report: Dict[str, Any]) -> str:
    lines = [
        f"KORDEX Maintenance Readiness (Advisory Read-Only)",
        f"Cluster: {report.get('clusterName') or report.get('clusterId')} ({report.get('clusterId')})",
        f"Overall Status: {report.get('overallStatus', 'Unknown')}",
        f"Evaluated At: {report.get('evaluatedAt', 'Unknown')}",
        "",
        "Operations:",
    ]
    for op in report.get("operations", []):
        lines.append(
            f"  - {op.get('operation')}: {op.get('status')} "
            f"(support={op.get('executionSupport')}, "
            f"eligible={op.get('eligibleNodes', 0)}, conditional={op.get('conditionalNodes', 0)}, "
            f"blocked={op.get('blockedNodes', 0)}, unknown={op.get('unknownNodes', 0)}, "
            f"unsupported={op.get('unsupportedNodes', 0)})"
        )
        for f in op.get("clusterFindings", []):
            lines.append(
                f"      [{f.get('severity')}/{f.get('impact')}] {f.get('reasonCode')}: {f.get('explanation')} "
                f"(source={f.get('evidenceSource')}, freshness={f.get('evidenceFreshness')}, "
                f"human={f.get('humanInterventionRequired')}) -> {f.get('remediation')}"
            )
        for node in op.get("nodes", []):
            if node.get("findings"):
                lines.append(f"      node/{node.get('nodeName')}: {node.get('status')}")
                for f in node.get("findings", []):
                    lines.append(
                        f"        [{f.get('severity')}/{f.get('impact')}] {f.get('reasonCode')}: {f.get('explanation')} -> {f.get('remediation')}"
                    )
    apps = [a for a in report.get("applicationSignals", []) if a.get("state") != "NotDetected"]
    if apps:
        lines.append("")
        lines.append("Application-Aware Signals:")
        for sig in apps:
            lines.append(
                f"  - {sig.get('adapter')}: state={sig.get('state')} health={sig.get('health')} "
                f"freshness={sig.get('evidenceFreshness')} — {sig.get('summary')}"
            )
    return "\n".join(lines) + "\n"


def exit_code_for_status(status: str) -> int:
    if status == "Eligible":
        return 0
    if status in ("Conditional", "Unknown"):
        return 3
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="KORDEX read-only Maintenance Readiness CLI")
    parser.add_argument("--input-json", type=Path, default=None, help="Offline readiness JSON report to render")
    parser.add_argument("--api-url", default=None, help="HTTPS Hub origin")
    parser.add_argument("--organization-id", default=None)
    parser.add_argument("--cluster-id", default=None)
    parser.add_argument("--fleet", action="store_true", help="Query fleet-wide readiness summary for the organization")
    parser.add_argument("--token-file", type=Path, default=None)
    parser.add_argument("--api-ca", type=Path, default=None)
    parser.add_argument("--operation", choices=ALLOWED_OPERATIONS, default=None)
    parser.add_argument("--output", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    try:
        if args.input_json is not None:
            report = json.loads(args.input_json.read_text(encoding="utf-8"))
        elif args.api_url and args.organization_id and args.token_file and (args.fleet or args.cluster_id):
            report = fetch_readiness(args.api_url, args.organization_id, args.cluster_id, args.token_file, args.api_ca, args.operation, fleet=args.fleet)
        else:
            parser.error("Provide --input-json or (--api-url, --organization-id, --token-file, and --cluster-id or --fleet)")
            return 2
    except (OSError, ValueError, json.JSONDecodeError, urllib.error.URLError) as exc:
        print(f"ERROR: readiness assessment unavailable ({type(exc).__name__})", file=sys.stderr)
        return 1

    if args.output == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_text(report), end="")
    return exit_code_for_status(str(report.get("overallStatus", "Unknown")))


if __name__ == "__main__":
    raise SystemExit(main())
