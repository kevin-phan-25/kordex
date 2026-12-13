#!/usr/bin/env python3
"""KORDEX Doctor — Unified, Read-Only, Credential-Safe Diagnostic CLI.

Integrates Deliverable A (scripts/kordex_safe_diag.py) and Deliverable D
(scripts/kordex_install_preflight.py, when installed) into a single coherent
diagnostic experience without creating competing diagnostic frameworks.

Supported flags:
  --offline             Disconnected mode (zero network probes)
  --preflight           Run package/overlay/enrollment preflight checks
  --cluster             Read-only cluster inspection (allowlisted metadata only)
  --security            Host security posture (SELinux, FIPS, resource limits, certs)
  --output text|json    Human-readable or machine-readable JSON output
  --bundle-dir <dir>    Write sanitized, checksummed support bundle (0700)

Read-only by design: never mutates cluster state, firewall rules, credentials,
or trust material.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    from scripts import kordex_safe_diag as safe_diag
except ImportError:
    safe_diag = None  # type: ignore[assignment]

try:
    from scripts import kordex_install_preflight as preflight
except ImportError:
    preflight = None  # type: ignore[assignment]


@dataclass
class DoctorFinding:
    check_id: str
    category: str  # host, security, preflight, cluster, connectivity
    status: str  # PASS, WARN, ERROR, SKIP
    summary: str
    detail: str = ""
    remediation: str = ""


def _redact(text: str) -> str:
    if not text:
        return text
    out = text
    if safe_diag is not None and hasattr(safe_diag, "sanitize_text"):
        out = str(safe_diag.sanitize_text(out))
    if preflight is not None and hasattr(preflight, "redact_text"):
        out = str(preflight.redact_text(out))
    return out


def check_host_prerequisites() -> List[DoctorFinding]:
    findings: List[DoctorFinding] = []
    # Required local tools
    for tool, required in (("kubectl", False), ("openssl", True), ("python3", True)):
        found = shutil.which(tool)
        if found:
            findings.append(DoctorFinding(f"host.tool.{tool}", "host", "PASS", f"Found {tool}", detail=found))
        elif required:
            findings.append(
                DoctorFinding(
                    f"host.tool.{tool}",
                    "host",
                    "ERROR",
                    f"Required tool {tool} is missing from PATH",
                    remediation=f"Install {tool} before running KORDEX installation or diagnostics",
                )
            )
        else:
            findings.append(
                DoctorFinding(
                    f"host.tool.{tool}",
                    "host",
                    "WARN",
                    f"Optional cluster CLI {tool} not found in PATH",
                    remediation=f"Install {tool} to enable --cluster read-only inspection",
                )
            )

    # Host inotify limit
    inotify_p = Path("/proc/sys/fs/inotify/max_user_instances")
    if inotify_p.is_file():
        try:
            val = int(inotify_p.read_text(encoding="utf-8").strip())
            if val < 256:
                findings.append(
                    DoctorFinding(
                        "host.limits.inotify",
                        "host",
                        "WARN",
                        f"fs.inotify.max_user_instances is low ({val})",
                        remediation="Raise fs.inotify.max_user_instances to >= 256 (or 1024 for local multi-node labs)",
                    )
                )
            else:
                findings.append(
                    DoctorFinding("host.limits.inotify", "host", "PASS", f"fs.inotify.max_user_instances={val}")
                )
        except Exception as exc:
            findings.append(DoctorFinding("host.limits.inotify", "host", "WARN", "Could not read inotify limit", detail=str(exc)))

    # Open file descriptor soft limit
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < 4096:
            findings.append(
                DoctorFinding(
                    "host.limits.nofile",
                    "host",
                    "WARN",
                    f"RLIMIT_NOFILE soft limit is {soft} (hard={hard})",
                    remediation="Increase open file descriptor limit (ulimit -n >= 4096) to avoid EMFILE during qualification",
                )
            )
        else:
            findings.append(DoctorFinding("host.limits.nofile", "host", "PASS", f"RLIMIT_NOFILE soft={soft} hard={hard}"))
    except Exception:
        pass

    return findings


def check_security_posture(cert_paths: Sequence[Path] = ()) -> List[DoctorFinding]:
    findings: List[DoctorFinding] = []

    # SELinux posture
    enforce_p = Path("/sys/fs/selinux/enforce")
    if enforce_p.is_file():
        mode = enforce_p.read_text(encoding="utf-8").strip()
        label = "Enforcing" if mode == "1" else "Permissive"
        findings.append(DoctorFinding("security.selinux", "security", "PASS", f"SELinux detected ({label})"))
    else:
        findings.append(DoctorFinding("security.selinux", "security", "PASS", "SELinux sysfs not active on this host"))

    # FIPS posture
    fips_p = Path("/proc/sys/crypto/fips_enabled")
    if fips_p.is_file():
        val = fips_p.read_text(encoding="utf-8").strip()
        findings.append(
            DoctorFinding(
                "security.fips",
                "security",
                "PASS",
                f"Kernel FIPS mode: {'enabled' if val == '1' else 'disabled'}",
            )
        )
    else:
        findings.append(DoctorFinding("security.fips", "security", "PASS", "Kernel FIPS sysctl not present"))

    # Optional certificate expiration checks
    for cert in cert_paths:
        if not cert.is_file():
            findings.append(
                DoctorFinding(
                    "security.cert",
                    "security",
                    "ERROR",
                    f"Certificate file not found: {cert.name}",
                    remediation="Provide a readable X.509 PEM certificate path",
                )
            )
            continue
        proc = subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", "-checkend", "86400"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            findings.append(DoctorFinding("security.cert", "security", "PASS", f"Certificate {cert.name} valid for >24h"))
        else:
            findings.append(
                DoctorFinding(
                    "security.cert",
                    "security",
                    "ERROR",
                    f"Certificate {cert.name} is expired or expires within 24h",
                    remediation="Rotate and re-provision the TLS certificate before deployment",
                )
            )

    return findings


def check_preflight_section(
    package_dir: Optional[Path],
    overlay_dir: Optional[Path],
    expected_registry: Optional[str],
    offline: bool,
    registry_url: Optional[str],
    oidc_issuer: Optional[str],
    postgres_endpoint: Optional[str],
) -> List[DoctorFinding]:
    findings: List[DoctorFinding] = []
    if preflight is None:
        findings.append(
            DoctorFinding(
                "preflight.module",
                "preflight",
                "SKIP",
                "Installer preflight module (scripts/kordex_install_preflight.py) is not installed in this branch",
                remediation="Integrate Deliverable D (agy/p0-installer-preflight) to enable full package preflight checks",
            )
        )
        return findings

    if package_dir is not None:
        for res in preflight.check_artifact_integrity(package_dir, "linux/amd64"):
            findings.append(
                DoctorFinding(
                    check_id=res.check_id,
                    category="preflight",
                    status=res.status,
                    summary=res.summary,
                    detail=res.actual or res.file,
                    remediation=res.action,
                )
            )
        for res in preflight.check_registry_and_overlay_pins(package_dir, overlay_dir, expected_registry):
            findings.append(
                DoctorFinding(
                    check_id=res.check_id,
                    category="preflight",
                    status=res.status,
                    summary=res.summary,
                    detail=res.actual or res.file,
                    remediation=res.action,
                )
            )
    else:
        findings.append(
            DoctorFinding(
                "preflight.package_dir",
                "preflight",
                "SKIP",
                "No --package-dir provided; skipped static package integrity checks",
                remediation="Pass --package-dir <path> to validate an extracted KORDEX release bundle",
            )
        )

    if not offline and any((registry_url, oidc_issuer, postgres_endpoint)):
        for res in preflight.run_live_checks(
            registry_url=registry_url,
            ca_bundle=None,
            oidc_issuer=oidc_issuer,
            postgres_endpoint=postgres_endpoint,
        ):
            findings.append(
                DoctorFinding(
                    check_id=res.check_id,
                    category="connectivity",
                    status=res.status,
                    summary=res.summary,
                    detail=res.actual,
                    remediation=res.action,
                )
            )
    elif offline:
        findings.append(
            DoctorFinding(
                "connectivity.offline",
                "connectivity",
                "PASS",
                "Offline mode active: skipped all live network probes",
            )
        )
    return findings


def check_cluster_readonly(namespace: str, offline: bool) -> List[DoctorFinding]:
    findings: List[DoctorFinding] = []
    if offline:
        findings.append(
            DoctorFinding(
                "cluster.offline",
                "cluster",
                "SKIP",
                "Offline mode active: skipped live Kubernetes API inspection",
            )
        )
        return findings
    if not shutil.which("kubectl"):
        findings.append(
            DoctorFinding(
                "cluster.kubectl",
                "cluster",
                "WARN",
                "kubectl not found; cannot inspect live Kubernetes cluster",
                remediation="Install kubectl and configure a read-only KUBECONFIG context",
            )
        )
        return findings

    # Strictly read-only allowlisted metadata check (never reads Secret data!)
    proc = subprocess.run(
        ["kubectl", "get", "pods,leases,networkpolicies", "-n", namespace, "-o", "name"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        findings.append(
            DoctorFinding(
                "cluster.api",
                "cluster",
                "WARN",
                f"Could not query namespace {namespace} via kubectl",
                detail=_redact(proc.stderr.strip()),
                remediation="Verify KUBECONFIG context and read-only RBAC permissions",
            )
        )
    else:
        names = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        findings.append(
            DoctorFinding(
                "cluster.api",
                "cluster",
                "PASS",
                f"Read-only metadata check succeeded in namespace {namespace} ({len(names)} resources observed; zero Secret values read)",
            )
        )
    return findings


def write_sanitized_bundle(bundle_dir: Path, report: Dict[str, Any]) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(bundle_dir, 0o700)
    report_json = _redact(json.dumps(report, indent=2)) + "\n"
    report_path = bundle_dir / "doctor-report.json"
    report_path.write_text(report_json, encoding="utf-8")
    os.chmod(report_path, 0o600)
    digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
    sums_path = bundle_dir / "SHA256SUMS"
    sums_path.write_text(f"{digest}  doctor-report.json\n", encoding="utf-8")
    os.chmod(sums_path, 0o600)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kordex-doctor",
        description="KORDEX Doctor — unified, read-only, credential-safe diagnostic CLI.",
    )
    p.add_argument("--offline", action="store_true", help="Disconnected mode (no network or live Kubernetes API calls)")
    p.add_argument("--preflight", action="store_true", help="Run installer preflight and artifact validation checks")
    p.add_argument("--cluster", action="store_true", help="Run read-only allowlisted Kubernetes cluster checks")
    p.add_argument("--security", action="store_true", help="Run host security posture checks (SELinux, FIPS, certs)")
    p.add_argument("--output", choices=("text", "json"), default="text", help="Output format (default: text)")
    p.add_argument("--package-dir", type=Path, default=None, help="Extracted KORDEX package directory for --preflight")
    p.add_argument("--overlay-dir", type=Path, default=None, help="Overlay directory for --preflight")
    p.add_argument("--expected-registry", default=None, help="Expected private registry host[:port]")
    p.add_argument("--registry-url", default=None, help="Live registry URL (skipped under --offline)")
    p.add_argument("--oidc-issuer", default=None, help="Live OIDC issuer URL (skipped under --offline)")
    p.add_argument("--postgres-endpoint", default=None, help="Live PostgreSQL host:port (skipped under --offline)")
    p.add_argument("--namespace", default="kordex-system", help="Kubernetes namespace for --cluster")
    p.add_argument("--cert", dest="certs", action="append", type=Path, default=[], help="PEM cert to inspect under --security")
    p.add_argument("--bundle-dir", type=Path, default=None, help="Write sanitized 0700 support bundle to this directory")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_all = not (args.preflight or args.cluster or args.security)

    findings: List[DoctorFinding] = []
    findings.extend(check_host_prerequisites())
    if run_all or args.security:
        findings.extend(check_security_posture(args.certs))
    if run_all or args.preflight:
        findings.extend(
            check_preflight_section(
                package_dir=args.package_dir,
                overlay_dir=args.overlay_dir,
                expected_registry=args.expected_registry,
                offline=args.offline,
                registry_url=args.registry_url,
                oidc_issuer=args.oidc_issuer,
                postgres_endpoint=args.postgres_endpoint,
            )
        )
    if args.cluster:
        findings.extend(check_cluster_readonly(args.namespace, args.offline))

    sanitized = [
        DoctorFinding(
            check_id=f.check_id,
            category=f.category,
            status=f.status,
            summary=_redact(f.summary),
            detail=_redact(f.detail),
            remediation=_redact(f.remediation),
        )
        for f in findings
    ]
    errors = sum(1 for f in sanitized if f.status == "ERROR")
    warns = sum(1 for f in sanitized if f.status == "WARN")
    passes = sum(1 for f in sanitized if f.status == "PASS")
    skips = sum(1 for f in sanitized if f.status == "SKIP")

    report = {
        "tool": "kordex-doctor",
        "readOnly": True,
        "offline": args.offline,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "verdict": "PASS" if errors == 0 else "FAIL",
        "counts": {"pass": passes, "warn": warns, "error": errors, "skip": skips},
        "findings": [asdict(f) for f in sanitized],
    }

    if args.bundle_dir is not None:
        write_sanitized_bundle(args.bundle_dir, report)

    if args.output == "json":
        print(_redact(json.dumps(report, indent=2)))
    else:
        for f in sanitized:
            print(f"{f.status:5s} [{f.check_id}]: {f.summary}")
            if f.detail:
                print(f"      Detail:      {f.detail}")
            if f.remediation:
                print(f"      Remediation: {f.remediation}")
        print(f"Summary: {report['verdict']} ({passes} passed, {warns} warnings, {errors} errors, {skips} skipped)")

    return 0 if errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
