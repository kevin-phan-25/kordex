#!/usr/bin/env python3
"""KORDEX Doctor — Unified, Read-Only, Credential-Safe Diagnostic CLI.

Integrates Deliverable A (scripts/kordex_safe_diag.py) and Deliverable D
(scripts/kordex_install_preflight.py) into a single coherent diagnostic CLI.

Exit codes:
  0 : PASS (all requested checks completed with zero ERROR or INCOMPLETE findings)
  1 : FAIL (at least one ERROR finding, or invalid/unsafe bundle directory)
  3 : INCOMPLETE (zero ERRORs, but at least one requested check could not execute;
      never returns false PASS)

Security invariants:
  - Read-only by default: never alters firewall rules, credentials, or cluster state.
  - --bundle-dir must be a fresh, non-existing, non-symlink directory (0700).
  - Atomic file creation via O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW with fchmod 0600
    (no arbitrary chmod or overwrite of pre-existing paths).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import resource
import shutil
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    from scripts import kordex_safe_diag as safe_diag
except ImportError:
    try:
        import kordex_safe_diag as safe_diag  # type: ignore[no-redef]
    except ImportError:
        safe_diag = None  # type: ignore[assignment]

try:
    from scripts import kordex_install_preflight as preflight
except ImportError:
    try:
        import kordex_install_preflight as preflight  # type: ignore[no-redef]
    except ImportError:
        preflight = None  # type: ignore[assignment]

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_INCOMPLETE = 3


class DoctorBundleError(ValueError):
    pass


@dataclass
class DoctorFinding:
    check_id: str
    category: str  # host, security, preflight, cluster, connectivity
    status: str  # PASS, WARN, ERROR, INCOMPLETE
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


def _atomic_write_file(path: Path, content: str, mode: int = 0o600) -> None:
    if path.is_symlink() or path.exists():
        raise DoctorBundleError(f"refusing to overwrite existing path or symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def check_host_prerequisites() -> List[DoctorFinding]:
    findings: List[DoctorFinding] = []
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

    enforce_p = Path("/sys/fs/selinux/enforce")
    if enforce_p.is_file():
        mode = enforce_p.read_text(encoding="utf-8").strip()
        label = "Enforcing" if mode == "1" else "Permissive"
        findings.append(DoctorFinding("security.selinux", "security", "PASS", f"SELinux detected ({label})"))
    else:
        findings.append(DoctorFinding("security.selinux", "security", "PASS", "SELinux sysfs not active on this host"))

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
    explicitly_requested: bool,
) -> List[DoctorFinding]:
    findings: List[DoctorFinding] = []
    if preflight is None:
        findings.append(
            DoctorFinding(
                "preflight.module",
                "preflight",
                "INCOMPLETE",
                "Installer preflight module (scripts/kordex_install_preflight.py) is unavailable",
                remediation="Ensure scripts/kordex_install_preflight.py is installed alongside kordex-doctor",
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
    elif explicitly_requested:
        findings.append(
            DoctorFinding(
                "preflight.package_dir",
                "preflight",
                "INCOMPLETE",
                "--preflight was requested without --package-dir; static package verification did not run",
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
                "Offline mode active: live network probes intentionally disabled",
            )
        )
    return findings


def check_cluster_readonly(
    namespace: str,
    offline: bool,
    kubeconfig: Optional[Path],
    context: Optional[str],
    expected_cluster_uid: Optional[str],
) -> List[DoctorFinding]:
    findings: List[DoctorFinding] = []
    if offline:
        findings.append(
            DoctorFinding(
                "cluster.offline",
                "cluster",
                "INCOMPLETE",
                "--cluster was requested with --offline; live Kubernetes API inspection could not run",
                remediation="Omit --offline to run read-only live cluster inspection",
            )
        )
        return findings
    if (
        kubeconfig is None
        or not kubeconfig.is_absolute()
        or not kubeconfig.is_file()
        or not os.access(kubeconfig, os.R_OK)
        or not context
        or not expected_cluster_uid
    ):
        findings.append(
            DoctorFinding(
                "cluster.target",
                "cluster",
                "INCOMPLETE",
                "An explicit readable absolute kubeconfig, context, and expected Kubernetes cluster UID are required",
                remediation="Pass --kubeconfig, --context, and --expected-cluster-uid for the intended cluster",
            )
        )
        return findings
    if not shutil.which("kubectl"):
        findings.append(
            DoctorFinding(
                "cluster.kubectl",
                "cluster",
                "INCOMPLETE",
                "kubectl not found; cannot inspect live Kubernetes cluster",
                remediation="Install kubectl and configure a read-only KUBECONFIG context",
            )
        )
        return findings

    target = ["kubectl", "--kubeconfig", str(kubeconfig), "--context", context]
    identity = subprocess.run(
        target + ["get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if identity.returncode != 0:
        findings.append(
            DoctorFinding(
                "cluster.identity",
                "cluster",
                "ERROR",
                "Could not verify the selected Kubernetes cluster identity",
                detail=_redact(identity.stderr.strip()),
                remediation="Verify the explicit kubeconfig and context and retry before using cluster-specific instructions",
            )
        )
        return findings
    actual_cluster_uid = identity.stdout.strip()
    if actual_cluster_uid != expected_cluster_uid:
        findings.append(
            DoctorFinding(
                "cluster.identity",
                "cluster",
                "ERROR",
                "Selected Kubernetes cluster UID does not match the expected target",
                detail=f"Expected {expected_cluster_uid}; actual {actual_cluster_uid or '<empty>'}",
                remediation="Select the kubeconfig/context belonging to the intended cluster; no namespace inspection was run",
            )
        )
        return findings

    proc = subprocess.run(
        target + ["get", "pods,leases,networkpolicies", "-n", namespace, "-o", "name"],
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
                "ERROR",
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
        findings.extend(check_cluster_metrics_coverage(target))
    return findings


def check_agent_identity_state(state_path: Path, now: Optional[datetime.datetime] = None) -> List[DoctorFinding]:
    """Read only non-secret lifecycle metadata from a protected Agent state file."""
    if state_path.is_symlink() or any(parent.is_symlink() for parent in state_path.parents):
        return [DoctorFinding("agent.identity.state", "cluster", "ERROR", "Agent identity state path must not traverse symlinks", remediation="Use the protected regular state file mounted for the Agent")]
    try:
        path_info = state_path.lstat()
        if not stat.S_ISREG(path_info.st_mode) or path_info.st_mode & 0o077:
            raise ValueError("state file must be a regular file inaccessible to group and other users")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(state_path), flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (path_info.st_dev, path_info.st_ino) or info.st_mode & 0o077:
                raise ValueError("state file changed or has unsafe permissions")
            raw = os.read(fd, 8193)
        finally:
            os.close(fd)
        if len(raw) > 8192:
            raise ValueError("state file exceeds the supported size limit")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("state file must contain a JSON object")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return [DoctorFinding("agent.identity.state", "cluster", "ERROR", "Could not safely read Agent identity lifecycle metadata", detail=str(exc), remediation="Check the protected state file path and permissions; do not print or copy its contents")]

    findings: List[DoctorFinding] = []
    expires: Optional[datetime.datetime] = None
    expires_raw = data.get("identityExpiresAt")
    if not isinstance(expires_raw, str):
        findings.append(DoctorFinding("agent.identity.expiry", "cluster", "INCOMPLETE", "Agent identity expiry is not recorded", remediation="Run an Agent build with identity lifecycle reporting and preserve its protected state metadata"))
    else:
        try:
            expires = datetime.datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            if expires.tzinfo is None:
                raise ValueError("expiry timestamp has no timezone")
            expires = expires.astimezone(datetime.timezone.utc)
        except ValueError:
            return [DoctorFinding("agent.identity.expiry", "cluster", "ERROR", "Agent identity expiry timestamp is invalid", remediation="Inspect Agent identity through the supported recovery workflow")]

    observed = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
    window_seconds = data.get("identityRenewalWindowSeconds", 12 * 60 * 60)
    if not isinstance(window_seconds, int) or window_seconds < 60 or window_seconds >= 24 * 60 * 60:
        findings.append(DoctorFinding("agent.identity.renewal_window", "cluster", "ERROR", "Configured Agent identity renewal window is invalid", remediation="Set KORDEX_AGENT_IDENTITY_RENEWAL_WINDOW to a duration from 1m to under 24h"))
        return findings

    failure_at = data.get("identityLastRenewalFailureAt")
    failure_code = data.get("identityLastRenewalFailureCode", "")
    allowed_failure_codes = {"hub_unavailable", "identity_expired", "identity_rejected", "rotation_rejected", "rotation_unavailable"}
    rotated: Optional[datetime.datetime] = None
    rotated_raw = data.get("identityLastRotatedAt")
    if isinstance(rotated_raw, str):
        try:
            rotated = datetime.datetime.fromisoformat(rotated_raw.replace("Z", "+00:00"))
            if rotated.tzinfo is None:
                raise ValueError("rotation timestamp has no timezone")
            rotated = rotated.astimezone(datetime.timezone.utc)
        except ValueError:
            findings.append(DoctorFinding("agent.identity.renewal_history", "cluster", "ERROR", "Agent rotation timestamp is invalid", remediation="Preserve this state and investigate with KORDEX Doctor"))
            rotated = None
    if rotated is not None and expires is not None:
        alignment = (expires - rotated).total_seconds() - 24 * 60 * 60
        if abs(alignment) > 300:
            findings.append(DoctorFinding("agent.identity.clock", "cluster", "WARN", "Agent and Hub identity timestamps differ by more than five minutes", detail=f"estimatedClockAlignmentSeconds={int(alignment)}", remediation="Verify time synchronization on the Agent node and Hub before relying on expiry margins"))
    if bool(failure_at) != bool(failure_code) or (failure_code and failure_code not in allowed_failure_codes):
        findings.append(DoctorFinding("agent.identity.renewal_history", "cluster", "ERROR", "Agent renewal failure metadata is inconsistent", remediation="Preserve this state and use the supported identity recovery workflow"))
    elif failure_code:
        try:
            failure_time = datetime.datetime.fromisoformat(str(failure_at).replace("Z", "+00:00"))
            if failure_time.tzinfo is None:
                raise ValueError("failure timestamp has no timezone")
        except ValueError:
            findings.append(DoctorFinding("agent.identity.renewal_history", "cluster", "ERROR", "Agent renewal failure timestamp is invalid", remediation="Preserve this state and use the supported identity recovery workflow"))
        else:
            findings.append(DoctorFinding("agent.identity.renewal_history", "cluster", "WARN", "A previous Agent identity renewal failure is recorded", detail=f"failureCode={failure_code}; failureAt={failure_time.astimezone(datetime.timezone.utc).isoformat()}", remediation="Verify Hub and relay reachability, then confirm a successful identity rotation before expiry"))
    elif rotated is None and not isinstance(rotated_raw, str):
        findings.append(DoctorFinding("agent.identity.renewal_history", "cluster", "INCOMPLETE", "No successful Agent identity rotation timestamp is recorded", remediation="Use an Agent build that records rotation status; do not infer renewal from connectivity alone"))
    elif rotated is not None:
        findings.append(DoctorFinding("agent.identity.renewal_history", "cluster", "PASS", "Last successful Agent identity rotation is recorded", detail=f"lastRotatedAt={rotated.isoformat()}"))

    if expires is None:
        return findings
    remaining = int((expires - observed).total_seconds())
    if remaining <= 0:
        findings.append(DoctorFinding("agent.identity.expiry", "cluster", "ERROR", "Agent management identity is expired; normal rotation cannot authenticate", detail=f"expiresAt={expires.isoformat()}; remainingSeconds={remaining}", remediation="Use the authorized two-person registration recovery process; do not reuse the expired key or recreate the cluster registration"))
        findings.append(DoctorFinding("agent.identity.recovery", "cluster", "INCOMPLETE", "Recovery eligibility cannot be established from Agent state alone", remediation="Check live recovery prerequisites, protected Lease and fencing through the supported read-only recovery assessment"))
    elif remaining <= window_seconds:
        status = "ERROR" if failure_code else "WARN"
        summary = "Agent identity renewal is due and a renewal failure is recorded" if failure_code else "Agent identity is inside its configured renewal window"
        findings.append(DoctorFinding("agent.identity.expiry", "cluster", status, summary, detail=f"expiresAt={expires.isoformat()}; remainingSeconds={remaining}; renewalWindowSeconds={window_seconds}", remediation="Restore Hub and relay reachability and verify proactive identity rotation before expiry"))
    else:
        findings.append(DoctorFinding("agent.identity.expiry", "cluster", "PASS", "Agent management identity is valid and outside its renewal window", detail=f"expiresAt={expires.isoformat()}; remainingSeconds={remaining}; renewalWindowSeconds={window_seconds}"))
    return findings

def check_cluster_metrics_coverage(target: Sequence[str]) -> List[DoctorFinding]:
    """Report resource-metrics coverage without treating it as cluster connectivity."""
    try:
        nodes_proc = subprocess.run(
            list(target) + ["get", "nodes", "-o", "json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [
            DoctorFinding(
                "cluster.metrics.nodes",
                "cluster",
                "INCOMPLETE",
                "Timed out while enumerating nodes for resource-metrics coverage",
                remediation="Verify Kubernetes API responsiveness and the explicitly selected read-only context",
            )
        ]
    except OSError:
        return [
            DoctorFinding(
                "cluster.metrics.nodes",
                "cluster",
                "INCOMPLETE",
                "Could not start kubectl node enumeration for resource-metrics coverage",
                remediation="Verify kubectl installation and the explicitly selected read-only context",
            )
        ]
    if nodes_proc.returncode != 0:
        return [
            DoctorFinding(
                "cluster.metrics.nodes",
                "cluster",
                "INCOMPLETE",
                "Could not enumerate nodes to assess resource-metrics coverage",
                detail=_redact(nodes_proc.stderr.strip())[:400],
                remediation="Verify read-only node-list permission for the explicitly selected cluster",
            )
        ]
    try:
        node_items = json.loads(nodes_proc.stdout).get("items", [])
        node_names = {
            item.get("metadata", {}).get("name")
            for item in node_items
            if isinstance(item, dict) and isinstance(item.get("metadata", {}).get("name"), str)
        }
    except (json.JSONDecodeError, AttributeError, TypeError):
        node_names = set()
    if not node_names:
        return [
            DoctorFinding(
                "cluster.metrics.nodes",
                "cluster",
                "INCOMPLETE",
                "The selected cluster returned no readable node inventory for metrics coverage",
                remediation="Verify the selected context and read-only node-list permission",
            )
        ]

    try:
        metrics_proc = subprocess.run(
            list(target) + ["top", "nodes", "--no-headers"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return [
            DoctorFinding(
                "cluster.metrics.api",
                "cluster",
                "WARN",
                "Resource Metrics API query timed out or could not start; this does not by itself indicate cluster disconnection",
                remediation="Check metrics-server readiness and authorization, then verify its kubelet target address, TCP 10250 reachability, certificate trust, and the node firewall/CNI path without disabling TLS verification",
            )
        ]
    if metrics_proc.returncode != 0:
        return [
            DoctorFinding(
                "cluster.metrics.api",
                "cluster",
                "WARN",
                "Resource Metrics API is unavailable; this does not by itself indicate cluster disconnection",
                detail=_redact(metrics_proc.stderr.strip())[:400],
                remediation="Check metrics-server readiness and authorization, then verify its kubelet target address, TCP 10250 reachability, certificate trust, and the node firewall/CNI path without disabling TLS verification",
            )
        ]

    sampled_names = {line.split()[0] for line in metrics_proc.stdout.splitlines() if line.split()}
    missing = sorted(node_names - sampled_names)
    if missing:
        safe_names = [name if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", name) else "<redacted>" for name in missing[:20]]
        remaining = len(missing) - len(safe_names)
        detail = "No current resource-metrics sample for: " + ", ".join(safe_names)
        if remaining:
            detail += f"; and {remaining} additional node(s)"
        return [
            DoctorFinding(
                "cluster.metrics.coverage",
                "cluster",
                "WARN",
                f"Resource metrics are missing for {len(missing)} of {len(node_names)} nodes",
                detail=detail,
                remediation="Check metrics-server target selection, kubelet reachability on TCP 10250, certificate trust, and the node firewall/CNI path; keep TLS verification enabled",
            )
        ]
    return [
        DoctorFinding(
            "cluster.metrics.coverage",
            "cluster",
            "PASS",
            f"Resource metrics are available for all {len(node_names)} nodes",
        )
    ]


def write_sanitized_bundle(bundle_dir: Path, report: Dict[str, Any]) -> None:
    """Write a sanitized, checksummed support bundle into a brand-new 0700 directory.

    Refuses existing directories, symlinks, symlink ancestors, and overwrites.
    """
    if bundle_dir.is_symlink():
        raise DoctorBundleError(f"bundle_dir must not be a symlink: {bundle_dir}")
    if bundle_dir.exists():
        raise DoctorBundleError(f"bundle_dir already exists; provide a fresh directory path: {bundle_dir}")
    for anc in (bundle_dir.parent, *bundle_dir.parent.parents):
        if anc.is_symlink():
            raise DoctorBundleError(f"bundle_dir ancestor must not be a symlink: {anc}")
    if not bundle_dir.parent.exists():
        bundle_dir.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.mkdir(bundle_dir, 0o700)

    report_json = _redact(json.dumps(report, indent=2)) + "\n"
    report_path = bundle_dir / "doctor-report.json"
    _atomic_write_file(report_path, report_json, mode=0o600)
    digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
    _atomic_write_file(bundle_dir / "SHA256SUMS", f"{digest}  doctor-report.json\n", mode=0o600)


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
    p.add_argument("--agent-identity-state", type=Path, default=None, help="Read non-secret lifecycle metadata from a protected Agent state file")
    p.add_argument("--kubeconfig", type=Path, default=None, help="Explicit kubeconfig for --cluster")
    p.add_argument("--context", default=None, help="Explicit Kubernetes context for --cluster")
    p.add_argument("--expected-cluster-uid", default=None, help="Expected kube-system namespace UID for --cluster")
    p.add_argument("--cert", dest="certs", action="append", type=Path, default=[], help="PEM cert to inspect under --security")
    p.add_argument("--bundle-dir", type=Path, default=None, help="Fresh directory path for sanitized 0700 support bundle")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_all = not (args.preflight or args.cluster or args.security or args.agent_identity_state is not None)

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
                explicitly_requested=args.preflight,
            )
        )
    if args.cluster:
        findings.extend(
            check_cluster_readonly(
                args.namespace,
                args.offline,
                args.kubeconfig,
                args.context,
                args.expected_cluster_uid,
            )
        )
    if args.agent_identity_state is not None:
        findings.extend(check_agent_identity_state(args.agent_identity_state))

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
    incompletes = sum(1 for f in sanitized if f.status == "INCOMPLETE")
    warns = sum(1 for f in sanitized if f.status == "WARN")
    passes = sum(1 for f in sanitized if f.status == "PASS")

    if errors > 0:
        verdict = "FAIL"
        exit_code = EXIT_FAIL
    elif incompletes > 0:
        verdict = "INCOMPLETE"
        exit_code = EXIT_INCOMPLETE
    else:
        verdict = "PASS"
        exit_code = EXIT_PASS

    report = {
        "tool": "kordex-doctor",
        "readOnly": True,
        "offline": args.offline,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "verdict": verdict,
        "counts": {"pass": passes, "warn": warns, "error": errors, "incomplete": incompletes},
        "findings": [asdict(f) for f in sanitized],
    }

    if args.bundle_dir is not None:
        try:
            write_sanitized_bundle(args.bundle_dir, report)
        except DoctorBundleError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_FAIL

    if args.output == "json":
        print(_redact(json.dumps(report, indent=2)))
    else:
        for f in sanitized:
            print(f"{f.status:10s} [{f.check_id}]: {f.summary}")
            if f.detail:
                print(f"           Detail:      {f.detail}")
            if f.remediation:
                print(f"           Remediation: {f.remediation}")
        print(f"Summary: {verdict} ({passes} passed, {warns} warnings, {errors} errors, {incompletes} incomplete)")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
