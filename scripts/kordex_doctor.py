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
import pwd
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

try:
    from scripts import kordex_host_executor_config as host_executor_config
except ImportError:
    try:
        import kordex_host_executor_config as host_executor_config  # type: ignore[no-redef]
    except ImportError:
        host_executor_config = None  # type: ignore[assignment]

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


def check_host_executor_profile(
    root: Path = Path("/"),
    expected_uid: int = 0,
    account_name: str = "kordex-maintenance",
) -> List[DoctorFinding]:
    """Read-only check of the installed restricted Debian execution profile.

    The function never displays profile values or reads SSH credential files.
    `root` and `expected_uid` are injectable for isolated filesystem tests.
    """
    findings: List[DoctorFinding] = []
    paths = {
        "helper": (root / "usr/local/libexec/kordex-host-executor", 0o755, "file"),
        "config": (root / "etc/kordex/host-executor.json", 0o600, "file"),
        "sudoers": (root / "etc/sudoers.d/kordex-host-executor", 0o440, "file"),
        "state": (root / "var/lib/kordex/host-executor", 0o700, "dir"),
        "markers": (root / "var/lib/kordex/operations", 0o700, "dir"),
        "artifacts": (root / "var/cache/kordex/artifacts", 0o755, "dir"),
    }
    parent_paths = (
        root / "usr/local/libexec",
        root / "etc/kordex",
        root / "etc/sudoers.d",
        root / "var/lib/kordex",
        root / "var/cache/kordex",
    )
    unsafe_parent = False
    for parent in parent_paths:
        try:
            info = parent.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid or stat.S_IMODE(info.st_mode) & 0o022:
            unsafe_parent = True
            findings.append(DoctorFinding(
                "host.executor.parent-path", "host", "ERROR",
                "A parent directory for restricted host-executor files is writable or has unsafe ownership/type",
                remediation="Use root-owned non-symlink directories that are not group- or world-writable; preserve existing state while repairing.",
            ))
    existing = 0
    unsafe = False
    for name, (path, mode, kind) in paths.items():
        check_name = "artifacts-directory" if name == "artifacts" else name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            unsafe = True
            findings.append(DoctorFinding(
                f"host.executor.{check_name}", "host", "ERROR",
                f"Could not inspect the restricted host-executor {name} path",
                remediation="Check the host profile path and administrator access; do not relax its permissions.",
            ))
            continue
        existing += 1
        if stat.S_ISLNK(info.st_mode):
            unsafe = True
            findings.append(DoctorFinding(
                f"host.executor.{check_name}", "host", "ERROR",
                f"Restricted host-executor {name} path is a symlink",
                remediation="Replace it through the explicit administrator installation workflow after reviewing the target.",
            ))
            continue
        is_expected_type = stat.S_ISREG(info.st_mode) if kind == "file" else stat.S_ISDIR(info.st_mode)
        if not is_expected_type or info.st_uid != expected_uid or stat.S_IMODE(info.st_mode) != mode:
            unsafe = True
            findings.append(DoctorFinding(
                f"host.executor.{check_name}", "host", "ERROR",
                f"Restricted host-executor {name} ownership, type, or mode is unsafe",
                remediation=f"Require a root-owned {kind} with mode {mode:04o}; inspect and repair it using the administrator installation procedure.",
            ))
            continue
        if name == "helper" and not (info.st_mode & 0o111):
            unsafe = True
            findings.append(DoctorFinding(
                "host.executor.helper", "host", "ERROR",
                "Restricted host-executor helper is not executable",
                remediation="Reinstall the reviewed helper with the documented root-owned mode.",
            ))
            continue
        findings.append(DoctorFinding(
            f"host.executor.{check_name}", "host", "PASS",
            f"Restricted host-executor {name} metadata matches the required ownership and mode",
        ))

    if existing == 0:
        return [DoctorFinding(
            "host.executor.installation", "host", "INCOMPLETE",
            "Restricted host execution is not installed on this node",
            remediation="If host execution is required, obtain explicit administrator authorization and use the reviewed offline installer. Discovery does not install privileged components.",
        )]
    if existing != len(paths):
        findings.append(DoctorFinding(
            "host.executor.installation", "host", "ERROR",
            "Restricted host-executor installation is incomplete",
            remediation="Review all required helper, config, sudoers, state, marker, and artifact paths before enabling host execution.",
        ))
        return findings
    if unsafe or unsafe_parent:
        return findings

    config_path = paths["config"][0]
    try:
        if host_executor_config is None:
            raise RuntimeError("shared validator unavailable")
        pin_count, key_count = host_executor_config.validate_profile_file(config_path)
        pins = host_executor_config.profile_artifact_pins(config_path)
    except Exception:
        findings.append(DoctorFinding(
            "host.executor.config", "host", "ERROR",
            "Restricted host-executor profile is malformed or unreadable",
            remediation="Revalidate the profile with the packaged shared validator and reinstall only after an administrator reviews its authority bindings.",
        ))
        return findings
    findings.append(DoctorFinding(
        "host.executor.config", "host", "PASS",
        "Restricted host-executor profile schema and public-key fingerprints are valid",
        detail=f"{pin_count} package pin(s), {key_count} trusted public key(s); values are not displayed",
    ))

    artifact_root = paths["artifacts"][0]
    bytes_hashed = 0
    artifact_errors = False
    artifact_incomplete = False
    max_hash_bytes = 4 * 1024 * 1024 * 1024
    for _package, _version, digest in pins:
        artifact_path = artifact_root / f"{digest}.deb"
        try:
            fd = os.open(artifact_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            artifact_incomplete = True
            continue
        except OSError:
            artifact_errors = True
            continue
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid or stat.S_IMODE(info.st_mode) != 0o644:
                artifact_errors = True
                continue
            if bytes_hashed + info.st_size > max_hash_bytes:
                artifact_incomplete = True
                continue
            digest_check = hashlib.sha256()
            while True:
                block = os.read(fd, 1024 * 1024)
                if not block:
                    break
                bytes_hashed += len(block)
                digest_check.update(block)
            if digest_check.hexdigest() != digest:
                artifact_errors = True
        finally:
            os.close(fd)
    if artifact_errors:
        findings.append(DoctorFinding(
            "host.executor.artifacts", "host", "ERROR",
            "A staged package artifact is unsafe or does not match its root-approved digest",
            remediation="Remove only after preserving evidence; restage the exact administrator-approved package artifact and verify its signed repository provenance.",
        ))
    elif artifact_incomplete:
        findings.append(DoctorFinding(
            "host.executor.artifacts", "host", "INCOMPLETE",
            "One or more approved package artifacts are missing or exceed Doctor's bounded hashing budget",
            remediation="Stage each exact pinned artifact using the administrator workflow; hash larger artifacts with the approved offline verifier.",
        ))
    else:
        findings.append(DoctorFinding(
            "host.executor.artifacts", "host", "PASS",
            f"All {len(pins)} staged package artifacts match their approved SHA-256 pins",
        ))

    sudoers_path = paths["sudoers"][0]
    try:
        fd = os.open(sudoers_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 8192:
                raise OSError("unsafe sudoers type or size")
            raw = os.read(fd, 8193).decode("utf-8")
        finally:
            os.close(fd)
        active_lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    except (OSError, UnicodeError):
        active_lines = []
    expected_lines = [
        f"Defaults:{account_name} !setenv",
        f'{account_name} ALL=(root) NOPASSWD: /usr/local/libexec/kordex-host-executor ""',
    ]
    if sorted(active_lines) != sorted(expected_lines):
        findings.append(DoctorFinding(
            "host.executor.sudoers-rule", "host", "ERROR",
            "Sudoers contains a missing or broader-than-approved host-executor rule",
            remediation="Restrict the service account to the fixed no-argument helper; remove shell, interpreter, package-manager, and wildcard grants.",
        ))
        return findings
    findings.append(DoctorFinding(
        "host.executor.sudoers-rule", "host", "PASS",
        "Maintenance account is limited to the fixed no-argument helper",
    ))
    if not shutil.which("visudo"):
        findings.append(DoctorFinding(
            "host.executor.sudoers-syntax", "host", "INCOMPLETE",
            "visudo is unavailable, so the restricted sudoers file could not be syntax-checked",
            remediation="Install the platform sudo package and run visudo validation before enabling host execution.",
        ))
    else:
        try:
            check = subprocess.run(
                [shutil.which("visudo") or "visudo", "-cf", str(sudoers_path)],
                capture_output=True, text=True, timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            check = None
        if check is None or check.returncode != 0:
            findings.append(DoctorFinding(
                "host.executor.sudoers-syntax", "host", "ERROR",
                "Restricted host-executor sudoers syntax validation failed",
                remediation="Correct the file with visudo; do not enable host execution while validation fails.",
            ))
        else:
            findings.append(DoctorFinding(
                "host.executor.sudoers-syntax", "host", "PASS",
                "Restricted host-executor sudoers syntax is valid",
            ))

    try:
        service = pwd.getpwnam(account_name)
        supplementary = os.getgrouplist(account_name, service.pw_gid)
        account_ok = (
            service.pw_uid != 0
            and supplementary == [service.pw_gid]
            and service.pw_shell in ("/bin/sh", "/bin/bash")
        )
    except (KeyError, OSError):
        account_ok = False
    if account_ok:
        findings.append(DoctorFinding(
            "host.executor.service-account", "host", "PASS",
            "Maintenance SSH account is non-root with no supplementary groups",
        ))
    else:
        findings.append(DoctorFinding(
            "host.executor.service-account", "host", "ERROR",
            "Maintenance SSH account is missing or has unsafe identity/group settings",
            remediation="Provision the dedicated non-root account with no supplementary groups; never use root SSH.",
        ))

    findings.append(DoctorFinding(
        "host.executor.ssh-credentials", "host", "INCOMPLETE",
        "SSH credential and pinned known-hosts verification are managed by the Operator and were not inspected",
        remediation="Verify the configured credential Secret reference and pinned known_hosts using the explicit cluster-target checks; Doctor does not read Secret data.",
    ))
    findings.append(DoctorFinding(
        "host.executor.package-provenance", "host", "INCOMPLETE",
        "Artifact SHA-256 pins do not prove Debian repository-signature provenance",
        remediation="Before each campaign, verify the package against authenticated Debian signed repository metadata and retain that evidence with the operation.",
    ))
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
    p.add_argument("--host-executor", action="store_true", help="Read-only check of a locally installed restricted Debian host-executor profile")
    p.add_argument("--output", choices=("text", "json"), default="text", help="Output format (default: text)")
    p.add_argument("--package-dir", type=Path, default=None, help="Extracted KORDEX package directory for --preflight")
    p.add_argument("--overlay-dir", type=Path, default=None, help="Overlay directory for --preflight")
    p.add_argument("--expected-registry", default=None, help="Expected private registry host[:port]")
    p.add_argument("--registry-url", default=None, help="Live registry URL (skipped under --offline)")
    p.add_argument("--oidc-issuer", default=None, help="Live OIDC issuer URL (skipped under --offline)")
    p.add_argument("--postgres-endpoint", default=None, help="Live PostgreSQL host:port (skipped under --offline)")
    p.add_argument("--namespace", default="kordex-system", help="Kubernetes namespace for --cluster")
    p.add_argument("--kubeconfig", type=Path, default=None, help="Explicit kubeconfig for --cluster")
    p.add_argument("--context", default=None, help="Explicit Kubernetes context for --cluster")
    p.add_argument("--expected-cluster-uid", default=None, help="Expected kube-system namespace UID for --cluster")
    p.add_argument("--cert", dest="certs", action="append", type=Path, default=[], help="PEM cert to inspect under --security")
    p.add_argument("--bundle-dir", type=Path, default=None, help="Fresh directory path for sanitized 0700 support bundle")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_all = not (args.preflight or args.cluster or args.security or args.host_executor)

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
    if args.host_executor:
        findings.extend(check_host_executor_profile())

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
