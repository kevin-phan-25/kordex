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
import http.client
import json
import os
import pwd
import re
import resource
import shutil
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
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
        root / "usr",
        root / "usr/local",
        root / "usr/local/libexec",
        root / "etc",
        root / "etc/kordex",
        root / "etc/sudoers.d",
        root / "var",
        root / "var/lib",
        root / "var/lib/kordex",
        root / "var/cache",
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


def _read_bearer_token(path: Path) -> str:
    """Read a user-owned, private token file without ever rendering its value."""
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("token file must be an absolute, non-symlink path")
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError("token file must be a regular file owned by the invoking user")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("token file permissions must be 0600 or stricter")
        if info.st_size <= 0 or info.st_size > 16 * 1024:
            raise ValueError("token file has an invalid size")
        raw = os.read(fd, 16 * 1024 + 1)
    finally:
        os.close(fd)
    token = raw.decode("utf-8", errors="strict").strip()
    if not token or any(character.isspace() or ord(character) < 0x20 for character in token):
        raise ValueError("token file must contain one non-empty token")
    return token


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _recovery_api_get(
    api_url: str,
    path: str,
    token: str,
    ca_file: Optional[Path],
) -> Dict[str, Any]:
    parsed = urllib.parse.urlsplit(api_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("API URL must be an HTTPS origin without credentials, query, or fragment")
    if parsed.path not in ("", "/"):
        raise ValueError("API URL must be an HTTPS origin without a path")
    context = ssl.create_default_context()
    if ca_file is not None:
        if not ca_file.is_absolute() or ca_file.is_symlink() or not ca_file.is_file():
            raise ValueError("CA file must be an absolute, regular, non-symlink file")
        context.load_verify_locations(cafile=str(ca_file))
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _NoRedirect()
    )
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(api_url.rstrip("/") + path, headers=headers, method="GET")
    with opener.open(request, timeout=10) as response:
        raw = response.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("API response exceeded the safe size limit")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("API response was not a JSON object")
    return value


def check_agent_certificate(cert_path: Optional[Path], renewal_window_hours: int) -> List[DoctorFinding]:
    if cert_path is None:
        return [DoctorFinding(
            "recovery.agent-certificate", "recovery", "INCOMPLETE",
            "Agent certificate expiry was not inspected",
            remediation="Pass --agent-cert with the Agent client certificate PEM; the certificate is public metadata and no private key is read.",
        )]
    if not cert_path.is_absolute() or cert_path.is_symlink() or not cert_path.is_file() or not os.access(cert_path, os.R_OK):
        return [DoctorFinding(
            "recovery.agent-certificate", "recovery", "ERROR",
            "Agent client certificate path is unavailable or unsafe",
            remediation="Provide an absolute, readable, regular certificate file; never provide a private-key path.",
        )]
    if not shutil.which("openssl"):
        return [DoctorFinding(
            "recovery.agent-certificate", "recovery", "INCOMPLETE",
            "OpenSSL is unavailable, so certificate expiry could not be read",
            remediation="Install OpenSSL or use a supported certificate inspection environment.",
        )]
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-in", str(cert_path), "-noout", "-dates"],
            capture_output=True, text=True, timeout=10, check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return [DoctorFinding(
            "recovery.agent-certificate", "recovery", "INCOMPLETE",
            "OpenSSL could not inspect the Agent certificate",
            remediation="Check local certificate-file readability and OpenSSL availability; do not provide a private key.",
        )]
    if proc.returncode != 0:
        return [DoctorFinding(
            "recovery.agent-certificate", "recovery", "ERROR",
            "Agent certificate is not a readable X.509 PEM certificate",
            remediation="Supply only the Agent client certificate PEM and verify its trust chain separately.",
        )]
    try:
        cert_dates = {}
        for line in proc.stdout.splitlines():
            name, value = line.split("=", 1)
            cert_dates[name] = datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
        not_before = cert_dates["notBefore"]
        expires = cert_dates["notAfter"]
    except (ValueError, KeyError):
        return [DoctorFinding(
            "recovery.agent-certificate", "recovery", "INCOMPLETE",
            "Agent certificate expiry could not be parsed",
            remediation="Inspect the certificate with the supported PKI tooling.",
        )]
    remaining = expires - datetime.datetime.now(datetime.timezone.utc)
    now = datetime.datetime.now(datetime.timezone.utc)
    status = "ERROR" if now < not_before or remaining.total_seconds() <= 0 else ("WARN" if remaining.total_seconds() <= renewal_window_hours * 3600 else "PASS")
    summary = "Agent client certificate is not yet valid" if now < not_before else ("Agent client certificate is expired" if status == "ERROR" else (
        f"Agent client certificate expires within the configured {renewal_window_hours}-hour renewal window"
        if status == "WARN" else "Agent client certificate is outside the configured renewal window"
    ))
    return [DoctorFinding(
        "recovery.agent-certificate", "recovery", status, summary,
        detail=f"Valid from {not_before.isoformat().replace('+00:00', 'Z')} until {expires.isoformat().replace('+00:00', 'Z')}; approximately {max(0, int(remaining.total_seconds() // 3600))} hours remain",
        remediation="Verify proactive renewal telemetry and relay acceptance; renew before expiry. Expiry alone does not revoke the identity.",
    ), DoctorFinding(
        "recovery.agent-certificate-trust", "recovery", "INCOMPLETE",
        "Agent certificate trust-chain and relay acceptance were not verified",
        remediation="Verify certificate chain, cluster mapping, and relay acceptance using the supported authenticated connectivity check.",
    )]


def check_recovery_readiness(
    api_url: Optional[str], token_file: Optional[Path], organization_id: Optional[str],
    cluster_id: Optional[str], ca_file: Optional[Path], cert_path: Optional[Path],
    renewal_window_hours: int, offline: bool = False,
    recovery_id: Optional[str] = None,
    now: Optional[datetime.datetime] = None,
) -> List[DoctorFinding]:
    findings = check_agent_certificate(cert_path, renewal_window_hours)
    if offline:
        findings.append(DoctorFinding(
            "recovery.offline", "recovery", "INCOMPLETE",
            "Offline mode prevented Hub recovery-prerequisite queries",
            remediation="Omit --offline to query the explicitly selected Hub over validated HTTPS; no operation is performed.",
        ))
        return findings
    if not api_url or token_file is None or not organization_id or not cluster_id:
        findings.append(DoctorFinding(
            "recovery.hub-prerequisites", "recovery", "INCOMPLETE",
            "Hub recovery prerequisites were not queried",
            remediation="Provide an HTTPS Hub origin, a private administrator bearer-token file, organization ID, and cluster ID.",
        ))
        findings.extend([
            DoctorFinding("recovery.renewal-telemetry", "recovery", "INCOMPLETE", "Proactive renewal status is not exposed by the read-only recovery APIs", remediation="Check Agent renewal telemetry through the supported operational status view; do not infer renewal success from certificate validity alone."),
            DoctorFinding("recovery.enrollment-token", "recovery", "INCOMPLETE", "Enrollment-token state cannot be queried by the supported read-only API", remediation="An authorized organization administrator or operator can invoke the cancellation endpoint; its result covers unused tokens only and does not establish whether a token was previously consumed."),
        ])
        return findings
    try:
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", organization_id) or not re.fullmatch(r"[0-9a-fA-F-]{36}", cluster_id):
            raise ValueError("organization and cluster IDs must be UUIDs")
        if recovery_id and not re.fullmatch(r"[0-9a-fA-F-]{36}", recovery_id):
            raise ValueError("recovery ID must be a UUID")
        token = _read_bearer_token(token_file)
        base = f"/v1/organizations/{organization_id}/clusters/{cluster_id}"
        health = _recovery_api_get(api_url, "/healthz", "", ca_file)
        if health.get("status") != "ok":
            raise ValueError("Hub health response schema is unsupported")
        findings.append(DoctorFinding(
            "recovery.hub.reachable", "recovery", "PASS",
            "The selected Hub health endpoint is reachable over verified HTTPS from this execution environment",
            remediation="This verifies only the selected Hub endpoint from this host; it does not prove the managed Agent can reach its relay.",
        ))

        cluster_record: Optional[dict[str, Any]] = None
        page_size = 500
        for offset in range(0, 10_000, page_size):
            page = _recovery_api_get(
                api_url,
                f"/v1/organizations/{organization_id}/clusters?limit={page_size}&offset={offset}",
                token, ca_file,
            )
            items = page.get("items")
            if not isinstance(items, list):
                raise ValueError("cluster inventory response schema is unsupported")
            cluster_record = next((item for item in items if isinstance(item, dict) and item.get("id") == cluster_id), None)
            if cluster_record is not None or len(items) < page_size:
                break
        if cluster_record is None:
            findings.append(DoctorFinding(
                "recovery.cluster.inventory", "recovery", "ERROR" if offset == 0 else "INCOMPLETE",
                "The selected cluster was not found in the authorized Hub inventory page(s)",
                remediation="Verify the organization and permanent cluster IDs; no registration or inventory data was modified.",
            ))
        else:
            identity_status = cluster_record.get("agentIdentityStatus", "Unknown")
            renewal_status = cluster_record.get("agentRenewalStatus", "Unknown")
            registration_status = cluster_record.get("registrationLifecycleState", "Unknown")
            if identity_status == "Expired" and renewal_status == "RenewalPending":
                findings.append(DoctorFinding(
                    "recovery.agent_identity", "recovery", "INCOMPLETE",
                    "The communication key expired, but bounded renewal authority remains valid",
                    detail="identityStatus=Expired; renewalStatus=RenewalPending; renewal credentials are not shown.",
                    remediation="Restore the Agent's outbound connection to the Hub. It can renew automatically. Use registration recovery only if the Hub rejects renewal authority.",
                ))
            elif renewal_status == "RenewalRejected":
                findings.append(DoctorFinding(
                    "recovery.agent_identity", "recovery", "ERROR",
                    "The Hub rejected or revoked the Agent's bounded renewal authority",
                    detail="Renewal authority is not accepted; secret material is not shown.",
                    remediation="Use the audited registration-recovery workflow. Do not reuse or extend the rejected renewal credential.",
                ))
            elif identity_status in {"Expired", "Revoked", "NotEnrolled"}:
                findings.append(DoctorFinding(
                    "recovery.agent_identity", "recovery", "ERROR",
                    f"Hub reports the Agent identity as {identity_status.lower()}",
                    detail=f"identityStatus={identity_status}; renewalStatus={renewal_status}; identity expiry and current connectivity are reported separately.",
                    remediation=("The renewal authorization is expired or rejected. Use the audited registration-recovery workflow; never reuse an expired or revoked key."
                                 if renewal_status in {"Expired", "Rejected", "RecoveryRequired"}
                                 else "Use the configured automatic renewal or audited registration-recovery workflow; never reuse an expired or revoked key."),
                ))
            elif identity_status == "Valid":
                findings.append(DoctorFinding(
                    "recovery.agent_identity", "recovery", "PASS",
                    "Hub reports a currently valid Agent identity",
                    detail=f"renewalStatus={renewal_status}",
                ))
            else:
                findings.append(DoctorFinding(
                    "recovery.agent_identity", "recovery", "INCOMPLETE",
                    "Hub cannot determine the Agent identity status",
                    remediation="Inspect Agent registration through the supported recovery view.",
                ))

            if registration_status == "TransferPending":
                findings.append(DoctorFinding(
                    "recovery.hub_transfer", "recovery", "INCOMPLETE",
                    "A Hub authority transfer is pending",
                    remediation="Continue or safely cancel the guided transfer. Keep maintenance disabled until destination authorization and local Operator consent are reconciled.",
                ))

            observed_at = _parse_doctor_time(cluster_record.get("observedAt"))
            heartbeat_at = _parse_doctor_time(cluster_record.get("lastHeartbeatAt"))
            clock = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
            inventory_fresh = observed_at is not None and 0 <= (clock - observed_at).total_seconds() <= 90
            connected = cluster_record.get("connected") is True
            if connected and inventory_fresh:
                findings.append(DoctorFinding(
                    "recovery.inventory", "recovery", "PASS",
                    "Hub has a fresh cluster observation and a currently authenticated Agent heartbeat",
                    detail=f"observedAt={observed_at.isoformat()}; lastHeartbeatAt={heartbeat_at.isoformat() if heartbeat_at else 'unknown'}",
                ))
                findings.append(DoctorFinding(
                    "recovery.agent_transport", "recovery", "PASS",
                    "The Agent-to-Hub reporting path is currently authenticated and fresh",
                ))
            else:
                observed_text = observed_at.isoformat() if observed_at else "never"
                findings.append(DoctorFinding(
                    "recovery.inventory", "recovery", "WARN" if observed_at else "INCOMPLETE",
                    "Hub inventory is stale or absent; retained observations are not current health",
                    detail=f"observedAt={observed_text}; connected={str(connected).lower()}; identityStatus={identity_status}",
                    remediation="Check the Agent's local readiness and configured relay path, restore authenticated reporting, then wait for a fresh inventory. Do not infer healthy nodes from retained history.",
                ))
                findings.append(DoctorFinding(
                    "recovery.agent_transport", "recovery", "INCOMPLETE",
                    "A current Agent-to-Hub report is not available, so relay reachability is unverified",
                    detail="The Hub endpoint is reachable from this host; this check cannot attribute an absent Agent report to its relay, local Agent, or identity without cluster-local Agent diagnostics.",
                    remediation="Use Doctor against the registered cluster or inspect its Agent readiness and relay connection from that cluster's existing administration path.",
                ))

            if cluster_record.get("registrationLifecycleState") == "Recovering" and not recovery_id:
                findings.append(DoctorFinding(
                    "recovery.authorization", "recovery", "INCOMPLETE",
                    "A recovery is pending or authorized, but no recovery ID was supplied for status verification",
                    remediation="Pass --recovery-id from the guided Dashboard review; this check is read-only and cannot approve or execute recovery.",
                ))
            if recovery_id:
                review = _recovery_api_get(
                    api_url,
                    base + "/registration-recoveries/" + recovery_id,
                    token, ca_file,
                )
                recovery = review.get("recovery")
                if not isinstance(recovery, dict) or recovery.get("id") != recovery_id:
                    raise ValueError("recovery review response schema is unsupported")
                state = recovery.get("state")
                state_status = {
                    "PendingApproval": "INCOMPLETE",
                    "Authorized": "WARN",
                    "Applied": "PASS",
                    "Expired": "ERROR",
                    "Rejected": "ERROR",
                    "Cancelled": "ERROR",
                }.get(state, "INCOMPLETE")
                state_summary = {
                    "PendingApproval": "Recovery is waiting for the configured authorized approver",
                    "Authorized": "Recovery is authorized and awaits the cluster-local Operator transfer checks",
                    "Applied": "Recovery is recorded as applied; verify the fresh Agent heartbeat and fencing through live inventory",
                    "Expired": "Recovery authorization expired and cannot be reused",
                    "Rejected": "Recovery was rejected and cannot be reused",
                    "Cancelled": "Recovery was cancelled and cannot be reused",
                }.get(state, "Recovery state is unknown")
                findings.append(DoctorFinding(
                    "recovery.authorization", "recovery", state_status, state_summary,
                    detail=f"state={state}; approval is not inferred from account count or stale evidence.",
                    remediation="Continue only through the guided, audited recovery workflow; fresh evidence and local Operator fencing checks remain mandatory.",
                ))

        key_doc = _recovery_api_get(api_url, base + "/registration-recovery-operator-keys", token, ca_file)
        keys = key_doc.get("items")
        if not isinstance(keys, list):
            raise ValueError("recovery-key response schema is unsupported")
        active = [item for item in keys if isinstance(item, dict) and item.get("state") == "Active"]
        if len(active) == 1:
            findings.append(DoctorFinding(
                "recovery.operator-key", "recovery", "PASS",
                "Exactly one active recovery-operator key is registered",
                detail=f"{len(keys)} key generation record(s) are available; public key material is not displayed.",
            ))
        else:
            findings.append(DoctorFinding(
                "recovery.operator-key", "recovery", "ERROR" if len(active) > 1 else "INCOMPLETE",
                "Recovery-operator key state is missing or ambiguous",
                detail=f"{len(active)} active key record(s) among {len(keys)} total records; key material is not displayed.",
                remediation="Use the supported two-administrator recovery-key lifecycle; do not edit trust records directly.",
            ))
        membership_items: List[dict[str, Any]] = []
        memberships_complete = True
        for offset in range(0, 500, 100):
            page = _recovery_api_get(
                api_url,
                f"/v1/organizations/{organization_id}/memberships?limit=100&offset={offset}",
                token, ca_file,
            )
            items = page.get("items")
            if not isinstance(items, list):
                raise ValueError("membership response schema is unsupported")
            membership_items.extend(item for item in items if isinstance(item, dict))
            if len(items) < 100:
                break
            if offset == 400:
                memberships_complete = False
        admins = {item.get("subject") for item in membership_items if item.get("role") == "administrator" and isinstance(item.get("subject"), str)}
        approvers = {item.get("subject") for item in membership_items if item.get("role") == "approver" and isinstance(item.get("subject"), str)}
        findings.append(DoctorFinding(
            "recovery.admin-quorum", "recovery", "WARN" if len(admins) >= 2 else "INCOMPLETE",
            f"{'At least ' if not memberships_complete else ''}{len(admins)} distinct administrator account(s) are configured; human independence is unverified",
            remediation="Confirm two genuinely distinct, available human organization administrators before a recovery-key rotation. Account count alone does not prove two-person independence.",
        ))
        findings.append(DoctorFinding(
            "recovery.separate-approver", "recovery", "WARN" if approvers else "INCOMPLETE",
            "Approver-role account presence is visible; separate human approval is not established by account configuration",
            detail=f"{len(approvers)} approver-role account(s) configured; approver role does not replace the two-administrator key-rotation quorum.",
            remediation="Use a distinct human approver for recovery authorization and two distinct human administrators for key rotation.",
        ))
        findings.extend([
            DoctorFinding("recovery.renewal-telemetry", "recovery", "INCOMPLETE", "Proactive renewal status is not exposed by the read-only recovery APIs", remediation="Check Agent renewal telemetry through the supported operational status view; do not infer renewal success from certificate validity alone."),
            DoctorFinding("recovery.enrollment-token", "recovery", "INCOMPLETE", "Enrollment-token state cannot be queried by the supported read-only API", remediation="An authorized organization administrator or operator can invoke the cancellation endpoint; its result covers unused tokens only and does not establish whether a token was previously consumed."),
        ])
    except (
        OSError, UnicodeError, ValueError, urllib.error.URLError,
        urllib.error.HTTPError, TimeoutError, json.JSONDecodeError,
        http.client.HTTPException,
    ) as exc:
        # Deliberately omit exception text: HTTP errors and parsing context may carry
        # request or response data. Only disclose the failure class.
        tls_verification_error = isinstance(exc, ssl.SSLError) or (
            isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ssl.SSLError)
        )
        invalid_input = isinstance(exc, ValueError)
        local_prerequisite_error = isinstance(exc, OSError) and not isinstance(
            exc, (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException)
        )
        status = "ERROR" if (
            isinstance(exc, urllib.error.HTTPError)
            or tls_verification_error
            or invalid_input
            or local_prerequisite_error
        ) else "INCOMPLETE"
        check_id, summary, remediation = _classify_recovery_failure(exc, tls_verification_error)
        findings.append(DoctorFinding(
            check_id, "recovery", status, summary,
            detail=f"Failure type: {type(exc).__name__}; response bodies and credentials were suppressed.",
            remediation=remediation,
        ))
    return findings


def _parse_doctor_time(value: Any) -> Optional[datetime.datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(datetime.timezone.utc)


def _classify_recovery_failure(exc: Exception, tls_verification_error: bool) -> tuple[str, str, str]:
    if tls_verification_error:
        return (
            "recovery.hub.tls", "Hub TLS verification failed",
            "Verify the Hub hostname, certificate validity, and configured CA. Never disable TLS verification.",
        )
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 401:
            return "recovery.hub.authentication", "Hub rejected the administrator authentication", "Complete the genuine OIDC/MFA sign-in and provide an authorized short-lived diagnostic token."
        if exc.code == 403:
            return "recovery.hub.authorization", "The authenticated user lacks permission to inspect recovery state", "Use an organization-authorized viewer or administrator; do not broaden roles for diagnostics."
        if exc.code == 503:
            return "recovery.hub.unavailable", "The Hub API is reachable but not ready", "Restore Hub API and storage readiness before checking Agent recovery."
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, ssl.SSLError):
            return "recovery.hub.tls", "Hub TLS verification failed", "Verify the Hub hostname, certificate validity, and configured CA. Never disable TLS verification."
        if isinstance(reason, (TimeoutError, ConnectionError, OSError)):
            return "recovery.hub.unreachable", "The selected Hub endpoint is unreachable from this execution environment", "Check the existing private route, DNS, proxy, or approved tunnel from the Agent environment; do not expose administrative services publicly."
    if isinstance(exc, (TimeoutError, ConnectionError, http.client.HTTPException)):
        return "recovery.hub.unreachable", "The selected Hub endpoint is unreachable or closed the connection", "Check the existing private route, DNS, proxy, or approved tunnel from the Agent environment."
    return (
        "recovery.hub-prerequisites", "Could not verify Hub recovery prerequisites using the supported read-only API",
        "Check HTTPS trust, administrator read permissions, API version, and the private token file without sharing credential contents.",
    )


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
    # Check the selected name before any API request. This avoids presenting a
    # laptop-local missing context as a cluster outage and never prints kubeconfig
    # contents or credential material.
    try:
        contexts = subprocess.run(
            ["kubectl", "--kubeconfig", str(kubeconfig), "config", "get-contexts", "-o", "name"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        findings.append(DoctorFinding("cluster.kubeconfig", "cluster", "ERROR", "kubectl timed out while reading kubeconfig context names", remediation="Check the local kubeconfig file and kubectl process; no Kubernetes API request was made."))
        return findings
    except OSError as exc:
        findings.append(DoctorFinding("cluster.kubectl", "cluster", "ERROR", "kubectl could not read the selected kubeconfig", detail=f"Failure type: {type(exc).__name__}", remediation="Verify kubectl installation and the selected kubeconfig path."))
        return findings
    if contexts.returncode != 0:
        findings.append(DoctorFinding(
            "cluster.kubeconfig", "cluster", "ERROR",
            "The selected kubeconfig could not be read safely by kubectl",
            detail=_redact(contexts.stderr.strip()),
            remediation="Verify the explicit kubeconfig file and permissions; do not copy credentials into support output.",
        ))
        return findings
    if context not in {line.strip() for line in contexts.stdout.splitlines() if line.strip()}:
        findings.append(DoctorFinding(
            "cluster.context_missing", "cluster", "ERROR",
            f"Kubeconfig context {context!r} is not present in the selected file",
            remediation="Select the kubeconfig that owns this context or specify its exact context name. This does not indicate that the remote cluster or its Agent is down.",
        ))
        return findings

    try:
        identity = subprocess.run(
            target + ["get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        identity = subprocess.CompletedProcess(target, 1, stdout="", stderr="context deadline exceeded")
    except OSError as exc:
        identity = subprocess.CompletedProcess(target, 127, stdout="", stderr=f"kubectl could not start ({type(exc).__name__})")
    if identity.returncode != 0:
        check_id, summary, remediation = _classify_kubectl_failure(identity.stderr, "identity")
        findings.append(
            DoctorFinding(
                check_id,
                "cluster",
                "ERROR",
                summary,
                detail=_redact(identity.stderr.strip()),
                remediation=remediation,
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

    try:
        proc = subprocess.run(
            target + ["get", "pods,leases,networkpolicies", "-n", namespace, "-o", "name"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        proc = subprocess.CompletedProcess(target, 1, stdout="", stderr="context deadline exceeded")
    except OSError as exc:
        proc = subprocess.CompletedProcess(target, 127, stdout="", stderr=f"kubectl could not start ({type(exc).__name__})")
    if proc.returncode != 0:
        check_id, summary, remediation = _classify_kubectl_failure(proc.stderr, "namespace")
        findings.append(
            DoctorFinding(
                check_id,
                "cluster",
                "ERROR",
                summary.format(namespace=namespace),
                detail=_redact(proc.stderr.strip()),
                remediation=remediation,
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


def _classify_kubectl_failure(stderr: str, stage: str) -> tuple[str, str, str]:
    """Map common kubectl failures to actionable categories without echoing secrets."""
    message = stderr.lower()
    if any(marker in message for marker in (
        "context does not exist", "context not found", "no context exists",
        "cannot find context",
    )) or ("context" in message and "does not exist" in message):
        return (
            "cluster.context_missing",
            "The requested kubeconfig context is missing",
            "Use the existing kubeconfig file that contains the exact context name, or select an existing context. Do not infer cluster health from a laptop context lookup.",
        )
    if any(marker in message for marker in (
        "x509:", "certificate signed by unknown authority", "certificate has expired",
        "certificate is valid for", "tls: failed to verify certificate", "remote error: tls",
    )):
        return (
            "cluster.api.tls",
            "Kubernetes API TLS verification failed",
            "Verify the API server certificate hostname, validity, and trusted CA in the selected kubeconfig; keep TLS verification enabled.",
        )
    if any(marker in message for marker in (
        "unable to connect to the server", "context deadline exceeded", "i/o timeout",
        "connection refused", "no route to host", "network is unreachable", "dial tcp",
        "connection timed out", "operation timed out",
    )):
        return (
            "cluster.api.unreachable",
            "Kubernetes API is unreachable from this execution environment",
            "Check the existing private route, VPN, SSH/IAP tunnel, firewall, or API endpoint from the Agent environment. A missing laptop route does not establish that the registered Agent is disconnected.",
        )
    if any(marker in message for marker in (
        "unauthorized", "forbidden", "authentication required", "you must be logged in",
    )):
        return (
            "cluster.api.authorization",
            "Kubernetes API was reached but the selected identity lacks the required read permission",
            "Use an authorized read-only Kubernetes identity for the selected context; do not broaden KORDEX Agent RBAC to fix an administrator kubeconfig issue.",
        )
    if "kubectl could not start" in message:
        return (
            "cluster.kubectl", "kubectl could not start the selected cluster check",
            "Verify the kubectl executable and local permissions; no Kubernetes API response was received.",
        )
    if stage == "namespace":
        return (
            "cluster.api", "Could not inspect the requested namespace through Kubernetes",
            "Verify the namespace name and read-only RBAC permissions for the selected context.",
        )
    return (
        "cluster.identity", "Could not verify the selected Kubernetes cluster identity",
        "Verify the explicit kubeconfig and context and retry before using cluster-specific instructions.",
    )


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
    allowed_failure_codes = {"hub_unavailable", "identity_expired", "identity_rejected", "rotation_rejected", "rotation_unavailable", "renewal_rejected"}
    renewal_trust_expires: Optional[datetime.datetime] = None
    renewal_trust_raw = data.get("renewalTrustExpiresAt")
    if isinstance(renewal_trust_raw, str):
        try:
            renewal_trust_expires = datetime.datetime.fromisoformat(renewal_trust_raw.replace("Z", "+00:00"))
            if renewal_trust_expires.tzinfo is None:
                raise ValueError("renewal trust expiry has no timezone")
            renewal_trust_expires = renewal_trust_expires.astimezone(datetime.timezone.utc)
        except ValueError:
            findings.append(DoctorFinding("agent.identity.renewal_authority", "cluster", "ERROR", "Agent renewal-authority expiry metadata is invalid", remediation="Preserve the protected Agent state and use the supported recovery assessment; do not copy or edit key material"))
            renewal_trust_expires = None
    if renewal_trust_expires is not None:
        if data.get("identityLastRenewalFailureCode") == "renewal_rejected":
            findings.append(DoctorFinding("agent.identity.renewal_authority", "cluster", "ERROR", "The Hub rejected the Agent's renewal authority", detail=f"local expiry metadata remains through {renewal_trust_expires.isoformat()}; the Hub's rejection takes precedence", remediation="Use the audited registration-recovery workflow. Do not retry or extend a renewal credential the Hub has rejected."))
        elif renewal_trust_expires > observed:
            findings.append(DoctorFinding("agent.identity.renewal_authority", "cluster", "PASS", "Bounded Agent renewal authority remains valid", detail=f"renewalTrustExpiresAt={renewal_trust_expires.isoformat()}", remediation="Keep the Agent able to reach its configured Hub so it can rotate this authority before expiry"))
        else:
            findings.append(DoctorFinding("agent.identity.renewal_authority", "cluster", "ERROR", "Bounded Agent renewal authority has expired", detail=f"renewalTrustExpiresAt={renewal_trust_expires.isoformat()}", remediation="Use the audited registration-recovery workflow. Expired or revoked renewal credentials cannot be reused."))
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
    if remaining <= 0 and renewal_trust_expires is not None and renewal_trust_expires > observed and data.get("identityLastRenewalFailureCode") != "renewal_rejected":
        findings.append(DoctorFinding("agent.identity.expiry", "cluster", "INCOMPLETE", "Communication identity expired; bounded renewal authority is still valid", detail=f"expiresAt={expires.isoformat()}; remainingSeconds={remaining}", remediation="Restore the Agent's outbound connection to the Hub. It can renew automatically while the separate renewal authority remains valid; use registration recovery only if the Hub rejects that authority."))
    elif remaining <= 0:
        findings.append(DoctorFinding("agent.identity.expiry", "cluster", "ERROR", "Agent management identity is expired; normal rotation cannot authenticate", detail=f"expiresAt={expires.isoformat()}; remainingSeconds={remaining}", remediation="Use the authorized two-person registration recovery process; do not reuse the expired key or recreate the cluster registration"))
        findings.append(DoctorFinding("agent.identity.recovery", "cluster", "INCOMPLETE", "Recovery eligibility cannot be established from Agent state alone", remediation="Check live recovery prerequisites, protected Lease and fencing through the supported read-only recovery assessment"))
    elif remaining <= window_seconds:
        status = "ERROR" if failure_code else "WARN"
        summary = "Agent identity renewal is due and a renewal failure is recorded" if failure_code else "Agent identity is inside its configured renewal window"
        findings.append(DoctorFinding("agent.identity.expiry", "cluster", status, summary, detail=f"expiresAt={expires.isoformat()}; remainingSeconds={remaining}; renewalWindowSeconds={window_seconds}", remediation="Restore Hub and relay reachability and verify proactive identity rotation before expiry"))
    else:
        findings.append(DoctorFinding("agent.identity.expiry", "cluster", "PASS", "Agent management identity is valid and outside its renewal window", detail=f"expiresAt={expires.isoformat()}; remainingSeconds={remaining}; renewalWindowSeconds={window_seconds}"))
    if data.get("identityLastRenewalFailureCode") == "renewal_rejected" and not any(item.check_id == "agent.identity.recovery" for item in findings):
        findings.append(DoctorFinding("agent.identity.recovery", "cluster", "INCOMPLETE", "The Hub rejected renewal authorization; recovery eligibility has not been checked", remediation="Check the protected Lease, active authority, and fencing through the supported recovery assessment before requesting authorization"))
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
    p.add_argument("--recovery-readiness", action="store_true", help="Read-only Agent certificate and Hub recovery-prerequisite checks")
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
    p.add_argument("--agent-cert", type=Path, default=None, help="Agent client certificate PEM to inspect under --recovery-readiness (never a private key)")
    p.add_argument("--renewal-window-hours", type=int, default=168, help="Certificate expiry warning window for --recovery-readiness (default: 168)")
    p.add_argument("--api-url", default=None, help="HTTPS Hub origin for --recovery-readiness; normal TLS verification is always enabled")
    p.add_argument("--token-file", type=Path, default=None, help="0600-or-stricter administrator bearer token file; its contents are never displayed")
    p.add_argument("--api-ca", type=Path, default=None, help="Optional CA bundle for private Hub PKI under --recovery-readiness")
    p.add_argument("--organization-id", default=None, help="Organization UUID for --recovery-readiness")
    p.add_argument("--cluster-id", default=None, help="Cluster UUID for --recovery-readiness")
    p.add_argument("--recovery-id", default=None, help="Optional recovery UUID whose approval/transfer state should be read under --recovery-readiness")
    p.add_argument("--bundle-dir", type=Path, default=None, help="Fresh directory path for sanitized 0700 support bundle")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_all = not (
        args.preflight
        or args.cluster
        or args.security
        or args.host_executor
        or args.recovery_readiness
        or args.recovery_id
        or args.agent_identity_state is not None
    )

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
    if args.recovery_readiness:
        if args.renewal_window_hours < 1 or args.renewal_window_hours > 8760:
            parser.error("--renewal-window-hours must be between 1 and 8760")
        findings.extend(check_recovery_readiness(
            args.api_url, args.token_file, args.organization_id, args.cluster_id,
            args.api_ca, args.agent_cert, args.renewal_window_hours, args.offline,
            recovery_id=args.recovery_id,
        ))
    if args.agent_identity_state is not None:
        findings.extend(check_agent_identity_state(args.agent_identity_state))
    if args.recovery_id and not args.recovery_readiness:
        parser.error("--recovery-id requires --recovery-readiness")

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
