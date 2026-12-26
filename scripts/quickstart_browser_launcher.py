"""Build the isolated real-browser launcher used by the Quickstart journey."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
from html.parser import HTMLParser
import os
import re
import shlex
import shutil
import ssl
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def nss_ca_trust_evidence(nss_database: Path, ca_file: Path, *, nickname: str) -> dict[str, object]:
    """Verify the expected CA certificate and trust attributes in Chromium's NSS database."""
    try:
        expected_pem = ca_file.read_text(encoding="ascii")
        expected_der = ssl.PEM_cert_to_DER_cert(expected_pem)
        listing = subprocess.run(
            ["certutil", "-L", "-d", f"sql:{nss_database}"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if listing.returncode != 0:
            return {"verified": False, "failureClass": "nss_list_failed"}
        trust_flags = None
        for line in listing.stdout.splitlines():
            suffix = line[len(nickname):] if line.startswith(nickname) else ""
            if suffix.startswith(" "):
                fields = suffix.split()
                if len(fields) == 1:
                    trust_flags = fields[-1]
                    break
        exported = subprocess.run(
            ["certutil", "-L", "-d", f"sql:{nss_database}", "-n", nickname, "-a"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if exported.returncode != 0:
            return {"verified": False, "failureClass": "nss_export_failed"}
        pem_match = re.search(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            exported.stdout, re.DOTALL,
        )
        if pem_match is None:
            return {"verified": False, "failureClass": "nss_certificate_missing"}
        imported_der = ssl.PEM_cert_to_DER_cert(pem_match.group(0))
        expected_digest = hashlib.sha256(expected_der).hexdigest()
        imported_digest = hashlib.sha256(imported_der).hexdigest()
        return {
            "verified": trust_flags == "C,," and expected_digest == imported_digest,
            "trustFlags": trust_flags if trust_flags in {"C,,", "P,,", "u,u,u", ",,"} else "other",
            "expectedCertificateSha256": expected_digest,
            "importedCertificateSha256": imported_digest,
            "certificateMatches": expected_digest == imported_digest,
        }
    except (OSError, UnicodeError, ssl.SSLError, subprocess.TimeoutExpired, ValueError):
        return {"verified": False, "failureClass": "nss_verification_failed"}


def chromium_process_identity(
    *, expected_executable: str, profile: Path, expected_home: Path,
    port: int = 9222, proc_root: Path = Path("/proc"),
) -> dict[str, object]:
    """Identify the process serving the loopback CDP socket without persisting its arguments or environment."""
    if type(port) is not int or not 1 <= port <= 65535:
        return {"verified": False, "failureClass": "invalid_port"}
    expected_exe = Path(expected_executable).resolve()
    expected_profile = profile.resolve()
    expected_home = expected_home.resolve()
    try:
        port_hex = format(port, "04X")
        inodes: set[str] = set()
        rows = (proc_root / "net/tcp").read_text(encoding="ascii").splitlines()[1:]
        for row in rows:
            fields = row.split()
            if len(fields) > 9 and fields[1] == f"0100007F:{port_hex}" and fields[3] == "0A":
                inodes.add(fields[9])
        if not inodes:
            return {"verified": False, "failureClass": "listener_missing", "port": port}
        owners: set[int] = set()
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                for fd in (entry / "fd").iterdir():
                    try:
                        target = os.readlink(fd)
                    except OSError:
                        continue
                    if target.startswith("socket:[") and target[8:-1] in inodes:
                        owners.add(int(entry.name))
                        break
            except (OSError, PermissionError):
                continue
        if len(owners) != 1:
            return {"verified": False, "failureClass": "listener_owner_ambiguous", "port": port,
                    "listenerOwnerCount": len(owners)}
        pid = owners.pop()
        process = proc_root / str(pid)
        executable = (process / "exe").resolve(strict=True)
        arguments = [value.decode("utf-8", "replace") for value in
                     (process / "cmdline").read_bytes().split(b"\0") if value]
        profile_arg = "--user-data-dir=" + str(expected_profile)
        profile_matches = profile_arg in arguments or bool(
            re.search(r"(?:^|\s)" + re.escape(profile_arg) + r"(?=\s|$)", " ".join(arguments))
        )
        certificate_bypass_flags = (
            "--ignore-certificate-errors", "--ignore-certificate-errors-spki-list",
            "--allow-insecure-localhost", "--ignore-urlfetcher-cert-requests",
        )
        tls_bypass_flags_absent = not any(
            argument.split("=", 1)[0] in certificate_bypass_flags for argument in arguments
        )
        environment = (process / "environ").read_bytes().split(b"\0")
        home_value = next((item[5:].decode("utf-8", "replace") for item in environment
                           if item.startswith(b"HOME=")), None)
        home_matches = home_value is not None and Path(home_value).resolve() == expected_home
        status = (process / "status").read_text(encoding="ascii", errors="replace")
        uid = re.search(r"^Uid:\s+(\d+)\s+(\d+)", status, re.MULTILINE)
        gid = re.search(r"^Gid:\s+(\d+)\s+(\d+)", status, re.MULTILINE)
        parent = re.search(r"^PPid:\s+(\d+)", status, re.MULTILINE)
        executable_matches = executable == expected_exe
        if not (executable_matches and profile_matches and home_matches and tls_bypass_flags_absent
                and uid and gid and parent):
            return {
                "verified": False, "failureClass": "process_binding_mismatch", "pid": pid,
                "executableMatches": executable_matches, "profileMatches": profile_matches,
                "homeMatches": home_matches, "tlsBypassFlagsAbsent": tls_bypass_flags_absent,
                "port": port,
            }
        digest = hashlib.sha256()
        with executable.open("rb") as binary:
            for chunk in iter(lambda: binary.read(1024 * 1024), b""):
                digest.update(chunk)
        return {
            "verified": True, "pid": pid, "parentPid": int(parent.group(1)),
            "effectiveUid": int(uid.group(2)), "effectiveGid": int(gid.group(2)),
            "executableName": executable.name, "executableSha256": digest.hexdigest(),
            "profileFingerprint": hashlib.sha256(str(expected_profile).encode()).hexdigest(),
            "homeFingerprint": hashlib.sha256(str(expected_home).encode()).hexdigest(),
            "cdpAddress": "127.0.0.1", "cdpPort": port,
            "executableMatches": True, "profileMatches": True, "homeMatches": True,
            "tlsBypassFlagsAbsent": True,
        }
    except (OSError, UnicodeError, ValueError, PermissionError):
        return {"verified": False, "failureClass": "process_inspection_failed", "port": port}


def safe_browser_route(url: str) -> str:
    """Keep only a URL's scheme, host, port and path for test diagnostics."""
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or "unknown"
        if ":" in host:
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme}://{host}{port}{parsed.path}"
    except ValueError:
        return "invalid-url"


def safe_correlation_id(value: object) -> str | None:
    """Retain only opaque request identifiers with a strict, bounded syntax."""
    if not isinstance(value, str) or len(value) > 128:
        return None
    candidate = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}", candidate):
        return candidate.lower()
    if re.fullmatch(r"[0-9a-fA-F]{32}", candidate):
        return candidate.lower()
    return None


def oidc_response_correlation(headers: object) -> dict[str, str]:
    """Keep only validated correlation identifiers from an OIDC response."""
    if not isinstance(headers, dict):
        return {}
    result: dict[str, str] = {}
    for header, field in (("x-request-id", "requestId"), ("x-correlation-id", "correlationId")):
        value = safe_correlation_id(headers.get(header))
        if value is not None:
            result[field] = value
    traceparent = headers.get("traceparent")
    if isinstance(traceparent, str) and re.fullmatch(
        r"00-[0-9a-fA-F]{32}-[0-9a-fA-F]{16}-[0-9a-fA-F]{2}", traceparent.strip(),
    ):
        result["traceId"] = traceparent.strip().split("-")[1].lower()
    return result


def keycloak_error_page_trace_id(response_body: object) -> str | None:
    """Extract only Keycloak's opaque trace ID from its fixed error-page element."""
    if not isinstance(response_body, str) or len(response_body) > 8192:
        return None

    class TraceIDParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.matches: list[list[str]] = []
            self.depth = 0
            self.closed_matches = 0

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            if tag.lower() != "p":
                return
            if self.depth:
                self.depth += 1
                return
            if dict(attrs).get("id") == "traceId":
                self.matches.append([])
                self.depth = 1

        def handle_endtag(self, tag: str) -> None:
            if self.depth and tag.lower() == "p":
                self.depth = 0
                self.closed_matches += 1

        def handle_data(self, data: str) -> None:
            if self.depth and self.matches:
                self.matches[-1].append(data)

    parser = TraceIDParser()
    try:
        parser.feed(response_body)
        parser.close()
    except (AssertionError, ValueError):
        return None
    if len(parser.matches) != 1 or parser.closed_matches != 1:
        return None
    candidates = re.findall(
        r"(?<![0-9a-fA-F])([0-9a-fA-F]{32})(?![0-9a-fA-F])",
        "".join(parser.matches[0]),
    )
    if len(candidates) != 1:
        return None
    return safe_correlation_id(candidates[0])


def utc_timestamp() -> str:
    """Return a UTC timestamp suitable for bounded diagnostics and kubectl logs."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def chromium_network_error_code(failure: str | None) -> str:
    """Return only Chromium's stable network error symbol, never free-form text."""
    match = re.search(r"(?:net::)?(ERR_[A-Z0-9_]+)", failure or "")
    return f"net::{match.group(1)}" if match else "unknown"


def oidc_response_observation(url: str, issuer_url: str, status: int,
                              content_type: str, *, observed_at: str | None = None,
                              headers: object = None,
                              response_body: object = None) -> dict[str, object] | None:
    """Keep only safe HTTP metadata for the configured OIDC authorization endpoint."""
    try:
        parsed = urlsplit(url)
        issuer = urlsplit(issuer_url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        issuer_port = issuer.port or (443 if issuer.scheme == "https" else 80)
    except ValueError:
        return None
    expected_path = f"{issuer.path.rstrip('/')}/protocol/openid-connect/auth"
    if (parsed.scheme != "https" or issuer.scheme != "https"
            or parsed.hostname != issuer.hostname or port != issuer_port
            or parsed.path != expected_path or type(status) is not int
            or not 100 <= status <= 599):
        return None
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type not in {"text/html", "application/json", "text/plain"}:
        media_type = "other"
    result: dict[str, object] = {
        "route": safe_browser_route(url), "status": status, "contentType": media_type,
        "observedAt": observed_at or utc_timestamp(),
    }
    result.update(oidc_response_correlation(headers))
    if status >= 400 and media_type == "text/html":
        page_trace_id = keycloak_error_page_trace_id(response_body)
        if page_trace_id is not None:
            header_trace_id = result.get("traceId")
            if header_trace_id is None or header_trace_id == page_trace_id:
                result["traceId"] = page_trace_id
            else:
                result.pop("traceId", None)
                result["traceIdSourcesDisagree"] = True
    return result


def oidc_http_error_category(status: int, response_body: str) -> str:
    """Classify only known, non-secret Keycloak authorization error markers."""
    if type(status) is not int or not 400 <= status < 500:
        return "none"
    text = html.unescape(response_body[:8192]).lower()
    parameter = re.search(r"invalid parameter\s*:\s*([a-z0-9_-]{1,40})", text)
    if parameter:
        known = {
            "client_id", "redirect_uri", "response_type", "scope", "state",
            "nonce", "code_challenge", "code_challenge_method", "response_mode",
        }
        name = parameter.group(1)
        return f"invalid_parameter_{name}" if name in known else "invalid_parameter_other"
    markers = (
        ("invalid redirect uri", "invalid_redirect_uri"),
        ("client not found", "unknown_client"),
        ("invalid client", "invalid_client"),
        ("unsupported response type", "unsupported_response_type"),
        ("invalid scope", "invalid_scope"),
        ("invalid request", "invalid_request"),
    )
    for marker, category in markers:
        if marker in text:
            return category
    return "unclassified_http_4xx"


def oidc_authorization_request_observation(url: str, issuer_url: str) -> dict[str, object] | None:
    """Summarize PKCE request shape without emitting state, nonce, or challenge values."""
    try:
        parsed = urlsplit(url)
        issuer = urlsplit(issuer_url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        issuer_port = issuer.port or (443 if issuer.scheme == "https" else 80)
        params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=64)
    except (ValueError, TypeError):
        return None
    expected_path = f"{issuer.path.rstrip('/')}/protocol/openid-connect/auth"
    if (parsed.scheme != "https" or issuer.scheme != "https"
            or parsed.hostname != issuer.hostname or port != issuer_port
            or parsed.path != expected_path):
        return None

    def one(name: str) -> str:
        values = params.get(name, [])
        return values[0] if len(values) == 1 else ""

    known_names = {
        "client_id", "redirect_uri", "response_type", "scope", "state", "nonce",
        "code_challenge", "code_challenge_method", "prompt", "response_mode", "acr_values",
    }
    scope_values = one("scope").split()
    challenge = one("code_challenge")
    state = one("state")
    nonce = one("nonce")
    redirect_uri = one("redirect_uri")
    challenge_method = one("code_challenge_method")
    return {
        "observedParameterNames": sorted(set(params) & known_names),
        "duplicateParameterCount": sum(max(0, len(values) - 1) for values in params.values()),
        "clientIdMatches": one("client_id") == "kordex-dashboard",
        "responseTypeIsCode": one("response_type") == "code",
        "redirectUri": safe_browser_route(redirect_uri) if redirect_uri else "missing",
        "scopeContainsOpenid": "openid" in scope_values,
        "unexpectedScopeCount": sum(value not in {"openid", "profile", "email"} for value in scope_values),
        "statePresent": bool(state),
        "stateLength": min(len(state), 256),
        "noncePresent": bool(nonce),
        "nonceLength": min(len(nonce), 256),
        "codeChallengePresent": bool(challenge),
        "codeChallengeLength": min(len(challenge), 256),
        "codeChallengeLooksS256": challenge_method == "S256" and len(challenge) == 43
        and re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge) is not None,
        "codeChallengeMethod": challenge_method if challenge_method in {"S256", "plain"} else "other",
    }


def safe_oidc_document_state(state: object) -> dict[str, object]:
    """Allowlist non-content browser state; never return page text or form values."""
    if not isinstance(state, dict):
        return {"capture": "unavailable"}
    ready_state = state.get("readyState")
    result: dict[str, object] = {
        "readyState": ready_state if ready_state in {"loading", "interactive", "complete"} else "unknown",
        "bodyPresent": state.get("bodyPresent") is True,
    }
    body_length = state.get("bodyTextLength")
    result["bodyTextLength"] = min(body_length, 100_000) if type(body_length) is int and body_length >= 0 else None
    for field in (
        "formPresent", "usernameFieldPresent", "passwordFieldPresent", "otpFieldPresent",
        "errorMessagePresent", "signInTextPresent", "temporaryFailureTextPresent",
        "serverErrorTextPresent",
    ):
        result[field] = state.get(field) is True
    return result


def select_oidc_flow_page(pages: list[object], *, ignore_callback_page_ids: set[int] | None = None) -> object | None:
    """Prefer the active Quickstart provider/callback tab over stale Dashboard tabs."""
    for page in reversed(pages):
        try:
            parsed = urlsplit(page.url)  # type: ignore[attr-defined]
        except Exception:
            continue
        if (
            id(page) in (ignore_callback_page_ids or set())
            and parsed.hostname == "127.0.0.1" and parsed.path == "/callback"
        ):
            continue
        if parsed.hostname == "keycloak.localhost" or (
            parsed.hostname == "127.0.0.1" and parsed.path == "/callback"
        ):
            return page
    for page in reversed(pages):
        try:
            parsed = urlsplit(page.url)  # type: ignore[attr-defined]
        except Exception:
            return page
        if not (
            id(page) in (ignore_callback_page_ids or set())
            and parsed.hostname == "127.0.0.1" and parsed.path == "/callback"
        ):
            return page
    return None


def new_browser_isolation_dirs(parent: Path) -> tuple[Path, Path]:
    """Allocate unique per-journey Chromium profile and HOME directories."""
    profile = Path(tempfile.mkdtemp(prefix="chromium-profile-", dir=parent))
    try:
        browser_home = Path(tempfile.mkdtemp(prefix="browser-home-", dir=parent))
    except OSError:
        shutil.rmtree(profile, ignore_errors=True)
        raise
    return profile, browser_home


def free_loopback_port() -> int:
    """Choose an available loopback port for this isolated browser session."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _nss_ca_trust_commands(nss_db: Path, ca_file: Path) -> str:
    """Refresh the one Quickstart NSS trust entry only when its CA fingerprint changes."""
    q = shlex.quote
    database = q("sql:" + str(nss_db))
    nickname = "KORDEX Quickstart ephemeral CA"
    return (
        f"if [[ ! -f {q(str(nss_db / 'pkcs11.txt'))} ]]; then certutil -N -d {database} --empty-password; fi\n"
        f"expected_ca_fingerprint=$(openssl x509 -in {q(str(ca_file))} -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':' | tr '[:upper:]' '[:lower:]')\n"
        "[[ \"$expected_ca_fingerprint\" =~ ^[0-9a-f]{64}$ ]] || { echo 'invalid Quickstart CA certificate' >&2; exit 1; }\n"
        "current_ca_fingerprint=\n"
        f"if current_ca_pem=$(certutil -L -d {database} -n {q(nickname)} -a 2>/dev/null); then\n"
        "  if current_ca_fingerprint=$(printf '%s\\n' \"$current_ca_pem\" | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//' | tr -d ':' | tr '[:upper:]' '[:lower:]'); then :; else current_ca_fingerprint=; fi\n"
        "fi\n"
        "if [[ \"$current_ca_fingerprint\" != \"$expected_ca_fingerprint\" ]]; then\n"
        f"  if [[ -n \"$current_ca_pem\" ]]; then certutil -D -d {database} -n {q(nickname)}; fi\n"
        f"  certutil -A -d {database} -n {q(nickname)} -t 'C,,' -i {q(str(ca_file))}\n"
        "fi\n"
    )


def browser_launcher_script(
    chrome: str, nss_db: Path, profile: Path, ca_file: Path,
    pending_url_file: Path | None = None, *, debugging_port: int = 9222,
) -> str:
    """Return a launcher that survives PTY teardown and stages real navigation.

    The CLI invokes ``BROWSER`` from a pexpect-owned PTY. Keeping Chromium in
    that process group makes it receive SIGHUP when pexpect closes the CLI PTY.
    ``setsid --fork --wait`` gives Chromium a separate session and waits in the
    short-lived launcher. Authorization URLs are staged in a private file so
    the test controller can attach browser network listeners before navigation.
    This preserves the CLI-generated PKCE request while avoiding a race where a
    fast browser failure happens before Playwright can record its network error.
    """
    if type(debugging_port) is not int or not 1 <= debugging_port <= 65535:
        raise ValueError("Chromium debugging port must be between 1 and 65535")
    q = shlex.quote
    pending_url_file = pending_url_file or profile.parent / "browser-pending-url"
    chrome_command = " ".join(q(value) for value in (
        chrome,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--remote-allow-origins=*",
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={debugging_port}",
        f"--user-data-dir={profile}",
    ))
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"mkdir -p {q(str(nss_db))} {q(str(profile))}\n"
        f"mkdir -p {q(str(pending_url_file.parent))}\n"
        + _nss_ca_trust_commands(nss_db, ca_file)
        + "set +e\n"
        + "python3 - " + q(chrome) + " " + q(str(profile)) + f" {debugging_port} <<'PY'\n"
        "import pathlib, re, socket, sys\n"
        "expected_exe = str(pathlib.Path(sys.argv[1]).resolve())\n"
        "expected_profile = str(pathlib.Path(sys.argv[2]).resolve())\n"
        "port = int(sys.argv[3])\n"
        "port_hex = format(port, '04X')\n"
        "inodes = set()\n"
        "try:\n"
        "    rows = pathlib.Path('/proc/net/tcp').read_text(encoding='ascii').splitlines()[1:]\n"
        "except OSError:\n"
        "    sys.exit(20)\n"
        "for row in rows:\n"
        "    fields = row.split()\n"
        "    if len(fields) > 9 and fields[1] == '0100007F:' + port_hex and fields[3] == '0A':\n"
        "        inodes.add(fields[9])\n"
        "if not inodes:\n"
        "    probe = socket.socket()\n"
        "    try:\n"
        "        probe.bind(('127.0.0.1', port))\n"
        "    except OSError:\n"
        "        sys.exit(20)\n"
        "    finally:\n"
        "        probe.close()\n"
        "    sys.exit(10)  # The loopback port is free; every other result fails closed.\n"
        "owners = set()\n"
        "for proc in pathlib.Path('/proc').iterdir():\n"
        "    if not proc.name.isdigit():\n"
        "        continue\n"
        "    try:\n"
        "        for fd in (proc / 'fd').iterdir():\n"
        "            try:\n"
        "                link = __import__('os').readlink(fd)\n"
        "            except OSError:\n"
        "                continue\n"
        "            if link.startswith('socket:[') and link[8:-1] in inodes:\n"
        "                owners.add(int(proc.name))\n"
        "                break\n"
        "    except (OSError, PermissionError):\n"
        "        continue\n"
        "if len(owners) != 1:\n"
        "    sys.exit(21)\n"
        "pid = owners.pop()\n"
        "proc = pathlib.Path('/proc') / str(pid)\n"
        "try:\n"
        "    if proc.stat().st_uid != __import__('os').getuid():\n"
        "        sys.exit(22)\n"
        "    if str((proc / 'exe').resolve(strict=True)) != expected_exe:\n"
        "        sys.exit(23)\n"
        "    raw_arguments = (proc / 'cmdline').read_bytes().split(b'\\0')\n"
        "    arguments = [value.decode('utf-8', 'replace') for value in raw_arguments if value]\n"
        "except OSError:\n"
        "    sys.exit(24)\n"
        "expected_argument = '--user-data-dir=' + expected_profile\n"
        "if expected_argument not in arguments:\n"
        "    # Chromium may rewrite argv[0] into a single process-title string.\n"
        "    title = ' '.join(arguments)\n"
        "    boundary = r'(?:^|\\s)' + re.escape(expected_argument) + r'(?=\\s|$)'\n"
        "    if not re.search(boundary, title):\n"
        "        sys.exit(25)\n"
        "sys.exit(0)\n"
        "PY\n"
        "owner_status=$?\n"
        "set -e\n"
        "if [[ $owner_status -eq 0 ]]; then\n"
        "  python3 - <<'PY'\n"
        "import json, urllib.request\n"
        f"with urllib.request.urlopen('http://127.0.0.1:{debugging_port}/json/version', timeout=1) as response:\n"
        "    version = json.load(response)\n"
        "if not str(version.get('Browser', '')).startswith(('Chrome/', 'HeadlessChrome/')):\n"
        "    raise SystemExit(1)\n"
        "PY\n"
        "elif [[ $owner_status -ne 10 ]]; then\n"
        "  echo 'Refusing to reuse the local Chromium control port because its process or profile is not this Quickstart browser.' >&2\n"
        "  exit 78\n"
        "fi\n"
        "python3 - \"$1\" " + q(str(pending_url_file)) + " <<'PY'\n"
        "import os, pathlib, sys\n"
        "target = sys.argv[1]\n"
        "destination = pathlib.Path(sys.argv[2])\n"
        "temporary = destination.with_name(destination.name + '.' + str(os.getpid()) + '.tmp')\n"
        "fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n"
        "try:\n"
        "    with os.fdopen(fd, 'w', encoding='utf-8') as output:\n"
        "        output.write(target)\n"
        "        output.flush()\n"
        "        os.fsync(output.fileno())\n"
        "    os.replace(temporary, destination)\n"
        "finally:\n"
        "    temporary.unlink(missing_ok=True)\n"
        "PY\n"
        "if [[ $owner_status -eq 0 ]]; then exit 0; fi\n"
        f"exec setsid --fork --wait {chrome_command} about:blank </dev/null >/dev/null 2>&1\n"
    )
