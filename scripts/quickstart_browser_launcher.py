"""Build the isolated real-browser launcher used by the Quickstart journey."""

from __future__ import annotations

import shlex
import re
from pathlib import Path
from urllib.parse import urlsplit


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


def chromium_network_error_code(failure: str | None) -> str:
    """Return only Chromium's stable network error symbol, never free-form text."""
    match = re.search(r"(?:net::)?(ERR_[A-Z0-9_]+)", failure or "")
    return f"net::{match.group(1)}" if match else "unknown"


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


def browser_launcher_script(chrome: str, nss_db: Path, profile: Path, ca_file: Path) -> str:
    """Return a launcher that survives the CLI's pseudo-terminal teardown.

    The CLI invokes ``BROWSER`` from a pexpect-owned PTY. Keeping Chromium in
    that process group makes it receive SIGHUP when pexpect closes the CLI PTY.
    ``setsid --fork --wait`` gives Chromium a separate session and waits in the
    short-lived launcher. Later OIDC invocations create a tab through the
    existing loopback-only DevTools endpoint instead of starting a second
    Chromium process with a profile and debugging port already in use.
    """
    q = shlex.quote
    chrome_command = " ".join(q(value) for value in (
        chrome,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--remote-allow-origins=*",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-port=9222",
        f"--user-data-dir={profile}",
    ))
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"mkdir -p {q(str(nss_db))} {q(str(profile))}\n"
        f"if [[ ! -f {q(str(nss_db / 'pkcs11.txt'))} ]]; then certutil -N -d {q('sql:' + str(nss_db))} --empty-password; fi\n"
        f"if ! certutil -L -d {q('sql:' + str(nss_db))} -n 'KORDEX Quickstart ephemeral CA' >/dev/null 2>&1; then\n"
        f"  certutil -A -d {q('sql:' + str(nss_db))} -n 'KORDEX Quickstart ephemeral CA' -t 'C,,' -i {q(str(ca_file))}\n"
        "fi\n"
        "if python3 - \"$1\" >/dev/null 2>&1 <<'PY'\n"
        "import json, sys, urllib.parse, urllib.request\n"
        "target = sys.argv[1]\n"
        "base = 'http://127.0.0.1:9222'\n"
        "with urllib.request.urlopen(base + '/json/version', timeout=0.5):\n"
        "    pass\n"
        "request = urllib.request.Request(base + '/json/new?' + urllib.parse.quote(target, safe=''), method='PUT')\n"
        "with urllib.request.urlopen(request, timeout=3) as response:\n"
        "    page = json.load(response)\n"
        "if page.get('type') != 'page' or page.get('url') != target:\n"
        "    raise SystemExit(1)\n"
        "PY\n"
        "then\n"
        "  exit 0\n"
        "fi\n"
        f"exec setsid --fork --wait {chrome_command} \"$1\" </dev/null >/dev/null 2>&1\n"
    )
