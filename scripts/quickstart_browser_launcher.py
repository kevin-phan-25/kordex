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


def browser_launcher_script(
    chrome: str, nss_db: Path, profile: Path, ca_file: Path,
    pending_url_file: Path | None = None,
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
        "--remote-debugging-port=9222",
        f"--user-data-dir={profile}",
    ))
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"mkdir -p {q(str(nss_db))} {q(str(profile))}\n"
        f"mkdir -p {q(str(pending_url_file.parent))}\n"
        f"if [[ ! -f {q(str(nss_db / 'pkcs11.txt'))} ]]; then certutil -N -d {q('sql:' + str(nss_db))} --empty-password; fi\n"
        f"if ! certutil -L -d {q('sql:' + str(nss_db))} -n 'KORDEX Quickstart ephemeral CA' >/dev/null 2>&1; then\n"
        f"  certutil -A -d {q('sql:' + str(nss_db))} -n 'KORDEX Quickstart ephemeral CA' -t 'C,,' -i {q(str(ca_file))}\n"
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
        "if python3 - >/dev/null 2>&1 <<'PY'\n"
        "import urllib.request\n"
        "with urllib.request.urlopen('http://127.0.0.1:9222/json/version', timeout=0.5):\n"
        "    pass\n"
        "PY\n"
        "then exit 0; fi\n"
        f"exec setsid --fork --wait {chrome_command} about:blank </dev/null >/dev/null 2>&1\n"
    )
