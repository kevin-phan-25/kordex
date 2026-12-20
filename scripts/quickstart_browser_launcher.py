"""Build the isolated real-browser launcher used by the Quickstart journey."""

from __future__ import annotations

import shlex
from pathlib import Path


def browser_launcher_script(chrome: str, nss_db: Path, profile: Path, ca_file: Path) -> str:
    """Return a launcher that survives the CLI's pseudo-terminal teardown.

    The CLI invokes ``BROWSER`` from a pexpect-owned PTY. Keeping Chromium in
    that process group makes it receive SIGHUP when pexpect closes the CLI PTY.
    ``setsid --fork --wait`` gives Chromium a separate session and waits in the
    short-lived launcher, preserving webbrowser's successful-open result.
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
        f"exec setsid --fork --wait {chrome_command} \"$1\" </dev/null >/dev/null 2>&1\n"
    )
