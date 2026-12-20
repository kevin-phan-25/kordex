from __future__ import annotations

import os
import pty
import shutil
import signal
import tempfile
import time
import unittest
from pathlib import Path

from scripts.quickstart_browser_launcher import (
    browser_launcher_script,
    chromium_network_error_code,
    safe_browser_route,
    select_oidc_flow_page,
)


class BrowserDiagnosticTests(unittest.TestCase):
    def test_route_and_network_diagnostics_drop_query_secrets(self) -> None:
        self.assertEqual(
            safe_browser_route("https://idp.example:28443/realms/kordex?code=secret&state=private"),
            "https://idp.example:28443/realms/kordex",
        )
        self.assertEqual(safe_browser_route("chrome-error://chromewebdata/"), "chrome-error://chromewebdata/")
        self.assertEqual(chromium_network_error_code("net::ERR_CONNECTION_REFUSED"), "net::ERR_CONNECTION_REFUSED")
        self.assertEqual(chromium_network_error_code("sensitive free form error text"), "unknown")

    def test_oidc_flow_selects_provider_or_callback_page_over_stale_dashboard(self) -> None:
        class Page:
            def __init__(self, url: str):
                self.url = url

        dashboard = Page("https://127.0.0.1:31443/overview")
        provider = Page("https://keycloak.localhost:30443/realms/kordex/protocol/openid-connect/auth")
        callback = Page("http://127.0.0.1:8765/callback?code=private&state=private")

        self.assertIs(select_oidc_flow_page([dashboard, provider]), provider)
        self.assertIs(select_oidc_flow_page([dashboard, provider, callback]), callback)
        self.assertIs(select_oidc_flow_page([dashboard]), dashboard)
        self.assertIs(
            select_oidc_flow_page([dashboard, callback], ignore_callback_page_ids={id(callback)}),
            dashboard,
        )


@unittest.skipUnless(
    os.name == "posix" and shutil.which("setsid") and Path("/proc").is_dir(),
    "requires Linux PTYs, /proc, and setsid",
)
class QuickstartBrowserLauncherTests(unittest.TestCase):
    def test_chromium_survives_cli_pty_close(self) -> None:
        """A browser opened by the CLI must outlive pexpect closing its PTY."""
        with tempfile.TemporaryDirectory(prefix="kordex-browser-pty-") as temp:
            root = Path(temp)
            binary_dir = root / "bin"
            binary_dir.mkdir()
            pid_file = root / "browser.pid"
            fake_chrome = binary_dir / "fake-chrome"
            fake_chrome.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "printf '%s' \"$$\" > \"$KORDEX_FAKE_BROWSER_PID_FILE\"\n"
                "exec sleep 60\n",
                encoding="utf-8",
            )
            fake_chrome.chmod(0o700)
            fake_certutil = binary_dir / "certutil"
            fake_certutil.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "if [[ \"${1:-}\" == -N ]]; then\n"
                "  for arg in \"$@\"; do\n"
                "    if [[ \"$arg\" == sql:* ]]; then touch \"${arg#sql:}/pkcs11.txt\"; fi\n"
                "  done\n"
                "fi\n",
                encoding="utf-8",
            )
            fake_certutil.chmod(0o700)
            ca_file = root / "ca.crt"
            ca_file.write_text("test-only CA fixture\n", encoding="ascii")
            nss_db = root / "browser-home/.pki/nssdb"
            profile = root / "chromium-profile"
            launcher = root / "launch-browser"
            launcher.write_text(
                browser_launcher_script(str(fake_chrome), nss_db, profile, ca_file),
                encoding="utf-8",
            )
            launcher.chmod(0o700)
            env = os.environ.copy()
            env["PATH"] = f"{binary_dir}:{env['PATH']}"
            env["KORDEX_FAKE_BROWSER_PID_FILE"] = str(pid_file)

            cli_pid, master_fd = pty.fork()
            if cli_pid == 0:
                os.execve(str(launcher), [str(launcher), "https://idp.invalid/auth"], env)

            browser_pid = None
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if pid_file.exists():
                        browser_pid = int(pid_file.read_text(encoding="ascii"))
                        break
                    time.sleep(0.02)
                self.assertIsNotNone(browser_pid, "detached browser process did not start")

                # pexpect closes its PTY when the CLI returns; that must not
                # signal Chromium in its independent session.
                os.close(master_fd)
                master_fd = -1
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    try:
                        os.kill(browser_pid, 0)
                        state = Path(f"/proc/{browser_pid}/stat").read_text(encoding="ascii").split()[2]
                        if state != "Z":
                            return
                    except ProcessLookupError:
                        pass
                    time.sleep(0.05)
                self.fail("Chromium process died when the CLI PTY was closed")
            finally:
                if master_fd >= 0:
                    os.close(master_fd)
                try:
                    os.kill(cli_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    os.waitpid(cli_pid, 0)
                except ChildProcessError:
                    pass
                if browser_pid is not None:
                    try:
                        os.kill(browser_pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass


if __name__ == "__main__":
    unittest.main()
