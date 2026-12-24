from __future__ import annotations

import json
import os
import pty
import shutil
import socket
import signal
import subprocess
import tempfile
import time
import unittest
from urllib.request import Request, urlopen
from pathlib import Path

from scripts.quickstart_browser_launcher import (
    browser_launcher_script,
    chromium_network_error_code,
    oidc_authorization_request_observation,
    oidc_http_error_category,
    oidc_response_correlation,
    oidc_response_observation,
    safe_correlation_id,
    safe_browser_route,
    safe_oidc_document_state,
    select_oidc_flow_page,
    _nss_ca_trust_commands,
)


def free_loopback_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def install_fake_openssl(binary_dir: Path) -> None:
    fake = binary_dir / "openssl"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "input=\n"
        "while (($#)); do if [[ $1 == -in ]]; then input=$2; shift 2; else shift; fi; done\n"
        "if [[ -n $input ]]; then fp=$(sha256sum \"$input\" | cut -d' ' -f1); else fp=$(sha256sum | cut -d' ' -f1); fi\n"
        "printf 'SHA256 Fingerprint=%s\\n' \"$fp\"\n",
        encoding="utf-8",
    )
    fake.chmod(0o700)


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

    def test_oidc_response_diagnostic_is_scoped_and_strips_query(self) -> None:
        issuer = "https://keycloak.localhost:30443/realms/kordex"
        observed = oidc_response_observation(
            issuer + "/protocol/openid-connect/auth?client_id=private&state=secret",
            issuer, 503, "text/html; charset=utf-8", observed_at="2026-12-23T19:00:00Z",
        )
        self.assertEqual(observed, {
            "route": "https://keycloak.localhost:30443/realms/kordex/protocol/openid-connect/auth",
            "status": 503,
            "contentType": "text/html",
            "observedAt": "2026-12-23T19:00:00Z",
        })
        self.assertIsNone(oidc_response_observation(
            "https://attacker.invalid/realms/kordex/protocol/openid-connect/auth?code=secret",
            issuer, 200, "text/html",
        ))
        self.assertIsNone(oidc_response_observation(
            issuer + "/protocol/openid-connect/token?code=secret",
            issuer, 200, "application/json",
        ))
        self.assertEqual(oidc_response_observation(
            issuer + "/protocol/openid-connect/auth?state=secret",
            issuer, 200, "application/octet-stream",
        )["contentType"], "other")

    def test_oidc_response_retains_only_validated_correlation_identifiers(self) -> None:
        request_id = "12345678-1234-4234-9234-123456789abc"
        trace_id = "a" * 32
        self.assertEqual(oidc_response_correlation({
            "x-request-id": request_id,
            "x-correlation-id": "state=secret",
            "traceparent": f"00-{trace_id}-{'b' * 16}-01",
            "set-cookie": "session=secret",
        }), {"requestId": request_id, "traceId": trace_id})
        self.assertIsNone(safe_correlation_id("state=secret"))
        observed = oidc_response_observation(
            "https://keycloak.localhost:30443/realms/kordex/protocol/openid-connect/auth",
            "https://keycloak.localhost:30443/realms/kordex", 400, "text/html",
            headers={"x-request-id": request_id, "set-cookie": "private"},
        )
        self.assertEqual(observed["requestId"], request_id)
        self.assertNotIn("set-cookie", json.dumps(observed))

    def test_oidc_authorization_request_diagnostic_never_emits_pkce_secrets(self) -> None:
        issuer = "https://keycloak.localhost:30443/realms/kordex"
        url = issuer + "/protocol/openid-connect/auth?" + (
            "client_id=kordex-dashboard&response_type=code&scope=openid%20profile%20email"
            "&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback%3Fsafe%3Dno"
            "&state=private-state&nonce=private-nonce&code_challenge=" + "A" * 43
            + "&code_challenge_method=S256"
        )
        observed = oidc_authorization_request_observation(url, issuer)
        self.assertIsNotNone(observed)
        assert observed is not None
        self.assertTrue(observed["clientIdMatches"])
        self.assertTrue(observed["responseTypeIsCode"])
        self.assertEqual(observed["redirectUri"], "http://127.0.0.1:8765/callback")
        self.assertTrue(observed["scopeContainsOpenid"])
        self.assertTrue(observed["statePresent"])
        self.assertTrue(observed["noncePresent"])
        self.assertTrue(observed["codeChallengeLooksS256"])
        serialized = json.dumps(observed)
        for secret in ("private-state", "private-nonce", "A" * 43, "safe=no"):
            self.assertNotIn(secret, serialized)
        self.assertIsNone(oidc_authorization_request_observation(
            url.replace("keycloak.localhost", "attacker.invalid"), issuer,
        ))
        no_nonce = url.replace("&nonce=private-nonce", "")
        no_nonce_observation = oidc_authorization_request_observation(no_nonce, issuer)
        self.assertIsNotNone(no_nonce_observation)
        self.assertFalse(no_nonce_observation["noncePresent"])

    def test_oidc_error_response_classification_is_allowlisted(self) -> None:
        body = "<html>We are sorry. Invalid parameter: redirect_uri. token=private-value</html>"
        self.assertEqual(oidc_http_error_category(400, body), "invalid_parameter_redirect_uri")
        self.assertEqual(oidc_http_error_category(400, "Client not found: private-client"), "unknown_client")
        self.assertEqual(oidc_http_error_category(400, "private arbitrary details"), "unclassified_http_4xx")
        self.assertEqual(oidc_http_error_category(200, "invalid request"), "none")

    def test_oidc_document_diagnostic_only_keeps_allowlisted_markers(self) -> None:
        state = safe_oidc_document_state({
            "readyState": "complete",
            "bodyPresent": True,
            "bodyTextLength": 41,
            "formPresent": True,
            "passwordFieldPresent": True,
            "serverErrorTextPresent": True,
            "pageText": "password=not-for-diagnostics",
            "token": "must never escape",
        })
        self.assertEqual(state, {
            "readyState": "complete",
            "bodyPresent": True,
            "bodyTextLength": 41,
            "formPresent": True,
            "usernameFieldPresent": False,
            "passwordFieldPresent": True,
            "otpFieldPresent": False,
            "errorMessagePresent": False,
            "signInTextPresent": False,
            "temporaryFailureTextPresent": False,
            "serverErrorTextPresent": True,
        })
        self.assertNotIn("pageText", state)
        self.assertNotIn("token", state)


@unittest.skipUnless(
    os.name == "posix" and shutil.which("setsid") and Path("/proc").is_dir(),
    "requires Linux PTYs, /proc, and setsid",
)
class QuickstartBrowserLauncherTests(unittest.TestCase):
    def test_nss_quickstart_ca_is_replaced_only_when_fingerprint_changes(self) -> None:
        """A regenerated test CA must replace the old certificate with the same NSS nickname."""
        if not shutil.which("certutil") or not shutil.which("openssl"):
            self.skipTest("requires NSS certutil and OpenSSL")
        with tempfile.TemporaryDirectory(prefix="kordex-browser-ca-rotation-") as temp:
            root = Path(temp)
            ca_file = root / "current-ca.crt"
            key_file = root / "test-ca.key"
            launcher = root / "sync-ca"
            nss_db = root / "browser-home/.pki/nssdb"
            launcher.write_text(
                "#!/usr/bin/env bash\nset -euo pipefail\n"
                f"mkdir -p {nss_db}\n"
                + _nss_ca_trust_commands(nss_db, ca_file),
                encoding="utf-8",
            )
            launcher.chmod(0o700)

            def issue_ca(common_name: str) -> Path:
                certificate = root / f"{common_name}.crt"
                subprocess.run([
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", f"/CN={common_name}", "-keyout", str(key_file), "-out", str(certificate),
                ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return certificate

            def stored_fingerprint() -> str:
                cert = subprocess.run(
                    ["certutil", "-L", "-d", "sql:" + str(nss_db), "-n", "KORDEX Quickstart ephemeral CA", "-a"],
                    capture_output=True, check=True,
                )
                fingerprint = subprocess.run(
                    ["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
                    input=cert.stdout, capture_output=True, check=True,
                ).stdout.decode().strip().split("=", 1)[1].replace(":", "").lower()
                return fingerprint

            ca_a = issue_ca("KORDEX-test-CA-A")
            ca_file.write_bytes(ca_a.read_bytes())
            fingerprint_a = subprocess.run(
                ["openssl", "x509", "-in", str(ca_a), "-noout", "-fingerprint", "-sha256"],
                capture_output=True, text=True, check=True,
            ).stdout.strip().split("=", 1)[1].replace(":", "").lower()

            subprocess.run([str(launcher)], check=True, capture_output=True, text=True)
            self.assertEqual(stored_fingerprint(), fingerprint_a)
            subprocess.run([str(launcher)], check=True, capture_output=True, text=True)
            self.assertEqual(stored_fingerprint(), fingerprint_a)

            ca_file.write_text("invalid certificate\n", encoding="ascii")
            invalid = subprocess.run([str(launcher)], capture_output=True, text=True, check=False)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertEqual(stored_fingerprint(), fingerprint_a)

            ca_b = issue_ca("KORDEX-test-CA-B")
            ca_file.write_bytes(ca_b.read_bytes())
            fingerprint_b = subprocess.run(
                ["openssl", "x509", "-in", str(ca_b), "-noout", "-fingerprint", "-sha256"],
                capture_output=True, text=True, check=True,
            ).stdout.strip().split("=", 1)[1].replace(":", "").lower()
            subprocess.run([str(launcher)], check=True, capture_output=True, text=True)
            self.assertEqual(stored_fingerprint(), fingerprint_b)

    def test_repeated_oidc_launch_stages_navigation_for_instrumented_browser(self) -> None:
        """A later CLI sign-in must reuse Chrome and defer navigation until observation."""
        chrome = os.environ.get("PLAYWRIGHT_CHROMIUM") or shutil.which("google-chrome")
        if not chrome or not Path(chrome).is_file():
            self.skipTest("requires an installed Chromium browser")
        debugging_port = free_loopback_port()

        with tempfile.TemporaryDirectory(prefix="kordex-browser-reuse-") as temp:
            root = Path(temp)
            binary_dir = root / "bin"
            binary_dir.mkdir()
            fake_chrome = binary_dir / "must-not-launch-chrome"
            fake_chrome.write_text("#!/usr/bin/env bash\nexit 97\n", encoding="utf-8")
            fake_chrome.chmod(0o700)
            fake_certutil = binary_dir / "certutil"
            fake_certutil.write_text(
                "#!/usr/bin/env bash\n"
                "if [[ \"${1:-}\" == -N ]]; then\n"
                "  for arg in \"$@\"; do [[ \"$arg\" == sql:* ]] && touch \"${arg#sql:}/pkcs11.txt\"; done\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_certutil.chmod(0o700)
            install_fake_openssl(binary_dir)
            profile = root / "chromium-profile"
            nss_db = root / "browser-home/.pki/nssdb"
            pending_url = root / "browser-pending-url"
            ca_file = root / "ca.crt"
            ca_file.write_text("test-only CA fixture\n", encoding="ascii")
            launcher = root / "launch-browser"
            launcher.write_text(
                browser_launcher_script(str(fake_chrome), nss_db, profile, ca_file, pending_url,
                                        debugging_port=debugging_port),
                encoding="utf-8",
            )
            launcher.chmod(0o700)
            env = os.environ.copy()
            env["PATH"] = f"{binary_dir}:{env['PATH']}"
            chrome_args = [
                chrome, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                "--remote-allow-origins=*", "--remote-debugging-address=127.0.0.1",
                f"--remote-debugging-port={debugging_port}", f"--user-data-dir={profile}", "data:text/html,first",
            ]
            browser = subprocess.Popen(
                chrome_args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            )
            base = f"http://127.0.0.1:{debugging_port}"
            try:
                deadline = time.monotonic() + 10
                pages: list[str] = []
                while time.monotonic() < deadline:
                    try:
                        with urlopen(base + "/json/list", timeout=0.5) as response:
                            pages = [item.get("url", "") for item in json.load(response) if item.get("type") == "page"]
                        if "data:text/html,first" in pages:
                            break
                    except OSError:
                        time.sleep(0.1)
                self.assertIn("data:text/html,first", pages, "first Chromium page did not start")

                launched = subprocess.run(
                    [str(launcher), "data:text/html,second"], env=env,
                    capture_output=True, text=True, timeout=10, check=False,
                )
                self.assertEqual(launched.returncode, 0, launched.stderr)
                with urlopen(base + "/json/list", timeout=1) as response:
                    pages = [item.get("url", "") for item in json.load(response) if item.get("type") == "page"]
                self.assertEqual(pages, ["data:text/html,first"], "launcher must defer navigation to the instrumented controller")
                self.assertEqual(pending_url.read_text(encoding="utf-8"), "data:text/html,second")
                self.assertEqual(pending_url.stat().st_mode & 0o777, 0o600)
            finally:
                try:
                    os.killpg(browser.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    browser.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(browser.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    browser.wait(timeout=5)

    def test_chromium_survives_cli_pty_close(self) -> None:
        """A browser opened by the CLI must outlive pexpect closing its PTY."""
        with tempfile.TemporaryDirectory(prefix="kordex-browser-pty-") as temp:
            root = Path(temp)
            debugging_port = free_loopback_port()
            binary_dir = root / "bin"
            binary_dir.mkdir()
            pid_file = root / "browser.pid"
            args_file = root / "browser.args"
            fake_chrome = binary_dir / "fake-chrome"
            fake_chrome.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "printf '%s' \"$$\" > \"$KORDEX_FAKE_BROWSER_PID_FILE\"\n"
                "printf '%s\\n' \"$@\" > \"$KORDEX_FAKE_BROWSER_ARGS_FILE\"\n"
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
            install_fake_openssl(binary_dir)
            ca_file = root / "ca.crt"
            ca_file.write_text("test-only CA fixture\n", encoding="ascii")
            nss_db = root / "browser-home/.pki/nssdb"
            profile = root / "chromium-profile"
            launcher = root / "launch-browser"
            launcher.write_text(
                browser_launcher_script(str(fake_chrome), nss_db, profile, ca_file,
                                        root / "browser-pending-url", debugging_port=debugging_port),
                encoding="utf-8",
            )
            launcher.chmod(0o700)
            env = os.environ.copy()
            env["PATH"] = f"{binary_dir}:{env['PATH']}"
            env["KORDEX_FAKE_BROWSER_PID_FILE"] = str(pid_file)
            env["KORDEX_FAKE_BROWSER_ARGS_FILE"] = str(args_file)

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
                self.assertEqual(args_file.read_text(encoding="utf-8").splitlines()[-1], "about:blank")
                self.assertEqual((root / "browser-pending-url").read_text(encoding="utf-8"), "https://idp.invalid/auth")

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
