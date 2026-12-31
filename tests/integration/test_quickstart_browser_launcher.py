from __future__ import annotations

import json
import os
import pty
import shutil
import shlex
import socket
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from urllib.request import Request, urlopen
from pathlib import Path

from scripts.quickstart_browser_launcher import (
    _nss_ca_trust_commands,
    browser_launcher_script,
    chromium_process_identity,
    chromium_network_error_code,
    free_loopback_port,
    new_browser_isolation_dirs,
    nss_ca_trust_evidence,
    oidc_authorization_request_observation,
    oidc_http_error_category,
    oidc_response_correlation,
    oidc_response_observation,
    keycloak_error_page_trace_id,
    safe_correlation_id,
    safe_browser_route,
    safe_oidc_document_state,
    select_oidc_flow_page,
)


def process_group_has_live_members(process_group_id: int) -> bool:
    for process in Path("/proc").iterdir():
        if not process.name.isdigit():
            continue
        try:
            fields = (process / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
            state, group_id = fields[0], int(fields[2])
        except (OSError, IndexError, ValueError):
            continue
        if group_id == process_group_id and state not in {"Z", "X"}:
            return True
    return False


def terminate_browser_group(process_group_id: int, launcher: subprocess.Popen[str], timeout: float = 5.0) -> None:
    if process_group_id <= 1 or process_group_id == os.getpgrp():
        raise RuntimeError("refusing to signal an unsafe browser process group")
    try:
        os.killpg(process_group_id, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        launcher.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass

    deadline = time.monotonic() + timeout
    while process_group_has_live_members(process_group_id) and time.monotonic() < deadline:
        time.sleep(0.05)
    if process_group_has_live_members(process_group_id):
        try:
            os.killpg(process_group_id, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            launcher.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
        deadline = time.monotonic() + timeout
        while process_group_has_live_members(process_group_id) and time.monotonic() < deadline:
            time.sleep(0.05)
    if process_group_has_live_members(process_group_id):
        raise RuntimeError("Chromium process group remained active during profile cleanup")


def create_test_ca(path: Path) -> None:
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=KORDEX-Quickstart-test-CA", "-keyout", str(path.with_suffix(".key")),
         "-out", str(path)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


class BrowserDiagnosticTests(unittest.TestCase):
    def test_nss_trust_evidence_binds_the_exact_ca_and_trust_flags(self) -> None:
        certificate = "-----BEGIN CERTIFICATE-----\nsynthetic-ca\n-----END CERTIFICATE-----\n"
        with tempfile.TemporaryDirectory(prefix="kordex-nss-evidence-") as temp:
            ca_file = Path(temp) / "ca.crt"
            ca_file.write_text(certificate, encoding="ascii")
            listing = SimpleNamespace(returncode=0, stdout="KORDEX Quickstart ephemeral CA C,,\n", stderr="")
            exported = SimpleNamespace(
                returncode=0, stdout=certificate, stderr="private=must-not-be-retained",
            )
            with patch("scripts.quickstart_browser_launcher.subprocess.run", side_effect=(listing, exported)), \
                    patch("scripts.quickstart_browser_launcher.ssl.PEM_cert_to_DER_cert", return_value=b"exact-ca-der"):
                evidence = nss_ca_trust_evidence(
                    Path(temp) / "nssdb", ca_file, nickname="KORDEX Quickstart ephemeral CA",
                )
        self.assertTrue(evidence["verified"])
        self.assertTrue(evidence["certificateMatches"])
        self.assertEqual(evidence["trustFlags"], "C,,")
        serialized = json.dumps(evidence)
        self.assertNotIn("synthetic-ca", serialized)
        self.assertNotIn("private=must-not-be-retained", serialized)

    def test_nss_trust_evidence_rejects_wrong_certificate_and_non_ca_trust(self) -> None:
        certificate = "-----BEGIN CERTIFICATE-----\nsynthetic-ca\n-----END CERTIFICATE-----\n"
        with tempfile.TemporaryDirectory(prefix="kordex-nss-rejection-") as temp:
            ca_file = Path(temp) / "ca.crt"
            ca_file.write_text(certificate, encoding="ascii")
            for trust_flags, imported_der in (("C,,", b"different-cert"), ("P,,", b"exact-ca-der")):
                listing = SimpleNamespace(
                    returncode=0, stdout=f"KORDEX Quickstart ephemeral CA {trust_flags}\n", stderr="",
                )
                exported = SimpleNamespace(returncode=0, stdout=certificate, stderr="")
                with self.subTest(trust_flags=trust_flags, imported_der=imported_der), \
                        patch("scripts.quickstart_browser_launcher.subprocess.run", side_effect=(listing, exported)), \
                        patch("scripts.quickstart_browser_launcher.ssl.PEM_cert_to_DER_cert", side_effect=(b"exact-ca-der", imported_der)):
                    evidence = nss_ca_trust_evidence(
                        Path(temp) / "nssdb", ca_file, nickname="KORDEX Quickstart ephemeral CA",
                    )
                self.assertFalse(evidence["verified"])

    def test_browser_home_and_profile_are_unique_for_each_journey(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kordex-browser-paths-") as temp:
            parent = Path(temp)
            first_profile, first_home = new_browser_isolation_dirs(parent)
            second_profile, second_home = new_browser_isolation_dirs(parent)
            self.assertNotEqual(first_profile, second_profile)
            self.assertNotEqual(first_home, second_home)
            self.assertTrue(first_profile.is_relative_to(parent))
            self.assertTrue(first_home.is_relative_to(parent))
            self.assertEqual(first_profile.stat().st_mode & 0o777, 0o700)
            self.assertEqual(first_home.stat().st_mode & 0o777, 0o700)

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

    def test_keycloak_error_page_trace_id_is_extracted_without_retaining_page_text(self) -> None:
        issuer = "https://keycloak.localhost:30443/realms/kordex"
        trace_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        body = (
            "<html><p>private message and token=do-not-retain</p>"
            f'<p class="instruction" id="traceId">Support ID: {trace_id}</p></html>'
        )
        observed = oidc_response_observation(
            issuer + "/protocol/openid-connect/auth?state=private-state", issuer,
            400, "text/html; charset=utf-8", response_body=body,
        )
        self.assertIsNotNone(observed)
        assert observed is not None
        self.assertEqual(observed["traceId"], trace_id)
        serialized = json.dumps(observed)
        for private_value in (body, "private message", "do-not-retain", "private-state"):
            self.assertNotIn(private_value, serialized)
        self.assertEqual(keycloak_error_page_trace_id(body), trace_id)

    def test_keycloak_error_page_trace_id_rejects_ambiguous_or_unbounded_content(self) -> None:
        trace_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        self.assertIsNone(keycloak_error_page_trace_id(f"<p>{trace_id}</p>"))
        self.assertIsNone(keycloak_error_page_trace_id(
            f'<p id="traceId">{trace_id}</p><p id="traceId">{trace_id}</p>',
        ))
        self.assertIsNone(keycloak_error_page_trace_id(
            f'<p id="traceId">Support ID: {trace_id}; previous ID: {trace_id}</p>',
        ))
        self.assertIsNone(keycloak_error_page_trace_id(f'<p id="traceId">{trace_id}</p>' + "x" * 8193))
        success = oidc_response_observation(
            "https://keycloak.localhost:30443/realms/kordex/protocol/openid-connect/auth",
            "https://keycloak.localhost:30443/realms/kordex", 200, "text/html",
            response_body=f'<p id="traceId">{trace_id}</p>',
        )
        self.assertNotIn("traceId", success)

    def test_conflicting_response_trace_ids_are_not_used_for_correlation(self) -> None:
        issuer = "https://keycloak.localhost:30443/realms/kordex"
        body_trace = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        header_trace = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
        observed = oidc_response_observation(
            issuer + "/protocol/openid-connect/auth", issuer, 400, "text/html",
            headers={"traceparent": f"00-{header_trace}-1234567890abcdef-01"},
            response_body=f'<p id="traceId">{body_trace}</p>',
        )
        self.assertIsNotNone(observed)
        assert observed is not None
        self.assertTrue(observed["traceIdSourcesDisagree"])
        self.assertNotIn("traceId", observed)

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

    @unittest.skipUnless(os.name == "posix" and Path("/proc").is_dir(), "requires Linux process groups")
    def test_browser_cleanup_waits_for_all_process_group_members(self) -> None:
        launcher = subprocess.Popen(
            ["/bin/bash", "-c", "sleep 30 & wait"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            text=True,
        )
        try:
            group_id = os.getpgid(launcher.pid)
            self.assertTrue(process_group_has_live_members(group_id))
            terminate_browser_group(group_id, launcher)
            self.assertFalse(process_group_has_live_members(group_id))
            self.assertIsNotNone(launcher.poll())
        finally:
            if launcher.poll() is None:
                terminate_browser_group(os.getpgid(launcher.pid), launcher)


@unittest.skipUnless(
    os.name == "posix" and shutil.which("setsid") and Path("/proc").is_dir(),
    "requires Linux PTYs, /proc, and setsid",
)
class QuickstartBrowserLauncherTests(unittest.TestCase):
    def test_nss_quickstart_ca_is_replaced_only_when_fingerprint_changes(self) -> None:
        """Rotating the disposable CA updates only its named NSS trust entry."""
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
                f"mkdir -p {nss_db}\n" + _nss_ca_trust_commands(nss_db, ca_file),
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

            def fingerprint(certificate: Path) -> str:
                result = subprocess.run(
                    ["openssl", "x509", "-in", str(certificate), "-noout", "-fingerprint", "-sha256"],
                    capture_output=True, text=True, check=True,
                )
                return result.stdout.strip().split("=", 1)[1].replace(":", "").lower()

            def stored_fingerprint() -> str:
                exported = subprocess.run(
                    ["certutil", "-L", "-d", "sql:" + str(nss_db),
                     "-n", "KORDEX Quickstart ephemeral CA", "-a"],
                    capture_output=True, check=True,
                )
                result = subprocess.run(
                    ["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
                    input=exported.stdout, capture_output=True, check=True,
                )
                return result.stdout.decode().strip().split("=", 1)[1].replace(":", "").lower()

            ca_a = issue_ca("KORDEX-test-CA-A")
            ca_file.write_bytes(ca_a.read_bytes())
            fingerprint_a = fingerprint(ca_a)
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
            fingerprint_b = fingerprint(ca_b)
            subprocess.run([str(launcher)], check=True, capture_output=True, text=True)
            self.assertEqual(stored_fingerprint(), fingerprint_b)

    def test_repeated_oidc_launch_stages_navigation_for_instrumented_browser(self) -> None:
        """A later CLI sign-in must reuse Chrome and defer navigation until observation."""
        chrome = os.environ.get("PLAYWRIGHT_CHROMIUM") or shutil.which("google-chrome")
        if not chrome or not Path(chrome).is_file():
            self.skipTest("requires an installed Chromium browser")
        if not shutil.which("openssl"):
            self.skipTest("requires OpenSSL for the Quickstart CA fixture")
        chrome_path = Path(chrome).resolve()
        # Some Linux distributions expose google-chrome as a shell wrapper.
        # The Quickstart contract pins Chromium's executable, so exercise the
        # underlying binary rather than treating the wrapper as the browser.
        if chrome_path.is_file() and chrome_path.read_bytes()[:2] == b"#!":
            bundled_binary = chrome_path.parent / "chrome"
            if bundled_binary.is_file() and os.access(bundled_binary, os.X_OK):
                chrome = str(bundled_binary)
        debugging_port = free_loopback_port()

        with tempfile.TemporaryDirectory(prefix="kordex-browser-reuse-") as temp:
            root = Path(temp)
            binary_dir = root / "bin"
            binary_dir.mkdir()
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
            profile = root / "chromium-profile"
            nss_db = root / "browser-home/.pki/nssdb"
            pending_url = root / "browser-pending-url"
            ca_file = root / "ca.crt"
            create_test_ca(ca_file)
            launcher = root / "launch-browser"
            launcher.write_text(
                browser_launcher_script(str(chrome), nss_db, profile, ca_file, pending_url,
                                        debugging_port=debugging_port),
                encoding="utf-8",
            )
            launcher.chmod(0o700)
            env = os.environ.copy()
            env["PATH"] = f"{binary_dir}:{env['PATH']}"
            env["HOME"] = str(root / "browser-home")
            env["XDG_CONFIG_HOME"] = str(root / "browser-home/.config")
            env["XDG_CACHE_HOME"] = str(root / "browser-home/.cache")
            browser_launch = subprocess.Popen(
                [str(launcher), "data:text/html,first"],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            base = f"http://127.0.0.1:{debugging_port}"
            browser_pid: int | None = None
            try:
                deadline = time.monotonic() + 10
                pages: list[str] = []
                while time.monotonic() < deadline:
                    if browser_launch.poll() is not None:
                        break
                    try:
                        with urlopen(base + "/json/list", timeout=0.5) as response:
                            pages = [item.get("url", "") for item in json.load(response) if item.get("type") == "page"]
                        if pages == ["about:blank"]:
                            break
                    except OSError:
                        time.sleep(0.1)
                self.assertEqual(browser_launch.poll(), None, "launcher must remain attached to its browser lifetime")
                self.assertEqual(pages, ["about:blank"], "the launcher must stage, not navigate, the authorization URL")
                self.assertEqual(pending_url.read_text(encoding="utf-8"), "data:text/html,first")

                # Prove the service owning the configured loopback port is the
                # Chromium process launched with this exact profile.
                rows = Path("/proc/net/tcp").read_text(encoding="ascii").splitlines()[1:]
                listener_inodes = {
                    row.split()[9]
                    for row in rows
                    if len(row.split()) > 9
                    and row.split()[1] == f"0100007F:{debugging_port:04X}"
                    and row.split()[3] == "0A"
                }
                owners: set[int] = set()
                for proc in Path("/proc").iterdir():
                    if not proc.name.isdigit():
                        continue
                    try:
                        if any(
                            (link := os.readlink(fd)).startswith("socket:[") and link[8:-1] in listener_inodes
                            for fd in (proc / "fd").iterdir()
                        ):
                            owners.add(int(proc.name))
                    except OSError:
                        continue
                self.assertEqual(len(owners), 1, "CDP listener must have one verified owner")
                browser_pid = owners.pop()
                owner = Path("/proc") / str(browser_pid)
                self.assertEqual(str((owner / "exe").resolve()), str(Path(chrome).resolve()))
                self.assertEqual(owner.stat().st_uid, os.getuid())
                identity = chromium_process_identity(
                    expected_executable=chrome,
                    profile=profile,
                    expected_home=root / "browser-home",
                    port=debugging_port,
                )
                self.assertTrue(identity["verified"], identity)
                self.assertEqual(identity["pid"], browser_pid)
                self.assertTrue(identity["profileMatches"])
                self.assertTrue(identity["homeMatches"])
                self.assertTrue(identity["tlsBypassFlagsAbsent"])
                self.assertEqual(len(identity["executableSha256"]), 64)
                serialized_identity = json.dumps(identity)
                for unsafe_field in ("cmdline", "environment", "--user-data-dir=", "private-state"):
                    self.assertNotIn(unsafe_field, serialized_identity)
                wrong_process_identity = chromium_process_identity(
                    expected_executable=chrome,
                    profile=root / "stale-profile",
                    expected_home=root / "browser-home",
                    port=debugging_port,
                )
                self.assertFalse(wrong_process_identity["verified"])
                self.assertFalse(wrong_process_identity.get("profileMatches", True))
                self.assertNotIn("--user-data-dir", json.dumps(wrong_process_identity))
                raw_args = (owner / "cmdline").read_bytes().split(b"\0")
                process_args = [arg.decode("utf-8", "replace") for arg in raw_args if arg]
                if f"--user-data-dir={profile}" not in process_args:
                    process_args = shlex.split(" ".join(process_args))
                self.assertIn(f"--user-data-dir={profile}", process_args)

                launched = subprocess.run(
                    [str(launcher), "data:text/html,second"], env=env,
                    capture_output=True, text=True, timeout=10, check=False,
                )
                self.assertEqual(launched.returncode, 0, launched.stderr)
                with urlopen(base + "/json/list", timeout=1) as response:
                    pages = [item.get("url", "") for item in json.load(response) if item.get("type") == "page"]
                self.assertEqual(pages, ["about:blank"], "launcher must defer navigation to the instrumented controller")
                self.assertEqual(pending_url.read_text(encoding="utf-8"), "data:text/html,second")
                self.assertEqual(pending_url.stat().st_mode & 0o777, 0o600)

                # A responding CDP port is not sufficient evidence that this
                # is the browser whose isolated NSS trust and profile were
                # inspected. A stale browser with another profile must fail
                # closed before its authorization URL is staged.
                wrong_profile = root / "stale-profile"
                wrong_pending_url = root / "stale-browser-pending-url"
                wrong_launcher = root / "launch-stale-browser"
                wrong_launcher.write_text(
                    browser_launcher_script(
                        str(chrome), nss_db, wrong_profile, ca_file, wrong_pending_url,
                        debugging_port=debugging_port,
                    ),
                    encoding="utf-8",
                )
                wrong_launcher.chmod(0o700)
                rejected = subprocess.run(
                    [str(wrong_launcher), "https://keycloak.localhost/private?state=secret"],
                    env=env, capture_output=True, text=True, timeout=10, check=False,
                )
                self.assertEqual(rejected.returncode, 78, rejected.stderr)
                self.assertIn("Refusing to reuse", rejected.stderr)
                self.assertFalse(wrong_pending_url.exists(), "unverified browser must not receive staged authorization URL")

                # A parent-directory prefix must not count as an exact
                # --user-data-dir value for the running nested profile.
                prefix_pending_url = root / "prefix-browser-pending-url"
                prefix_launcher = root / "launch-prefix-browser"
                prefix_launcher.write_text(
                    browser_launcher_script(str(chrome), nss_db, root, ca_file, prefix_pending_url,
                                            debugging_port=debugging_port),
                    encoding="utf-8",
                )
                prefix_launcher.chmod(0o700)
                prefix_rejected = subprocess.run(
                    [str(prefix_launcher), "https://keycloak.localhost/private?state=secret"],
                    env=env, capture_output=True, text=True, timeout=10, check=False,
                )
                self.assertEqual(prefix_rejected.returncode, 78, prefix_rejected.stderr)
                self.assertFalse(prefix_pending_url.exists(), "profile path prefix must not stage authorization URL")
            finally:
                if browser_pid is not None:
                    try:
                        browser_group_id = os.getpgid(browser_pid)
                    except ProcessLookupError:
                        browser_group_id = None
                    if browser_group_id is not None:
                        terminate_browser_group(browser_group_id, browser_launch)
                else:
                    try:
                        browser_launch.terminate()
                    except ProcessLookupError:
                        pass
                    try:
                        browser_launch.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        browser_launch.kill()
                        browser_launch.wait(timeout=5)
                if browser_launch.stderr:
                    browser_launch.stderr.close()

    def test_chromium_survives_cli_pty_close(self) -> None:
        """A browser opened by the CLI must outlive pexpect closing its PTY."""
        with tempfile.TemporaryDirectory(prefix="kordex-browser-pty-") as temp:
            root = Path(temp)
            if not shutil.which("openssl"):
                self.skipTest("requires OpenSSL for the Quickstart CA fixture")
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
            ca_file = root / "ca.crt"
            create_test_ca(ca_file)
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
                browser_args = args_file.read_text(encoding="utf-8").splitlines()
                self.assertIn(f"--remote-debugging-port={debugging_port}", browser_args)
                self.assertEqual(browser_args[-1], "about:blank")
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
