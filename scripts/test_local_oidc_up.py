from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


REPOSITORY = Path(__file__).resolve().parents[1]
SCRIPT = REPOSITORY / "scripts" / "local-oidc-up.sh"


class LocalOIDCUpOverlayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="kordex-local-oidc-up-")
        self.root = Path(self.temp.name)
        (self.root / "scripts").mkdir()
        (self.root / "deployments" / "local").mkdir(parents=True)
        shutil.copy2(SCRIPT, self.root / "scripts" / SCRIPT.name)
        (self.root / "deployments" / "local" / ".env").write_text("test=true\n")
        for name in ("compose.yaml", "compose.campaigns.yaml", "compose.oidc.yaml"):
            (self.root / "deployments" / "local" / name).write_text("services: {}\n")
        self.oidc = self.root / "oidc"
        self.oidc.mkdir(mode=0o700)
        (self.oidc / "keycloak-admin-password").write_text("test-only\n")
        (self.oidc / "certs").mkdir()
        (self.oidc / "certs" / "ca.crt").write_text("test-only\n")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.capture = self.root / "compose-args"
        self.up_capture = self.root / "up-steps"
        self._write("podman", """#!/bin/sh
case "$*" in
  *"SHOW ssl"*) printf '%s\\n' "${MOCK_PG_SSL:-on}" ;;
  *"State.Status"*) printf 'running\\n' ;;
  *".Image"*) printf 'sha256:test-image\\n' ;;
esac
""")
        self._write("podman-compose", """#!/bin/sh
printf '%s\\n' "$*" >> "$COMPOSE_CAPTURE"
""")
        self._write("curl", """#!/bin/sh
case "$*" in
  *openid-configuration*) printf '{"issuer":"https://keycloak.localhost:8443/realms/kordex"}\\n' ;;
esac
""")
        self._write("python3", """#!/bin/sh
printf '%s\\n' "$*" >> "$UP_CAPTURE"
""")
        env = os.environ.copy()
        env["PATH"] = f"{self.bin}:{env['PATH']}"
        env["COMPOSE_CAPTURE"] = str(self.capture)
        env["UP_CAPTURE"] = str(self.up_capture)
        env["KORDEX_LOCAL_OIDC_DIR"] = str(self.oidc)
        env["KORDEX_KEYCLOAK_ADMIN_USERNAME"] = "kordex-local-admin"
        env["KORDEX_KEYCLOAK_ADMIN_PASSWORD"] = "test-only"
        env["MOCK_PG_SSL"] = "off"
        self.env = env

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write(self, name: str, contents: str) -> None:
        path = self.bin / name
        path.write_text(contents)
        path.chmod(0o700)

    def _run(self, extra_env: dict[str, str] | None = None) -> list[str]:
        env = self.env.copy()
        if extra_env:
            env.update(extra_env)
        result = subprocess.run(
            [str(self.root / "scripts" / SCRIPT.name)],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.capture.read_text().splitlines()

    def test_owner_only_default_overlay_is_passed_to_each_compose_operation(self) -> None:
        overlay = self.oidc / "compose.override.yaml"
        overlay.write_text("services:\n  keycloak:\n    ports:\n      - 10.0.0.1:8443:8443\n")
        overlay.chmod(0o600)

        calls = self._run()

        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn(f"-f {overlay}", call)
        self.assertIn("up -d postgres keycloak", calls[0])
        self.assertIn("up -d control-plane-oidc", calls[1])
        self.assertEqual(self.up_capture.read_text().strip(), str(self.root / "scripts" / "local-oidc-ensure-recovery-acr.py"))

    def test_unsafe_overlay_mode_fails_before_compose(self) -> None:
        overlay = self.oidc / "compose.override.yaml"
        overlay.write_text("services: {}\n")
        overlay.chmod(0o644)
        result = subprocess.run(
            [str(self.root / "scripts" / SCRIPT.name)],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mode 0600", result.stderr)
        self.assertFalse(self.capture.exists())

    def test_symlink_overlay_fails_before_compose(self) -> None:
        target = self.oidc / "actual.yaml"
        target.write_text("services: {}\n")
        target.chmod(0o600)
        (self.oidc / "compose.override.yaml").symlink_to(target)
        result = subprocess.run(
            [str(self.root / "scripts" / SCRIPT.name)],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a symlink", result.stderr)
        self.assertFalse(self.capture.exists())

    def test_missing_explicit_overlay_fails_closed(self) -> None:
        result = subprocess.run(
            [str(self.root / "scripts" / SCRIPT.name)],
            cwd=self.root,
            env=self.env | {"KORDEX_LOCAL_OIDC_COMPOSE_OVERLAY": str(self.oidc / "missing.yaml")},
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not exist", result.stderr)
        self.assertFalse(self.capture.exists())


if __name__ == "__main__":
    unittest.main()
