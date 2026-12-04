from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from local_oidc_test_principal import require_external_directory, save_password  # noqa: E402
from local_oidc_common import LocalOIDCError  # noqa: E402


class LocalOIDCTestPrincipalTests(unittest.TestCase):
    def test_password_is_created_owner_only_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "test-principals"
            password_file = save_password(directory, "kordex-test-viewer-a1b2", "random-password")
            self.assertEqual(password_file.read_text(), "random-password\n")
            self.assertEqual(password_file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(LocalOIDCError):
                save_password(directory, "kordex-test-viewer-a1b2", "replacement")
            self.assertEqual(password_file.read_text(), "random-password\n")

    def test_refuses_non_test_username(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(LocalOIDCError):
                save_password(Path(temporary), "admin", "random-password")

    def test_refuses_repository_as_credential_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "repo"
            repository.mkdir()
            with self.assertRaises(LocalOIDCError):
                require_external_directory(repository / "credentials", repository)
            outside = require_external_directory(root / "private-state", repository)
            self.assertEqual(outside, root / "private-state")

    def test_refuses_symlinked_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            real = root / "real"
            real.mkdir(mode=0o700)
            link = root / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(LocalOIDCError):
                save_password(link, "kordex-test-operator-a1b2", "random-password")

    @unittest.skipUnless(hasattr(os, "getuid"), "requires POSIX ownership")
    def test_refuses_directory_owned_by_another_user(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "test-principals"
            directory.mkdir(mode=0o700)
            # A mismatched uid can be simulated without changing filesystem ownership.
            from unittest.mock import patch

            original_stat = Path.lstat

            class StatProxy:
                def __init__(self, value):
                    self._value = value

                def __getattr__(self, name):
                    if name == "st_uid":
                        return os.getuid() + 1
                    return getattr(self._value, name)

            def patched_lstat(path):
                value = original_stat(path)
                return StatProxy(value) if path == directory else value

            with patch.object(Path, "lstat", patched_lstat):
                with self.assertRaises(LocalOIDCError):
                    save_password(directory, "kordex-test-viewer-a1b2", "random-password")


if __name__ == "__main__":
    unittest.main()
