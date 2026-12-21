#!/usr/bin/env python3
"""Idempotently align the local Keycloak MFA ACR with the API policy."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from local_oidc_common import KeycloakAdmin, LocalOIDCError, ensure_recovery_acr_configuration, oidc_dir


def read_admin_password(path: Path) -> str:
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size < 16 or info.st_size > 4096):
            raise LocalOIDCError("The local Keycloak admin password file must be owner-only, regular, and bounded")
        value = path.read_text(encoding="utf-8").strip()
    except OSError:
        raise LocalOIDCError("The local Keycloak admin password file is unavailable") from None
    if not value:
        raise LocalOIDCError("The local Keycloak admin password file is empty")
    return value


def main() -> int:
    try:
        local = oidc_dir()
        ca_file = local / "certs" / "ca.crt"
        if not ca_file.is_file() or ca_file.is_symlink():
            raise LocalOIDCError("The local Keycloak CA is unavailable")
        username = os.environ.get("KORDEX_KEYCLOAK_ADMIN_USERNAME", "").strip()
        if not username:
            raise LocalOIDCError("The local Keycloak admin username is not configured")
        admin = KeycloakAdmin(username=username,
                              password=read_admin_password(local / "keycloak-admin-password"),
                              ca_file=ca_file)
        changed = ensure_recovery_acr_configuration(admin)
        print("Local Keycloak recovery ACR verified" + (" and configured." if changed else "."))
        return 0
    except LocalOIDCError as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
