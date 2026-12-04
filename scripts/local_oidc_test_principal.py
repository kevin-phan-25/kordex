#!/usr/bin/env python3
"""Create one disposable, least-privilege identity in the loopback OIDC stack."""
from __future__ import annotations

import argparse
import os
import re
import secrets
import stat
import sys
from pathlib import Path

from local_oidc_common import (
    BOOTSTRAP_API,
    KEYCLOAK_ADMIN,
    BootstrapAPI,
    KeycloakAdmin,
    LocalOIDCError,
    admin_credentials,
    grant_membership,
    membership_confirmation,
    oidc_dir,
    provision_user,
    read_env_value,
    SUBJECT_RE,
    UUID_RE,
)


TEST_ROLES = frozenset({"viewer", "operator", "approver"})
EMAIL_DOMAIN = "example.test"
USERNAME_RE = re.compile(r"^kordex-test-[a-z0-9-]{1,80}$")


def require_external_directory(path: Path, repository: Path) -> Path:
    """Reject credential destinations inside the checked-out source tree."""
    resolved = path.resolve()
    try:
        resolved.relative_to(repository.resolve())
    except ValueError:
        return resolved
    raise LocalOIDCError("Refusing to store test credentials inside the repository")


def save_password(directory: Path, username: str, password: str) -> Path:
    """Create an owner-only, non-overwriting password file outside the repo."""
    if not USERNAME_RE.fullmatch(username):
        raise LocalOIDCError("Refusing an invalid disposable test username")
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = directory.lstat()
    except OSError:
        raise LocalOIDCError("Could not prepare the private test-principal directory") from None
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise LocalOIDCError("Test-principal path must be a real directory")
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise LocalOIDCError("Test-principal directory must be owned by the current user")
    if info.st_mode & 0o077:
        raise LocalOIDCError("Test-principal directory must have mode 0700")

    path = directory / f"{username}.password"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(password + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.chmod(path, 0o600)
    except FileExistsError:
        raise LocalOIDCError("Credential file already exists; refusing to replace it") from None
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise LocalOIDCError("Could not securely store the disposable test credential") from None
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--organization", required=True, help="existing local organization UUID")
    parser.add_argument("--role", choices=sorted(TEST_ROLES), default="viewer")
    parser.add_argument(
        "--confirm-loopback-test-profile", action="store_true",
        help="confirm this command is only for the loopback local OIDC development profile",
    )
    args = parser.parse_args()
    if not args.confirm_loopback_test_profile:
        parser.error("pass --confirm-loopback-test-profile to create a disposable local identity")
    if not UUID_RE.fullmatch(args.organization):
        parser.error("organization must be a UUID")

    # These endpoints are intentionally fixed to the local OIDC stack. There
    # are no URL or remote-host overrides in this command.
    if KEYCLOAK_ADMIN != "https://keycloak.localhost:8443" or BOOTSTRAP_API != "http://127.0.0.1:8080":
        print("Local OIDC endpoints are not the expected loopback profile.", file=sys.stderr)
        return 2

    repository = Path(__file__).resolve().parents[1]
    try:
        private_oidc_dir = require_external_directory(oidc_dir(), repository)
    except LocalOIDCError as error:
        print(str(error), file=sys.stderr)
        return 2

    suffix = secrets.token_hex(6)
    username = f"kordex-test-{args.role}-{suffix}"
    email = f"{username}@{EMAIL_DOMAIN}"
    password = secrets.token_urlsafe(36)
    password_path: Path | None = None
    try:
        password_path = save_password(private_oidc_dir / "test-principals", username, password)
        admin_user, admin_password = admin_credentials()
        keycloak = KeycloakAdmin(admin_user, admin_password, private_oidc_dir / "certs/ca.crt")
        subject = provision_user(keycloak, username, email, lambda: password)

        token = read_env_value(repository / "deployments/local/.env", "KORDEX_ADMIN_TOKEN")
        api = BootstrapAPI(token, BOOTSTRAP_API)
        grant_membership(
            api, args.organization, subject, args.role,
            membership_confirmation(args.organization, args.role),
        )
    except LocalOIDCError as error:
        print(str(error), file=sys.stderr)
        if password_path is not None:
            print(f"Credential file retained for recovery: {password_path}", file=sys.stderr)
        return 1
    except OSError:
        print("Local OIDC test-principal setup failed; inspect the local service health.", file=sys.stderr)
        if password_path is not None:
            print(f"Credential file retained for recovery: {password_path}", file=sys.stderr)
        return 1

    if not SUBJECT_RE.fullmatch(subject) or args.role not in TEST_ROLES:
        print("The local OIDC provider returned an invalid test identity.", file=sys.stderr)
        return 1
    print(f"Disposable local principal created: username={username} role={args.role} subject={subject}")
    print(f"Password stored with mode 0600 at: {password_path}")
    print("This principal is for the loopback development OIDC profile only; it is not a human production approval.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
