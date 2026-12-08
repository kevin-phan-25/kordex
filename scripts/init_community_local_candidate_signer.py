#!/usr/bin/env python3
"""Create a dedicated owner-only Cosign identity for local qualification candidates."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys


def main() -> int:
    private_root = Path.home() / ".local/state/kordex/private-candidates"
    signing = private_root / "signing"
    cosign = Path.home() / ".local/state/kordex/private-candidates/tools/bin/cosign"
    private_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_root.chmod(0o700)
    signing.mkdir(mode=0o700, parents=True, exist_ok=True)
    signing.chmod(0o700)
    prefix = signing / "community-local-candidate"
    password_path = signing / "community-local-candidate.password"
    private_key = prefix.with_suffix(".key")
    public_key = prefix.with_suffix(".pub")
    if any(path.exists() or path.is_symlink() for path in (password_path, private_key, public_key)):
        print("local candidate signer already exists; refusing to replace it", file=sys.stderr)
        return 1
    if not cosign.is_file() or cosign.is_symlink():
        print("pinned local Cosign binary is unavailable", file=sys.stderr)
        return 1
    password = secrets.token_urlsafe(48)
    password_path.write_text(password + "\n", encoding="ascii")
    password_path.chmod(0o600)
    env = os.environ.copy()
    env["COSIGN_PASSWORD"] = password
    result = subprocess.run([str(cosign), "generate-key-pair", "--output-key-prefix", str(prefix)],
                            env=env, check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    password = ""
    if result.returncode:
        password_path.unlink(missing_ok=True)
        private_key.unlink(missing_ok=True)
        public_key.unlink(missing_ok=True)
        print("Cosign local candidate key generation failed", file=sys.stderr)
        return 1
    private_key.chmod(0o600)
    public_key.chmod(0o644)
    fingerprint = hashlib.sha256(public_key.read_bytes()).hexdigest()
    print(f"Local candidate signing identity created; public key SHA-256: {fingerprint}")
    print(f"Public key: {public_key}")
    print("Private key and password remain in owner-only local state.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
