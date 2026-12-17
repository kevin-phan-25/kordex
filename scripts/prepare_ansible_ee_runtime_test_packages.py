#!/usr/bin/env python3
"""Fetch the signed-metadata-verified Debian package pair used by EE smoke CI.

The SHA-256 values below match the package records from Debian Trixie main and
Trixie security Packages indexes whose InRelease signatures were verified
against the Debian archive keyring on 2026-12-14. CI pins the exact package
bytes; this is test-fixture material, not a production package repository.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import tempfile
from urllib.parse import urlparse
from urllib.request import Request, urlopen


PACKAGE_PAIR = (
    {
        "name": "dbus-session-bus-common",
        "version": "1.16.2-2",
        "filename": "dbus-session-bus-common_1.16.2-2_all.deb",
        "url": "https://deb.debian.org/debian/pool/main/d/dbus/dbus-session-bus-common_1.16.2-2_all.deb",
        "sha256": "98bd27836c7170839ed9c84b00daad9ed7155bd3d42e3f0ec3faf497aafa5f5f",
        "size": 52264,
    },
    {
        "name": "dbus-session-bus-common",
        "version": "1.16.6-0+deb13u1",
        "filename": "dbus-session-bus-common_1.16.6-0+deb13u1_all.deb",
        "url": "https://deb.debian.org/debian-security/pool/updates/main/d/dbus/dbus-session-bus-common_1.16.6-0+deb13u1_all.deb",
        "sha256": "4c4226e33b3b1b9270fe7ee9493d4f5673bf2c6c484e9527417302ad52ee6a88",
        "size": 55056,
    },
)
MAX_PACKAGE_BYTES = 2 * 1024 * 1024


def fetch_package(item: dict, output_dir: Path) -> Path:
    destination = output_dir / item["filename"]
    if destination.exists() or destination.is_symlink():
        raise RuntimeError(f"refusing to overwrite package fixture {item['filename']}")
    fd, temporary_name = tempfile.mkstemp(prefix=".package-", dir=output_dir)
    temporary = Path(temporary_name)
    digest = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(fd, "wb") as target:
            request = Request(item["url"], headers={"User-Agent": "KORDEX-CI-package-fixture/1"})
            try:
                response = urlopen(request, timeout=30)
            except OSError as error:
                raise RuntimeError("cannot download pinned Debian runtime-test package") from error
            with response:
                final = urlparse(response.geturl())
                if (
                    final.scheme != "https"
                    or not final.hostname
                    or not (final.hostname == "debian.org" or final.hostname.endswith(".debian.org"))
                ):
                    raise RuntimeError("Debian package download left the HTTPS Debian domain")
                while True:
                    block = response.read(64 * 1024)
                    if not block:
                        break
                    size += len(block)
                    if size > MAX_PACKAGE_BYTES:
                        raise RuntimeError("Debian test package exceeds its size limit")
                    digest.update(block)
                    target.write(block)
            target.flush()
            os.fsync(target.fileno())
        if size != item["size"] or digest.hexdigest() != item["sha256"]:
            raise RuntimeError(f"Debian package digest or size mismatch: {item['filename']}")
        os.replace(temporary, destination)
        os.chmod(destination, 0o600)
        return destination
    finally:
        if temporary.exists():
            temporary.unlink()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.output_dir.is_symlink() or not args.output_dir.is_dir():
        raise SystemExit("package fixture output must be a real directory")
    for item in PACKAGE_PAIR:
        path = fetch_package(item, args.output_dir)
        print(f"verified {item['name']}={item['version']} sha256={item['sha256']}")
        print(f"fixture={path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
