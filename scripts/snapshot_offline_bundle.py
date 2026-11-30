#!/usr/bin/env python3
"""Validate an offline bundle and optionally copy it to a private staging tree.

Source traversal is descriptor-relative and no-follow. The manifest and full
filesystem inventory are validated before payload files are opened or copied.
Each accepted file is then hashed from the same descriptor whose bytes are
copied. This detects path replacement and ordinary concurrent changes during
acquisition. It does not isolate the staging tree from a hostile process with
the same UID, and filesystem timestamp/durability semantics vary by platform.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import os
import re
import secrets
import signal
import stat
import sys


NAME_RE = re.compile(r"^[A-Za-z0-9._+\-]+$")
ENTRY_RE = re.compile(rb"^([a-f0-9]{64})  ([A-Za-z0-9._/+\-]+)$")
CHUNK_SIZE = 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_SIGNATURE_BYTES = 1024 * 1024


class BundleError(Exception):
    pass


def _flags(*names: str) -> int:
    value = 0
    for name in names:
        value |= getattr(os, name, 0)
    return value


def _check_platform() -> None:
    required = ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "O_CLOEXEC")
    if (not all(getattr(os, flag, 0) for flag in required)
            or os.open not in os.supports_dir_fd
            or os.rename not in os.supports_dir_fd
            or os.stat not in os.supports_dir_fd
            or os.stat not in getattr(os, "supports_follow_symlinks", set())
            or os.mkdir not in os.supports_dir_fd
            or os.unlink not in os.supports_dir_fd
            or os.rmdir not in os.supports_dir_fd
            or os.listdir not in os.supports_fd
            or not hasattr(os, "fstatvfs")):
        raise BundleError("descriptor-relative no-follow access or filesystem-space checks are unavailable")


def _stable(before: os.stat_result, after: os.stat_result, *, directory: bool = False) -> bool:
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    if directory:
        fields = tuple(name for name in fields if name == "st_dev" or name == "st_ino" or name == "st_mode" or name == "st_mtime_ns" or name == "st_ctime_ns")
    return all(getattr(before, name) == getattr(after, name) for name in fields)


def _openat(name: str, flags: int, directory_fd: int) -> int:
    """Small seam for deterministic race tests; production uses openat semantics."""
    return os.open(name, flags, dir_fd=directory_fd)


def _unlinkat(name: str, directory_fd: int) -> None:
    """Small seam for deterministic cleanup-race tests; production uses unlinkat semantics."""
    os.unlink(name, dir_fd=directory_fd)


def _open_source_directory(path: str) -> int:
    # A trailing slash forces some kernels to follow a final symlink even when
    # O_NOFOLLOW is set. Normalize it away before the no-follow directory open.
    normalized = os.path.normpath(os.fspath(path))
    return os.open(normalized, _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"))


def _read_all(fd: int, path: str, max_bytes: int) -> bytes:
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise BundleError(f"{path} is not a singly-linked regular file")
    chunks: list[bytes] = []
    total = 0
    while True:
        block = os.read(fd, CHUNK_SIZE)
        if not block:
            break
        total += len(block)
        if total > max_bytes:
            raise BundleError(f"{path} exceeds the {max_bytes}-byte size limit")
        chunks.append(block)
    after = os.fstat(fd)
    if not _stable(before, after):
        raise BundleError(f"{path} changed while being read")
    return b"".join(chunks)


def _parse_manifest(data: bytes) -> dict[str, str]:
    if b"\0" in data:
        raise BundleError("SHA256SUMS must not contain NUL bytes")
    entries: dict[str, str] = {}
    for raw in data.splitlines():
        match = ENTRY_RE.fullmatch(raw)
        if match is None:
            raise BundleError("invalid SHA256SUMS entry")
        digest = match.group(1).decode("ascii")
        relative = match.group(2).decode("ascii")
        parts = relative.split("/")
        if (relative.startswith("/") or relative.endswith("/")
                or any(part in ("", ".", "..") for part in parts)
                or relative in ("SHA256SUMS", "SHA256SUMS.sig")):
            raise BundleError(f"invalid bundle path in SHA256SUMS: {relative}")
        if relative in entries:
            raise BundleError(f"duplicate SHA256SUMS entry: {relative}")
        entries[relative] = digest
    if not entries:
        raise BundleError("SHA256SUMS contains no entries")
    return entries


class Snapshotter:
    def __init__(self, source: str | int, destination: str | None,
                 ignored_root_entries: dict[str, tuple[int, int]] | None = None):
        self.source = source
        self.destination = destination
        self.ignored_root_entries = ignored_root_entries or {}
        self.root_fd = -1
        self.root_dev = -1
        self.dir_fds: list[tuple[int, str, os.stat_result, tuple[str, ...]]] = []
        self.file_records: dict[str, tuple[int, str, os.stat_result]] = {}
        self.files: dict[str, str] = {}
        self.manifest: dict[str, str] = {}
        self.manifest_digest = ""
        self.destination_parent_fd = -1
        self.destination_name = ""
        self.destination_identity: tuple[int, int] | None = None
        self.created_dirs: dict[str, tuple[int, int]] = {}
        self.created_files: dict[str, tuple[int, int]] = {}

    def run(self) -> None:
        _check_platform()
        destination_fd = -1
        destination_created = False
        failed = False
        try:
            self.root_fd = os.dup(self.source) if isinstance(self.source, int) else _open_source_directory(self.source)
            root_stat = os.fstat(self.root_fd)
            if not stat.S_ISDIR(root_stat.st_mode):
                raise BundleError("bundle root is not a directory")
            self.root_dev = root_stat.st_dev
            root_names = self._begin_dir(self.root_fd, "", root_stat)
            self._scan_dir(self.root_fd, "", root_names)
            self._validate_inventory()

            manifest_fd = self._open_record("SHA256SUMS")
            try:
                manifest_bytes = _read_all(manifest_fd, "SHA256SUMS", MAX_MANIFEST_BYTES)
            finally:
                os.close(manifest_fd)
            self.manifest = _parse_manifest(manifest_bytes)
            self.manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
            if set(self.file_records) - {"SHA256SUMS", "SHA256SUMS.sig"} != set(self.manifest):
                raise BundleError("bundle inventory differs from SHA256SUMS")
            self._validate_directory_inventory()

            if self.destination is not None:
                self._open_private_destination_parent()
                os.mkdir(self.destination_name, 0o700, dir_fd=self.destination_parent_fd)
                destination_created = True
                created_stat = os.stat(self.destination_name, dir_fd=self.destination_parent_fd,
                                       follow_symlinks=False)
                self.destination_identity = (created_stat.st_dev, created_stat.st_ino)
                destination_fd = _openat(
                    self.destination_name,
                    _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"),
                    self.destination_parent_fd,
                )
                opened_stat = os.fstat(destination_fd)
                if self.destination_identity != (opened_stat.st_dev, opened_stat.st_ino):
                    raise BundleError("staging directory changed during open")
                self.created_dirs[""] = self.destination_identity
                self._validate_destination(destination_fd)
                self._check_space(destination_fd)
                destination_dirs = self._create_destination_dirs(destination_fd)
            else:
                destination_dirs = {}
            try:
                self._read_and_hash_files(destination_dirs)
            finally:
                for fd in destination_dirs.values():
                    if fd != destination_fd:
                        os.close(fd)
            self._verify_directories_unchanged()
        except BaseException:
            failed = True
            raise
        finally:
            if destination_fd >= 0:
                os.close(destination_fd)
            self.close()
            try:
                if failed and destination_created:
                    self._remove_destination()
            except OSError as cleanup_error:
                raise BundleError(f"snapshot failed and staging cleanup failed at {self.destination}: {cleanup_error}") from cleanup_error
            finally:
                if self.destination_parent_fd >= 0:
                    os.close(self.destination_parent_fd)
                    self.destination_parent_fd = -1

    def _open_private_destination_parent(self) -> None:
        assert self.destination is not None
        parent, name = os.path.split(os.path.abspath(self.destination))
        if not name or name in (".", ".."):
            raise BundleError("staging destination must name a new child directory")
        self.destination_name = name
        self.destination_parent_fd = os.open(
            parent, _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"))
        metadata = os.fstat(self.destination_parent_fd)
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) & 0o077):
            raise BundleError("staging parent must be owned by the effective user and mode 0700 or stricter")

    def _begin_dir(self, fd: int, relative: str, opened_stat: os.stat_result) -> tuple[str, ...]:
        try:
            names = tuple(sorted(os.listdir(fd)))
            for name in names:
                if not NAME_RE.fullmatch(name):
                    raise BundleError(f"unsafe bundle filename: {relative + name}")
        except BaseException:
            os.close(fd)
            raise
        self.dir_fds.append((fd, relative, opened_stat, names))
        return names

    def _scan_dir(self, source_fd: int, prefix: str, names: tuple[str, ...]) -> None:
        for name in names:
            relative = f"{prefix}/{name}" if prefix else name
            entry_stat = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
            if not prefix and name in self.ignored_root_entries:
                expected = self.ignored_root_entries[name]
                if ((entry_stat.st_dev, entry_stat.st_ino) != expected
                        or not stat.S_ISREG(entry_stat.st_mode) or entry_stat.st_nlink != 1):
                    raise BundleError(f"temporary signature changed before source validation: {name}")
                continue
            if entry_stat.st_dev != self.root_dev:
                raise BundleError(f"mount/device boundary inside bundle: {relative}")
            if stat.S_ISLNK(entry_stat.st_mode):
                raise BundleError(f"symbolic link inside bundle: {relative}")
            if stat.S_ISDIR(entry_stat.st_mode):
                child_fd = _openat(name, _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"), source_fd)
                try:
                    child_stat = os.fstat(child_fd)
                    if not _stable(entry_stat, child_stat, directory=True):
                        raise BundleError(f"directory changed during open: {relative}")
                except BaseException:
                    os.close(child_fd)
                    raise
                child_names = self._begin_dir(child_fd, relative, child_stat)
                self._scan_dir(child_fd, relative, child_names)
                continue
            if not stat.S_ISREG(entry_stat.st_mode) or entry_stat.st_nlink != 1:
                raise BundleError(f"offline bundle permits only singly-linked regular files and directories: {relative}")
            if relative == "SHA256SUMS.sig" and entry_stat.st_size > MAX_SIGNATURE_BYTES:
                raise BundleError(f"SHA256SUMS.sig exceeds the {MAX_SIGNATURE_BYTES}-byte size limit")
            self.file_records[relative] = (source_fd, name, entry_stat)

    def _validate_inventory(self) -> None:
        if "SHA256SUMS" not in self.file_records:
            raise BundleError("SHA256SUMS is missing")
        unexpected = set(self.file_records) - {"SHA256SUMS", "SHA256SUMS.sig"}
        # The manifest contents are read next, but no payload file is opened or
        # copied before exact inventory and directory ancestry are validated.
        if len(unexpected) > MAX_MANIFEST_BYTES // 67:
            raise BundleError("bundle has more files than the bounded SHA256SUMS manifest can describe")

    def _validate_directory_inventory(self) -> None:
        required_dirs: set[str] = set()
        for relative in (*self.manifest.keys(), "SHA256SUMS", *( ("SHA256SUMS.sig",) if "SHA256SUMS.sig" in self.file_records else () )):
            parts = relative.split("/")[:-1]
            for index in range(1, len(parts) + 1):
                required_dirs.add("/".join(parts[:index]))
        actual_dirs = {relative for _, relative, _, _ in self.dir_fds if relative}
        if actual_dirs != required_dirs:
            raise BundleError(f"directory inventory differs from manifest ancestry (unlisted={sorted(actual_dirs-required_dirs)})")

    def _open_record(self, relative: str) -> int:
        parent_fd, name, before = self.file_records[relative]
        fd = _openat(name, _flags("O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"), parent_fd)
        try:
            opened = os.fstat(fd)
            if _stable(before, opened):
                return fd
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
        raise BundleError(f"file changed during open: {relative}")

    def _validate_destination(self, fd: int) -> None:
        metadata = os.fstat(fd)
        if not stat.S_ISDIR(metadata.st_mode):
            raise BundleError("staging path is not a directory")
        if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) & 0o077:
            raise BundleError("staging directory must be owned by the effective user and mode 0700 or stricter")
        parent_stat = os.fstat(self.destination_parent_fd)
        if metadata.st_dev != parent_stat.st_dev:
            raise BundleError("staging directory is not on its validated private parent filesystem")
        self.destination_identity = (metadata.st_dev, metadata.st_ino)

    def _check_space(self, destination_fd: int) -> None:
        space = os.fstatvfs(destination_fd)
        allocation_unit = space.f_frsize or space.f_bsize
        if allocation_unit <= 0:
            raise BundleError("staging filesystem does not report a usable allocation size")
        required_files = sum(
            max(1, (record[2].st_size + allocation_unit - 1) // allocation_unit) * allocation_unit
            for record in self.file_records.values()
        )
        required_directories = (len(self.dir_fds) + 1) * allocation_unit
        required = required_files + required_directories
        available = space.f_bavail * (space.f_frsize or space.f_bsize)
        if required > available:
            raise BundleError(f"insufficient temporary space including block overhead: need {required} bytes, have {available}")
        required_inodes = len(self.file_records) + len(self.dir_fds) + 1
        available_inodes = getattr(space, "f_favail", -1)
        total_inodes = getattr(space, "f_files", 0)
        if total_inodes > 0 and available_inodes >= 0 and required_inodes > available_inodes:
            raise BundleError(f"insufficient temporary inodes: need {required_inodes}, have {available_inodes}")

    def _create_destination_dirs(self, root_fd: int) -> dict[str, int]:
        result = {"": root_fd}
        try:
            for _, relative, _, _ in sorted(self.dir_fds, key=lambda item: item[1].count("/")):
                if not relative:
                    continue
                parent = relative.rpartition("/")[0]
                parent_fd = result[parent]
                leaf = relative.rpartition("/")[2]
                os.mkdir(leaf, 0o700, dir_fd=parent_fd)
                created_stat = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                self.created_dirs[relative] = (created_stat.st_dev, created_stat.st_ino)
                child_fd = _openat(leaf, _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"), parent_fd)
                try:
                    child_stat = os.fstat(child_fd)
                    if self.created_dirs[relative] != (child_stat.st_dev, child_stat.st_ino):
                        raise BundleError(f"staged directory changed during open: {relative}")
                    if child_stat.st_uid != os.geteuid() or stat.S_IMODE(child_stat.st_mode) & 0o077:
                        raise BundleError(f"staged directory is not private: {relative}")
                except BaseException:
                    os.close(child_fd)
                    raise
                result[relative] = child_fd
        except BaseException:
            for fd in result.values():
                if fd != root_fd:
                    os.close(fd)
            raise
        return result

    def _read_and_hash_files(self, destination_dirs: dict[str, int]) -> None:
        for relative in sorted(self.file_records):
            source_fd = self._open_record(relative)
            destination_file_fd = -1
            parent_relative, _, name = relative.rpartition("/")
            try:
                if self.destination is not None:
                    destination_file_fd = os.open(
                        name,
                        _flags("O_WRONLY", "O_CREAT", "O_EXCL", "O_NOFOLLOW", "O_CLOEXEC"),
                        0o600,
                        dir_fd=destination_dirs[parent_relative],
                    )
                    created_file = os.fstat(destination_file_fd)
                    self.created_files[relative] = (created_file.st_dev, created_file.st_ino)
                digest = hashlib.sha256()
                total = 0
                while True:
                    block = os.read(source_fd, CHUNK_SIZE)
                    if not block:
                        break
                    total += len(block)
                    digest.update(block)
                    if destination_file_fd >= 0:
                        view = memoryview(block)
                        while view:
                            written = os.write(destination_file_fd, view)
                            if written <= 0:
                                raise OSError(errno.EIO, "short write made no progress while staging bundle")
                            view = view[written:]
                record_stat = self.file_records[relative][2]
                after = os.fstat(source_fd)
                if total != record_stat.st_size or not _stable(record_stat, after):
                    raise BundleError(f"file changed while being read: {relative}")
                file_digest = digest.hexdigest()
                if relative == "SHA256SUMS":
                    if file_digest != self.manifest_digest:
                        raise BundleError("SHA256SUMS changed between parse and verification")
                elif relative != "SHA256SUMS.sig" and self.manifest[relative] != file_digest:
                    raise BundleError(f"checksum mismatch: {relative}")
                if destination_file_fd >= 0:
                    os.fsync(destination_file_fd)
                    safe_mode = 0o444 | (stat.S_IMODE(record_stat.st_mode) & 0o111)
                    os.fchmod(destination_file_fd, safe_mode)
                    copied = os.fstat(destination_file_fd)
                    if (not stat.S_ISREG(copied.st_mode) or copied.st_nlink != 1
                            or copied.st_uid != os.geteuid()
                            or stat.S_IMODE(copied.st_mode) & 0o222):
                        raise BundleError(f"staged file permissions or identity are unsafe: {relative}")
                self.files[relative] = file_digest
            finally:
                os.close(source_fd)
                if destination_file_fd >= 0:
                    os.close(destination_file_fd)

    def _verify_directories_unchanged(self) -> None:
        for fd, relative, before, names in self.dir_fds:
            after = os.fstat(fd)
            current_names = tuple(sorted(os.listdir(fd)))
            if not _stable(before, after, directory=True) or current_names != names:
                raise BundleError(f"directory changed while snapshotting: {relative or '.'}")

    def _open_created_parent(self, relative: str, root_fd: int) -> int:
        current_fd = os.dup(root_fd)
        prefix = ""
        try:
            for component in relative.split("/")[:-1]:
                prefix = f"{prefix}/{component}" if prefix else component
                child = _openat(component, _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"), current_fd)
                os.close(current_fd)
                current_fd = child
                opened = os.fstat(current_fd)
                if self.created_dirs.get(prefix) != (opened.st_dev, opened.st_ino):
                    raise OSError(errno.ESTALE, "staging directory identity changed during cleanup", prefix)
            return current_fd
        except BaseException:
            os.close(current_fd)
            raise

    def _remove_destination(self) -> None:
        if self.destination_parent_fd < 0:
            return
        current = os.stat(self.destination_name, dir_fd=self.destination_parent_fd, follow_symlinks=False)
        if self.destination_identity != (current.st_dev, current.st_ino):
            raise OSError(errno.ESTALE, "staging path was replaced; refusing cleanup", self.destination_name)
        root_fd = _openat(self.destination_name,
                          _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"),
                          self.destination_parent_fd)
        try:
            root_stat = os.fstat(root_fd)
            if self.destination_identity != (root_stat.st_dev, root_stat.st_ino):
                raise OSError(errno.ESTALE, "staging root identity changed during cleanup", self.destination_name)
            for relative, identity in sorted(self.created_files.items(), key=lambda item: item[0].count("/"), reverse=True):
                parent_fd = self._open_created_parent(relative, root_fd)
                try:
                    leaf = relative.rpartition("/")[2]
                    entry = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                    if (entry.st_dev, entry.st_ino) != identity:
                        raise OSError(errno.ESTALE, "staged file identity changed during cleanup", relative)
                    _unlinkat(leaf, parent_fd)
                finally:
                    os.close(parent_fd)
            for relative, identity in sorted(
                    ((path, value) for path, value in self.created_dirs.items() if path),
                    key=lambda item: item[0].count("/"), reverse=True):
                parent_fd = self._open_created_parent(relative, root_fd)
                try:
                    leaf = relative.rpartition("/")[2]
                    entry = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                    if (entry.st_dev, entry.st_ino) != identity:
                        raise OSError(errno.ESTALE, "staged directory identity changed during cleanup", relative)
                    os.rmdir(leaf, dir_fd=parent_fd)
                finally:
                    os.close(parent_fd)
        finally:
            os.close(root_fd)
        # Check once more after removing the known children. This catches a
        # path replacement that happened during child cleanup before rmdir is
        # attempted. POSIX rmdir is still path-based, so this is not an atomic
        # compare-and-remove against a hostile same-UID process.
        current = os.stat(self.destination_name, dir_fd=self.destination_parent_fd, follow_symlinks=False)
        if self.destination_identity != (current.st_dev, current.st_ino):
            raise OSError(errno.ESTALE, "staging path was replaced during cleanup; refusing removal", self.destination_name)
        os.rmdir(self.destination_name, dir_fd=self.destination_parent_fd)

    def close(self) -> None:
        for fd, _, _, _ in reversed(self.dir_fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.dir_fds.clear()
        self.root_fd = -1


def _snapshot(source: str, destination: str) -> dict[str, str]:
    snapshotter = Snapshotter(source, destination)
    snapshotter.run()
    return snapshotter.files


def _validate_staged(path: str) -> dict[str, str]:
    _check_platform()
    absolute = os.path.abspath(os.path.normpath(path))
    parent, name = os.path.split(absolute)
    parent_fd = os.open(parent, _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"))
    stage_fd = -1
    try:
        parent_stat = os.fstat(parent_fd)
        if (parent_stat.st_uid != os.geteuid() or stat.S_IMODE(parent_stat.st_mode) & 0o077):
            raise BundleError("staged bundle parent must be owned by the effective user and mode 0700 or stricter")
        stage_fd = _openat(name, _flags("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"), parent_fd)
        stage_stat = os.fstat(stage_fd)
        if (stage_stat.st_uid != os.geteuid() or stat.S_IMODE(stage_stat.st_mode) & 0o077
                or stage_stat.st_dev != parent_stat.st_dev):
            raise BundleError("staged bundle must be private, effective-user-owned, and on its private parent's filesystem")
        checked = Snapshotter(stage_fd, None)
        checked.run()
        return checked.files
    finally:
        if stage_fd >= 0:
            os.close(stage_fd)
        os.close(parent_fd)


def _publish_signature(source: str, staged: str, signature_path: str) -> None:
    """Revalidate source/stage content immediately before atomic publication.

    This narrows the window in which a source change can go unnoticed; it is
    not a lock on the source tree and cannot exclude a same-UID writer.
    """
    _check_platform()
    root_fd = _open_source_directory(source)
    temporary_name: str | None = None
    temporary_identity: tuple[int, int] | None = None
    try:
        source_stat = os.fstat(root_fd)
        if (source_stat.st_uid != os.geteuid() or stat.S_IMODE(source_stat.st_mode) & 0o022):
            raise BundleError("signature source directory must be owned by the effective user and not group/other writable")
        staged_digests = _validate_staged(staged)
        staged_digests.pop("SHA256SUMS.sig", None)

        signature_fd = os.open(signature_path, _flags("O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"))
        try:
            signature_stat = os.fstat(signature_fd)
            if (not stat.S_ISREG(signature_stat.st_mode) or signature_stat.st_nlink != 1
                    or signature_stat.st_size > MAX_SIGNATURE_BYTES):
                raise BundleError("generated signature is not a bounded singly-linked regular file")
            signature_bytes = _read_all(signature_fd, "generated signature", MAX_SIGNATURE_BYTES)
        finally:
            os.close(signature_fd)
        if len(signature_bytes) != 64:
            raise BundleError("generated Ed25519 signature must contain exactly 64 bytes")

        temporary_name = f".SHA256SUMS.sig.tmp.{secrets.token_hex(12)}"
        sig_fd = os.open(temporary_name, _flags("O_RDWR", "O_CREAT", "O_EXCL", "O_NOFOLLOW", "O_CLOEXEC"), 0o600, dir_fd=root_fd)
        try:
            temporary_stat = os.fstat(sig_fd)
            temporary_identity = (temporary_stat.st_dev, temporary_stat.st_ino)
            view = memoryview(signature_bytes)
            while view:
                written = os.write(sig_fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short signature write made no progress")
                view = view[written:]
            os.fsync(sig_fd)
            os.fchmod(sig_fd, 0o444)
            os.lseek(sig_fd, 0, os.SEEK_SET)
            if _read_all(sig_fd, "prepared signature", MAX_SIGNATURE_BYTES) != signature_bytes:
                raise BundleError("prepared signature changed before publication")
        finally:
            os.close(sig_fd)

        # Perform the source check after the signature is fully prepared and
        # immediately before rename. The one random temporary entry is pinned
        # by (device,inode) and excluded from content inventory only for this
        # scan. No lock can exclude a same-UID writer after the scan returns.
        verified_source = Snapshotter(
            root_fd, None,
            ignored_root_entries={temporary_name: (temporary_stat.st_dev, temporary_stat.st_ino)},
        )
        verified_source.run()
        source_digests = verified_source.files
        source_digests.pop("SHA256SUMS.sig", None)
        if source_digests != staged_digests:
            raise BundleError("source bundle changed after verification; refusing to publish signature")

        temp_entry = os.stat(temporary_name, dir_fd=root_fd, follow_symlinks=False)
        if temporary_identity != (temp_entry.st_dev, temp_entry.st_ino):
            raise BundleError("prepared signature path changed before publication")
        os.rename(temporary_name, "SHA256SUMS.sig", src_dir_fd=root_fd, dst_dir_fd=root_fd)
        temporary_name = None
        os.fsync(root_fd)
    finally:
        if temporary_name is not None:
            try:
                current = os.stat(temporary_name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if current is not None and temporary_identity == (current.st_dev, current.st_ino):
                os.unlink(temporary_name, dir_fd=root_fd)
        os.close(root_fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    snapshot = subparsers.add_parser("snapshot", help="verify and stage a bundle in a fresh directory")
    snapshot.add_argument("source")
    snapshot.add_argument("destination")
    staged = subparsers.add_parser("validate-staged", help="revalidate an existing private staged tree without copying")
    staged.add_argument("directory")
    publish = subparsers.add_parser("publish-signature", help="revalidate source and atomically publish detached signature")
    publish.add_argument("source")
    publish.add_argument("staged")
    publish.add_argument("signature")
    args = parser.parse_args()
    def terminate(signum, _frame):
        raise KeyboardInterrupt(f"received signal {signum}")
    signal.signal(signal.SIGTERM, terminate)
    try:
        if args.command == "snapshot":
            _snapshot(args.source, args.destination)
        elif args.command == "validate-staged":
            _validate_staged(args.directory)
        else:
            _publish_signature(args.source, args.staged, args.signature)
    except (BundleError, OSError, KeyboardInterrupt) as error:
        print(f"offline bundle snapshot rejected: {error}", file=sys.stderr)
        return 130 if isinstance(error, KeyboardInterrupt) else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
