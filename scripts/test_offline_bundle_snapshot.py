#!/usr/bin/env python3
"""Adversarial unit tests for the offline bundle staging boundary.

All material created here is disposable test data. These tests are not release
evidence, artifact approval, or qualification evidence.
"""

from __future__ import annotations

import hashlib
import importlib.util
import errno
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("snapshot_offline_bundle.py")
SPEC = importlib.util.spec_from_file_location("offline_snapshot_under_test", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
snapshotter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(snapshotter)


class OfflineBundleSnapshotTests(unittest.TestCase):
    def make_bundle(self, root: Path, body: bytes = b"approved content\n") -> None:
        payload = root / "payload.bin"
        payload.write_bytes(body)
        (root / "SHA256SUMS").write_text(
            f"{hashlib.sha256(body).hexdigest()}  payload.bin\n", encoding="ascii"
        )

    def test_successful_snapshot_contains_hashed_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            snapshotter._snapshot(str(source), str(target))
            self.assertEqual((target / "payload.bin").read_bytes(), b"approved content\n")
            self.assertEqual((target / "payload.bin").stat().st_mode & 0o222, 0)
            self.assertEqual(target.stat().st_mode & 0o077, 0)

    def test_validate_staged_rehashes_the_existing_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            parent = Path(temp) / "private"
            target = parent / "snapshot"
            source.mkdir()
            parent.mkdir(mode=0o700)
            self.make_bundle(source)
            snapshotter._snapshot(str(source), str(target))
            verified = snapshotter._validate_staged(str(target))
            self.assertEqual(verified["payload.bin"], hashlib.sha256(b"approved content\n").hexdigest())

    def test_validate_staged_rejects_changed_snapshot_content(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            parent = Path(temp) / "private"
            target = parent / "snapshot"
            source.mkdir()
            parent.mkdir(mode=0o700)
            self.make_bundle(source)
            snapshotter._snapshot(str(source), str(target))
            (target / "payload.bin").chmod(0o644)
            (target / "payload.bin").write_bytes(b"changed after snapshot\n")
            with self.assertRaisesRegex(snapshotter.BundleError, "checksum mismatch"):
                snapshotter._validate_staged(str(target))

    def test_validate_staged_requires_private_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            parent = Path(temp) / "public-parent"
            target = parent / "snapshot"
            source.mkdir()
            parent.mkdir(mode=0o755)
            parent.chmod(0o755)
            self.make_bundle(source)
            # Creation checks this boundary, so assemble it in a private
            # directory then move the completed tree beneath the public path.
            private = Path(temp) / "private"
            private.mkdir(mode=0o700)
            staged = private / "snapshot"
            snapshotter._snapshot(str(source), str(staged))
            os.rename(staged, target)
            with self.assertRaisesRegex(snapshotter.BundleError, "staged bundle parent"):
                snapshotter._validate_staged(str(target))

    def test_validate_staged_checks_platform_before_opening_descriptors(self) -> None:
        with mock.patch.object(snapshotter, "_check_platform", side_effect=snapshotter.BundleError("platform gate")) as check:
            with mock.patch.object(os, "open", side_effect=AssertionError("descriptor opened before platform gate")):
                with self.assertRaisesRegex(snapshotter.BundleError, "platform gate"):
                    snapshotter._validate_staged("/not/opened")
        check.assert_called_once_with()

    def test_private_parent_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            parent = Path(temp) / "public-parent"
            source.mkdir()
            self.make_bundle(source)
            parent.mkdir(mode=0o755)
            parent.chmod(0o755)
            with self.assertRaisesRegex(snapshotter.BundleError, "staging parent"):
                snapshotter._snapshot(str(source), str(parent / "snapshot"))
            self.assertFalse((parent / "snapshot").exists())

    def test_platform_check_requires_rename_dirfd_and_nofollow_stat(self) -> None:
        with mock.patch.object(os, "supports_dir_fd", set(os.supports_dir_fd) - {os.rename}):
            with self.assertRaisesRegex(snapshotter.BundleError, "descriptor-relative"):
                snapshotter._check_platform()
        with mock.patch.object(
                os, "supports_follow_symlinks",
                set(os.supports_follow_symlinks) - {os.stat}):
            with self.assertRaisesRegex(snapshotter.BundleError, "descriptor-relative"):
                snapshotter._check_platform()

    def test_cleanup_refuses_to_unlink_a_replaced_staged_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            replacement = Path(temp) / "replacement.bin"
            replacement.write_bytes(b"unrelated replacement must survive cleanup\n")
            original = snapshotter.Snapshotter._read_and_hash_files

            def replace_then_fail(instance, destination_dirs) -> None:
                original(instance, destination_dirs)
                staged = target / "payload.bin"
                staged.unlink()
                os.rename(replacement, staged)
                raise OSError(errno.EIO, "injected failure after staged-file replacement")

            with mock.patch.object(snapshotter.Snapshotter, "_read_and_hash_files", replace_then_fail):
                with self.assertRaisesRegex(snapshotter.BundleError, "staged file identity changed"):
                    snapshotter._snapshot(str(source), str(target))
            self.assertEqual(
                (target / "payload.bin").read_bytes(),
                b"unrelated replacement must survive cleanup\n",
            )

    def test_cleanup_rechecks_root_identity_before_rmdir(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            moved = Path(temp) / "original-staging-root"
            source.mkdir()
            self.make_bundle(source)
            original_unlinkat = snapshotter._unlinkat
            original_read = snapshotter.Snapshotter._read_and_hash_files

            def copy_then_fail(instance, destination_dirs) -> None:
                original_read(instance, destination_dirs)
                raise OSError(errno.EIO, "injected failure before cleanup")

            def replace_root_after_last_child(path, directory_fd):
                result = original_unlinkat(path, directory_fd)
                if path == "payload.bin":
                    os.rename(target, moved)
                    target.mkdir(mode=0o700)
                    (target / "unrelated-sentinel").write_text("preserve me", encoding="ascii")
                return result

            with mock.patch.object(snapshotter, "_unlinkat", side_effect=replace_root_after_last_child):
                with mock.patch.object(snapshotter.Snapshotter, "_read_and_hash_files", copy_then_fail):
                    with self.assertRaisesRegex(snapshotter.BundleError, "staging path was replaced during cleanup"):
                        snapshotter._snapshot(str(source), str(target))
            self.assertEqual((target / "unrelated-sentinel").read_text(encoding="ascii"), "preserve me")

    def test_trailing_slash_does_not_bypass_root_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            real = Path(temp) / "real"
            link = Path(temp) / "link"
            target = Path(temp) / "snapshot"
            real.mkdir()
            self.make_bundle(real)
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(OSError):
                snapshotter._snapshot(str(link) + "/", str(target))
            self.assertFalse(target.exists())

    def test_listed_fifo_is_rejected_without_opening_it(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            os.mkfifo(source / "listed.fifo")
            (source / "SHA256SUMS").write_text(
                f"{hashlib.sha256(b'approved content\\n').hexdigest()}  payload.bin\n"
                + f"{'0' * 64}  listed.fifo\n", encoding="ascii"
            )
            with self.assertRaisesRegex(snapshotter.BundleError, "singly-linked regular files"):
                snapshotter._snapshot(str(source), str(target))
            self.assertFalse(target.exists())

    def test_listed_hard_link_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            body = b"approved content\n"
            (source / "payload.bin").write_bytes(body)
            os.link(source / "payload.bin", source / "alias.bin")
            digest = hashlib.sha256(body).hexdigest()
            (source / "SHA256SUMS").write_text(
                f"{digest}  payload.bin\n{digest}  alias.bin\n", encoding="ascii"
            )
            with self.assertRaisesRegex(snapshotter.BundleError, "singly-linked regular files"):
                snapshotter._snapshot(str(source), str(target))
            self.assertFalse(target.exists())

    def test_oversized_detached_signature_is_rejected_before_payload_open(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            with (source / "SHA256SUMS.sig").open("wb") as stream:
                stream.truncate(snapshotter.MAX_SIGNATURE_BYTES + 1)
            opened: list[str] = []
            original = snapshotter.Snapshotter._open_record

            def track(instance, relative: str) -> int:
                opened.append(relative)
                return original(instance, relative)

            with mock.patch.object(snapshotter.Snapshotter, "_open_record", track):
                with self.assertRaisesRegex(snapshotter.BundleError, "SHA256SUMS.sig exceeds"):
                    snapshotter._snapshot(str(source), str(target))
            self.assertEqual(opened, [], "oversized signature should fail during inventory scan")
            self.assertFalse(target.exists())

    def test_empty_unlisted_directory_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            (source / "empty-unlisted").mkdir()
            with self.assertRaisesRegex(snapshotter.BundleError, "directory inventory"):
                snapshotter._snapshot(str(source), str(target))
            self.assertFalse(target.exists())

    def test_enospc_removes_incomplete_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            with mock.patch.object(os, "write", side_effect=OSError(errno.ENOSPC, "no space left")):
                with self.assertRaises(OSError) as raised:
                    snapshotter._snapshot(str(source), str(target))
            self.assertEqual(raised.exception.errno, errno.ENOSPC)
            self.assertFalse(target.exists(), "incomplete snapshot must be removed after ENOSPC")

    def test_interrupted_snapshot_removes_known_partial_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            with mock.patch.object(os, "write", side_effect=KeyboardInterrupt()):
                with self.assertRaises(KeyboardInterrupt):
                    snapshotter._snapshot(str(source), str(target))
            self.assertFalse(target.exists(), "interrupted snapshot must remove its known partial tree")

    def test_space_precheck_fails_before_creating_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source, b"x" * 8192)
            with mock.patch.object(snapshotter.os, "fstatvfs", return_value=type(
                    "Space", (), {"f_bavail": 1, "f_frsize": 1})()):
                with self.assertRaisesRegex(snapshotter.BundleError, "insufficient temporary space"):
                    snapshotter._snapshot(str(source), str(target))
            self.assertFalse(target.exists())

    def test_dynamic_inode_filesystem_does_not_reject_zero_total_and_available(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            fd = os.open(temp, snapshotter._flags("O_RDONLY", "O_DIRECTORY"))
            try:
                space = type("Space", (), {
                    "f_bavail": 100,
                    "f_frsize": 4096,
                    "f_bsize": 4096,
                    "f_files": 0,
                    "f_favail": 0,
                })()
                with mock.patch.object(snapshotter.os, "fstatvfs", return_value=space):
                    snapshotter.Snapshotter("unused", None)._check_space(fd)
            finally:
                os.close(fd)

    def test_fixed_inode_filesystem_rejects_insufficient_available_inodes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            fd = os.open(temp, snapshotter._flags("O_RDONLY", "O_DIRECTORY"))
            try:
                space = type("Space", (), {
                    "f_bavail": 100,
                    "f_frsize": 4096,
                    "f_bsize": 4096,
                    "f_files": 100,
                    "f_favail": 0,
                })()
                with mock.patch.object(snapshotter.os, "fstatvfs", return_value=space):
                    with self.assertRaisesRegex(snapshotter.BundleError, "insufficient temporary inodes"):
                        snapshotter.Snapshotter("unused", None)._check_space(fd)
            finally:
                os.close(fd)

    def test_destination_directory_creation_closes_child_descriptors_on_keyboard_interrupt(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp) / "stage"
            stage.mkdir(mode=0o700)
            root_fd = os.open(stage, snapshotter._flags("O_RDONLY", "O_DIRECTORY"))
            instance = snapshotter.Snapshotter("unused", None)
            instance.dir_fds = [(-1, "", None, ()), (-1, "a", None, ()), (-1, "a/b", None, ())]
            original_openat = snapshotter._openat
            opened_child_fds: list[int] = []

            def interrupt_on_second_child(name: str, flags: int, directory_fd: int) -> int:
                if name == "b":
                    raise KeyboardInterrupt()
                descriptor = original_openat(name, flags, directory_fd)
                if name == "a":
                    opened_child_fds.append(descriptor)
                return descriptor

            try:
                with mock.patch.object(snapshotter, "_openat", side_effect=interrupt_on_second_child):
                    with self.assertRaises(KeyboardInterrupt):
                        instance._create_destination_dirs(root_fd)
                self.assertEqual(len(opened_child_fds), 1)
                with self.assertRaises(OSError):
                    os.fstat(opened_child_fds[0])
            finally:
                os.close(root_fd)

    def run_with_open_barrier(self, mutate) -> str:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            opened = threading.Event()
            release = threading.Event()
            original_openat = snapshotter._openat
            failures: list[str] = []

            def gated_open(name: str, flags: int, directory_fd: int) -> int:
                fd = original_openat(name, flags, directory_fd)
                if name == "payload.bin":
                    opened.set()
                    if not release.wait(5):
                        os.close(fd)
                        raise TimeoutError("test did not release the open descriptor")
                return fd

            def take_snapshot() -> None:
                try:
                    snapshotter._snapshot(str(source), str(target))
                except Exception as error:  # exact fail-closed cause is asserted below
                    failures.append(str(error))

            with mock.patch.object(snapshotter, "_openat", side_effect=gated_open):
                worker = threading.Thread(target=take_snapshot, daemon=True)
                worker.start()
                self.assertTrue(opened.wait(5), "snapshot never opened the target through openat")
                try:
                    mutate(source)
                finally:
                    release.set()
                worker.join(5)
                self.assertFalse(worker.is_alive(), "snapshot thread did not terminate")

            self.assertTrue(failures, "concurrent source change was accepted")
            self.assertFalse(target.exists(), "failed snapshot must not be consumed")
            return failures[0]

    def test_atomic_path_replacement_during_open_is_rejected(self) -> None:
        def replace(source: Path) -> None:
            replacement = source / "replacement.tmp"
            replacement.write_bytes(b"different but valid-looking content\n")
            os.replace(replacement, source / "payload.bin")

        message = self.run_with_open_barrier(replace)
        self.assertTrue("changed" in message or "inventory" in message)

    def test_in_place_mutation_after_open_is_rejected(self) -> None:
        def mutate(source: Path) -> None:
            (source / "payload.bin").write_bytes(b"changed in place\n")

        message = self.run_with_open_barrier(mutate)
        self.assertTrue("changed" in message or "checksum mismatch" in message, message)

    def test_in_place_mutation_during_stream_read_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            body = b"a" * (snapshotter.CHUNK_SIZE * 2)
            payload = source / "payload.bin"
            payload.write_bytes(body)
            (source / "SHA256SUMS").write_text(
                f"{hashlib.sha256(body).hexdigest()}  payload.bin\n", encoding="ascii"
            )
            payload_identity = (payload.stat().st_dev, payload.stat().st_ino)
            original_read = os.read
            mutated = False

            def mutate_after_first_chunk(fd: int, count: int) -> bytes:
                nonlocal mutated
                block = original_read(fd, count)
                info = os.fstat(fd)
                if (not mutated and (info.st_dev, info.st_ino) == payload_identity and block):
                    mutated = True
                    payload.write_bytes(b"b" * len(body))
                return block

            with mock.patch.object(snapshotter.os, "read", side_effect=mutate_after_first_chunk):
                with self.assertRaisesRegex(snapshotter.BundleError, "changed while being read"):
                    snapshotter._snapshot(str(source), str(target))
            self.assertTrue(mutated)
            self.assertFalse(target.exists())

    def test_parent_directory_replacement_after_open_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            assets = source / "assets"
            assets.mkdir()
            body = b"nested approved bytes\n"
            (assets / "payload.bin").write_bytes(body)
            (source / "SHA256SUMS").write_text(
                f"{hashlib.sha256(body).hexdigest()}  assets/payload.bin\n", encoding="ascii"
            )
            opened = threading.Event()
            release = threading.Event()
            original_openat = snapshotter._openat
            failures: list[str] = []

            def gated_open(name: str, flags: int, directory_fd: int) -> int:
                fd = original_openat(name, flags, directory_fd)
                if name == "assets":
                    opened.set()
                    if not release.wait(5):
                        os.close(fd)
                        raise TimeoutError("test did not release the directory descriptor")
                return fd

            def take_snapshot() -> None:
                try:
                    snapshotter._snapshot(str(source), str(target))
                except Exception as error:
                    failures.append(str(error))

            with mock.patch.object(snapshotter, "_openat", side_effect=gated_open):
                worker = threading.Thread(target=take_snapshot, daemon=True)
                worker.start()
                self.assertTrue(opened.wait(5), "snapshot never opened the nested directory")
                try:
                    os.rename(assets, source / "assets-old")
                    (source / "assets").mkdir()
                    (source / "assets" / "payload.bin").write_bytes(body)
                finally:
                    release.set()
                worker.join(5)
                self.assertFalse(worker.is_alive(), "snapshot thread did not terminate")

            self.assertTrue(failures, "parent directory replacement was accepted")
            self.assertFalse(target.exists(), "failed snapshot must not be consumed")

    def test_manifest_mutation_between_parse_and_copy_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            original_parse = snapshotter._parse_manifest

            def mutate_after_parse(data: bytes) -> dict[str, str]:
                result = original_parse(data)
                (source / "SHA256SUMS").write_text("0" * 64 + "  payload.bin\n", encoding="ascii")
                return result

            with mock.patch.object(snapshotter, "_parse_manifest", side_effect=mutate_after_parse):
                with self.assertRaisesRegex(snapshotter.BundleError, "SHA256SUMS"):
                    snapshotter._snapshot(str(source), str(target))
            self.assertFalse(target.exists(), "failed manifest snapshot must not be consumed")

    def test_publish_signature_rejects_source_change_before_publication(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            snapshotter._snapshot(str(source), str(target))
            signature = Path(temp) / "test.sig"
            signature.write_bytes(b"s" * 64)
            original_run = snapshotter.Snapshotter.run

            def mutate_after_stage_check(instance) -> None:
                if isinstance(instance.source, int) and instance.destination is None:
                    (source / "payload.bin").write_bytes(b"modified immediately before revalidation\n")
                original_run(instance)

            with mock.patch.object(snapshotter.Snapshotter, "run", mutate_after_stage_check):
                with self.assertRaises(snapshotter.BundleError):
                    snapshotter._publish_signature(str(source), str(target), str(signature))
            self.assertFalse((source / "SHA256SUMS.sig").exists())

    def test_publish_signature_checks_platform_before_opening_source(self) -> None:
        with mock.patch.object(snapshotter, "_check_platform", side_effect=snapshotter.BundleError("platform gate")) as check:
            with mock.patch.object(snapshotter, "_open_source_directory", side_effect=AssertionError("source opened before platform gate")):
                with self.assertRaisesRegex(snapshotter.BundleError, "platform gate"):
                    snapshotter._publish_signature("/source", "/staged", "/signature")
        check.assert_called_once_with()

    def test_publish_signature_rejects_staged_tree_with_unprivate_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            private = Path(temp) / "private"
            public = Path(temp) / "public"
            staged = public / "snapshot"
            source.mkdir()
            private.mkdir(mode=0o700)
            public.mkdir(mode=0o755)
            public.chmod(0o755)
            self.make_bundle(source)
            snapshotter._snapshot(str(source), str(private / "snapshot"))
            os.rename(private / "snapshot", staged)
            signature = Path(temp) / "test.sig"
            signature.write_bytes(b"s" * 64)
            with self.assertRaisesRegex(snapshotter.BundleError, "staged bundle parent"):
                snapshotter._publish_signature(str(source), str(staged), str(signature))
            self.assertFalse((source / "SHA256SUMS.sig").exists())

    def test_publish_signature_rejects_group_writable_source_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            snapshotter._snapshot(str(source), str(target))
            signature = Path(temp) / "test.sig"
            signature.write_bytes(b"s" * 64)
            source.chmod(0o770)
            with self.assertRaisesRegex(snapshotter.BundleError, "not group/other writable"):
                snapshotter._publish_signature(str(source), str(target), str(signature))
            self.assertFalse((source / "SHA256SUMS.sig").exists())

    def test_enospc_during_signature_write_publishes_nothing_and_cleans_temp(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            snapshotter._snapshot(str(source), str(target))
            signature = Path(temp) / "test.sig"
            signature.write_bytes(b"s" * 64)
            with mock.patch.object(os, "write", side_effect=OSError(errno.ENOSPC, "no space left")):
                with self.assertRaises(OSError) as raised:
                    snapshotter._publish_signature(str(source), str(target), str(signature))
            self.assertEqual(raised.exception.errno, errno.ENOSPC)
            self.assertFalse((source / "SHA256SUMS.sig").exists())
            self.assertEqual(list(source.glob(".SHA256SUMS.sig.tmp.*")), [])

    def test_unlisted_large_file_is_rejected_before_payload_open(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = Path(temp) / "snapshot"
            source.mkdir()
            self.make_bundle(source)
            (source / "unlisted.bin").write_bytes(b"x" * (1024 * 1024))
            opened: list[str] = []
            original = snapshotter.Snapshotter._open_record

            def track(instance, relative: str) -> int:
                opened.append(relative)
                return original(instance, relative)

            with mock.patch.object(snapshotter.Snapshotter, "_open_record", track):
                with self.assertRaisesRegex(snapshotter.BundleError, "inventory differs"):
                    snapshotter._snapshot(str(source), str(target))
            self.assertEqual(opened, ["SHA256SUMS"], "unlisted payload was opened before rejection")
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
