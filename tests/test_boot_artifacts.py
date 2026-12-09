# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import os
import stat
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from chameleon import boot_artifacts as boot

BASE = "/var/lib/chameleon"
KERNEL = b"synthetic kernel bytes"
INITRD = b"synthetic initrd bytes"
UID = 1234


def pin(path: str, data: bytes, owner_uid: int = UID) -> boot.BootArtifactPin:
    return boot.BootArtifactPin(path, owner_uid, hashlib.sha256(data).hexdigest())


def policy(directory: str = BASE, owner_uid: int = UID) -> boot.BootArtifactsPolicy:
    return boot.BootArtifactsPolicy(
        directory, owner_uid, pin(f"{directory}/kernel", KERNEL, owner_uid), pin(f"{directory}/initrd", INITRD, owner_uid)
    )


def state(inode: int, *, uid: int, mode: int, size: int = 4096, links: int = 1, device: int = 7):
    return SimpleNamespace(
        st_dev=device, st_ino=inode, st_uid=uid, st_gid=uid, st_mode=mode,
        st_nlink=links, st_size=size, st_mtime_ns=100, st_ctime_ns=200,
    )


class BootPolicyTests(unittest.TestCase):
    def test_path_policy_refuses_traversal_ambiguous_syntax_and_bad_identity(self) -> None:
        for path in (
            "kernel", "//var/lib/chameleon/kernel", f"{BASE}//kernel", f"{BASE}/../kernel",
            f"{BASE}/./kernel", f"{BASE}/kernel/", r"C:\lab\kernel", f"{BASE}/with spaces", f"{BASE}/bad\0file",
        ):
            with self.subTest(path=path), self.assertRaisesRegex(boot.BootArtifactError, "canonical absolute"):
                pin(path, KERNEL)
        with self.assertRaisesRegex(boot.BootArtifactError, "numeric Linux UID"):
            pin(f"{BASE}/kernel", KERNEL, owner_uid=True)
        with self.assertRaisesRegex(boot.BootArtifactError, "SHA-256"):
            boot.BootArtifactPin(f"{BASE}/kernel", UID, "A" * 64)

    def test_pins_must_be_distinct_immediate_children(self) -> None:
        enrolled = policy()
        for bad_initrd in (enrolled.kernel, pin(f"{BASE}/nested/initrd", INITRD), pin("/other/initrd", INITRD)):
            with self.subTest(bad_initrd=bad_initrd), self.assertRaisesRegex(boot.BootArtifactError, "distinct direct"):
                replace(enrolled, initrd=bad_initrd)

    def test_platform_failure_precedes_filesystem_access(self) -> None:
        with patch.object(boot.sys, "platform", "win32"), patch.object(boot, "_entry_stat") as lookup:
            with self.assertRaisesRegex(boot.BootArtifactError, "requires Linux"):
                boot.inspect_boot_artifacts(policy())
        lookup.assert_not_called()


class _Filesystem:
    """Model descriptor and path state separately for portable race checks."""

    def __init__(self) -> None:
        directory = stat.S_IFDIR | 0o755
        readonly = stat.S_IFREG | 0o444
        self.paths = {
            (None, "/"): 10,
            (10, "var"): 11,
            (11, "lib"): 12,
            (12, "chameleon"): 13,
            (13, "kernel"): 20,
            (13, "initrd"): 21,
        }
        self.states = {
            10: state(10, uid=0, mode=directory),
            11: state(11, uid=0, mode=directory),
            12: state(12, uid=0, mode=directory),
            13: state(13, uid=UID, mode=stat.S_IFDIR | 0o750),
            20: state(20, uid=UID, mode=readonly, size=len(KERNEL)),
            21: state(21, uid=UID, mode=readonly, size=len(INITRD)),
        }
        self.contents = {20: KERNEL, 21: INITRD}
        self.after_read = None
        self.opens = []
        self.closed = []
        self.reads = []
        self.path = os.path

    def open(self, name, flags, *, dir_fd):
        self.opens.append((dir_fd, name, flags))
        descriptor = self.paths[(dir_fd, name)]
        if flags == 1 and not stat.S_ISDIR(self.states[descriptor].st_mode):
            raise AssertionError("A directory lookup opened a non-directory")
        return descriptor

    def close(self, fd: int) -> None:
        self.closed.append(fd)

    def stat(self, name, *, dir_fd, follow_symlinks):
        if follow_symlinks:
            raise AssertionError("Path metadata must always be read without following symlinks")
        return self.states[self.paths[(dir_fd, name)]]

    def fstat(self, fd):
        return self.states[fd]

    def read(self, fd, size):
        self.reads.append((fd, size))
        data = self.contents[fd]
        self.contents[fd] = data[size:]
        if data and self.after_read is not None:
            mutate, self.after_read = self.after_read, None
            mutate()
        return data[:size]


class BootInspectionTests(unittest.TestCase):
    def inspect(self, filesystem: _Filesystem, enrolled: boot.BootArtifactsPolicy | None = None):
        with patch.object(boot, "os", filesystem), patch.object(boot, "_linux_flags", return_value=(1, 2)):
            return boot.inspect_boot_artifacts(enrolled or policy())

    def test_artifacts_are_both_hashed_from_anchored_descriptors(self) -> None:
        fs = _Filesystem()
        result = self.inspect(fs)
        self.assertEqual(result.scope, "enrolled-boot-files")
        self.assertFalse(result.live_containment_verified)
        self.assertEqual(result.directory_inode, 13)
        self.assertEqual(result.kernel.path, policy().kernel.path)
        self.assertEqual(result.kernel.sha256, hashlib.sha256(KERNEL).hexdigest())
        self.assertEqual(result.kernel.file_bytes, len(KERNEL))
        self.assertEqual(result.initrd.inode, 21)
        self.assertEqual(result.initrd.filesystem_device, 7)
        self.assertEqual(result.initrd.mode, 0o444)
        self.assertEqual(fs.opens, [(None, "/", 1), (10, "var", 1), (11, "lib", 1), (12, "chameleon", 1),
                                    (13, "kernel", 2), (13, "initrd", 2)])
        self.assertEqual(fs.closed, [21, 20, 13, 12, 11, 10])
        self.assertEqual(fs.reads, [(20, len(KERNEL)), (20, 1), (21, len(INITRD)), (21, 1)])
        self.assertEqual(self.inspect(_Filesystem()), result)

    def test_paused_inspection_accepts_only_enrolled_qemu_ownership_and_preserves_boot_identity(self) -> None:
        prepared = self.inspect(_Filesystem())
        qemu_uid = UID + 1
        fs = _Filesystem()
        for descriptor in (20, 21):
            fs.states[descriptor].st_uid = qemu_uid
            fs.states[descriptor].st_gid = qemu_uid
            fs.states[descriptor].st_ctime_ns += 1
        with patch.object(boot, "os", fs), patch.object(boot, "_linux_flags", return_value=(1, 2)):
            with self.assertRaisesRegex(boot.BootArtifactError, "enrolled owner"):
                boot.inspect_boot_artifacts(policy())
            active = boot.inspect_paused_boot_artifacts(policy(), prepared, qemu_uid=qemu_uid)
        self.assertEqual(active.kernel.owner_uid, qemu_uid)
        self.assertEqual(active.kernel.inode, prepared.kernel.inode)
        self.assertEqual(active.initrd.sha256, prepared.initrd.sha256)

        changes = (("st_uid", qemu_uid + 1, "enrolled owner"), ("st_ino", 37, "identities"),
                   ("st_mtime_ns", 101, "identities"), ("st_mode", stat.S_IFREG | 0o644, "0444 mode"))
        for attribute, value, reason in changes:
            with self.subTest(attribute=attribute):
                fs = _Filesystem()
                fs.states[20].st_uid = qemu_uid
                setattr(fs.states[20], attribute, value)
                with (
                    patch.object(boot, "os", fs),
                    patch.object(boot, "_linux_flags", return_value=(1, 2)),
                    self.assertRaisesRegex(boot.BootArtifactError, reason),
                ):
                    boot.inspect_paused_boot_artifacts(policy(), prepared, qemu_uid=qemu_uid)

    def test_untrusted_parents_and_special_files_are_refused_before_reading(self) -> None:
        cases = (
            (11, "st_uid", 999, "untrusted ancestor"),
            (11, "st_mode", stat.S_IFLNK | 0o777, "symlink"),
            (13, "st_mode", stat.S_IFDIR | 0o770, "writable by others"),
            (20, "st_mode", stat.S_IFIFO | 0o444, "single-link regular"),
            (20, "st_mode", stat.S_IFREG | 0o644, "0444 mode"),
            (20, "st_nlink", 2, "single-link regular"),
            (20, "st_uid", 555, "enrolled owner"),
            (20, "st_dev", 99, "directory filesystem"),
            (20, "st_size", boot.MAX_BOOT_ARTIFACT_BYTES, "size"),
        )
        for descriptor, attribute, value, reason in cases:
            with self.subTest(attribute=attribute, value=value):
                fs = _Filesystem()
                setattr(fs.states[descriptor], attribute, value)
                with self.assertRaisesRegex(boot.BootArtifactError, reason):
                    self.inspect(fs)
                self.assertNotIn((13, "kernel", 2), fs.opens)
                self.assertEqual(fs.reads, [])

    def test_changed_bytes_and_size_are_rejected(self) -> None:
        failures = (
            (b"x" * len(KERNEL), "SHA-256"),
            (KERNEL[:1], "shortened"),
            (KERNEL + b"x", "grew"),
        )
        for data, message in failures:
            with self.subTest(message=message), self.assertRaisesRegex(boot.BootArtifactError, message):
                fs = _Filesystem()
                fs.contents[20] = data
                self.inspect(fs)

    def test_replacement_and_new_hardlink_after_open_are_rejected(self) -> None:
        fs = _Filesystem()

        def replace_leaf() -> None:
            fs.states[30] = state(30, uid=UID, mode=stat.S_IFREG | 0o444, size=len(KERNEL))
            fs.paths[(13, "kernel")] = 30

        fs.after_read = replace_leaf
        with self.assertRaisesRegex(boot.BootArtifactError, "artifact path or file changed"):
            self.inspect(fs)

        fs = _Filesystem()
        fs.after_read = lambda: fs.states.__setitem__(
            20, state(20, uid=UID, mode=stat.S_IFREG | 0o444, size=len(KERNEL), links=2)
        )
        with self.assertRaisesRegex(boot.BootArtifactError, "artifact path or file changed"):
            self.inspect(fs)

    def test_ancestor_path_replacement_is_detected_even_with_stable_leaf_descriptors(self) -> None:
        fs = _Filesystem()

        def replace_directory() -> None:
            fs.states[14] = state(14, uid=UID, mode=stat.S_IFDIR | 0o750)
            fs.paths[(12, "chameleon")] = 14

        fs.after_read = replace_directory
        with self.assertRaisesRegex(boot.BootArtifactError, "directory path changed"):
            self.inspect(fs)

    def test_same_inode_under_two_paths_is_refused_decoupled_from_link_count(self) -> None:
        fs = _Filesystem()
        fs.paths[(13, "initrd")] = fs.paths[(13, "kernel")]
        with self.assertRaisesRegex(boot.BootArtifactError, "distinct file identities"):
            self.inspect(fs)
        self.assertEqual(fs.reads, [])


@unittest.skipUnless(sys.platform == "linux", "Native anchored artifact checks require Linux")
class NativeBootInspectionTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.enrolled = policy(self.root.as_posix(), os.geteuid())
        self.kernel = self.root / "kernel"
        self.initrd = self.root / "initrd"
        self.kernel.write_bytes(KERNEL)
        self.initrd.write_bytes(INITRD)
        self.kernel.chmod(0o444)
        self.initrd.chmod(0o444)

    def test_observes_actual_descriptor_identity_and_stays_read_only(self) -> None:
        first = boot.inspect_boot_artifacts(self.enrolled)
        self.assertEqual(first, boot.inspect_boot_artifacts(self.enrolled))
        self.assertEqual(first.kernel.inode, self.kernel.stat().st_ino)
        self.assertEqual(first.initrd.filesystem_device, self.initrd.stat().st_dev)
        self.assertEqual(first.kernel.file_bytes, len(KERNEL))
        self.assertEqual(first.directory_inode, self.root.stat().st_ino)

    def test_hardlinks_and_symlinks_are_refused(self) -> None:
        alias = self.root / "alias"
        os.link(self.initrd, alias)
        with self.assertRaisesRegex(boot.BootArtifactError, "single-link"):
            boot.inspect_boot_artifacts(self.enrolled)
        alias.unlink()
        self.kernel.unlink()
        self.kernel.symlink_to(self.initrd)
        with self.assertRaisesRegex(boot.BootArtifactError, "single-link"):
            boot.inspect_boot_artifacts(self.enrolled)
        linked_parent = self.root / "parent-link"
        linked_parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(boot.BootArtifactError, "symlink"):
            boot.inspect_boot_artifacts(policy(linked_parent.as_posix(), os.geteuid()))
