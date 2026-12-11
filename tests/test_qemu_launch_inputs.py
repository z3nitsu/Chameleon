# SPDX-License-Identifier: GPL-3.0-or-later
"""Direct-launch input pinning through scripted Linux filesystem operations."""

from contextlib import contextmanager
from errno import EACCES, ENODATA
from hashlib import sha256
import os
from pathlib import Path
import stat
from struct import pack_into
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import boot_artifacts as boot, qemu_executable as executable
from chameleon.controller import Budget, RunCancelled
from chameleon.qemu_launch_inputs import open_qemu_boot_inputs
from test_boot_artifacts import INITRD, KERNEL, _Filesystem, policy, state


_EXE = 32
_PARENT = 31
_EXE_NAME = "qemu-system-x86_64"


def _elf(machine: int = 62) -> bytes:
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    pack_into("<HHI", header, 16, 3, machine, 1)
    pack_into("<H", header, 52, 64)
    return bytes(header) + b"synthetic launch bytes"


class _LaunchFilesystem(_Filesystem):
    SEEK_SET = 0

    def __init__(self, raw: bytes | None = None):
        super().__init__()
        if raw is None:
            raw = _elf()
        directory = stat.S_IFDIR | 0o755
        self.paths.update({(10, "usr"): 30, (30, "bin"): _PARENT, (_PARENT, _EXE_NAME): _EXE})
        self.states.update({
            30: state(30, uid=0, mode=directory), _PARENT: state(_PARENT, uid=0, mode=directory),
            _EXE: state(_EXE, uid=0, mode=stat.S_IFREG | 0o755, size=len(raw)),
        })
        self.contents[_EXE] = raw
        self.original = self.contents.copy()
        self.rewinds = []
        self.capability_states = []
        self.capability_reads = []
        self.inheritable = set()

    def get_inheritable(self, descriptor):
        return descriptor in self.inheritable

    def pread(self, descriptor, size, offset):
        return self.original[descriptor][offset:offset + size]

    def lseek(self, descriptor, offset, mode):
        if (offset, mode) != (0, self.SEEK_SET):
            raise AssertionError("Launch inputs may only be rewound")
        self.rewinds.append(descriptor)
        self.contents[descriptor] = self.original[descriptor]
        return 0

    def getxattr(self, descriptor, key):
        self.capability_reads.append((descriptor, key))
        if self.capability_states:
            value = self.capability_states.pop(0)
            if isinstance(value, BaseException):
                raise value
            return value
        raise OSError(ENODATA, "Scripted absence")


class LaunchInputsTests(unittest.TestCase):
    def setUp(self):
        self.cancellation = Event()
        self.budget = Budget("launch-tests", monotonic() + 5, self.cancellation)

    @contextmanager
    def _files(self, fs):
        with (
            patch.object(boot, "os", fs), patch.object(executable, "os", fs),
            patch.object(boot, "_linux_flags", return_value=(1, 2)),
            patch.object(executable, "_linux_flags", return_value=(1, 2)),
            patch.object(executable, "_native_abi", return_value=True),
        ):
            yield

    def _open_executable(self, fs, **path):
        return executable.open_qemu_launch_executable(sha256(fs.original[_EXE]).hexdigest(), self.budget, **path)

    def test_executable_is_the_held_anchored_file_checked_before_and_after_hash(self):
        fs = _LaunchFilesystem()
        with self._files(fs), self._open_executable(fs) as pin:
            descriptor, facts = pin.fd, pin.facts
            self.assertEqual(descriptor, _EXE)
            self.assertEqual(facts.path, "/usr/bin/qemu-system-x86_64")
            self.assertEqual((facts.inode, facts.sha256), (_EXE, sha256(fs.original[_EXE]).hexdigest()))
            self.assertEqual(fs.opens, [(None, "/", 1), (10, "usr", 1), (30, "bin", 1), (_PARENT, _EXE_NAME, 2)])
            self.assertEqual(fs.capability_reads, [(_EXE, "security.capability")] * 2)
            self.assertEqual(fs.rewinds, [_EXE])
            self.assertEqual(fs.read(descriptor, facts.size_bytes), fs.original[_EXE])
            self.assertEqual(fs.closed, [])
        self.assertEqual(fs.closed, [_EXE, _PARENT, 30, 10])

    def test_native_pin_walks_enrolled_alternate_path_and_rejects_entry_replacement(self):
        fs = _LaunchFilesystem()
        path = "/opt/reviewed/qemu-system-x86_64"
        fs.paths.update({(10, "opt"): 30, (30, "reviewed"): _PARENT})
        with self._files(fs), self._open_executable(fs, executable_path=path) as pin:
            self.assertEqual(pin.facts.path, path)
            self.assertEqual((pin.fd, pin.facts.inode), (_EXE, _EXE))
            self.assertEqual(fs.opens, [(None, "/", 1), (10, "opt", 1), (30, "reviewed", 1), (_PARENT, _EXE_NAME, 2)])
            pin.recheck()
            fs.states[33] = state(33, uid=0, mode=stat.S_IFREG | 0o755, size=len(_elf()))
            fs.paths[_PARENT, _EXE_NAME] = 33
            with self.assertRaisesRegex(executable.QemuExecutableError, "changed during inspection"):
                pin.recheck()
        self.assertEqual(fs.closed, [_EXE, _PARENT, 30, 10])

    def test_native_pin_refuses_noncanonical_path_before_opening_files(self):
        class StringSubclass(str):
            pass

        fs = _LaunchFilesystem()
        for path in (StringSubclass("/opt/qemu"), "opt/qemu", "//opt/qemu", "/opt/../qemu", "/opt/qemu/", b"/opt/qemu"):
            with (
                self.subTest(path=path), self._files(fs),
                self.assertRaisesRegex(executable.QemuExecutableError, "canonical absolute"),
                self._open_executable(fs, executable_path=path),
            ):
                self.fail("Invalid executable path was accepted")
        self.assertEqual(fs.opens, [])

    def test_capability_presence_even_after_hash_and_denied_observation_refuse_launch(self):
        for sequence in ([b""], [OSError(ENODATA, "initial absence"), b"attr"], [PermissionError(EACCES, "denied")]):
            fs = _LaunchFilesystem()
            fs.capability_states = sequence.copy()
            with self.subTest(sequence=sequence), self._files(fs), self.assertRaises(executable.QemuExecutableError):
                with self._open_executable(fs):
                    self.fail("Unverified capability state exposed a launch descriptor")
            self.assertEqual(fs.closed[0], _EXE)

    def test_executable_refuses_unsafe_elf_ancestry_and_path_changes(self):
        wrong_elf = _LaunchFilesystem(_elf(machine=183))
        writable = _LaunchFilesystem()
        writable.states[30].st_mode |= stat.S_ISVTX | stat.S_IWOTH
        moved = _LaunchFilesystem()
        moved.states[33] = state(33, uid=0, mode=stat.S_IFREG | 0o755, size=len(_elf()))
        moved.after_read = lambda: moved.paths.__setitem__((_PARENT, _EXE_NAME), 33)
        for filesystem, reason in ((wrong_elf, "ELF header"), (writable, "ancestors"), (moved, "changed during")):
            with self.subTest(reason=reason), self._files(filesystem), self.assertRaisesRegex(executable.QemuExecutableError, reason):
                with self._open_executable(filesystem):
                    self.fail("Unverified executable exposed a launch descriptor")
        self.assertEqual(wrong_elf.reads, [])
        self.assertNotIn((_PARENT, _EXE_NAME, 2), writable.opens)

    def test_kernel_and_initrd_are_held_rewound_and_match_original_receipts(self):
        with self._files(_LaunchFilesystem()):
            expected = boot.inspect_boot_artifacts(policy())
        fs = _LaunchFilesystem()
        with self._files(fs), open_qemu_boot_inputs(policy(), self.budget) as pin:
            kernel, initrd = pin.kernel_fd, pin.initrd_fd
            self.assertEqual(pin.receipt, expected)
            self.assertEqual((kernel, initrd), (20, 21))
            self.assertEqual((fs.read(kernel, len(KERNEL)), fs.read(initrd, len(INITRD))), (KERNEL, INITRD))
            self.assertEqual(fs.closed, [])
        self.assertEqual(fs.rewinds, [20, 21])
        self.assertEqual(fs.closed, [21, 20, 13, 12, 11, 10])

    def test_held_executable_recheck_refuses_replaced_entry_and_new_capability(self):
        fs = _LaunchFilesystem()
        with self._files(fs), self._open_executable(fs) as pin:
            fs.capability_states.append(b"new capability")
            with self.assertRaises(executable.QemuExecutableError):
                pin.recheck()
            fs.states[33] = state(33, uid=0, mode=stat.S_IFREG | 0o755, size=len(_elf()))
            fs.paths[_PARENT, _EXE_NAME] = 33
            with self.assertRaisesRegex(executable.QemuExecutableError, "changed during inspection"):
                pin.recheck()
            self.assertEqual(len(fs.opens), 4)

    def test_held_boot_recheck_refuses_same_inode_changes_and_anchor_replacement(self):
        fs = _LaunchFilesystem()
        with self._files(fs), open_qemu_boot_inputs(policy(), self.budget) as pin:
            initial = fs.states[pin.initrd_fd]
            fs.states[pin.initrd_fd] = state(pin.initrd_fd, mode=initial.st_mode, size=initial.st_size, uid=initial.st_uid)
            fs.states[pin.initrd_fd].st_ctime_ns += 1
            with self.assertRaisesRegex(boot.BootArtifactError, "file changed"):
                pin.recheck()
            fs.states[pin.initrd_fd] = initial
            directory = fs.states[13]
            fs.states[13] = state(13, uid=directory.st_uid, mode=directory.st_mode | stat.S_IWOTH)
            with self.assertRaisesRegex(boot.BootArtifactError, "directory path changed"):
                pin.recheck()
            self.assertEqual(len(fs.opens), 6)

    def test_inheritable_launch_input_is_rejected_before_hashing(self):
        exe_fs = _LaunchFilesystem()
        boot_fs = _LaunchFilesystem()
        exe_fs.inheritable.add(_EXE)
        boot_fs.inheritable.add(21)
        with self._files(exe_fs), self.assertRaises(executable.QemuExecutableError), self._open_executable(exe_fs):
            self.fail("Inheritable executable descriptor was exposed")
        with self._files(boot_fs), self.assertRaises(boot.BootArtifactError), open_qemu_boot_inputs(policy(), self.budget):
            self.fail("Inheritable boot descriptor was exposed")
        self.assertEqual(exe_fs.reads, [])
        self.assertEqual(boot_fs.reads, [])

    def test_cooperative_boot_cancel_releases_inputs_and_preserves_exception(self):
        fs = _LaunchFilesystem()
        fs.after_read = self.cancellation.set
        with self._files(fs), self.assertRaises(RunCancelled), open_qemu_boot_inputs(policy(), self.budget):
            self.fail("Cancelled boot verification exposed a launch descriptor")
        self.assertEqual(fs.reads, [(20, len(KERNEL))])
        self.assertEqual(fs.closed, [21, 20, 13, 12, 11, 10])

    @unittest.skipUnless(sys.platform == "linux", "Native descriptor pinning requires Linux")
    def test_linux_boot_pin_keeps_original_bytes_and_rejects_path_replacement(self):
        with TemporaryDirectory() as directory:
            source = Path(directory)
            kernel, initrd = source / "kernel", source / "initrd"
            for path, raw in ((kernel, KERNEL), (initrd, INITRD)):
                path.write_bytes(raw)
                path.chmod(0o444)
            with open_qemu_boot_inputs(policy(directory, os.getuid()), self.budget) as pin:
                pin.recheck()
                journal_sidecar = source / "batch.sqlite3-journal"
                journal_sidecar.write_bytes(b"a sibling file can change")
                pin.recheck()
                journal_sidecar.unlink()
                pin.recheck()
                old_descriptor = pin.initrd_fd
                replacement = source / "replacement"
                replacement.write_bytes(b"different fixture")
                replacement.chmod(0o444)
                replacement.replace(initrd)
                self.assertEqual(os.pread(old_descriptor, len(INITRD) + 1, 0), INITRD)
                with self.assertRaisesRegex(boot.BootArtifactError, "file changed"):
                    pin.recheck()
            with self.assertRaises(OSError):
                os.fstat(old_descriptor)


if __name__ == "__main__":
    unittest.main()
