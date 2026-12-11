# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import subprocess
import unittest
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import boot_artifacts as boot, qemu_executable as executable
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import HostLinkIdentityError
from test_boot_artifacts import state
from test_qemu_launch_inputs import _EXE, _EXE_NAME, _PARENT, _LaunchFilesystem


_PROCESS_DIR = 3
_EXECUTABLE_FD = 8
_EXECUTABLE_PATH = "/usr/bin/qemu-system-x86_64"
_ALTERNATE_PATH = "/opt/reviewed/qemu/bin/qemu-system-x86_64"
_BYTES = b"Enrolled executable fixture bytes"
_DIGEST = sha256(_BYTES).hexdigest()


class QemuExecutableTests(unittest.TestCase):
    def setUp(self):
        self.budget = Budget("a" * 32, monotonic() + 60)
        self.metadata = SimpleNamespace(
            st_dev=5, st_ino=91, st_size=len(_BYTES), st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o755,
            st_nlink=1, st_mtime_ns=42, st_ctime_ns=51,
        )
        self.directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555)
        self.os = SimpleNamespace(
            O_RDONLY=0, O_CLOEXEC=0o2000000, O_NONBLOCK=0o4000, O_NOCTTY=0o400,
            readlink=Mock(return_value=_EXECUTABLE_PATH), stat=Mock(return_value=self.metadata),
            open=Mock(return_value=_EXECUTABLE_FD), close=Mock(), get_inheritable=Mock(return_value=False),
            fstat=Mock(side_effect=lambda fd: {_PROCESS_DIR: self.directory, _EXECUTABLE_FD: self.metadata}[fd]),
            read=Mock(side_effect=(_BYTES[:8], _BYTES[8:], b"")),
        )
        self.abi = self.enterContext(patch.object(executable, "_native_abi", return_value=True))
        self.procfs = self.enterContext(patch.object(executable, "_require_procfs"))
        self.enterContext(patch.object(executable, "os", self.os))

    def inspect(self, *, process_dir=_PROCESS_DIR, digest=_DIGEST, budget=None):
        return executable.inspect_qemu_executable(process_dir, digest, self.budget if budget is None else budget)

    def test_hashes_the_mapped_file_only_through_the_pinned_process(self):
        expected = executable.QemuExecutableFacts(_EXECUTABLE_PATH, _DIGEST, 5, 91, len(_BYTES), 0, 0, 0o755, 42, 51)
        self.assertEqual(self.inspect(), expected)
        self.procfs.assert_called_once_with(_PROCESS_DIR)
        self.os.readlink.assert_has_calls([call("exe", dir_fd=_PROCESS_DIR)] * 2)
        self.os.stat.assert_has_calls([call("exe", dir_fd=_PROCESS_DIR, follow_symlinks=True)] * 2)
        self.os.open.assert_called_once_with("exe", 0o2004400, dir_fd=_PROCESS_DIR)
        self.os.read.assert_has_calls([call(_EXECUTABLE_FD, size) for size in (len(_BYTES), len(_BYTES) - 8, 1)])
        self.os.get_inheritable.assert_called_once_with(_EXECUTABLE_FD)
        self.os.close.assert_called_once_with(_EXECUTABLE_FD)

    def test_outer_recheck_rejects_a_changed_mapped_inode_without_reading_it(self):
        facts = self.inspect()
        self.os.open.reset_mock()
        self.os.read.reset_mock()
        executable._recheck_qemu_executable(_PROCESS_DIR, facts, self.budget)
        self.metadata.st_ino += 1
        with self.assertRaisesRegex(executable.QemuExecutableError, "changed across"):
            executable._recheck_qemu_executable(_PROCESS_DIR, facts, self.budget)
        self.os.open.assert_not_called()
        self.os.read.assert_not_called()

    def test_live_recheck_matches_alternate_enrolled_path_and_rejects_path_drift(self):
        facts = replace(self.inspect(), path=_ALTERNATE_PATH)
        self.os.readlink.return_value = _ALTERNATE_PATH
        executable._recheck_qemu_executable(_PROCESS_DIR, facts, self.budget)
        for changed in (_EXECUTABLE_PATH, _ALTERNATE_PATH + " (deleted)"):
            self.os.readlink.return_value = changed
            with self.subTest(path=changed), self.assertRaisesRegex(executable.QemuExecutableError, "changed across"):
                executable._recheck_qemu_executable(_PROCESS_DIR, facts, self.budget)
        with self.assertRaisesRegex(executable.QemuExecutableError, "canonical enrolled path"):
            executable._recheck_qemu_executable(_PROCESS_DIR, replace(facts, path="/opt/../qemu"), self.budget)
        self.os.close.assert_called_once_with(_EXECUTABLE_FD)

    def test_refuses_unsupported_platform_or_invalid_input_before_procfs(self):
        for arguments in ({"process_dir": True}, {"digest": _DIGEST.upper()}, {"budget": Budget("a" * 32, float("inf"))}):
            with self.subTest(arguments=arguments), self.assertRaises(executable.QemuExecutableError):
                self.inspect(**arguments)
        self.abi.return_value = False
        with self.assertRaisesRegex(executable.QemuExecutableError, "native x86-64 Linux"):
            self.inspect()
        self.procfs.assert_not_called()

    def test_refuses_non_procfs_wrong_path_and_unlinked_target(self):
        self.procfs.side_effect = HostLinkIdentityError("private detail")
        with self.assertRaisesRegex(executable.QemuExecutableError, "could not be read safely"):
            self.inspect()
        self.os.readlink.assert_not_called()
        self.procfs.side_effect = None
        for path in ("/wrong/qemu-system-x86_64", _EXECUTABLE_PATH + " (deleted)"):
            self.os.readlink.return_value = path
            with self.subTest(path=path), self.assertRaisesRegex(executable.QemuExecutableError, "enrolled QEMU path"):
                self.inspect()
        self.os.open.assert_not_called()

    def test_rejects_unsuitable_metadata_before_opening(self):
        for changed in (
            {"st_uid": 1000}, {"st_mode": stat.S_IFDIR | 0o755}, {"st_mode": stat.S_IFREG | 0o644},
            {"st_mode": stat.S_IFREG | 0o775}, {"st_mode": stat.S_IFREG | 0o757},
            {"st_mode": stat.S_IFREG | 0o4755}, {"st_nlink": 0},
            {"st_size": 0}, {"st_size": 128 * 1024 * 1024 + 1},
        ):
            self.os.stat.return_value = SimpleNamespace(**(vars(self.metadata) | changed))
            with self.subTest(changed=changed), self.assertRaisesRegex(executable.QemuExecutableError, "reviewed profile"):
                self.inspect()
        self.os.open.assert_not_called()

    def test_refuses_unpinned_or_inheritable_file_before_reading(self):
        self.os.get_inheritable.return_value = True
        with self.assertRaisesRegex(executable.QemuExecutableError, "could not be pinned"):
            self.inspect()
        self.os.get_inheritable.return_value = False
        changed = SimpleNamespace(**(vars(self.metadata) | {"st_ino": 92}))
        self.os.fstat.side_effect = (self.directory, changed)
        with self.assertRaisesRegex(executable.QemuExecutableError, "could not be pinned"):
            self.inspect()
        self.os.read.assert_not_called()
        self.assertEqual(self.os.close.call_args_list, [call(_EXECUTABLE_FD)] * 2)

    def test_rejects_extent_or_digest_drift(self):
        for chunks, digest, message in (
            ((_BYTES[:8], b""), _DIGEST, "shortened"),
            ((_BYTES, b"x"), _DIGEST, "grew"),
            ((_BYTES, b""), "0" * 64, "digest differs"),
        ):
            self.os.read.side_effect = chunks
            with self.subTest(message=message), self.assertRaisesRegex(executable.QemuExecutableError, message):
                self.inspect(digest=digest)
        self.assertEqual(self.os.close.call_args_list, [call(_EXECUTABLE_FD)] * 3)

    def test_rechecks_the_link_target_and_open_file_after_hashing(self):
        changed_inode = SimpleNamespace(**(vars(self.metadata) | {"st_ino": 92}))
        changed_time = SimpleNamespace(**(vars(self.metadata) | {"st_ctime_ns": 52}))
        for opened, target, path in (
            (changed_time, self.metadata, _EXECUTABLE_PATH),
            (self.metadata, changed_inode, _EXECUTABLE_PATH),
            (self.metadata, self.metadata, _EXECUTABLE_PATH + " (deleted)"),
        ):
            self.os.fstat.side_effect = (self.directory, self.metadata, opened)
            self.os.stat.side_effect = (self.metadata, target)
            self.os.readlink.side_effect = (_EXECUTABLE_PATH, path)
            self.os.read.side_effect = (_BYTES, b"")
            with self.subTest(opened=opened, target=target, path=path), self.assertRaisesRegex(
                executable.QemuExecutableError, "changed during inspection",
            ):
                self.inspect()
        self.assertEqual(self.os.close.call_args_list, [call(_EXECUTABLE_FD)] * 3)

    def test_denied_read_or_cancellation_closes_the_private_file(self):
        self.os.read.side_effect = PermissionError("private detail")
        with self.assertRaisesRegex(executable.QemuExecutableError, "could not be read safely") as caught:
            self.inspect()
        self.assertNotIn("private detail", str(caught.exception))

        cancellation = Event()

        def cancel_after_chunk(_descriptor, _size):
            cancellation.set()
            return _BYTES[:8]

        self.os.read.reset_mock(side_effect=True)
        self.os.read.side_effect = cancel_after_chunk
        with self.assertRaises(RunCancelled):
            self.inspect(budget=Budget(self.budget.run_id, self.budget.deadline, cancellation))
        self.os.read.assert_called_once_with(_EXECUTABLE_FD, len(_BYTES))
        self.assertEqual(self.os.close.call_args_list, [call(_EXECUTABLE_FD)] * 2)


class LibvirtQemuExecutableTests(unittest.TestCase):
    @contextmanager
    def open_installed(self, filesystem, digest=_DIGEST):
        budget = Budget("a" * 32, monotonic() + 5)
        with (
            patch.object(boot, "os", filesystem), patch.object(executable, "os", filesystem),
            patch.object(executable, "_linux_flags", return_value=(1, 2)),
            patch.object(executable, "_native_abi", return_value=True),
            executable.open_libvirt_qemu_executable(digest, budget) as pinned,
        ):
            yield pinned

    def test_holds_fixed_path_and_rejects_replacement_without_native_exec_checks(self):
        filesystem = _LaunchFilesystem(_BYTES)
        with self.open_installed(filesystem) as pinned:
            self.assertEqual(pinned.facts, executable.QemuExecutableFacts(
                _EXECUTABLE_PATH, _DIGEST, filesystem.states[_EXE].st_dev, _EXE, len(_BYTES), 0, 0, 0o755,
                filesystem.states[_EXE].st_mtime_ns, filesystem.states[_EXE].st_ctime_ns,
            ))
            self.assertEqual(filesystem.opens, [(None, "/", 1), (10, "usr", 1), (30, "bin", 1), (_PARENT, _EXE_NAME, 2)])
            self.assertEqual(filesystem.capability_reads, [])
            pinned.recheck()
            self.assertEqual(filesystem.closed, [])
            filesystem.states[33] = state(33, uid=0, mode=stat.S_IFREG | 0o755, size=len(_BYTES))
            filesystem.contents[33] = _BYTES
            filesystem.paths[_PARENT, _EXE_NAME] = 33
            with self.assertRaisesRegex(executable.QemuExecutableError, "changed during inspection"):
                pinned.recheck()
            self.assertEqual(filesystem.capability_reads, [])
        self.assertEqual(filesystem.closed, [_EXE, _PARENT, 30, 10])

    def test_refuses_wrong_digest_and_rechecks_root_owned_ancestor(self):
        filesystem = _LaunchFilesystem(_BYTES)
        with self.assertRaisesRegex(executable.QemuExecutableError, "digest differs"), self.open_installed(filesystem, "0" * 64):
            self.fail("A wrong digest exposed a libvirt file pin")
        self.assertEqual(filesystem.closed, [_EXE, _PARENT, 30, 10])

        filesystem = _LaunchFilesystem(_BYTES)
        with self.open_installed(filesystem) as pinned:
            ancestor = filesystem.states[30]
            filesystem.states[30] = SimpleNamespace(**(vars(ancestor) | {"st_mode": ancestor.st_mode | stat.S_IWGRP}))
            with self.assertRaisesRegex(executable.QemuExecutableError, "Could not recheck"):
                pinned.recheck()
        self.assertEqual(filesystem.closed, [_EXE, _PARENT, 30, 10])


@unittest.skipUnless(executable._native_abi(), "Requires native x86-64 Linux")
class NativeLibvirtQemuExecutableTests(unittest.TestCase):
    def test_installed_file_matches_the_mapped_inode_of_an_owned_inert_child(self):
        path = Path("/usr/bin/cat")
        try:
            info = path.lstat()
        except FileNotFoundError:
            self.skipTest("No installed inert cat at the fixed test path")
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or not 0 < info.st_size <= 1024 * 1024:
            self.skipTest("The inert cat is not a bounded root-owned regular file")
        with path.open("rb") as source:
            raw = source.read(info.st_size + 1)
        self.assertEqual(len(raw), info.st_size)
        budget = Budget("a" * 32, monotonic() + 10)
        with (
            patch.object(executable, "_QEMU_EMULATOR", path.as_posix()),
            executable.open_libvirt_qemu_executable(sha256(raw).hexdigest(), budget) as pinned,
        ):
            self.assertFalse(os.get_inheritable(pinned.fd))
            self.assertTrue(os.path.samestat(info, os.fstat(pinned.fd)))
            with subprocess.Popen(
                [path.as_posix()], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C"}, close_fds=True,
            ) as child:
                self.assertIsNotNone(child.stdin)
                try:
                    process = os.open(f"/proc/{child.pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    try:
                        observed = executable.inspect_qemu_executable(process, pinned.facts.sha256, budget)
                        self.assertEqual(observed, pinned.facts)
                        executable._recheck_qemu_executable(process, observed, budget)
                    finally:
                        os.close(process)
                    pinned.recheck()
                finally:
                    child.stdin.close()
                    try:
                        self.assertEqual(child.wait(timeout=5), 0)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
                        raise


if __name__ == "__main__":
    unittest.main()
