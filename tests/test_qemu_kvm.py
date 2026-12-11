# SPDX-License-Identifier: GPL-3.0-or-later
"""Scripted and opt-in Linux KVM system API checks."""

from contextlib import contextmanager, nullcontext
import errno
import os
from pathlib import PurePosixPath
import stat
import sys
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_kvm as kvm
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.link_topology import LinkTopologyError, NetworkNamespaceIdentity


_UID = 800
_SYSFS = PurePosixPath("/sys/devices/virtual/misc/kvm")
_ATTRIBUTE = _SYSFS / "dev"
_DEVICE = PurePosixPath("/dev/kvm")
_DEV_FD = 10
_READ_FLAGS = 0x80800 | 0x20000
_DEVICE_FLAGS = _READ_FLAGS | 0x100


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("CHAMELEON_NATIVE_KVM_API_TEST") == "1",
                     "requires an authorized unprivileged Linux KVM test account")
class NativeQemuKvmTests(unittest.TestCase):
    def test_real_registered_device_in_the_current_pinned_namespace(self):
        self.assertEqual(kvm.check_kvm_api(), (0, {
            "scope": "kvm-system-api", "ok": True, "api_version": 12, "vm_creation_verified": False,
        }))


class KvmApiReportTests(unittest.TestCase):
    def setUp(self):
        self.native_abi = self.enterContext(patch.object(kvm, "_native_abi", return_value=True))
        self.enterContext(patch.object(kvm, "os", SimpleNamespace(geteuid=lambda: _UID)))
        self.namespace = object()
        self.pin = self.enterContext(patch.object(kvm, "pin_network_namespace", return_value=nullcontext(self.namespace)))
        self.query = self.enterContext(patch.object(kvm, "require_kvm_api"))

    def test_report_uses_current_account_and_original_scope(self):
        self.assertEqual(kvm.check_kvm_api(), (0, {
            "scope": "kvm-system-api", "ok": True, "api_version": 12, "vm_creation_verified": False,
        }))
        self.pin.assert_called_once_with()
        self.query.assert_called_once()
        self.assertEqual(self.query.call_args.args, (self.namespace,))
        self.assertEqual(self.query.call_args.kwargs["uid"], _UID)
        self.assertIsInstance(self.query.call_args.kwargs["budget"], Budget)

    def test_unsupported_host_is_refused_before_any_inspection(self):
        self.native_abi.return_value = False
        code, report = kvm.check_kvm_api()
        self.assertEqual((code, report["ok"], report["vm_creation_verified"]), (1, False, False))
        self.assertIn("x86-64 Linux", report["error"])
        self.assertNotIn("api_version", report)
        self.pin.assert_not_called()
        self.query.assert_not_called()

    def test_existing_device_permission_denial_reports_errno_without_paths(self):
        def deny(*_args, **_kwargs):
            try:
                raise PermissionError(errno.EACCES, "private detail", "/private/path")
            except PermissionError as exc:
                raise kvm.QemuKvmError("The KVM device could not be queried") from exc

        self.query.side_effect = deny
        code, report = kvm.check_kvm_api()
        self.assertEqual((code, report["ok"], report["error"]), (1, False, "The KVM device could not be queried (EACCES)"))
        self.assertNotIn("api_version", report)

    def test_scope_drift_after_ioctl_prevents_a_success_report(self):
        @contextmanager
        def changing_namespace():
            yield self.namespace
            raise LinkTopologyError("Current Linux network namespace differs from enrollment")

        self.pin.return_value = changing_namespace()
        code, report = kvm.check_kvm_api()
        self.assertEqual((code, report["ok"], report["vm_creation_verified"]), (1, False, False))
        self.assertNotIn("api_version", report)
        self.query.assert_called_once()


def metadata(device, inode, mode, *, uid=0, links=1, device_number=0):
    return SimpleNamespace(
        st_dev=device, st_ino=inode, st_uid=uid, st_gid=70, st_mode=mode, st_nlink=links,
        st_size=0, st_mtime_ns=4, st_ctime_ns=5, st_rdev=device_number,
    )


class QemuKvmTests(unittest.TestCase):
    def setUp(self):
        signed_namespace = NetworkNamespaceIdentity(
            boot_id="00000000-0000-0000-0000-000000000002", device=4, inode=3,
        )
        self.namespace = PinnedNetworkNamespace(3, 4, signed_namespace)
        self.recheck = self.enterContext(patch.object(self.namespace, "recheck"))
        self.budget = Budget("a" * 32, monotonic() + 60)
        self.entries = {
            path: metadata(17, index + 30, stat.S_IFDIR | 0o755)
            for index, path in enumerate((_SYSFS, *_SYSFS.parents[:-1]))
        }
        self.entries[_ATTRIBUTE] = metadata(17, 40, stat.S_IFREG | 0o444)
        self.entries[_DEVICE.parent] = metadata(19, 41, stat.S_IFDIR | 0o755)
        self.entries[_DEVICE] = metadata(19, 42, stat.S_IFCHR | 0o660, device_number=10 * 256 + 232)
        self.handles = {_DEV_FD: _DEVICE.parent}
        self.initial = {}
        self.data = {}
        self.attribute_bytes = b"10:232\n"
        self.other_mount = None
        self.next_fd = 50
        self.os = SimpleNamespace(
            O_RDONLY=0, O_RDWR=2, O_NOFOLLOW=0x20000, O_CLOEXEC=0x80000, O_NONBLOCK=0x800,
            getpid=lambda: 217, getresuid=Mock(return_value=(_UID,) * 3), makedev=lambda major, minor: major * 256 + minor,
            fstat=Mock(side_effect=self._fstat), open=Mock(side_effect=self._open),
            read=Mock(side_effect=self._read), close=Mock(side_effect=self._close),
        )
        self.ioctl = Mock(return_value=12)
        for name, replacement in {
            "os": self.os, "_native_abi": lambda: True, "_descend": Mock(return_value=5),
            "_open_directory": self._open_directory, "_require_sysfs": Mock(), "_mount_id": self._mount,
            "_linux_flags": lambda: (0x30000, _DEVICE_FLAGS),
            "_directory_chain": lambda *_: (SimpleNamespace(initial=self.entries[_DEVICE.parent], fd=_DEV_FD),),
            "_entry_stat": self._entry_stat, "_check_chain": Mock(),
        }.items():
            self.enterContext(patch.object(kvm, name, replacement))
        self.enterContext(patch.dict(sys.modules, {"fcntl": SimpleNamespace(ioctl=self.ioctl)}))

    def _path(self, name, parent):
        return PurePosixPath(name) if parent is None else self.handles[parent] / name

    def _entry_stat(self, name, parent):
        path = self._path(name, parent)
        if path not in self.entries:
            raise FileNotFoundError(errno.ENOENT, "scripted absent entry")
        return self.entries[path]

    def _open(self, name, flags, *, dir_fd=None):
        info = self._entry_stat(name, dir_fd)
        path = self._path(name, dir_fd)
        fd = self.next_fd
        self.next_fd += 1
        self.handles[fd] = path
        self.initial[fd] = info
        if path == _ATTRIBUTE:
            self.data[fd] = self.attribute_bytes
        return fd

    def _open_directory(self, stack, name, *, parent=None):
        fd = self.os.open(name, 0x30000, dir_fd=parent)
        stack.callback(self.os.close, fd)
        return fd

    def _fstat(self, fd):
        return self.initial[fd]

    def _mount(self, fdinfo, fd, inode):
        self.assertEqual(fdinfo, 5)
        self.assertEqual(inode, self.initial[fd].st_ino)
        return 84 if self.handles[fd] == self.other_mount else 83

    def _read(self, fd, length):
        result, self.data[fd] = self.data[fd][:length], self.data[fd][length:]
        return result

    def _close(self, fd):
        self.handles.pop(fd)

    def _check(self, *, uid=_UID, budget=None):
        kvm.require_kvm_api(self.namespace, uid=uid, budget=self.budget if budget is None else budget)

    def _assert_no_device_open(self):
        self.assertFalse(any(call.args[0] == "kvm" and call.kwargs["dir_fd"] == _DEV_FD
                             for call in self.os.open.call_args_list))
        self.ioctl.assert_not_called()
        self.assertEqual(self.handles, {_DEV_FD: _DEVICE.parent})

    def test_exact_resident_device_and_api_open_once_and_close(self):
        self._check()
        (device_fd, command), _ = self.ioctl.call_args
        self.assertEqual(self.initial[device_fd].st_ino, self.entries[_DEVICE].st_ino)
        self.assertEqual(command, 0xAE00)
        self.ioctl.assert_called_once()
        opens = [call for call in self.os.open.call_args_list if call.kwargs["dir_fd"] == _DEV_FD]
        self.assertEqual(len(opens), 1)
        self.assertEqual(opens[0].args, ("kvm", _DEVICE_FLAGS | 2))
        self.assertEqual(self.recheck.call_count, 3)
        self.assertEqual(self.handles, {_DEV_FD: _DEVICE.parent})

    def test_non_native_root_or_wrong_uid_refused_before_files(self):
        for uid in (0, True, _UID + 1):
            with self.subTest(uid=uid), self.assertRaisesRegex(kvm.QemuKvmError, "unprivileged caller"):
                self._check(uid=uid)
        with patch.object(kvm, "_native_abi", return_value=False), self.assertRaises(kvm.QemuKvmError):
            self._check()
        self.os.open.assert_not_called()

    def test_absent_or_unexpected_resident_registration_never_opens_device(self):
        for raw in (b"10:231\n", b"10:232\nunknown", b""):
            self.attribute_bytes = raw
            with self.subTest(raw=raw), self.assertRaisesRegex(kvm.QemuKvmError, "misc device registration"):
                self._check()
        del self.entries[_SYSFS]
        with self.assertRaises(kvm.QemuKvmError) as absent:
            self._check()
        self.assertIsInstance(absent.exception.__cause__, FileNotFoundError)
        self._assert_no_device_open()

    def test_foreign_sysfs_mount_never_opens_device(self):
        self.other_mount = _ATTRIBUTE
        with self.assertRaisesRegex(kvm.QemuKvmError, "pinned sysfs mount"):
            self._check()
        self._assert_no_device_open()

    def test_untrusted_device_node_is_not_opened(self):
        for node in (
            metadata(19, 42, stat.S_IFLNK | 0o777),
            metadata(19, 42, stat.S_IFREG | 0o660),
            metadata(19, 42, stat.S_IFCHR | 0o660, device_number=10 * 256 + 231),
            metadata(19, 42, stat.S_IFCHR | 0o666, device_number=10 * 256 + 232),
            metadata(19, 42, stat.S_IFCHR | 0o660, device_number=10 * 256 + 232, uid=_UID),
            metadata(19, 42, stat.S_IFCHR | 0o660, device_number=10 * 256 + 232, links=2),
            metadata(99, 42, stat.S_IFCHR | 0o660, device_number=10 * 256 + 232),
        ):
            self.entries[_DEVICE] = node
            with self.subTest(node=node), self.assertRaisesRegex(kvm.QemuKvmError, "protected system device"):
                self._check()
        self._assert_no_device_open()

    def test_changed_device_at_open_never_receives_ioctl(self):
        def replace_opened_node(name, flags, *, dir_fd):
            fd = self._open(name, flags, dir_fd=dir_fd)
            if dir_fd == _DEV_FD and name == "kvm":
                self.entries[_DEVICE] = metadata(19, 51, stat.S_IFCHR | 0o660, device_number=10 * 256 + 232)
            return fd

        self.os.open.side_effect = replace_opened_node
        with self.assertRaisesRegex(kvm.QemuKvmError, "changed while opening"):
            self._check()
        self.ioctl.assert_not_called()
        self.assertEqual(self.handles, {_DEV_FD: _DEVICE.parent})

    def test_access_denied_to_system_device_has_no_ioctl_or_fallback(self):
        def deny_kvm(name, flags, *, dir_fd):
            if dir_fd == _DEV_FD and name == "kvm":
                raise PermissionError(errno.EACCES, "scripted unavailable KVM access")
            return self._open(name, flags, dir_fd=dir_fd)

        self.os.open.side_effect = deny_kvm
        with self.assertRaises(kvm.QemuKvmError) as denied:
            self._check()
        self.assertIsInstance(denied.exception.__cause__, PermissionError)
        self.assertEqual(sum(call.kwargs["dir_fd"] == _DEV_FD for call in self.os.open.call_args_list), 1)
        self.ioctl.assert_not_called()
        self.assertEqual(self.handles, {_DEV_FD: _DEVICE.parent})

    def test_registration_replacement_after_version_is_detected(self):
        def replace_registration(_descriptor, _request):
            self.entries[_ATTRIBUTE] = metadata(17, 52, stat.S_IFREG | 0o444)
            return 12

        self.ioctl.side_effect = replace_registration
        with self.assertRaisesRegex(kvm.QemuKvmError, "registration or device changed"):
            self._check()
        self.ioctl.assert_called_once()
        self.assertEqual(self.handles, {_DEV_FD: _DEVICE.parent})

    def test_unsupported_api_or_denied_ioctl_closes_device(self):
        self.ioctl.return_value = 11
        with self.assertRaisesRegex(kvm.QemuKvmError, "supported system API"):
            self._check()
        self.ioctl.side_effect = PermissionError(errno.EPERM, "scripted device restriction")
        with self.assertRaises(kvm.QemuKvmError) as denied:
            self._check()
        self.assertIsInstance(denied.exception.__cause__, PermissionError)
        self.assertEqual(self.handles, {_DEV_FD: _DEVICE.parent})

    def test_expired_or_cancelled_budget_does_not_read_kernel_state(self):
        with self.assertRaises(TimeoutError):
            self._check(budget=Budget(self.budget.run_id, monotonic() - 1))
        cancelled = Event()
        cancelled.set()
        with self.assertRaises(RunCancelled):
            self._check(budget=Budget(self.budget.run_id, self.budget.deadline, cancelled))
        self.recheck.assert_not_called()
        self.os.open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
