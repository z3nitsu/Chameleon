# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.link_upper_state import LinkUpperStateError
from chameleon.unix_diag_capability import UnixDiagCapabilityError, hold_unix_diag_capability
from chameleon.unix_diag_proc import BuiltinSnapshot, TransportSnapshot, UnixDiagProcError, _FileSnapshot

_MODULE = "/sys/module/unix_diag"
_STATE = f"{_MODULE}/initstate"
_PROC_FDINFO = "/proc/22/task/33/fdinfo"


class _Sysfs:
    """Synthetic sysfs and fdinfo observations, with no live host access."""

    def __init__(self):
        self.nodes = {
            name: SimpleNamespace(st_dev=7, st_ino=number, st_mode=stat.S_IFDIR, mount=12)
            for number, name in enumerate(("/sys", "/sys/module", _MODULE, _STATE), start=1)
        }
        self.nodes[_STATE].st_mode = stat.S_IFREG
        self.nodes[_PROC_FDINFO] = SimpleNamespace(st_dev=33, st_ino=34, st_mode=stat.S_IFDIR, mount=2)
        self.handles = {}
        self.next_fd = 40
        self.state = b"live\n"
        self.read = Mock(side_effect=self._read)
        self.open = Mock(side_effect=self._open)
        self.stat = Mock(side_effect=self._stat)
        self.require_sysfs = Mock()
        self.os = SimpleNamespace(
            O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, O_CLOEXEC=4, getpid=lambda: 22,
            open=self.open, close=self.handles.pop, read=self.read, stat=self.stat, fstat=self._fstat,
        )

    def _name(self, name, parent):
        if parent is None:
            return name
        return f"{self.handles[parent].name}/{name}"

    def _stat(self, name, *, dir_fd, follow_symlinks):
        if follow_symlinks:
            raise AssertionError("checked path must use no-follow stat")
        full = self._name(name, dir_fd)
        try:
            return self.nodes[full]
        except KeyError as exc:
            raise FileNotFoundError(errno.ENOENT, full) from exc

    def _allocate(self, name):
        fd = self.next_fd
        self.next_fd += 1
        metadata = self._stat(name, dir_fd=None, follow_symlinks=False)
        self.handles[fd] = SimpleNamespace(name=name, offset=0, metadata=SimpleNamespace(**vars(metadata)))
        return fd

    def _open(self, name, flags, *, dir_fd):
        assert name == "initstate" and self._name(name, dir_fd) == _STATE and flags == 7
        return self._allocate(_STATE)

    def _fstat(self, fd):
        return self.handles[fd].metadata

    def _read(self, fd, count):
        entry = self.handles[fd]
        assert entry.name == _STATE and count in (1, 6)
        value = self.state[entry.offset:entry.offset + count]
        entry.offset += len(value)
        return value

    def _open_directory(self, stack, name, *, parent=None):
        fd = self._allocate(self._name(name, parent))
        stack.callback(self.handles.pop, fd)
        return fd

    def _descend(self, stack, proc, *parts):
        assert proc == 100 and parts == ("22", "task", "33", "fdinfo")
        return self._open_directory(stack, _PROC_FDINFO)

    def _mount_id(self, fdinfo, fd, inode):
        assert self.handles[fdinfo].name == _PROC_FDINFO and self._fstat(fd).st_ino == inode
        return self._fstat(fd).mount


class UnixDiagCapabilityTests(unittest.TestCase):
    def setUp(self):
        self.fs = _Sysfs()
        self.namespace = PinnedNetworkNamespace(
            100, 101, NetworkNamespaceIdentity(boot_id="11111111-1111-4111-8111-111111111111", device=1, inode=2),
        )
        self.namespace.recheck = Mock()
        self.platform = SimpleNamespace(platform="linux")
        self.enterContext(patch.multiple(
            "chameleon.unix_diag_capability", os=self.fs.os, sys=self.platform,
            _require_sysfs=self.fs.require_sysfs, _open_directory=self.fs._open_directory,
            _mount_id=self.fs._mount_id, _descend=self.fs._descend, get_native_id=lambda: 33,
        ))
        self.transport = TransportSnapshot(2, (33, 406), 801)
        self.observe_transport = self.enterContext(patch(
            "chameleon.unix_diag_capability.observe_sock_diag_transport", return_value=self.transport,
        ))
        self.observe_builtin = self.enterContext(patch(
            "chameleon.unix_diag_capability.observe_builtin_unix_diag",
            side_effect=UnixDiagProcError("Built-in configuration unavailable"),
        ))

    def test_bracket_retains_original_descriptors_and_checks_current_state(self):
        with hold_unix_diag_capability(self.namespace) as capability:
            self.assertEqual(capability.source, "live-module")
            self.assertEqual({fd.name for fd in self.fs.handles.values()}, set(self.fs.nodes))
            original = set(self.fs.handles)
            capability.recheck()
            self.assertEqual(set(self.fs.handles), original)
        self.assertEqual(self.fs.handles, {})
        self.assertEqual(self.namespace.recheck.call_count, 6)
        self.assertEqual(self.fs.require_sysfs.call_count, 3)
        self.assertEqual(self.observe_transport.call_count, 3)
        self.observe_builtin.assert_not_called()
        self.assertEqual([call.args[1] for call in self.fs.read.call_args_list], [6, 1] * 3)
        with self.assertRaisesRegex(UnixDiagCapabilityError, "closed"):
            capability.recheck()

    def test_requires_native_platform_and_typed_pin_before_access(self):
        self.platform.platform = "win32"
        with self.assertRaisesRegex(UnixDiagCapabilityError, "pinned Linux"):
            with hold_unix_diag_capability(self.namespace):
                self.fail("non-Linux bracket unexpectedly entered")
        self.platform.platform = "linux"
        with self.assertRaisesRegex(UnixDiagCapabilityError, "pinned Linux"):
            with hold_unix_diag_capability(object()):
                self.fail("unbound bracket unexpectedly entered")
        self.namespace.recheck.assert_not_called()
        self.fs.require_sysfs.assert_not_called()

    def test_refuses_missing_module_or_missing_initstate_without_probe(self):
        for path in (_MODULE, _STATE):
            with self.subTest(path=path), patch.dict(self.fs.nodes):
                del self.fs.nodes[path]
                with self.assertRaisesRegex(UnixDiagCapabilityError, "already loaded"):
                    with hold_unix_diag_capability(self.namespace):
                        self.fail("missing live-module state allowed the body")
                self.assertEqual(self.fs.handles, {})
        self.fs.read.assert_not_called()

    def test_refuses_non_sysfs_and_overmounted_module_entries(self):
        self.fs.require_sysfs.side_effect = LinkUpperStateError("not sysfs")
        with self.assertRaisesRegex(UnixDiagCapabilityError, "already loaded"):
            with hold_unix_diag_capability(self.namespace):
                self.fail("fake sysfs allowed the body")
        self.fs.require_sysfs.side_effect = None
        for path in ("/sys/module", _MODULE, _STATE):
            with self.subTest(path=path), patch.object(self.fs.nodes[path], "mount", 999):
                with self.assertRaisesRegex(UnixDiagCapabilityError, "crossed its pinned mount"):
                    with hold_unix_diag_capability(self.namespace):
                        self.fail("same-device overmount allowed the body")
        self.fs.read.assert_not_called()

    def test_refuses_symlink_and_different_device_before_opening_initstate(self):
        for field, value in (("st_mode", stat.S_IFLNK), ("st_dev", 999)):
            with self.subTest(field=field), patch.object(self.fs.nodes[_STATE], field, value):
                with self.assertRaisesRegex(UnixDiagCapabilityError, "regular sysfs attribute"):
                    with hold_unix_diag_capability(self.namespace):
                        self.fail("foreign initstate allowed the body")
        self.fs.open.assert_not_called()

    def test_requires_exact_live_bytes(self):
        for data in (b"", b"live", b"live\n\n", b"coming\n", b"going\n", b"LIVE\n", b"live\n\x00"):
            with self.subTest(data=data), patch.object(self.fs, "state", data):
                with self.assertRaisesRegex(UnixDiagCapabilityError, "exact live state"):
                    with hold_unix_diag_capability(self.namespace):
                        self.fail("invalid initstate allowed the body")
        self.assertEqual(self.fs.handles, {})

    def test_refuses_replaced_module_or_initstate_even_when_still_live(self):
        for path in (_MODULE, _STATE):
            with self.subTest(path=path), self.assertRaisesRegex(UnixDiagCapabilityError, "sysfs mount changed"):
                with hold_unix_diag_capability(self.namespace):
                    self.fs.nodes[path].st_ino += 10
            self.assertEqual(self.fs.handles, {})

    def test_refuses_namespace_change_and_marks_escaped_capability_closed(self):
        with self.assertRaisesRegex(UnixDiagCapabilityError, "already loaded"):
            with hold_unix_diag_capability(self.namespace) as capability:
                self.namespace.recheck.side_effect = HostLinkIdentityError("namespace changed")
        with self.assertRaisesRegex(UnixDiagCapabilityError, "closed"):
            capability.recheck()
        self.assertEqual(self.fs.handles, {})

    def test_rejects_disappearance_at_context_exit(self):
        with self.assertRaisesRegex(UnixDiagCapabilityError, "already loaded"):
            with hold_unix_diag_capability(self.namespace):
                del self.fs.nodes[_MODULE]
        self.assertEqual(self.fs.handles, {})
        self.observe_builtin.assert_not_called()

    def test_missing_module_can_use_separate_built_in_and_transport_evidence(self):
        del self.fs.nodes[_MODULE]
        self.observe_builtin.side_effect = None
        self.observe_builtin.return_value = BuiltinSnapshot(
            2, _FileSnapshot((33, 40), b"config"), _FileSnapshot((33, 41), b"cmdline"), None,
        )
        with hold_unix_diag_capability(self.namespace) as capability:
            self.assertEqual(capability.source, "built-in")
            capability.recheck()
        self.assertEqual(self.observe_builtin.call_count, 3)
        self.assertEqual(self.observe_transport.call_count, 3)
        self.assertEqual(self.fs.handles, {})

    def test_requires_transport_before_yield_and_detects_replacement(self):
        self.observe_transport.side_effect = UnixDiagProcError("No SOCK_DIAG kernel socket")
        with self.assertRaisesRegex(UnixDiagCapabilityError, "No SOCK_DIAG"):
            with hold_unix_diag_capability(self.namespace):
                self.fail("A module-only proof permitted observation")
        self.observe_transport.side_effect = None
        with self.assertRaisesRegex(UnixDiagCapabilityError, "transport changed"):
            with hold_unix_diag_capability(self.namespace):
                self.observe_transport.return_value = TransportSnapshot(2, (33, 406), 802)
        self.observe_builtin.assert_not_called()
        self.assertEqual(self.fs.handles, {})
