# SPDX-License-Identifier: GPL-3.0-or-later

import stat
import unittest
from dataclasses import replace
from hashlib import sha256
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import qemu_diagnostic_log as diagnostic
from chameleon import qemu_console_attachment as attachment
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, RunCancelled
from chameleon.qemu_console_attachment import DirectConsoleAttachmentError
from test_qemu_console_attachment import EXECUTABLE, HOST_BOOT, OTHER_BOOT, fdinfo
from test_smoke_admission import QEMU, RUN


_DIRECTORY = LogIdentity(12, 100)
_OUTPUT = LogIdentity(12, 101)
_SERIAL = LogIdentity(13, 102)
_MOUNT = 45
_ARGV = b"/usr/bin/qemu-system-x86_64\0-reviewed-direct-file\0"
_QEMU = replace(QEMU, argv_sha256=sha256(_ARGV).hexdigest())


class QemuDiagnosticLogTests(unittest.TestCase):
    def setUp(self):
        self.cancel = Event()
        self.budget = Budget(RUN, monotonic() + 10, self.cancel)
        self.file = SimpleNamespace(st_dev=_OUTPUT.device, st_ino=_OUTPUT.inode, st_mode=stat.S_IFREG | 0o600,
                                    st_uid=0, st_nlink=1, st_size=212, st_mtime_ns=22, st_ctime_ns=23)
        self.path = Mock(return_value=self.file)
        self.descriptor = Mock(return_value=self.file)
        self.boot = Mock(return_value=HOST_BOOT)
        self.close = Mock()
        self.fdinfo = {slot: self.record() for slot in ("1", "2")}
        self.ticks = _QEMU.start_ticks
        self.read = Mock(side_effect=self.read_part)
        self.compare = Mock()
        self.executable = Mock()
        self.procfs = Mock()
        self.namespace = Mock()
        self.chain = [SimpleNamespace(fd=10, initial=SimpleNamespace(st_dev=_DIRECTORY.device, st_ino=_DIRECTORY.inode))]
        for name, value in (
            ("_native_abi", lambda: True), ("read_host_boot_id", self.boot), ("_linux_flags", lambda: (1, 2)),
            ("_directory_chain", self.open_chain), ("_check_chain", Mock()), ("_entry_stat", self.path),
            ("_open_directory", self.open_proc), ("_require_procfs", self.procfs),
            ("_require_caller_pid_namespace", self.namespace), ("_read_entry", self.read),
            ("_recheck_qemu_executable", self.executable), ("_check_same_writer", self.compare),
            ("os", SimpleNamespace(stat=self.descriptor)),
        ):
            self.enterContext(patch.object(diagnostic, name, value))
        self.enterContext(patch.object(attachment, "_read_entry", self.read))

    def open_chain(self, path, owner, _flags, stack):
        self.assertEqual((path, owner), ("/var/log/libvirt/qemu", 0))
        stack.callback(self.close, 10)
        return self.chain

    def open_proc(self, stack, name, *, parent=None):
        fd = {(None, "/proc"): 11, (11, str(_QEMU.pid)): 12, (12, "fd"): 13, (12, "fdinfo"): 14}[parent, name]
        stack.callback(self.close, fd)
        return fd

    def read_part(self, parent, name, _limit):
        if parent == 14:
            return self.fdinfo[name]
        self.assertEqual(parent, 12)
        if name == "stat":
            return f"{_QEMU.pid} (qemu-system-x86) S {'0 ' * 18}{self.ticks} 0\n".encode("ascii")
        self.assertEqual(name, "cmdline")
        return _ARGV

    def record(self, flags=0o102001, mount=_MOUNT, inode=_OUTPUT.inode):
        return fdinfo(flags=flags, mount=mount, inode=inode, position=209)

    def observe(self, runtime=_QEMU, **options):
        return diagnostic.inspect_qemu_diagnostic_log(runtime, EXECUTABLE, **({
            "host_boot_id": HOST_BOOT, "directory_path": "/var/log/libvirt/qemu", "directory": _DIRECTORY,
            "mount_id": _MOUNT, "serial": _SERIAL, "budget": self.budget, "operator_authorized": True,
        } | options))

    def test_pins_both_standard_descriptors_to_distinct_diagnostic_inode_and_mount(self):
        self.assertEqual(self.observe(), diagnostic.QemuDiagnosticLog(RUN, HOST_BOOT, _QEMU, _DIRECTORY, _OUTPUT, _MOUNT))
        self.assertEqual(self.path.call_args_list, [call(f"{_QEMU.domain_name}.log", 10)] * 2)
        self.compare.assert_called_once_with(_QEMU.pid, (1, 2))
        self.procfs.assert_called_once_with(11)
        self.namespace.assert_called_once_with(11)
        self.assertEqual(self.executable.call_args_list, [call(12, EXECUTABLE, self.budget)] * 2)
        self.assertEqual(self.close.call_args_list, [call(n) for n in (14, 13, 12, 11, 10)])

    def test_refuses_other_mount_inode_or_flags_before_comparing_open_descriptions(self):
        for raw in (self.record(mount=_MOUNT + 1), self.record(inode=_OUTPUT.inode + 1), self.record(flags=0o102002),
                    self.record(flags=0o100001), self.record(flags=0o2106001), self.record() + b"extra:\t0\n"):
            self.fdinfo["2"] = raw
            with self.subTest(raw=raw), self.assertRaisesRegex(diagnostic.QemuDiagnosticLogError, "append descriptors"):
                self.observe()
        self.compare.assert_not_called()

    def test_refuses_identity_change_during_comparison(self):
        def replace_writer(*_args):
            self.fdinfo["2"] = self.record(mount=_MOUNT + 1)

        self.compare.side_effect = replace_writer
        with self.assertRaisesRegex(diagnostic.QemuDiagnosticLogError, "append descriptors"):
            self.observe()
        self.assertEqual(self.close.call_args_list, [call(n) for n in (14, 13, 12, 11, 10)])

    def test_refuses_serial_alias_and_untrusted_path_or_authority(self):
        for options in ({"serial": _OUTPUT}, {"directory_path": "/var/log/../log/libvirt/qemu"},
                        {"directory": LogIdentity(12, 3)}, {"operator_authorized": False}):
            with self.subTest(options=options), self.assertRaises(diagnostic.QemuDiagnosticLogError):
                self.observe(**options)
        with self.assertRaises(diagnostic.QemuDiagnosticLogError):
            self.observe(replace(_QEMU, domain_name="../other"))
        self.descriptor.assert_not_called()

    def test_refuses_generation_and_host_boot_drift(self):
        self.ticks += 1
        with self.assertRaises(diagnostic.QemuDiagnosticLogError) as caught:
            self.observe()
        self.assertIn("generation changed", str(caught.exception.__cause__))
        self.ticks = _QEMU.start_ticks
        self.boot.side_effect = (HOST_BOOT, OTHER_BOOT)
        with self.assertRaisesRegex(diagnostic.QemuDiagnosticLogError, "host boot changed"):
            self.observe()

    def test_comparison_refusal_and_cancellation_close_all_descriptors(self):
        self.compare.side_effect = DirectConsoleAttachmentError("KCMP refused")
        with self.assertRaisesRegex(diagnostic.QemuDiagnosticLogError, "could not be safely attributed"):
            self.observe()
        self.compare.side_effect = lambda *_args: self.cancel.set()
        with self.assertRaises(RunCancelled):
            self.observe()
        self.assertEqual(self.close.call_args_list, [call(n) for n in (14, 13, 12, 11, 10)] * 2)
