# SPDX-License-Identifier: GPL-3.0-or-later

import io
import math
import signal
import stat
import unittest
from contextlib import contextmanager
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch, sentinel

from chameleon import simulator_entry as entry
from chameleon.controller import Budget, RunCancelled
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.simulator_boot import MAX_SIMULATOR_BOOT_BYTES, enroll_simulator_boot
from chameleon.simulator_guest import SIMULATOR_GID, SIMULATOR_UID, SimulatorGuestError
from chameleon.simulator_supervisor import SimulatorProviderPins, SimulatorSupervisorError
from chameleon.worlds import load_world


SIGNALS = (signal.SIGINT, signal.SIGTERM)
IDENTITY = NetworkNamespaceIdentity(boot_id="8370f89c-857d-4dcc-9eee-9727a831bb15", device=7, inode=19)
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "ghost-internet.v1.json"


class SimulatorEntryTests(unittest.TestCase):
    def setUp(self):
        self.enrollment = enroll_simulator_boot(load_world(EXAMPLE), SimulatorProviderPins("a" * 64, "b" * 64))
        self.sys = SimpleNamespace(platform="linux", argv=["simulator-entry", "3", "4"], stdout=io.StringIO(), stderr=io.StringIO())
        self.namespace_stat = SimpleNamespace(st_dev=IDENTITY.device, st_ino=IDENTITY.inode, st_mode=stat.S_IFREG)
        self.console_stat = SimpleNamespace(st_dev=7, st_ino=20, st_mode=stat.S_IFCHR, st_rdev=(4 << 8) | 64)
        self.fds = {3: self.namespace_stat, 4: self.console_stat}
        self.os = SimpleNamespace(
            getppid=Mock(return_value=1), uname=Mock(return_value=SimpleNamespace(machine="x86_64")),
            getpid=Mock(return_value=2), geteuid=Mock(return_value=SIMULATOR_UID),
            fstat=Mock(side_effect=self.fds.__getitem__), set_inheritable=Mock(),
            major=lambda device: device >> 8, minor=lambda device: device & 255,
        )
        self.original_handlers = {signal.SIGINT: sentinel.original_int, signal.SIGTERM: sentinel.original_term}
        self.handlers = self.original_handlers.copy()
        self.install_handler = Mock(side_effect=self._replace_handler)
        self.signal = SimpleNamespace(SIGINT=signal.SIGINT, SIGTERM=signal.SIGTERM,
                                      signal=self.install_handler, getsignal=self.handlers.__getitem__)
        self.pinned = SimpleNamespace(identity=IDENTITY, recheck=Mock())
        self.namespace_exited = False

        @contextmanager
        def namespace():
            try:
                yield self.pinned
            finally:
                self.namespace_exited = True

        self.enterContext(patch.object(entry, "sys", self.sys))
        self.enterContext(patch.object(entry, "os", self.os))
        self.enterContext(patch.object(entry, "signal", self.signal))
        self.credentials = self.enterContext(patch.object(entry, "_require_service_credentials"))
        self.pin = self.enterContext(patch.object(entry, "pin_network_namespace", side_effect=namespace))
        self.read = self.enterContext(patch.object(entry, "_read_enrollment", return_value=self.enrollment.canonical_json))
        self.start_guest = self.enterContext(patch.object(entry, "run_simulator_guest"))

    def _replace_handler(self, signum, handler):
        previous = self.handlers[signum]
        self.handlers[signum] = handler
        return previous

    def test_wrong_platform_architecture_parent_or_argv_refuses_before_any_fd_use(self):
        for target, key, value in (
            (self.sys, "platform", "win32"),
            (self.sys, "argv", ["simulator-entry", "--alternate"]),
            (self.sys, "argv", []),
            (self.os.getppid, "return_value", 22),
            (self.os.uname, "return_value", SimpleNamespace(machine="aarch64")),
        ):
            with self.subTest(key=key, value=value), patch.object(target, key, value):
                self.assertEqual(entry.main(), 2)
        self.credentials.assert_not_called()
        self.os.fstat.assert_not_called()
        self.os.set_inheritable.assert_not_called()
        self.pin.assert_not_called()
        self.read.assert_not_called()
        self.start_guest.assert_not_called()
        self.install_handler.assert_not_called()

    def test_rejects_wrong_service_credentials_before_marking_or_reading_fds(self):
        self.credentials.side_effect = SimulatorSupervisorError("synthetic credential mismatch")
        self.assertEqual(entry.main(), 1)
        self.credentials.assert_called_once_with(SIMULATOR_UID, SIMULATOR_GID)
        self.os.fstat.assert_not_called()
        self.os.set_inheritable.assert_not_called()
        self.read.assert_not_called()
        self.start_guest.assert_not_called()

    def test_handoff_marks_both_fds_and_uses_the_bound_namespace_and_finite_guest_budget(self):
        before = monotonic()

        def run(raw, *, console_fd, namespace, budget, operator_authorized):
            self.credentials.assert_called_once_with(SIMULATOR_UID, SIMULATOR_GID)
            self.assertCountEqual(self.os.set_inheritable.call_args_list, [call(3, False), call(4, False)])
            self.os.fstat.assert_any_call(3)
            self.pin.assert_called_once()
            self.assertFalse(self.namespace_exited)
            self.read.assert_called_once_with()
            self.assertEqual(raw, self.enrollment.canonical_json)
            self.assertEqual(console_fd, 4)
            self.assertEqual(namespace, IDENTITY)
            self.assertIs(operator_authorized, True)
            self.assertIs(type(budget), Budget)
            self.assertTrue(math.isfinite(budget.deadline))
            self.assertGreater(budget.deadline, before)
            self.assertLessEqual(budget.deadline, monotonic() + self.enrollment.world.timeout_seconds + 30)
            self.assertIsNotNone(budget.cancellation)
            self.assertFalse(budget.cancellation.is_set())
            raise RunCancelled("synthetic clean shutdown")

        self.start_guest.side_effect = run
        self.assertEqual(entry.main(), 0)
        self.start_guest.assert_called_once()
        self.assertTrue(self.namespace_exited)
        self.assertEqual(self.handlers, self.original_handlers)

    def test_accepts_the_descriptor_pair_observed_in_the_live_guest(self):
        self.sys.argv = ["simulator-entry", "4", "5"]
        self.fds.update({4: self.namespace_stat, 5: self.console_stat})
        self.assertEqual(entry.main(), 0)
        self.assertEqual(self.os.set_inheritable.call_args_list, [call(4, False), call(5, False)])
        self.assertEqual(self.os.fstat.call_args_list, [call(4), call(5)])
        self.assertEqual(self.start_guest.call_args.kwargs["console_fd"], 5)

    def test_refuses_invalid_descriptor_arguments_before_credentials_or_fd_access(self):
        for arguments in (
            ("3", "3"), ("2", "5"), ("4", "0"), ("03", "4"), ("+3", "4"), ("3 ", "4"),
            ("３", "4"), ("2147483648", "4"), ("3", "99999999999"), ("3", "4", "5"),
        ):
            with self.subTest(arguments=arguments):
                self.sys.argv = ["simulator-entry", *arguments]
                self.assertEqual(entry.main(), 2)
        self.credentials.assert_not_called()
        self.os.set_inheritable.assert_not_called()
        self.os.fstat.assert_not_called()
        self.start_guest.assert_not_called()

    def test_refuses_non_uart_console_before_reading_enrollment(self):
        for replacement in (
            SimpleNamespace(st_mode=stat.S_IFREG),
            SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=(4 << 8) | 65),
        ):
            with self.subTest(replacement=replacement), patch.dict(self.fds, {4: replacement}):
                self.assertEqual(entry.main(), 1)
        self.read.assert_not_called()
        self.start_guest.assert_not_called()

    def test_rejects_each_wrong_namespace_identity_component_before_opening_enrollment(self):
        for wrong in (
            SimpleNamespace(st_dev=IDENTITY.device + 1, st_ino=IDENTITY.inode, st_mode=stat.S_IFREG),
            SimpleNamespace(st_dev=IDENTITY.device, st_ino=IDENTITY.inode + 1, st_mode=stat.S_IFREG),
        ):
            with self.subTest(wrong=wrong), patch.dict(self.fds, {3: wrong}):
                self.assertEqual(entry.main(), 1)
        self.read.assert_not_called()
        self.start_guest.assert_not_called()
        self.assertTrue(self.namespace_exited)

    def test_invalid_enrollment_and_fd_setup_failure_leave_the_guest_unlaunched(self):
        self.read.return_value = self.enrollment.canonical_json + b"\n"
        self.assertEqual(entry.main(), 1)
        self.read.assert_called_once()
        self.start_guest.assert_not_called()
        self.assertEqual(self.handlers, self.original_handlers)

        self.read.reset_mock()
        self.os.set_inheritable.side_effect = OSError("synthetic inherited descriptor failure")
        self.assertEqual(entry.main(), 1)
        self.read.assert_not_called()
        self.start_guest.assert_not_called()

    def test_signals_request_cancellation_without_signalling_the_process_and_restore_handlers(self):
        for signum in SIGNALS:
            with self.subTest(signum=signum):
                def cancel(*args, budget, **kwargs):
                    self.assertTrue(all(callable(self.handlers[item]) for item in SIGNALS))
                    self.assertFalse(budget.cancellation.is_set())
                    self.handlers[signum](signum, None)
                    self.assertTrue(budget.cancellation.is_set())
                    budget.check()

                self.start_guest.side_effect = cancel
                self.assertEqual(entry.main(), 0)
                self.assertEqual(self.handlers, self.original_handlers)
        self.assertEqual(self.start_guest.call_count, 2)

    def test_guest_timeout_or_failure_returns_one_and_restores_handlers(self):
        for error in (TimeoutError("expired"), SimulatorGuestError("provider failed")):
            with self.subTest(error=error):
                self.start_guest.side_effect = error
                self.assertEqual(entry.main(), 1)
                self.assertEqual(self.handlers, self.original_handlers)
        self.assertEqual(self.start_guest.call_count, 2)


class SimulatorEntryEnrollmentReadTests(unittest.TestCase):
    def setUp(self):
        self.data = b'{"offline":"synthetic immutable image bytes"}'
        self.info = SimpleNamespace(st_dev=13, st_ino=17, st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o444,
                                    st_nlink=1, st_size=len(self.data), st_mtime_ns=28, st_ctime_ns=29)
        parent = SimpleNamespace(fd=11, initial=SimpleNamespace(st_dev=self.info.st_dev, st_mode=stat.S_IFDIR | 0o755))
        self.chain = [SimpleNamespace(initial=SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)), parent]
        self.stream = io.BytesIO(self.data)
        self.stream.read = Mock(wraps=self.stream.read)
        self.os = SimpleNamespace(open=Mock(return_value=12), close=Mock(),
                                  fstat=Mock(return_value=self.info), fdopen=Mock(return_value=self.stream))
        self.enterContext(patch.object(entry, "os", self.os))
        self.enterContext(patch.object(entry, "_linux_flags", return_value=(701, 702)))
        self.open_chain = self.enterContext(patch.object(entry, "_directory_chain", return_value=self.chain))
        self.check_chain = self.enterContext(patch.object(entry, "_check_chain"))
        self.stat_entry = self.enterContext(patch.object(entry, "_entry_stat", return_value=self.info))

    def test_reads_only_the_fixed_root_owned_enrollment_from_anchored_immutable_metadata(self):
        self.assertEqual(entry._read_enrollment(), self.data)
        self.assertEqual(self.open_chain.call_args.args[:3], ("/etc/chameleon", 0, 701))
        self.os.open.assert_called_once_with("simulator-boot.v1.json", 702, dir_fd=11)
        self.os.fdopen.assert_called_once_with(12, "rb", closefd=False)
        self.assertEqual(self.stat_entry.call_args_list, [call("simulator-boot.v1.json", 11)] * 2)
        self.stream.read.assert_called_once_with(MAX_SIMULATOR_BOOT_BYTES + 1)
        self.check_chain.assert_called_once_with(self.chain)
        self.assertTrue(self.stream.closed)
        self.os.close.assert_called_once_with(12)

    def test_rejects_writable_ancestry_and_wrong_file_metadata_before_open(self):
        self.chain[0].initial.st_mode |= 0o022
        with self.assertRaisesRegex(SimulatorGuestError, "writable ancestor"):
            entry._read_enrollment()
        self.stat_entry.assert_not_called()
        self.chain[0].initial.st_mode = stat.S_IFDIR | 0o755
        for override in (
            {"st_mode": stat.S_IFREG | 0o644}, {"st_mode": stat.S_IFLNK | 0o444}, {"st_uid": 10000},
            {"st_dev": 14}, {"st_nlink": 2}, {"st_size": 0}, {"st_size": MAX_SIMULATOR_BOOT_BYTES + 1},
        ):
            with self.subTest(override=override):
                self.stat_entry.return_value = SimpleNamespace(**(vars(self.info) | override))
                with self.assertRaisesRegex(SimulatorGuestError, "immutable file profile"):
                    entry._read_enrollment()
        self.os.open.assert_not_called()
        self.stream.read.assert_not_called()

    def test_rejects_enrollment_file_swapped_during_open(self):
        self.os.fstat.return_value = SimpleNamespace(**(vars(self.info) | {"st_ino": 18}))
        with self.assertRaisesRegex(SimulatorGuestError, "changed while opening"):
            entry._read_enrollment()
        self.stream.read.assert_not_called()
        self.os.close.assert_called_once_with(12)

    def test_rejects_entry_swapped_after_the_original_file_was_read(self):
        swapped = SimpleNamespace(**(vars(self.info) | {"st_ino": 18}))
        self.stat_entry.side_effect = (self.info, swapped)
        with self.assertRaisesRegex(SimulatorGuestError, "changed during the read"):
            entry._read_enrollment()
        self.os.close.assert_called_once_with(12)
        self.check_chain.assert_not_called()

    def test_rejects_short_read_or_file_metadata_drift(self):
        self.stream.read.return_value = self.data[:-1]
        with self.assertRaisesRegex(SimulatorGuestError, "changed during the read"):
            entry._read_enrollment()
        self.os.close.assert_called_once_with(12)

        self.os.fdopen.return_value = io.BytesIO(self.data)
        self.os.fstat.side_effect = (self.info, SimpleNamespace(**(vars(self.info) | {"st_ctime_ns": 30})))
        with self.assertRaisesRegex(SimulatorGuestError, "changed during the read"):
            entry._read_enrollment()
        self.check_chain.assert_not_called()
