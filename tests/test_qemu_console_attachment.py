# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
from pathlib import PurePosixPath
import stat
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
from xml.etree import ElementTree as ET

from chameleon import qemu_console_attachment as attachment
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, RunCancelled
from chameleon.link_runtime import _match_link_fdinfo
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.network_smoke_definition import build_network_smoke_definition, validate_network_smoke_definition
from chameleon.qemu_executable import QemuExecutableError, QemuExecutableFacts
from chameleon.qemu_runtime import QemuProcessPolicy
from chameleon.simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from chameleon.simulator_paired_definition import validate_paired_simulator_definition
from chameleon.smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from test_network_smoke_definition import BOOT as ANALYSIS_BOOT, inputs as network_inputs, provider_views
from test_simulator_paired_definition import BOOT_POLICY, CONSOLE, POLICY, RUN_ID, enrollment
from test_simulator_paired_observation import ACTIVE, BINDING, INACTIVE, NAME, PAUSED_QEMU, QEMU_UID
from test_smoke_admission import BINDING as ANALYSIS_BINDING, QEMU as ANALYSIS_QEMU


HOST_BOOT = "11111111-1111-4111-8111-111111111111"
OTHER_BOOT = "22222222-2222-4222-8222-222222222222"
DIRECTORY = LogIdentity(12, 210)
OUTPUT = LogIdentity(12, 211)
OWNER = BOOT_POLICY.directory_owner_uid
WRITER_FLAGS = 0o2106001
WRITER_MOUNT = 35
PROC = 91
PROCESS = 92
PROC_FDS = 93
PROC_FDINFO = 94
FD_SCAN = 95
CONSOLE_PARENT = 96
ARGV = b"/usr/bin/qemu-system-x86_64\0-reviewed-direct-console\0"
EXECUTABLE = QemuExecutableFacts("/usr/bin/qemu-system-x86_64", "b" * 64, 31, 214, 1024, 0, 0, 0o755, 12, 13)
RUNTIME = replace(PAUSED_QEMU, link=replace(PAUSED_QEMU.link, arguments=replace(
    PAUSED_QEMU.link.arguments, argv_sha256=sha256(ARGV).hexdigest(),
)))
NETWORK_RUNTIME = replace(ANALYSIS_QEMU, pid=RUNTIME.pid, start_ticks=RUNTIME.start_ticks,
                          argv_sha256=sha256(ARGV).hexdigest())
ENDPOINT = validate_paired_simulator_definition(
    BINDING, **enrollment(), inactive_xml=INACTIVE, inactive_sha256=sha256(INACTIVE).hexdigest(),
    active_xml=ACTIVE, active_id=8,
).active


def paired_analysis_projection():
    binding, args = network_inputs(paired=True)
    submitted = build_network_smoke_definition(binding, **args)
    inactive, active = provider_views(submitted, paired=True)
    endpoint = validate_network_smoke_definition(
        binding, **args, inactive_xml=inactive, inactive_sha256=sha256(inactive).hexdigest(),
        active_xml=active, active_id=7,
    ).active
    return binding, endpoint, ET.fromstring(active).findtext("name")


PAIRED_BINDING, PAIRED_ENDPOINT, PAIRED_NAME = paired_analysis_projection()
PAIRED_RUNTIME = replace(RUNTIME, domain_name=PAIRED_NAME, link=replace(RUNTIME.link, arguments=replace(
    RUNTIME.link.arguments, domain_uuid=PAIRED_BINDING.domain_uuid, active_id=PAIRED_ENDPOINT.active_id,
    domain_xml_sha256=PAIRED_ENDPOINT.domain_xml_sha256, tap_name=PAIRED_ENDPOINT.tap_name,
    mac_address=PAIRED_ENDPOINT.mac_address, pci_address=PAIRED_ENDPOINT.pci_address,
)))


def fdinfo(*, flags=WRITER_FLAGS, mount=WRITER_MOUNT, inode=OUTPUT.inode, position=65):
    return f"pos:\t{position}\nflags:\t0{flags:o}\nmnt_id:\t{mount}\nino:\t{inode}\n".encode("ascii")


def proc_stat(ticks=RUNTIME.start_ticks):
    return f"{RUNTIME.pid} (qemu system) S {'0 ' * 18}{ticks} 0 0 0\n".encode("ascii")


class QemuConsoleAttachmentTests(unittest.TestCase):
    def setUp(self):
        self.budget = Budget(RUN_ID, monotonic() + 5)
        self.topology = LinkTopologyPolicy(
            link=POLICY, namespace=NetworkNamespaceIdentity(boot_id=HOST_BOOT, device=3, inode=111),
            analysis_ifindex=13, simulator_ifindex=14,
        )
        self.qemu_policy = QemuProcessPolicy(QEMU_UID)
        self.entries = ("41", "1", "40", "9")
        self.console_file = SimpleNamespace(st_dev=OUTPUT.device, st_ino=OUTPUT.inode, st_mode=stat.S_IFREG | 0o600,
                                            st_uid=OWNER, st_gid=0, st_nlink=1, st_size=65, st_mtime_ns=4, st_ctime_ns=5)
        self.other_file = SimpleNamespace(**(vars(self.console_file) | {"st_ino": OUTPUT.inode + 1}))
        self.stat_for_fd = {"40": self.console_file, "41": self.console_file}
        self.info_for_fd = {"40": fdinfo(), "41": fdinfo()}
        self.argv = ARGV
        self.qemu_stat = proc_stat()
        self.scandir = Mock(side_effect=self._scandir)
        self.stat = Mock(side_effect=self._stat)
        self.close = Mock()
        self.os = SimpleNamespace(scandir=self.scandir, stat=self.stat, close=self.close)
        self.syscall = Mock(return_value=0)
        self.cdll = Mock(return_value=SimpleNamespace(syscall=self.syscall))
        self.read = Mock(side_effect=self._read)
        self.directory = Mock(side_effect=self._open_directory)
        self.runtime = Mock(return_value=RUNTIME)
        self.network_runtime = Mock(return_value=NETWORK_RUNTIME)
        self.paired_network_runtime = Mock(return_value=PAIRED_RUNTIME)
        self.executable = Mock(return_value=EXECUTABLE)
        self.recheck_executable = Mock()
        self.boot = Mock(return_value=HOST_BOOT)
        self.procfs = Mock()
        self.namespace = Mock()
        self.parent = Mock(side_effect=self._console_parent)
        self.path_stat = Mock(return_value=self.console_file)
        self.rollovers = Mock()
        self.chain = Mock()
        for patcher in (
            patch.object(attachment, "_native_abi", return_value=True), patch.object(attachment, "os", self.os),
            patch.object(attachment.ctypes, "CDLL", self.cdll), patch.object(attachment, "_read_entry", self.read),
            patch.object(attachment, "_open_directory", self.directory), patch.object(attachment, "_require_procfs", self.procfs),
            patch.object(attachment, "_require_caller_pid_namespace", self.namespace),
            patch.object(attachment, "read_host_boot_id", self.boot),
            patch.object(attachment, "inspect_paired_simulator_qemu_runtime", self.runtime),
            patch.object(attachment, "inspect_network_smoke_zero_nic_runtime", self.network_runtime),
            patch.object(attachment, "inspect_network_smoke_paired_qemu_runtime", self.paired_network_runtime),
            patch.object(attachment, "inspect_qemu_executable", self.executable),
            patch.object(attachment, "_recheck_qemu_executable", self.recheck_executable),
            patch.object(attachment, "_linux_flags", return_value=(0x10000, 0)),
            patch.object(attachment, "_console_directory", self.parent), patch.object(attachment, "_entry_stat", self.path_stat),
            patch.object(attachment, "_check_rollovers", self.rollovers), patch.object(attachment, "_check_chain", self.chain),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _open_directory(self, stack, name, *, parent=None):
        directory = {
            (None, "/proc"): PROC, (PROC, str(RUNTIME.pid)): PROCESS, (PROCESS, "fd"): PROC_FDS,
            (PROCESS, "fdinfo"): PROC_FDINFO, (PROC_FDS, "."): FD_SCAN,
        }[parent, name]
        stack.callback(self.close, directory)
        return directory

    def _console_parent(self, _path, _directory, _owner, _flags, stack):
        stack.callback(self.close, CONSOLE_PARENT)
        return [SimpleNamespace(fd=CONSOLE_PARENT)]

    def _scandir(self, opened):
        self.assertEqual(opened, FD_SCAN)
        return nullcontext(SimpleNamespace(name=name) for name in self.entries)

    def _stat(self, name, *, dir_fd):
        self.assertEqual(dir_fd, PROC_FDS)
        return self.stat_for_fd.get(name, self.other_file)

    def _read(self, directory, name, limit):
        if directory == PROC_FDINFO:
            self.assertEqual(limit, 512)
            return self.info_for_fd[name]
        self.assertEqual(directory, PROCESS)
        if name == "stat":
            self.assertEqual(limit, 4096)
            return self.qemu_stat
        self.assertEqual(name, "cmdline")
        return self.argv

    def observe(self, **overrides):
        return attachment.inspect_paired_direct_console(ENDPOINT, BINDING, **({
            "domain_name": NAME, "boot_policy": BOOT_POLICY, "qemu_policy": self.qemu_policy,
            "topology": self.topology, "qemu_sha256": EXECUTABLE.sha256, "output": OUTPUT,
            "directory": DIRECTORY, "budget": self.budget, "operator_authorized": True,
        } | overrides))

    def observe_network(self, **overrides):
        return attachment.inspect_network_smoke_zero_nic_direct_console(ANALYSIS_BINDING, **({
            "domain_name": NETWORK_RUNTIME.domain_name, "active_id": NETWORK_RUNTIME.active_id,
            "boot_policy": ANALYSIS_BOOT, "qemu_policy": QemuProcessPolicy(NETWORK_RUNTIME.uid),
            "host_boot_id": HOST_BOOT, "qemu_sha256": EXECUTABLE.sha256, "output": OUTPUT,
            "directory": DIRECTORY, "budget": self.budget, "operator_authorized": True,
        } | overrides))

    def observe_paired_network(self, *, endpoint=PAIRED_ENDPOINT, binding=PAIRED_BINDING, **overrides):
        return attachment.inspect_network_smoke_paired_direct_console(endpoint, binding, **({
            "domain_name": PAIRED_NAME, "active_id": PAIRED_ENDPOINT.active_id,
            "boot_policy": ANALYSIS_BOOT, "qemu_policy": self.qemu_policy, "topology": self.topology,
            "qemu_sha256": EXECUTABLE.sha256, "output": OUTPUT, "directory": DIRECTORY,
            "budget": self.budget, "operator_authorized": True,
        } | overrides))

    def test_paired_network_binds_the_analysis_runtime_and_run_console(self):
        result = self.observe_paired_network()
        self.assertEqual(result, attachment.PairedNetworkSmokeDirectConsoleAttachment(
            RUN_ID, HOST_BOOT, PAIRED_BINDING.sha256, PAIRED_RUNTIME, EXECUTABLE, DIRECTORY, OUTPUT,
            (40, 41), WRITER_MOUNT, PAIRED_ENDPOINT.active_id, PAIRED_ENDPOINT.domain_xml_sha256, POLICY.sha256,
        ))
        self.assertEqual(self.paired_network_runtime.call_args_list, [call(
            PAIRED_ENDPOINT, PAIRED_BINDING, domain_name=PAIRED_NAME, kernel_path=ANALYSIS_BOOT.kernel.path,
            initrd_path=ANALYSIS_BOOT.initrd.path, policy=self.qemu_policy,
        )] * 2)
        self.assertEqual(self.path_stat.call_args_list, [call(f"network-{RUN_ID}.log", CONSOLE_PARENT)] * 2)
        self.syscall.assert_called_once()
        self.runtime.assert_not_called()
        self.network_runtime.assert_not_called()

    def test_direct_console_accepts_exact_qemu_owner_from_all_reviewed_runtimes(self):
        for observe, qemu_uid in (
            (self.observe, RUNTIME.leader_uid), (self.observe_network, NETWORK_RUNTIME.uid),
            (self.observe_paired_network, PAIRED_RUNTIME.leader_uid),
        ):
            with self.subTest(profile=observe.__name__):
                self.console_file.st_uid = qemu_uid
                self.console_file.st_gid = 991
                self.assertEqual(observe().output, OUTPUT)

    def test_direct_console_rejects_a_different_owner_or_group_on_the_same_inode(self):
        active_file = SimpleNamespace(**(vars(self.console_file) | {"st_uid": RUNTIME.leader_uid, "st_gid": 991}))
        self.path_stat.return_value = active_file
        self.stat_for_fd["40"] = active_file
        with self.assertRaises(attachment.DirectConsoleAttachmentError):
            self.observe()
        self.stat_for_fd["41"] = active_file
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "group changed"):
            self.path_stat.side_effect = [active_file, SimpleNamespace(**(vars(active_file) | {"st_gid": 992}))]
            self.observe()

    def test_paired_network_refuses_inactive_wrong_role_or_unmatched_active_projection(self):
        other = self.topology.link.simulator
        cases = (
            {"operator_authorized": False}, {"active_id": 0}, {"active_id": 8},
            {"endpoint": replace(PAIRED_ENDPOINT, active_id=None)},
            {"endpoint": replace(PAIRED_ENDPOINT, domain_xml_sha256="unbound")},
            {"binding": BINDING}, {"endpoint": replace(ENDPOINT, active_id=PAIRED_ENDPOINT.active_id)},
            {"endpoint": replace(PAIRED_ENDPOINT, tap_name=other.tap_name)},
            {"endpoint": replace(PAIRED_ENDPOINT, mac_address=other.mac_address)},
            {"endpoint": replace(PAIRED_ENDPOINT, pci_address=(0, other.pci_bus + 1, 0, 0))},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides), self.assertRaises(attachment.DirectConsoleAttachmentError):
                self.observe_paired_network(**overrides)
        self.paired_network_runtime.assert_not_called()
        self.directory.assert_not_called()

    def test_paired_network_enforces_the_analysis_console_limit_and_runtime_bracket(self):
        self.console_file.st_size = MAX_SMOKE_CONSOLE_BYTES + 1
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "startup byte limit"):
            self.observe_paired_network()
        self.console_file.st_size = MAX_SMOKE_CONSOLE_BYTES
        self.info_for_fd["40"] = fdinfo(position=MAX_SMOKE_CONSOLE_BYTES + 1)
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "write-only append"):
            self.observe_paired_network()
        self.syscall.assert_not_called()
        self.info_for_fd["40"] = fdinfo(position=MAX_SMOKE_CONSOLE_BYTES)
        self.paired_network_runtime.side_effect = (PAIRED_RUNTIME, replace(PAIRED_RUNTIME, start_ticks=RUNTIME.start_ticks + 1))
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "runtime changed"):
            self.observe_paired_network()

    def test_network_smoke_uses_the_zero_nic_runtime_and_run_console_only(self):
        result = self.observe_network()
        self.assertEqual(result, attachment.NetworkSmokeDirectConsoleAttachment(
            RUN_ID, HOST_BOOT, ANALYSIS_BINDING.sha256, NETWORK_RUNTIME, EXECUTABLE, DIRECTORY, OUTPUT,
            (40, 41), WRITER_MOUNT,
        ))
        self.assertEqual(self.network_runtime.call_args_list, [call(
            ANALYSIS_BINDING, domain_name=NETWORK_RUNTIME.domain_name, active_id=NETWORK_RUNTIME.active_id,
            kernel_path=ANALYSIS_BOOT.kernel.path, initrd_path=ANALYSIS_BOOT.initrd.path,
            policy=QemuProcessPolicy(NETWORK_RUNTIME.uid),
        )] * 2)
        self.assertEqual(self.path_stat.call_args_list, [call(f"network-{RUN_ID}.log", CONSOLE_PARENT)] * 2)
        self.runtime.assert_not_called()
        self.syscall.assert_called_once()

    def test_network_smoke_refuses_unknown_scope_or_host_boot_before_inspecting_qemu(self):
        for overrides in (
            {"operator_authorized": False}, {"host_boot_id": "unbound"}, {"host_boot_id": OTHER_BOOT},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(attachment.DirectConsoleAttachmentError):
                self.observe_network(**overrides)
        self.network_runtime.assert_not_called()
        self.directory.assert_not_called()

    def test_network_smoke_rechecks_invocation_and_second_runtime_sample(self):
        self.argv = ARGV + b"foreign\0"
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "generation changed"):
            self.observe_network()
        self.syscall.assert_not_called()
        self.argv = ARGV
        self.network_runtime.side_effect = (NETWORK_RUNTIME, replace(NETWORK_RUNTIME, start_ticks=NETWORK_RUNTIME.start_ticks + 1))
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "runtime changed"):
            self.observe_network()
        self.runtime.assert_not_called()

    def test_attributes_exactly_two_same_inode_append_aliases_and_brackets_the_provider(self):
        result = self.observe()
        self.assertEqual(result, attachment.DirectConsoleAttachment(
            RUN_ID, HOST_BOOT, BINDING.sha256, RUNTIME, EXECUTABLE, DIRECTORY, OUTPUT, (40, 41), WRITER_MOUNT,
        ))
        self.assertEqual([argument.value if hasattr(argument, "value") else argument for argument in self.syscall.call_args.args],
                         [312, RUNTIME.pid, RUNTIME.pid, 0, 40, 41])
        self.cdll.assert_called_once_with(None, use_errno=True)
        self.syscall.assert_called_once()
        self.assertEqual(self.runtime.call_args_list, [call(
            ENDPOINT, BINDING, domain_name=NAME, kernel_path=BOOT_POLICY.kernel.path,
            initrd_path=BOOT_POLICY.initrd.path, policy=self.qemu_policy, after_resume=False,
        )] * 2)
        self.assertEqual([read for read in self.read.call_args_list if read.args[0] == PROC_FDINFO],
                         [call(PROC_FDINFO, "41", 512), call(PROC_FDINFO, "40", 512)] * 2)
        self.assertEqual(self.path_stat.call_args_list, [call(PurePosixPath(CONSOLE).name, CONSOLE_PARENT)] * 2)
        self.assertEqual(self.path_stat.call_args_list, self.rollovers.call_args_list)
        self.procfs.assert_called_once_with(PROC)
        self.namespace.assert_called_once_with(PROC)
        self.executable.assert_called_once_with(PROCESS, EXECUTABLE.sha256, self.budget)
        self.recheck_executable.assert_called_once_with(PROCESS, EXECUTABLE, self.budget)
        self.assertEqual(self.close.call_args_list,
                         [call(fd) for fd in (FD_SCAN, FD_SCAN, PROC_FDINFO, PROC_FDS, PROCESS, PROC, CONSOLE_PARENT)])

    def test_only_running_simulator_accepts_a_new_packet_position_between_console_checks(self):
        args = RUNTIME.link.arguments

        def sample(position, *, inode=25):
            raw = fdinfo(flags=0o2104002, position=position, inode=inode) + f"iff:\t{args.tap_name}\n".encode()
            link = _match_link_fdinfo(args, fdinfo_fd=args.tap_fd, fdinfo=raw, after_resume=True)
            return replace(RUNTIME, link=link)

        first, last = sample(70), sample(147)
        self.assertNotEqual(first.link.fdinfo_sha256, last.link.fdinfo_sha256)
        self.runtime.side_effect = (first, last)
        self.assertEqual(self.observe(after_resume=True).runtime, first)
        self.assertEqual([item.kwargs["after_resume"] for item in self.runtime.call_args_list], [True, True])
        for resumed, changed in (
            (False, last), (True, sample(147, inode=26)), (True, replace(last, threads=())),
            (True, replace(last, start_ticks=last.start_ticks + 1)),
            (True, replace(last, link=replace(last.link, arguments=replace(args, tap_fd=args.tap_fd + 1)))),
        ):
            self.runtime.side_effect = (first, changed)
            with self.subTest(resumed=resumed, changed=changed), self.assertRaisesRegex(
                attachment.DirectConsoleAttachmentError, "runtime changed",
            ):
                self.observe(after_resume=resumed)

    def test_running_simulator_requires_explicit_boolean(self):
        for value in (1, None, "yes"):
            with self.subTest(value=value), self.assertRaises(attachment.DirectConsoleAttachmentError):
                self.observe(after_resume=value)
        self.runtime.assert_not_called()

    def test_refuses_readable_nonappend_or_inheritable_writers_and_malformed_fdinfo(self):
        for raw in (fdinfo(flags=0o2106000), fdinfo(flags=0o2106002), fdinfo(flags=0o2104001),
                    fdinfo(flags=0o106001), fdinfo(inode=OUTPUT.inode + 1), fdinfo() + b"extra:\t1\n"):
            self.info_for_fd["41"] = raw
            with self.subTest(raw=raw), self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "write-only append"):
                self.observe()
        self.syscall.assert_not_called()

    def test_refuses_foreign_inode_split_mount_or_a_third_console_alias(self):
        self.stat_for_fd["41"] = self.other_file
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "two append aliases"):
            self.observe()
        self.stat_for_fd["41"] = self.console_file
        self.info_for_fd["41"] = fdinfo(mount=WRITER_MOUNT + 1)
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "same mount"):
            self.observe()
        self.info_for_fd["41"] = fdinfo()
        self.entries += ("42",)
        self.stat_for_fd["42"] = self.console_file
        self.info_for_fd["42"] = fdinfo()
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "two append aliases"):
            self.observe()
        self.syscall.assert_not_called()

    def test_refuses_any_standard_io_slot_pointing_at_the_serial_sink(self):
        for fd in ("0", "1", "2"):
            self.entries = (fd, "40", "41")
            self.stat_for_fd[fd] = self.console_file
            with self.subTest(fd=fd), self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "standard I/O"):
                self.observe()
        self.syscall.assert_not_called()
        self.assertFalse(any(entry.args[0] == PROC_FDINFO for entry in self.read.call_args_list))

    def test_kcmp_refusal_distinct_writer_or_unavailable_native_comparison_fails_closed(self):
        for result in (-1, 1):
            self.syscall.return_value = result
            with self.subTest(result=result), self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "shared QEMU console"):
                self.observe()
        self.cdll.return_value = SimpleNamespace()
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "could not be safely verified") as caught:
            self.observe()
        self.assertIsInstance(caught.exception.__cause__, AttributeError)
        self.assertEqual(self.runtime.call_count, 3)
        self.recheck_executable.assert_not_called()

    def test_refuses_overlong_or_noncanonical_fd_inventory_and_console_extents(self):
        for entries in (tuple(str(fd) for fd in range(129)), ("040",), ("2147483648",), ("40", "41", "41")):
            self.entries = entries
            with self.subTest(length=len(entries)), self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "inventory"):
                self.observe()
        self.entries = ("40", "41")
        self.console_file.st_size = MAX_SIMULATOR_STARTUP_BYTES + 1
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "startup byte limit"):
            self.observe()
        self.console_file.st_size = 65
        self.info_for_fd["40"] = fdinfo(position=MAX_SIMULATOR_STARTUP_BYTES + 1)
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "write-only append"):
            self.observe()
        self.syscall.assert_not_called()

    def test_refuses_writer_inode_replacement_during_its_fdinfo_sample(self):
        self.entries = ("40", "41")
        self.stat.side_effect = (self.console_file, self.other_file)
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "could not be safely verified"):
            self.observe()
        self.assertEqual(self.stat.call_args_list, [call("40", dir_fd=PROC_FDS)] * 2)
        self.syscall.assert_not_called()

    def test_refuses_descriptors_or_host_boot_that_change_across_the_comparison(self):
        def move_writer(*_arguments):
            self.entries = ("40", "42")
            self.stat_for_fd["42"] = self.console_file
            self.info_for_fd["42"] = fdinfo()
            return 0

        self.syscall.side_effect = move_writer
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "descriptors changed"):
            self.observe()
        self.entries = ("40", "41")
        self.syscall.side_effect = None
        self.boot.side_effect = (HOST_BOOT, OTHER_BOOT)
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "host boot changed"):
            self.observe()

    def test_rejects_a_changed_runtime_generation_and_argv(self):
        self.runtime.side_effect = (RUNTIME, replace(RUNTIME, start_ticks=RUNTIME.start_ticks + 10))
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "runtime changed"):
            self.observe()
        self.runtime.side_effect = None
        self.argv = ARGV + b"unexpected\0"
        self.syscall.reset_mock()
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "generation changed"):
            self.observe()
        self.argv = ARGV
        self.qemu_stat = proc_stat(RUNTIME.start_ticks + 10)
        with self.assertRaisesRegex(attachment.DirectConsoleAttachmentError, "generation changed"):
            self.observe()
        self.syscall.assert_not_called()

    def test_executable_change_refuses_otherwise_identical_runtime_and_console(self):
        error = QemuExecutableError("mapped executable changed")
        self.recheck_executable.side_effect = error
        with self.assertRaises(QemuExecutableError) as caught:
            self.observe()
        self.assertIs(caught.exception, error)
        self.assertEqual(self.runtime.call_count, 2)
        self.recheck_executable.assert_called_once_with(PROCESS, EXECUTABLE, self.budget)
        self.assertEqual(self.close.call_args_list[-1], call(CONSOLE_PARENT))

    def test_cancellation_during_fd_inventory_releases_local_anchors_without_comparing(self):
        cancellation = Event()

        def cancel_read(name, *, dir_fd):
            cancellation.set()
            return self._stat(name, dir_fd=dir_fd)

        self.entries = ("9", "40", "41")
        self.stat.side_effect = cancel_read
        with self.assertRaises(RunCancelled):
            self.observe(budget=replace(self.budget, cancellation=cancellation))
        self.stat.assert_called_once_with("9", dir_fd=PROC_FDS)
        self.syscall.assert_not_called()
        self.assertEqual(self.close.call_args_list,
                         [call(fd) for fd in (FD_SCAN, PROC_FDINFO, PROC_FDS, PROCESS, PROC, CONSOLE_PARENT)])

    def test_preserves_a_timeout_after_anchoring_the_process(self):
        self.stat.side_effect = TimeoutError("deadline elapsed during descriptor scan")
        with self.assertRaises(TimeoutError):
            self.observe()
        self.syscall.assert_not_called()
        self.assertEqual(self.close.call_args_list[-1], call(CONSOLE_PARENT))
