# SPDX-License-Identifier: GPL-3.0-or-later
"""Exact native QEMU launch ownership with scripted descriptors and child effects."""

from contextlib import ExitStack, closing, contextmanager, nullcontext
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import select
import signal
import socket
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, MagicMock, Mock, call, patch

from chameleon.boot_artifacts import BootArtifactError, _PinnedBootArtifacts
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.network_environment import validate_network_environment
from chameleon.probe_profile import SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOperation, BatchPhase, DnsPacketPublicationReceipt, QemuBatchJournal
from chameleon.qemu_descriptor_capacity import QemuDescriptorCapacityError
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.qemu_exec_guard import QemuExecGuardError
from chameleon.qemu_executable import PinnedQemuExecutable
from chameleon.qemu_executable_version import QemuExecutableVersionError
from chameleon.qemu_guard_identity import QemuGuardIdentity, QemuGuardIdentityError
from chameleon.qemu_kvm import QemuKvmError
from chameleon.qemu_managed_batch import ManagedQemuEthernetBatch, QemuPausedStartFailure, QemuPausedStartStage, StartedBatchPort
from chameleon.qemu_native_firmware import (
    NATIVE_QEMU_FIRMWARE_FILES, NativeQemuFirmware, PinnedNativeQemuFirmware, QemuNativeFirmwareError,
)
from chameleon.qemu_native_launcher import (
    NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy, _OwnedNativeQemuChild,
    _await_confined_qemu, _open_direct_qemu_guest, open_native_qemu_ethernet_batch,
)
from chameleon.qemu_native_state import NativeQemuStateEnrollment
from chameleon.qemu_stream_launch import NativeQemuBinding, QemuStreamLaunchError
from chameleon.qemu_stream_network import QemuFrameStreamError
from chameleon.route_netlink import RouteNetlinkError
from chameleon.unix_diag_capability import UnixDiagCapabilityError
from native_journal_fixture import record_guarded_start
from test_boot_artifacts import UID, policy as boot_policy
from test_qemu_batch_journal import DEPLOYMENT, RUN, _GUARD
from test_qemu_dns_environment import EXECUTABLE, NAMESPACE, candidate, environment


_PROC_ROOT = 24
_EXECUTABLE_FD, _KERNEL_FD, _INITRD_FD, _SERIAL_FD = 31, 32, 33, 34
_ETHERNET_PARENT, _ETHERNET_CHILD, _MONITOR_PARENT, _MONITOR_CHILD = 35, 36, 37, 38
_PIDFD, _PROCESS_DIR, _PID = 39, 40, 60027
_GATE_READER, _GATE_WRITER = 42, 43
_FIRMWARE_FD = 44
_START_TICKS = 2**54 + 17


class NativeQemuLauncherTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        self.namespace = PinnedNetworkNamespace(_PROC_ROOT, 41, NAMESPACE)
        self.enterContext(patch.object(self.namespace, "recheck"))
        self.native_guard = self.enterContext(patch("chameleon.qemu_native_launcher._require_native_launch"))
        self.loopback_inventory = self.enterContext(patch("chameleon.qemu_native_launcher.require_loopback_only"))
        self.guard_preflight = self.enterContext(patch("chameleon.qemu_native_launcher.require_qemu_guard_preflight"))
        self.guard_identity = self.enterContext(patch("chameleon.qemu_native_launcher.require_current_qemu_guard_identity"))
        self.kvm = self.enterContext(patch("chameleon.qemu_native_launcher.require_kvm_api"))
        self.descriptor_capacity = self.enterContext(patch("chameleon.qemu_native_launcher.require_native_qemu_descriptor_capacity"))
        original = environment("native-fixture")
        plan = original.plan.settings()
        plan["machines"] = [entry for entry in plan["machines"] if entry["network"] is not None]
        self.environment = replace(original, plan=validate_network_environment(plan))
        self.candidates = tuple(candidate(self.environment, item.machine_id, index)
                                for index, item in enumerate(self.environment.attachments, 20))
        self.guests = tuple(NativeQemuGuest(
            item.profile.binding, item.enrollment.port, boot_policy(f"/var/lib/chameleon/{item.profile.domain_name}"),
            SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, 1, 512, 5,
        ) for item in self.candidates)
        members = tuple(BatchMember(guest.port.instance_id, guest.port.attachment.machine_id, guest.binding.domain_uuid)
                        for guest in self.guests)
        self.journal_path = Path(self.enterContext(TemporaryDirectory())) / "batch.sqlite3"
        self.journal = QemuBatchJournal(self.journal_path, deployment_sha256=DEPLOYMENT, members=members)
        self.enrollment = NativeQemuStateEnrollment(PurePosixPath("/var/lib/chameleon/test-state"), UID, 22, 31, 32, DEPLOYMENT, members)
        self.lease = SimpleNamespace(journal=self.journal, recheck=Mock())
        self.open_state = self.enterContext(patch("chameleon.qemu_native_launcher.open_native_qemu_state",
                                                  return_value=nullcontext(self.lease)))
        firmware = NativeQemuFirmware(
            "/var/lib/chameleon/firmware", UID, tuple((name, "a" * 64) for name in NATIVE_QEMU_FIRMWARE_FILES),
        )
        self.policy = NativeQemuLaunchPolicy(EXECUTABLE.sha256, UID, "chameleon-qemu", 64 * 1024, 2, 1024, firmware=firmware)
        self.firmware = PinnedNativeQemuFirmware(_FIRMWARE_FD, firmware.directory, Mock())
        self.open_firmware = self.enterContext(patch(
            "chameleon.qemu_native_launcher.open_native_qemu_firmware", return_value=nullcontext(self.firmware),
        ))
        self.check_kernel = self.enterContext(patch("chameleon.qemu_native_launcher.require_native_linux_boot_image"))
        self.open_console = Mock(side_effect=AssertionError("Factory must not acquire a console before launch"))
        self.budget = Budget(RUN, monotonic() + 10)
        self.executable = PinnedQemuExecutable(_EXECUTABLE_FD, EXECUTABLE, Mock())
        self.boots = tuple(_PinnedBootArtifacts(
            _KERNEL_FD + 60 * index, _INITRD_FD + 60 * index,
            SimpleNamespace(initrd=SimpleNamespace(file_bytes=4096 + index)), Mock(),
        ) for index, _ in enumerate(self.guests))
        self.boot_policies = dict(zip((guest.boot_artifacts for guest in self.guests), self.boots, strict=True))
        self.open_executable = self.enterContext(patch("chameleon.qemu_native_launcher.open_qemu_launch_executable",
                                                      return_value=nullcontext(self.executable)))
        self.executable_profile = self.enterContext(patch("chameleon.qemu_native_launcher.require_qemu_executable_profile"))
        self.transport_access = self.enterContext(patch("chameleon.qemu_native_launcher.require_native_transport_access"))
        self.open_boot = self.enterContext(patch("chameleon.qemu_native_launcher.open_qemu_boot_inputs",
                                                side_effect=lambda policy, _budget: nullcontext(self.boot_policies[policy])))

    def open_batch(self, **overrides):
        options = dict(guests=self.guests, policy=self.policy, namespace=self.namespace,
                       open_console=self.open_console, operator_authorized=True)
        return open_native_qemu_ethernet_batch(self.enrollment, (self.environment,), **(options | overrides))

    def test_factory_admits_exact_aggregate_resources_without_launch_or_console_effects(self):
        with patch("chameleon.qemu_native_launcher._open_direct_qemu_guest") as launch, self.open_batch() as managed:
            self.assertIsInstance(managed, NativeQemuEthernetBatch)
            self.assertIsInstance(managed, ManagedQemuEthernetBatch)
            self.assertIsNone(managed.active_run_id())
            launch.assert_not_called()
            self.open_console.assert_not_called()
            self.open_executable.assert_not_called()
            self.open_boot.assert_not_called()
        self.open_state.assert_called_once_with(self.enrollment, recover=False, operator_authorized=True)
        with self.assertRaisesRegex(RecoveryRequired, "scope has closed"):
            managed.active_run_id()

    def test_failed_native_prerequisites_leave_no_reservation_or_dispatch(self):
        for fault in (UnixDiagCapabilityError("scripted missing UNIX_DIAG"), ContainmentRejected("scripted AppArmor mismatch")):
            with self.subTest(fault=fault), self.open_batch() as managed:
                self.native_guard.side_effect = fault
                with self.assertRaises(type(fault)) as raised:
                    managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
                self.assertIs(raised.exception, fault)
                self.assertIsNone(managed.active_run_id())
                with self.assertRaises(RecoveryRequired):
                    self.journal.states(RUN)
        self.assertEqual(self.native_guard.call_args_list, [call(self.namespace, self.policy, self.budget)] * 2)
        self.open_console.assert_not_called()

    def test_readiness_pins_inputs_without_creating_journal_rows_or_files(self):
        original = self.journal_path.read_bytes()
        before = self.journal_path.stat()
        with self.open_batch() as managed:
            managed.check_launch_ready(budget=self.budget)
            self.assertIsNone(managed.active_run_id())
            with self.assertRaises(RecoveryRequired):
                self.journal.states(RUN)
        self.assertEqual(self.journal_path.read_bytes(), original)
        after = self.journal_path.stat()
        self.assertEqual((after.st_ino, after.st_size, after.st_mtime_ns), (before.st_ino, before.st_size, before.st_mtime_ns))
        self.assertEqual(list(self.journal_path.parent.iterdir()), [self.journal_path])
        self.guard_identity.assert_called_once_with(self.namespace, self.budget)
        self.kvm.assert_called_once_with(self.namespace, uid=UID, budget=self.budget)
        self.open_executable.assert_called_once_with(
            self.policy.executable_sha256, self.budget, executable_path=self.policy.executable_path,
        )
        self.executable_profile.assert_called_once_with(
            self.executable, expected_version=self.policy.qemu_version, source_uid=UID, budget=self.budget,
        )
        self.open_firmware.assert_called_once_with(self.policy.firmware, self.budget)
        self.assertEqual(self.open_boot.call_count, len(self.guests))
        self.assertEqual(self.check_kernel.call_args_list, [call(boot.kernel_fd, self.budget) for boot in self.boots])
        self.descriptor_capacity.assert_called_once_with(self.namespace, guest_count=len(self.guests), budget=self.budget)
        self.open_console.assert_not_called()

    def test_missing_firmware_refuses_startup_before_opening_state(self):
        with self.assertRaisesRegex(ContainmentRejected, "requires an enrolled firmware"), self.open_batch(
            policy=replace(self.policy, firmware=None),
        ):
            self.fail("A legacy enrollment authorized a fresh launch")
        self.open_state.assert_not_called()

    def test_unverified_firmware_or_boot_header_keeps_the_deployment_idle(self):
        for check in (self.open_firmware, self.check_kernel):
            fault = QemuNativeFirmwareError("scripted rejected boot dependency")
            check.side_effect = fault
            try:
                with self.subTest(check=check), self.open_batch() as managed:
                    with self.assertRaises(QemuNativeFirmwareError) as caught:
                        managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1,
                                      operator_authorized=True)
                    self.assertIs(caught.exception, fault)
                    self.assertIsNone(managed.active_run_id())
            finally:
                check.side_effect = None
        self.open_console.assert_not_called()
        self.descriptor_capacity.assert_not_called()

    def test_idle_readiness_refuses_missing_member_schema_before_host_or_boot_checks(self):
        with closing(sqlite3.connect(self.journal_path)) as db, db:
            db.execute("DROP TABLE batch_members")
        with self.open_batch() as managed:
            with self.assertRaises(RecoveryRequired):
                managed.check_launch_ready(budget=self.budget)
        self.native_guard.assert_not_called()
        self.kvm.assert_not_called()
        self.open_executable.assert_not_called()

    def test_kvm_refusal_prevents_readiness_and_real_launch_before_reservation(self):
        self.kvm.side_effect = QemuKvmError("scripted missing resident KVM API")
        with self.open_batch() as managed:
            with self.assertRaises(QemuKvmError):
                managed.check_launch_ready(budget=self.budget)
            with self.assertRaises(QemuKvmError):
                managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
            self.assertIsNone(managed.active_run_id())
        self.open_executable.assert_not_called()
        self.open_boot.assert_not_called()
        self.open_console.assert_not_called()
        self.executable_profile.assert_not_called()

    def test_missing_qemu_machine_blocks_readiness_and_admission_without_reserving_a_run(self):
        original = self.journal_path.read_bytes()
        failure = QemuExecutableVersionError("The pinned QEMU executable does not advertise the enrolled machine.")
        self.executable_profile.side_effect = failure
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)),
            patch.object(self.journal, "reserve", wraps=self.journal.reserve) as reserve,
            self.open_batch() as managed,
        ):
            operations = (
                ("readiness", lambda: managed.check_launch_ready(budget=self.budget)),
                ("paused", lambda: managed.qualify_paused(
                    self.namespace, budget=self.budget, cleanup_seconds=5, operator_authorized=True,
                    enrollment_sha256="e" * 64,
                )),
                ("full", lambda: managed.serve(
                    self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True,
                )),
            )
            for scope, check in operations:
                with self.subTest(scope=scope):
                    with self.assertRaises(QemuExecutableVersionError) as caught:
                        check()
                    self.assertIs(caught.exception, failure)
                    self.assertIsNone(managed.active_run_id())
        reserve.assert_not_called()
        provider.start_paused.assert_not_called()
        self.open_console.assert_not_called()
        self.assertEqual(self.journal_path.read_bytes(), original)
        self.assertEqual(list(self.journal_path.parent.iterdir()), [self.journal_path])
        self.assertEqual(self.executable_profile.call_args_list, [call(
            self.executable, expected_version=self.policy.qemu_version, source_uid=UID, budget=self.budget,
        )] * 3)
        self.transport_access.assert_not_called()

    def test_transport_refusal_blocks_readiness_and_admission_without_reserving_a_run(self):
        original = self.journal_path.read_bytes()
        failure = ContainmentRejected("The enrolled transport scope denied the owned socket sample.")
        self.transport_access.side_effect = failure
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)),
            patch("chameleon.qemu_native_launcher.spawn_guarded_qemu") as spawn,
            patch.object(self.journal, "reserve", wraps=self.journal.reserve) as reserve,
            self.open_batch() as managed,
        ):
            operations = (
                ("readiness", lambda: managed.check_launch_ready(budget=self.budget)),
                ("paused", lambda: managed.qualify_paused(
                    self.namespace, budget=self.budget, cleanup_seconds=5, operator_authorized=True,
                    enrollment_sha256="e" * 64,
                )),
                ("full", lambda: managed.serve(
                    self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True,
                )),
            )
            for scope, check in operations:
                with self.subTest(scope=scope):
                    with self.assertRaises(ContainmentRejected) as caught:
                        check()
                    self.assertIs(caught.exception, failure)
                    self.assertIsNone(managed.active_run_id())
        reserve.assert_not_called()
        provider.start_paused.assert_not_called()
        spawn.assert_not_called()
        self.open_console.assert_not_called()
        self.assertEqual(self.journal_path.read_bytes(), original)
        self.assertEqual(list(self.journal_path.parent.iterdir()), [self.journal_path])
        self.assertEqual(self.transport_access.call_args_list, [call(
            self.namespace, self.budget, source_uid=UID, apparmor_profile=self.policy.apparmor_profile,
        )] * 3)

    def test_boot_drift_during_transport_refuses_reservation_and_releases_inputs(self):
        original = self.journal_path.read_bytes()
        held = []
        released = []
        input_order = ["executable", "firmware", "first boot", "second boot"]
        failure = BootArtifactError("A boot artifact path or file changed during inspection")

        @contextmanager
        def pin(name, value):
            held.append(name)
            try:
                yield value
            finally:
                held.remove(name)
                released.append(name)

        def observe_transport(*_args, **_kwargs):
            self.assertEqual(held, input_order)
            self.boots[1].recheck.side_effect = failure

        self.open_executable.return_value = pin("executable", self.executable)
        self.open_firmware.return_value = pin("firmware", self.firmware)
        self.open_boot.side_effect = (pin("first boot", self.boots[0]), pin("second boot", self.boots[1]))
        self.transport_access.side_effect = observe_transport
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)),
            patch.object(self.journal, "reserve", wraps=self.journal.reserve) as reserve,
            self.open_batch() as managed,
        ):
            with self.assertRaises(BootArtifactError) as caught:
                managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
            self.assertIs(caught.exception, failure)
            self.assertIsNone(managed.active_run_id())
            self.assertEqual(held, [])
            self.assertEqual(released, input_order[::-1])
        reserve.assert_not_called()
        provider.start_paused.assert_not_called()
        self.open_console.assert_not_called()
        self.transport_access.assert_called_once()
        self.assertEqual(self.journal_path.read_bytes(), original)

    def test_failed_guard_preflight_prevents_launch_before_reservation(self):
        self.guard_preflight.side_effect = QemuExecGuardError("scripted hard serial limit")
        with self.open_batch() as managed:
            with self.assertRaises(QemuExecGuardError):
                managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
            self.assertIsNone(managed.active_run_id())
        self.guard_preflight.assert_called_once_with(source_uid=UID, serial_limit_bytes=self.policy.serial_limit_bytes)
        self.open_executable.assert_not_called()
        self.open_console.assert_not_called()

    def test_unavailable_guard_identity_stops_all_startup_paths_before_reservation(self):
        original = self.journal_path.read_bytes()
        before = self.journal_path.stat()
        fault = QemuGuardIdentityError("scripted pidfs identity unavailable")
        self.guard_identity.side_effect = fault
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)),
            patch.object(self.journal, "reserve", wraps=self.journal.reserve) as reserve,
            self.open_batch() as managed,
        ):
            operations = (
                ("readiness", lambda: managed.check_launch_ready(budget=self.budget)),
                ("paused", lambda: managed.qualify_paused(
                    self.namespace, budget=self.budget, cleanup_seconds=5, operator_authorized=True,
                    enrollment_sha256="e" * 64,
                )),
                ("full", lambda: managed.serve(
                    self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True,
                )),
            )
            for scope, invoke in operations:
                with self.subTest(scope=scope):
                    with self.assertRaises(QemuGuardIdentityError) as raised:
                        invoke()
                    self.assertIs(raised.exception, fault)
                    self.assertIsNone(managed.active_run_id())
                    with self.assertRaises(RecoveryRequired):
                        self.journal.states(RUN)

        self.assertEqual(self.guard_identity.call_args_list, [call(self.namespace, self.budget)] * len(operations))
        reserve.assert_not_called()
        provider.start_paused.assert_not_called()
        self.kvm.assert_not_called()
        self.open_executable.assert_not_called()
        self.open_boot.assert_not_called()
        self.open_console.assert_not_called()
        self.assertEqual(self.journal_path.read_bytes(), original)
        after = self.journal_path.stat()
        self.assertEqual((after.st_ino, after.st_size, after.st_mtime_ns), (before.st_ino, before.st_size, before.st_mtime_ns))
        self.assertEqual(list(self.journal_path.parent.iterdir()), [self.journal_path])

    def test_native_paused_qualification_requires_enrollment_digest_before_preflight(self):
        original = self.journal_path.read_bytes()
        with self.open_batch() as managed:
            with self.assertRaisesRegex(ContainmentRejected, "exact enrollment digest"):
                managed.qualify_paused(self.namespace, budget=self.budget, cleanup_seconds=5, operator_authorized=True)
            self.assertIsNone(managed.active_run_id())
        self.guard_identity.assert_not_called()
        self.open_console.assert_not_called()
        self.assertEqual(self.journal_path.read_bytes(), original)

    def test_descriptor_capacity_checks_held_inputs_before_readiness_or_reservation(self):
        held = set()

        @contextmanager
        def pin_boot(policy, _budget):
            held.add(policy)
            try:
                yield self.boot_policies[policy]
            finally:
                held.remove(policy)

        def reject_capacity(namespace, *, guest_count, budget):
            self.assertEqual((namespace, guest_count, budget), (self.namespace, len(self.guests), self.budget))
            self.assertEqual(held, set(self.boot_policies))
            self.assertIsNone(self.journal.active_run_id())
            raise QemuDescriptorCapacityError("scripted insufficient descriptor headroom")

        self.open_boot.side_effect = pin_boot
        self.descriptor_capacity.side_effect = reject_capacity
        with patch.object(self.journal, "reserve", wraps=self.journal.reserve) as reserve, self.open_batch() as managed:
            with self.assertRaises(QemuDescriptorCapacityError):
                managed.check_launch_ready(budget=self.budget)
            self.assertFalse(held)
            with self.assertRaises(QemuDescriptorCapacityError):
                managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
            self.assertFalse(held)
            self.assertIsNone(managed.active_run_id())
        reserve.assert_not_called()
        self.assertEqual(self.descriptor_capacity.call_count, 2)
        self.transport_access.assert_not_called()
        self.open_console.assert_not_called()

    def test_distinct_namespace_pin_is_refused_even_with_same_identity(self):
        duplicate = PinnedNetworkNamespace(_PROC_ROOT, 41, NAMESPACE)
        with patch.object(duplicate, "recheck"), self.open_batch() as managed:
            with self.assertRaisesRegex(ContainmentRejected, "original enrolled network namespace pin"):
                managed.serve(duplicate, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
            self.assertIsNone(managed.active_run_id())
        self.native_guard.assert_not_called()
        self.open_console.assert_not_called()

    def test_host_preflight_follows_service_limits_and_active_run_checks(self):
        with self.open_batch() as managed:
            with self.assertRaises(QemuFrameStreamError):
                managed.serve(self.namespace, budget=self.budget, max_ports=1, max_frames_per_port=1, operator_authorized=True)
            self.journal.reserve(RUN, NAMESPACE.boot_id)
            with self.assertRaisesRegex(RecoveryRequired, "Retire the existing"):
                managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
            managed.stop(budget=self.budget)
        self.native_guard.assert_not_called()
        self.open_console.assert_not_called()
        self.open_executable.assert_not_called()
        self.open_boot.assert_not_called()
        self.transport_access.assert_not_called()

    def test_native_preflight_precedes_reservation_and_normal_start_dispatch(self):
        candidates = {item.enrollment.domain_uuid: item for item in self.candidates}
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        provider.stop_verified.return_value = True
        order = []
        checks_before_reserve = {}
        reserve_run = self.journal.reserve

        def verify_prerequisites(namespace, policy, budget):
            self.assertEqual((namespace, policy, budget), (self.namespace, self.policy, self.budget))
            self.lease.recheck.assert_called()
            self.assertIsNone(self.journal.active_run_id())
            order.append("preflight")

        def verify_guard_identity(namespace, budget):
            self.assertEqual((namespace, budget), (self.namespace, self.budget))
            self.assertIsNone(self.journal.active_run_id())
            order.append("guard-identity")

        def verify_kvm(namespace, *, uid, budget):
            self.assertEqual((namespace, uid, budget), (self.namespace, UID, self.budget))
            order.append("kvm")

        def check_capacity(namespace, *, guest_count, budget):
            self.assertEqual((namespace, guest_count, budget), (self.namespace, len(self.guests), self.budget))
            self.assertIsNone(self.journal.active_run_id())
            order.append("descriptor-capacity")

        def verify_profile(executable, *, expected_version, source_uid, budget):
            self.assertIs(executable, self.executable)
            self.assertEqual((expected_version, source_uid, budget), (self.policy.qemu_version, UID, self.budget))
            self.assertIsNone(self.journal.active_run_id())
            order.append("executable-profile")

        def verify_transport(namespace, budget, *, source_uid, apparmor_profile):
            self.assertIs(namespace, self.namespace)
            self.assertIs(budget, self.budget)
            self.assertEqual((source_uid, apparmor_profile), (UID, self.policy.apparmor_profile))
            self.assertIsNone(self.journal.active_run_id())
            checks_before_reserve[self.namespace.recheck] = self.namespace.recheck.call_count
            checks_before_reserve[self.lease.recheck] = self.lease.recheck.call_count
            order.append("transport-access")

        def reserve_after_rechecks(*args, **kwargs):
            for recheck, previous_calls in checks_before_reserve.items():
                self.assertGreater(recheck.call_count, previous_calls)
            order.append("reserve")
            return reserve_run(*args, **kwargs)

        @contextmanager
        def direct_guest(intent, *, executable, boot, firmware, **_kwargs):
            guest = next(guest for guest in self.guests if guest.binding.domain_uuid == intent.owner.member.domain_uuid)
            self.assertIs(executable, self.executable)
            self.assertIs(boot, self.boot_policies[guest.boot_artifacts])
            self.assertIs(firmware, self.firmware)
            yield

        def start(intent, budget):
            self.assertEqual(self.journal.active_run_id(), RUN)
            state = next(state for state in self.journal.states(RUN) if state.owner == intent.owner)
            self.assertEqual(state.pending, intent)
            order.append("start")
            item = replace(candidates[intent.owner.member.domain_uuid], start_ticks=100 + order.count("start"))
            digest = sha256(intent.owner.launch_id.encode("ascii")).hexdigest()
            generation = BatchGeneration(item.pid, item.start_ticks, digest)
            with self.assertRaisesRegex(RecoveryRequired, "requires a guarded dispatch"):
                self.journal.claim_start_dispatch(intent)
            self.journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=self.namespace.identity)
            with open_provider.call_args.kwargs["launch"](intent, budget):
                self.journal.record_native_guard(intent, identity=QemuGuardIdentity(
                    pid=generation.pid, boot_id=NAMESPACE.boot_id, start_ticks=generation.start_ticks,
                    process_device=17, process_inode=generation.pid + 1, pid_namespace_device=4, pid_namespace_inode=23,
                    time_namespace_device=4, time_namespace_inode=24, proc_mount_device=17, proc_mount_inode=1,
                    pidfd_device=27, pidfd_inode=generation.pid + 2,
                ), argv_sha256=generation.argv_sha256)
                return StartedBatchPort(item, generation)

        @contextmanager
        def pin_boot(policy, _budget):
            self.assertIsNone(self.journal.active_run_id())
            order.append("boot-open")
            try:
                yield self.boot_policies[policy]
            finally:
                order.append("boot-close")

        self.native_guard.side_effect = verify_prerequisites
        self.guard_identity.side_effect = verify_guard_identity
        self.kvm.side_effect = verify_kvm
        self.descriptor_capacity.side_effect = check_capacity
        self.executable_profile.side_effect = verify_profile
        self.transport_access.side_effect = verify_transport
        provider.start_paused.side_effect = start
        self.open_boot.side_effect = pin_boot
        self.open_console.side_effect = None
        self.open_console.return_value = nullcontext(_SERIAL_FD)
        guests = tuple(replace(guest, initrd_bytes=self.boots[index].receipt.initrd.file_bytes)
                       for index, guest in enumerate(self.guests))
        result = (EthernetServiceResult(
            instance_id=self.environment.instance_id, reason="ports-closed", trigger_port=None,
            captures=tuple(EthernetPortCapture(item.enrollment.port, (), True) for item in self.candidates),
            cleanup_failed=False, window_start_ns=1, window_end_ns=2, environment_sha256=self.environment.plan.sha256,
        ),)
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)) as open_provider,
            patch("chameleon.qemu_native_launcher._open_direct_qemu_guest", side_effect=direct_guest),
            patch("chameleon.qemu_managed_batch.open_enrolled_qemu_ethernet_environments", return_value=nullcontext(())),
            patch("chameleon.qemu_managed_batch.serve_paused_qemu_ethernet_batch", return_value=result) as serve,
            patch.object(self.journal, "reserve", side_effect=reserve_after_rechecks),
            self.open_batch(guests=guests) as managed,
        ):
            self.assertIs(managed.serve(
                self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True,
            ), result)
            self.assertEqual(order, [
                "preflight", "guard-identity", "kvm", "boot-open", "boot-open", "descriptor-capacity",
                "executable-profile", "transport-access", "reserve", "start", "start", "boot-close", "boot-close",
            ])
            self.open_executable.assert_called_once_with(
                self.policy.executable_sha256, self.budget, executable_path=self.policy.executable_path,
            )
            self.assertTrue(all(state.phase is BatchPhase.PAUSED for state in self.journal.states(RUN)))
            serve.assert_called_once()
            managed.stop(budget=self.budget)
            self.assertIsNone(managed.active_run_id())

    def test_second_guest_preflight_failure_releases_pins_without_reserving_run(self):
        for invalid_file in (True, False):
            released = []

            @contextmanager
            def pin(name, opened):
                try:
                    yield opened
                finally:
                    released.append(name)

            @contextmanager
            def second_boot():
                if invalid_file:
                    raise BootArtifactError("scripted digest mismatch")
                with pin("second", self.boots[1]) as boot:
                    yield boot

            guests = self.guests[0], replace(self.guests[1], initrd_bytes=1)
            self.open_executable.return_value = pin("emulator", self.executable)
            self.open_boot.side_effect = (pin("first", self.boots[0]), second_boot())
            failure = BootArtifactError if invalid_file else ContainmentRejected
            with self.subTest(invalid_file=invalid_file), self.open_batch(guests=guests) as managed:
                with self.assertRaises(failure):
                    managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
                self.assertIsNone(managed.active_run_id())
                with self.assertRaises(RecoveryRequired):
                    self.journal.states(RUN)
            expected = ["first", "emulator"] if invalid_file else ["second", "first", "emulator"]
            self.assertEqual(released, expected)
        self.open_console.assert_not_called()

    def test_native_enrolled_10_2_1_binds_provider_qmp_profile_and_guard_argv(self):
        path = "/opt/reviewed-qemu/bin/qemu-system-x86_64"
        self.policy = replace(self.policy, qemu_version=(10, 2, 1), executable_path=path)
        self.executable = replace(self.executable, facts=replace(self.executable.facts, path=path))
        self.open_executable.return_value = nullcontext(self.executable)
        native_binding = NativeQemuBinding(self.guests[0].binding.domain_uuid)
        self.guests = (replace(self.guests[0], binding=native_binding), *self.guests[1:])
        self.script_native_launch()
        self.open_console.side_effect = None
        self.open_console.return_value = nullcontext(_SERIAL_FD)
        with patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(Mock())) as provider:
            with self.open_batch() as managed, managed._prepare_launch(self.namespace, self.budget):
                options = provider.call_args.kwargs
                self.assertEqual(options["expected_version"], (10, 2, 1))
                self.assertTrue(options["native_guard_required"])
                self.assertTrue(options["defer_native_dispatch"])
                intent = self.start_intent()
                with options["launch"](intent, self.budget) as guest:
                    profile = guest.started.candidate.profile
                    self.assertEqual(profile.binding, native_binding)
                    self.assertEqual(guest.started.candidate.enrollment.domain_uuid, native_binding.domain_uuid)
                    self.assertEqual(profile.native_qemu_version, (10, 2, 1))
                    self.assertEqual(profile.executable_path, path)
                    self.assertEqual(guest.started.candidate.executable.path, path)
                    self.assertEqual(self.spawn.call_args.kwargs["executable_path"], path)
                    self.assertTrue(self.expected_argv.startswith(path.encode("ascii") + b"\0"))
                    self.assertIn(b"\0pc-q35-10.2,usb=off,vmport=off,dump-guest-core=off,acpi=on\0", self.expected_argv)
                    self.assertEqual(profile.inspect(self.expected_argv).argv_sha256, guest.started.generation.argv_sha256)
                    with self.assertRaises(QemuStreamLaunchError):
                        replace(profile, native_qemu_version=(11, 0, 0)).inspect(self.expected_argv)
                self.open_executable.assert_called_once_with(self.policy.executable_sha256, self.budget, executable_path=path)
                self.executable_profile.assert_called_once_with(
                    self.executable, expected_version=(10, 2, 1), source_uid=UID, budget=self.budget,
                )
        self.assert_child_reaped_through_owned_pidfd()

    def test_invalid_apparmor_profile_reports_the_required_prefix(self):
        for profile in (None, b"chameleon-qemu", "qemu", "chameleon-", "chameleon-qemu/guest",
                        "chameleon-qemu\n", "chameleon-" + "a" * 84):
            with self.subTest(profile=profile):
                with self.assertRaises(ContainmentRejected) as rejected:
                    replace(self.policy, apparmor_profile=profile)
                self.assertIn("AppArmor", str(rejected.exception))
                self.assertIn("chameleon-", str(rejected.exception))
        self.open_state.assert_not_called()
        self.open_console.assert_not_called()

    def test_apparmor_profile_accepts_valid_suffix_characters_and_length_boundaries(self):
        for suffix in ("a", "Qemu_1.0-test", "a" * 83):
            with self.subTest(suffix=suffix):
                profile = "chameleon-" + suffix
                self.assertEqual(replace(self.policy, apparmor_profile=profile).apparmor_profile, profile)

    def test_native_policy_rejects_unenrolled_versions_without_opening_state(self):
        self.assertEqual(self.policy.qemu_version, (11, 0, 0))
        for version in (None, (10, 2, 0), (11, 0, 3), (11, False, 0), [10, 2, 1]):
            with self.subTest(version=version), self.assertRaisesRegex(ContainmentRejected, "reviewed exact emulator version"):
                replace(self.policy, qemu_version=version)
        self.open_state.assert_not_called()
        self.open_console.assert_not_called()

    def test_factory_rejects_authority_roster_and_aggregate_resources_before_launch(self):
        first = self.guests[0]
        for overrides in (
            dict(operator_authorized=False), dict(guests=(first,)), dict(guests=(first, first)),
            dict(policy=replace(self.policy, max_vcpus=1)), dict(policy=replace(self.policy, max_memory_mib=512)),
            dict(policy=replace(self.policy, uid=UID + 1)), dict(recover=1),
        ):
            with self.subTest(overrides=overrides), patch("chameleon.qemu_native_launcher._open_direct_qemu_guest") as launch:
                with self.assertRaises(ContainmentRejected), self.open_batch(**overrides):
                    self.fail("Invalid or over-budget guest roster exposed a launcher")
                launch.assert_not_called()
                self.assertIsNone(self.journal.active_run_id())
        self.open_console.assert_not_called()
        self.open_state.assert_not_called()

    def test_stale_attachment_is_refused_before_opening_the_provider(self):
        first, second = self.guests
        stale = replace(second.port, attachment=replace(second.port.attachment, generation="stale-generation"))
        guests = first, replace(second, port=stale)
        with patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider") as provider:
            with self.assertRaisesRegex(ContainmentRejected, "attachment"), self.open_batch(guests=guests):
                self.fail("A stale attachment exposed a native provider")
            provider.assert_not_called()
        self.open_console.assert_not_called()
        self.assertIsNone(self.journal.active_run_id())
        self.open_state.assert_not_called()

    def test_state_lease_outlives_provider_and_cleanup(self):
        lifecycle = []

        @contextmanager
        def state(*_args, **_kwargs):
            lifecycle.append("lease acquired")
            try:
                yield self.lease
            finally:
                lifecycle.append("lease released")

        @contextmanager
        def provider(*_args, **_kwargs):
            lifecycle.append("provider opened")
            try:
                yield Mock()
            finally:
                lifecycle.append("provider closed")

        self.open_state.side_effect = state
        with patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", side_effect=provider):
            with self.assertRaises(RunCancelled), self.open_batch():
                lifecycle.append("operation cancelled")
                raise RunCancelled
        self.assertEqual(lifecycle, ["lease acquired", "provider opened", "operation cancelled",
                                     "provider closed", "lease released"])

    def test_recovery_can_settle_existing_run_but_cannot_reserve_a_fresh_one(self):
        self.journal.reserve(RUN, NAMESPACE.boot_id)
        self.executable_profile.side_effect = QemuExecutableVersionError(
            "The pinned QEMU executable does not advertise the enrolled machine.",
        )
        self.transport_access.side_effect = ContainmentRejected("The reviewed transport is unavailable during recovery.")
        with self.open_batch(recover=True, policy=replace(self.policy, firmware=None)) as managed:
            self.assertEqual(managed.active_run_id(), RUN)
            with self.assertRaisesRegex(RecoveryRequired, "recovery scope"):
                managed.require_clean_exits(budget=self.budget)
            managed.stop(budget=self.budget)
            self.assertIsNone(managed.active_run_id())
            with self.assertRaisesRegex(RecoveryRequired, "new run after recovery"):
                managed.serve(self.namespace, budget=replace(self.budget, run_id="8" * 32), max_ports=2,
                              max_frames_per_port=1, operator_authorized=True)
        self.open_state.assert_called_once_with(self.enrollment, recover=True, operator_authorized=True)
        self.native_guard.assert_not_called()
        self.guard_identity.assert_not_called()
        self.open_console.assert_not_called()
        self.open_firmware.assert_not_called()
        self.open_executable.assert_not_called()
        self.executable_profile.assert_not_called()
        self.transport_access.assert_not_called()
        retired = self.journal.run_snapshot(RUN)
        self.assertTrue(retired.finished)
        self.assertTrue(all(state.phase is BatchPhase.RETIRED for state in retired.members))

    def test_managed_start_reserves_exact_namespace_before_dispatch(self):
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id

        def first_start(intent, budget):
            witness = QemuBatchJournal(self.journal_path, deployment_sha256=DEPLOYMENT,
                                       members=self.enrollment.members, existing_only=True)
            self.assertEqual((intent.owner.run_id, budget.run_id, witness.active_run_id()), (RUN, RUN, RUN))
            self.assertEqual(witness.native_namespace(RUN), NAMESPACE)
            raise RecoveryRequired("scripted cutoff before starting first guest")

        provider.start_paused.side_effect = first_start
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)),
            self.open_batch() as managed,
            self.assertRaisesRegex(RecoveryRequired, "cutoff before starting"),
        ):
            managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
        provider.start_paused.assert_called_once()
        provider.resume.assert_not_called()
        self.open_console.assert_not_called()

    def test_same_boot_foreign_namespace_retires_guests_without_finishing_until_original_returns(self):
        owners = self.journal.reserve(RUN, NAMESPACE.boot_id, native_guard_required=True, native_namespace=NAMESPACE)
        for index, owner in enumerate(owners, 1):
            intent = self.journal.begin(owner, BatchOperation.START_PAUSED)
            guard = replace(_GUARD, pid=400 + index, boot_id=owner.boot_id, pidfd_inode=_GUARD.pidfd_inode + index)
            generation = BatchGeneration(guard.pid, guard.start_ticks, f"{index:064x}")
            self.journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=NAMESPACE)
            self.journal.record_native_guard(intent, identity=guard, argv_sha256=generation.argv_sha256)
            self.journal.acknowledge(intent, generation=generation)

        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        provider.stop_verified.return_value = True
        wrong_device = PinnedNetworkNamespace(_PROC_ROOT, 41, replace(NAMESPACE, device=NAMESPACE.device + 1))
        wrong_inode = PinnedNetworkNamespace(_PROC_ROOT, 41, replace(NAMESPACE, inode=NAMESPACE.inode + 1))
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)),
            patch.object(wrong_device, "recheck"), patch.object(wrong_inode, "recheck"),
        ):
            with self.open_batch(recover=True, namespace=wrong_device) as recovery:
                with self.assertRaisesRegex(RecoveryRequired, "original network namespace"):
                    recovery.stop(budget=self.budget)
            reopened = QemuBatchJournal(self.journal_path, deployment_sha256=DEPLOYMENT,
                                        members=self.enrollment.members, existing_only=True)
            self.assertEqual(reopened.active_run_id(), RUN)
            self.assertEqual(reopened.native_namespace(RUN), NAMESPACE)
            retired = reopened.states(RUN)
            self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None for state in retired))
            self.assertEqual([item.args[0].owner for item in provider.stop_verified.call_args_list], list(reversed(owners)))

            after_stops = self.journal_path.read_bytes()
            with self.open_batch(recover=True, namespace=wrong_inode) as recovery:
                with self.assertRaisesRegex(RecoveryRequired, "original network namespace"):
                    recovery.stop(budget=self.budget)
            self.assertEqual(self.journal_path.read_bytes(), after_stops)
            self.loopback_inventory.assert_not_called()

            with self.open_batch(recover=True) as recovery:
                recovery.stop(budget=self.budget)
                recovery.stop(budget=self.budget)
        self.assertIsNone(reopened.active_run_id())
        self.assertEqual(reopened.native_namespace(RUN), NAMESPACE)
        self.assertEqual(reopened.states(RUN), retired)
        self.assertEqual(provider.stop_verified.call_count, len(owners))
        self.loopback_inventory.assert_called_once_with(deadline=self.budget.deadline)
        provider.start_paused.assert_not_called()
        provider.resume.assert_not_called()
        provider.prove_retired.assert_not_called()
        self.open_console.assert_not_called()

    def test_namespace_loss_during_final_inventory_keeps_retired_guests_quarantined(self):
        owners = self.journal.reserve(RUN, NAMESPACE.boot_id, native_guard_required=True, native_namespace=NAMESPACE)
        for pid, owner in enumerate(owners, 400):
            record_guarded_start(self.journal, owner, BatchGeneration(pid, 1, owner.launch_id * 2), NAMESPACE)

        def lose_record(*, deadline):
            self.assertEqual(deadline, self.budget.deadline)
            self.assertTrue(all(state.phase is BatchPhase.RETIRED for state in self.journal.states(RUN)))
            with closing(sqlite3.connect(self.journal_path)) as db, db:
                db.execute("DELETE FROM batch_native_network_namespaces WHERE run_id = ?", (RUN,))

        self.loopback_inventory.side_effect = lose_record
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        provider.stop_verified.return_value = True
        with patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)):
            with self.open_batch() as managed, self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                managed.stop(budget=self.budget)
            self.assertEqual(self.journal.active_run_id(), RUN)
            with self.assertRaisesRegex(RecoveryRequired, "active QEMU batch"):
                self.journal.reserve("d" * 32, NAMESPACE.boot_id, native_guard_required=True, native_namespace=NAMESPACE)
            self.loopback_inventory.side_effect = None
            with self.open_batch(recover=True) as recovery:
                with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                    recovery.stop(budget=self.budget)
                self.assertEqual(self.journal.active_run_id(), RUN)
                with closing(sqlite3.connect(self.journal_path)) as db, db:
                    db.execute("INSERT INTO batch_native_network_namespaces VALUES (?, 1, ?, ?)",
                               (RUN, str(NAMESPACE.device), str(NAMESPACE.inode)))
                recovery.stop(budget=self.budget)
        self.assertIsNone(self.journal.active_run_id())
        self.assertEqual(self.loopback_inventory.call_count, 2)
        self.assertEqual(provider.stop_verified.call_count, len(owners))
        provider.start_paused.assert_not_called()
        provider.resume.assert_not_called()

    def test_repeat_recovery_rechecks_the_finished_namespace_without_repeating_stops(self):
        self.journal.reserve(RUN, NAMESPACE.boot_id, native_guard_required=True, native_namespace=NAMESPACE)
        for state in self.journal.states(RUN):
            self.journal.mark_retired(state)
        self.journal.finish(RUN, native_namespace=NAMESPACE)
        foreign = PinnedNetworkNamespace(_PROC_ROOT, 41, replace(NAMESPACE, inode=NAMESPACE.inode + 1))
        provider = Mock()
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)),
            patch.object(foreign, "recheck"),
        ):
            original = self.journal_path.read_bytes()
            with self.open_batch(recover=True, namespace=foreign) as recovery:
                with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                    recovery.stop(budget=self.budget)
            with self.open_batch(recover=True) as recovery:
                recovery.stop(budget=self.budget)
                self.assertEqual(self.journal_path.read_bytes(), original)
                with closing(sqlite3.connect(self.journal_path)) as db, db:
                    db.execute("DELETE FROM batch_native_network_namespaces WHERE run_id = ?", (RUN,))
                damaged = self.journal_path.read_bytes()
                with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                    recovery.stop(budget=self.budget)
                self.assertEqual(self.journal_path.read_bytes(), damaged)
        provider.read_boot_id.assert_not_called()
        provider.stop_verified.assert_not_called()
        self.loopback_inventory.assert_not_called()

    def test_failed_post_retirement_inventory_keeps_run_active_until_recovery(self):
        owners = self.journal.reserve(RUN, NAMESPACE.boot_id, paused_only=True, enrollment_sha256="e" * 64)
        for pid, owner in enumerate(owners, 400):
            intent = self.journal.begin(owner, BatchOperation.START_PAUSED)
            self.journal.acknowledge(intent, generation=BatchGeneration(pid, 1, "a" * 64))
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        provider.stop_verified.return_value = True
        gate = Mock()
        self.lease.recheck.side_effect = lambda: gate("lease")
        self.namespace.recheck.side_effect = lambda: gate("namespace")

        def observe(*, deadline):
            self.assertEqual(deadline, self.budget.deadline)
            self.assertEqual(self.journal.active_run_id(), RUN)
            self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None
                                for state in self.journal.states(RUN)))
            gate("inventory")
            if self.loopback_inventory.call_count == 1:
                raise RouteNetlinkError("scripted second network link")

        self.loopback_inventory.side_effect = observe
        with patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)):
            with self.open_batch() as managed:
                with self.assertRaisesRegex(RecoveryRequired, "verified loopback-only network namespace"):
                    managed.stop(budget=self.budget)
                self.assertEqual(self.journal.active_run_id(), RUN)
                with self.assertRaisesRegex(RecoveryRequired, "original finished run"):
                    self.journal.paused_report(RUN, native_namespace=self.namespace.identity)
            self.assertEqual([item.args[0].owner for item in provider.stop_verified.call_args_list], list(reversed(owners)))
            with self.open_batch(recover=True) as recovery:
                gate.reset_mock()
                recovery.stop(budget=self.budget)
                self.assertEqual(gate.call_args_list, [
                    call("lease"), call("namespace"), call("inventory"), call("namespace"), call("lease"),
                ])
                self.assertIsNone(self.journal.active_run_id())
                self.assertIsNone(self.journal.paused_report(RUN, native_namespace=self.namespace.identity))
                recovery.stop(budget=self.budget)
        self.assertEqual(provider.stop_verified.call_count, len(owners))
        self.assertEqual(self.loopback_inventory.call_count, 2)
        provider.resume.assert_not_called()

    def test_unresolved_guest_retirement_skips_final_inventory(self):
        owners = self.journal.reserve(RUN, NAMESPACE.boot_id)
        for pid, owner in enumerate(owners, 400):
            intent = self.journal.begin(owner, BatchOperation.START_PAUSED)
            self.journal.acknowledge(intent, generation=BatchGeneration(pid, 1, "a" * 64))
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        provider.stop_verified.side_effect = (False, True)
        with (
            patch("chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(provider)),
            self.open_batch() as managed,
            self.assertRaisesRegex(RecoveryRequired, "cleanup remains unresolved"),
        ):
            managed.stop(budget=self.budget)
        self.assertEqual(provider.stop_verified.call_count, len(owners))
        self.loopback_inventory.assert_not_called()
        self.assertEqual(self.journal.active_run_id(), RUN)

    def test_already_retired_run_cannot_finish_from_a_different_host_boot(self):
        self.journal.reserve(RUN, "a2f8835d-65cc-4782-a77e-05a452c19431")
        for state in self.journal.states(RUN):
            self.journal.mark_retired(state)
        with self.open_batch(recover=True) as recovery:
            with self.assertRaisesRegex(RecoveryRequired, "original host boot"):
                recovery.stop(budget=self.budget)
        self.loopback_inventory.assert_not_called()
        self.assertEqual(self.journal.active_run_id(), RUN)

    @contextmanager
    def running_children(self):
        """Drive durable starts and resumes with private child methods scripted."""
        children = {}
        watchers = {}
        events = {}
        self.open_console.side_effect = None
        self.open_console.return_value = nullcontext(_SERIAL_FD)

        @contextmanager
        def direct_guest(intent, *, retain_child, **_kwargs):
            retain_child(children[intent.owner])
            yield object()

        with ExitStack() as contexts:
            provider = contexts.enter_context(patch(
                "chameleon.qemu_native_launcher.open_qmp_ethernet_batch_provider", return_value=nullcontext(Mock()),
            ))
            contexts.enter_context(patch("chameleon.qemu_native_launcher._open_direct_qemu_guest", side_effect=direct_guest))
            contexts.enter_context(patch.object(select, "POLLIN", 1, create=True))
            self.exit_poll = contexts.enter_context(patch.object(select, "poll", create=True))
            self.exit_waitid = contexts.enter_context(patch.object(os, "waitid", create=True))
            for name, value in (("P_PIDFD", 3), ("WEXITED", 4), ("WNOHANG", 1), ("WNOWAIT", 0x01000000), ("CLD_EXITED", 1)):
                contexts.enter_context(patch.object(os, name, value, create=True))
            contexts.enter_context(patch.object(signal, "SIGCHLD", 17, create=True))
            self.exit_signal = contexts.enter_context(patch.object(signal, "pidfd_send_signal", create=True))
            managed = contexts.enter_context(self.open_batch())
            contexts.enter_context(managed._prepare_launch(self.namespace, self.budget))
            owners = self.journal.reserve(RUN, NAMESPACE.boot_id, native_guard_required=True, native_namespace=NAMESPACE)
            for index, owner in enumerate(owners):
                argv = f"qemu-system-x86_64\0-name\0chameleon-{owner.launch_id}\0".encode("ascii")
                generation = BatchGeneration(_PID + index, _START_TICKS + index, sha256(argv).hexdigest())
                child = _OwnedNativeQemuChild(NativeQemuExit(owner, generation), Mock(pid=generation.pid), _PIDFD + index)
                child.child.wait.return_value = 0
                children[owner] = child
                watcher = Mock()
                watcher.poll.return_value = [(child.pidfd, select.POLLIN)]
                watchers[child.pidfd] = watcher
                events[child.pidfd] = SimpleNamespace(
                    si_pid=generation.pid, si_signo=signal.SIGCHLD, si_code=os.CLD_EXITED, si_status=0,
                )
                intent = self.journal.begin(owner, BatchOperation.START_PAUSED)
                self.journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=NAMESPACE)
                contexts.enter_context(provider.call_args.kwargs["launch"](intent, self.budget))
                guard = replace(
                    _GUARD, pid=generation.pid, start_ticks=generation.start_ticks, boot_id=NAMESPACE.boot_id,
                    process_inode=generation.pid, pidfd_inode=generation.pid,
                )
                self.journal.record_native_guard(intent, identity=guard, argv_sha256=generation.argv_sha256)
                self.journal.acknowledge(intent, generation=generation)
            for owner in owners:
                self.journal.acknowledge(self.journal.begin(
                    owner, BatchOperation.RESUME, native_namespace=self.namespace.identity,
                ))
            self.exit_poll.side_effect = tuple(watchers.values())
            self.exit_waitid.side_effect = lambda _which, fd, _options: events[fd]
            yield managed, tuple(children.values()), watchers, events

    def test_all_running_children_exit_cleanly_through_retained_pidfds(self):
        with self.running_children() as (managed, children, watchers, _):
            self.assertEqual(managed.active_run_id(), RUN)
            expected = tuple(child.identity for child in children)
            self.assertEqual(managed.require_clean_exits(budget=self.budget), expected)
            self.assertEqual(managed.require_clean_exits(budget=self.budget), expected)
            self.assertEqual(self.exit_waitid.call_args_list, [call(os.P_PIDFD, child.pidfd, 0x21000005) for child in children])
            for child in children:
                watchers[child.pidfd].register.assert_called_once_with(child.pidfd, select.POLLIN)
                child.child.wait.assert_called_once()
            self.exit_signal.assert_not_called()
            self.assertTrue(all(state.phase is BatchPhase.RUNNING for state in self.journal.states(RUN)))

    def test_dns_publication_records_enrollment_only_after_rechecking_the_original_scope(self):
        enrollment = "c" * 64
        binding = {"manifest_sha256": "d" * 64, "directory_device": 7, "directory_inode": 11}
        with self.running_children() as (managed, _, _, _):
            exits = managed.require_clean_exits(budget=self.budget)
            for entry in exits:
                self.journal.acknowledge(self.journal.begin(entry.owner, BatchOperation.STOP))
            self.journal.finish(RUN, native_namespace=NAMESPACE)
            self.namespace.recheck.side_effect = HostLinkIdentityError("The namespace changed before publication")
            for publish in (
                managed.record_dns_packet_publication, managed.record_isolation_packet_publication,
                managed.record_udp_batch_packet_publication, managed.record_udp_probe_packet_publication,
            ):
                with self.subTest(kind=publish.__name__), self.assertRaisesRegex(
                    HostLinkIdentityError, "namespace changed before publication",
                ):
                    publish(RUN, exits, enrollment_sha256=enrollment, **binding)
            self.assertIsNone(self.journal.dns_packet_publication(
                RUN, enrollment_sha256=enrollment, native_namespace=self.namespace.identity,
            ))

            self.namespace.recheck.side_effect = None
            managed.record_dns_packet_publication(RUN, exits, enrollment_sha256=enrollment, **binding)
            receipt = self.journal.dns_packet_publication(
                RUN, enrollment_sha256=enrollment, native_namespace=self.namespace.identity,
            )
            self.assertEqual(receipt, DnsPacketPublicationReceipt(**binding, enrollment_verification="exact-enrollment"))
            with self.assertRaisesRegex(RecoveryRequired, "original guest generations or enrollment"):
                self.journal.dns_packet_publication(
                    RUN, enrollment_sha256="e" * 64, native_namespace=self.namespace.identity,
                )

    def test_pending_stop_refuses_before_polling_any_pidfd(self):
        with self.running_children() as (managed, children, _, _):
            self.journal.begin(children[0].identity.owner, BatchOperation.STOP)
            with self.assertRaisesRegex(RecoveryRequired, "no pending mutation"):
                managed.require_clean_exits(budget=self.budget)
            self.exit_poll.assert_not_called()
            self.exit_waitid.assert_not_called()
            self.exit_signal.assert_not_called()

    def test_nonzero_kernel_status_refuses_even_if_popen_would_report_zero(self):
        with self.running_children() as (managed, children, _, events):
            first = children[0]
            events[first.pidfd].si_status = 1
            with self.assertRaisesRegex(RecoveryRequired, "status zero"):
                managed.require_clean_exits(budget=self.budget)
            first.child.wait.assert_not_called()
            self.exit_signal.assert_not_called()

    def test_cancellation_while_waiting_releases_no_proof_or_signal(self):
        with self.running_children() as (managed, children, watchers, _):
            cancelled = Event()

            def poll(milliseconds):
                self.assertLessEqual(milliseconds, 25)
                cancelled.set()
                return []

            watchers[children[0].pidfd].poll.side_effect = poll
            with self.assertRaises(RunCancelled):
                managed.require_clean_exits(budget=replace(self.budget, cancellation=cancelled))
            self.exit_waitid.assert_not_called()
            self.exit_signal.assert_not_called()

    def test_journal_change_during_exit_observation_invalidates_the_proof(self):
        with self.running_children() as (managed, children, _, _):
            first = children[0]

            def wait(*, timeout):
                self.assertGreater(timeout, 0)
                self.journal.begin(first.identity.owner, BatchOperation.STOP)
                return 0

            first.child.wait.side_effect = wait
            with self.assertRaisesRegex(RecoveryRequired, "no pending mutation"):
                managed.require_clean_exits(budget=self.budget)
            self.exit_signal.assert_not_called()

    def make_channels(self):
        self.trace = []
        channels = []
        for label, descriptor in (
            ("ethernet-parent", _ETHERNET_PARENT), ("ethernet-child", _ETHERNET_CHILD),
            ("monitor-parent", _MONITOR_PARENT), ("monitor-child", _MONITOR_CHILD),
        ):
            channel = MagicMock(spec=socket.socket, name=label, family=socket.AF_UNIX)
            channel.fileno.return_value = descriptor

            def closed(channel=channel, label=label):
                self.trace.append(label + "-closed")
                channel.fileno.return_value = -1

            channel.close.side_effect = closed
            channel.__enter__.return_value = channel

            def exit_channel(*_exc, channel=channel):
                if channel.fileno() != -1:
                    channel.close()

            channel.__exit__.side_effect = exit_channel
            channels.append(channel)
        return tuple(channels)

    def script_native_launch(self):
        self.channels = self.make_channels()
        self.broker, self.ethernet_child, self.monitor, self.monitor_child = self.channels
        self.child = Mock(pid=_PID)
        self.child.poll.return_value = None
        self.child.wait.side_effect = self.wait_for_child
        self.check_serial = self.enterContext(patch("chameleon.qemu_native_launcher._check_serial", return_value=LogIdentity(9, 54)))
        self.socketpair = self.enterContext(patch("chameleon.qemu_native_launcher.socket.socketpair",
                                                   side_effect=(self.channels[:2], self.channels[2:])))
        self.spawn = self.enterContext(patch("chameleon.qemu_native_launcher.spawn_guarded_qemu", side_effect=self.spawn_child))
        self.enterContext(patch("chameleon.qemu_native_launcher._open_directory", return_value=_PROCESS_DIR))
        self.guard = QemuGuardIdentity(
            pid=_PID, boot_id=NAMESPACE.boot_id, start_ticks=_START_TICKS,
            process_device=22, process_inode=77, pid_namespace_device=4, pid_namespace_inode=0xEFFFFFFC,
            time_namespace_device=4, time_namespace_inode=606, proc_mount_device=22, proc_mount_inode=1,
            pidfd_device=28, pidfd_inode=2**32 + 911,
        )
        real_fstat = os.fstat

        def fstat(descriptor):
            if descriptor == _PROCESS_DIR:
                return SimpleNamespace(st_dev=self.guard.process_device, st_ino=self.guard.process_inode)
            if descriptor == _PROC_ROOT:
                return SimpleNamespace(st_dev=self.guard.proc_mount_device, st_ino=self.guard.proc_mount_inode)
            return real_fstat(descriptor)

        self.enterContext(patch("chameleon.qemu_native_launcher.os.fstat", side_effect=fstat))
        self.read_guard = self.enterContext(patch("chameleon.qemu_native_launcher.read_qemu_guard_identity", return_value=self.guard))
        self.enterContext(patch.object(os, "O_CLOEXEC", getattr(os, "O_CLOEXEC", 0o2000000), create=True))
        self.pipe2 = self.enterContext(patch("chameleon.qemu_native_launcher.os.pipe2", return_value=(_GATE_READER, _GATE_WRITER), create=True))
        self.pidfd_open = self.enterContext(patch("chameleon.qemu_native_launcher.os.pidfd_open", side_effect=self.open_owned_pidfd, create=True))
        for flag, value in (("P_PIDFD", 3), ("WEXITED", 4), ("WNOHANG", 1), ("WNOWAIT", 0x01000000)):
            self.enterContext(patch.object(os, flag, value, create=True))
        self.waitid = self.enterContext(patch.object(os, "waitid", side_effect=self.prove_waitable_guard, create=True))
        self.inheritable = self.enterContext(patch("chameleon.qemu_native_launcher.os.get_inheritable", side_effect=self.inheritable_fd))
        self.close_fd = self.enterContext(patch("chameleon.qemu_native_launcher.os.close", side_effect=self.close_descriptor))
        self.release = self.enterContext(patch("chameleon.qemu_native_launcher.os.write", side_effect=self.release_guard))
        self.raw_pid_kill = self.enterContext(patch("chameleon.qemu_native_launcher.os.kill"))
        self.enterContext(patch.object(signal, "SIGKILL", getattr(signal, "SIGKILL", 9), create=True))
        self.signal_pidfd = self.enterContext(patch("chameleon.qemu_native_launcher.signal.pidfd_send_signal", create=True))
        self.await_child = self.enterContext(patch("chameleon.qemu_native_launcher._await_confined_qemu", side_effect=self.observe_child))

    def spawn_child(self, *_args, claim_dispatch, **_kwargs):
        if hasattr(self, "owner"):
            self.assertIsNone(self.journal.native_guard_dispatch(self.owner))
        claim_dispatch()
        if hasattr(self, "owner"):
            marker = self.journal.native_guard_dispatch(self.owner)
            self.assertIsNotNone(marker)
            self.assertIsNone(marker.identity)
        self.trace.append("spawn")
        for endpoint in self.channels:
            endpoint.close.assert_not_called()
        return self.child

    def open_owned_pidfd(self, _pid, _flags):
        self.trace.append("pidfd-open")
        return _PIDFD

    def prove_waitable_guard(self, which, descriptor, options):
        self.trace.append("waitid")
        self.assertEqual((which, descriptor, options), (os.P_PIDFD, _PIDFD, 0x21000005))
        self.assertIn("pidfd-open", self.trace)

    def inheritable_fd(self, descriptor):
        if descriptor == _PIDFD:
            self.trace.append("pidfd-checked")
        return False

    def close_descriptor(self, descriptor):
        self.trace.append(f"close-fd-{descriptor}")

    def release_guard(self, descriptor, value):
        self.trace.append("release")
        self.assertIn("pidfd-open", self.trace)
        self.assertIn("waitid", self.trace)
        self.assertIn("pidfd-checked", self.trace)
        self.assertIn(f"close-fd-{_GATE_READER}", self.trace)
        self.assertNotIn(f"close-fd-{_GATE_WRITER}", self.trace)
        self.assertEqual((descriptor, value), (_GATE_WRITER, b"\x01"))
        self.read_guard.assert_called_once_with(_PID, _PIDFD, self.budget)
        journal = QemuBatchJournal(self.journal_path, deployment_sha256=DEPLOYMENT,
                                   members=self.journal.members, existing_only=True)
        receipt = journal.native_guard_dispatch(self.owner)
        argv, = self.spawn.call_args.args
        self.assertEqual(receipt.identity, self.guard)
        self.assertEqual(receipt.argv_sha256, sha256("\0".join((*argv, "")).encode("ascii")).hexdigest())
        return 1

    def wait_for_child(self, *, timeout):
        self.trace.append("wait")
        return -9

    def observe_child(self, child, pidfd, process, expected_argv, executable, policy, namespace, budget):
        self.trace.append("observe")
        self.assertEqual((child, pidfd, process, executable, policy, namespace, budget),
                         (self.child, _PIDFD, _PROCESS_DIR, self.executable.facts, self.policy, self.namespace, self.budget))
        self.ethernet_child.close.assert_called_once_with()
        self.monitor_child.close.assert_called_once_with()
        self.release.assert_called_once_with(_GATE_WRITER, b"\x01")
        self.close_fd.assert_any_call(_GATE_WRITER)
        self.broker.close.assert_not_called()
        self.monitor.close.assert_not_called()
        argv, = self.spawn.call_args.args
        self.expected_argv = b"\0".join(word.encode("ascii") for word in argv) + b"\0"
        self.assertEqual(expected_argv, self.expected_argv)
        return BatchGeneration(_PID, _START_TICKS, sha256(expected_argv).hexdigest())

    def start_intent(self, *, native_guard_required=True):
        owners = self.journal.reserve(RUN, NAMESPACE.boot_id, native_guard_required=native_guard_required,
                                      native_namespace=NAMESPACE if native_guard_required else None)
        role = self.guests[0].port.attachment.machine_id
        self.owner = next(item for item in owners if item.member.machine_id == role)
        intent = self.journal.begin(self.owner, BatchOperation.START_PAUSED)
        if not native_guard_required:
            self.journal.claim_start_dispatch(intent)
        return intent

    def open_guest(self, *, native_guard_required=True):
        intent = self.start_intent(native_guard_required=native_guard_required)
        return _open_direct_qemu_guest(intent, journal=self.journal, guest=self.guests[0], policy=self.policy, namespace=self.namespace,
                                       serial_fd=_SERIAL_FD, budget=self.budget, executable=self.executable, boot=self.boots[0],
                                       firmware=self.firmware)

    def assert_child_reaped_through_owned_pidfd(self):
        self.pidfd_open.assert_called_once_with(_PID, 0)
        self.assertEqual(self.signal_pidfd.call_count, 1)
        self.assertEqual(self.signal_pidfd.call_args.args[:2], (_PIDFD, signal.SIGKILL))
        self.child.wait.assert_called_once()
        self.assertGreater(self.child.wait.call_args.kwargs["timeout"], 0)
        self.close_fd.assert_any_call(_PIDFD)
        self.raw_pid_kill.assert_not_called()
        self.child.kill.assert_not_called()
        self.child.terminate.assert_not_called()
        self.child.send_signal.assert_not_called()

    def test_only_enrolled_descriptors_survive_spawn_and_owned_child_retires(self):
        self.script_native_launch()
        with self.open_guest() as guest:
            self.assertEqual(self.trace[0], "spawn")
            for event in ("ethernet-child-closed", "monitor-child-closed", "release", f"close-fd-{_GATE_WRITER}"):
                self.assertLess(self.trace.index(event), self.trace.index("observe"))
            self.assertIs(guest.started.candidate.broker, self.broker)
            self.assertIs(guest.monitor, self.monitor)
            self.assertEqual(guest.started.generation, BatchGeneration(_PID, _START_TICKS, sha256(self.expected_argv).hexdigest()))
            self.assertEqual((guest.started.candidate.profile.expected_backend_fd, guest.started.candidate.profile.expected_monitor_fd),
                             (_ETHERNET_CHILD, _MONITOR_CHILD))
            self.assertEqual(guest.started.candidate.enrollment.port, self.guests[0].port)
            self.signal_pidfd.assert_not_called()
        argv, = self.spawn.call_args.args
        self.assertEqual(argv[1:4], ("-S", "-nodefaults", "-no-user-config"))
        self.assertEqual((argv[argv.index("-kernel") + 1], argv[argv.index("-initrd") + 1]),
                         (f"/proc/self/fd/{_KERNEL_FD}", f"/proc/self/fd/{_INITRD_FD}"))
        self.assertEqual(argv[argv.index("-L") + 1], self.firmware.directory)
        self.spawn.assert_called_once_with(argv, executable_fd=_EXECUTABLE_FD,
                                          inherited=(_KERNEL_FD, _INITRD_FD, _SERIAL_FD, _ETHERNET_CHILD, _MONITOR_CHILD),
                                          release_fd=_GATE_READER, firmware_fd=_FIRMWARE_FD,
                                          serial_limit_bytes=self.policy.serial_limit_bytes, source_uid=UID, budget=self.budget,
                                          claim_dispatch=ANY, executable_path=self.policy.executable_path)
        self.assertEqual(self.firmware.recheck.call_count, 3)
        self.pipe2.assert_called_once_with(os.O_CLOEXEC)
        self.assertEqual(self.socketpair.call_args_list, [call(socket.AF_UNIX, socket.SOCK_STREAM)] * 2)
        self.assert_child_reaped_through_owned_pidfd()
        self.broker.close.assert_called_once_with()
        self.monitor.close.assert_called_once_with()

    def test_guard_rejects_an_executable_opened_for_another_path_before_dispatch(self):
        self.script_native_launch()
        self.policy = replace(self.policy, executable_path="/opt/reviewed-qemu/bin/qemu-system-x86_64")
        with self.assertRaisesRegex(ContainmentRejected, "differs from the enrolled path"), self.open_guest():
            self.fail("An executable pinned to a different path reached launch")
        self.socketpair.assert_not_called()
        self.spawn.assert_not_called()
        self.assertIsNone(self.journal.native_guard_dispatch(self.owner))

    def test_launch_fault_after_spawn_reaps_the_exact_child_and_closes_both_pairs(self):
        self.script_native_launch()
        fault = ContainmentRejected("scripted paused runtime did not match its launch")
        self.await_child.side_effect = fault
        with self.assertRaises(ContainmentRejected) as caught, self.open_guest():
            self.fail("Unverified process was handed to batch control")
        self.assertIs(caught.exception, fault)
        self.release.assert_called_once_with(_GATE_WRITER, b"\x01")
        for event in ("ethernet-child-closed", "monitor-child-closed", f"close-fd-{_GATE_WRITER}"):
            self.assertLess(self.trace.index(event), self.trace.index("wait"))
        self.assert_child_reaped_through_owned_pidfd()
        for endpoint in self.channels:
            endpoint.close.assert_called_once_with()

    def test_changed_serial_inode_refuses_before_spawn_and_releases_both_pairs(self):
        self.script_native_launch()
        self.check_serial.side_effect = (LogIdentity(9, 54), LogIdentity(9, 55))
        with self.assertRaisesRegex(ContainmentRejected, "serial inode changed"), self.open_guest():
            self.fail("Changed console inode was used for launch")
        self.assertEqual(self.check_serial.call_args_list, [call(_SERIAL_FD, UID)] * 2)
        self.spawn.assert_not_called()
        self.pidfd_open.assert_not_called()
        for endpoint in self.channels:
            endpoint.close.assert_called_once_with()

    def test_preparation_failure_settles_on_fresh_native_recovery_without_process_probe(self):
        self.script_native_launch()
        failure = QemuNativeFirmwareError("scripted launch firmware drift")

        def open_console_after_reservation(*_args):
            self.firmware.recheck.side_effect = failure
            return nullcontext(_SERIAL_FD)

        self.open_console.side_effect = open_console_after_reservation
        with self.open_batch() as managed, self.assertRaises(QemuPausedStartFailure) as caught:
            managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
        self.assertIs(caught.exception.stage, QemuPausedStartStage.LAUNCH_PREPARATION)
        self.assertIs(caught.exception.__cause__, failure)
        self.spawn.assert_not_called()
        self._recover_after_unfinished_start(claimed=False)

    def test_spawn_failure_after_claim_stays_pending_on_fresh_native_recovery(self):
        self.script_native_launch()
        self.open_console.side_effect = None
        self.open_console.return_value = nullcontext(_SERIAL_FD)
        failure = OSError("scripted lost spawn result")

        def lost_spawn_result(*_args, claim_dispatch, **_kwargs):
            claim_dispatch()
            raise failure

        self.spawn.side_effect = lost_spawn_result
        with self.open_batch() as managed, self.assertRaises(QemuPausedStartFailure) as caught:
            managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
        self.assertIs(caught.exception.stage, QemuPausedStartStage.GUARD_STARTUP)
        self.assertIs(caught.exception.__cause__, failure)
        self.spawn.assert_called_once()
        self._recover_after_unfinished_start(claimed=True)

    def test_early_process_exit_after_guard_release_reports_qemu_startup(self):
        self.script_native_launch()
        self.open_console.side_effect = None
        self.open_console.return_value = nullcontext(_SERIAL_FD)
        self.await_child.side_effect = _await_confined_qemu
        self.child.poll.return_value = 1

        def spawn_for_owner(*args, **kwargs):
            self.owner, = (state.owner for state in self.journal.states(RUN) if state.pending is not None)
            return self.spawn_child(*args, **kwargs)

        self.spawn.side_effect = spawn_for_owner
        with (
            patch.object(select, "POLLIN", 1, create=True),
            patch.object(select, "poll", create=True) as select_poll,
            patch("chameleon.qemu_qmp_provider.open_journaled_qemu_control") as monitor,
            self.open_batch() as managed,
        ):
            select_poll.return_value.poll.return_value = [(_PIDFD, select.POLLIN)]
            with self.assertRaises(QemuPausedStartFailure) as caught:
                managed.serve(self.namespace, budget=self.budget, max_ports=2, max_frames_per_port=1, operator_authorized=True)
        self.assertIs(caught.exception.stage, QemuPausedStartStage.QEMU_STARTUP)
        self.assertIn("exited during paused startup", str(caught.exception.__cause__))
        self.assertEqual(self.journal.native_guard_dispatch(self.owner).identity, self.guard)
        self.assertEqual(self.journal.active_run_id(), RUN)
        self.release.assert_called_once_with(_GATE_WRITER, b"\x01")
        self.signal_pidfd.assert_not_called()
        monitor.assert_not_called()

    def _recover_after_unfinished_start(self, *, claimed):
        reopened = QemuBatchJournal(self.journal_path, deployment_sha256=DEPLOYMENT,
                                    members=self.enrollment.members, existing_only=True)
        self.assertEqual(reopened.active_run_id(), RUN)
        self.assertEqual(reopened.native_namespace(RUN), NAMESPACE)
        pending, = (state for state in reopened.states(RUN) if state.pending is not None)
        self.assertEqual((pending.phase, pending.pending.operation, pending.generation),
                         (BatchPhase.RESERVED, BatchOperation.START_PAUSED, None))
        marker = reopened.native_guard_dispatch(pending.owner)
        self.assertEqual(marker is not None, claimed)
        if claimed:
            self.assertIsNone(marker.identity)
        self.open_state.return_value = nullcontext(SimpleNamespace(journal=reopened, recheck=Mock()))
        self.open_console.reset_mock()
        with (
            patch("chameleon.qemu_qmp_provider.prove_qemu_guard_absent") as probe,
            patch("chameleon.qemu_qmp_provider.open_journaled_qemu_control") as monitor,
            self.open_batch(recover=True) as recovery,
        ):
            if claimed:
                with self.assertRaisesRegex(RecoveryRequired, "cleanup remains unresolved"):
                    recovery.stop(budget=self.budget)
                self.assertIn(pending, reopened.states(RUN))
                self.assertEqual(reopened.active_run_id(), RUN)
            else:
                recovery.stop(budget=self.budget)
                self.assertIsNone(reopened.active_run_id())
                self.assertTrue(all(state.phase is BatchPhase.RETIRED for state in reopened.states(RUN)))
            probe.assert_not_called()
            monitor.assert_not_called()
        self.open_console.assert_not_called()
        self.pidfd_open.assert_not_called()
        self.release.assert_not_called()

    def assert_unreleased_guard_reaped(self):
        self.release.assert_not_called()
        self.await_child.assert_not_called()
        self.assertEqual(self.close_fd.call_args_list.count(call(_GATE_READER)), 1)
        self.assertEqual(self.close_fd.call_args_list.count(call(_GATE_WRITER)), 1)
        self.assertLess(self.trace.index(f"close-fd-{_GATE_WRITER}"), self.trace.index("wait"))
        self.child.wait.assert_called_once_with(timeout=5)
        self.raw_pid_kill.assert_not_called()
        self.child.kill.assert_not_called()
        self.child.terminate.assert_not_called()
        self.child.send_signal.assert_not_called()
        for endpoint in self.channels:
            endpoint.close.assert_called_once_with()

    def test_lost_pidfd_authority_closes_release_gate_and_reaps_without_raw_signalling(self):
        self.script_native_launch()
        self.pidfd_open.side_effect = OSError("scripted process pin unavailable")
        with self.assertRaises(RecoveryRequired), self.open_guest():
            self.fail("A process without a pidfd reached batch control")
        self.pidfd_open.assert_called_once_with(_PID, 0)
        self.signal_pidfd.assert_not_called()
        self.assert_unreleased_guard_reaped()

    def test_non_waitable_pidfd_allows_neither_signaling_nor_guard_release(self):
        self.script_native_launch()
        self.waitid.side_effect = ChildProcessError("another thread's child")
        with self.assertRaisesRegex(RecoveryRequired, "not proved waitable"), self.open_guest():
            self.fail("A pidfd without creating-thread ownership authorized QEMU execution")
        self.assertIsNone(self.journal.native_guard_dispatch(self.owner).identity)
        self.signal_pidfd.assert_not_called()
        self.raw_pid_kill.assert_not_called()
        self.release.assert_not_called()
        self.read_guard.assert_not_called()
        self.child.wait.assert_not_called()
        self.close_fd.assert_any_call(_GATE_WRITER)
        self.close_fd.assert_any_call(_PIDFD)

    def test_observed_guard_exit_is_reaped_without_signaling_or_recording(self):
        self.script_native_launch()
        self.waitid.side_effect = None
        self.waitid.return_value = object()
        with self.assertRaisesRegex(ContainmentRejected, "exited before authorization"), self.open_guest():
            self.fail("An exited guard authorized QEMU execution")
        self.assertIsNone(self.journal.native_guard_dispatch(self.owner).identity)
        self.signal_pidfd.assert_not_called()
        self.read_guard.assert_not_called()
        self.assert_unreleased_guard_reaped()

    def test_inheritable_pidfd_is_not_sufficient_to_release_the_guard(self):
        self.script_native_launch()
        self.inheritable.side_effect = lambda descriptor: descriptor == _PIDFD
        with self.assertRaisesRegex(RecoveryRequired, "pidfd is inheritable"), self.open_guest():
            self.fail("An inheritable pidfd authorized QEMU execution")
        self.inheritable.assert_any_call(_PIDFD)
        self.assert_unreleased_guard_reaped()

    def test_cancellation_during_spawn_closes_release_gate_and_reaps_owned_guard(self):
        self.script_native_launch()
        cancelled = Event()
        self.budget = replace(self.budget, cancellation=cancelled)

        def spawn_then_cancel(*args, **kwargs):
            child = self.spawn_child(*args, **kwargs)
            cancelled.set()
            return child

        self.spawn.side_effect = spawn_then_cancel
        with self.assertRaises(RunCancelled), self.open_guest():
            self.fail("Cancelled launch reached batch control")
        self.spawn.assert_called_once()
        self.assert_unreleased_guard_reaped()

    def test_lost_namespace_reservation_refuses_dispatch_before_spawning_the_guard(self):
        self.script_native_launch()
        guest = self.open_guest()
        with closing(sqlite3.connect(self.journal_path)) as db, db:
            db.execute("DELETE FROM batch_native_network_namespaces WHERE run_id = ?", (RUN,))
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"), guest:
            self.fail("A missing network reservation authorized a guest start")
        self.spawn.assert_called_once()
        self.assertNotIn("spawn", self.trace)
        self.pidfd_open.assert_not_called()
        self.assertIsNone(self.journal.native_guard_dispatch(self.owner))

    def test_generic_claim_cannot_start_a_native_guard(self):
        self.script_native_launch()
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"), self.open_guest(native_guard_required=False):
            self.fail("An unguarded dispatch claim launched the native shim")
        self.assertNotIn("spawn", self.trace)
        self.pidfd_open.assert_not_called()

    def test_failure_to_record_guard_closes_gate_without_releasing_guest(self):
        self.script_native_launch()
        failure = RecoveryRequired("scripted durable guard commit failure")
        with patch.object(self.journal, "record_native_guard", side_effect=failure):
            with self.assertRaises(RecoveryRequired) as caught, self.open_guest():
                self.fail("The guard crossed a failed journal commit")
        self.assertIs(caught.exception, failure)
        self.assertIsNone(self.journal.native_guard_dispatch(self.owner).identity)
        self.assert_unreleased_guard_reaped()

    def test_cancellation_after_guard_commit_preserves_receipt_without_release(self):
        self.script_native_launch()
        cancelled = Event()
        self.budget = replace(self.budget, cancellation=cancelled)
        record = self.journal.record_native_guard

        def record_then_cancel(*args, **kwargs):
            record(*args, **kwargs)
            cancelled.set()

        with patch.object(self.journal, "record_native_guard", side_effect=record_then_cancel):
            with self.assertRaises(RunCancelled), self.open_guest():
                self.fail("A cancelled guard crossed the release gate")
        self.assertEqual(self.journal.native_guard_dispatch(self.owner).identity, self.guard)
        self.assert_unreleased_guard_reaped()

    def test_boot_drift_after_guard_commit_preserves_receipt_without_release(self):
        self.script_native_launch()
        self.boots[0].recheck.side_effect = (None, BootArtifactError("scripted metadata drift"))
        with self.assertRaisesRegex(BootArtifactError, "metadata drift"), self.open_guest():
            self.fail("The guard received authorization for changed boot bytes")
        self.assertEqual(self.journal.native_guard_dispatch(self.owner).identity, self.guard)
        self.assert_unreleased_guard_reaped()

    def test_mismatched_proc_root_refuses_receipt_and_release(self):
        self.script_native_launch()
        self.read_guard.return_value = replace(self.guard, proc_mount_inode=self.guard.proc_mount_inode + 1)
        with self.assertRaisesRegex(RecoveryRequired, "identity differs"), self.open_guest():
            self.fail("A receipt used a different proc mount than the launcher")
        self.assertIsNone(self.journal.native_guard_dispatch(self.owner).identity)
        self.assert_unreleased_guard_reaped()

    def test_guard_in_nested_pid_scope_cannot_record_or_authorize_exec(self):
        self.script_native_launch()
        self.read_guard.return_value = replace(self.guard, pid_namespace_inode=0xF0000000)
        with self.assertRaisesRegex(QemuGuardIdentityError, "initial Linux PID namespace"), self.open_guest():
            self.fail("An unrecoverable guard scope authorized QEMU")
        self.assertIsNone(self.journal.native_guard_dispatch(self.owner).identity)
        self.assert_unreleased_guard_reaped()

    def test_lost_storage_pin_after_guard_commit_keeps_launch_pipe_closed(self):
        self.script_native_launch()
        failure = RecoveryRequired("scripted state directory moved after guard commit")
        record = self.journal.record_native_guard

        with patch.object(self.journal, "recheck_storage") as recheck:
            def record_then_invalidate(*args, **kwargs):
                record(*args, **kwargs)
                recheck.side_effect = failure

            with patch.object(self.journal, "record_native_guard", side_effect=record_then_invalidate):
                with self.assertRaises(RecoveryRequired) as caught, self.open_guest():
                    self.fail("A lost deployment storage pin authorized QEMU execution")
        self.assertIs(caught.exception, failure)
        self.assertEqual(self.journal.native_guard_dispatch(self.owner).identity, self.guard)
        self.assert_unreleased_guard_reaped()


if __name__ == "__main__":
    unittest.main()
