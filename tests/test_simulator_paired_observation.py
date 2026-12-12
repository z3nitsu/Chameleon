# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

from chameleon import simulator_paired_observation as observation
from chameleon.connected_qemu_runtime import ConnectedQemuRuntimeFacts, ConnectedQemuTapFacts, ConnectedQemuThreadFacts
from chameleon.console_capture import ActiveConsolePrefix, ConsoleCaptureError, LogIdentity
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.link_runtime import LinkRuntimeArguments, LinkRuntimeFacts
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.qemu_runtime import QemuProcessPolicy
from chameleon.route_netlink import LinkIdentity
from chameleon.simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from chameleon.simulator_paired_console import SimulatorPairedConsoleError
from chameleon.simulator_paired_definition import build_paired_simulator_definition
from chameleon.simulator_link import LinkRole
from chameleon.tap_descriptor import TapDescriptorFacts
from chameleon.virtlogd import VirtlogdPolicy
from chameleon.virtualization import PreflightError
from test_simulator_paired_console import BASELINE as BASELINE_QDISC, link_frame, ready_frame
from test_simulator_paired_definition import (
    BASELINE, BOOT, BOOT_POLICY, CONSOLE, IMAGE, PEER, POLICY, RUN_ID, SNAPSHOT, active_view, bind, enrollment,
    inspected_boot,
)
from test_smoke_admission import LOGGER
from test_virtualization import DOMAIN_UUID, PAUSED_INFO


BINDING = bind()
INACTIVE = build_paired_simulator_definition(BINDING, **enrollment())
ACTIVE = active_view(INACTIVE)
ACTIVE_SHA256 = sha256(ACTIVE).hexdigest()
NAME = "chameleon-simulator"
HOST_BOOT = "11111111-1111-4111-8111-111111111111"
OTHER_BOOT = "22222222-2222-4222-8222-222222222222"
BOOT_FILES = inspected_boot()
DIRECTORY = LogIdentity(BOOT_FILES.directory_filesystem_device, BOOT_FILES.directory_inode)
CONSOLE_IDENTITY = LogIdentity(DIRECTORY.device, 34)
QEMU_UID = 102
LABEL = f"libvirt-{BINDING.domain_uuid} (enforce)"
LEADER = ConnectedQemuThreadFacts(501, 4321, QEMU_UID, LABEL)
WORKER = ConnectedQemuThreadFacts(502, 4322, QEMU_UID, LABEL)
LINK = LinkRuntimeFacts(
    LinkRuntimeArguments(BINDING.domain_uuid, 8, ACTIVE_SHA256, "c" * 64, POLICY.simulator.tap_name, 31,
                         "net0", "hostnet0", POLICY.simulator.mac_address, (0, 2, 0, 0)),
    "d" * 64,
)
PAUSED_QEMU = ConnectedQemuRuntimeFacts(NAME, LEADER.tid, LEADER.start_ticks, QEMU_UID, LABEL, LINK, (LEADER,))
RUNNING_QEMU = replace(PAUSED_QEMU, threads=(LEADER, WORKER))
LATER_QEMU = replace(PAUSED_QEMU, threads=(LEADER, replace(WORKER, tid=503, start_ticks=4323)))
PAUSE_INFO = (PAUSED_INFO.replace(b"Id:             7", b"Id:             8")
              .replace(b"chameleon-analysis", NAME.encode()).replace(DOMAIN_UUID.encode(), BINDING.domain_uuid.encode()))


def provider_sample(*, running=False, inactive=INACTIVE, active=ACTIVE, snapshot=SNAPSHOT, current=None):
    info = PAUSE_INFO.replace(b"paused", b"running") if running else PAUSE_INFO
    reason = b"running (unpaused)\n" if running else b"paused (user)\n"
    name = BINDING.snapshot_name.encode() + b"\n" if current is None else current
    return info, reason, name, inactive, snapshot, active


def read_only_queries(budget):
    prefix = ("/usr/bin/virsh", "--connect", "qemu:///system", "--readonly", "--no-pkttyagent", "--quiet")
    query = (
        ("dominfo", (), 8192), ("domstate", ("--reason",), 8192), ("snapshot-current", ("--name",), 8192),
        ("dumpxml", ("--inactive",), 256 * 1024),
        ("snapshot-dumpxml", ("--snapshotname", BINDING.snapshot_name), 256 * 1024),
        ("dumpxml", (), 256 * 1024),
    )
    return [
        call((*prefix, command, "--domain", BINDING.domain_uuid, *options), bound, budget=budget)
        for command, options, bound in query
    ]


class PairedSimulatorObservationTests(unittest.TestCase):
    def setUp(self):
        topology = LinkTopologyPolicy(
            link=POLICY, namespace=NetworkNamespaceIdentity(boot_id=HOST_BOOT, device=4, inode=4026531840),
            analysis_ifindex=13, simulator_ifindex=14,
        )
        self.enrolled = observation.PairedSimulatorEnrollment(
            run_id=RUN_ID, binding=BINDING, baseline_xml=BASELINE, inactive_sha256=sha256(INACTIVE).hexdigest(),
            boot_policy=BOOT_POLICY, boot=BOOT_FILES, qemu_policy=QemuProcessPolicy(QEMU_UID),
            log_policy=VirtlogdPolicy(LOGGER.binary_sha256), log=LOGGER, output_path=CONSOLE,
            output_identity=CONSOLE_IDENTITY, topology=topology, simulator_boot=BOOT, peer_enrollment=PEER, image=IMAGE,
        )
        self.budget = Budget(RUN_ID, monotonic() + 5)
        self.effects = Mock()
        self.runner = Mock()
        self.effects.attach_mock(self.runner, "provider")
        self.observer = observation.PairedSimulatorObserver(self.runner)
        for name, boundary in (
            ("host", "read_host_boot_id"), ("runtime", "inspect_paired_simulator_qemu_runtime"),
            ("logger", "inspect_virtlogd"), ("boot", "inspect_paused_boot_artifacts"),
            ("empty", "verify_empty_console"), ("console", "read_active_console_prefix"),
        ):
            patcher = patch.object(observation, boundary)
            mocked = patcher.start()
            self.addCleanup(patcher.stop)
            setattr(self, name, mocked)
            self.effects.attach_mock(mocked, name)
        self.paused_boot = replace(BOOT_FILES, initrd=replace(BOOT_FILES.initrd, owner_uid=QEMU_UID))
        self.boot.return_value = self.paused_boot

    def arrange(self, *, running=False, samples=None, qemu=None, loggers=(LOGGER, LOGGER), host=(HOST_BOOT,) * 4):
        self.effects.reset_mock()
        default = provider_sample(running=running)
        before, after = (default, default) if samples is None else samples
        observed_qemu = (RUNNING_QEMU, LATER_QEMU) if running else (PAUSED_QEMU, PAUSED_QEMU)
        self.runner.side_effect = before + after
        self.runtime.side_effect = observed_qemu if qemu is None else qemu
        self.logger.side_effect = loggers
        self.host.side_effect = host
        self.console.side_effect = None

    def admitted(self):
        self.arrange()
        return self.observer.check_paused(self.enrolled, self.budget)

    def stage_prefix(self, raw):
        self.console.return_value = ActiveConsolePrefix(CONSOLE_IDENTITY, len(raw), raw)

    def read_startup(self, paused, *, previous=None, budget=None):
        return self.observer.poll_startup(self.enrolled, paused, self.budget if budget is None else budget, previous=previous)

    def test_complete_append_binds_both_frames_to_the_paused_provider_and_raw_offsets(self):
        paused = self.admitted()
        self.assertIs(paused.enrollment, self.enrolled)
        self.assertEqual(paused.qemu, PAUSED_QEMU)
        self.assertEqual(paused.active.domain_xml_sha256, ACTIVE_SHA256)
        self.assertEqual(paused.active.tap_name, POLICY.simulator.tap_name)
        self.assertEqual(paused.boot, self.paused_boot)
        self.boot.assert_called_once_with(BOOT_POLICY, BOOT_FILES, qemu_uid=QEMU_UID)
        self.empty.assert_called_once_with(
            Path(CONSOLE), expected_identity=CONSOLE_IDENTITY, directory_identity=DIRECTORY,
            owner_uid=BOOT_POLICY.directory_owner_uid, qemu_uid=None,
        )
        self.assertEqual(self.runner.call_args_list, read_only_queries(self.budget) * 2)
        self.assert_between_samples("boot", "empty")

        chatter = b"\xff kernel boot\r\n"
        link = link_frame(boot=BOOT, peer=PEER)
        service = ready_frame(BOOT)
        self.arrange(running=True)
        self.stage_prefix(chatter + link + service[:-1])
        first = self.read_startup(paused)
        self.assertIsNone(first.ready)
        self.assertIsNone(self.console.call_args.kwargs["previous"])
        self.assert_between_samples("console")

        raw = chatter + link + service + b"post-readiness detail\n"
        self.arrange(running=True)
        self.stage_prefix(raw)
        completed = self.read_startup(paused, previous=first)
        self.assertIs(completed.paused, paused)
        self.assertIs(self.console.call_args.kwargs["previous"], first.prefix)
        self.console.assert_called_once_with(
            Path(CONSOLE), expected_identity=CONSOLE_IDENTITY, directory_identity=DIRECTORY,
            owner_uid=BOOT_POLICY.directory_owner_uid, max_bytes=MAX_SIMULATOR_STARTUP_BYTES, previous=first.prefix,
            qemu_uid=None,
        )
        self.assertEqual(completed.prefix.data, raw)
        self.assertEqual(completed.ready.prefix_sha256, sha256(raw).hexdigest())
        self.assertEqual(completed.ready.link.raw_qdisc, BASELINE_QDISC)
        self.assertEqual(completed.ready.link.peer_enrollment_sha256, PEER.sha256)
        self.assertEqual(completed.ready.service.readiness.world_sha256, BOOT.world.sha256)
        for record, offset, line in ((completed.ready.link, len(chatter), link),
                                     (completed.ready.service, len(chatter + link), service)):
            self.assertEqual((record.offset, record.length), (offset, len(line)))
            self.assertEqual(raw[record.offset:record.offset + record.length], line)
        self.assertEqual(self.runtime.call_args_list, [call(
            paused.active, BINDING, domain_name=NAME, kernel_path=BOOT_POLICY.kernel.path,
            initrd_path=BOOT_POLICY.initrd.path, policy=self.enrolled.qemu_policy, after_resume=True,
        )] * 2)
        self.assertEqual(self.runner.call_args_list, read_only_queries(self.budget) * 2)
        self.assert_between_samples("console")

    def assert_between_samples(self, *boundaries):
        sample = ["host", *(["provider"] * 6), "runtime", "logger", "host"]
        self.assertEqual([entry[0] for entry in self.effects.mock_calls], sample + list(boundaries) + sample)

    def test_paused_sample_diagnostics_distinguish_thread_only_changes(self):
        # The controller journals the exception class name for each refusal.
        for case, first, last, diagnostic in (
            ("added", PAUSED_QEMU, RUNNING_QEMU, "PausedSimulatorSampleThreadsChanged"),
            ("removed", RUNNING_QEMU, PAUSED_QEMU, "PausedSimulatorSampleThreadsChanged"),
            ("replaced", RUNNING_QEMU, LATER_QEMU, "PausedSimulatorSampleThreadsChanged"),
            ("leader", PAUSED_QEMU, replace(PAUSED_QEMU, pid=801), "PausedSimulatorSampleChanged"),
            ("mixed", PAUSED_QEMU, replace(RUNNING_QEMU, pid=801), "PausedSimulatorSampleChanged"),
        ):
            with self.subTest(case=case):
                self.arrange(qemu=(first, last))
                with self.assertRaisesRegex(PreflightError, "changed during the paused observation") as caught:
                    self.observer.check_paused(self.enrolled, self.budget)
                self.assertEqual(type(caught.exception).__name__, diagnostic)
                self.assert_between_samples("boot", "empty")

    def test_paused_requires_verified_empty_console(self):
        self.arrange()
        self.empty.side_effect = ConsoleCaptureError("occupied console")
        with self.assertRaisesRegex(PreflightError, "verified empty") as caught:
            self.observer.check_paused(self.enrolled, self.budget)
        self.assertEqual(type(caught.exception).__name__, "PausedSimulatorConsoleRejected")
        self.assertIs(caught.exception.__cause__, self.empty.side_effect)
        self.assertEqual(self.runtime.call_count, 1)

    def test_refuses_current_snapshot_or_exact_xml_drift_before_or_after_console(self):
        paused = self.admitted()
        normal = provider_sample(running=True)
        changes = (
            {"current": b"foreign-snapshot\n"}, {"snapshot": SNAPSHOT + b"\n"},
            {"inactive": INACTIVE + b"\n"}, {"active": ACTIVE + b"\n"},
        )
        changed_link = replace(LINK, arguments=replace(LINK.arguments, domain_xml_sha256=sha256(ACTIVE + b"\n").hexdigest()))
        for side in (0, 1):
            for drift in changes:
                samples = [normal, normal]
                samples[side] = provider_sample(running=True, **drift)
                runtime = [RUNNING_QEMU, LATER_QEMU]
                if "active" in drift:
                    runtime[side] = replace(runtime[side], link=changed_link)
                self.arrange(running=True, samples=samples, qemu=runtime)
                self.stage_prefix(link_frame() + ready_frame())
                with self.subTest(side=side, drift=tuple(drift)), self.assertRaises(PreflightError):
                    self.read_startup(paused)
                self.assertEqual(self.console.call_count, side)

    def test_refuses_changed_generation_or_logger_on_either_side_of_console(self):
        paused = self.admitted()
        new_leader = replace(LEADER, start_ticks=LEADER.start_ticks + 1)
        next_qemu = replace(RUNNING_QEMU, start_ticks=new_leader.start_ticks, threads=(new_leader, WORKER))
        cases = (
            (0, {"qemu": (next_qemu, LATER_QEMU)}), (1, {"qemu": (RUNNING_QEMU, next_qemu)}),
            (0, {"loggers": (replace(LOGGER, pid=LOGGER.pid + 1), LOGGER)}),
            (1, {"loggers": (LOGGER, replace(LOGGER, pid=LOGGER.pid + 1))}),
        )
        for side, changes in cases:
            self.arrange(running=True, **changes)
            self.stage_prefix(link_frame() + ready_frame())
            with self.subTest(side=side, changes=tuple(changes)):
                with self.assertRaises(PreflightError) as caught:
                    self.read_startup(paused)
                diagnostic = "SimulatorGenerationChanged" if "qemu" in changes else "SimulatorLoggerChanged"
                self.assertEqual(type(caught.exception).__name__, diagnostic)
                self.assertEqual(self.console.call_count, side)

    def test_wrong_host_boot_fences_paused_and_running_observations(self):
        self.arrange(host=(OTHER_BOOT,))
        with self.assertRaisesRegex(PreflightError, "Linux boot differs"):
            self.observer.check_paused(self.enrolled, self.budget)
        self.runner.assert_not_called()
        self.empty.assert_not_called()

        paused = self.admitted()
        self.arrange(running=True, host=(HOST_BOOT, HOST_BOOT, HOST_BOOT, OTHER_BOOT))
        self.stage_prefix(link_frame() + ready_frame())
        with self.assertRaisesRegex(PreflightError, "Linux boot differs"):
            self.read_startup(paused)
        self.console.assert_called_once()
        self.assertEqual(self.host.call_count, 4)

    def test_rejects_stale_previous_before_any_host_or_console_read(self):
        paused = self.admitted()
        self.arrange(running=True)
        self.stage_prefix(b"guest startup\n")
        first = self.read_startup(paused)
        stale = replace(first, paused=replace(paused, qemu=replace(paused.qemu, pid=777)))
        self.arrange(running=True)
        with self.assertRaisesRegex(PreflightError, "another paused generation"):
            self.read_startup(paused, previous=stale)
        self.assertEqual(self.effects.mock_calls, [])

    def test_missing_pair_stays_pending_and_malformed_or_failed_read_is_refused(self):
        paused = self.admitted()
        self.arrange(running=True)
        self.stage_prefix(link_frame())
        pending = self.read_startup(paused)
        self.assertIsNone(pending.ready)
        self.assert_between_samples("console")

        invalid_reads = (
            (ready_frame(), SimulatorPairedConsoleError),
            (link_frame(qdisc_sha256="f" * 64), SimulatorPairedConsoleError),
            (b"x" * MAX_SIMULATOR_STARTUP_BYTES, SimulatorPairedConsoleError),
            (ConsoleCaptureError("rewritten console"), ConsoleCaptureError),
        )
        for invalid, expected in invalid_reads:
            self.arrange(running=True)
            if isinstance(invalid, ConsoleCaptureError):
                self.console.side_effect = invalid
            else:
                self.stage_prefix(invalid)
            with self.subTest(error=expected):
                with self.assertRaisesRegex(PreflightError, "startup console") as caught:
                    self.read_startup(paused)
                diagnostic = (
                    "SimulatorStartupConsoleRejected" if expected is ConsoleCaptureError
                    else "SimulatorStartupRecordsRejected"
                )
                self.assertEqual(type(caught.exception).__name__, diagnostic)
                self.assertIsInstance(caught.exception.__cause__, expected)
                self.assertEqual(self.runner.call_count, 6)

    def test_console_interruptions_retain_the_controller_exception(self):
        paused = self.admitted()
        for failure in (TimeoutError("deadline"), RunCancelled("cancelled")):
            for running in (False, True):
                with self.subTest(failure=type(failure).__name__, running=running):
                    self.arrange(running=running)
                    reader = self.console if running else self.empty
                    reader.side_effect = failure
                    with self.assertRaises(type(failure)) as caught:
                        if running:
                            self.read_startup(paused)
                        else:
                            self.observer.check_paused(self.enrolled, self.budget)
                    self.assertIs(caught.exception, failure)
                    self.assertEqual(self.runner.call_count, 6)

    def test_expired_budget_or_cancellation_during_console_read_grants_no_readiness(self):
        paused = self.admitted()
        self.arrange(running=True)
        with self.assertRaises(TimeoutError):
            self.read_startup(paused, budget=Budget(RUN_ID, monotonic() - 1))
        self.assertEqual(self.effects.mock_calls, [])

        cancellation = Event()
        self.stage_prefix(link_frame() + ready_frame())

        def interrupt(_path, **_arguments):
            cancellation.set()
            return self.console.return_value

        self.console.side_effect = interrupt
        with self.assertRaises(RunCancelled):
            self.read_startup(paused, budget=replace(self.budget, cancellation=cancellation))
        self.console.assert_called_once()
        self.assertEqual(self.runner.call_count, 6)

    def test_cancellation_inside_provider_query_uses_current_stage_budget(self):
        self.arrange()
        budget = replace(self.budget, cancellation=Event())
        self.runner.side_effect = RunCancelled("cancelled during virsh read")
        with self.assertRaises(RunCancelled):
            self.observer.check_paused(self.enrolled, budget)
        self.assertEqual(self.runner.call_args_list, read_only_queries(budget)[:1])
        self.runtime.assert_not_called()
        self.empty.assert_not_called()

    def test_authorized_tap_scope_stays_bound_around_the_startup_console(self):
        topology = self.enrolled.topology
        pinned = PinnedNetworkNamespace(-1, -1, topology.namespace)
        link = LinkIdentity(
            topology.simulator_ifindex, topology.link.simulator.tap_name, True, topology.link.bridge.ifindex,
            "tun", "tap", True,
        )
        descriptor = TapDescriptorFacts(topology.namespace, link, 0x5802)
        attached = ConnectedQemuTapFacts(RUN_ID, LinkRole.SIMULATOR, BINDING.sha256, POLICY.sha256, PAUSED_QEMU, descriptor)
        with patch.object(observation, "inspect_enrolled_qemu_tap", return_value=attached) as tap_check:
            unscoped = self.observer
            self.observer = observation.PairedSimulatorObserver(self.runner, pinned=pinned, operator_authorized=True)
            paused = self.admitted()
            self.assertEqual(paused.tap, descriptor)
            self.runtime.assert_not_called()
            expected = call(
                paused.active, BINDING, domain_name=NAME, kernel_path=BOOT_POLICY.kernel.path,
                initrd_path=BOOT_POLICY.initrd.path, policy=self.enrolled.qemu_policy,
                topology=topology, pinned=pinned, budget=self.budget, operator_authorized=True, after_resume=False,
            )
            self.assertEqual(tap_check.call_args_list, [expected] * 2)

            self.arrange(running=True)
            with self.assertRaisesRegex(PreflightError, "same TAP attribution scope"):
                unscoped.poll_startup(self.enrolled, paused, self.budget)
            self.assertEqual(self.effects.mock_calls, [])

            tap_check.reset_mock()
            live_link = replace(LINK, fdinfo_sha256="d" * 64, zero_position_sha256=LINK.fdinfo_sha256)
            tap_check.side_effect = (
                replace(attached, runtime=replace(RUNNING_QEMU, link=live_link)), replace(attached, runtime=LATER_QEMU),
            )
            self.stage_prefix(link_frame() + ready_frame())
            ready = self.read_startup(paused)
            self.assertIsNotNone(ready.ready)
            self.assertEqual(tap_check.call_args_list, [call(*expected.args, **(expected.kwargs | {"after_resume": True}))] * 2)
            self.runtime.assert_not_called()

            self.arrange(running=True)
            changed = replace(descriptor, link=replace(link, admin_up=False))
            tap_check.side_effect = (
                replace(attached, runtime=RUNNING_QEMU), replace(attached, runtime=LATER_QEMU, descriptor=changed),
            )
            with self.assertRaisesRegex(PreflightError, "differs from its paused attachment") as caught:
                self.read_startup(paused)
            self.assertEqual(type(caught.exception).__name__, "SimulatorTapChanged")
            self.console.assert_called_once()

            self.arrange()
            tap_check.side_effect = (attached, replace(attached, runtime=RUNNING_QEMU, descriptor=changed))
            with self.assertRaises(PreflightError) as caught:
                self.observer.check_paused(self.enrolled, self.budget)
            self.assertEqual(type(caught.exception).__name__, "PausedSimulatorSampleChanged")

    def test_alternate_logging_stays_enrolled_and_requires_native_tap_observation(self):
        alternate = Mock(return_value="observed direct provider")
        with self.assertRaisesRegex(PreflightError, "authorized namespace pin"):
            observation.PairedSimulatorObserver(self.runner, inspect_log=alternate)
        topology = self.enrolled.topology
        pinned = PinnedNetworkNamespace(-1, -1, topology.namespace)
        descriptor = TapDescriptorFacts(topology.namespace, LinkIdentity(
            topology.simulator_ifindex, topology.link.simulator.tap_name, True, topology.link.bridge.ifindex,
            "tun", "tap", True,
        ), 0x5802)
        attached = ConnectedQemuTapFacts(RUN_ID, LinkRole.SIMULATOR, BINDING.sha256, POLICY.sha256, PAUSED_QEMU, descriptor)
        with patch.object(observation, "inspect_enrolled_qemu_tap", return_value=attached):
            self.observer = observation.PairedSimulatorObserver(
                self.runner, pinned=pinned, operator_authorized=True, inspect_log=alternate,
            )
            self.enrolled = replace(self.enrolled, log_policy="enrolled direct policy", log=alternate.return_value)
            self.assertEqual(self.admitted().tap, descriptor)
            self.logger.assert_not_called()
            self.assertEqual(alternate.call_args_list, [call(self.budget)] * 2)
            self.arrange()
            alternate.return_value = "different direct provider"
            with self.assertRaisesRegex(PreflightError, "logger identity or bounds changed") as caught:
                self.observer.check_paused(self.enrolled, self.budget)
            self.assertEqual(type(caught.exception).__name__, "SimulatorLoggerChanged")
