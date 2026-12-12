# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import fields, replace
from threading import Event
import unittest
from unittest.mock import Mock, patch

from chameleon import paired_startup as startup
from chameleon.console_capture import ActiveConsolePrefix
from chameleon.controller import RunCancelled
from chameleon.packet_socket_observation import PacketSocketExclusivity, PacketSocketIdentity
from chameleon.paired_admission import PairedCaptureScopeChanged, PairedHostLinkChanged
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.simulator_paired_observation import PairedSimulatorStartupPoll
import test_paired_admission as pair_case
from test_simulator_paired_console import link_frame, ready_frame
from test_simulator_paired_observation import WORKER


class PairedStartupTests(unittest.TestCase):
    def setUp(self):
        self.pair = pair_case.PairedAdmissionTests()
        self.addCleanup(self.pair.doCleanups)
        self.pair.setUp()
        self.paused = self.pair.observe()
        self.readiness = link_frame() + ready_frame()
        self.simulator = Mock()
        self.analysis = Mock(check_paused=Mock(return_value=self.paused.analysis))
        runtime = self.paused.simulator.qemu
        running = replace(runtime, threads=(*runtime.threads, replace(WORKER, tid=602)))
        self.running_serial = replace(self.paused.logs.simulator_serial, runtime=running)
        self.running_diag = replace(self.paused.logs.simulator_diagnostics, runtime=running)
        self.host = Mock(return_value=pair_case.host_facts(180, 200))
        for name, helper in (
            ("inspect_paired_direct_provider", self.pair.observe_provider),
            ("pin_network_namespace", Mock(return_value=nullcontext(Mock()))),
            ("PairedNetworkSmokeObserver", Mock(return_value=self.analysis)),
            ("PairedSimulatorObserver", Mock(return_value=self.simulator)),
            ("inspect_paired_direct_console", Mock(return_value=self.running_serial)),
            ("inspect_qemu_diagnostic_log", Mock(return_value=self.running_diag)),
            ("inspect_connected_link_before_capture", self.host),
        ):
            self.enterContext(patch.object(startup, name, helper))

    def poll(self, raw):
        simulator = self.paused.simulator
        prefix = ActiveConsolePrefix(simulator.enrollment.output_identity, len(raw), raw)
        return PairedSimulatorStartupPoll(simulator, prefix, find_paired_simulator_readiness(
            raw, boot=simulator.enrollment.simulator_boot, peer=simulator.enrollment.peer_enrollment,
        ))

    def observe(self, *, first=None, budget=None, socket_identity=None):
        self.simulator.poll_startup.return_value = self.poll(self.readiness)
        return startup.observe_paired_startup(
            self.pair.policy, self.paused, pair_case._VIEW, budget or self.pair.budget, operator_authorized=True,
            runner=self.pair.runner, first=first, socket_identity=socket_identity,
        )

    def test_accepts_bounded_real_prefix_and_revalidates_same_records_with_appended_bytes(self):
        first = self.observe()
        self.assertEqual(first.simulator.prefix.data, self.readiness)
        self.assertEqual(first.serial, self.running_serial)
        self.simulator._require_running.assert_called_once_with(self.paused.simulator, self.pair.budget)
        self.assertEqual(self.analysis.check_paused.call_count, 2)
        self.readiness += b"A later diagnostic line\n"
        self.host.return_value = pair_case.host_facts(210, 230)
        later = self.observe(first=first)
        self.assertNotEqual(first.simulator.ready.prefix_sha256, later.simulator.ready.prefix_sha256)
        self.assertEqual(first.simulator.ready.service.readiness, later.simulator.ready.service.readiness)
        self.assertIs(self.simulator.poll_startup.call_args.kwargs["previous"], first.simulator)

    def test_resumed_simulator_console_matches_the_original_tap_with_a_new_read_position(self):
        before = self.paused.simulator.qemu.link
        link = replace(before, fdinfo_sha256="1" * 64, zero_position_sha256=before.fdinfo_sha256)
        current = replace(self.running_serial.runtime, link=link)
        startup.inspect_paired_direct_console.return_value = replace(self.running_serial, runtime=current)
        self.assertEqual(self.observe().serial.runtime.link, link)
        self.assertIs(startup.inspect_paired_direct_console.call_args.kwargs["after_resume"], True)
        for other in (
            replace(link, zero_position_sha256="2" * 64),
            replace(link, arguments=replace(link.arguments, tap_fd=link.arguments.tap_fd + 1)),
        ):
            startup.inspect_paired_direct_console.return_value = replace(self.running_serial, runtime=replace(current, link=other))
            with self.subTest(link=other), self.assertRaises(startup.SimulatorWriterChanged):
                self.observe()

    def test_rejects_analysis_leaving_its_admitted_state_during_readiness(self):
        self.analysis.check_paused.side_effect = (self.paused.analysis, replace(self.paused.analysis, log=None))
        with self.assertRaisesRegex(startup.PausedAnalysisChanged, "changed after simulator readiness"):
            self.observe()

    def test_worker_drift_is_distinct_from_other_changes_and_always_blocks_startup(self):
        original = self.paused.analysis
        runtime = replace(original.qemu, threads=(*original.qemu.threads, replace(WORKER, tid=1702)))
        for current, expected in (
            (runtime, startup.PausedAnalysisThreadsChanged),
            (replace(runtime, start_ticks=runtime.start_ticks + 1), startup.PausedAnalysisChanged),
        ):
            with self.subTest(expected=expected):
                self.analysis.check_paused.return_value = replace(
                    original, attachment=replace(original.attachment, runtime=current),
                )
                with self.assertRaises(startup.PairedAdmissionError) as raised:
                    self.observe()
                self.assertIs(type(raised.exception), expected)
        self.simulator.poll_startup.assert_not_called()

    def test_writer_and_provider_failures_produce_distinct_journal_classes(self):
        for inspector, record in (
            ("inspect_paired_direct_console", self.running_serial),
            ("inspect_qemu_diagnostic_log", self.running_diag),
        ):
            with self.subTest(inspector=inspector), patch.object(
                startup, inspector, return_value=replace(record, mount_id=record.mount_id + 1),
            ), self.assertRaises(startup.SimulatorWriterChanged):
                self.observe()
        with patch.object(startup, "inspect_paired_direct_provider", return_value=None):
            with self.assertRaises(startup.PairedProviderChanged):
                self.observe()
        self.host.assert_not_called()

    def test_refuses_rewritten_prefix_and_drifted_host(self):
        first = self.observe()
        self.readiness = b"Early bytes changed\n" + self.readiness
        self.host.return_value = pair_case.host_facts(210, 230)
        with self.assertRaisesRegex(startup.SimulatorReadinessChanged, "readiness records changed"):
            self.observe(first=first)
        self.host.return_value = replace(self.host.return_value, ruleset_generation=22)
        with self.assertRaisesRegex(PairedHostLinkChanged, "host link policy"):
            self.observe(first=first)

    def test_pending_readiness_uses_original_cancellation_budget(self):
        cancellation = Event()
        self.simulator.poll_startup.side_effect = (self.poll(b""),)
        with patch.object(startup, "sleep", side_effect=lambda _delay: cancellation.set()):
            with self.assertRaises(RunCancelled):
                self.observe(budget=replace(self.pair.budget, cancellation=cancellation))
        self.host.assert_not_called()

    def test_rechecks_retained_readiness_with_only_the_attributed_socket(self):
        policy = self.paused.analysis.enrollment.topology
        identity = PacketSocketIdentity(policy.analysis_ifindex, 574, 1000)
        with self.assertRaisesRegex(startup.PairedAdmissionError, "first readiness"):
            self.observe(socket_identity=identity)
        self.host.assert_not_called()
        first = self.observe()
        original = pair_case.host_facts(210, 230)
        observed = startup.ConnectedLinkDuringCaptureFacts(**{
            **{item.name: getattr(original, item.name) for item in fields(original) if item.init},
            "packet_sockets_before": PacketSocketExclusivity(policy.namespace, 212, 213, identity),
            "packet_sockets_after": PacketSocketExclusivity(policy.namespace, 226, 227, identity),
        })
        with patch.object(startup, "inspect_connected_link_during_capture", return_value=observed) as active:
            later = self.observe(first=first, socket_identity=identity)
            self.assertEqual(later.link, observed)
            active.assert_called_once_with(policy, pair_case._VIEW, self.pair.budget, socket_identity=identity, operator_authorized=True)
            active.return_value = replace(observed, packet_sockets_after=replace(
                observed.packet_sockets_after, identity=replace(identity, inode=identity.inode + 1),
            ))
            with self.assertRaisesRegex(PairedCaptureScopeChanged, "required collection state"):
                self.observe(first=first, socket_identity=identity)
        self.host.assert_called_once_with(
            policy, pair_case._VIEW, self.pair.budget, taps_attached=True, operator_authorized=True,
        )
