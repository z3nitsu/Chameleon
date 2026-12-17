# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import paired_admission as admission, paired_direct_logs as logging
from chameleon.connected_link_observation import ConnectedLinkPreCaptureFacts
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget
from chameleon.direct_log_config import DirectLogConfigFacts
from chameleon.direct_log_provider import DirectLogProviderFacts, DirectLogProviderPolicy
from chameleon.link_firewall import LinkFirewallFacts, render_link_firewall
from chameleon.link_firewall_observation import LinkFirewallObservation
from chameleon.link_hook_inventory import LinkHookInventoryFacts
from chameleon.link_qdisc_inventory import LinkQdiscInventoryFacts
from chameleon.link_topology import LinkTopologyProjection
from chameleon.tap_channels import TapChannelBracket
from test_tap_channels import channel_pair
from chameleon.link_upper_state import SysfsNetworkView
from chameleon.network_smoke_definition import validate_network_smoke_definition
from chameleon.network_smoke_direct_logs import NetworkSmokeDirectLogPolicy, NetworkSmokeDirectProvider, NetworkSmokeDirectProviderPolicy
from chameleon.network_smoke_paired_observation import PairedNetworkSmokeEnrollment, PausedPairedNetworkSmokeFacts
from chameleon.packet_socket_observation import PacketSocketAbsence
from chameleon.qemu_console_attachment import DirectConsoleAttachment, PairedNetworkSmokeDirectConsoleAttachment
from chameleon.qemu_diagnostic_log import QemuDiagnosticLog
from chameleon.qemu_runtime import QemuProcessPolicy
from chameleon.simulator_paired_definition import validate_paired_simulator_definition
from chameleon.simulator_paired_observation import PairedSimulatorEnrollment, PausedPairedSimulatorFacts
from chameleon.tcx_observation import TCXObservation, TCXSlotObservation
import test_network_smoke_paired_observation as a
import test_simulator_paired_observation as s
from test_network_smoke_direct_logs import capacity, facts
from test_qemu_console_attachment import EXECUTABLE, HOST_BOOT


_RUN = a.RUN_ID
_TOPOLOGY = a._TOPOLOGY
_VIEW = SysfsNetworkView(_TOPOLOGY.namespace, 17, 1, 42)


def host_facts(start, stop, *, attached=True):
    scope, link = _TOPOLOGY, _TOPOLOGY.link
    ns = scope.namespace
    devices = ((link.bridge.name, link.bridge.ifindex), (link.analysis.tap_name, scope.analysis_ifindex),
               (link.simulator.tap_name, scope.simulator_ifindex))
    return ConnectedLinkPreCaptureFacts(
        _RUN, _VIEW, LinkTopologyProjection(ns, link.sha256, link.bridge.ifindex,
                                           scope.analysis_ifindex, scope.simulator_ifindex, start, stop),
        LinkFirewallObservation(ns, LinkFirewallFacts(link.sha256, sha256(render_link_firewall(link)).hexdigest(), "b" * 64, "1.1.6",
                                                      link.bridge.name, (link.analysis.tap_name, link.simulator.tap_name))),
        21, LinkHookInventoryFacts(namespace=ns, link_policy_sha256=link.sha256, enrolled_devices=devices,
                                    query_count=11, matched_registrations=5),
        LinkQdiscInventoryFacts(namespace=ns, link_policy_sha256=link.sha256, enrolled_devices=devices, root_handles=(0, 0, 0)),
        TCXObservation(ns, link.sha256, tuple(TCXSlotObservation(index, name, direction, 0, 1)
                       for name, index in devices for direction in ("ingress", "egress"))),
        PacketSocketAbsence(ns, start + 1, start + 2), PacketSocketAbsence(ns, stop - 2, stop - 1),
        TapChannelBracket(start, stop, channel_pair(scope, start, attached=attached), channel_pair(scope, stop, attached=attached)),
    )


class PairedAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.budget = Budget(_RUN, monotonic() + 10)
        a_dir, s_dir, diag_dir = a._DIRECTORY, LogIdentity(9, 34), LogIdentity(13, 35)
        a_storage = capacity(a.BOOT.directory, a.BOOT.directory_owner_uid, a_dir, 31, 64 * 1024 * 1024)
        s_storage = capacity(s.BOOT_POLICY.directory, s.BOOT_POLICY.directory_owner_uid, s_dir, 32, 64 * 1024 * 1024)
        diag_storage = capacity("/var/log/libvirt/qemu", 0, diag_dir, 33, 8 * 1024 * 1024)
        daemon = DirectLogProviderPolicy(pid=101, start_ticks=123, executable_sha256="c" * 64, argv_sha256="d" * 64,
                                         socket_path="/run/libvirt/virtqemud-sock", socket_identity=LogIdentity(21, 22))
        policy = NetworkSmokeDirectProviderPolicy(NetworkSmokeDirectLogPolicy(a_storage, diag_storage, EXECUTABLE.sha256), daemon, "a" * 64)
        self.policy = logging.PairedDirectLogPolicy(policy, s_storage)
        endpoint = DirectLogProviderFacts(policy.uri, daemon.pid, daemon.start_ticks, LogIdentity(3, 19), 22,
                                          a_storage.mount_namespace_identity, LogIdentity(3, 20), daemon.socket_identity,
                                          40, facts(a_storage), facts(diag_storage), facts(s_storage))
        self.provider = NetworkSmokeDirectProvider(endpoint, DirectLogConfigFacts(
            daemon.pid, daemon.start_ticks, HOST_BOOT, policy.driver_config_sha256, LogIdentity(3, 51), 23, 0o644, 30, 31,
        ))
        self.analysis = PairedNetworkSmokeEnrollment(
            _RUN, a._BINDING, a._ARGUMENTS["baseline_xml"], sha256(a._INACTIVE).hexdigest(), a.BOOT, a._BOOT_FILES,
            QemuProcessPolicy(a._QEMU_UID), self.policy, self.provider, a.OUTPUT, a._OUTPUT_IDENTITY, _TOPOLOGY, a.PEER, a.PAIRED_IMAGE,
        )
        s_boot = replace(s.BOOT_FILES, directory_filesystem_device=s_dir.device, directory_inode=s_dir.inode)
        self.simulator = PairedSimulatorEnrollment(
            _RUN, s.BINDING, s.BASELINE, sha256(s.INACTIVE).hexdigest(), s.BOOT_POLICY, s_boot,
            QemuProcessPolicy(s.QEMU_UID), self.policy, self.provider, s.CONSOLE, LogIdentity(9, 36), _TOPOLOGY, s.BOOT, s.PEER, s.IMAGE,
        )
        a_active = validate_network_smoke_definition(a._BINDING, **a._ARGUMENTS, inactive_xml=a._INACTIVE,
                                                      inactive_sha256=self.analysis.inactive_sha256, active_xml=a._ACTIVE, active_id=7).active
        s_active = validate_paired_simulator_definition(s.BINDING, **s.enrollment(), inactive_xml=s.INACTIVE,
                                                        inactive_sha256=self.simulator.inactive_sha256, active_xml=s.ACTIVE, active_id=8).active
        s_runtime = replace(s.PAUSED_QEMU, pid=601, threads=(replace(s.LEADER, tid=601),))
        s_tap = replace(a._TAP, link=replace(a._TAP.link, ifindex=_TOPOLOGY.simulator_ifindex, name=_TOPOLOGY.link.simulator.tap_name))
        self.a_paused = PausedPairedNetworkSmokeFacts(self.analysis, a_active, a._ATTACHMENT, a._BOOT_FILES, self.provider)
        self.s_paused = PausedPairedSimulatorFacts(self.simulator, s_active, s_runtime, s_boot, s_tap)
        self.a_console = PairedNetworkSmokeDirectConsoleAttachment(_RUN, HOST_BOOT, a._BINDING.sha256, a._RUNTIME, EXECUTABLE,
                        a_dir, self.analysis.output_identity, (4, 5), 31, 7, a_active.domain_xml_sha256, _TOPOLOGY.link.sha256)
        self.s_console = DirectConsoleAttachment(_RUN, HOST_BOOT, s.BINDING.sha256, s_runtime, EXECUTABLE,
                                                  s_dir, self.simulator.output_identity, (4, 5), 32)
        self.inventory = f"{s.BINDING.domain_uuid}\n{a._BINDING.domain_uuid}\n".encode("ascii")
        self.runner = Mock(side_effect=self.readonly_provider)
        self.before, self.after = host_facts(100, 120, attached=False), host_facts(140, 170)
        self.observe_provider = Mock(return_value=self.provider)
        self.observe_link = Mock(return_value=self.after)
        self.a_reader = Mock(return_value=Mock(check_paused=Mock(return_value=self.a_paused)))
        self.s_reader = Mock(return_value=Mock(check_paused=Mock(return_value=self.s_paused)))
        for module, name, mock in (
            (admission, "inspect_paired_direct_provider", self.observe_provider),
            (logging, "inspect_paired_direct_provider", self.observe_provider),
            (admission, "inspect_connected_link_before_capture", self.observe_link),
            (admission, "pin_network_namespace", Mock(return_value=nullcontext(Mock()))),
            (admission, "PairedNetworkSmokeObserver", self.a_reader), (admission, "PairedSimulatorObserver", self.s_reader),
        ):
            self.enterContext(patch.object(module, name, mock))
        self.a_serial = self.enterContext(patch.object(logging, "inspect_network_smoke_paired_direct_console", return_value=self.a_console))
        self.s_serial = self.enterContext(patch.object(logging, "inspect_paired_direct_console", return_value=self.s_console))
        self.diagnostics = self.enterContext(patch.object(logging, "inspect_qemu_diagnostic_log", side_effect=self.diag))

    def readonly_provider(self, argv, _limit, _budget):
        self.assertEqual(argv[:6], ("/usr/bin/virsh", "--connect", self.policy.provider.uri, "--readonly", "--no-pkttyagent", "--quiet"))
        command, *options = argv[6:]
        if command == "list":
            self.assertEqual(options, ["--all", "--uuid"])
            return self.inventory
        if options[1] == self.analysis.binding.domain_uuid:
            info, reason, _, _, _, active = a._provider_sample()
        else:
            self.assertEqual(options[1], self.simulator.binding.domain_uuid)
            info, reason, _, _, _, active = s.provider_sample()
        return {"dominfo": info, "domstate": reason, "dumpxml": active}[command]

    def diag(self, runtime, _executable, *, directory, mount_id, **_options):
        return QemuDiagnosticLog(_RUN, HOST_BOOT, runtime, directory, LogIdentity(13, runtime.pid), mount_id)

    def observe(self, **options):
        return admission.observe_paused_pair(self.policy, self.provider, _VIEW, self.analysis, self.simulator,
                                             **({"before": self.before, "budget": self.budget,
                                                 "operator_authorized": True, "runner": self.runner} | options))

    def test_brackets_both_log_bindings_and_finishes_with_explicit_readonly_domain_inspection(self):
        observed = self.observe()
        self.assertEqual((observed.earlier_link, observed.paused_link), (self.before, self.after))
        self.assertEqual((observed.logs.analysis_serial, observed.logs.simulator_serial), (self.a_console, self.s_console))
        self.assertEqual(observed.logs.analysis_diagnostics.runtime, observed.analysis.qemu)
        self.assertEqual(observed.logs.simulator_diagnostics.runtime, observed.simulator.qemu)
        self.assertEqual([entry.args[0][6] for entry in self.runner.call_args_list],
                         ["list", "list", "dominfo", "domstate", "dumpxml", "dominfo", "domstate", "dumpxml"])
        self.observe_link.assert_called_once_with(
            _TOPOLOGY, _VIEW, self.budget, taps_attached=True, operator_authorized=True,
        )

    def test_rejects_extra_visible_domain_before_inspecting_either_guest(self):
        self.inventory += b"12345678-1234-4234-8234-123456789abc\n"
        with self.assertRaisesRegex(admission.PairedAdmissionError, "visible libvirt inventory") as raised:
            self.observe()
        self.assertIs(type(raised.exception), admission.PairedInventoryMismatch)
        self.runner.assert_called_once()
        self.a_reader.assert_not_called()

    def test_invalid_provider_output_is_distinct_from_a_different_inventory(self):
        for case, raw in (
            ("empty", b""), ("oversized", b"x" * (admission._MAX_INFO_BYTES + 1)), ("text", "private-marker"),
        ):
            with self.subTest(case=case):
                self.inventory = raw
                with self.assertRaises(admission.PairedAdmissionError) as raised:
                    self.observe()
                self.assertIs(type(raised.exception), admission.PairedProviderResponseRejected)
                self.assertNotIn("private-marker", str(raised.exception))
        self.a_reader.assert_not_called()
        self.s_reader.assert_not_called()

    def test_rejects_a_foreign_run_or_changed_host_rule_generation(self):
        with self.assertRaisesRegex(admission.PairedAdmissionError, "same run"):
            self.observe(before=replace(self.before, run_id="a" * 32))
        self.runner.assert_not_called()
        self.observe_link.return_value = replace(self.after, ruleset_generation=22)
        with self.assertRaisesRegex(admission.PairedAdmissionError, "policy or observation order changed"):
            self.observe()

    def test_first_queue_read_after_start_must_follow_the_entire_idle_observation(self):
        # The next topology snapshot ends later but its first reading overlaps.
        self.observe_link.return_value = host_facts(121, 170)
        with self.assertRaisesRegex(admission.PairedHostLinkChanged, "observation order"):
            self.observe()

    def test_rejects_wrong_phase_or_reused_tap_readings(self):
        for first in (host_facts(100, 120, attached=True), host_facts(80, 95, attached=False)):
            with self.subTest(readings=first.tap_channels), self.assertRaisesRegex(admission.PairedHostLinkChanged, "channel"):
                self.observe(before=replace(self.before, tap_channels=first.tap_channels))
        self.observe_link.assert_not_called()
        self.observe_link.return_value = host_facts(140, 170, attached=False)
        with self.assertRaisesRegex(admission.PairedHostLinkChanged, "channel"):
            self.observe()

    def test_rejects_simulator_using_provider_pid_before_writer_inspection(self):
        runtime = replace(self.s_paused.qemu, pid=self.provider.endpoint.pid)
        self.s_reader.return_value.check_paused.return_value = replace(self.s_paused, qemu=runtime)
        self.s_serial.return_value = replace(self.s_console, runtime=runtime)
        with self.assertRaisesRegex(logging.PairedDirectLogError, "provider"):
            self.observe()
        self.a_serial.assert_not_called()
        self.s_serial.assert_not_called()

    def test_rejects_a_simulator_started_before_analysis_prior_to_writer_inspection(self):
        runtime = replace(self.s_paused.qemu, start_ticks=self.a_paused.qemu.start_ticks - 1)
        self.s_reader.return_value.check_paused.return_value = replace(self.s_paused, qemu=runtime)
        self.s_serial.return_value = replace(self.s_console, runtime=runtime)
        with self.assertRaisesRegex(logging.PairedDirectLogError, "start order"):
            self.observe()
        self.a_serial.assert_not_called()
        self.s_serial.assert_not_called()

    def test_rejects_a_crossed_simulator_serial_mount(self):
        self.s_serial.return_value = replace(self.s_console, mount_id=31)
        with self.assertRaisesRegex(logging.PairedDirectLogError, "paused process or enrolled cap"):
            self.observe()
        self.diagnostics.assert_not_called()

    def test_rejects_a_packet_socket_observation_from_outside_the_link_bracket(self):
        earlier = replace(self.before, packet_sockets_before=PacketSocketAbsence(_TOPOLOGY.namespace, 10, 11))
        with self.assertRaisesRegex(admission.PairedAdmissionError, "outside the host link observation bracket"):
            self.observe(before=earlier)
        self.runner.assert_not_called()

    def test_rejects_the_simulator_transitioning_to_running_during_the_final_host_check(self):
        def changed_state(argv, limit, budget):
            if argv[6] == "domstate" and argv[8] == self.simulator.binding.domain_uuid:
                return b"running (unpaused)\n"
            return self.readonly_provider(argv, limit, budget)

        self.runner.side_effect = changed_state
        with self.assertRaisesRegex(admission.PairedAdmissionError, "changed after the final host observation"):
            self.observe()
        self.observe_link.assert_called_once()

    def test_rejects_a_simulator_tap_that_names_the_analysis_port(self):
        self.s_reader.return_value.check_paused.return_value = replace(self.s_paused, tap=a._TAP)
        with self.assertRaisesRegex(logging.PairedDirectLogError, "enrolled role or bridge"):
            self.observe()
        self.s_serial.assert_not_called()
