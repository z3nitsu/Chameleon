# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import contextmanager, nullcontext
from dataclasses import fields, replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import libvirt_control, network_smoke_paired_observation, paired_domain_control as control, simulator_paired_observation
from chameleon.console_capture import CaptureEnd, ConsoleCaptureError, ConsoleCaptureResult, LogIdentity
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.direct_log_config import DirectLogConfigFacts
from chameleon.direct_log_provider import DirectLogProviderFacts, DirectLogProviderPolicy, MonolithicDirectLogProviderFacts
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.network_smoke_direct_logs import NetworkSmokeDirectLogPolicy, NetworkSmokeDirectProvider, NetworkSmokeDirectProviderPolicy
from chameleon.qemu_console_attachment import DirectConsoleAttachment, PairedNetworkSmokeDirectConsoleAttachment
from chameleon.qemu_executable import PinnedQemuExecutable, QemuExecutableError
from chameleon.simulator_link import LinkRole
from chameleon.smoke_definition import _PreparedProbeDefinition
from chameleon.smoke_journal import Mutation, SmokeJournal
from chameleon.virtualization import PreflightError
from test_direct_log_provider import MONOLITHIC_POLICY
from test_libvirt_control import POLICY as DISK_POLICY, STORAGE
from test_network_smoke_direct_logs import capacity, facts
import test_network_smoke_paired_observation as a
from test_qemu_console_attachment import EXECUTABLE, HOST_BOOT
import test_simulator_paired_observation as s
from test_virtualization import DOMAIN_INFO, DOMAIN_UUID


class PairedDomainControlTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(TemporaryDirectory()))
        self.budget = Budget(a.RUN_ID, monotonic() + 15)
        self.sim_dir = LogIdentity(9, 34)
        self.sim_boot = replace(s.BOOT_FILES, directory_filesystem_device=self.sim_dir.device, directory_inode=self.sim_dir.inode)
        a_storage = capacity(a.BOOT.directory, a.BOOT.directory_owner_uid, a._DIRECTORY, 31, 64 * 1024 * 1024)
        s_storage = capacity(s.BOOT_POLICY.directory, s.BOOT_POLICY.directory_owner_uid, self.sim_dir, 32, 64 * 1024 * 1024)
        d_storage = capacity("/var/log/libvirt/qemu", 0, LogIdentity(13, 35), 33, 8 * 1024 * 1024)
        daemon = DirectLogProviderPolicy(
            pid=101, start_ticks=123, executable_sha256="c" * 64, argv_sha256="d" * 64,
            socket_path="/run/libvirt/virtqemud-sock", socket_identity=LogIdentity(21, 22),
        )
        provider = NetworkSmokeDirectProviderPolicy(NetworkSmokeDirectLogPolicy(a_storage, d_storage, EXECUTABLE.sha256), daemon, "a" * 64)
        self.policy = control.PairedDirectLogPolicy(provider, s_storage)
        endpoint = DirectLogProviderFacts(provider.uri, daemon.pid, daemon.start_ticks, LogIdentity(3, 19), 22,
                                          a_storage.mount_namespace_identity, LogIdentity(3, 20), daemon.socket_identity,
                                          40, facts(a_storage), facts(d_storage), facts(s_storage))
        self.provider = NetworkSmokeDirectProvider(endpoint, DirectLogConfigFacts(
            daemon.pid, daemon.start_ticks, HOST_BOOT, provider.driver_config_sha256, LogIdentity(3, 51), 23, 0o644, 30, 31,
        ))

    def configure(self, role=LinkRole.ANALYSIS):
        self.role = role
        self.writes, self.gates, self.queries = [], [], []
        self.serial_executable = EXECUTABLE
        self.executable_held = False
        self.recheck_executable = Mock(side_effect=lambda: self.assertTrue(self.executable_held))
        self.denied = self.lost_reply = self.cancel_after = None
        self.reason = b"shut off (shutdown)"
        topology = a._TOPOLOGY
        common = dict(log=self.policy, topology=topology, deployment_sha256="e" * 64)
        if role is LinkRole.ANALYSIS:
            binding = a._BINDING
            self.runtime, self.inactive, self.active = a._RUNTIME, a._INACTIVE, a._ACTIVE
            self.baseline, self.snapshot, self.output = a._ARGUMENTS["baseline_xml"], a._ARGUMENTS["snapshot_xml"], a.OUTPUT
            self.prepared_boot, self.output_identity = a._BOOT_FILES, a._OUTPUT_IDENTITY
            self.lab = control.PairedAnalysisLab(
                **common, lab_id="analysis", binding=binding, storage=self.disk_policy(binding), baseline_xml=self.baseline,
                boot=a.BOOT, qemu=control.QemuProcessPolicy(a._QEMU_UID), peer_boot=s.BOOT_POLICY,
                image=a.PAIRED_IMAGE, peer_enrollment=a.PEER,
            )
            self.definition_operation = Mutation.DEFINE_NETWORK_SMOKE
            self.prepare_target = "prepare_network_smoke_definition"
            self.runtime_target = "inspect_network_smoke_paired_qemu_runtime"
            source_observer = network_smoke_paired_observation
            native_tap = "inspect_network_smoke_paired_qemu_tap"
            attachment = a._ATTACHMENT
        else:
            binding = s.BINDING
            self.runtime, self.inactive, self.active = s.PAUSED_QEMU, s.INACTIVE, s.ACTIVE
            self.baseline, self.snapshot, self.output = s.BASELINE, s.SNAPSHOT, s.CONSOLE
            self.prepared_boot, self.output_identity = self.sim_boot, LogIdentity(self.sim_dir.device, 36)
            self.lab = control.PairedSimulatorLab(
                **common, lab_id="simulator", binding=binding, storage=self.disk_policy(binding), baseline_xml=self.baseline,
                boot=s.BOOT_POLICY, qemu=control.QemuProcessPolicy(s.QEMU_UID), peer_boot=a.BOOT,
                image=s.IMAGE, peer_enrollment=s.PEER, simulator_boot=s.BOOT,
            )
            self.definition_operation = Mutation.DEFINE_SIMULATOR_PROBE
            self.prepare_target = "prepare_paired_simulator_definition"
            self.runtime_target = "inspect_paired_simulator_qemu_runtime"
            source_observer = simulator_paired_observation
            native_tap = "inspect_enrolled_qemu_tap"
            interface = replace(a._TAP.link, ifindex=topology.simulator_ifindex, name=topology.link.simulator.tap_name)
            attachment = replace(a._ATTACHMENT, role=LinkRole.SIMULATOR, binding_sha256=binding.sha256,
                                 runtime=self.runtime, descriptor=replace(a._TAP, link=interface))
            self.enterContext(patch.object(source_observer, "read_host_boot_id", return_value=HOST_BOOT))
        prepared = _PreparedProbeDefinition(self.budget.run_id, self.output, self.output_identity,
                                            self.prepared_boot, self.inactive, sha256(self.inactive).hexdigest())
        self.current_xml = self.baseline
        self.journal = SmokeJournal(self.state / f"{role.value}.sqlite3", deployment_sha256=self.lab.sha256)
        self.storage = replace(STORAGE, lab_binding_sha256=binding.sha256, disk_path=binding.disk_path,
                               filesystem_device=self.lab.storage.filesystem_device)
        self.capture = ConsoleCaptureResult(b"console", CaptureEnd.EOF, 7, self.output_identity)
        pin = object.__new__(PinnedNetworkNamespace)
        pin._identity = topology.namespace
        pin.recheck = Mock()
        self.enterContext(patch.object(control, "pin_network_namespace", return_value=nullcontext(pin)))
        self.boot = self.enterContext(patch.object(control, "read_host_boot_id", return_value=HOST_BOOT))
        self.log = self.enterContext(patch.object(control, "inspect_paired_direct_provider", return_value=self.provider))
        self.enterContext(patch.object(control, self.prepare_target, return_value=prepared))
        self.define = self.enterContext(patch.object(control, "_define_xml", side_effect=self.define_xml))
        self.read_console = self.enterContext(patch.object(control, "_recover_probe_console", return_value=self.capture))
        self.active_runtime = self.enterContext(patch.object(control, self.runtime_target, return_value=self.runtime))
        self.enterContext(patch.object(libvirt_control, "inspect_storage", return_value=self.storage))

        self.attachment = attachment

        def observe_tap(*args, **kwargs):
            if self.journal.identity(self.budget.run_id).process is None:
                self.assertTrue(self.executable_held)
            return self.attachment

        self.tap = self.enterContext(patch.object(source_observer, native_tap, side_effect=observe_tap))
        self.enterContext(patch.object(source_observer, "inspect_paused_boot_artifacts", return_value=self.prepared_boot))
        self.verify_empty = self.enterContext(patch.object(source_observer, "verify_empty_console"))
        self.enterContext(patch.object(control, "inspect_network_smoke_paired_direct_console", side_effect=self.serial))
        self.enterContext(patch.object(control, "inspect_paired_direct_console", side_effect=self.serial))
        self.enterContext(patch.object(control, "inspect_qemu_diagnostic_log", side_effect=self.diagnostics))
        self.pin_executable = self.enterContext(patch(
            "chameleon.smoke_control.open_libvirt_qemu_executable", side_effect=self.hold_executable,
        ))
        self.driver = self.reopen()

    @staticmethod
    def disk_policy(binding):
        return replace(DISK_POLICY, lab_binding_sha256=binding.sha256, filesystem_device=14)

    def reopen(self):
        return control.PairedDomainControl(self.lab, self.journal, operator_authorized=True,
                                          require_mutation=self.gate, runner=self.run_provider)

    @contextmanager
    def hold_executable(self, digest, budget):
        self.assertEqual(digest, self.lab.log.provider.logs.qemu_sha256)
        self.assertEqual(budget.run_id, self.budget.run_id)
        self.assertFalse(self.executable_held)
        self.executable_held = True
        try:
            yield PinnedQemuExecutable(47, EXECUTABLE, self.recheck_executable)
        finally:
            self.executable_held = False

    def gate(self, role, run_id, operation):
        self.assertEqual((role, run_id, self.journal.pending()), (self.role, self.budget.run_id, None))
        self.gates.append(operation)
        if operation is self.denied:
            raise RecoveryRequired("coordinator denied mutation")

    def mutate(self, operation, budget, effect):
        self.assertIs(self.gates[-1], operation)
        pending = self.journal.pending()
        self.assertEqual((pending.operation, pending.run_id), (operation, budget.run_id))
        self.writes.append(operation)
        effect()
        if operation is self.cancel_after:
            budget.cancellation.set()
        if operation is self.lost_reply:
            raise TimeoutError("ambiguous provider acknowledgement")
        return b""

    def define_xml(self, payload, budget, *, connection_uri):
        self.assertEqual(connection_uri, self.policy.provider.uri)
        self.assertTrue(self.reason.startswith(b"shut off"))
        operation = Mutation.DEFINE_BLANK if payload == self.baseline else self.definition_operation
        return self.mutate(operation, budget, lambda: setattr(self, "current_xml", payload))

    def run_provider(self, argv, _limit, budget):
        budget.check()
        self.assertEqual(argv[:3], ("/usr/bin/virsh", "--connect", self.policy.provider.uri))
        if argv[3] == "--readonly":
            command, *args = argv[6:]
            self.queries.append(command)
            if command == "list":
                link = self.lab.topology.link
                return f"{link.simulator.domain_uuid}\n{link.analysis.domain_uuid}\n".encode()
            self.assertEqual(args[:2], ["--domain", self.lab.binding.domain_uuid])
            if command == "dominfo":
                base = DOMAIN_INFO.replace(DOMAIN_UUID.encode(), self.lab.binding.domain_uuid.encode())
                base = base.replace(b"chameleon-analysis", self.runtime.domain_name.encode())
                if self.reason.startswith((b"paused", b"running")):
                    active = self.runtime.link.arguments.active_id
                    base = base.replace(b"Id:             -", f"Id:             {active}".encode())
                    base = base.replace(b"shut off", self.reason.split(b" ", 1)[0])
                return base
            if command == "domstate":
                return self.reason + b"\n"
            if command == "dumpxml":
                return self.current_xml if "--inactive" in args else self.active
            if command == "snapshot-current":
                return self.lab.binding.snapshot_name.encode()
            if command == "snapshot-dumpxml":
                return self.snapshot
            self.fail(f"unexpected paired read {command}")
        command = argv[5]
        if command == "snapshot-revert":
            self.assertEqual(argv[6:], (self.lab.binding.domain_uuid, self.lab.binding.snapshot_name))
            operation = self.journal.pending().operation
            self.assertIn(operation, (Mutation.RESTORE, Mutation.RESET))
            self.assertEqual(self.current_xml, self.baseline)
            return self.mutate(operation, budget, lambda: setattr(self, "reason", b"shut off (from snapshot)"))
        operation, reason = {
            "start": (Mutation.START_PAUSED, b"paused (user)"), "resume": (Mutation.RESUME, b"running (unpaused)"),
            "destroy": (Mutation.STOP, b"shut off (destroyed)"),
        }[command]
        if operation is Mutation.START_PAUSED:
            self.assertEqual(argv[6:], ("--domain", self.lab.binding.domain_uuid, "--paused"))
            self.assertTrue(self.executable_held)
        else:
            self.assertEqual(argv[6:], (self.lab.binding.domain_uuid,))
        return self.mutate(operation, budget, lambda: setattr(self, "reason", reason))

    def serial(self, projection, binding, *, output, directory, **_options):
        common = (self.budget.run_id, HOST_BOOT, binding.sha256, self.runtime, self.serial_executable, directory, output, (4, 5))
        if self.role is LinkRole.ANALYSIS:
            return PairedNetworkSmokeDirectConsoleAttachment(
                *common, 31, projection.active_id, projection.domain_xml_sha256, self.lab.topology.link.sha256,
            )
        return DirectConsoleAttachment(*common, 32)

    def diagnostics(self, runtime, _executable, *, directory, mount_id, **_options):
        return control.QemuDiagnosticLog(self.budget.run_id, HOST_BOOT, runtime, directory, LogIdentity(13, runtime.pid), mount_id)

    def prepare(self):
        self.driver.restore(self.budget)
        self.driver = self.reopen()
        return self.driver.prepare_start(self.budget, provider=self.provider)

    def authorize(self, request, budget):
        self.assertEqual((request.role, request.run_id, request.serial.runtime), (self.role, budget.run_id, self.runtime))
        self.assertIsNone(self.journal.pending())
        return control.PairedResumeAuthorization(request)

    def test_idle_and_restore_refuse_late_current_snapshot_drift_before_mutation(self):
        provider = self.run_provider
        for role in LinkRole:
            self.configure(role)
            for operation in ("verify_idle", "restore"):
                with self.subTest(role=role, operation=operation):
                    names = iter((self.lab.binding.snapshot_name.encode(), b"another"))

                    def drift(argv, limit, budget):
                        if "snapshot-current" in argv:
                            return next(names)
                        return provider(argv, limit, budget)

                    with patch.object(self, "run_provider", side_effect=drift):
                        with self.assertRaisesRegex(libvirt_control.LibvirtControlError, "bound snapshot as current"):
                            getattr(self.reopen(), operation)(self.budget)
                    self.assertEqual(self.gates, [])
                    self.assertEqual(self.writes, [])
                    self.assertIsNone(self.journal.pending())

    def test_both_roles_restore_pause_resume_stop_capture_and_reset_on_dedicated_route(self):
        for role in LinkRole:
            with self.subTest(role=role):
                self.configure(role)
                self.assertTrue(self.driver.verify_idle(self.budget))
                paused = self.prepare()
                self.assertEqual(self.verify_empty.call_args.kwargs["qemu_uid"], self.lab.qemu.uid)
                self.assertEqual(self.writes, [Mutation.RESTORE, self.definition_operation, Mutation.START_PAUSED])
                self.driver.resume(self.budget, paused, authorize=self.authorize)
                with self.assertRaises(RecoveryRequired):
                    self.driver.capture_admitted(self.budget, paused)
                self.driver.stop(self.budget)
                self.assertFalse(self.driver.wait_for_shutdown(self.budget, paused))
                self.assertEqual(self.driver.capture_admitted(self.budget, paused), self.capture)
                self.driver.reset(self.budget)
                self.reopen().reset(self.budget)
                self.assertEqual(self.writes, [Mutation.RESTORE, self.definition_operation, Mutation.START_PAUSED,
                                              Mutation.RESUME, Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET])
                self.assertEqual(self.writes, self.gates)

    def test_monolithic_paused_lifecycle_uses_the_explicit_uri_for_reads_and_writes(self):
        self.policy = replace(self.policy, provider=replace(self.policy.provider, daemon=MONOLITHIC_POLICY))
        endpoint_fields = {field.name: getattr(self.provider.endpoint, field.name) for field in fields(DirectLogProviderFacts)}
        endpoint_fields.update(uri=self.policy.provider.uri, pid=MONOLITHIC_POLICY.pid, start_ticks=MONOLITHIC_POLICY.start_ticks,
                               socket_identity=MONOLITHIC_POLICY.socket_identity)
        self.provider = replace(self.provider, endpoint=MonolithicDirectLogProviderFacts(
            **endpoint_fields,
            daemon_config=replace(
                self.provider.config, pid=MONOLITHIC_POLICY.pid, start_ticks=MONOLITHIC_POLICY.start_ticks,
                config_sha256=MONOLITHIC_POLICY.daemon_config_sha256,
            ),
            companion_sockets=((LogIdentity(21, 23), 41), (LogIdentity(21, 24), 42)),
        ))
        self.configure()
        self.assertEqual(self.policy.provider.uri, "qemu+unix:///system?mode=legacy&socket=/run/libvirt/libvirt-sock")
        self.assertTrue(self.driver.verify_idle(self.budget))
        self.prepare()
        self.driver.stop(self.budget)
        self.assertIs(self.active_runtime.call_args.kwargs["after_resume"], False)
        self.driver.reset(self.budget)
        self.assertIn("list", self.queries)
        self.assertEqual(self.writes, [Mutation.RESTORE, self.definition_operation, Mutation.START_PAUSED,
                                      Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET])
        self.assertEqual(self.writes, self.gates)

    def test_shutdown_wait_brackets_the_running_generation_and_verifies_graceful_off(self):
        self.configure()
        paused = self.prepare()
        self.driver.resume(self.budget, paused, authorize=self.authorize)
        self.active_runtime.reset_mock()
        live_link = replace(self.runtime.link, fdinfo_sha256="a" * 64, zero_position_sha256=self.runtime.link.fdinfo_sha256)
        self.active_runtime.return_value = replace(self.runtime, link=live_link)
        with patch.object(control, "sleep", side_effect=lambda _: setattr(self, "reason", b"shut off (shutdown)")):
            self.assertTrue(self.driver.wait_for_shutdown(self.budget, paused))
        self.assertEqual(self.active_runtime.call_count, 2)
        self.assertTrue(all(sample.kwargs["after_resume"] is True for sample in self.active_runtime.call_args_list))
        self.assertEqual(self.driver.capture_admitted(self.budget, paused), self.capture)
        with self.assertRaises(ContainmentRejected):
            self.reopen().capture_admitted(self.budget, paused)

    def test_recovery_accepts_packet_reads_only_after_journaled_resume_and_refuses_other_drift(self):
        self.configure(LinkRole.SIMULATOR)
        paused = self.prepare()
        self.driver.resume(self.budget, paused, authorize=self.authorize)
        first = self.runtime
        last = replace(first, link=replace(first.link, fdinfo_sha256="c" * 64, zero_position_sha256=first.link.fdinfo_sha256))
        for changed in (
            replace(last, link=replace(last.link, zero_position_sha256="f" * 64)),
            replace(last, threads=()),
        ):
            self.active_runtime.side_effect = [first, changed]
            with self.assertRaises(RecoveryRequired):
                self.reopen().stop(self.budget)
            self.assertNotIn(Mutation.STOP, self.writes)
        self.active_runtime.side_effect = [first, last]
        self.reopen().stop(self.budget)
        self.assertEqual(self.writes[-1], Mutation.STOP)
        self.assertIs(self.active_runtime.call_args.kwargs["after_resume"], True)

    def test_wait_does_not_discard_a_foreign_generation_on_immediate_shutdown(self):
        self.configure()
        paused = self.prepare()
        self.driver.resume(self.budget, paused, authorize=self.authorize)

        def replaced(*_args, **_kwargs):
            self.reason = b"shut off (shutdown)"
            return replace(self.runtime, start_ticks=self.runtime.start_ticks + 1)

        self.active_runtime.side_effect = replaced
        with self.assertRaisesRegex(ContainmentRejected, "generation or invocation changed"):
            self.driver.wait_for_shutdown(self.budget, paused)

    def test_natural_stop_readback_requires_original_attribution_and_reason(self):
        self.configure(LinkRole.SIMULATOR)
        paused = self.prepare()
        self.driver.resume(self.budget, paused, authorize=self.authorize)
        before = tuple(self.writes)
        self.assertFalse(self.driver.is_naturally_stopped(self.budget, paused))
        self.reason = b"shut off (shutdown)"
        self.assertTrue(self.driver.is_naturally_stopped(self.budget, paused))
        with self.assertRaisesRegex(ContainmentRejected, "acknowledged attributed resume"):
            self.reopen().is_naturally_stopped(self.budget, paused)
        self.reason = b"shut off (destroyed)"
        with self.assertRaisesRegex(ContainmentRejected, "natural shutdown"):
            self.driver.is_naturally_stopped(self.budget, paused)
        self.assertEqual(tuple(self.writes), before)

    def test_missing_restore_changed_provider_or_failed_gate_blocks_start(self):
        self.configure()
        with self.assertRaises(ContainmentRejected):
            self.driver.prepare_start(self.budget, provider=self.provider)
        self.driver.restore(self.budget)
        wrong = replace(self.provider, config=replace(self.provider.config, config_mtime_ns=100))
        with self.assertRaises(ContainmentRejected):
            self.driver.prepare_start(self.budget, provider=wrong)
        self.denied = Mutation.START_PAUSED
        with self.assertRaisesRegex(RecoveryRequired, "coordinator denied"):
            self.driver.prepare_start(self.budget, provider=self.provider)
        self.assertIsNone(self.journal.pending())
        self.assertEqual(self.writes, [Mutation.RESTORE, self.definition_operation])
        self.denied = None
        self.reopen().stop(self.budget)
        self.reopen().reset(self.budget)

    def test_executable_drift_refuses_start_before_intent_and_allows_reset(self):
        for role in LinkRole:
            with self.subTest(role=role):
                self.configure(role)

                def check():
                    self.assertTrue(self.executable_held)
                    if self.gates[-1] is Mutation.START_PAUSED:
                        self.assertIsNone(self.journal.pending())
                        self.assertEqual(self.writes, [Mutation.RESTORE, self.definition_operation])
                        raise QemuExecutableError("The enrolled QEMU executable changed before launch")

                self.recheck_executable.side_effect = check
                with self.assertRaisesRegex((ContainmentRejected, PreflightError), "executable"):
                    self.prepare()
                self.assertIs(self.gates[-1], Mutation.START_PAUSED)
                self.assertFalse(self.executable_held)
                self.assertIsNone(self.journal.pending())
                self.assertEqual(self.journal.acknowledged_operations(self.budget.run_id),
                                 (Mutation.RESTORE, self.definition_operation))
                self.pin_executable.side_effect = AssertionError("Cleanup reopened the drifted QEMU executable")
                cleanup = self.reopen()
                cleanup.stop(self.budget)
                cleanup.reset(self.budget)
                self.assertTrue(cleanup.verify_idle(self.budget))
                self.assertEqual(self.writes, [Mutation.RESTORE, self.definition_operation, Mutation.DEFINE_BLANK, Mutation.RESET])

    def test_resume_rejects_same_digest_on_another_executable_inode_and_can_retire(self):
        self.configure(LinkRole.SIMULATOR)
        paused = self.prepare()
        self.assertFalse(self.executable_held)
        self.serial_executable = replace(EXECUTABLE, inode=EXECUTABLE.inode + 1)
        authorize = Mock(side_effect=AssertionError("The coordinator accepted a different mapped executable"))
        with self.assertRaisesRegex(ContainmentRejected, "executable"):
            self.driver.resume(self.budget, paused, authorize=authorize)
        authorize.assert_not_called()
        self.assertIsNone(self.journal.pending())
        self.assertNotIn(Mutation.RESUME, self.gates)

        self.pin_executable.side_effect = AssertionError("Cleanup inspected the executable as a prerequisite")
        cleanup = self.reopen()
        cleanup.stop(self.budget)
        cleanup.reset(self.budget)
        self.assertTrue(cleanup.verify_idle(self.budget))
        self.assertEqual(self.writes[-3:], [Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET])

    def assert_local_refusal(self, paused, expected):
        authorize = Mock(side_effect=AssertionError("Local refusal reached coordinator authorization"))
        with self.assertRaises(expected) as caught:
            self.driver.resume(self.budget, paused, authorize=authorize)
        self.assertIs(type(caught.exception), expected)
        self.assertNotIn("private-marker", str(caught.exception))
        with self.assertRaises(ContainmentRejected):
            self.driver.resume(self.budget, paused, authorize=authorize)
        authorize.assert_not_called()
        self.assertIsNone(self.journal.pending())
        self.assertNotIn(Mutation.RESUME, self.gates)
        self.assertFalse(self.driver.has_admitted_resume(self.budget.run_id, paused))
        self.log.return_value = self.provider
        cleanup = self.reopen()
        cleanup.stop(self.budget)
        cleanup.reset(self.budget)
        self.assertTrue(cleanup.verify_idle(self.budget))

    def test_local_console_refusal_preserves_role_and_consumes_pause(self):
        for role, refusal in ((LinkRole.ANALYSIS, control.LocalAnalysisConsoleRejected),
                              (LinkRole.SIMULATOR, control.LocalSimulatorConsoleRejected)):
            with self.subTest(role=role):
                self.configure(role)
                paused = self.prepare()
                self.verify_empty.side_effect = ConsoleCaptureError("private-marker")
                self.assert_local_refusal(paused, refusal)

    def test_local_logger_and_tap_refusals_keep_their_distinct_diagnostics(self):
        for role, refusal in ((LinkRole.ANALYSIS, control.LocalAnalysisLoggerChanged),
                              (LinkRole.SIMULATOR, control.LocalSimulatorLoggerChanged)):
            with self.subTest(role=role):
                self.configure(role)
                paused = self.prepare()
                self.log.return_value = replace(self.provider, config=replace(self.provider.config, config_mtime_ns=100))
                self.assert_local_refusal(paused, refusal)
        self.state = Path(self.enterContext(TemporaryDirectory()))
        self.configure()
        paused = self.prepare()
        self.attachment = replace(self.attachment, role=LinkRole.SIMULATOR)
        self.assert_local_refusal(paused, control.LocalAnalysisTapMismatch)

    def test_local_drift_distinguishes_sample_disagreement_from_completed_observation_change(self):
        for role, sample, complete in (
            (LinkRole.ANALYSIS, (control.LocalAnalysisSampleThreadsChanged, control.LocalAnalysisSampleChanged),
             (control.LocalAnalysisThreadsChanged, control.LocalAnalysisChanged)),
            (LinkRole.SIMULATOR, (control.LocalSimulatorSampleThreadsChanged, control.LocalSimulatorSampleChanged),
             (control.LocalSimulatorThreadsChanged, control.LocalSimulatorChanged)),
        ):
            for between, errors in ((True, sample), (False, complete)):
                for mixed, refusal in enumerate(errors):
                    with self.subTest(role=role, sample=between, mixed=mixed):
                        self.state = Path(self.enterContext(TemporaryDirectory()))
                        self.budget = replace(self.budget, deadline=monotonic() + 15)
                        self.configure(role)
                        paused = self.prepare()
                        original = self.attachment
                        leader, = original.runtime.threads
                        worker = replace(leader, tid=leader.tid + 1, start_ticks=leader.start_ticks + 1)
                        runtime = replace(original.runtime, threads=(leader, worker))
                        if mixed:
                            runtime = replace(runtime, link=replace(runtime.link, fdinfo_sha256="f" * 64))
                        changed = replace(original, runtime=runtime)
                        self.tap.side_effect = (original if between else changed, changed)
                        self.assert_local_refusal(paused, refusal)

    def test_unreviewed_preflight_errors_keep_the_generic_refusal(self):
        class UnreviewedConsoleRefusal(control.PausedAnalysisConsoleRejected):
            pass

        self.configure()
        paused = self.prepare()
        self.verify_empty.side_effect = UnreviewedConsoleRefusal("private-marker")
        self.assert_local_refusal(paused, ContainmentRejected)

    def test_local_refusal_does_not_override_cancellation_or_deadline(self):
        for role, expected in ((LinkRole.ANALYSIS, RunCancelled), (LinkRole.SIMULATOR, TimeoutError)):
            with self.subTest(role=role):
                self.configure(role)
                paused = self.prepare()
                budget = replace(self.budget, cancellation=Event())
                with patch("chameleon.controller.monotonic", return_value=monotonic()) as clock:
                    def refuse(*args, **kwargs):
                        if expected is RunCancelled:
                            budget.cancellation.set()
                        else:
                            clock.return_value = budget.deadline
                        raise ConsoleCaptureError("private-marker")

                    self.verify_empty.side_effect = refuse
                    with self.assertRaises(expected):
                        self.driver.resume(budget, paused, authorize=self.authorize)
                self.assertIsNone(self.journal.pending())
                self.assertNotIn(Mutation.RESUME, self.gates)
                with self.assertRaises(ContainmentRejected):
                    self.driver.resume(self.budget, paused, authorize=self.authorize)
                self.reopen().stop(self.budget)
                self.reopen().reset(self.budget)

    def test_resume_rejects_foreign_authorization_and_consumes_pause(self):
        self.configure()
        paused = self.prepare()
        with self.assertRaises(ContainmentRejected):
            self.driver.resume(self.budget, paused, authorize=lambda request, _: control.PairedResumeAuthorization(
                replace(request, deployment_sha256="f" * 64),
            ))
        with self.assertRaises(ContainmentRejected):
            self.driver.resume(self.budget, paused, authorize=self.authorize)
        self.assertNotIn(Mutation.RESUME, self.gates)
        self.reopen().stop(self.budget)
        self.reopen().reset(self.budget)

    def test_cancellation_after_resume_effect_retains_acknowledged_console_for_cleanup(self):
        self.configure()
        paused = self.prepare()
        self.assertFalse(self.driver.has_admitted_resume(self.budget.run_id, paused))
        self.cancel_after = Mutation.RESUME
        cancelled = replace(self.budget, cancellation=Event())
        with self.assertRaises(RunCancelled):
            self.driver.resume(cancelled, paused, authorize=self.authorize)
        self.assertTrue(self.journal.acknowledged(self.budget.run_id, Mutation.RESUME))
        self.assertIsNone(self.journal.pending())
        queries = list(self.queries)
        self.assertTrue(self.driver.has_admitted_resume(self.budget.run_id, paused))
        self.assertFalse(self.driver.has_admitted_resume("f" * 32, paused))
        self.assertFalse(self.reopen().has_admitted_resume(self.budget.run_id, paused))
        self.assertEqual(self.queries, queries)
        self.driver.stop(self.budget)
        self.assertTrue(self.driver.has_admitted_resume(self.budget.run_id, paused))
        self.assertEqual(self.driver.capture_admitted(self.budget, paused), self.capture)

    def test_unacknowledged_resume_cannot_retain_console_authority(self):
        self.configure()
        paused = self.prepare()
        self.lost_reply = Mutation.RESUME
        with self.assertRaises(TimeoutError):
            self.driver.resume(self.budget, paused, authorize=self.authorize)
        self.assertFalse(self.journal.acknowledged(self.budget.run_id, Mutation.RESUME))
        self.assertIs(self.journal.pending().operation, Mutation.RESUME)
        self.assertIsNone(self.driver._running)
        self.assertFalse(self.driver.has_admitted_resume(self.budget.run_id, paused))
        with self.assertRaises(RecoveryRequired):
            self.driver.capture_admitted(self.budget, paused)

    def test_cleanup_refuses_a_changed_process_and_any_ambiguous_provider_call(self):
        self.configure()
        paused = self.prepare()
        self.driver.resume(self.budget, paused, authorize=self.authorize)
        self.active_runtime.return_value = replace(self.runtime, start_ticks=self.runtime.start_ticks + 1)
        with self.assertRaises(RecoveryRequired):
            self.reopen().stop(self.budget)
        with self.assertRaises(ContainmentRejected):
            self.driver.wait_for_shutdown(self.budget, paused)
        self.active_runtime.return_value = self.runtime
        self.lost_reply = Mutation.STOP
        with self.assertRaises(TimeoutError):
            self.reopen().stop(self.budget)
        for action in (self.reopen().stop, self.reopen().reset):
            with self.assertRaises(RecoveryRequired):
                action(self.budget)
        self.assertIs(self.journal.pending().operation, Mutation.STOP)
        self.assertNotIn(Mutation.RESET, self.gates)

    def test_untouched_cleanup_verifies_idle_without_mutation_or_binding(self):
        self.configure()
        self.driver.stop(self.budget)
        self.driver.reset(self.budget)
        self.assertEqual(self.gates, [])
        with self.assertRaises(RecoveryRequired):
            self.journal.require_host_boot(self.budget.run_id, HOST_BOOT)
        self.reason = b"paused (user)"
        with self.assertRaises(PreflightError):
            self.driver.reset(self.budget)
        self.assertEqual(self.gates, [])
