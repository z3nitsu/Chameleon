# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET

from chameleon import libvirt_control, network_smoke_control as control, smoke_admission, smoke_control
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, CleanupStatus, ContainmentRejected, EvidenceStatus, Outcome, RecoveryRequired
from chameleon.evidence import EvidenceBundle
from chameleon.network_smoke_definition import PreparedNetworkSmokeDefinition, build_network_smoke_definition
from chameleon.smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from chameleon.smoke_journal import Mutation, SmokeJournal
from chameleon.virtualization import PreflightError
from test_libvirt_control import ACTIVE, POLICY, STORAGE
from test_network_smoke_definition import PAIRED_IMAGE, ZERO_NIC_IMAGE
from test_smoke_admission import BINDING, BOOT, BOOT_POLICY, ENROLLED, LOGGER, QEMU, RUN
from test_smoke_control import CAPTURE, DIRECTORY_ID, GENERATION, OUTPUT_ID, _ScriptedProvider
from test_virtualization import DOMAIN_XML, active_domain


HOST = "01234567-89ab-4cde-8f01-23456789abcd"
OTHER_HOST = "22345678-89ab-4cde-8f01-23456789abcd"
IMAGE = replace(ZERO_NIC_IMAGE, archive_sha256=BOOT.initrd.sha256, archive_bytes=BOOT.initrd.file_bytes)
POLICY_PIN = "4" * 64
ASSOCIATION_PIN = "6" * 64


class _NetworkProvider(_ScriptedProvider):
    def run(self, argv, limit, budget):
        if argv != ACTIVE:
            return super().run(argv, limit, budget)
        budget.check()
        self.read_calls.append(argv)
        self.case.assertFalse(self.reason.startswith(b"shut off ("))
        active = ET.fromstring(active_domain(self.inactive, domain_id=str(self.qemu.active_id)))
        ET.SubElement(active.find("devices/serial"), "alias", name="serial0")
        return ET.tostring(active)

    def define(self, payload, budget):
        self.case.assertTrue(self.reason.startswith(b"shut off ("))
        operation = Mutation.DEFINE_BLANK if payload == DOMAIN_XML else Mutation.DEFINE_NETWORK_SMOKE
        if operation is Mutation.DEFINE_NETWORK_SMOKE:
            enrolled = self.journal.identity(budget.run_id)
            self.case.assertEqual((enrolled.output, enrolled.directory), (OUTPUT_ID, DIRECTORY_ID))
        return self._mutate(operation, budget, lambda: setattr(self, "inactive", payload))


class NetworkSmokeControlTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "journal.sqlite"
        self.lab = control.NetworkSmokeLab(
            "network-lab", BINDING, POLICY, DOMAIN_XML, BOOT_POLICY, ENROLLED.qemu_policy, ENROLLED.log_policy,
            IMAGE, POLICY_PIN,
        )
        self.journal = SmokeJournal(self.path, deployment_sha256=self.lab.sha256)
        self.provider = _NetworkProvider(self, self.journal)
        self.observer = Mock(side_effect=self.observe_console)
        self.budget = Budget(RUN, monotonic() + 20)
        self.driver = self.reopen()
        self.host_boot = self.enterContext(patch.object(control, "read_host_boot_id", return_value=HOST))
        self.logger = self.enterContext(patch.object(smoke_control, "inspect_virtlogd", return_value=LOGGER))
        self.runtime = self.enterContext(patch.object(
            control, "inspect_network_smoke_zero_nic_runtime", side_effect=self.provider.runtime,
        ))
        self.capture = self.enterContext(patch.object(control, "_recover_probe_console", return_value=CAPTURE))
        self.enterContext(patch.object(libvirt_control, "inspect_storage", return_value=STORAGE))
        self.enterContext(patch.object(control, "prepare_network_smoke_definition", side_effect=self.prepare_definition))
        self.enterContext(patch.object(smoke_admission, "inspect_virtlogd", return_value=LOGGER))
        self.enterContext(patch.object(smoke_admission, "inspect_paused_boot_artifacts", return_value=BOOT))
        self.enterContext(patch.object(smoke_admission, "verify_empty_console"))

    def reopen(self):
        return control.NetworkSmokeLibvirtControl(
            self.lab, SmokeJournal(self.path, deployment_sha256=self.lab.sha256), operator_authorized=True,
            observe_console=self.observer, runner=self.provider.run, define=self.provider.define,
        )

    def prepare_definition(self, binding, **fields):
        raw = build_network_smoke_definition(binding, **fields)
        path = control.network_smoke_console_path(BOOT_POLICY, fields["run_id"])
        return PreparedNetworkSmokeDefinition(fields["run_id"], path, OUTPUT_ID, BOOT, raw, sha256(raw).hexdigest(), IMAGE)

    def observe_console(self, context, budget):
        self.assertIs(budget, self.budget)
        self.assertEqual(self.provider.reason, b"paused (user)")
        self.assertEqual((context.run_id, context.host_boot_id, context.deployment_sha256, context.policy_sha256),
                         (RUN, HOST, self.lab.sha256, POLICY_PIN))
        self.assertEqual((context.binding_sha256, context.inactive_xml_sha256, context.qemu, context.logger),
                         (BINDING.sha256, sha256(self.provider.inactive).hexdigest(), QEMU, LOGGER))
        self.assertEqual(context.active_xml_sha256, sha256(self.provider.run(ACTIVE, 65536, budget)).hexdigest())
        self.assertEqual((context.output_identity, context.directory_identity, context.output_path),
                         (OUTPUT_ID, DIRECTORY_ID, control.network_smoke_console_path(BOOT_POLICY, RUN)))
        return control.NetworkSmokeConsoleAttribution(context, ASSOCIATION_PIN)

    def prepare(self):
        self.driver.restore(self.budget)
        return self.driver.prepare_start(self.budget)

    def resume(self):
        facts = self.prepare()
        self.driver.resume(self.budget, facts)
        return facts

    def test_requires_explicit_authorization_a_console_observer_and_a_zero_nic_image(self):
        for authorized, observer in ((False, self.observer), (True, None)):
            with self.subTest(authorized=authorized), self.assertRaises(ContainmentRejected):
                control.NetworkSmokeLibvirtControl(self.lab, self.journal, operator_authorized=authorized,
                                                   observe_console=observer, runner=self.provider.run)
        with self.assertRaisesRegex(PreflightError, "zero-NIC image"):
            replace(self.lab, image=PAIRED_IMAGE)
        self.assertNotEqual(replace(self.lab, console_attribution_policy_sha256="7" * 64).sha256, self.lab.sha256)
        self.assertEqual(self.provider.writes, [])

    def test_monolithic_lifecycle_routes_mutations_only_to_its_enrolled_uri(self):
        import test_network_smoke_session as fixture
        from test_direct_log_provider import MONOLITHIC_POLICY

        scripted = fixture.NetworkSmokeSessionTests()
        self.addCleanup(scripted.doCleanups)
        scripted.setUp()
        with patch.object(fixture, "DirectLogProviderPolicy", return_value=MONOLITHIC_POLICY):
            scripted.use_dedicated_provider()
        uri = "qemu+unix:///system?mode=legacy&socket=/run/libvirt/libvirt-sock"
        recorded = scripted.session.run(scripted.world)
        self.assertEqual(scripted.verify_empty.call_args.kwargs["qemu_uid"], scripted.lab.qemu.uid)
        self.assertEqual((recorded.outcome, recorded.evidence, recorded.exit_code, recorded.cleanup, recorded.pending),
                         (Outcome.COMPLETED, EvidenceStatus.COMPLETE, 1, CleanupStatus.VERIFIED, False))
        bundle = EvidenceBundle.open(scripted.root, recorded.run_id)
        self.assertEqual(bundle.manifest.run.to_dict()["lab"]["binding_sha256"], scripted.lab.sha256)
        self.assertTrue(bundle.verify())
        self.assertIsNone(scripted.endpoint.return_value.endpoint.peer_serial_storage)
        self.assertTrue(all(argv[2] == uri for argv in scripted.transport))
        self.assertEqual([argv[5] for argv in scripted.transport if "--readonly" not in argv],
                         ["snapshot-revert", "start", "resume", "snapshot-revert"])
        self.assertEqual(scripted.definition_endpoints, [uri, uri])
        self.assertEqual(scripted.provider.journal.acknowledged_operations(recorded.run_id), (
            Mutation.RESTORE, Mutation.DEFINE_NETWORK_SMOKE, Mutation.START_PAUSED, Mutation.RESUME,
            Mutation.DEFINE_BLANK, Mutation.RESET,
        ))
        self.assertEqual(scripted.provider.reason, b"shut off (from snapshot)")
        self.assertEqual(scripted.provider.inactive, DOMAIN_XML)

        original_writes = list(scripted.provider.writes)
        scripted.inventory += b"ffffffff-ffff-4fff-8fff-ffffffffffff\n"
        refused = scripted.session.run(scripted.world)
        self.assertEqual((refused.outcome, refused.pending), (Outcome.REJECTED, True))
        self.assertEqual(scripted.provider.writes, original_writes)
        self.assertEqual(scripted.provider.journal.acknowledged_operations(refused.run_id), ())

    def test_attributed_run_waits_for_matching_runtime_and_captures_only_its_shutdown_console(self):
        facts = self.resume()
        self.assertEqual(self.observer.call_count, 2)
        self.assertEqual(self.observer.call_args_list[0], self.observer.call_args_list[1])
        self.assertEqual((facts.run_id, facts.binding_sha256), (RUN, BINDING.sha256))
        self.assertEqual(self.journal.identity(RUN).process, GENERATION)
        with self.assertRaises(ContainmentRejected):
            self.driver.capture(self.budget)

        def complete(process):
            self.assertEqual(process, GENERATION)
            self.provider.reason = b"shut off (shutdown)"

        runtime_checks = self.runtime.call_count
        finished = Mock(side_effect=complete)
        self.assertTrue(self.driver.wait_for_shutdown(self.budget, on_running=finished))
        finished.assert_called_once_with(GENERATION)
        self.assertEqual(self.runtime.call_count - runtime_checks, 2)
        with self.assertRaises(ContainmentRejected):
            self.reopen().capture_admitted(self.budget, facts)
        self.assertEqual(self.driver.capture_admitted(self.budget, facts), CAPTURE)
        self.capture.assert_called_once_with(
            BOOT_POLICY, PurePosixPath(f"{BOOT_POLICY.directory}/network-{RUN}.log"),
            expected_identity=OUTPUT_ID, directory_identity=DIRECTORY_ID, max_bytes=MAX_SMOKE_CONSOLE_BYTES,
        )
        self.driver.stop(self.budget)
        self.driver.reset(self.budget)
        self.assertTrue(self.driver.verify_idle(self.budget))
        self.assertEqual(self.journal.acknowledged_operations(RUN), (
            Mutation.RESTORE, Mutation.DEFINE_NETWORK_SMOKE, Mutation.START_PAUSED, Mutation.RESUME,
            Mutation.DEFINE_BLANK, Mutation.RESET,
        ))

    def test_unavailable_attribution_never_enables_resume_but_cleanup_can_reopen(self):
        self.driver.restore(self.budget)
        self.observer.side_effect = OSError("external observation unavailable")
        with self.assertRaises(ContainmentRejected):
            self.driver.prepare_start(self.budget)
        identity = self.journal.identity(RUN)
        self.assertIsNone(identity.process)
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.RESUME))
        reopened = self.reopen()
        reopened.stop(self.budget)
        reopened.reset(self.budget)
        self.assertEqual(self.journal.identity(RUN).process, GENERATION)
        self.assertEqual(self.provider.inactive, DOMAIN_XML)
        self.observer.assert_called_once()
        self.capture.assert_not_called()

    def test_cleanup_of_an_untouched_run_verifies_idle_without_binding_the_host_boot(self):
        self.host_boot.side_effect = AssertionError("untouched run cleanup consulted host boot")
        reopened = self.reopen()
        reopened.stop(self.budget)
        reopened.reset(self.budget)
        self.assertTrue(self.provider.read_calls)
        self.assertEqual(self.provider.writes, [])
        self.assertEqual(self.journal.acknowledged_operations(RUN), ())
        self.assertIsNone(self.journal.identity(RUN))
        with self.assertRaises(RecoveryRequired):
            self.journal.require_host_boot(RUN, HOST)

        self.provider.reason = b"paused (user)"
        with self.assertRaises(PreflightError):
            reopened.reset(self.budget)
        self.assertEqual(self.provider.writes, [])
        self.host_boot.assert_not_called()

    def test_rejects_foreign_attribution_context_before_resuming(self):
        facts = self.prepare()

        def wrong_inode(context, _budget):
            return control.NetworkSmokeConsoleAttribution(
                replace(context, output_identity=LogIdentity(OUTPUT_ID.device, 81)), ASSOCIATION_PIN,
            )

        self.observer.side_effect = wrong_inode
        with self.assertRaises(ContainmentRejected):
            self.driver.resume(self.budget, facts)
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.RESUME))
        self.assertEqual(self.provider.reason, b"paused (user)")

    def test_changed_association_digest_consumes_the_paused_observation(self):
        facts = self.prepare()
        self.observer.side_effect = lambda context, _: control.NetworkSmokeConsoleAttribution(context, "8" * 64)
        with self.assertRaisesRegex(ContainmentRejected, "admission changed"):
            self.driver.resume(self.budget, facts)
        self.observer.side_effect = self.observe_console
        with self.assertRaisesRegex(ContainmentRejected, "fresh same-run"):
            self.driver.resume(self.budget, facts)
        self.assertFalse(self.journal.acknowledged(RUN, Mutation.RESUME))

    def test_boot_change_fences_wait_capture_and_mutations(self):
        facts = self.resume()
        read_count, write_count = len(self.provider.read_calls), len(self.provider.writes)
        self.host_boot.return_value = OTHER_HOST
        for action in (self.driver.wait_for_shutdown, self.driver.stop, self.driver.reset):
            with self.subTest(action=action.__name__), self.assertRaises(RecoveryRequired):
                action(self.budget)
        with self.assertRaises(RecoveryRequired):
            self.driver.capture_admitted(self.budget, facts)
        self.assertEqual((len(self.provider.read_calls), len(self.provider.writes)), (read_count, write_count))
        self.capture.assert_not_called()

    def test_refuses_runtime_replacement_in_the_positive_wait_bracket(self):
        self.resume()
        self.runtime.side_effect = (QEMU, replace(QEMU, start_ticks=QEMU.start_ticks + 1))
        observe = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "runtime or XML changed"):
            self.driver.wait_for_shutdown(self.budget, on_running=observe)
        observe.assert_not_called()

    def test_capture_checks_owned_definition_and_logger_before_reading_bytes(self):
        facts = self.resume()
        self.provider.reason = b"shut off (shutdown)"
        saved = self.provider.inactive
        self.provider.inactive += b"\n"
        with self.assertRaisesRegex(ContainmentRejected, "inactive direct-boot definition changed"):
            self.driver.capture_admitted(self.budget, facts)
        self.provider.inactive = saved
        self.logger.return_value = replace(LOGGER, pid=LOGGER.pid + 1)
        with self.assertRaisesRegex(ContainmentRejected, "Virtlogd identity changed"):
            self.driver.capture_admitted(self.budget, facts)
        self.capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
