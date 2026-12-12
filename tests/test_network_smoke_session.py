# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

from chameleon import libvirt_control, network_smoke_control as control, network_smoke_session as session
from chameleon import smoke_admission, smoke_control
from chameleon.config import ConfigurationError, decode_json_object
from chameleon.console_capture import LogIdentity
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, RecoveryRequired
from chameleon.direct_log_config import DirectLogConfigFacts
from chameleon.direct_log_provider import DirectLogProviderFacts, DirectLogProviderPolicy
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import CoverageStatus, canonical_json
from chameleon.events import EventType
from chameleon.network_smoke_definition import PreparedNetworkSmokeDefinition, build_network_smoke_definition
from chameleon.network_smoke_direct_logs import (
    NetworkSmokeDirectLogPolicy, NetworkSmokeDirectLogs, NetworkSmokeDirectProvider, NetworkSmokeDirectProviderPolicy,
)
from chameleon.qemu_console_attachment import NetworkSmokeDirectConsoleAttachment
from chameleon.qemu_diagnostic_log import QemuDiagnosticLog
from chameleon.qemu_executable import PinnedQemuExecutable, QemuExecutableError
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR
from chameleon.replay import ReplayError
from chameleon.replay_verification import verify_replay_bundles
from chameleon.smoke_journal import Mutation
from chameleon.worlds import load_world, validate_world
from test_libvirt_control import POLICY, STORAGE
from test_network_smoke_control import ASSOCIATION_PIN, HOST, IMAGE, POLICY_PIN, _NetworkProvider
from test_network_smoke_evidence import result, transcript
from test_network_smoke_direct_logs import capacity, facts
from test_qemu_console_attachment import EXECUTABLE
from test_qemu_resource_capture import observation as qemu_sample
from test_smoke_admission import BINDING, BOOT, BOOT_POLICY, ENROLLED, LOGGER, QEMU
from test_smoke_control import DIRECTORY_ID, OUTPUT_ID, RESUME
from test_virtualization import DOMAIN_XML


class NetworkSmokeSessionTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.state / "evidence"
        self.root.mkdir()
        self.world = load_world(Path(__file__).resolve().parents[1] / "examples" / "blackout.v1.json")
        self.lab = control.NetworkSmokeLab(
            "network-lab", BINDING, POLICY, DOMAIN_XML, BOOT_POLICY, ENROLLED.qemu_policy, ENROLLED.log_policy,
            IMAGE, POLICY_PIN,
        )
        self.identity = LogIdentity(4, 8)
        self.enterContext(patch.object(session, "_require_linux"))
        self.enterContext(patch.object(session, "_private_path", return_value=self.state))
        self.prepare = self.enterContext(patch.object(session, "_prepare_state", return_value=self.identity))
        self.registration = self.enterContext(patch.object(session, "_register_domain_state"))
        self.observer = Mock(side_effect=lambda context, _budget: control.NetworkSmokeConsoleAttribution(
            context, ASSOCIATION_PIN,
        ))
        self.session = session.NetworkSmokeSession(self.lab, self.state, operator_authorized=True, observe_console=self.observer)
        self.provider = None
        self.shutdown_on_resume = True
        self.enterContext(patch.object(session, "NetworkSmokeLibvirtControl", side_effect=self.make_control))
        self.enterContext(patch.object(control, "read_host_boot_id", return_value=HOST))
        self.enterContext(patch.object(control, "inspect_network_smoke_zero_nic_runtime", side_effect=self.runtime))
        self.enterContext(patch.object(control, "prepare_network_smoke_definition", side_effect=self.definition))
        capture = replace(result(transcript(1)[0]), identity=OUTPUT_ID)
        self.enterContext(patch.object(control, "_recover_probe_console", return_value=capture))
        self.enterContext(patch.object(libvirt_control, "inspect_storage", return_value=STORAGE))
        self.enterContext(patch.object(smoke_control, "inspect_virtlogd", return_value=LOGGER))
        self.enterContext(patch.object(smoke_admission, "inspect_virtlogd", return_value=LOGGER))
        self.enterContext(patch.object(smoke_admission, "inspect_paused_boot_artifacts", return_value=BOOT))
        self.verify_empty = self.enterContext(patch.object(smoke_admission, "verify_empty_console"))

    def make_control(self, lab, journal, **options):
        if self.provider is None:
            self.provider = _NetworkProvider(self, journal)
        else:
            self.provider.journal = journal
        define = None if type(lab.log) is NetworkSmokeDirectProviderPolicy else self.provider.define
        return control.NetworkSmokeLibvirtControl(lab, journal, runner=self.run_provider, define=define, **options)

    def run_provider(self, argv, limit, budget):
        observed = self.provider.run(argv, limit, budget)
        if argv == RESUME and self.shutdown_on_resume:
            self.provider.reason = b"shut off (shutdown)"
        return observed

    def sample_one_poll(self):
        def shutdown(_timeout):
            self.provider.reason = b"shut off (shutdown)"

        self.shutdown_on_resume = False
        self.enterContext(patch.object(control, "sleep", side_effect=shutdown))
        return self.enterContext(patch(
            "chameleon.smoke_resource_sampling.inspect_qemu_resources",
            return_value=qemu_sample(pid=QEMU.pid, start=QEMU.start_ticks),
        ))

    def runtime(self, binding, **fields):
        return self.provider.runtime(binding, **fields)

    def definition(self, binding, **fields):
        raw = build_network_smoke_definition(binding, **fields)
        run_id = fields["run_id"]
        return PreparedNetworkSmokeDefinition(run_id, control.network_smoke_console_path(BOOT_POLICY, run_id),
                                              OUTPUT_ID, BOOT, raw, sha256(raw).hexdigest(), IMAGE)

    def test_explicit_run_and_replay_use_registered_root_and_the_full_controller(self):
        self.registration.assert_not_called()
        self.prepare.side_effect = (None, self.identity, self.identity)
        run = self.session.run(self.world)
        self.assertEqual((run.outcome, run.evidence, run.exit_code, run.cleanup, run.pending),
                         (Outcome.COMPLETED, EvidenceStatus.COMPLETE, 1, CleanupStatus.VERIFIED, False))
        sealed = EvidenceBundle.open(self.root, run.run_id)
        self.assertTrue(sealed.verify())
        self.assertEqual([operation for operation, _ in self.provider.writes], [
            Mutation.RESTORE, Mutation.DEFINE_NETWORK_SMOKE, Mutation.START_PAUSED, Mutation.RESUME,
            Mutation.DEFINE_BLANK, Mutation.RESET,
        ])
        replay = self.session.replay(run.run_id, manifest_sha256=sealed.manifest.sha256)
        self.assertEqual((replay.outcome, replay.exit_code, replay.pending), (Outcome.COMPLETED, 1, False))
        self.assertNotEqual(replay.run_id, run.run_id)
        successor = EvidenceBundle.open(self.root, replay.run_id)
        self.assertTrue(successor.verify())
        self.assertEqual(successor.manifest.run.to_dict()["replay_of"], run.run_id)
        self.assertEqual(successor.manifest.run.to_dict()["replay_source_manifest_sha256"], sealed.manifest.sha256)
        self.assertEqual(self.registration.call_args_list, [
            call(BINDING, self.lab.sha256, self.state, self.identity, registration="new"),
            call(BINDING, self.lab.sha256, self.state, self.identity, registration="existing"),
        ])
        self.assertEqual(self.observer.call_count, 4)

    def test_replay_inherits_resource_policy_and_collects_new_samples(self):
        inspect = self.sample_one_poll()
        run = self.session.run(self.world, capture_resources=True)
        self.assertEqual((run.outcome, run.evidence, run.pending), (Outcome.COMPLETED, EvidenceStatus.COMPLETE, False))
        original = EvidenceBundle.open(self.root, run.run_id)
        first = inspect.return_value
        inspect.return_value = qemu_sample(pid=QEMU.pid, start=QEMU.start_ticks, rss=391)
        replay = self.session.replay(run.run_id, manifest_sha256=original.manifest.sha256)
        self.assertEqual((replay.outcome, replay.pending), (Outcome.COMPLETED, False))
        successor = EvidenceBundle.open(self.root, replay.run_id)
        verify_replay_bundles(original, successor)
        self.assertEqual(inspect.call_args_list, [call(pid=QEMU.pid, start_ticks=QEMU.start_ticks)] * 2)
        for bundle, sample in ((original, first), (successor, inspect.return_value)):
            collectors = dict(bundle.manifest.run.collectors)
            self.assertEqual(collectors[QEMU_RESOURCE_COLLECTOR.id], QEMU_RESOURCE_COLLECTOR.version)
            observed, = [event for event in bundle.verify() if event.event_type is EventType.RESOURCE_SAMPLE]
            self.assertEqual(observed.payload.memory_bytes, sample.rss_bytes)
            self.assertTrue(bundle.inspect(observed.raw_ref).endswith(sample.raw_stat))

    def test_selected_collector_reports_unavailable_when_guest_exits_before_the_first_poll(self):
        with patch("chameleon.smoke_resource_sampling.inspect_qemu_resources") as inspect:
            run = self.session.run(self.world, capture_resources=True)
        inspect.assert_not_called()
        self.assertEqual((run.outcome, run.evidence, run.pending), (Outcome.COMPLETED, EvidenceStatus.COMPLETE, False))
        bundle = EvidenceBundle.open(self.root, run.run_id)
        coverage, = [item for item in bundle.manifest.coverage if item.event_type is EventType.RESOURCE_SAMPLE]
        self.assertIs(coverage.status, CoverageStatus.UNAVAILABLE)
        self.assertNotIn(EventType.RESOURCE_SAMPLE, {event.event_type for event in bundle.verify()})

    def test_lost_guest_console_preserves_only_attributed_host_samples(self):
        inspect = self.sample_one_poll()
        with patch.object(control, "_recover_probe_console", side_effect=OSError("console unavailable")):
            run = self.session.run(self.world, capture_resources=True)
        self.assertEqual((run.outcome, run.exit_code, run.cleanup, run.evidence, run.pending),
                         (Outcome.FAILED, None, CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL, False))
        bundle = EvidenceBundle.open(self.root, run.run_id)
        sample, = bundle.verify()
        self.assertIs(sample.event_type, EventType.RESOURCE_SAMPLE)
        self.assertTrue(bundle.inspect(sample.raw_ref).endswith(inspect.return_value.raw_stat))
        for item in bundle.manifest.coverage:
            expected = CoverageStatus.PARTIAL if item.event_type is EventType.RESOURCE_SAMPLE else CoverageStatus.UNAVAILABLE
            self.assertIs(item.status, expected)

    def test_publication_recovery_preserves_original_resource_selection_without_resampling(self):
        self.use_dedicated_provider()
        inspect = self.sample_one_poll()
        with patch.object(session.NetworkSmokeEvidenceStore, "publish_terminal", side_effect=OSError):
            run = self.session.run(self.world, capture_resources=True)
        self.assertTrue(run.publication_pending)
        writes = list(self.provider.writes)
        identity = self.provider.journal.identity(run.run_id)
        stale = replace(identity, process=replace(identity.process, start_ticks=QEMU.start_ticks + 1))
        with patch.object(session.SmokeJournal, "identity", return_value=stale):
            self.assertTrue(self.session.recover(self.world).publication_pending)
        self.assertFalse((self.root / run.run_id).exists())
        recovered = self.session.recover(self.world)
        self.assertEqual((recovered.run_id, recovered.pending, recovered.evidence),
                         (run.run_id, False, EvidenceStatus.COMPLETE))
        self.assertEqual(self.provider.writes, writes)
        inspect.assert_called_once_with(pid=QEMU.pid, start_ticks=QEMU.start_ticks)
        bundle = EvidenceBundle.open(self.root, run.run_id)
        sample, = [event for event in bundle.verify() if event.event_type is EventType.RESOURCE_SAMPLE]
        self.assertTrue(bundle.inspect(sample.raw_ref).endswith(inspect.return_value.raw_stat))

    def test_invalid_resource_policy_cannot_register_a_lab(self):
        with self.assertRaises(ConfigurationError):
            self.session.run(self.world, capture_resources=1)
        self.prepare.assert_not_called()
        self.registration.assert_not_called()

    def test_replay_refuses_resealed_resource_disagreement_before_registration(self):
        inspect = self.sample_one_poll()
        run = self.session.run(self.world, capture_resources=True)
        expected = EvidenceBundle.open(self.root, run.run_id).verify()
        directory = self.root / run.run_id
        path = directory / "manifest.json"
        manifest = decode_json_object(path.read_bytes())
        sample, = [event for event in expected if event.event_type is EventType.RESOURCE_SAMPLE]
        host, = [record for record in manifest["artifacts"] if record["artifact_id"] == sample.raw_ref.artifact_id]
        artifact = directory / f"artifact-{host['artifact_id']}.raw"
        changed = qemu_sample(pid=QEMU.pid, start=QEMU.start_ticks, rss=391)
        raw = artifact.read_bytes().replace(inspect.return_value.raw_stat, changed.raw_stat)
        self.assertNotEqual(raw, artifact.read_bytes())
        artifact.write_bytes(raw)
        host.update(size_bytes=len(raw), sha256=sha256(raw).hexdigest())
        path.write_bytes(canonical_json(manifest) + b"\n")
        resealed = EvidenceBundle.open(self.root, run.run_id)
        self.assertEqual(resealed.verify(), expected)
        self.prepare.reset_mock()
        self.registration.reset_mock()
        with self.assertRaises(ReplayError):
            self.session.replay(run.run_id, manifest_sha256=resealed.manifest.sha256)
        self.prepare.assert_not_called()
        self.registration.assert_not_called()

    def test_pinned_replay_refuses_a_valid_same_id_reseal_before_opening_state(self):
        run = self.session.run(self.world)
        original = EvidenceBundle.open(self.root, run.run_id).manifest.sha256
        path = self.root / run.run_id / "manifest.json"
        reseal = decode_json_object(path.read_bytes())
        reseal["limitations"].append("Synthetic replacement evidence under the same experiment ID")
        path.write_bytes(canonical_json(reseal) + b"\n")
        self.assertTrue(EvidenceBundle.open(self.root, run.run_id).verify())

        self.prepare.reset_mock()
        self.registration.reset_mock()
        with patch.object(self.session, "_controller") as start, self.assertRaisesRegex(ReplayError, "source manifest"):
            self.session.replay(run.run_id, manifest_sha256=original)
        start.assert_not_called()
        self.prepare.assert_not_called()
        self.registration.assert_not_called()

    def test_replay_rejects_resealed_wait_receipt_that_differs_from_framed_console(self):
        run = self.session.run(self.world)
        original = EvidenceBundle.open(self.root, run.run_id)
        expected_events = original.verify()
        directory = self.root / run.run_id
        path = directory / "manifest.json"
        manifest = decode_json_object(path.read_bytes())
        wait_artifact = next(record for record in manifest["artifacts"] if record["artifact_id"] == "network-smoke-wait")
        wait_path = directory / "artifact-network-smoke-wait.raw"
        receipt = decode_json_object(wait_path.read_bytes())
        self.assertEqual(receipt["returncode"], 1)
        raw = canonical_json(receipt | {"returncode": 0}) + b"\n"
        wait_path.write_bytes(raw)
        wait_artifact.update(size_bytes=len(raw), sha256=sha256(raw).hexdigest())
        path.write_bytes(canonical_json(manifest) + b"\n")
        resealed = EvidenceBundle.open(self.root, run.run_id)
        self.assertEqual(resealed.verify(), expected_events)
        self.assertNotEqual(resealed.manifest.sha256, original.manifest.sha256)

        self.prepare.reset_mock()
        self.registration.reset_mock()
        with (
            patch.object(self.session, "_controller") as start,
            patch.object(EvidenceBundle, "open", wraps=EvidenceBundle.open) as open_source,
            self.assertRaisesRegex(ReplayError, "zero-NIC analysis") as failure,
        ):
            self.session.replay(run.run_id, manifest_sha256=resealed.manifest.sha256)
        self.assertRegex(str(failure.exception.__cause__), "streams differ")
        open_source.assert_called_once_with(self.root, run.run_id)
        start.assert_not_called()
        self.prepare.assert_not_called()
        self.registration.assert_not_called()

    def test_recovery_rejects_a_different_world_before_mutation_or_publication(self):
        with patch.object(session.NetworkSmokeEvidenceStore, "publish_terminal", side_effect=OSError):
            run = self.session.run(self.world)
        self.assertTrue(run.publication_pending)
        self.assertEqual(run.cleanup, CleanupStatus.VERIFIED)
        writes = list(self.provider.writes)
        wrong_world = validate_world(self.world.settings() | {"experiment": {"timeout_seconds": 3, "restore_snapshot": True}})
        with self.assertRaisesRegex(RecoveryRequired, "original run specification"):
            self.session.recover(wrong_world)
        self.assertFalse((self.root / run.run_id).exists())
        self.assertEqual(self.provider.writes, writes)
        recovered = self.session.recover(self.world)
        self.assertEqual(recovered.run_id, run.run_id)
        self.assertFalse(recovered.pending)
        self.assertEqual(self.provider.writes, writes)

    def test_recovery_and_replay_require_existing_authority_and_journals(self):
        run = self.session.run(self.world)
        self.registration.reset_mock()
        writes = tuple(self.provider.writes)
        self.prepare.return_value = None
        for action, argument in ((self.session.recover, self.world), (self.session.replay, run.run_id)):
            with self.subTest(action=action.__name__), self.assertRaisesRegex(ConfigurationError, "existing registered"):
                action(argument)
        self.registration.assert_not_called()
        self.assertEqual(tuple(self.provider.writes), writes)

    def use_dedicated_provider(self):
        diagnostic_dir = LogIdentity(13, 100)
        log_policy = NetworkSmokeDirectLogPolicy(
            replace(capacity(BOOT_POLICY.directory, BOOT_POLICY.directory_owner_uid, DIRECTORY_ID, 32, 96 * 1024 * 1024),
                    host_boot_id=HOST),
            replace(capacity("/var/log/libvirt/qemu", 0, diagnostic_dir, 33, 8 * 1024 * 1024), host_boot_id=HOST),
            EXECUTABLE.sha256,
        )
        daemon = DirectLogProviderPolicy(pid=123, start_ticks=789, executable_sha256="2" * 64, argv_sha256="3" * 64,
                                         socket_path="/run/libvirt/virtqemud-sock", socket_identity=LogIdentity(20, 9))
        policy = NetworkSmokeDirectProviderPolicy(log_policy, daemon, "6" * 64)
        self.lab = replace(self.lab, log=policy, console_attribution_policy_sha256=None)
        self.session = session.NetworkSmokeSession(self.lab, self.state, operator_authorized=True)
        receipt = NetworkSmokeDirectProvider(
            DirectLogProviderFacts(policy.uri, daemon.pid, daemon.start_ticks, LogIdentity(3, 20), 31,
                                   policy.logs.serial.mount_namespace_identity, LogIdentity(3, 21), daemon.socket_identity,
                                   40, facts(policy.logs.serial), facts(policy.logs.diagnostics)),
            DirectLogConfigFacts(daemon.pid, daemon.start_ticks, HOST, policy.driver_config_sha256, LogIdentity(3, 22),
                                 23, 0o644, 30, 31),
        )
        self.endpoint = self.enterContext(patch.object(control, "inspect_network_smoke_direct_provider", return_value=receipt))
        self.recheck_qemu = Mock()
        self.pin_qemu = self.enterContext(patch.object(
            smoke_control, "open_libvirt_qemu_executable",
            side_effect=lambda *_args: nullcontext(PinnedQemuExecutable(7, EXECUTABLE, self.recheck_qemu)),
        ))
        self.transport = []
        self.definition_endpoints = []
        self.inventory = BINDING.domain_uuid.encode("ascii") + b"\n"

        def attribute(_policy, storage, binding, *, budget, output, directory, **_parameters):
            serial = NetworkSmokeDirectConsoleAttachment(
                budget.run_id, HOST, binding.sha256, QEMU, EXECUTABLE, directory, output, (40, 41), 32,
            )
            diagnostics = QemuDiagnosticLog(budget.run_id, HOST, QEMU, diagnostic_dir, LogIdentity(13, 101), 33)
            return NetworkSmokeDirectLogs(storage, serial, diagnostics)

        self.attribution = self.enterContext(patch.object(control, "inspect_network_smoke_direct_logs", side_effect=attribute))

        def define_at_endpoint(payload, budget, *, connection_uri):
            self.assertEqual(connection_uri, policy.uri)
            self.definition_endpoints.append(connection_uri)
            return self.provider.define(payload, budget)

        self.enterContext(patch.object(control, "_define_xml", side_effect=define_at_endpoint))
        legacy_provider = self.run_provider

        def run_explicit(argv, limit, budget):
            self.assertEqual(argv[2], policy.uri)
            self.endpoint.assert_called()
            self.transport.append(argv)
            if argv[-3:] == ("list", "--all", "--uuid"):
                self.assertIn("--readonly", argv)
                return self.inventory
            return legacy_provider((*argv[:2], "qemu:///system", *argv[3:]), limit, budget)

        self.run_provider = run_explicit
        return policy

    def test_direct_provider_keeps_routing_scoped_and_attribution_stable(self):
        self.use_dedicated_provider()
        run = self.session.run(self.world)
        self.assertEqual((run.outcome, run.evidence, run.exit_code, run.cleanup, run.pending),
                         (Outcome.COMPLETED, EvidenceStatus.COMPLETE, 1, CleanupStatus.VERIFIED, False))
        self.assertEqual(self.attribution.call_count, 2)
        self.assertTrue(EvidenceBundle.open(self.root, run.run_id).verify())
        self.assertTrue(all(command[2] == self.lab.log.uri for command in self.transport))
        self.assertEqual(self.definition_endpoints, [self.lab.log.uri, self.lab.log.uri])
        self.assertEqual(self.provider.reason, b"shut off (from snapshot)")

    def test_direct_provider_rejects_an_additional_registered_domain_before_mutation(self):
        self.use_dedicated_provider()
        self.inventory += b"12345678-1234-4234-8234-123456789abc\n"
        record = self.session.run(self.world)
        self.assertEqual((record.outcome, record.pending), (Outcome.REJECTED, True))
        self.assertEqual(self.provider.writes, [])
        self.attribution.assert_not_called()

    def test_direct_provider_refuses_bad_executable_before_definition(self):
        self.use_dedicated_provider()
        self.pin_qemu.side_effect = QemuExecutableError("The installed digest differs from the enrolled digest")
        record = self.session.run(self.world)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.REJECTED, CleanupStatus.VERIFIED, False))
        self.assertEqual(self.provider.journal.acknowledged_operations(record.run_id), (Mutation.RESTORE, Mutation.RESET))
        self.assertEqual(self.definition_endpoints, [])
        self.pin_qemu.assert_called_once()
        self.attribution.assert_not_called()

    def test_direct_provider_refuses_executable_drift_before_start_intent(self):
        self.use_dedicated_provider()
        self.recheck_qemu.side_effect = (None, QemuExecutableError("The installed executable changed"))
        record = self.session.run(self.world)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.REJECTED, CleanupStatus.VERIFIED, False))
        self.assertEqual(self.provider.journal.acknowledged_operations(record.run_id), (
            Mutation.RESTORE, Mutation.DEFINE_NETWORK_SMOKE, Mutation.DEFINE_BLANK, Mutation.RESET,
        ))
        self.assertEqual(self.recheck_qemu.call_count, 2)
        self.attribution.assert_not_called()

    def test_direct_provider_retires_acknowledged_pause_with_different_mapped_inode(self):
        self.use_dedicated_provider()
        installed = replace(EXECUTABLE, inode=EXECUTABLE.inode + 1)
        self.pin_qemu.side_effect = lambda *_args: nullcontext(PinnedQemuExecutable(7, installed, self.recheck_qemu))
        record = self.session.run(self.world)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.REJECTED, CleanupStatus.VERIFIED, False))
        self.assertEqual(self.provider.journal.acknowledged_operations(record.run_id), (
            Mutation.RESTORE, Mutation.DEFINE_NETWORK_SMOKE, Mutation.START_PAUSED,
            Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET,
        ))
        self.assertEqual(self.pin_qemu.call_count, 1)
        self.attribution.assert_called_once()

    def test_direct_provider_refuses_journal_filesystem_on_either_log_mount(self):
        policy = self.use_dedicated_provider()
        self.prepare.return_value = policy.logs.serial.directory_identity
        with self.assertRaisesRegex(ConfigurationError, "outside both bounded log filesystems"):
            self.session.run(self.world)
        self.registration.assert_not_called()
        self.endpoint.assert_not_called()
