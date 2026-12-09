# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

from chameleon import libvirt_control, network_smoke_control as control, network_smoke_session as session
from chameleon import smoke_admission, smoke_control
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, RecoveryRequired
from chameleon.evidence import EvidenceBundle
from chameleon.network_smoke_definition import PreparedNetworkSmokeDefinition, build_network_smoke_definition
from chameleon.smoke_journal import Mutation
from chameleon.worlds import load_world, validate_world
from test_libvirt_control import POLICY, STORAGE
from test_network_smoke_control import ASSOCIATION_PIN, HOST, IMAGE, POLICY_PIN, _NetworkProvider
from test_network_smoke_evidence import result, transcript
from test_smoke_admission import BINDING, BOOT, BOOT_POLICY, ENROLLED, LOGGER
from test_smoke_control import OUTPUT_ID, RESUME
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
        self.enterContext(patch.object(smoke_admission, "verify_empty_console"))

    def make_control(self, lab, journal, **options):
        if self.provider is None:
            self.provider = _NetworkProvider(self, journal)
        else:
            self.provider.journal = journal
        return control.NetworkSmokeLibvirtControl(lab, journal, runner=self.run_provider, define=self.provider.define, **options)

    def run_provider(self, argv, limit, budget):
        observed = self.provider.run(argv, limit, budget)
        if argv == RESUME:
            self.provider.reason = b"shut off (shutdown)"
        return observed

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
        replay = self.session.replay(run.run_id)
        self.assertEqual((replay.outcome, replay.exit_code, replay.pending), (Outcome.COMPLETED, 1, False))
        self.assertNotEqual(replay.run_id, run.run_id)
        self.assertEqual(EvidenceBundle.open(self.root, replay.run_id).manifest.run.to_dict()["replay_of"], run.run_id)
        self.assertEqual(self.registration.call_args_list, [
            call(BINDING, self.lab.sha256, self.state, self.identity, registration="new"),
            call(BINDING, self.lab.sha256, self.state, self.identity, registration="existing"),
        ])
        self.assertEqual(self.observer.call_count, 4)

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
        self.prepare.return_value = None
        for action, argument in ((self.session.recover, self.world), (self.session.replay, "a" * 32)):
            with self.subTest(action=action.__name__), self.assertRaisesRegex(ConfigurationError, "existing registered"):
                action(argument)
        self.registration.assert_not_called()
        self.assertIsNone(self.provider)
