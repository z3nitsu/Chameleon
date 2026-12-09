# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import PropertyMock, patch

import test_managed_evidence_publication as publication_fixture
import test_paired_network_smoke_backend as fixture
from chameleon import managed_evidence
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome, Phase
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_storage import EvidenceStorageBinding, EvidenceStoragePolicy
from chameleon.smoke_journal import Mutation


_EVIDENCE_OWNER = 1000


class PairedEvidenceStorageTests(unittest.TestCase):
    def setUp(self):
        self.scenario = fixture.PairedNetworkSmokeBackendTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        local_base = Path(__file__).resolve().parents[1] if os.name == "nt" else None
        container = Path(self.enterContext(TemporaryDirectory(prefix=".evidence-test-", dir=local_base))).resolve()
        self.external = container / "sealed"
        self.external.mkdir(mode=0o700)
        self.selected_root = self.external
        self.legacy_root = self.scenario.evidence
        self.legacy_lab = self.scenario.lab
        self.expected_inode = self.external.lstat().st_ino
        self.simulated_owner = _EVIDENCE_OWNER
        self.simulated_device = self.scenario.root.lstat().st_dev + 100
        self.claim = None
        self.actions = []
        self.enroll()

        # Model the Linux mount/claim operations on this ordinary private directory.
        # Keep the real binder constructor and all session, store and journal code.
        self.enterContext(patch.object(EvidenceStorageBinding, "root", new_callable=PropertyMock,
                                        side_effect=lambda: self.selected_root))
        self.enterContext(patch.object(EvidenceStorageBinding, "observe", autospec=True, side_effect=self.observe))
        self.enterContext(patch.object(EvidenceStorageBinding, "bind", autospec=True, side_effect=self.bind))
        self.enterContext(patch.object(EvidenceStorageBinding, "verify", autospec=True, side_effect=self.verify))
        self.scenario.registration.side_effect = lambda *_args, **_kwargs: self.actions.append(("register",))
        self.original_bootstrap = self.scenario.lifecycle_bootstrap
        self.scenario.bootstrap.side_effect = self.bootstrap

    def enroll(self):
        policy = EvidenceStoragePolicy(
            directory="/reviewed-external-evidence", directory_identity=LogIdentity(self.simulated_device, self.expected_inode),
            capacity_bytes=16 * 1024 * 1024, inode_capacity=1024,
        )
        self.scenario.lab = replace(self.legacy_lab, evidence_storage=policy)
        self.scenario.evidence = self.external

    def check_observed_root(self, binding):
        state = self.scenario.root.lstat()
        self.assertEqual(binding.state_root, self.scenario.root)
        self.assertEqual(binding.state_identity, LogIdentity(state.st_dev, state.st_ino))
        self.assertEqual(binding.deployment_sha256, self.scenario.lab.sha256)
        observed = LogIdentity(self.simulated_device, binding.root.lstat().st_ino)
        if (observed, self.simulated_owner) != (binding.policy.directory_identity, _EVIDENCE_OWNER):
            raise ConfigurationError("Scripted observation no longer identifies the enrolled private evidence root")

    @staticmethod
    def claim_key(binding):
        return binding.root, binding.state_root, binding.state_identity, binding.deployment_sha256, binding.policy

    def observe(self, binding):
        self.actions.append(("observe",))
        self.check_observed_root(binding)

    def bind(self, binding, *, allow_new):
        self.actions.append(("bind", allow_new))
        self.check_observed_root(binding)
        expected = self.claim_key(binding)
        if self.claim is None and allow_new:
            self.claim = expected
        elif self.claim != expected:
            raise ConfigurationError("Scripted claim does not match the existing paired evidence enrollment")

    def verify(self, binding, *, require_empty=False):
        self.actions.append(("verify", require_empty))
        self.check_observed_root(binding)
        if self.claim != self.claim_key(binding):
            raise ConfigurationError("Scripted claim does not match the existing paired evidence enrollment")
        if require_empty and any(binding.root.iterdir()):
            raise ConfigurationError("Scripted external evidence directory is not empty")

    def bootstrap(self, *args, phase=None):
        self.actions.append(("phase", phase))
        return self.original_bootstrap(*args, phase=phase)

    def test_external_storage_is_bound_before_initialization_and_is_the_only_replay_source(self):
        self.assertNotEqual(self.scenario.lab.sha256, self.legacy_lab.sha256)
        run = self.scenario.session().run()
        self.assertEqual((run.outcome, run.cleanup, run.evidence, run.pending),
                         (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, False))
        self.assertLess(self.actions.index(("observe",)), self.actions.index(("register",)))
        self.assertLess(self.actions.index(("bind", True)), self.actions.index(("phase", "initializing")))
        self.assertIn(("verify", True), self.actions)
        self.assertFalse(self.legacy_root.exists())
        self.assertTrue((self.scenario.root / "controller.sqlite3").is_file())
        self.assertFalse((self.external / "controller.sqlite3").exists())
        self.assertTrue(self.scenario.bundle().verify())

        provider_mutations = tuple(self.scenario.mutations)
        self.actions.clear()
        cancellation = Event()

        def open_source(root, run_id):
            self.actions.append(("open", root, run_id))
            return open_bundle(root, run_id)

        open_bundle = EvidenceBundle.open
        with (
            patch.object(EvidenceBundle, "open", side_effect=open_source) as opened,
            patch.object(Controller, "run", autospec=True, return_value=run) as dispatch,
        ):
            self.assertIs(self.scenario.session().replay(run.run_id, cancellation=cancellation), run)
        self.assertIn((self.external, run.run_id), [call.args for call in opened.call_args_list])
        self.assertTrue(all(call.args[0] != self.legacy_root for call in opened.call_args_list))
        dispatch.assert_called_once()
        self.assertIs(dispatch.call_args.kwargs["cancellation"], cancellation)
        self.assertEqual(tuple(self.scenario.mutations), provider_mutations)
        self.assertLess(self.actions.index(("verify", False)), self.actions.index(("open", self.external, run.run_id)))
        self.assertNotIn(("bind", True), self.actions)

    def test_rejects_an_external_selection_that_overlaps_legacy_state_evidence(self):
        self.legacy_root.mkdir(mode=0o700)
        self.selected_root = self.legacy_root
        with self.assertRaises(ConfigurationError):
            self.scenario.session().run()
        self.scenario.registration.assert_not_called()
        self.assertEqual(self.scenario.mutations, [])
        self.assertEqual(list(self.legacy_root.iterdir()), [])

    def test_external_storage_does_not_adopt_preexisting_legacy_evidence(self):
        self.legacy_root.mkdir(mode=0o700)
        source = self.legacy_root / "prior-evidence"
        source.write_bytes(b"prior legacy evidence")
        with self.assertRaisesRegex(ConfigurationError, "existing state/evidence"):
            self.scenario.session().run()
        self.assertEqual(source.read_bytes(), b"prior legacy evidence")
        self.assertEqual(list(self.external.iterdir()), [])
        self.assertNotIn(("bind", True), self.actions)
        self.assertEqual(self.scenario.mutations, [])

    def test_excluded_log_and_disk_devices_are_refused_before_pair_registration(self):
        analysis = self.scenario.lab.analysis
        for device in (analysis.log.provider.logs.serial.directory_identity.device, analysis.storage.filesystem_device):
            with self.subTest(device=device):
                self.simulated_device = device
                self.enroll()
                with self.assertRaises(ConfigurationError):
                    self.scenario.session().run()
        self.scenario.registration.assert_not_called()
        self.assertEqual(self.scenario.mutations, [])
        self.assertEqual(list(self.external.iterdir()), [])

    def test_foreign_device_spool_blocks_collection_before_either_guest_resumes(self):
        # Enroll the empty root first, then model a nested mount on its existing spool.
        self.scenario.session()._controller(allow_new=True)
        spool = self.external / ".network-smoke"
        spool.mkdir(mode=0o700)
        retained = spool / "retained"
        retained.write_bytes(b"existing spool bytes")
        native_lstat = type(spool).lstat
        native_mkdir = type(spool).mkdir
        nested_creates = []

        def foreign_spool_lstat(path, *args, **kwargs):
            info = native_lstat(path, *args, **kwargs)
            if path != spool:
                return info
            fields = list(info)
            fields[stat.ST_DEV] = info.st_dev + 1
            return os.stat_result(fields)

        def record_mkdir(path, *args, **kwargs):
            if path != spool and path.is_relative_to(spool):
                nested_creates.append(path)
            return native_mkdir(path, *args, **kwargs)

        with (
            patch.object(type(spool), "lstat", new=foreign_spool_lstat),
            patch.object(type(spool), "mkdir", new=record_mkdir),
        ):
            record = self.scenario.session().run()
        self.assertEqual((record.outcome, record.cleanup), (Outcome.FAILED, CleanupStatus.VERIFIED))
        self.assertNotIn(Mutation.START_PAUSED, [operation for _, operation in self.scenario.mutations])
        self.assertNotIn(Mutation.RESUME, [operation for _, operation in self.scenario.mutations])
        self.assertEqual(nested_creates, [])
        self.assertEqual(publication_fixture._snapshot(spool), {Path("retained"): b"existing spool bytes"})
        observed = self.scenario.session()._controller(allow_new=False).events(record.run_id)
        self.assertIn((Phase.PREPARE_COLLECTION, "NetworkSmokeStoreError"), [(event.phase, event.error) for event in observed])

    def test_identity_and_ownership_drift_refuse_replay_before_provider_dispatch(self):
        run = self.scenario.session().run()
        prior = publication_fixture._snapshot(self.external)
        mutations = tuple(self.scenario.mutations)
        registry_calls = self.scenario.registration.call_count
        self.simulated_owner = _EVIDENCE_OWNER + 1
        with patch.object(Controller, "run", side_effect=AssertionError("Unexpected replay dispatch")):
            with self.assertRaises(ConfigurationError):
                self.scenario.session().replay(run.run_id)
            self.simulated_owner = _EVIDENCE_OWNER
            original = self.external.with_name("original-sealed")
            self.external.rename(original)
            self.external.mkdir(mode=0o700)
            self.assertNotEqual(self.external.lstat().st_ino, self.expected_inode)
            with self.assertRaises(ConfigurationError):
                self.scenario.session().replay(run.run_id)
        self.assertEqual(self.scenario.registration.call_count, registry_calls)
        self.assertEqual(tuple(self.scenario.mutations), mutations)
        self.assertEqual(list(self.external.iterdir()), [])
        self.assertEqual(publication_fixture._snapshot(original), prior)
        self.assertTrue(EvidenceBundle.open(original, run.run_id).verify())

    def test_capacity_failure_on_external_candidates_preserves_cleanup_and_staged_evidence(self):
        run_id = self.scenario.run_id
        spool = self.external / ".network-smoke"
        candidate = spool / managed_evidence.PUBLICATION_DIRECTORY / run_id
        with publication_fixture._manifest_capacity_error(candidate):
            blocked = self.scenario.session().run()
            self.assertEqual((blocked.outcome, blocked.cleanup, blocked.evidence),
                             (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE))
            self.assertTrue(blocked.publication_pending)
            self.assertIs(blocked.storage_capacity_failure, Phase.PUBLISH)
            self.assertFalse((self.external / run_id).exists())
            captured = (spool / run_id / "console.stage").read_bytes()
            mutations = tuple(self.scenario.mutations)
            self.assertEqual([role for role, operation in mutations if operation is Mutation.RESET],
                             [fixture.ANALYSIS, fixture.SIMULATOR])
            retried = self.scenario.session().recover()
            self.assertEqual(retried, blocked)
            self.assertTrue(retried.publication_pending)
            self.assertEqual((spool / run_id / "console.stage").read_bytes(), captured)
        recovered = self.scenario.session().recover()
        self.assertEqual((recovered.run_id, recovered.outcome, recovered.cleanup, recovered.evidence),
                         (blocked.run_id, blocked.outcome, blocked.cleanup, blocked.evidence))
        self.assertIsNone(recovered.storage_capacity_failure)
        self.assertFalse(recovered.pending)
        self.assertEqual(tuple(self.scenario.mutations), mutations)
        self.assertFalse(self.legacy_root.exists())
        self.assertTrue(self.scenario.bundle().verify())

if __name__ == "__main__":
    unittest.main()
