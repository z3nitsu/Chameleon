# SPDX-License-Identifier: GPL-3.0-or-later
"""Paired enrollment protocol and local registry durability regressions."""

import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from chameleon import paired_state, smoke_cli
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.controller import LabBusy
from chameleon.paired_state import PairedStateEnrollment, register_paired_state
from chameleon.storage import StoragePolicy
from chameleon.virtualization import LabBinding


def binding(role: str, disk: str) -> LabBinding:
    return LabBinding(
        domain_uuid=f"aaaaaaaa-0000-4000-8000-00000000000{role}", snapshot_name="baseline", disk_path=disk,
        domain_xml_sha256="a" * 64, snapshot_xml_sha256="b" * 64,
    )


def pin(lab: LabBinding, device: int, inode: int, uid: int = 1000) -> StoragePolicy:
    return StoragePolicy(lab.sha256, device, inode, uid, 4096, 4096)


ANALYSIS = binding("1", "/lab/analysis/guest.qcow2")
SIMULATOR = binding("2", "/lab/simulator/guest.qcow2")
PAIR = PairedStateEnrollment(
    analysis_binding=ANALYSIS, analysis_storage=pin(ANALYSIS, 2, 10), simulator_binding=SIMULATOR,
    simulator_storage=pin(SIMULATOR, 2, 11), deployment_sha256="d" * 64,
)
IDENTITY = LogIdentity(3, 31)


class EnrollmentTests(unittest.TestCase):
    def test_hash_includes_roles_bindings_storage_and_deployment(self):
        self.assertEqual(PAIR.sha256, replace(PAIR).sha256)
        for changed in (
            replace(PAIR, analysis_binding=SIMULATOR, analysis_storage=PAIR.simulator_storage,
                    simulator_binding=ANALYSIS, simulator_storage=PAIR.analysis_storage),
            replace(PAIR, deployment_sha256="e" * 64),
            replace(PAIR, analysis_storage=replace(PAIR.analysis_storage, max_file_bytes=8192)),
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(changed.sha256, PAIR.sha256)

    def test_wrong_policy_same_uuid_same_path_or_aliased_disk_refused(self):
        same_uuid = replace(SIMULATOR, domain_uuid=ANALYSIS.domain_uuid)
        same_path = replace(SIMULATOR, disk_path=ANALYSIS.disk_path)
        for changed in (
            {"analysis_storage": PAIR.simulator_storage},
            {"simulator_binding": same_uuid, "simulator_storage": pin(same_uuid, 2, 11)},
            {"simulator_binding": same_path, "simulator_storage": pin(same_path, 2, 11)},
            {"simulator_storage": pin(SIMULATOR, 2, 10)},
            {"analysis_binding": {"domain_uuid": ANALYSIS.domain_uuid}},
            {"deployment_sha256": "D" * 64},
        ):
            with self.subTest(changed=changed), self.assertRaises(ConfigurationError):
                replace(PAIR, **changed)


class RegistryTests(unittest.TestCase):
    """Real durable SQLite rows, with Linux path anchoring modeled separately."""

    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.directory / "state"
        self.state.mkdir()
        self.calls = []
        self.lock_active = False
        self.fail_registry = None
        self.present = set()
        self.enterContext(patch.object(paired_state, "_private_path", side_effect=lambda path, _: path))
        self.enterContext(patch.object(paired_state, "_state_bootstrap_lock", side_effect=self.bootstrap))
        self.enterContext(patch.object(paired_state, "_register_state_registry", side_effect=self.register))
        self.disk = self.enterContext(patch.object(paired_state, "_require_disk_pin", side_effect=self.check_pin))
        self.enterContext(patch.object(paired_state, "_entry_if_present", side_effect=self.entry))
        self.enterContext(patch.object(smoke_cli, "_entry_if_present", side_effect=self.entry))

    @contextmanager
    def bootstrap(self, path, identity):
        if self.lock_active:
            raise LabBusy("bootstrap already locked")
        self.lock_active = True
        self.active_root = path
        try:
            yield 7
        finally:
            self.lock_active = False

    def check_pin(self, binding, storage, *, require_initial_owner):
        self.assertTrue(self.lock_active)

    def registry_path(self, parent, name):
        return self.directory / f"{parent.name}-{name}"

    def entry(self, name, descriptor):
        self.assertTrue(self.lock_active)
        self.assertEqual(descriptor, 7)
        path = self.registry_path(self.active_root, name)
        return object() if path.is_file() or name in self.present else None

    def register(self, parent, name, deployment, state, identity, *, registration, pair_progress=None):
        self.assertTrue(self.lock_active)
        self.calls.append((name, deployment, identity, registration, pair_progress))
        if name == self.fail_registry:
            raise ConfigurationError("simulated process interruption before the second claim")
        path = self.registry_path(parent, name)
        if not path.is_file():
            if registration == "existing":
                raise ConfigurationError("The VM has no existing state registration")
            path.touch(exist_ok=False)
        return smoke_cli._bind_registry(path, deployment, state, identity, initialize=registration != "existing", pair_progress=pair_progress)

    def physical_registry(self, role):
        return self.registry_path(Path(role.disk_path).parent, smoke_cli._domain_registry_name(role))

    def row(self, path):
        with closing(sqlite3.connect(path)) as db:
            return db.execute("SELECT deployment_sha256, state_path, state_device, state_inode FROM state_registration").fetchone()

    def test_both_historical_claims_and_complete_root_receipt_have_same_typed_key(self):
        receipt = register_paired_state(PAIR, self.state, IDENTITY)
        self.assertEqual(receipt.enrollment_sha256, PAIR.sha256)
        self.assertEqual((receipt.analysis_domain_uuid, receipt.simulator_domain_uuid), (ANALYSIS.domain_uuid, SIMULATOR.domain_uuid))
        self.assertEqual(receipt.state_identity, IDENTITY)
        self.assertFalse(self.lock_active)
        expected = (f"paired:{PAIR.sha256}", str(self.state), "3", "31")
        self.assertEqual(self.row(self.physical_registry(ANALYSIS)), expected)
        self.assertEqual(self.row(self.physical_registry(SIMULATOR)), expected)
        self.assertEqual(self.row(self.registry_path(self.state, smoke_cli._PAIR_REGISTRY)), expected)
        with self.assertRaisesRegex(ConfigurationError, "different deployment"):
            smoke_cli._bind_registry(self.physical_registry(ANALYSIS), PAIR.sha256, self.state, IDENTITY, initialize=False)
        self.calls.clear()
        self.assertEqual(register_paired_state(PAIR, self.state, IDENTITY), receipt)
        self.assertEqual([item[3] for item in self.calls], ["establish", "existing", "existing"])

    def test_partial_second_claim_retries_only_same_pair_and_root_identity(self):
        self.fail_registry = smoke_cli._domain_registry_name(SIMULATOR)
        with self.assertRaisesRegex(ConfigurationError, "quarantined"):
            register_paired_state(PAIR, self.state, IDENTITY)
        self.assertTrue(self.physical_registry(ANALYSIS).is_file())
        self.assertFalse(self.physical_registry(SIMULATOR).exists())
        self.assertFalse(self.lock_active)
        self.fail_registry = None
        for enrollment, identity in ((replace(PAIR, deployment_sha256="e" * 64), IDENTITY), (PAIR, LogIdentity(3, 32))):
            with self.subTest(identity=identity, deployment=enrollment.deployment_sha256):
                with self.assertRaisesRegex(ConfigurationError, "different deployment or private state root"):
                    register_paired_state(enrollment, self.state, identity)
        unrelated_root = self.directory / "other"
        unrelated_root.mkdir()
        with self.assertRaisesRegex(ConfigurationError, "quarantined"):
            register_paired_state(PAIR, unrelated_root, LogIdentity(3, 80))
        self.assertFalse(self.physical_registry(SIMULATOR).exists())
        self.assertEqual(register_paired_state(PAIR, self.state, IDENTITY).enrollment_sha256, PAIR.sha256)
        self.assertTrue(self.physical_registry(SIMULATOR).is_file())

    def test_conflicting_single_claim_quarantines_pair_without_replacing_either_row(self):
        registry = self.physical_registry(SIMULATOR)
        registry.touch()
        smoke_cli._bind_registry(registry, "f" * 64, self.directory / "other", LogIdentity(3, 69))
        for _ in range(2):
            with self.assertRaisesRegex(ConfigurationError, "quarantined"):
                register_paired_state(PAIR, self.state, IDENTITY)
            self.assertEqual(self.row(registry)[0], "f" * 64)
            self.assertEqual(self.row(self.physical_registry(ANALYSIS))[0], f"paired:{PAIR.sha256}")

    def test_opposite_roles_still_acquire_physical_claims_in_uuid_order(self):
        opposite = replace(PAIR, analysis_binding=SIMULATOR, analysis_storage=PAIR.simulator_storage,
                           simulator_binding=ANALYSIS, simulator_storage=PAIR.analysis_storage)
        receipt = register_paired_state(opposite, self.state, IDENTITY)
        self.assertEqual(receipt.analysis_domain_uuid, SIMULATOR.domain_uuid)
        self.assertEqual([item[0] for item in self.calls[1:3]],
                         [smoke_cli._domain_registry_name(role) for role in (ANALYSIS, SIMULATOR)])

    def test_completed_pair_refuses_missing_domain_registry_without_recreating_it(self):
        register_paired_state(PAIR, self.state, IDENTITY)
        missing = self.physical_registry(SIMULATOR)
        missing.unlink()
        with self.assertRaisesRegex(ConfigurationError, "quarantined"):
            register_paired_state(PAIR, self.state, IDENTITY)
        self.assertFalse(missing.exists())

    def test_reopening_completed_pair_verifies_inodes_without_requiring_offline_ownership(self):
        register_paired_state(PAIR, self.state, IDENTITY)
        self.assertTrue(all(call.kwargs["require_initial_owner"] for call in self.disk.call_args_list))
        self.disk.reset_mock()
        self.present.add("controller.sqlite3")
        register_paired_state(PAIR, self.state, IDENTITY)
        self.assertEqual(len(self.disk.call_args_list), 4)
        self.assertFalse(any(call.kwargs["require_initial_owner"] for call in self.disk.call_args_list))

    def test_existing_lifecycle_refuses_a_marker_that_lost_its_completion_record(self):
        register_paired_state(PAIR, self.state, IDENTITY)
        marker = self.registry_path(self.state, smoke_cli._PAIR_REGISTRY)
        with closing(sqlite3.connect(marker)) as db, db:
            db.execute("DROP TABLE paired_registration_complete")
        self.present.add("controller.sqlite3")
        self.calls.clear()
        with self.assertRaisesRegex(ConfigurationError, "original completed enrollment"):
            register_paired_state(PAIR, self.state, IDENTITY)
        self.assertEqual([item[0] for item in self.calls], [smoke_cli._PAIR_REGISTRY])

    def test_existing_only_refuses_unclaimed_state_without_issuing_registration(self):
        with self.assertRaisesRegex(ConfigurationError, "require an existing paired enrollment"):
            register_paired_state(PAIR, self.state, IDENTITY, existing_only=True)
        self.assertEqual(self.calls, [])
        self.disk.assert_not_called()
        self.assertFalse(self.registry_path(self.state, smoke_cli._PAIR_REGISTRY).exists())
        self.assertFalse(self.physical_registry(ANALYSIS).exists())
        self.assertFalse(self.physical_registry(SIMULATOR).exists())

    def test_refuses_state_reserved_for_dedicated_blackout_before_pair_registration(self):
        for marker in smoke_cli._EVIDENCE_MODES:
            with self.subTest(marker=marker):
                self.present = {marker}
                with self.assertRaisesRegex(ConfigurationError, "reserved for dedicated Blackout evidence"):
                    register_paired_state(PAIR, self.state, IDENTITY)
        self.assertEqual(self.calls, [])
        self.disk.assert_not_called()

    def test_existing_only_refuses_interrupted_enrollment_without_finishing_it(self):
        self.fail_registry = smoke_cli._domain_registry_name(SIMULATOR)
        with self.assertRaisesRegex(ConfigurationError, "quarantined"):
            register_paired_state(PAIR, self.state, IDENTITY)
        self.fail_registry = None
        marker = self.registry_path(self.state, smoke_cli._PAIR_REGISTRY)
        analysis = self.physical_registry(ANALYSIS)
        existing = (marker.read_bytes(), analysis.read_bytes())
        self.calls.clear()
        self.disk.reset_mock()

        with self.assertRaisesRegex(ConfigurationError, "original completed enrollment"):
            register_paired_state(PAIR, self.state, IDENTITY, existing_only=True)
        self.assertEqual(self.calls, [(smoke_cli._PAIR_REGISTRY, f"paired:{PAIR.sha256}", IDENTITY, "existing", "read")])
        self.disk.assert_not_called()
        self.assertEqual((marker.read_bytes(), analysis.read_bytes()), existing)
        self.assertFalse(self.physical_registry(SIMULATOR).exists())

    def test_existing_only_reopens_completed_enrollment_and_verifies_both_claims(self):
        original = register_paired_state(PAIR, self.state, IDENTITY)
        registries = (self.registry_path(self.state, smoke_cli._PAIR_REGISTRY),
                      self.physical_registry(ANALYSIS), self.physical_registry(SIMULATOR))
        existing = tuple(path.read_bytes() for path in registries)
        self.calls.clear()

        self.assertEqual(register_paired_state(PAIR, self.state, IDENTITY, existing_only=True), original)
        self.assertEqual([(name, registration, progress) for name, _, _, registration, progress in self.calls], [
            (smoke_cli._PAIR_REGISTRY, "existing", "read"),
            (smoke_cli._domain_registry_name(ANALYSIS), "existing", None),
            (smoke_cli._domain_registry_name(SIMULATOR), "existing", None),
        ])
        self.assertEqual(tuple(path.read_bytes() for path in registries), existing)

    def test_prior_state_or_wrong_disk_stops_before_mutation(self):
        self.present.add("evidence")
        with self.assertRaisesRegex(ConfigurationError, "cannot bootstrap"):
            register_paired_state(PAIR, self.state, IDENTITY)
        self.assertEqual(self.calls, [])
        self.present.clear()
        self.disk.side_effect = ConfigurationError("disk identity drifted")
        with self.assertRaisesRegex(ConfigurationError, "identity drifted"):
            register_paired_state(PAIR, self.state, IDENTITY)
        self.assertEqual(self.calls, [])


@unittest.skipUnless(sys.platform == "linux", "requires Linux anchored local SQLite registry and flock")
class NativeRegistryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.state.chmod(0o700)
        self.identity = LogIdentity(self.state.stat().st_dev, self.state.stat().st_ino)
        analysis, simulator = (binding(role, str(self.root / name / "guest.qcow2")) for role, name in (("1", "analysis"), ("2", "simulator")))
        storage = []
        for lab in (analysis, simulator):
            disk = Path(lab.disk_path)
            disk.parent.mkdir(mode=0o711)
            disk.write_bytes(b"registry tests use no image contents")
            info = disk.stat()
            storage.append(pin(lab, info.st_dev, info.st_ino, os.geteuid()))
        self.pair = replace(PAIR, analysis_binding=analysis, simulator_binding=simulator,
                            analysis_storage=storage[0], simulator_storage=storage[1])

    def test_real_registries_exclude_legacy_and_other_pair_roots(self):
        first = register_paired_state(self.pair, self.state, self.identity)
        self.assertEqual(first, register_paired_state(self.pair, self.state, self.identity))
        with self.assertRaisesRegex(ConfigurationError, "reserved for paired"):
            smoke_cli._prepare_state(self.state, recover=False)
        other = self.root / "other"
        other.mkdir(mode=0o700)
        identity = LogIdentity(other.stat().st_dev, other.stat().st_ino)
        with self.assertRaisesRegex(ConfigurationError, "different deployment or private state root"):
            smoke_cli._register_domain_state(self.pair.analysis_binding, "e" * 64, other, identity, registration="establish")
        with self.assertRaisesRegex(ConfigurationError, "quarantined"):
            register_paired_state(self.pair, other, identity)

    def test_bootstrap_flock_prevents_duplicate_coordinator(self):
        with smoke_cli._state_bootstrap_lock(self.state, self.identity):
            with self.assertRaises(LabBusy):
                register_paired_state(self.pair, self.state, self.identity)
            with self.assertRaises(LabBusy):
                smoke_cli._prepare_state(self.state, recover=False)
            self.assertFalse((self.state / "evidence").exists())
        self.assertEqual(register_paired_state(self.pair, self.state, self.identity).state_identity, self.identity)


if __name__ == "__main__":
    unittest.main()
