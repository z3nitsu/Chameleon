# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise managed Blackout quota recovery with a scripted provider and filesystem fault."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
import errno
from functools import partial
from hashlib import sha256
from pathlib import Path
import signal
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import controller_status, evidence, smoke_cli
from chameleon.console_capture import LogIdentity
from chameleon.controller import STORAGE_CAPACITY_EXHAUSTED, CleanupStatus, Controller, EvidenceStatus, Outcome, Phase
from chameleon.events import EventType
from chameleon.evidence_storage import EvidenceStoragePolicy
from chameleon.managed_evidence import PUBLICATION_DIRECTORY
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR
from chameleon.smoke_control import SmokeLab, SmokeLibvirtControl
from chameleon.smoke_evidence import _StagedCapture
from chameleon.smoke_journal import Mutation
import test_blackout_fault_integration as integration
import test_blackout_recovery_journal as fixtures
from test_evidence_quota_volume import POLICY
from test_libvirt_control import STORAGE
from test_smoke_evidence import console
from tools import qualify_blackout_quota as quota
from tools.blackout_quota_pressure import STAGING_FILE_LIMITS, fresh_volume_budget
from tools.evidence_quota_volume import QuotaExhaustion, QuotaSpace
from tools.qualify_blackout_recovery import QualificationError, _Baseline


def _identity(path):
    info = path.lstat()
    return LogIdentity(info.st_dev, info.st_ino)


def _files(path):
    return {file.name: file.read_bytes() for file in path.iterdir()}


class BlackoutQuotaIntegrationTests(unittest.TestCase):
    def setUp(self):
        mount = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = mount / "evidence"
        self.root.mkdir(mode=0o700)
        (self.root / ".chameleon-evidence").mkdir(mode=0o700)
        self.spool = self.root / ".blackout-smoke"
        self.policy = replace(
            POLICY, host_boot_id=fixtures.BOOT, directory_identity=_identity(mount),
            capacity_bytes=4 * 1024 * 1024, inode_capacity=256,
        )
        storage = EvidenceStoragePolicy(
            self.policy.directory + "/evidence", _identity(self.root),
            self.policy.capacity_bytes, self.policy.inode_capacity,
        )
        scenario = integration.BlackoutFaultIntegrationTests()
        self.addCleanup(scenario.doCleanups)
        # Bind the independent evidence policy before the fixture registers the deployment.
        with patch.object(fixtures, "SmokeLab", partial(SmokeLab, evidence_storage=storage)):
            scenario.setUp()
        self.scenario = scenario
        self.job = scenario.job
        self.provider = scenario.provider
        self.lab = scenario.case.lab
        marker = storage.claim_name(
            state_root=self.job.state, state_identity=self.job.state_identity, deployment_sha256=self.lab.sha256,
        )
        (self.root / ".chameleon-evidence" / marker).mkdir(mode=0o700)
        self.writes = []
        self.pending = None
        self.pressure = False

        # Translate the operator's mount and libvirt handles to the private test directories.
        available = self.policy.capacity_bytes // 2
        self.space_samples = [
            QuotaSpace(4096, available, 211), QuotaSpace(4096, 0, 210), QuotaSpace(4096, 0, 208),
            QuotaSpace(4096, available, 209), QuotaSpace(4096, available - 131072, 195),
        ]
        self.pressure_at_sample = []
        self.volume = SimpleNamespace(
            directory=self.root, directory_identity=storage.directory_identity, verify=self._verify_volume,
            exhausted=self._exhausted, space=self._sample,
            require_staging_space=Mock(return_value=QuotaSpace(4096, available + 65536, 215)),
        )
        binding = SimpleNamespace(root=self.root, verify=self._verify_volume)
        baseline = _Baseline(self.root, storage.directory_identity, STORAGE)
        self.enterContext(patch.object(quota, "_prepare_job", return_value=(self.lab, self.job, baseline)))
        self.enterContext(patch.object(quota, "_check_launch"))
        self.enterContext(patch.object(quota, "_verify_restored"))
        self.enterContext(patch.object(quota, "_load_mount_policy", return_value=self.policy))
        self.enterContext(patch.object(quota, "enrolled_qualification_volume", return_value=nullcontext(self.volume)))
        self.enterContext(patch.object(smoke_cli, "_require_linux"))
        self.enterContext(patch.object(smoke_cli, "load_smoke_lab", return_value=self.lab))
        self.enterContext(patch.object(smoke_cli, "_private_path", return_value=self.job.state))
        self.enterContext(patch.object(smoke_cli, "_read_operator_file", return_value=self.job.world_path.read_bytes()))
        self.binding = self.enterContext(
            patch.object(smoke_cli, "_bind_blackout_evidence", return_value=nullcontext(binding)),
        )
        self.enterContext(patch.object(controller_status, "observe_controller_lease", return_value=("not-observed", None)))
        initialize = SmokeLibvirtControl.__init__

        def connect(control, lab, journal):
            initialize(control, lab, journal, runner=self.provider.run, define=self.provider.define)

        self.enterContext(patch.object(SmokeLibvirtControl, "__init__", connect))
        code, result = smoke_cli.run_blackout_command(
            "run", lab_path=self.job.lab_path, state_path=self.job.state, world_path=self.job.world_path,
        )
        self.assertEqual((code, result["status"]), (0, "completed"))
        self.first = result["record"]["run_id"]
        self.first_process = self.provider.qemu
        self.provider.next_generation()
        self.original = _files(self.root / self.first)
        self.pin = sha256(self.original["manifest.json"]).hexdigest()
        # The second console is distinct and exceeds the scripted quota scenario's 32 KiB bound.
        self.scenario.transcript = b"scripted boot output\n" * 2048 + self.scenario.transcript

    def _verify_volume(self):
        self.assertEqual(_identity(self.root), self.lab.evidence_storage.directory_identity)

    def _sample(self):
        self.pressure_at_sample.append(self.pressure)
        return self.space_samples.pop(0)

    @contextmanager
    def _exhausted(self):
        self.assertFalse(self.pressure)
        operation, run_id = self.provider.writes[-1]
        self.assertEqual(operation, Mutation.RESET)
        self.assertNotEqual(run_id, self.first)
        self.assertIsNone(self.scenario.case.mutations.pending())
        self.provider_calls = (tuple(self.provider.writes), tuple(self.provider.read_calls))
        self.staged = _files(self.spool / run_id)
        self.assertEqual(set(self.staged), {"reservation.json", "console.stage", "resources.stage"})
        self.assertTrue(self.staged["console.stage"].endswith(self.scenario.transcript))

        def full(path, payload):
            self.assertEqual(self.pressure_at_sample, [False, True])
            self.writes.append(path)
            self.assertEqual(path, self.spool / PUBLICATION_DIRECTORY / run_id / "run.json")
            self.assertTrue(payload)
            # Creation can succeed before the first data block runs out.
            path.touch(mode=0o600, exist_ok=False)
            raise OSError(errno.ENOSPC, "scripted publication failure")

        self.pressure = True
        try:
            with patch.object(evidence, "_write_new", side_effect=full):
                yield QuotaExhaustion(errno.ENOSPC, self.policy.capacity_bytes // 2, self.policy.capacity_bytes)
            snapshot = controller_status.inspect_controller_status(self.job.state, run_id=run_id, include_history=True)
            self.assertEqual(snapshot.status, "publication-pending")
            self.pending = snapshot.record
            self.assertIs(self.pending.storage_capacity_failure, Phase.PUBLISH)
            self.assertTrue(self.pending.pending and self.pending.publication_pending)
            self.assertEqual(snapshot.history[-1].event.error, STORAGE_CAPACITY_EXHAUSTED)
            self.assertFalse((self.root / run_id).exists())
            self.assertEqual(self.original, _files(self.root / self.first))
            self.assertEqual(self.staged, _files(self.spool / run_id))
        finally:
            self.pressure = False

    def _qualify(self):
        return quota.qualify(
            self.job.lab_path, self.job.state, self.job.world_path, mount_policy_path=self.job.state / "mount.json",
            baseline_run_id=self.first, manifest_sha256=self.pin, operator_authorized=True,
        )

    def test_preflight_covers_the_reference_control_and_both_space_peaks(self):
        lengths = [len(data) for data in (*self.original.values(), *_files(self.spool / self.first).values())]
        self.assertEqual(len(lengths), 18)
        for block in (4096, 8192, 16384, 32768, 65536):
            with self.subTest(block=block):
                retained = sum((size + block - 1) // block * block for size in lengths)
                staged = sum((size + block - 1) // block * block for size in STAGING_FILE_LIMITS)
                self.assertEqual(fresh_volume_budget(block), retained + max(retained, staged + block))

    def test_pin_mismatch_and_unrelated_workspace_data_refuse_dispatch(self):
        with patch.object(quota, "run_blackout_command") as command:
            original = self.pin
            self.pin = "0" * 64
            with self.assertRaisesRegex(QualificationError, "control pin"):
                self._qualify()
            self.pin = original
            (self.root / "unrelated").write_bytes(b"private")
            with self.assertRaisesRegex(QualificationError, "unexpected"):
                self._qualify()
            command.assert_not_called()
        self.assertEqual(self.writes, [])

    def test_changed_mount_or_host_boot_refuses_dispatch(self):
        with patch.object(quota, "run_blackout_command") as command:
            with patch.object(quota, "_load_mount_policy", return_value=replace(self.policy, host_boot_id=fixtures.WRONG_BOOT)):
                with self.assertRaisesRegex(QualificationError, "host boot"):
                    self._qualify()
            self.volume.directory_identity = _identity(self.root.parent)
            with self.assertRaisesRegex(QualificationError, "registered Blackout evidence"):
                self._qualify()
            command.assert_not_called()

    def test_unrelated_journal_history_prevents_dispatch_before_the_second_run(self):
        case = self.scenario.case
        case._write(case.mutations_path, "INSERT INTO simulator_host_boots VALUES (?, ?)", fixtures.OTHER, fixtures.BOOT)
        with patch.object(quota, "run_blackout_command") as command, self.assertRaisesRegex(ValueError, "settled enrolled"):
            self._qualify()
        command.assert_not_called()
        self.volume.require_staging_space.assert_not_called()

    def test_empty_filesystem_cannot_hold_the_retained_control(self):
        before = tuple(self.provider.writes), tuple(self.provider.read_calls)
        self.volume.require_staging_space.return_value = replace(
            self.volume.require_staging_space.return_value, available_bytes=self.policy.capacity_bytes,
        )
        with self.assertRaisesRegex(ValueError, "control exceeds its measured capacity"):
            self._qualify()
        self.assertEqual((tuple(self.provider.writes), tuple(self.provider.read_calls)), before)
        self.assertEqual(self.writes, [])

    def test_missing_root_inode_rejects_the_trial_before_provider_operations(self):
        before = tuple(self.provider.writes), tuple(self.provider.read_calls)
        self.volume.require_staging_space.return_value = replace(
            self.volume.require_staging_space.return_value, available_inodes=self.policy.inode_capacity - 25,
        )
        with self.assertRaisesRegex(ValueError, "control exceeds its measured capacity"):
            self._qualify()
        self.assertEqual((tuple(self.provider.writes), tuple(self.provider.read_calls)), before)
        self.assertEqual(self.writes, [])
        self.assertEqual(_files(self.root / self.first), self.original)

    def test_staging_shortage_rejects_the_run_before_provider_operations(self):
        before = tuple(self.provider.writes)
        self.volume.require_staging_space.side_effect = ValueError("missing staging capacity")
        with self.assertRaisesRegex(ValueError, "missing staging capacity"):
            self._qualify()
        self.assertEqual(tuple(self.provider.writes), before)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.original, _files(self.root / self.first))

    def test_cancellation_after_factory_check_does_not_dispatch_the_guest(self):
        before = tuple(self.provider.writes)

        def cancel_after_measurement(*args, **kwargs):
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            return self.volume.require_staging_space.return_value

        self.volume.require_staging_space.side_effect = cancel_after_measurement
        with self.assertRaises(ValueError):
            self._qualify()
        self.assertEqual(tuple(self.provider.writes), before)
        self.assertEqual(self.writes, [])

    def test_cancellation_before_filler_keeps_normal_publication(self):
        check = quota._Session.check_baseline
        seen = []

        def cancel_after_observation(session, first):
            check(session, first)
            if not seen and self.provider.writes[-1][1] != self.first:
                seen.append(self.provider.writes[-1][1])
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)

        with patch.object(quota._Session, "check_baseline", cancel_after_observation), self.assertRaises(ValueError):
            self._qualify()
        self.assertEqual(len(seen), 1)
        self.assertEqual(self.writes, [])
        self.assertTrue(evidence.EvidenceBundle.open(self.root, seen[0]).verify())
        self.assertFalse(controller_status.inspect_controller_status(self.job.state, run_id=seen[0]).record.pending)

    def test_cancellation_after_filling_finishes_recovery_without_claiming_success(self):
        @contextmanager
        def cancel_under_pressure():
            with self._exhausted() as receipt:
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
                yield receipt

        self.volume.exhausted = cancel_under_pressure
        with self.assertRaisesRegex(QualificationError, "cancelled"):
            self._qualify()
        self.assertFalse(self.pressure)
        self.assertEqual(len(self.writes), 1)
        current = controller_status.inspect_controller_status(self.job.state, run_id=self.pending.run_id)
        self.assertEqual(current.status, "finished")
        self.assertFalse(current.record.pending)
        self.assertTrue(evidence.EvidenceBundle.open(self.root, self.pending.run_id).verify())

    def test_conflicting_exit_reports_publish_partial_evidence_without_pressure_or_retry(self):
        self.scenario.transcript = console(wrapper_exit=1)
        self.volume.exhausted = Mock(side_effect=AssertionError("pressure after unsuccessful run"))
        with patch.object(quota, "run_blackout_command", wraps=smoke_cli.run_blackout_command) as command:
            with self.assertRaisesRegex(QualificationError, "did not report ENOSPC"):
                self._qualify()
            command.assert_called_once()
        self.volume.exhausted.assert_not_called()
        run_id = self.provider.writes[-1][1]
        self.assertNotEqual(run_id, self.first)
        current = controller_status.inspect_controller_status(self.job.state, run_id=run_id)
        self.assertFalse(current.record.pending)
        self.assertIsNone(current.record.exit_code)
        self.assertIs(current.record.outcome, Outcome.FAILED)
        self.assertIs(current.record.evidence, EvidenceStatus.PARTIAL)
        self.assertTrue(evidence.EvidenceBundle.open(self.root, run_id).verify())

    def test_reused_generation_skips_pressure_but_preserves_publication(self):
        self._reject_unordered_start(self.first_process.start_ticks)

    def test_reversed_generation_skips_pressure_but_preserves_publication(self):
        self._reject_unordered_start(self.first_process.start_ticks - 1)

    def _reject_unordered_start(self, ticks):
        self.provider.qemu = replace(self.first_process, start_ticks=ticks)
        self.provider.generation = replace(self.provider.generation, start_ticks=ticks)
        self.volume.exhausted = Mock(side_effect=AssertionError("ambiguous second boot"))
        with self.assertRaisesRegex(QualificationError, "distinct QEMU generations"):
            self._qualify()
        self.volume.exhausted.assert_not_called()
        self.assertEqual(self.writes, [])
        self.assertEqual(self.original, _files(self.root / self.first))
        run_id = self.provider.writes[-1][1]
        self.assertNotEqual(run_id, self.first)
        current = controller_status.inspect_controller_status(self.job.state, run_id=run_id)
        self.assertFalse(current.record.publication_pending)
        self.assertIs(current.record.cleanup, CleanupStatus.VERIFIED)
        self.assertTrue(evidence.EvidenceBundle.open(self.root, run_id).verify())

    def test_allocation_error_alone_cannot_establish_a_publisher_failure(self):
        self.volume.exhausted = Mock(side_effect=OSError(errno.ENOSPC, "no filler"))
        with patch.object(quota, "run_blackout_command", wraps=smoke_cli.run_blackout_command) as command:
            with self.assertRaisesRegex(QualificationError, "did not report ENOSPC"):
                self._qualify()
            command.assert_called_once()
        run_id = self.provider.writes[-1][1]
        snapshot = controller_status.inspect_controller_status(self.job.state, run_id=run_id)
        self.assertTrue(snapshot.record.publication_pending)
        self.assertIs(snapshot.record.storage_capacity_failure, Phase.PUBLISH)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.original, _files(self.root / self.first))

    def test_noncanonical_control_metadata_refuses_launch_even_when_manifest_pin_matches(self):
        (self.root / self.first / "run.json").write_bytes(self.original["run.json"] + b"\n")
        control = evidence.EvidenceBundle.open(self.root, self.first)
        self.assertEqual(control.manifest.sha256, self.pin)
        control.verify()
        with patch.object(quota, "run_blackout_command") as command, self.assertRaises(QualificationError):
            self._qualify()
        command.assert_not_called()
        self.assertEqual(self.writes, [])

    def _replace_capture(self):
        # Keep a valid staging header and identical trace. Only the console prefix changed.
        stage = self.spool / self.pending.run_id / "console.stage"
        original = _StagedCapture.decode(stage.read_bytes())
        capture = replace(original.capture, data=b"S" + original.capture.data[1:])
        altered = replace(original, capture=capture).encoded()
        self.assertNotEqual(altered, self.staged["console.stage"])
        stage.write_bytes(altered)

    def test_replacement_before_acquiring_recovery_lease_never_seals_the_changed_capture(self):
        acquire = Controller._lease
        replacements = []

        @contextmanager
        def replace_before_lease(controller):
            if self.pending is not None:
                self._replace_capture()
                replacements.append(self.pending.run_id)
            with acquire(controller):
                yield

        with patch.object(Controller, "_lease", replace_before_lease), self.assertRaises(ValueError):
            self._qualify()
        self.assertEqual(replacements, [self.pending.run_id])
        self.assertFalse((self.root / self.pending.run_id).exists())
        snapshot = controller_status.inspect_controller_status(self.job.state, run_id=self.pending.run_id)
        self.assertEqual(snapshot.record, self.pending)
        self.assertEqual(snapshot.latest_event.error, STORAGE_CAPACITY_EXHAUSTED)
        self.assertEqual(self.provider_calls, (tuple(self.provider.writes), tuple(self.provider.read_calls)))

    def test_recovery_refuses_reencoded_console_after_pressure_is_released(self):
        @contextmanager
        def change_capture():
            with self._exhausted() as receipt:
                yield receipt
            self._replace_capture()

        self.volume.exhausted = change_capture
        with patch.object(quota, "run_blackout_command", wraps=smoke_cli.run_blackout_command) as command:
            with self.assertRaises(QualificationError):
                self._qualify()
        command.assert_called_once()
        self.assertFalse(self.pressure)
        snapshot = controller_status.inspect_controller_status(self.job.state, run_id=self.pending.run_id)
        self.assertEqual(snapshot.record, self.pending)
        self.assertEqual(snapshot.latest_event.error, STORAGE_CAPACITY_EXHAUSTED)
        self.assertFalse((self.root / self.pending.run_id).exists())
        self.assertEqual(_files(self.root / self.first), self.original)
        self.assertEqual(self.provider_calls, (tuple(self.provider.writes), tuple(self.provider.read_calls)))

    def test_unverified_filler_charge_refuses_publication_before_the_first_write(self):
        self.space_samples[1] = replace(self.space_samples[1], available_inodes=self.space_samples[0].available_inodes)
        with self.assertRaisesRegex(QualificationError, "did not report ENOSPC"):
            self._qualify()
        self.assertEqual(self.pressure_at_sample, [False, True])
        self.assertFalse(self.pressure)
        self.assertEqual(self.writes, [])
        run_id = self.provider.writes[-1][1]
        record = controller_status.inspect_controller_status(self.job.state, run_id=run_id).record
        self.assertTrue(record.publication_pending)
        self.assertIsNone(record.storage_capacity_failure)
        self.assertEqual(self.original, _files(self.root / self.first))

    def test_unaccounted_inode_return_leaves_publication_pending_without_retry(self):
        self.space_samples[2] = replace(self.space_samples[2], available_inodes=4)
        with self.assertRaisesRegex(QualificationError, "released filler"):
            self._qualify()
        self.assertEqual(self.pressure_at_sample, [False, True, True, False])
        self.assertFalse(self.pressure)
        current = controller_status.inspect_controller_status(self.job.state, run_id=self.pending.run_id)
        self.assertEqual(current.record, self.pending)
        self.assertEqual(current.latest_event.error, STORAGE_CAPACITY_EXHAUSTED)
        self.assertEqual(self.provider_calls, (tuple(self.provider.writes), tuple(self.provider.read_calls)))

    def test_unaccounted_blocks_after_release_leave_original_publication_pending(self):
        released = self.space_samples[3]
        self.space_samples[3] = replace(released, available_bytes=released.available_bytes - released.block_bytes)
        with self.assertRaisesRegex(QualificationError, "released filler"):
            self._qualify()
        self.assertEqual(self.pressure_at_sample, [False, True, True, False])
        self.assertFalse(self.pressure)
        current = controller_status.inspect_controller_status(self.job.state, run_id=self.pending.run_id)
        self.assertEqual(current.record, self.pending)
        self.assertEqual(self.original, _files(self.root / self.first))
        self.assertFalse((self.root / self.pending.run_id).exists())

    def test_missing_recovery_growth_cannot_establish_a_passing_measurement(self):
        self.space_samples[-1] = self.space_samples[3]
        with self.assertRaisesRegex(QualificationError, "storage measurement"):
            self._qualify()
        self.assertTrue(evidence.EvidenceBundle.open(self.root, self.pending.run_id).verify())
        self.assertEqual(self.provider_calls, (tuple(self.provider.writes), tuple(self.provider.read_calls)))

    def test_same_run_recovery_after_unwritable_bundle_preserves_staged_and_baseline_bytes(self):
        with patch.object(quota, "run_blackout_command", wraps=smoke_cli.run_blackout_command) as command:
            report = self._qualify()
        self.assertFalse(self.pressure)
        self.assertEqual(len(self.writes), 1)
        self.assertFalse(self.writes[0].parent.exists())
        self.assertTrue(report["ok"])
        self.assertEqual(report["scope"], "native-blackout-evidence-quota")
        self.assertEqual(report["schema_version"], 3)
        self.assertEqual(report["deployment_sha256"], self.lab.sha256)
        self.assertRegex(report["journal_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(report["mount_policy_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            report["baseline_inputs"]["console_sha256"], sha256(self.original["artifact-smoke-console.raw"]).hexdigest(),
        )
        self.assertEqual(report["publication_errno"], errno.ENOSPC)
        self.assertEqual(report["baseline_run_id"], self.first)
        self.assertEqual(report["baseline_manifest_sha256"], self.pin)
        self.assertIs(report["publication_pending"], False)
        self.assertEqual(report["provider_mutations_during_recovery"], 0)
        self.assertEqual(report["filesystem"]["errno"], errno.ENOSPC)
        self.assertEqual(self.pressure_at_sample, [False, True, True, False, False])
        self.assertEqual(report["filesystem"]["filler_inode_charge"], 1)
        self.assertEqual(report["filesystem"]["retained_growth_bytes"], 196608)
        self.assertEqual(report["filesystem"]["retained_growth_inodes"], 20)
        samples = report["filesystem"]["samples"]
        self.assertEqual(set(samples), {"baseline", "staged", "filled", "full", "released", "recovered"})
        self.assertEqual(samples["filled"], {"block_bytes": 4096, "available_bytes": 0, "available_inodes": 210})
        self.assertEqual(samples["full"], {"block_bytes": 4096, "available_bytes": 0, "available_inodes": 208})
        self.assertEqual(samples["staged"]["available_bytes"], report["filesystem"]["bytes_written"])
        self.assertEqual(samples["released"]["available_bytes"], samples["staged"]["available_bytes"])
        self.assertEqual(report["inputs"]["console_sha256"], sha256(self.scenario.transcript).hexdigest())
        self.assertEqual(report["inputs"]["resources_sha256"], sha256(self.staged["resources.stage"]).hexdigest())
        run_id = self.pending.run_id
        self.assertEqual(report["recovered_run_id"], run_id)
        start, retry = command.call_args_list
        self.assertEqual((start.args, retry.args), (("run",), ("recover",)))
        self.assertEqual(retry.kwargs["expected_run_id"], run_id)
        self.assertEqual(retry.kwargs["expected_publication"], self.pending)
        self.assertEqual([call.kwargs["allow_new"] for call in self.binding.call_args_list], [True, False, False])
        self.assertEqual(self.provider_calls, (tuple(self.provider.writes), tuple(self.provider.read_calls)))
        self.assertEqual(self.scenario.reads.call_count, 2)
        self.assertEqual(_files(self.root / self.first), self.original)
        self.assertEqual(_files(self.spool / run_id), self.staged)

        final = controller_status.inspect_controller_status(self.job.state, run_id=run_id, include_history=True)
        self.assertEqual(final.record, replace(
            self.pending, pending=False, publication_pending=False, storage_capacity_failure=None,
        ))
        self.assertEqual([(row.event.phase, row.event.error) for row in final.history[-4:]], [
            (Phase.PUBLISH, None), (Phase.PUBLISH, STORAGE_CAPACITY_EXHAUSTED),
            (Phase.RECOVER, None), (Phase.PUBLISH, None),
        ])
        bundle = evidence.EvidenceBundle.open(self.root, run_id)
        self.assertEqual(bundle.manifest.sha256, report["recovered_manifest_sha256"])
        self.assertEqual(
            (bundle.manifest.outcome, bundle.manifest.exit_code, bundle.manifest.cleanup, bundle.manifest.evidence_status),
            (Outcome.COMPLETED, 0, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE),
        )
        events = bundle.verify()
        self.assertEqual(len(events), 21)
        self.assertEqual(sum(event.event_type is EventType.RESOURCE_SAMPLE for event in events), 1)
        self.assertEqual(sum(event.event_type is EventType.LIFECYCLE for event in events), 12)
        with bundle.open_artifact(QEMU_RESOURCE_COLLECTOR.id) as resource:
            self.assertEqual(resource.read(), self.staged["resources.stage"])
        with bundle.open_artifact("smoke-console") as console:
            self.assertEqual(console.read(), self.scenario.transcript)
