# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from chameleon.blackout_observation_evidence import verify_blackout_observations
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, Phase, RunCancelled, RunRecord, TerminalLifecycleRow
from chameleon.controller_lifecycle_evidence import (
    CONTROLLER_LIFECYCLE_COLLECTOR, ControllerLifecycleEvidenceError, encode_controller_lifecycle,
)
from chameleon.evidence import EvidenceBundle
from chameleon.qemu_resource_capture import encode_qemu_resource_capture
from chameleon.smoke_backend import smoke_run_spec
from chameleon.smoke_control import SmokeLab
from chameleon.smoke_evidence import SmokeEvidenceStore
from chameleon.smoke_journal import SmokeRunIdentity
from chameleon.worlds import load_world
from tools import qualify_blackout_recovery as qualification
from tools.blackout_recovery_journal import BlackoutResumeFacts
from test_qemu_resource_capture import observation
from test_smoke_control import BINDING, BOOT_POLICY, DOMAIN_XML, ENROLLED, GENERATION, HOST_BOOT, POLICY, QEMU, RUN
from test_smoke_evidence import WORLD, capture, console


_STATE = LogIdentity(1, 2)
_IDENTITY = SmokeRunIdentity(LogIdentity(1, 5), LogIdentity(1, 4), "a" * 64, GENERATION)
_START = "2026-12-08T15:00:00+00:00"
_END = "2026-12-08T15:00:01+00:00"
_PHASES = (
    Phase.VALIDATE, Phase.VERIFY_IDLE, Phase.RESTORE, Phase.APPLY_WORLD, Phase.PREPARE_COLLECTION,
    Phase.VERIFY_LIVE, Phase.EXECUTE, Phase.RECOVER, Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH,
)
_ROWS = tuple(TerminalLifecycleRow(index * 2, phase, _END if phase is Phase.FINISH else _START, None)
              for index, phase in enumerate(_PHASES, 1))
_EXECUTION_ROWS = _ROWS[:_PHASES.index(Phase.RECOVER)]
_JOURNAL_DIGEST = sha256(encode_controller_lifecycle(_ROWS, run_id=RUN)).hexdigest()


def _waiting_child(pipe):
    with pipe:
        pipe.send_bytes(RUN.encode("ascii"))
        if not pipe.poll(10):
            raise AssertionError("the owner did not close the test pipe")


class BlackoutRecoveryQualificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lab = SmokeLab("blackout-lab", BINDING, POLICY, DOMAIN_XML, BOOT_POLICY, ENROLLED.qemu_policy, ENROLLED.log_policy)
        self.world = load_world(WORLD)
        self.spec = smoke_run_spec(self.world)

    def test_qualification_requires_explicit_operator_authorization(self) -> None:
        with patch.object(qualification, "load_smoke_lab") as load, patch("sys.stdout", new_callable=StringIO):
            code = qualification.main(["--lab", "lab.json", "--state", "state", "--world", "world.json"])
        self.assertEqual(code, 1)
        load.assert_not_called()

    def test_worker_uses_one_owned_child_with_a_bounded_pipe_message(self) -> None:
        with qualification._worker(_waiting_child) as (pipe, child):
            self.assertEqual(qualification._receive(pipe, 32, 15, "test child did not park"), RUN.encode("ascii"))
            self.assertTrue(child.is_alive())
            pipe.close()
            child.join(5)
            self.assertEqual(child.exitcode, 0)

    def test_mismatched_durable_run_cannot_authorize_termination(self) -> None:
        job = qualification._Job(Path("lab.json"), Path("state"), WORLD, self.lab.sha256, self.spec, _STATE, HOST_BOOT)
        different = BlackoutResumeFacts(
            "f" * 32, _STATE, self.lab.sha256, HOST_BOOT, "2026-12-08T15:00:00Z", _IDENTITY, _EXECUTION_ROWS,
        )
        child = Mock()
        pipe = Mock()
        pipe.recv_bytes.return_value = RUN.encode("ascii") + (qualification.monotonic_ns() + 5_000_000_000).to_bytes(8, "big")
        with (patch.object(qualification, "_worker", return_value=nullcontext((pipe, child))),
              patch.object(qualification, "observe_acknowledged_resume", return_value=different)):
            with self.assertRaisesRegex(qualification.QualificationError, "original durable run"):
                qualification._interrupt(job, self.lab)
        child.kill.assert_not_called()

    def test_stale_worker_notice_cannot_trigger_interruption(self) -> None:
        job = qualification._Job(Path("lab.json"), Path("state"), WORLD, self.lab.sha256, self.spec, _STATE, HOST_BOOT)
        pipe, child = Mock(), Mock()
        pipe.recv_bytes.return_value = RUN.encode("ascii") + qualification.monotonic_ns().to_bytes(8, "big")
        with (patch.object(qualification, "_worker", return_value=nullcontext((pipe, child))),
              patch.object(qualification, "observe_acknowledged_resume") as observe,
              self.assertRaisesRegex(qualification.QualificationError, "current running cut")):
            qualification._interrupt(job, self.lab)
        observe.assert_not_called()
        child.kill.assert_not_called()

    def test_supervisor_cancellation_while_waiting_does_not_authorize_kill(self) -> None:
        job = qualification._Job(Path("lab.json"), Path("state"), WORLD, self.lab.sha256, self.spec, _STATE, HOST_BOOT)
        pipe, child = Mock(), Mock()
        pipe.poll.return_value = False
        with (patch.object(qualification, "_worker", return_value=nullcontext((pipe, child))),
              self.assertRaisesRegex(qualification.QualificationError, "cancellation")):
            qualification._interrupt(job, self.lab, cancelled=Mock(side_effect=[False, True]))
        child.kill.assert_not_called()

    def test_failure_to_reread_after_confirmed_death_still_attempts_pinned_recovery(self) -> None:
        job = qualification._Job(Path("lab.json"), Path("state"), WORLD, self.lab.sha256, self.spec, _STATE, HOST_BOOT)
        resume = BlackoutResumeFacts(RUN, _STATE, self.lab.sha256, HOST_BOOT, _START, _IDENTITY, _EXECUTION_ROWS)
        with (patch.object(qualification, "_prepare_job", return_value=(self.lab, job, Mock())),
              patch.object(qualification, "_interrupt", return_value=resume),
              patch.object(qualification, "observe_acknowledged_resume", side_effect=OSError("unavailable")),
              patch.object(qualification, "_recover") as recover, self.assertRaisesRegex(OSError, "unavailable")):
            qualification.qualify(job.lab_path, job.state, job.world_path, operator_authorized=True)
        recover.assert_called_once_with(job, RUN)

    def test_live_cut_checks_the_owned_generation_before_notifying_the_parent(self) -> None:
        journal = Mock(deployment_sha256=self.lab.sha256)
        journal.identity.return_value = _IDENTITY
        journal.acknowledged.return_value = True
        pipe = Mock()
        control = qualification._InterruptedControl(self.lab, journal, pipe)
        sample = Mock()
        budget = Budget(RUN, qualification.monotonic() + 5)
        with (patch.object(control, "_require_current_boot"),
              patch.object(control, "_status", return_value=(b"running (unpaused)", QEMU.domain_name, QEMU.active_id)),
              patch.object(control, "_inactive", return_value=b"reviewed inactive XML"),
              patch.object(control, "_check_owned_profile"),
              patch.object(control, "_active_runtime", return_value=QEMU) as runtime):
            with self.assertRaises(RunCancelled):
                control.wait_for_shutdown(budget, on_running=sample)
            sample.assert_called_once_with(GENERATION)
            pipe.send_bytes.assert_called_once()
            notice, = pipe.send_bytes.call_args.args
            self.assertEqual((len(notice), notice[:32]), (40, RUN.encode("ascii")))
            self.assertGreater(int.from_bytes(notice[32:], "big"), qualification.monotonic_ns())
            pipe.poll.assert_called_once_with(qualification._CUT_SECONDS + qualification._REAP_SECONDS)

            pipe.reset_mock()
            runtime.return_value = replace(QEMU, start_ticks=QEMU.start_ticks + 1)
            with self.assertRaisesRegex(qualification.QualificationError, "admitted QEMU generation"):
                control.wait_for_shutdown(budget, on_running=sample)
            pipe.send_bytes.assert_not_called()

    def publish_recovery(self, root, *, rows=_ROWS, guest_capture=False, resources=True, profile=(True, True)):
        store = SmokeEvidenceStore(root, lifecycle_reader=lambda record, check: rows)
        store.reserve(RUN, spec=self.spec, world=self.world, lab_binding_sha256=self.lab.sha256,
                      vm_uuid=BINDING.domain_uuid, snapshot_name=BINDING.snapshot_name,
                      baseline_sha256=BINDING.snapshot_xml_sha256, resource_capture=profile[0], lifecycle_capture=profile[1])
        if resources:
            sample = observation(pid=GENERATION.pid, start=GENERATION.start_ticks)
            store.stage_resources(RUN, encode_qemu_resource_capture([(10, sample)], experiment_id=RUN))
        if guest_capture:
            store.stage_capture(RUN, capture(console()), interrupted=True)
        status = EvidenceStatus.PARTIAL if resources or guest_capture else EvidenceStatus.UNAVAILABLE
        record = RunRecord(RUN, self.lab.lab_id, self.lab.sha256, self.spec, _START, _END, Outcome.INTERRUPTED,
                           None, status, CleanupStatus.VERIFIED, False)
        manifest = store.publish(record).manifest
        resume = BlackoutResumeFacts(RUN, _STATE, self.lab.sha256, HOST_BOOT, _START, _IDENTITY, _EXECUTION_ROWS)
        return resume, {"record": asdict(replace(record, evidence=manifest.evidence_status))}

    def _verify(self, root, resume, response):
        return qualification._verify_bundle(root, self.lab, self.spec, resume, response, lifecycle_sha256=_JOURNAL_DIGEST)

    def test_sealed_receipt_verification_requires_the_original_run_and_generation(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            resume, response = self.publish_recovery(root)
            result = self._verify(root, resume, response)
            self.assertEqual(result["canonical_manifest_sha256"], sha256((root / RUN / "manifest.json").read_bytes()).hexdigest())
            for changes in ({"run_id": "f" * 32}, {"lab_id": "other-lab"}):
                with self.subTest(changes=changes), self.assertRaisesRegex(qualification.QualificationError, "Sealed evidence"):
                    self._verify(root, resume, {"record": response["record"] | changes})
            other = replace(resume, identity=replace(_IDENTITY, process=replace(GENERATION, start_ticks=GENERATION.start_ticks + 1)))
            with self.assertRaisesRegex(qualification.QualificationError, "admitted generation"):
                self._verify(root, other, response)

    def test_historical_profiles_remain_readable_but_cannot_qualify_a_new_recovery(self) -> None:
        for profile in ((True, False), (False, True)):
            with self.subTest(profile=profile), TemporaryDirectory() as directory:
                root = Path(directory)
                resume, response = self.publish_recovery(root, resources=profile[0], profile=profile)
                bundle = EvidenceBundle.open(root, RUN)
                report = verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256)
                self.assertEqual(report["evidence_status"], "partial")
                self.assertEqual(len(bundle.verify()), 1 if profile[0] else len(_PHASES))
                with self.assertRaisesRegex(qualification.QualificationError, "Sealed evidence did not match"):
                    self._verify(root, resume, response)

    def test_resealed_lifecycle_must_match_intermediate_journal_timestamps_and_sequences(self) -> None:
        original = Path(self.enterContext(TemporaryDirectory()))
        self.publish_recovery(original)
        original_digest = EvidenceBundle.open(original, RUN).manifest.sha256
        for change, idle in (
            ("timestamp", replace(_ROWS[-2], timestamp_utc="2026-12-08T15:00:00.500000+00:00")),
            ("sequence", replace(_ROWS[-2], sequence=_ROWS[-2].sequence + 1)),
        ):
            with self.subTest(change=change), TemporaryDirectory() as directory:
                root = Path(directory)
                resume, response = self.publish_recovery(root, rows=(*_ROWS[:-2], idle, _ROWS[-1]))
                bundle = EvidenceBundle.open(root, RUN)
                self.assertNotEqual(bundle.manifest.sha256, original_digest)
                verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256)
                with self.assertRaisesRegex(qualification.QualificationError, "original recovered cut"):
                    self._verify(root, resume, response)

    def test_modern_cut_replays_the_original_terminal_lifecycle_with_optional_resources(self) -> None:
        for resources in (True, False):
            with self.subTest(resources=resources), TemporaryDirectory() as directory:
                root = Path(directory)
                resume, response = self.publish_recovery(root, resources=resources)
                result = self._verify(root, resume, response)
                self.assertEqual((result["status"], result["event_count"]), ("partial", len(_PHASES) + int(resources)))
                self.assertEqual(result["lifecycle"], {
                    "status": "retained", "phases": list(_PHASES), "journal_export_sha256": _JOURNAL_DIGEST,
                })
                artifacts = {item["id"] for item in result["retained_artifacts"]}
                self.assertIn(CONTROLLER_LIFECYCLE_COLLECTOR.id, artifacts)
                self.assertEqual(len(artifacts), 1 + int(resources))

    def test_modern_cut_refuses_missing_or_different_lifecycle_and_guest_evidence(self) -> None:
        for rows, guest_capture, message in (
            (None, False, "original recovered cut"),
            (tuple(row for row in _ROWS if row.phase is not Phase.RECOVER), False, "original recovered cut"),
            (_ROWS, True, "unexpected raw evidence"),
        ):
            with self.subTest(rows=rows, guest_capture=guest_capture), TemporaryDirectory() as directory:
                root = Path(directory)
                resume, response = self.publish_recovery(root, rows=rows, guest_capture=guest_capture)
                with self.assertRaisesRegex(qualification.QualificationError, message):
                    self._verify(root, resume, response)

    def test_modern_cut_cannot_publish_with_a_conflicting_finish(self) -> None:
        rows = (*_ROWS[:-1], replace(_ROWS[-1], timestamp_utc=_START))
        with TemporaryDirectory() as directory, self.assertRaisesRegex(ControllerLifecycleEvidenceError, "cleanup boundary"):
            self.publish_recovery(Path(directory), rows=rows)
