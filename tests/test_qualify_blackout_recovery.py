# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, Phase, RunCancelled, RunRecord, TerminalLifecycleRow
from chameleon.controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR, ControllerLifecycleEvidenceError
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
_ROWS = tuple(TerminalLifecycleRow(index, phase, _END if phase is Phase.FINISH else _START, None)
              for index, phase in enumerate(_PHASES, 1))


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
        different = BlackoutResumeFacts("f" * 32, _STATE, self.lab.sha256, HOST_BOOT, "2026-12-08T15:00:00Z", _IDENTITY)
        child = Mock()
        pipe = Mock()
        pipe.recv_bytes.return_value = RUN.encode("ascii")
        with (patch.object(qualification, "_worker", return_value=nullcontext((pipe, child))),
              patch.object(qualification, "observe_acknowledged_resume", return_value=different)):
            with self.assertRaisesRegex(qualification.QualificationError, "original durable run"):
                qualification._interrupt(job, self.lab)
        child.kill.assert_not_called()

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
            pipe.send_bytes.assert_called_once_with(RUN.encode("ascii"))

            pipe.reset_mock()
            runtime.return_value = replace(QEMU, start_ticks=QEMU.start_ticks + 1)
            with self.assertRaisesRegex(qualification.QualificationError, "admitted QEMU generation"):
                control.wait_for_shutdown(budget, on_running=sample)
            pipe.send_bytes.assert_not_called()

    def test_sealed_receipt_verification_requires_the_original_run_and_world(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = SmokeEvidenceStore(root)
            store.reserve(RUN, spec=self.spec, world=self.world, lab_binding_sha256=self.lab.sha256,
                          vm_uuid=BINDING.domain_uuid, snapshot_name=BINDING.snapshot_name,
                          baseline_sha256=BINDING.snapshot_xml_sha256, resource_capture=True)
            sample = observation(pid=GENERATION.pid, start=GENERATION.start_ticks)
            store.stage_resources(RUN, encode_qemu_resource_capture([(10, sample)], experiment_id=RUN))
            record = RunRecord(RUN, self.lab.lab_id, self.lab.sha256, self.spec,
                               "2026-12-08T15:00:00Z", "2026-12-08T15:00:01Z", Outcome.INTERRUPTED,
                               None, EvidenceStatus.PARTIAL, CleanupStatus.VERIFIED, False)
            manifest = store.publish(record).manifest
            resume = BlackoutResumeFacts(RUN, _STATE, self.lab.sha256, HOST_BOOT, manifest.run.started_at, _IDENTITY)
            result = qualification._verify_bundle(root, self.lab, self.spec, resume, {"record": asdict(record)})
            self.assertEqual((result["status"], result["event_count"]), ("partial", 1))
            self.assertEqual(result["lifecycle"], {"status": "not-selected", "phases": []})
            self.assertEqual(result["canonical_manifest_sha256"], sha256((root / RUN / "manifest.json").read_bytes()).hexdigest())
            with self.assertRaisesRegex(qualification.QualificationError, "Sealed evidence did not match"):
                qualification._verify_bundle(root, self.lab, self.spec, resume, {"record": asdict(replace(record, run_id="f" * 32))})
            other = replace(resume, identity=replace(_IDENTITY, process=replace(GENERATION, start_ticks=GENERATION.start_ticks + 1)))
            with self.assertRaisesRegex(qualification.QualificationError, "admitted generation"):
                qualification._verify_bundle(root, self.lab, self.spec, other, {"record": asdict(record)})

    def publish_modern(self, root, *, rows=_ROWS, guest_capture=False, resources=True):
        store = SmokeEvidenceStore(root, lifecycle_reader=lambda record, check: rows)
        store.reserve(RUN, spec=self.spec, world=self.world, lab_binding_sha256=self.lab.sha256,
                      vm_uuid=BINDING.domain_uuid, snapshot_name=BINDING.snapshot_name,
                      baseline_sha256=BINDING.snapshot_xml_sha256, resource_capture=True, lifecycle_capture=True)
        if resources:
            sample = observation(pid=GENERATION.pid, start=GENERATION.start_ticks)
            store.stage_resources(RUN, encode_qemu_resource_capture([(10, sample)], experiment_id=RUN))
        if guest_capture:
            store.stage_capture(RUN, capture(console()), interrupted=True)
        status = EvidenceStatus.PARTIAL if resources or guest_capture else EvidenceStatus.UNAVAILABLE
        record = RunRecord(RUN, self.lab.lab_id, self.lab.sha256, self.spec, _START, _END, Outcome.INTERRUPTED,
                           None, status, CleanupStatus.VERIFIED, False)
        manifest = store.publish(record).manifest
        resume = BlackoutResumeFacts(RUN, _STATE, self.lab.sha256, HOST_BOOT, _START, _IDENTITY)
        return resume, {"record": asdict(replace(record, evidence=manifest.evidence_status))}

    def test_modern_cut_replays_the_original_terminal_lifecycle_with_optional_resources(self) -> None:
        for resources in (True, False):
            with self.subTest(resources=resources), TemporaryDirectory() as directory:
                root = Path(directory)
                resume, response = self.publish_modern(root, resources=resources)
                result = qualification._verify_bundle(root, self.lab, self.spec, resume, response)
                self.assertEqual((result["status"], result["event_count"]), ("partial", len(_PHASES) + int(resources)))
                self.assertEqual(result["lifecycle"], {"status": "retained", "phases": list(_PHASES)})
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
                resume, response = self.publish_modern(root, rows=rows, guest_capture=guest_capture)
                with self.assertRaisesRegex(qualification.QualificationError, message):
                    qualification._verify_bundle(root, self.lab, self.spec, resume, response)

    def test_modern_cut_cannot_publish_with_a_conflicting_finish(self) -> None:
        rows = (*_ROWS[:-1], replace(_ROWS[-1], timestamp_utc=_START))
        with TemporaryDirectory() as directory, self.assertRaisesRegex(ControllerLifecycleEvidenceError, "cleanup boundary"):
            self.publish_modern(Path(directory), rows=rows)
