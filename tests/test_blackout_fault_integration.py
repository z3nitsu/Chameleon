# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise fault qualification with a scripted hypervisor and real controller journals."""

from dataclasses import replace
from hashlib import sha256
import os
from pathlib import PurePosixPath
import sqlite3
import sys
import unittest
from unittest.mock import patch

from chameleon import (
    console_capture, controller_status, libvirt_control, smoke_admission, smoke_backend,
    smoke_control, smoke_definition, smoke_resource_sampling,
)
from chameleon.console_capture import CaptureEnd, LogIdentity
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome, RecoveryRequired
from chameleon.evidence import EvidenceBundle
from chameleon.replay import ReplayError, prepare_replay
from chameleon.smoke_cli import _record_result
from chameleon.smoke_definition import _recover_probe_console
from chameleon.smoke_evidence import SmokeEvidenceStore
from chameleon.smoke_journal import Mutation, SmokeJournal
from chameleon.worlds import load_world
import test_blackout_recovery_journal as fixtures
from test_libvirt_control import STORAGE
from test_smoke_control import (
    BOOT, BOOT_POLICY, DIRECTORY_ID, DOMAIN_XML, GENERATION, LOGGER, OUTPUT_ID, _ScriptedProvider,
)
from test_smoke_definition import policy as boot_policy
from test_smoke_evidence import WORLD, console
from test_smoke_process_recovery import _prepare_definition
from test_qemu_resource_capture import observation
from tools import qualify_blackout_fault as qualification
from tools.blackout_recovery_journal import BlackoutJournalError, verify_fault_journals
from tools.qualify_blackout_recovery import QualificationError, _Job


class _ObservedJournal(SmokeJournal):
    """Keep the SQLite failure code before the controller records its public error class."""

    failure = None

    def begin(self, run_id, operation):
        try:
            return super().begin(run_id, operation)
        except sqlite3.OperationalError as exc:
            self.failure = run_id, operation, exc.sqlite_errorcode
            raise


class BlackoutFaultIntegrationTests(unittest.TestCase):
    def setUp(self):
        case = fixtures.BlackoutRecoveryJournalTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case
        self.job = _Job(
            case.state / "lab.json", case.state, WORLD, case.lab.sha256, case.spec, case.identity, fixtures.BOOT,
        )
        self.root = case.state / "evidence"
        self.root.mkdir(mode=0o700)
        self.provider = _ScriptedProvider(self, case.mutations)
        self.transcript = console()
        self.output = case.disk / "console.log"
        self.output.touch(mode=0o600)
        info = self.output.lstat()
        self.output_identity = LogIdentity(info.st_dev, info.st_ino)

        self.enterContext(patch.object(libvirt_control, "inspect_storage", return_value=STORAGE))
        self.enterContext(patch.object(smoke_control, "prepare_smoke_definition", side_effect=_prepare_definition))
        self.enterContext(patch.object(smoke_control, "read_host_boot_id", return_value=self.job.host_boot))
        for module in (smoke_control, smoke_admission):
            self.enterContext(patch.object(module, "inspect_virtlogd", return_value=LOGGER))
            self.enterContext(patch.object(module, "inspect_qemu_runtime", side_effect=self.provider.runtime))
        self.enterContext(patch.object(smoke_admission, "inspect_paused_boot_artifacts", return_value=BOOT))
        self.enterContext(patch.object(smoke_admission, "verify_empty_console"))
        self.enterContext(patch.object(smoke_resource_sampling, "inspect_qemu_resources", side_effect=self._observe_guest))
        self.reads = self.enterContext(
            patch.object(smoke_definition, "_recover_probe_console", side_effect=self._read_log),
        )

    def _observe_guest(self, *, pid, start_ticks):
        expected = self.provider.generation
        self.assertEqual((pid, start_ticks), (expected.pid, expected.start_ticks))
        self.assertEqual(self.provider.reason, b"running (unpaused)")
        self.output.write_bytes(self.transcript)
        self.provider.reason = b"shut off (shutdown)"
        return observation(pid=pid, start=start_ticks)

    def _read_log(self, policy, path, *, expected_identity, directory_identity, max_bytes):
        # Translate the scripted provider's file identities into the test directory.
        operation, run_id = self.provider.writes[-1]
        self.assertIs(operation, Mutation.RESUME)
        self.assertEqual(self.provider.reason, b"shut off (shutdown)")
        self.assertEqual((expected_identity, directory_identity), (OUTPUT_ID, DIRECTORY_ID))
        expected_path = PurePosixPath(smoke_definition.smoke_console_path(BOOT_POLICY, run_id))
        self.assertEqual((policy, path), (BOOT_POLICY, expected_path))
        if sys.platform == "linux":
            info = self.output.parent.lstat()
            captured = _recover_probe_console(
                boot_policy(self.output.parent.as_posix(), os.geteuid()), PurePosixPath(self.output),
                expected_identity=self.output_identity, directory_identity=LogIdentity(info.st_dev, info.st_ino),
                max_bytes=max_bytes,
            )
        else:
            # Use the portable bounded file reader where Linux directory descriptors are unavailable.
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
            with patch.object(console_capture, "_open_flags", return_value=flags):
                captured = console_capture.read_console_log(
                    self.output, expected_identity=self.output_identity, max_bytes=max_bytes,
                )
        return replace(captured, identity=expected_identity)

    def _controller(self, control):
        case = self.case
        store = SmokeEvidenceStore(
            self.root, lifecycle_reader=lambda record, check: controller.terminal_lifecycle(record, check),
        )
        backend = smoke_backend.SmokeBackend(
            control, store, load_world(WORLD), resource_capture=True, lifecycle_capture=True,
        )
        controller = Controller(case.controller_path, case.lab.lab_id, backend, lab_binding_sha256=case.lab.sha256,
                                publisher=store)
        return controller

    def _run(self, fault):
        case = self.case
        self.journal = _ObservedJournal(case.mutations_path, deployment_sha256=case.lab.sha256)
        self.control = qualification._FaultControl(
            case.lab, self.journal, self.job, fault, runner=self.provider.run, define=self.provider.define,
        )
        controller = self._controller(self.control)
        record = controller.run(case.spec)
        self.assertIs(record.outcome, Outcome.FAILED)
        self.assertIsNotNone(self.control.receipt)
        self.assertEqual(self.control.receipt.run_id, record.run_id)
        self.assertEqual(self.control.receipt.identity.process, GENERATION)
        self.assertIsNotNone(self.control.capture_proof)
        self.reads.assert_called_once()
        return controller, record

    def _facts(self, record, fault):
        return verify_fault_journals(
            self.case.state, self.case.lab, record.run_id,
            fault=fault, spec=self.case.spec, resume=self.control.receipt,
        )

    def _verify(self, record, fault):
        case = self.case
        self.assertIs(record.outcome, Outcome.FAILED)
        self.assertIs(record.cleanup, CleanupStatus.VERIFIED)
        self.assertFalse(record.pending or record.publication_pending)
        self.assertIsNone(case.mutations.pending())
        self.assertEqual(self.provider.inactive, DOMAIN_XML)
        operations = (*fixtures.STARTUP, Mutation.DEFINE_BLANK, Mutation.RESET)
        self.assertEqual(self.provider.writes, [(operation, record.run_id) for operation in operations])
        self.reads.assert_called_once()
        recovered = fault == "reset-contention"
        code, response = _record_result(record, recover=recovered)
        self.assertEqual(code, 0 if recovered else 1)
        facts = self._facts(record, fault)
        self.assertFalse(facts.stop_acknowledged)
        args = (self.root, case.lab, case.spec, self.control.receipt, response)
        proof = self.control.capture_proof
        report = qualification._verify_fault_bundle(*args, facts=facts, fault=fault, capture=proof)
        manifest = EvidenceBundle.open(self.root, record.run_id).manifest
        self.assertEqual(report["canonical_manifest_sha256"], manifest.sha256)
        self.assertEqual(report["journal_export_sha256"], facts.lifecycle_sha256)
        self.assertEqual(report["guest_coverage"], "complete" if recovered else "unavailable")
        self.assertTrue(report["replay_refused"])
        with self.assertRaises(QualificationError):
            qualification._verify_fault_bundle(*args, facts=facts, fault=fault, capture=replace(proof, sha256="0" * 64))
        with self.assertRaisesRegex(ReplayError, "completed source"):
            prepare_replay(self.root, record.run_id, manifest_sha256=manifest.sha256)

    def test_one_byte_capture_fails_execution_and_publishes_partial_evidence_after_cleanup(self):
        fault = "console-overflow"
        _, record = self._run(fault)
        self.assertFalse(self.control.contended)
        self.assertIsNone(self.journal.failure)
        self.assertEqual((record.exit_code, record.evidence), (None, EvidenceStatus.PARTIAL))
        self.assertEqual(self.control.capture_proof, qualification._CaptureProof(
            CaptureEnd.OVERFLOW, len(self.transcript), 1, sha256(self.transcript[:1]).hexdigest(),
        ))
        self._verify(record, fault)

    def test_incomplete_transcript_does_not_trigger_contention_or_delay_ordinary_cleanup(self):
        self.transcript = b"incomplete transcript\n"
        _, record = self._run("reset-contention")
        self.assertFalse(self.control.contended)
        self.assertIsNone(self.journal.failure)
        self.assertIs(record.cleanup, CleanupStatus.VERIFIED)
        self.assertFalse(record.pending or record.publication_pending)
        self.assertEqual(self.provider.inactive, DOMAIN_XML)
        self.assertIsNone(self.case.mutations.pending())
        with self.assertRaises(BlackoutJournalError):
            self._facts(record, "reset-contention")

    def test_sqlite_writer_contention_quarantines_reset_until_same_run_recovery(self):
        fault = "reset-contention"
        controller, first = self._run(fault)
        case = self.case
        self.assertTrue(self.control.contended)
        self.assertEqual(self.journal.failure, (first.run_id, Mutation.DEFINE_BLANK, sqlite3.SQLITE_BUSY))
        self.assertEqual(self.control.capture_proof, qualification._CaptureProof(
            CaptureEnd.EOF, len(self.transcript), len(self.transcript), sha256(self.transcript).hexdigest(),
        ))
        self.assertTrue(first.recovery_required and first.publication_pending)
        self.assertEqual(
            (first.cleanup, first.exit_code, first.evidence), (CleanupStatus.FAILED, 0, EvidenceStatus.COMPLETE),
        )
        self.assertEqual(self.provider.writes, [(operation, first.run_id) for operation in fixtures.STARTUP])
        self.assertIsNone(case.mutations.pending())
        self.assertNotEqual(self.provider.inactive, DOMAIN_XML)
        with self.assertRaisesRegex(BlackoutJournalError, "pending"):
            self._facts(first, fault)
        with self.assertRaises(RecoveryRequired):
            controller.run(case.spec)
        code, response = _record_result(first, recover=False)
        args = self.job, self.control.receipt, code, response
        with patch.object(controller_status, "observe_controller_lease", return_value=("unavailable", None)):
            with self.assertRaises(QualificationError):
                qualification._verify_quarantine(*args)
        with patch.object(controller_status, "observe_controller_lease", return_value=("not-observed", None)):
            qualification._verify_quarantine(*args)

        journal = SmokeJournal(case.mutations_path, deployment_sha256=case.lab.sha256)
        fresh = smoke_control.SmokeLibvirtControl(
            case.lab, journal, runner=self.provider.run, define=self.provider.define,
        )
        recovery = self._controller(fresh)
        with self.assertRaises(RecoveryRequired):
            recovery.recover(expected_spec=case.spec, expected_run_id=fixtures.OTHER)
        final = recovery.recover(expected_spec=case.spec, expected_run_id=first.run_id)
        self.assertEqual((final.run_id, final.end_utc, final.exit_code, final.evidence),
                         (first.run_id, first.end_utc, first.exit_code, first.evidence))
        self._verify(final, fault)
