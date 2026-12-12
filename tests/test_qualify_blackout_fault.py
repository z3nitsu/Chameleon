# SPDX-License-Identifier: GPL-3.0-or-later
"""Operator boundaries for the single-fault Blackout qualification command."""

from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
import sqlite3
from threading import Event
import unittest
from unittest.mock import patch

from chameleon.console_capture import CaptureEnd, LogIdentity
from chameleon.controller import Phase
from chameleon.smoke_cli import _record_result
from chameleon.smoke_journal import Mutation
import test_blackout_recovery_journal as fixtures
from test_libvirt_control import STORAGE
from tools import qualify_blackout_fault as fault, qualify_blackout_recovery as recovery
from tools.blackout_recovery_journal import BlackoutJournalError, verify_reset_ready


_ARGS = ["--lab", "lab", "--state", "state", "--world", "world"]


class FaultAuthorizationTests(unittest.TestCase):
    def test_requires_an_explicit_single_fault_before_loading_a_lab(self):
        with patch.object(recovery, "load_smoke_lab") as load, patch("sys.stderr", new_callable=StringIO):
            for extra in ([], ["--authorize-console"], ["--authorize-console-overflow", "--authorize-reset-contention"]):
                with self.subTest(extra=extra), self.assertRaises(SystemExit) as error:
                    fault.main(_ARGS + extra)
                self.assertEqual(error.exception.code, 2)
            for choice in (None, True, "unexpected", ["console-overflow"]):
                with self.subTest(choice=choice), self.assertRaises(recovery.QualificationError):
                    fault.qualify(Path("lab"), Path("state"), Path("world"), authorized_fault=choice)
            load.assert_not_called()

    def test_root_and_non_linux_never_dispatch(self):
        with patch.object(recovery, "load_smoke_lab") as load:
            for platform, uid in (("linux", 0), ("win32", 1000)):
                with (self.subTest(platform=platform), patch("sys.platform", platform),
                      patch("os.geteuid", return_value=uid, create=True), self.assertRaises(recovery.QualificationError)):
                    fault.qualify(Path("lab"), Path("state"), Path("world"), authorized_fault="console-overflow")
            load.assert_not_called()

    def test_cli_does_not_return_provider_details(self):
        for choice in ("console-overflow", "reset-contention"):
            with (patch.object(fault, "qualify", side_effect=sqlite3.OperationalError("private marker")) as qualify,
                  patch("sys.stdout", new_callable=StringIO) as output):
                self.assertEqual(fault.main([*_ARGS, "--authorize-" + choice]), 1)
                qualify.assert_called_once_with(Path("lab"), Path("state"), Path("world"), authorized_fault=choice)
                self.assertEqual(json.loads(output.getvalue()), {
                    "error": "OperationalError", "ok": False, "scope": "native-blackout-fault",
                })


class FaultBoundaryTests(unittest.TestCase):
    def setUp(self):
        case = fixtures.BlackoutRecoveryJournalTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case._allocate()
        self.case = case
        self.job = recovery._Job(case.state / "lab", case.state, case.state / "world", case.lab.sha256,
                                 case.spec, case.identity, fixtures.BOOT)
        self.resume = case._observe()
        self.capture = fault._CaptureProof(CaptureEnd.EOF, 48, 48, "a" * 64)

    def _ready(self):
        self.case._phases((Phase.STOP, Phase.FINALIZE, Phase.RESET))
        self.case._write(self.case.controller_path, "UPDATE runs SET exit_code=0,evidence='complete'")

    def _quarantine(self):
        self._ready()
        self.case._write(self.case.controller_path,
                         "INSERT INTO events(run_id,phase,timestamp_utc,error) VALUES (?,?,?,?)",
                         fixtures.RUN, Phase.RESET, fixtures.STARTED, "OperationalError")
        self.case._phases((Phase.FINISH,))
        self.case._write(self.case.controller_path,
                         "UPDATE runs SET end_utc=?,outcome='failed',cleanup='failed'", fixtures.ENDED)
        with patch("chameleon.controller_status.observe_controller_lease", return_value=("not-observed", None)):
            return fault.inspect_controller_status(self.job.state, run_id=fixtures.RUN, include_history=True)

    def test_reset_admission_checks_complete_exit_same_identity_and_exact_prefix(self):
        def check(resume=self.resume):
            verify_reset_ready(self.job.state, lab=self.case.lab, spec=self.job.spec, resume=resume)

        with self.assertRaises(BlackoutJournalError):
            check()
        self._ready()
        check()
        for changed in (replace(self.resume, run_id=fixtures.OTHER), replace(self.resume, host_boot_id=fixtures.WRONG_BOOT),
                        replace(self.resume, execution_rows=self.resume.execution_rows[:-1])):
            with self.assertRaises(BlackoutJournalError):
                check(changed)
        for name, wrong, original in (("exit_code", 1, 0), ("evidence", "partial", "complete"),
                                      ("publication_pending", 0, 1), ("reset_required", 0, 1)):
            self.case._write(self.case.controller_path, f"UPDATE runs SET {name}=?", wrong)
            with self.subTest(name=name), self.assertRaises(BlackoutJournalError):
                check()
            self.case._write(self.case.controller_path, f"UPDATE runs SET {name}=?", original)
        self.case._phases((Phase.RESET,))
        with self.assertRaises(BlackoutJournalError):
            check()

    def test_cancellation_keeps_the_original_console_limit(self):
        event = Event()
        control = fault._FaultControl(self.case.lab, self.case.mutations, self.job, "console-overflow", cancellation=event)
        control.receipt, control._graceful = self.resume, True
        event.set()
        budget = fault.Budget(fixtures.RUN, recovery.monotonic() + 10)
        with (patch.object(fault.SmokeLibvirtControl, "_recover_console") as normal,
              patch.object(fault, "recover_smoke_console") as overflow):
            self.assertIs(control._recover_console(budget, self.resume.identity), normal.return_value)
            normal.assert_called_once_with(budget, self.resume.identity)
            overflow.assert_not_called()

    def test_cancellation_during_reset_check_prevents_contention_and_allows_reset(self):
        event = Event()
        control = fault._FaultControl(self.case.lab, self.case.mutations, self.job, "reset-contention", cancellation=event)
        control.receipt, control.capture_proof, control._graceful = self.resume, self.capture, True
        with (patch.object(control, "_read_host_boot", return_value=fixtures.BOOT),
              patch.object(fault, "verify_reset_ready", side_effect=lambda *args, **kwargs: event.set())):
            intent = control._begin_mutation(Mutation.DEFINE_BLANK, fault.Budget(fixtures.RUN, recovery.monotonic() + 10))
        self.assertTrue(event.is_set())
        self.assertFalse(control.contended)
        self.assertEqual(self.case.mutations.pending(), intent)
        self.case.mutations.acknowledge(intent)

    def test_incomplete_collection_leaves_ordinary_reset_intent_available(self):
        control = fault._FaultControl(self.case.lab, self.case.mutations, self.job, "reset-contention")
        control.receipt, control.capture_proof, control._graceful = self.resume, self.capture, True
        with patch.object(control, "_read_host_boot", return_value=fixtures.BOOT):
            intent = control._begin_mutation(Mutation.DEFINE_BLANK, fault.Budget(fixtures.RUN, recovery.monotonic() + 10))
        self.assertFalse(control.contended)
        self.assertEqual(self.case.mutations.pending(), intent)
        self.case.mutations.acknowledge(intent)

    def test_read_only_quarantine_snapshot_must_match_the_returned_pending_record(self):
        snapshot = self._quarantine()
        code, result = _record_result(snapshot.record, recover=False)
        with patch.object(fault, "inspect_controller_status", return_value=snapshot) as status:
            fault._verify_quarantine(self.job, self.resume, code, result)
            for change in ({"lease": "observed"}, {"status": "finished"}, {"record": None},
                           {"history": snapshot.history[:-1]}):
                status.return_value = replace(snapshot, **change)
                with self.subTest(change=change), self.assertRaises(recovery.QualificationError):
                    fault._verify_quarantine(self.job, self.resume, code, result)
            status.return_value = snapshot
            with self.assertRaises(recovery.QualificationError):
                fault._verify_quarantine(self.job, self.resume, code, dict(result, status="failed"))

    def test_quarantine_check_failure_still_recovers_only_the_original_run(self):
        def run(action, *, control_factory, **kwargs):
            self.assertEqual(action, "run")
            control = control_factory(self.case.lab, self.case.mutations, self.job.spec)
            control.receipt, control.capture_proof, control.contended = self.resume, self.capture, True
            return 1, {"status": "pending"}

        with (patch.object(fault, "run_blackout_command", side_effect=run) as command,
              patch.object(fault, "_check_launch"), patch.object(fault, "_recover") as recover,
              patch.object(fault, "_verify_quarantine", side_effect=recovery.QualificationError("mismatch")),
              self.assertRaisesRegex(recovery.QualificationError, "mismatch")):
            fault._run_fault(self.case.lab, self.job, "reset-contention")
        command.assert_called_once()
        recover.assert_called_once_with(self.job, fixtures.RUN)

    def test_failed_start_or_unrelated_contention_does_not_trigger_automatic_recovery(self):
        def run(action, *, control_factory, **kwargs):
            control = control_factory(self.case.lab, self.case.mutations, self.job.spec)
            control.receipt, control.capture_proof = self.resume, self.capture
            return 1, {"status": "pending"}

        for dispatch in (run, sqlite3.OperationalError("busy")):
            with (patch.object(fault, "run_blackout_command", side_effect=dispatch),
                  patch.object(fault, "_check_launch"), patch.object(fault, "_recover") as recover,
                  self.assertRaises((sqlite3.OperationalError, recovery.QualificationError))):
                fault._run_fault(self.case.lab, self.job, "reset-contention")
            recover.assert_not_called()

    def test_restoration_requires_original_disk_and_evidence_directory(self):
        root = self.job.state / "evidence"
        root.mkdir()
        info = root.stat()
        baseline = recovery._Baseline(root, LogIdentity(info.st_dev, info.st_ino), STORAGE)
        with (patch.object(recovery, "_inspect_baseline", return_value=STORAGE) as inspect,
              patch.object(recovery, "_existing_evidence", return_value=root)):
            recovery._verify_restored(self.case.lab, self.job, baseline, fixtures.RUN)
            inspect.return_value = replace(STORAGE, inode=STORAGE.inode + 1)
            with self.assertRaisesRegex(recovery.QualificationError, "disk"):
                recovery._verify_restored(self.case.lab, self.job, baseline, fixtures.RUN)
            inspect.return_value = STORAGE
            root.rename(root.with_name("preserved"))
            root.mkdir()
            with self.assertRaisesRegex(recovery.QualificationError, "evidence root"):
                recovery._verify_restored(self.case.lab, self.job, baseline, fixtures.RUN)
