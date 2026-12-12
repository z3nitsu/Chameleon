# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify naturally stopped Blackout faults against private SQLite controller and provider journals."""

from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon.console_capture import LogIdentity
from chameleon.controller import Controller, EvidenceStatus, Outcome, Phase, RecoveryRequired
from chameleon.controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR, encode_controller_lifecycle
from chameleon.evidence import EvidenceBundle
from chameleon.smoke_evidence import SmokeEvidenceStore
from chameleon.smoke_journal import Mutation
from chameleon.worlds import load_world
import test_blackout_recovery_journal as fixtures
from test_blackout_recovery_journal import ENDED, OTHER, RUN, STARTED, WRONG_BOOT
from test_smoke_evidence import WORLD, capture, console
from tools.blackout_recovery_journal import BlackoutJournalError, verify_fault_journals


RECOVERED = "2026-12-09T01:00:30+00:00"


class BlackoutFaultJournalTests(unittest.TestCase):
    def setUp(self):
        case = fixtures.BlackoutRecoveryJournalTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case._allocate()
        self.case = case
        self.resume = case._observe()

    def _verify(self, fault="console-overflow", *, run_id=RUN, spec=None, resume=None):
        return verify_fault_journals(
            self.case.state, self.case.lab, run_id, fault=fault, spec=spec or self.case.spec,
            resume=resume or self.resume,
        )

    def _controller_sql(self, query, *args):
        self.case._write(self.case.controller_path, query, *args)

    def _event(self, phase, error):
        self._controller_sql("INSERT INTO events(run_id,phase,timestamp_utc,error) VALUES (?,?,?,?)",
                             RUN, phase, STARTED, error)

    def _acknowledge(self, *operations):
        for operation in operations:
            self.case.mutations.acknowledge(self.case.mutations.begin(RUN, operation))

    def _overflow(self, *, stop=False):
        self._event(Phase.EXECUTE, "RuntimeError")
        self.case._phases((Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH, Phase.PUBLISH))
        self._controller_sql("""UPDATE runs SET outcome='failed',cleanup='verified',evidence='partial',
                              pending=0,publication_pending=0,end_utc=? WHERE run_id=?""", ENDED, RUN)
        if stop:
            self._acknowledge(Mutation.STOP)
        self._acknowledge(Mutation.DEFINE_BLANK, Mutation.RESET)

    def _quarantine(self):
        self.case._phases((Phase.STOP, Phase.FINALIZE, Phase.RESET))
        self._event(Phase.RESET, "OperationalError")
        self.case._phases((Phase.FINISH,))
        self._controller_sql("""UPDATE runs SET outcome='failed',cleanup='failed',evidence='complete',
                              exit_code=0,end_utc=? WHERE run_id=?""", ENDED, RUN)

    def test_overflow_exports_only_the_published_prefix_with_the_execution_error(self):
        self._overflow()
        paths = (self.case.controller_path, self.case.registry, self.case.mutations_path)
        before = [path.read_bytes() for path in paths]
        facts = self._verify()
        self.assertEqual((facts.run_id, facts.started_utc, facts.ended_utc), (RUN, STARTED, ENDED))
        self.assertEqual((facts.identity, facts.stop_acknowledged), (self.resume.identity, False))
        self.assertEqual(len(facts.lifecycle_rows), 13)
        self.assertEqual(facts.lifecycle_rows[-1].phase, Phase.FINISH)
        self.assertEqual([(row.phase, row.error) for row in facts.lifecycle_rows if row.error],
                         [(Phase.EXECUTE, "RuntimeError")])
        raw = encode_controller_lifecycle(facts.lifecycle_rows, run_id=RUN)
        self.assertEqual(facts.lifecycle_sha256, sha256(raw).hexdigest())
        self.assertEqual(before, [path.read_bytes() for path in paths])
        self._controller_sql("UPDATE events SET timestamp_utc=? WHERE phase='publish'", RECOVERED)
        self.assertEqual(self._verify(), facts)
        self._controller_sql("UPDATE events SET timestamp_utc=? WHERE phase='stop'", ENDED)
        self.assertNotEqual(self._verify().lifecycle_sha256, facts.lifecycle_sha256)

    def test_reset_recovery_preserves_first_finish_and_matches_published_lifecycle(self):
        case = self.case
        root = case.state / "evidence"
        root.mkdir()
        store = SmokeEvidenceStore(root, lifecycle_reader=lambda record, check: controller.terminal_lifecycle(record, check))
        binding = case.lab.binding
        store.reserve(RUN, spec=case.spec, world=load_world(WORLD), lab_binding_sha256=case.lab.sha256,
                      vm_uuid=binding.domain_uuid, snapshot_name=binding.snapshot_name,
                      baseline_sha256=binding.snapshot_xml_sha256, resource_capture=True, lifecycle_capture=True)
        observed = store.stage_capture(RUN, replace(capture(console()), identity=self.resume.identity.output))
        self.assertEqual((observed.exit_code, observed.evidence_status), (0, EvidenceStatus.COMPLETE))
        self._quarantine()
        with self.assertRaisesRegex(BlackoutJournalError, "pending"):
            self._verify("reset-contention")
        backend = SimpleNamespace(
            stop=lambda spec, budget: None,
            reset=lambda spec, budget: self._acknowledge(Mutation.DEFINE_BLANK, Mutation.RESET),
            verify_idle=lambda budget: True,
        )
        controller = Controller(case.controller_path, case.lab.lab_id, backend, lab_binding_sha256=case.lab.sha256,
                                publisher=store)
        with self.assertRaises(RecoveryRequired):
            controller.run(case.spec)
        with patch("chameleon.controller._now", return_value=RECOVERED):
            record = controller.recover(expected_run_id=RUN, expected_spec=case.spec)
        self.assertEqual((record.outcome, record.pending, record.end_utc), (Outcome.FAILED, False, ENDED))
        facts = self._verify("reset-contention")
        self.assertEqual((facts.ended_utc, facts.identity, facts.stop_acknowledged), (ENDED, self.resume.identity, False))
        self.assertEqual(len(facts.lifecycle_rows), 17)
        self.assertEqual([row.timestamp_utc for row in facts.lifecycle_rows if row.phase is Phase.FINISH], [ENDED, RECOVERED])
        bundle = EvidenceBundle.open(root, RUN)
        bundle.verify()
        with bundle.open_artifact(CONTROLLER_LIFECYCLE_COLLECTOR.id) as stream:
            self.assertEqual(sha256(stream.read()).hexdigest(), facts.lifecycle_sha256)
        self._controller_sql("UPDATE runs SET end_utc=?", RECOVERED)
        with self.assertRaisesRegex(BlackoutJournalError, "first lifecycle finish"):
            self._verify("reset-contention")
        self._controller_sql("UPDATE runs SET end_utc=?", ENDED)
        self._controller_sql("UPDATE events SET error='RuntimeError' WHERE error IS NOT NULL")
        with self.assertRaisesRegex(BlackoutJournalError, "recorded lifecycle"):
            self._verify("reset-contention")

    def test_rejects_mismatched_run_deployment_spec_and_execution_rows(self):
        self._overflow()
        for changes in (
            {"fault": "reset-contention"}, {"fault": "other"}, {"fault": []}, {"run_id": OTHER},
            {"spec": replace(self.case.spec, timeout_seconds=1)},
            {"resume": replace(self.resume, state_identity=LogIdentity(7, 7))},
            {"resume": replace(self.resume, lab_binding_sha256="7" * 64)},
            {"resume": replace(self.resume, host_boot_id=WRONG_BOOT)},
            {"resume": replace(self.resume, execution_rows=self.resume.execution_rows[:-1])},
        ):
            with self.subTest(changes=changes), self.assertRaises(BlackoutJournalError):
                self._verify(**changes)
        self._controller_sql("UPDATE events SET timestamp_utc=? WHERE phase='execute' AND error IS NULL", ENDED)
        with self.assertRaisesRegex(BlackoutJournalError, "execution lifecycle prefix"):
            self._verify()

    def test_requires_exact_terminal_state_and_no_pending_publication(self):
        self._overflow()
        for column, bad, correct in (
            ("outcome", "interrupted", "failed"), ("cleanup", "failed", "verified"),
            ("evidence", "complete", "partial"), ("exit_code", 0, None), ("end_utc", STARTED, ENDED),
            ("reset_required", 0, 1), ("collection_attempted", 0, 1), ("pending", 1, 0), ("publication_pending", 1, 0),
        ):
            with self.subTest(column=column):
                self._controller_sql(f"UPDATE runs SET {column}=?", bad)
                with self.assertRaises(BlackoutJournalError):
                    self._verify()
                self._controller_sql(f"UPDATE runs SET {column}=?", correct)
        self._verify()

    def test_rejects_missing_wrong_reordered_and_extra_fault_rows(self):
        self._overflow()
        self._controller_sql("UPDATE events SET error=NULL WHERE error IS NOT NULL")
        with self.assertRaises(BlackoutJournalError):
            self._verify()
        self._controller_sql("UPDATE events SET error='RuntimeError' WHERE phase='stop'")
        with self.assertRaises(BlackoutJournalError):
            self._verify()
        self._controller_sql("UPDATE events SET error=NULL WHERE phase='stop'")
        self._controller_sql("UPDATE events SET error='RuntimeError' WHERE sequence=?", len(fixtures.EXECUTION) + 1)
        self._verify()
        self.case._phases((Phase.PUBLISH,))
        with self.assertRaisesRegex(BlackoutJournalError, "lifecycle bound"):
            self._verify()

    def test_rejects_changed_console_definition_process_and_unsettled_rpc(self):
        self._overflow()
        for field, value, original in (
            ("output_inode", "55", "8"), ("definition_sha256", "8" * 64, fixtures.DEFINITION),
            ("start_ticks", "42", str(fixtures.GENERATION.start_ticks)),
        ):
            with self.subTest(field=field):
                self.case._write(self.case.mutations_path, f"UPDATE enrollments SET {field}=?", value)
                with self.assertRaisesRegex(BlackoutJournalError, "process or console"):
                    self._verify()
                self.case._write(self.case.mutations_path, f"UPDATE enrollments SET {field}=?", original)
        self.case.mutations.begin(OTHER, Mutation.STOP)
        with self.assertRaisesRegex(BlackoutJournalError, "pending"):
            self._verify()

    def test_refuses_forced_stop_even_with_acknowledged_cleanup(self):
        self._overflow(stop=True)
        with self.assertRaisesRegex(BlackoutJournalError, "natural shutdown"):
            self._verify()

    def test_refuses_invalid_acknowledgment_even_when_the_journal_has_no_pending_rpc(self):
        self._overflow()
        self.case._write(self.case.mutations_path, "UPDATE mutations SET acknowledged_utc='' WHERE operation='reset'")
        self.assertIsNone(self.case.mutations.pending())
        with self.assertRaisesRegex(BlackoutJournalError, "acknowledgment timestamps"):
            self._verify()

    def test_faults_do_not_relax_process_death_verification(self):
        self.case._complete()
        self.case._verify(self.resume)
        self._controller_sql("UPDATE events SET error='OperationalError' WHERE phase='reset'")
        with self.assertRaisesRegex(BlackoutJournalError, "without failed phases"):
            self.case._verify(self.resume)
