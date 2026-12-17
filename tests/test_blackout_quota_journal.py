# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the journal boundaries for a single Blackout publication capacity failure."""

from dataclasses import replace
import errno
from hashlib import sha256
import unittest
from unittest.mock import patch

from chameleon.controller import STORAGE_CAPACITY_EXHAUSTED, Phase
from chameleon.controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR
from chameleon.evidence import EvidenceBundle
from chameleon.smoke_control import SmokeLibvirtControl
from chameleon.smoke_evidence import SmokeEvidenceStore
from chameleon.smoke_journal import Mutation
import test_blackout_fault_integration as integration
import test_blackout_recovery_journal as fixtures
from test_blackout_recovery_journal import BOOT, ENDED, OTHER, RUN, STARTED, WRONG_BOOT
from tools.blackout_recovery_journal import BlackoutJournalError, verify_quota_journals


def _verify(case, stage, *, run_id=RUN, spec=None, boot=BOOT):
    return verify_quota_journals(
        case.state, case.lab, run_id, spec=spec or case.spec, host_boot_id=boot, stage=stage,
    )


class QuotaPublicationTests(unittest.TestCase):
    def test_previous_and_recovered_bundles_match_original_sqlite_rows(self):
        # Run the managed backend and evidence writer with the scripted provider.
        # Only the second publication receives an injected ENOSPC.
        scenario = integration.BlackoutFaultIntegrationTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        case, provider = scenario.case, scenario.provider

        def controller():
            control = SmokeLibvirtControl(case.lab, case.mutations, runner=provider.run, define=provider.define)
            return scenario._controller(control)

        baseline = controller().run(case.spec)
        first = _verify(case, "baseline", run_id=baseline.run_id)
        provider.next_generation()
        started = []

        def exhausted(store, record, budget):
            started.append(_verify(case, "publishing", run_id=record.run_id))
            raise OSError(errno.ENOSPC, "scripted capacity failure")

        with patch.object(SmokeEvidenceStore, "publish_terminal", exhausted):
            record = controller().run(case.spec)
        self.assertEqual(record.storage_capacity_failure, Phase.PUBLISH)
        pending = _verify(case, "pending", run_id=record.run_id)
        self.assertEqual(started, [replace(pending, publication_failure=None)])
        self.assertEqual(pending.publication_failure.error, STORAGE_CAPACITY_EXHAUSTED)
        self.assertEqual(_verify(case, "baseline", run_id=baseline.run_id), first)
        calls = tuple(provider.writes)
        recovered = controller().recover(expected_spec=case.spec, expected_run_id=record.run_id, expected_publication=record)
        self.assertFalse(recovered.pending or recovered.publication_pending)
        self.assertEqual(tuple(provider.writes), calls)
        self.assertEqual(_verify(case, "recovered", run_id=record.run_id), pending)
        self.assertEqual(_verify(case, "baseline", run_id=baseline.run_id), first)
        for facts in (first, pending):
            bundle = EvidenceBundle.open(scenario.root, facts.run_id)
            bundle.verify()
            self.assertEqual(facts.lifecycle_rows[-1].phase, Phase.FINISH)
            with bundle.open_artifact(CONTROLLER_LIFECYCLE_COLLECTOR.id) as stream:
                self.assertEqual(facts.lifecycle_sha256, sha256(stream.read()).hexdigest())
        with self.assertRaises(BlackoutJournalError):
            _verify(case, "baseline", run_id=record.run_id)


class QuotaJournalTests(unittest.TestCase):
    def setUp(self):
        case = fixtures.BlackoutRecoveryJournalTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case
        case._allocate(operations=(*fixtures.STARTUP, Mutation.DEFINE_BLANK, Mutation.RESET))
        case._phases((Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH, Phase.PUBLISH))
        self._change("""UPDATE runs SET outcome='completed',cleanup='verified',evidence='complete',
                       exit_code=0,end_utc=? WHERE run_id=?""", ENDED, RUN)
        self._change("INSERT INTO events(run_id,phase,timestamp_utc,error) VALUES (?,?,?,?)",
                     RUN, Phase.PUBLISH, ENDED, STORAGE_CAPACITY_EXHAUSTED)

    def _change(self, sql, *args):
        self.case._write(self.case.controller_path, sql, *args)

    def _provider(self, sql, *args):
        self.case._write(self.case.mutations_path, sql, *args)

    def _pending(self, **changes):
        return _verify(self.case, "pending", **changes)

    def test_read_only_with_exact_stage_and_original_run_binding(self):
        case = self.case
        files = case.registry, case.controller_path, case.mutations_path
        before = [path.read_bytes() for path in files]
        facts = self._pending()
        self.assertEqual(facts.state_identity, case.identity)
        self.assertEqual(facts.lab_binding_sha256, case.lab.sha256)
        self.assertEqual(facts.host_boot_id, BOOT)
        self.assertFalse(facts.stop_acknowledged)
        self.assertEqual(facts.publication_intent.phase, Phase.PUBLISH)
        self.assertEqual(facts.publication_failure.sequence, facts.publication_intent.sequence + 1)
        self.assertEqual(len(facts.mutation_rows), 6)
        for stage in ("baseline", "publishing", "recovered", "wrong", []):
            with self.subTest(stage=stage), self.assertRaises(BlackoutJournalError):
                _verify(case, stage)
        for change in ({"boot": WRONG_BOOT}, {"run_id": OTHER}, {"spec": replace(case.spec, timeout_seconds=1)}):
            with self.subTest(change=change), self.assertRaises(BlackoutJournalError):
                self._pending(**change)
        self.assertEqual([path.read_bytes() for path in files], before)

    def test_rejects_incomplete_terminal_state_and_changed_finish(self):
        for column, wrong, original in (
            ("outcome", "failed", "completed"), ("cleanup", "failed", "verified"), ("evidence", "partial", "complete"),
            ("exit_code", 1, 0), ("pending", 0, 1), ("publication_pending", 0, 1), ("reset_required", 0, 1),
            ("collection_attempted", 0, 1), ("end_utc", STARTED, ENDED), ("start_utc", "bad", STARTED),
        ):
            with self.subTest(column=column):
                self._change(f"UPDATE runs SET {column}=?", wrong)
                with self.assertRaises(BlackoutJournalError):
                    self._pending()
                self._change(f"UPDATE runs SET {column}=?", original)
        self._pending()

    def test_refuses_mixed_profile_and_competing_unfinished_publication(self):
        self._change("INSERT INTO paused_reports VALUES (?,?,?)", RUN, b"{}", "0" * 64)
        with self.assertRaisesRegex(BlackoutJournalError, "paused qualification"):
            self._pending()
        self._change("DELETE FROM paused_reports")
        self._change("""INSERT INTO runs (run_id,fixture_id,fixture_sha256,world_sha256,timeout_seconds,start_utc,
                       pending,publication_pending)
                       SELECT ?,fixture_id,fixture_sha256,world_sha256,timeout_seconds,start_utc,0,1 FROM runs""", OTHER)
        with self.assertRaisesRegex(BlackoutJournalError, "pending Blackout allocation"):
            self._pending()

    def test_requires_exact_capacity_diagnostic_and_publication_only_recovery(self):
        self._change("UPDATE events SET error='OSError' WHERE error IS NOT NULL")
        with self.assertRaises(BlackoutJournalError):
            self._pending()
        self._change("UPDATE events SET error=?,phase='finalize' WHERE error IS NOT NULL", STORAGE_CAPACITY_EXHAUSTED)
        with self.assertRaises(BlackoutJournalError):
            self._pending()
        self._change("UPDATE events SET phase='publish' WHERE error IS NOT NULL")
        self._pending()
        self._change("UPDATE runs SET pending=0,publication_pending=0")
        with self.assertRaises(BlackoutJournalError):
            _verify(self.case, "recovered")
        self.case._phases((Phase.RECOVER, Phase.RESET, Phase.PUBLISH))
        with self.assertRaisesRegex(BlackoutJournalError, "lifecycle bound"):
            _verify(self.case, "recovered")

    def test_facts_preserve_publication_timestamps_and_provider_rows_across_retry(self):
        pending = self._pending()
        self._change("UPDATE runs SET pending=0,publication_pending=0")
        self.case._phases((Phase.RECOVER, Phase.PUBLISH))
        self.assertEqual(_verify(self.case, "recovered"), pending)
        for target in ("IS NULL", "IS NOT NULL"):
            self._change(f"UPDATE events SET timestamp_utc=? WHERE phase='publish' AND error {target}", STARTED)
            self.assertNotEqual(_verify(self.case, "recovered"), pending)
            self._change("UPDATE events SET timestamp_utc=? WHERE phase='publish'", ENDED)
        self._provider("UPDATE mutations SET sequence=sequence+100")
        shifted = _verify(self.case, "recovered")
        self.assertNotEqual(shifted, pending)
        self._provider("UPDATE mutations SET acknowledged_utc=? WHERE operation='reset'", ENDED)
        changed = _verify(self.case, "recovered")
        self.assertNotEqual(changed, shifted)
        self._provider("UPDATE enrollments SET pid=pid+1")
        self.assertNotEqual(_verify(self.case, "recovered"), changed)

    def test_refuses_forced_stop_missing_acknowledgement_and_later_foreign_calls(self):
        self._provider("UPDATE mutations SET operation='stop' WHERE operation='define-blank'")
        with self.assertRaisesRegex(BlackoutJournalError, "natural shutdown"):
            self._pending()
        self._provider("UPDATE mutations SET operation='define-blank' WHERE operation='stop'")
        self._provider("UPDATE mutations SET acknowledged_utc='' WHERE operation='reset'")
        with self.assertRaisesRegex(BlackoutJournalError, "acknowledgment timestamps"):
            self._pending()
        self._provider("UPDATE mutations SET acknowledged_utc=? WHERE operation='reset'", ENDED)
        self._pending()
        intent = self.case.mutations.begin(OTHER, Mutation.RESTORE)
        with self.assertRaisesRegex(BlackoutJournalError, "settled provider"):
            self._pending()
        self.case.mutations.acknowledge(intent)
        with self.assertRaisesRegex(BlackoutJournalError, "Another provider call"):
            self._pending()
