# SPDX-License-Identifier: GPL-3.0-or-later

import sqlite3
import unittest
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import test_controller as fixture
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome, Phase, RecoveryRequired


_INTERMEDIATE_EVIDENCE = "UPDATE runs SET evidence = ? WHERE run_id = ?"
_JOURNAL_STAGE = "INSERT INTO events (run_id, phase, timestamp_utc, error) VALUES (?, ?, ?, ?)"


@contextmanager
def _observe_writes(controller, should_fail):
    database = controller._database
    writes = []

    class InterceptedConnection:
        def __init__(self, db):
            self.db = db

        def execute(self, sql, parameters=()):
            if sql == _INTERMEDIATE_EVIDENCE:
                writes.append(parameters)
            if should_fail(sql, parameters):
                error = sqlite3.OperationalError("scripted capacity failure for one journal write")
                error.sqlite_errorcode = sqlite3.SQLITE_FULL
                raise error
            return self.db.execute(sql, parameters)

    @contextmanager
    def connect():
        with database() as db:
            yield InterceptedConnection(db)

    with patch.object(controller, "_database", side_effect=connect):
        yield writes


class ControllerCapacityCleanupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def controller(self, journal, backend, publisher):
        return Controller(journal, fixture.LAB_ID, backend, lab_binding_sha256=fixture.LAB_BINDING_SHA256,
                          publisher=publisher)

    def test_finalized_evidence_is_persisted_early_if_writable_and_at_finish_if_full(self):
        for full in (False, True):
            with self.subTest(intermediate_full=full):
                journal = self.root / f"active-{full}.sqlite3"
                backend = fixture.RecordingBackend()
                publisher = fixture.RecordingPublisher()
                active = self.controller(journal, backend, publisher)
                at_reset = []

                def observe_reset(budget):
                    at_reset.append(active.get(budget.run_id).evidence)

                backend.hooks["reset"] = observe_reset
                with _observe_writes(active, lambda sql, _: full and sql == _INTERMEDIATE_EVIDENCE) as updates:
                    record = active.run(fixture.SPEC)

                self.assertEqual(updates, [(EvidenceStatus.COMPLETE, record.run_id)])
                expected_at_reset = EvidenceStatus.UNAVAILABLE if full else EvidenceStatus.COMPLETE
                self.assertEqual(at_reset, [expected_at_reset])
                self.assertEqual(backend.calls[-4:], ["stop", "finalize", "reset", "verify_idle"])
                self.assertEqual((record.outcome, record.cleanup, record.evidence),
                                 (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE))
                self.assertEqual((record.exit_code, record.pending, record.publication_pending), (backend.exit_code, False, False))
                self.assertEqual(active.get(record.run_id), record)
                self.assertEqual(len(publisher.records), 1)
                self.assertEqual((publisher.records[0].cleanup, publisher.records[0].evidence),
                                 (CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE))

    def test_pending_recovery_persists_partial_evidence_even_when_the_intermediate_update_is_full(self):
        journal = self.root / "pending.sqlite3"
        backend = fixture.RecordingBackend()
        publisher = fixture.RecordingPublisher()
        active = self.controller(journal, backend, publisher)
        backend.hooks["stop"] = fixture._fail
        earlier = active.run(fixture.SPEC)
        self.assertEqual((earlier.outcome, earlier.cleanup, earlier.evidence, earlier.pending),
                         (Outcome.FAILED, CleanupStatus.FAILED, EvidenceStatus.UNAVAILABLE, True))
        self.assertEqual(publisher.records, [])

        resumed_backend = fixture.RecordingBackend()
        resumed = self.controller(journal, resumed_backend, publisher)
        at_reset = []

        def observe_reset(budget):
            at_reset.append(resumed.get(budget.run_id).evidence)

        resumed_backend.hooks["reset"] = observe_reset
        with _observe_writes(resumed, lambda sql, _: sql == _INTERMEDIATE_EVIDENCE) as updates:
            repaired = resumed.recover()

        self.assertEqual(updates, [(EvidenceStatus.PARTIAL, earlier.run_id)])
        self.assertEqual(at_reset, [EvidenceStatus.UNAVAILABLE])
        self.assertEqual(resumed_backend.calls, ["stop", "finalize_interrupted", "reset", "verify_idle"])
        self.assertEqual((repaired.run_id, repaired.outcome, repaired.exit_code, repaired.end_utc),
                         (earlier.run_id, earlier.outcome, earlier.exit_code, earlier.end_utc))
        self.assertEqual((repaired.cleanup, repaired.evidence, repaired.pending, repaired.publication_pending),
                         (CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL, False, False))
        self.assertEqual(resumed.get(earlier.run_id), repaired)
        self.assertEqual(len(publisher.records), 1)
        self.assertEqual((publisher.records[0].cleanup, publisher.records[0].evidence),
                         (CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL))

    def test_failed_reset_intent_write_blocks_reset_even_when_earlier_full_update_was_bypassed(self):
        journal = self.root / "reset.sqlite3"
        backend = fixture.RecordingBackend()
        publisher = fixture.RecordingPublisher()
        active = self.controller(journal, backend, publisher)
        reset_attempts = []

        def should_fail(sql, parameters):
            if sql == _JOURNAL_STAGE and parameters[1] == Phase.RESET:
                reset_attempts.append(parameters[0])
                return True
            return sql == _INTERMEDIATE_EVIDENCE

        with _observe_writes(active, should_fail):
            blocked = active.run(fixture.SPEC)

        self.assertEqual(reset_attempts, [blocked.run_id])
        self.assertEqual(backend.calls[-2:], ["stop", "finalize"])
        self.assertNotIn("reset", backend.calls)
        self.assertEqual((blocked.outcome, blocked.cleanup, blocked.evidence, blocked.pending),
                         (Outcome.FAILED, CleanupStatus.FAILED, EvidenceStatus.COMPLETE, True))
        self.assertEqual(active.get(blocked.run_id), blocked)
        self.assertEqual(publisher.records, [])
        with self.assertRaises(RecoveryRequired):
            active.run(fixture.SPEC)

        backend.calls.clear()
        repaired = active.recover()
        self.assertEqual(backend.calls, ["stop", "reset", "verify_idle"])
        self.assertEqual((repaired.run_id, repaired.outcome, repaired.cleanup, repaired.evidence, repaired.pending),
                         (blocked.run_id, Outcome.FAILED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, False))
        self.assertEqual(len(publisher.records), 1)


if __name__ == "__main__":
    unittest.main()
