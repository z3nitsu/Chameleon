# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the real controller lease and journal in separate operating system processes."""

from contextlib import closing
from dataclasses import replace
import multiprocessing
from multiprocessing.connection import Connection
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.controller import Budget, CleanupStatus, Controller, LabBusy, Outcome, Phase
from chameleon.controller_lease_observation import observe_controller_lease
from chameleon.controller_status import _CONTROLLER_DB, inspect_controller_status
from test_controller import LAB_BINDING_SHA256, LAB_ID, SPEC, RecordingBackend, RecordingPublisher


_SPEC = replace(SPEC, timeout_seconds=30)


def _hold_run(journal: Path, channel: Connection) -> None:
    def pause(phase: Phase, budget: Budget) -> None:
        channel.send((phase, budget.run_id))
        if not channel.poll(15) or channel.recv() != phase:
            raise TimeoutError("The test did not release the expected lifecycle phase")
        budget.check()

    with channel:
        backend, publisher = RecordingBackend(), RecordingPublisher()
        backend.hooks["observe"] = lambda budget: pause(Phase.EXECUTE, budget)
        backend.hooks["reset"] = lambda budget: pause(Phase.RESET, budget)
        publisher.hook = lambda record, budget: pause(Phase.PUBLISH, budget)
        record = Controller(
            journal, LAB_ID, backend, lab_binding_sha256=LAB_BINDING_SHA256, publisher=publisher,
        ).run(_SPEC)
        channel.send(record)


class ControllerProcessExclusionTests(unittest.TestCase):
    def test_other_process_cannot_dispatch_until_execution_reset_and_publication_finish(self):
        state = Path(self.enterContext(TemporaryDirectory())).resolve()
        journal = state / _CONTROLLER_DB
        lease = state / (_CONTROLLER_DB + ".lease")
        backend, publisher = RecordingBackend(), RecordingPublisher()
        other = Controller(journal, LAB_ID, backend, lab_binding_sha256=LAB_BINDING_SHA256, publisher=publisher)
        paused = Controller(
            journal, LAB_ID, backend, lab_binding_sha256=LAB_BINDING_SHA256,
            paused_observer=lambda spec, budget: self.fail("Unexpected paused admission"),
        )
        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        self.addCleanup(parent.close)
        self.addCleanup(child.close)
        owner = context.Process(target=_hold_run, args=(journal, child))
        owner.start()
        child.close()
        run_id = None
        try:
            for phase in (Phase.EXECUTE, Phase.RESET, Phase.PUBLISH):
                self.assertTrue(parent.poll(15))
                reached, current = parent.recv()
                self.assertEqual(reached, phase)
                if run_id is None:
                    run_id = current
                self.assertEqual(current, run_id)
                status = inspect_controller_status(state, include_history=True)
                self.assertEqual(status.record.run_id, run_id)
                self.assertEqual(status.latest_event.phase, phase)
                self.assertTrue(status.record.pending)
                if sys.platform == "linux":
                    self.assertEqual(status.lease, "observed")
                    self.assertEqual(observe_controller_lease(lease)[1][-1], owner.pid)
                    self.assertEqual(status.status, "publication-pending" if phase is Phase.PUBLISH else "in-progress")
                with self.assertRaises(LabBusy):
                    other.run(_SPEC)
                with self.assertRaises(LabBusy):
                    other.recover(expected_run_id=run_id)
                with self.assertRaises(LabBusy):
                    paused.qualify_paused(_SPEC)
                if phase is Phase.PUBLISH:
                    with self.assertRaises(LabBusy):
                        other.recover(expected_publication=status.record)
                self.assertEqual(backend.calls, [])
                self.assertEqual(publisher.records, [])
                self.assertEqual(inspect_controller_status(state, include_history=True), status)
                with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                    self.assertEqual(db.execute("SELECT run_id FROM runs").fetchall(), [(run_id,)])
                parent.send(phase)

            self.assertTrue(parent.poll(15))
            record = parent.recv()
            owner.join(15)
            self.assertEqual(owner.exitcode, 0)
        finally:
            if owner.is_alive():
                owner.terminate()
                owner.join(5)
            owner.close()

        first = inspect_controller_status(state, run_id=run_id, include_history=True)
        self.assertEqual(first.record, record)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.COMPLETED, CleanupStatus.VERIFIED, False))
        if sys.platform == "linux":
            self.assertEqual(observe_controller_lease(lease), ("not-observed", None))
        following = other.run(_SPEC)
        second = inspect_controller_status(state, run_id=following.run_id, include_history=True)
        self.assertNotEqual(run_id, following.run_id)
        self.assertEqual((second.status, following.outcome), ("finished", Outcome.COMPLETED))
        self.assertLess(first.history[-1].sequence, second.history[0].sequence)
        self.assertEqual(inspect_controller_status(state, run_id=run_id, include_history=True), first)
