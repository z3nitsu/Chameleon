# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from chameleon.console_capture import LogIdentity
from chameleon.controller import RecoveryRequired
from chameleon.smoke_journal import Mutation, ProcessGeneration, SmokeJournal


RUN = "a" * 32
OTHER = "b" * 32
DEPLOYMENT = "1" * 64


class SmokeJournalTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder) / "smoke.sqlite"

    def open(self):
        return SmokeJournal(self.path, deployment_sha256=DEPLOYMENT)

    def test_unacknowledged_call_quarantines_the_lab_across_restarts(self):
        first = self.open().begin(RUN, Mutation.RESUME)
        restarted = self.open()
        self.assertEqual(restarted.pending(), first)
        self.assertFalse(restarted.acknowledged(RUN, Mutation.RESUME))
        with self.assertRaises(RecoveryRequired):
            restarted.begin(OTHER, Mutation.RESTORE)
        with self.assertRaises(RecoveryRequired):
            restarted.acknowledge(replace(first, operation=Mutation.STOP))
        self.assertEqual(restarted.pending(), first)

    def test_exact_acknowledgement_settles_only_the_existing_call(self):
        journal = self.open()
        first = journal.begin(RUN, Mutation.START_PAUSED)
        journal.acknowledge(first)
        self.assertIsNone(self.open().pending())
        self.assertTrue(self.open().acknowledged(RUN, Mutation.START_PAUSED))
        self.assertFalse(self.open().acknowledged(OTHER, Mutation.START_PAUSED))
        second = self.open().begin(OTHER, Mutation.RESET)
        with self.assertRaises(RecoveryRequired):
            journal.acknowledge(first)
        self.assertEqual(self.open().pending(), second)

    def test_enrollment_fields_are_one_use_and_survive_restart(self):
        journal = self.open()
        file = LogIdentity(2, 2**63)
        directory = LogIdentity(2, 7)
        journal.enroll(RUN, output=file, directory=directory)
        process = ProcessGeneration(7, 19, 25)
        with self.assertRaises(RecoveryRequired):
            journal.pin_process(RUN, process)
        with self.assertRaises(RecoveryRequired):
            journal.enroll(RUN, output=LogIdentity(2, 9), directory=directory)
        digest = "3" * 64
        journal.pin_definition(RUN, digest)
        journal.pin_process(RUN, process)
        record = self.open().identity(RUN)
        self.assertEqual((record.output, record.directory, record.definition_sha256, record.process),
                         (file, directory, digest, process))
        with self.assertRaises(RecoveryRequired):
            self.open().pin_definition(RUN, "4" * 64)
        with self.assertRaises(RecoveryRequired):
            self.open().pin_process(RUN, replace(process, pid=20))
        self.assertIsNone(self.open().identity(OTHER))

    def test_rejects_another_deployment_or_an_invalid_record(self):
        self.open()
        with self.assertRaisesRegex(ValueError, "different deployment"):
            SmokeJournal(self.path, deployment_sha256="2" * 64)
        journal = self.open()
        with self.assertRaises(ValueError):
            journal.begin("../else", Mutation.RESTORE)
        with self.assertRaises(ValueError):
            journal.enroll(RUN, output=LogIdentity(1, 2), directory=LogIdentity(2, 3))
        with self.assertRaises(ValueError):
            ProcessGeneration(True, 19, 25)
