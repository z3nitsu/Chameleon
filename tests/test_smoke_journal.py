# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sqlite3
import tempfile
import unittest

from chameleon.console_capture import LogIdentity
from chameleon.controller import RecoveryRequired
from chameleon.simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from chameleon.smoke_journal import Mutation, ProcessGeneration, SimulatorReadyRecord, SmokeJournal


RUN = "a" * 32
OTHER = "b" * 32
DEPLOYMENT = "1" * 64
HOST_BOOT = "295a64ab-8951-494e-83b4-0d1e24d20b69"
OTHER_BOOT = "07d9b9f7-cdf2-4931-8dc1-5cfbcfc7fae3"
SIMULATOR_SEQUENCE = (Mutation.RESTORE, Mutation.DEFINE_SIMULATOR_PROBE, Mutation.START_PAUSED, Mutation.RESUME)
READY_FIELDS = dict(boot_enrollment_sha256="a" * 64, world_sha256="b" * 64, prefix=b"log\nsample frame\n", offset=4, length=13)


class _JournalCase(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder) / "smoke.sqlite"

    def open(self):
        return SmokeJournal(self.path, deployment_sha256=DEPLOYMENT)


class SmokeJournalTests(_JournalCase):
    def test_reopening_an_unbound_legacy_run_does_not_create_a_host_boot_binding(self):
        original = self.open().begin(RUN, Mutation.START_PAUSED)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE simulator_host_boots")

        restarted = self.open()
        self.assertEqual(restarted.pending(), original)
        with self.assertRaisesRegex(RecoveryRequired, "run lacks a binding to this host boot"):
            restarted.require_host_boot(RUN, HOST_BOOT)
        self.assertEqual(self.open().pending(), original)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT run_id, boot_id FROM simulator_host_boots").fetchall(), [])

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

    def test_simulator_definition_intent_is_distinct_from_blackout_across_restarts(self):
        operation = Mutation.DEFINE_SIMULATOR_PROBE
        self.assertEqual(operation.value, "define-simulator-probe")
        self.assertEqual(Mutation.DEFINE_SMOKE.value, "define-smoke")
        intent = self.open().begin(RUN, operation)
        restarted = self.open()
        self.assertEqual(restarted.pending(), intent)
        with self.assertRaises(RecoveryRequired):
            restarted.acknowledge(replace(intent, operation=Mutation.DEFINE_SMOKE))
        self.assertEqual(restarted.pending(), intent)
        restarted.acknowledge(intent)
        self.assertIsNone(self.open().pending())
        self.assertTrue(self.open().acknowledged(RUN, operation))
        self.assertFalse(self.open().acknowledged(RUN, Mutation.DEFINE_SMOKE))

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


class SimulatorJournalTests(_JournalCase):
    def acknowledge(self, journal, operations, *, run_id=RUN):
        for operation in operations:
            journal.acknowledge(journal.begin(run_id, operation))

    def pin_generation(self, journal):
        journal.enroll(RUN, output=LogIdentity(7, 10), directory=LogIdentity(7, 11))
        journal.pin_definition(RUN, "c" * 64)
        journal.pin_process(RUN, ProcessGeneration(1, 12, 34))

    def test_acknowledged_operations_exclude_other_runs_and_unsettled_intents(self):
        journal = self.open()
        self.assertEqual(journal.acknowledged_operations(RUN), ())
        self.acknowledge(journal, SIMULATOR_SEQUENCE[:1])
        self.acknowledge(journal, (Mutation.RESTORE,), run_id=OTHER)
        self.acknowledge(journal, SIMULATOR_SEQUENCE[1:3])
        pending = journal.begin(RUN, Mutation.RESUME)
        self.assertEqual(self.open().acknowledged_operations(RUN), SIMULATOR_SEQUENCE[:3])
        self.assertEqual(self.open().acknowledged_operations(OTHER), (Mutation.RESTORE,))
        journal.acknowledge(pending)
        self.assertEqual(self.open().acknowledged_operations(RUN), SIMULATOR_SEQUENCE)

    def test_acknowledged_operation_limit_rejects_instead_of_truncating(self):
        journal = self.open()
        operations = (Mutation.RESTORE,) * 32
        self.acknowledge(journal, operations)
        self.assertEqual(journal.acknowledged_operations(RUN), operations)
        self.acknowledge(journal, (Mutation.RESUME,))
        with self.assertRaisesRegex(RecoveryRequired, "inspection limit"):
            journal.acknowledged_operations(RUN)

    def test_host_boot_is_canonical_per_run_immutable_and_durable(self):
        journal = self.open()
        with self.assertRaises(RecoveryRequired):
            journal.require_host_boot(RUN, HOST_BOOT)
        journal.bind_host_boot(RUN, HOST_BOOT)
        restarted = self.open()
        restarted.bind_host_boot(RUN, HOST_BOOT)
        restarted.require_host_boot(RUN, HOST_BOOT)
        with self.assertRaises(RecoveryRequired):
            restarted.require_host_boot(RUN, OTHER_BOOT)
        with self.assertRaises(RecoveryRequired):
            restarted.bind_host_boot(RUN, OTHER_BOOT)
        self.open().require_host_boot(RUN, HOST_BOOT)
        restarted.bind_host_boot(OTHER, OTHER_BOOT)
        restarted.require_host_boot(OTHER, OTHER_BOOT)
        for invalid in (None, HOST_BOOT.upper(), HOST_BOOT.replace("-", ""), "00000000-0000-0000-0000-000000000000"):
            with self.subTest(invalid=invalid):
                for operation in (restarted.bind_host_boot, restarted.require_host_boot):
                    with self.assertRaisesRegex(ValueError, "canonical nonzero UUID"):
                        operation(RUN, invalid)

    def test_ready_prefix_and_exact_range_are_durable_and_immutable(self):
        journal = self.open()
        self.assertIsNone(journal.simulator_ready(RUN))
        journal.bind_host_boot(RUN, HOST_BOOT)
        self.pin_generation(journal)
        self.acknowledge(journal, SIMULATOR_SEQUENCE)
        journal.record_simulator_ready(RUN, **READY_FIELDS)
        restarted = self.open()
        record = restarted.simulator_ready(RUN)
        self.assertEqual(record, SimulatorReadyRecord(RUN, **READY_FIELDS))
        self.assertEqual(record.prefix_sha256, sha256(READY_FIELDS["prefix"]).hexdigest())
        self.assertEqual(record.prefix[record.offset:record.offset + record.length], b"sample frame\n")
        self.assertIsNone(restarted.simulator_ready(OTHER))
        self.acknowledge(restarted, (Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET))
        restarted.record_simulator_ready(RUN, **READY_FIELDS)
        for changes in (
            {"prefix": b"log\nsample frame\nother evidence"}, {"offset": 3}, {"length": 12},
            {"boot_enrollment_sha256": "d" * 64}, {"world_sha256": "e" * 64},
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(RecoveryRequired, "different readiness"):
                restarted.record_simulator_ready(RUN, **(READY_FIELDS | changes))
        self.assertEqual(self.open().simulator_ready(RUN), record)

    def test_ready_insertion_requires_a_pinned_generation_and_no_unsettled_call(self):
        journal = self.open()
        journal.bind_host_boot(RUN, HOST_BOOT)
        self.acknowledge(journal, SIMULATOR_SEQUENCE)
        with self.assertRaisesRegex(RecoveryRequired, "pinned run generation"):
            journal.record_simulator_ready(RUN, **READY_FIELDS)
        self.pin_generation(journal)
        pending = journal.begin(OTHER, Mutation.RESTORE)
        with self.assertRaisesRegex(RecoveryRequired, "provider calls to be acknowledged"):
            journal.record_simulator_ready(RUN, **READY_FIELDS)
        self.assertIsNone(journal.simulator_ready(RUN))
        journal.acknowledge(pending)
        journal.record_simulator_ready(RUN, **READY_FIELDS)
        self.assertIsNotNone(journal.simulator_ready(RUN))

    def test_ready_insertion_requires_a_durably_bound_host_boot(self):
        journal = self.open()
        self.pin_generation(journal)
        self.acknowledge(journal, SIMULATOR_SEQUENCE)
        with self.assertRaisesRegex(RecoveryRequired, "bound host boot"):
            journal.record_simulator_ready(RUN, **READY_FIELDS)
        journal.bind_host_boot(RUN, HOST_BOOT)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE simulator_host_boots SET boot_id = ? WHERE run_id = ?", (HOST_BOOT.upper(), RUN))
        with self.assertRaisesRegex(RecoveryRequired, "host boot binding is invalid"):
            journal.record_simulator_ready(RUN, **READY_FIELDS)
        self.assertIsNone(journal.simulator_ready(RUN))

    def test_ready_insertion_rejects_partial_reordered_other_profile_or_extra_mutations(self):
        for index, operations in enumerate((
            SIMULATOR_SEQUENCE[:-1], SIMULATOR_SEQUENCE[::-1],
            (Mutation.RESTORE, Mutation.DEFINE_SMOKE, *SIMULATOR_SEQUENCE[2:]),
            (*SIMULATOR_SEQUENCE, Mutation.STOP), (Mutation.RESTORE, *SIMULATOR_SEQUENCE),
        )):
            journal = SmokeJournal(self.path.with_name(f"case-{index}.sqlite"), deployment_sha256=DEPLOYMENT)
            journal.bind_host_boot(RUN, HOST_BOOT)
            self.pin_generation(journal)
            self.acknowledge(journal, operations)
            with self.subTest(operations=operations), self.assertRaisesRegex(RecoveryRequired, "startup mutation sequence"):
                journal.record_simulator_ready(RUN, **READY_FIELDS)
            self.assertIsNone(journal.simulator_ready(RUN))

    def test_ready_insertion_bounds_the_prefix_and_validates_digests_and_range(self):
        journal = self.open()
        for changes in (
            {"prefix": b""}, {"prefix": bytearray(READY_FIELDS["prefix"])}, {"prefix": b"x" * (MAX_SIMULATOR_STARTUP_BYTES + 1)},
            {"offset": -1}, {"offset": True}, {"offset": len(READY_FIELDS["prefix"])},
            {"length": 0}, {"length": False}, {"length": 10000}, {"world_sha256": "A" * 64}, {"boot_enrollment_sha256": ""},
        ):
            with self.subTest(changed=tuple(changes)), self.assertRaises(ValueError):
                journal.record_simulator_ready(RUN, **(READY_FIELDS | changes))
        journal.bind_host_boot(RUN, HOST_BOOT)
        self.pin_generation(journal)
        self.acknowledge(journal, SIMULATOR_SEQUENCE)
        fields = READY_FIELDS | {"prefix": b"x" * MAX_SIMULATOR_STARTUP_BYTES, "offset": 0, "length": MAX_SIMULATOR_STARTUP_BYTES}
        journal.record_simulator_ready(RUN, **fields)
        self.assertEqual(journal.simulator_ready(RUN), SimulatorReadyRecord(RUN, **fields))

    def test_ready_read_rejects_tampered_prefix_instead_of_returning_it(self):
        journal = self.open()
        journal.bind_host_boot(RUN, HOST_BOOT)
        self.pin_generation(journal)
        self.acknowledge(journal, SIMULATOR_SEQUENCE)
        journal.record_simulator_ready(RUN, **READY_FIELDS)
        with closing(sqlite3.connect(self.path)) as db, db:
            changed = b"Log\nsample frame\n"
            db.execute("UPDATE simulator_ready_records SET prefix = ? WHERE run_id = ?", (changed, RUN))
        with self.assertRaisesRegex(RecoveryRequired, "recorded digest"):
            self.open().simulator_ready(RUN)
