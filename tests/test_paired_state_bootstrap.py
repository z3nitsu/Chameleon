# SPDX-License-Identifier: GPL-3.0-or-later

import sqlite3
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import patch

import test_paired_network_smoke_backend as scripted_pair
from chameleon import paired_network_smoke_session as session
from chameleon.config import ConfigurationError
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome
from chameleon.evidence_manifest import EvidenceError
from chameleon.smoke_journal import Mutation


_JOURNAL_STEPS = (
    ("SmokeJournal", session._ANALYSIS_DB),
    ("SmokeJournal", session._SIMULATOR_DB),
    ("PairedRunJournal", session._PAIRED_RUN_DB),
    ("Controller", session._CONTROLLER_DB),
)


class _BootstrapInterrupted(RuntimeError):
    pass


class PairedStateBootstrapTests(unittest.TestCase):
    @contextmanager
    def scenario(self):
        fixture = scripted_pair.PairedNetworkSmokeBackendTests()
        try:
            fixture.setUp()
            yield fixture
        finally:
            fixture.doCleanups()

    def interrupt(self, fixture, constructor_name, database, *, after):
        constructor = getattr(session, constructor_name)

        def invoke(path, *args, **kwargs):
            if Path(path).name != database:
                return constructor(path, *args, **kwargs)
            if after:
                constructor(path, *args, **kwargs)
            raise _BootstrapInterrupted(database)

        with patch.object(session, constructor_name, side_effect=invoke), self.assertRaises(_BootstrapInterrupted):
            fixture.session().run()

    def journal_bytes(self, fixture):
        return {
            name: (fixture.root / name).read_bytes()
            for _, name in _JOURNAL_STEPS
            if (fixture.root / name).is_file()
        }

    def assert_existing_only_refuses(self, fixture):
        initial_bytes = self.journal_bytes(fixture)
        self.assertEqual(fixture.mutations, [])
        with self.assertRaises(ConfigurationError):
            fixture.session().recover()
        self.assertEqual(self.journal_bytes(fixture), initial_bytes)
        self.assertEqual(fixture.mutations, [])
        with self.assertRaises((ConfigurationError, EvidenceError)):
            fixture.session().replay(fixture.run_id)
        self.assertEqual(self.journal_bytes(fixture), initial_bytes)
        self.assertEqual(fixture.mutations, [])

    def test_run_retries_initialization_at_every_partial_journal_boundary(self):
        for step, (constructor, database) in enumerate(_JOURNAL_STEPS):
            for after in (False, True):
                with self.subTest(database=database, after=after), self.scenario() as fixture:
                    self.interrupt(fixture, constructor, database, after=after)
                    self.assertEqual(fixture.bootstrap_phase, "initializing")
                    expected = {name for _, name in _JOURNAL_STEPS[:step + int(after)]}
                    self.assertEqual(set(self.journal_bytes(fixture)), expected)
                    self.assert_existing_only_refuses(fixture)
                    self.assertEqual(fixture.bootstrap_phase, "initializing")

                    record = fixture.session().run()
                    self.assertEqual(fixture.bootstrap_phase, "ready")
                    self.assertEqual(
                        (record.outcome, record.cleanup, record.evidence, record.pending),
                        (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, False),
                    )
                    self.assertEqual(fixture.bundle().manifest.outcome, Outcome.COMPLETED)

    def test_ready_state_will_not_recreate_missing_or_erased_components(self):
        for database, damage in (
            (session._ANALYSIS_DB, "missing"),
            (session._PAIRED_RUN_DB, "truncated"),
            (session._PAIRED_RUN_DB, "incomplete-schema"),
        ):
            with self.subTest(database=database, damage=damage), self.scenario() as fixture:
                fixture.session()._controller(allow_new=True)
                self.assertEqual(fixture.bootstrap_phase, "ready")
                path = fixture.root / database
                if damage == "truncated":
                    path.write_bytes(b"")
                elif damage == "incomplete-schema":
                    with closing(sqlite3.connect(path)) as db, db:
                        db.execute("DROP TABLE paired_simulator_ready")
                else:
                    path.unlink()
                self.assert_existing_only_refuses(fixture)
                damaged = self.journal_bytes(fixture)
                with self.assertRaises(ConfigurationError):
                    fixture.session().run()
                self.assertEqual(self.journal_bytes(fixture), damaged)
                self.assertEqual(fixture.bootstrap_phase, "ready")
                self.assertEqual(fixture.mutations, [])

    def test_interrupted_initialization_refuses_existing_evidence_or_a_lease(self):
        for interferer in ("evidence/existing-artifact", f"{session._CONTROLLER_DB}.lease"):
            with self.subTest(interferer=interferer), self.scenario() as fixture:
                self.interrupt(fixture, "Controller", session._CONTROLLER_DB, after=True)
                path = fixture.root / interferer
                path.write_bytes(b"pre-existing state")
                previous = self.journal_bytes(fixture)

                with self.assertRaises(ConfigurationError):
                    fixture.session().run()
                self.assertEqual(self.journal_bytes(fixture), previous)
                self.assertEqual(path.read_bytes(), b"pre-existing state")
                self.assertEqual(fixture.bootstrap_phase, "initializing")
                self.assertEqual(fixture.mutations, [])

    def test_interrupted_initialization_refuses_an_existing_role_mutation_intent(self):
        with self.scenario() as fixture:
            self.interrupt(fixture, "Controller", session._CONTROLLER_DB, after=False)
            journal = session.SmokeJournal(fixture.root / session._ANALYSIS_DB, deployment_sha256=fixture.lab.analysis.sha256)
            journal.begin(fixture.run_id, Mutation.RESTORE)
            original = self.journal_bytes(fixture)

            with self.assertRaisesRegex(ConfigurationError, "contains lifecycle activity"):
                fixture.session().run()
            self.assertEqual(self.journal_bytes(fixture), original)
            self.assertNotIn(session._CONTROLLER_DB, original)
            self.assertEqual(fixture.bootstrap_phase, "initializing")
            self.assertEqual(fixture.mutations, [])

    def test_legacy_complete_state_is_adopted_without_new_provider_operations(self):
        with self.scenario() as fixture:
            original = fixture.session().run()
            sealed = fixture.bundle().verify()
            mutations = tuple(fixture.mutations)
            fixture.bootstrap_phase = None

            self.assertIsNone(fixture.session().recover())
            self.assertEqual(fixture.bootstrap_phase, "ready")
            self.assertEqual(tuple(fixture.mutations), mutations)
            self.assertEqual(fixture.bundle().verify(), sealed)
            self.assertEqual(original.run_id, fixture.run_id)

    def test_unmarked_partial_state_is_never_adopted(self):
        with self.scenario() as fixture:
            self.interrupt(fixture, "SmokeJournal", session._ANALYSIS_DB, after=True)
            fixture.bootstrap_phase = None
            partial = self.journal_bytes(fixture)
            self.assertEqual(set(partial), {session._ANALYSIS_DB})
            self.assert_existing_only_refuses(fixture)

            with self.assertRaises(ConfigurationError):
                fixture.session().run()
            self.assertEqual(self.journal_bytes(fixture), partial)
            self.assertIsNone(fixture.bootstrap_phase)
            self.assertEqual(fixture.mutations, [])


if __name__ == "__main__":
    unittest.main()
