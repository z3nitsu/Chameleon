# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.console_capture import LogIdentity
from chameleon.controller import Controller, Phase
from chameleon.smoke_backend import smoke_run_spec
from chameleon.smoke_cli import _REGISTRY_SCHEMA, _domain_registry_name
from chameleon.smoke_control import SmokeLab
from chameleon.smoke_journal import Mutation, SmokeJournal
from chameleon.worlds import load_world
from test_smoke_control import BINDING, BOOT_POLICY, DOMAIN_XML, ENROLLED, GENERATION, POLICY
from test_smoke_evidence import WORLD
from tools import blackout_recovery_journal as journal_read


RUN = "a" * 32
OTHER = "b" * 32
BOOT = "11111111-2222-4333-8444-555555555555"
WRONG_BOOT = "66666666-7777-4888-8999-aaaaaaaaaaaa"
STARTED = "2026-12-09T01:00:00+00:00"
ENDED = "2026-12-09T01:00:10+00:00"
DEFINITION = "e" * 64
STARTUP = (Mutation.RESTORE, Mutation.DEFINE_SMOKE, Mutation.START_PAUSED, Mutation.RESUME)
EXECUTION = (
    Phase.VALIDATE, Phase.VERIFY_IDLE, Phase.RESTORE, Phase.APPLY_WORLD,
    Phase.PREPARE_COLLECTION, Phase.VERIFY_LIVE, Phase.EXECUTE,
)
RECOVERY = (Phase.RECOVER, Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE, Phase.FINISH, Phase.PUBLISH)


class BlackoutRecoveryJournalTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = root / "state"
        self.state.mkdir(mode=0o700)
        self.disk = root / "disk"
        self.disk.mkdir(mode=0o700)
        info = self.state.stat()
        self.identity = LogIdentity(info.st_dev, info.st_ino)
        self.lab = SmokeLab("blackout-qualification", BINDING, POLICY, DOMAIN_XML, BOOT_POLICY, ENROLLED.qemu_policy, ENROLLED.log_policy)
        self.registry = self.disk / _domain_registry_name(BINDING)
        self._write(self.registry, _REGISTRY_SCHEMA)
        self._write(self.registry, "INSERT INTO state_registration VALUES (1,?,?,?,?)",
                    self.lab.sha256, str(self.state), str(info.st_dev), str(info.st_ino))
        self.controller_path = self.state / "controller.sqlite3"
        Controller(self.controller_path, self.lab.lab_id, object(), lab_binding_sha256=self.lab.sha256)
        self.mutations_path = self.state / "mutations.sqlite3"
        self.mutations = SmokeJournal(self.mutations_path, deployment_sha256=self.lab.sha256)
        self.spec = smoke_run_spec(load_world(WORLD))
        self.enterContext(patch.object(journal_read, "_protected_files", side_effect=self._local_sqlite_files))

    @contextmanager
    def _local_sqlite_files(self, path, _names, *, state_root=False):
        self.assertEqual(path, self.state if state_root else Path(BINDING.disk_path).parent)
        yield (self.state, self.identity) if state_root else (self.disk, LogIdentity(0, 1))

    @staticmethod
    def _write(path, statement, *values):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(statement, values)

    def _phases(self, phases):
        for phase in phases:
            self._write(self.controller_path, "INSERT INTO events(run_id,phase,timestamp_utc) VALUES (?,?,?)",
                        RUN, phase, STARTED)

    def _allocate(self, *, operations=STARTUP, phases=EXECUTION):
        spec = self.spec
        self._write(self.controller_path, """INSERT INTO runs
            (run_id,fixture_id,fixture_sha256,world_sha256,timeout_seconds,start_utc,reset_required,
             collection_attempted,publication_pending) VALUES (?,?,?,?,?,?,1,1,1)""",
                    RUN, spec.fixture_id, spec.fixture_sha256, spec.world_sha256, spec.timeout_seconds, STARTED)
        self._phases(phases)
        self.mutations.bind_host_boot(RUN, BOOT)
        self.mutations.enroll(RUN, output=LogIdentity(7, 8), directory=LogIdentity(7, 9))
        self.mutations.pin_definition(RUN, DEFINITION)
        self.mutations.pin_process(RUN, GENERATION)
        for operation in operations:
            self.mutations.acknowledge(self.mutations.begin(RUN, operation))

    def _complete(self, *, stop=True):
        self._phases(RECOVERY)
        self._write(self.controller_path, """UPDATE runs SET outcome='interrupted',cleanup='verified',
                    pending=0,publication_pending=0,end_utc=? WHERE run_id=?""", ENDED, RUN)
        operations = (Mutation.STOP,) if stop else ()
        for operation in (*operations, Mutation.DEFINE_BLANK, Mutation.RESET):
            self.mutations.acknowledge(self.mutations.begin(RUN, operation))

    def _observe(self, *, spec=None, boot=BOOT):
        return journal_read.observe_acknowledged_resume(self.state, lab=self.lab, spec=spec or self.spec, host_boot_id=boot)

    def _verify(self, resume):
        return journal_read.verify_recovered_journals(self.state, lab=self.lab, spec=self.spec, resume=resume)

    def test_idle_and_reread_of_one_acknowledged_resume_do_not_change_sqlite_bytes(self):
        self.assertEqual(journal_read.verify_idle_journals(self.state, lab=self.lab), self.identity)
        self.assertIsNone(self._observe())
        self._allocate()
        paths = (self.registry, self.controller_path, self.mutations_path)
        original = tuple(path.read_bytes() for path in paths)
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "no pending run"):
            journal_read.verify_idle_journals(self.state, lab=self.lab)
        resume = self._observe()
        self.assertEqual((resume.run_id, resume.started_utc, resume.host_boot_id), (RUN, STARTED, BOOT))
        self.assertEqual((resume.identity.process, resume.identity.output, resume.identity.directory),
                         (GENERATION, LogIdentity(7, 8), LogIdentity(7, 9)))
        self.assertEqual(self._observe(), resume)
        self.assertEqual(tuple(path.read_bytes() for path in paths), original)

    def test_pending_resume_has_no_receipt_even_if_provider_effect_may_have_occurred(self):
        self._allocate(operations=STARTUP[:-1])
        self.assertIsNone(self._observe())
        intent = self.mutations.begin(RUN, Mutation.RESUME)
        self.assertIsNone(self._observe())
        self.mutations.acknowledge(intent)
        self.assertEqual(self._observe().run_id, RUN)
        self.mutations.begin(OTHER, Mutation.STOP)
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "unacknowledged"):
            self._observe()

    def test_resume_rejects_wrong_binding_boot_spec_and_lifecycle(self):
        self._allocate()
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "host boot"):
            self._observe(boot=WRONG_BOOT)
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "run specification"):
            self._observe(spec=replace(self.spec, timeout_seconds=self.spec.timeout_seconds + 1))
        self._write(self.controller_path, "UPDATE events SET phase='recover' WHERE run_id=? AND phase='execute'", RUN)
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "startup order"):
            self._observe()
        self._write(self.registry, "UPDATE state_registration SET state_inode='999'")
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "already-registered state root"):
            self._observe()

    def test_recovered_same_run_and_rejects_pending_or_changed_process(self):
        self._allocate()
        resume = self._observe()
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "pending"):
            self._verify(resume)
        self._complete()
        self.assertTrue(self._verify(resume))
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "registered resume"):
            self._verify(replace(resume, state_identity=LogIdentity(9, 9)))
        self._write(self.mutations_path, "UPDATE enrollments SET pid=pid+1 WHERE run_id=?", RUN)
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "process or console"):
            self._verify(resume)

    def test_natural_stop_and_rejection_of_cleanup_or_publication_drift(self):
        self._allocate()
        resume = self._observe()
        self._complete(stop=False)
        self.assertFalse(self._verify(resume))
        self._write(self.controller_path, "UPDATE runs SET publication_pending=1 WHERE run_id=?", RUN)
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "pending"):
            self._verify(resume)
        self._write(self.controller_path, "UPDATE runs SET publication_pending=0 WHERE run_id=?", RUN)
        self.mutations.acknowledge(self.mutations.begin(RUN, Mutation.RESET))
        with self.assertRaisesRegex(journal_read.BlackoutJournalError, "cleanup operations"):
            self._verify(resume)

    def test_sqlite_mode_refuses_writes_and_never_creates_missing_files(self):
        with journal_read._read_database(self.controller_path) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM runs")
        path = self.state / "missing.sqlite3"
        with self.assertRaises(sqlite3.OperationalError), journal_read._read_database(path):
            self.fail("opened a missing journal")
        self.assertFalse(path.exists())


@unittest.skipUnless(sys.platform == "linux", "requires anchored Linux filesystem reads")
class BlackoutRecoveryJournalPathTests(unittest.TestCase):
    def test_protected_open_brackets_inode_and_rejects_sidecar_and_symlink(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            name = "controller.sqlite3"
            path = root / name
            BlackoutRecoveryJournalTests._write(path, "CREATE TABLE test(value INTEGER)")
            with journal_read._protected_files(root, (name,), state_root=True) as (anchor, _):
                with journal_read._read_database(anchor / name) as db:
                    self.assertEqual(db.execute("SELECT * FROM test").fetchall(), [])
            sidecar = root / f"{name}-wal"
            sidecar.touch()
            with self.assertRaisesRegex(journal_read.BlackoutJournalError, "sidecars"), journal_read._protected_files(root, (name,)):
                self.fail("accepted a WAL sidecar")
            sidecar.unlink()
            saved = root / "saved.sqlite3"
            with self.assertRaisesRegex(journal_read.BlackoutJournalError, "changed"), journal_read._protected_files(root, (name,)):
                path.rename(saved)
                path.write_bytes(saved.read_bytes())
            path.unlink()
            path.symlink_to(saved)
            with self.assertRaisesRegex(journal_read.BlackoutJournalError, "private file bounds"), journal_read._protected_files(root, (name,)):
                self.fail("accepted a symlinked journal")
