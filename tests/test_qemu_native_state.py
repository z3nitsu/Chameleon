# SPDX-License-Identifier: GPL-3.0-or-later
"""Protected native state leases over owned temporary SQLite files."""

from contextlib import closing, contextmanager
from dataclasses import replace
import errno
from multiprocessing import get_context
import os
from pathlib import Path, PurePosixPath
import signal
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import qemu_native_state as native_state
from chameleon.controller import RecoveryRequired
from chameleon.qemu_batch_journal import BatchMember, BatchOperation, QemuBatchJournal
from chameleon.qemu_native_state import NativeQemuStateEnrollment, open_native_qemu_state


_DEPLOYMENT = "a" * 64
_RUN = "b" * 32
_BOOT = "bc102136-6324-4781-87ca-96ee49ffca82"
_ROSTER = (BatchMember("owned", "probe", "bbe3cc6f-c3b3-4b1b-8c23-ac37b72382c7"),)
_READY_SECONDS = 15


def _hold_enrolled_lease(enrollment, channel):
    with channel, open_native_qemu_state(enrollment, operator_authorized=True):
        channel.send("held")
        if not channel.poll(30) or channel.recv() != "release":
            raise RuntimeError("The test lease holder did not receive its release")


def _leave_hot_journal_under_lease(enrollment, channel):
    with channel, open_native_qemu_state(enrollment, operator_authorized=True):
        path = enrollment.root / "batch.sqlite3"
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
            if db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise RuntimeError("The test writer requires a rollback journal")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA cache_size=2")
            db.execute("PRAGMA cache_spill=1")
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE batch_enrollment SET deployment_sha256 = ?", ("9" * 64,))
            db.execute("UPDATE batch_members SET pending = NULL WHERE pending = 'start-paused'")
            # Force dirty pages into the main file before the process dies.
            db.execute("CREATE TABLE rollback_probe (block BLOB)")
            db.executemany("INSERT INTO rollback_probe VALUES (?)", [(bytes(8192),)] * 40)
            channel.send("dirty")
            if not channel.poll(30) or channel.recv() != "release":
                raise RuntimeError("The test writer did not receive its release")


class NativeStateEnrollmentTests(unittest.TestCase):
    enrollment = NativeQemuStateEnrollment(PurePosixPath("/owned/state"), 1001, 3, 40, 41, _DEPLOYMENT, _ROSTER)

    def test_portable_enrollment_rejects_malformed_or_ambiguous_physical_scope(self):
        for edits in (
            {"root": "/owned/state"}, {"root": PurePosixPath("owned/state")},
            {"root": PurePosixPath("/owned/../state")}, {"root": PurePosixPath("//owned/state")},
            {"uid": 0}, {"uid": True}, {"device": -1}, {"directory_inode": 41},
            {"journal_inode": 0}, {"deployment_sha256": _DEPLOYMENT.upper()},
            {"members": ()}, {"members": _ROSTER * 2},
        ):
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                replace(self.enrollment, **edits)

    def test_explicit_authority_and_exact_recovery_bool_precede_linux_operations(self):
        for mode in ({"operator_authorized": 1}, {"operator_authorized": False}, {"operator_authorized": True, "recover": 0}):
            with self.subTest(mode=mode), patch("chameleon.qemu_native_state._linux_flags") as linux_flags:
                with self.assertRaises(RecoveryRequired), open_native_qemu_state(self.enrollment, **mode):
                    self.fail("An unauthorized or malformed lease reached the provider")
                linux_flags.assert_not_called()


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "getresuid") and os.getuid() > 0 and os.getresuid() == (os.getuid(),) * 3,
    "requires an unprivileged Linux process with unchanged UID",
)
class NativeStateLeaseTests(unittest.TestCase):
    def setUp(self):
        self.temp_root = Path(self.enterContext(TemporaryDirectory(dir="/tmp"))).resolve(strict=True)
        self.root = self.temp_root / "state"
        self.root.mkdir(mode=0o700)
        self.root.chmod(0o700)
        self.database = self.root / "batch.sqlite3"
        self.database.touch(mode=0o600, exist_ok=False)
        self.database.chmod(0o600)
        QemuBatchJournal(self.database, deployment_sha256=_DEPLOYMENT, members=_ROSTER)
        parent, db = self.root.stat(), self.database.stat()
        self.enrollment = NativeQemuStateEnrollment(self.root, os.getuid(), parent.st_dev, parent.st_ino, db.st_ino, _DEPLOYMENT, _ROSTER)

    def open_state(self, *, recover=False):
        return open_native_qemu_state(self.enrollment, recover=recover, operator_authorized=True)

    def create_state(self, root, *, members=_ROSTER):
        return native_state.create_native_qemu_state(
            PurePosixPath(root), deployment_sha256=_DEPLOYMENT, members=members, operator_authorized=True,
        )

    def observed_enrollment(self, root, members=_ROSTER):
        directory, database = root.stat(), (root / "batch.sqlite3").stat()
        self.assertEqual(stat.S_IMODE(directory.st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(database.st_mode), 0o600)
        self.assertEqual(database.st_nlink, 1)
        self.assertEqual((directory.st_uid, database.st_uid), (os.getuid(), os.getuid()))
        self.assertEqual(directory.st_dev, database.st_dev)
        self.assertEqual(set(root.iterdir()), {root / "batch.sqlite3"})
        return NativeQemuStateEnrollment(
            PurePosixPath(root), os.getuid(), directory.st_dev, directory.st_ino, database.st_ino, _DEPLOYMENT, members,
        )

    def test_bootstrap_publishes_original_idle_enrollment_for_two_environments(self):
        root = self.temp_root / "new-state"
        members = (*_ROSTER, BatchMember("another-environment", "probe", "9110e4e4-a5ed-4f13-be42-06dd95af3971"))
        existing = self.database.read_bytes()
        receipt = self.create_state(root, members=members)
        self.assertEqual(receipt, self.observed_enrollment(root, members))
        self.assertEqual(self.database.read_bytes(), existing)
        self.assertEqual(set(self.temp_root.iterdir()), {self.root, root})
        with open_native_qemu_state(receipt, operator_authorized=True) as lease:
            self.assertFalse(lease.recover)
            self.assertEqual(lease.journal.members, tuple(sorted(members)))
            self.assertIsNone(lease.journal.active_run_id())
            lease.journal.require_idle_launch_storage()
            with self.assertRaises(RecoveryRequired):
                lease.journal.states(_RUN)

    def test_bootstrap_refuses_existing_state_files_and_links_without_replacing_them(self):
        file = self.temp_root / "existing-file"
        file.write_bytes(b"operator-owned contents")
        link = self.temp_root / "existing-link"
        link.symlink_to(file.name)
        missing = self.temp_root / "missing-target"
        dangling = self.temp_root / "dangling-link"
        dangling.symlink_to(missing.name)
        existing = self.database.read_bytes()
        for root in (self.root, file, link, dangling):
            with self.subTest(root=root.name):
                before = root.lstat()
                with self.assertRaises(RecoveryRequired):
                    self.create_state(root)
                after = root.lstat()
                self.assertEqual(
                    (after.st_dev, after.st_ino, after.st_mode, after.st_mtime_ns, after.st_ctime_ns),
                    (before.st_dev, before.st_ino, before.st_mode, before.st_mtime_ns, before.st_ctime_ns),
                )
        self.assertEqual(self.database.read_bytes(), existing)
        self.assertEqual(file.read_bytes(), b"operator-owned contents")
        self.assertEqual(os.readlink(link), file.name)
        self.assertEqual(os.readlink(dangling), missing.name)
        self.assertFalse(missing.exists())

    def test_bootstrap_lost_rename_race_preserves_the_competing_destination(self):
        root = self.temp_root / "contested-state"
        installed = []
        original_rename = native_state.rename_noreplace

        def collide(directory_fd, source_name, target_name):
            self.assertEqual(target_name, root.name)
            self.assertTrue(source_name.startswith(".chameleon-qemu-"))
            self.assertEqual(os.fstat(directory_fd).st_ino, self.temp_root.stat().st_ino)
            root.mkdir(mode=0o700)
            installed.append(root.stat().st_ino)
            original_rename(directory_fd, source_name, target_name)

        with patch.object(native_state, "rename_noreplace", side_effect=collide) as rename:
            with self.assertRaises(RecoveryRequired):
                self.create_state(root)
        rename.assert_called_once()
        self.assertEqual(installed, [root.stat().st_ino])
        self.assertEqual(list(root.iterdir()), [])

    def test_bootstrap_parent_sync_failure_leaves_published_state_intact(self):
        root = self.temp_root / "sync-uncertain-state"
        parent = self.temp_root.stat()
        original_fsync = os.fsync
        failures = []

        def fail_after_publication(fd):
            current = os.fstat(fd)
            if (current.st_dev, current.st_ino) == (parent.st_dev, parent.st_ino) and root.is_dir():
                failures.append(root.stat().st_ino)
                raise OSError(errno.EIO, "scripted post-publication parent sync failure")
            original_fsync(fd)

        with patch.object(native_state.os, "fsync", side_effect=fail_after_publication):
            with self.assertRaisesRegex(RecoveryRequired, "may already be installed"):
                self.create_state(root)
        self.assertEqual(failures, [root.stat().st_ino])
        enrollment = self.observed_enrollment(root)
        database = root / "batch.sqlite3"
        before = database.read_bytes()
        with open_native_qemu_state(enrollment, operator_authorized=True) as lease:
            lease.journal.require_idle_launch_storage()
            self.assertIsNone(lease.journal.active_run_id())
        with self.assertRaises(RecoveryRequired):
            self.create_state(root)
        self.assertEqual(self.observed_enrollment(root), enrollment)
        self.assertEqual(database.read_bytes(), before)

    @contextmanager
    def start_worker(self, operation, expected):
        spawn = get_context("spawn")
        caller, worker = spawn.Pipe()
        with caller, worker:
            child = spawn.Process(target=operation, args=(self.enrollment, worker))
            child.start()
            worker.close()
            try:
                self.assertTrue(caller.poll(_READY_SECONDS), "The test child missed its readiness deadline")
                self.assertEqual(caller.recv(), expected)
                yield child, caller
            finally:
                if child.is_alive():
                    child.kill()
                    child.join(_READY_SECONDS)
                child.close()

    def require_refusal_before_sqlite(self, *, recover=False):
        with patch("chameleon.qemu_native_state.QemuBatchJournal") as journal:
            with self.assertRaises(RecoveryRequired), self.open_state(recover=recover):
                self.fail("Unsafe state reached SQLite")
            journal.assert_not_called()

    def test_other_process_has_exclusive_lease_until_release_or_death(self):
        for abrupt in (False, True):
            with self.subTest(abrupt=abrupt), self.start_worker(_hold_enrolled_lease, "held") as (child, ready):
                with self.assertRaisesRegex(RecoveryRequired, "already has a lease"), self.open_state():
                    self.fail("A second process acquired the same directory lease")
                if abrupt:
                    child.kill()
                else:
                    ready.send("release")
                child.join(_READY_SECONDS)
                self.assertEqual(child.exitcode, -signal.SIGKILL if abrupt else 0)
                with self.open_state() as lease:
                    self.assertFalse(lease.recover)
                    journal = lease.journal
                    self.assertIsNone(journal.active_run_id())
                with self.assertRaises(RecoveryRequired):
                    journal.active_run_id()

    def test_original_root_rename_and_replacement_refuses_current_and_fresh_lease(self):
        baseline = self.database.read_bytes()
        parked_root = self.temp_root / "original-state"
        with self.assertRaises(RecoveryRequired), self.open_state() as lease:
            self.root.rename(parked_root)
            self.root.mkdir(mode=0o700)
            self.root.chmod(0o700)
            self.database.write_bytes(baseline)
            self.database.chmod(0o600)
            lease.recheck()
        self.require_refusal_before_sqlite()
        self.assertEqual((parked_root / self.database.name).read_bytes(), baseline)
        self.assertEqual(self.database.read_bytes(), baseline)

    def test_original_database_replacement_refuses_current_and_fresh_lease(self):
        baseline = self.database.read_bytes()
        parked_database = self.temp_root / "original-database.sqlite3"
        with self.assertRaises(RecoveryRequired), self.open_state() as lease:
            journal = lease.journal
            self.database.rename(parked_database)
            self.database.write_bytes(baseline)
            self.database.chmod(0o600)
            journal.active_run_id()
        self.require_refusal_before_sqlite()
        self.assertEqual(parked_database.read_bytes(), baseline)
        self.assertEqual(self.database.read_bytes(), baseline)

    def test_invalid_rollback_links_refuse_without_changing_unrelated_file(self):
        unrelated = self.temp_root / "unrelated"
        raw = b"\0" * 512 + b"unrelated retained bytes"
        unrelated.write_bytes(raw)
        unrelated.chmod(0o600)
        sidecar = self.root / "batch.sqlite3-journal"
        baseline = self.database.read_bytes()
        for link in (os.symlink, os.link):
            with self.subTest(link=link.__name__):
                link(unrelated, sidecar)
                before = sidecar.lstat()
                self.require_refusal_before_sqlite(recover=True)
                self.assertEqual((sidecar.lstat().st_ino, sidecar.lstat().st_nlink), (before.st_ino, before.st_nlink))
                self.assertEqual(unrelated.read_bytes(), raw)
                self.assertEqual(self.database.read_bytes(), baseline)
                sidecar.unlink()

    def test_sqlite_wal_and_shm_sidecars_refuse_before_open(self):
        for suffix in ("-wal", "-shm"):
            with self.subTest(suffix=suffix):
                sidecar = self.root / (self.database.name + suffix)
                sidecar.touch(mode=0o600, exist_ok=False)
                self.require_refusal_before_sqlite()
                self.assertTrue(sidecar.exists())
                sidecar.unlink()

    def test_dead_leased_writer_requires_explicit_rollback_and_original_state_is_restored(self):
        with self.open_state() as lease:
            journal = lease.journal
            owner, = journal.reserve(_RUN, _BOOT)
            pending = journal.begin(owner, BatchOperation.START_PAUSED)
            original = journal.states(_RUN)
        baseline = self.database.read_bytes()
        sidecar = self.root / "batch.sqlite3-journal"

        with self.start_worker(_leave_hot_journal_under_lease, "dirty") as (child, _):
            with self.assertRaisesRegex(RecoveryRequired, "already has a lease"), self.open_state(recover=True):
                self.fail("Recovery opened the database while the dirty writer held the lease")
            child.kill()
            child.join(_READY_SECONDS)
            self.assertEqual(child.exitcode, -signal.SIGKILL)

        dirty = self.database.read_bytes(), sidecar.read_bytes()
        self.assertNotEqual(dirty[0], baseline)
        self.assertGreater(len(dirty[1]), 512)
        self.assertEqual(stat.S_IMODE(sidecar.stat().st_mode), 0o600)
        with self.assertRaises(RecoveryRequired), self.open_state():
            self.fail("The read-only lease accepted an unrecovered hot journal")
        self.assertEqual((self.database.read_bytes(), sidecar.read_bytes()), dirty)

        with self.open_state(recover=True) as lease:
            self.assertTrue(lease.recover)
            self.assertEqual(lease.journal.active_run_id(), _RUN)
            states = lease.journal.states(_RUN)
            self.assertEqual(states, original)
            self.assertEqual(states[0].pending, pending)
            self.assertEqual(self.database.read_bytes(), baseline)
            self.assertFalse(sidecar.exists())
        with self.open_state() as lease:
            self.assertEqual(lease.journal.states(_RUN), original)


if __name__ == "__main__":
    unittest.main()
