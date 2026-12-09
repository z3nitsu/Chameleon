# SPDX-License-Identifier: GPL-3.0-or-later
"""Safe immutable spool retries for synthetic local storage failures."""

from dataclasses import replace
import errno
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import smoke_evidence as spool
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome
from chameleon.evidence import EvidenceError
from chameleon.managed_evidence import PUBLICATION_DIRECTORY
import test_smoke_evidence as fixture


PAYLOAD = b"original scoped bytes\n"
LIMIT = 64
CAPACITY_ERRORS = (errno.ENOSPC, getattr(errno, "EDQUOT", 122))


def _with_changed_timestamp(info, field):
    fields, extra = info.__reduce__()[1]
    return os.stat_result(fields, {**extra, field: getattr(info, field) + 1_000_000})


class ManagedSpoolCapacityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.stage = self.root / "console.stage"
        self.pending = self.root / ".console.stage.pending"

    def test_repeated_short_writes_and_capacity_failures_leave_no_extra_pending_files(self):
        prior = self.root / "previous.stage"
        spool._commit_once(prior, b"prior run", LIMIT)
        real_fdopen = os.fdopen
        for error_number in (*CAPACITY_ERRORS, None):
            def limited_fdopen(fd, mode):
                stream = real_fdopen(fd, mode)
                if mode == "wb":
                    write = stream.write

                    def limited_write(data):
                        count = write(data[:3])
                        stream.flush()
                        if error_number is not None:
                            raise OSError(error_number, "test-owned spool capacity")
                        return count

                    stream.write = limited_write
                return stream

            with self.subTest(errno=error_number), patch.object(spool.os, "fdopen", side_effect=limited_fdopen):
                for _ in range(4):
                    with self.assertRaisesRegex(EvidenceError, "durably stage"):
                        spool._commit_once(self.stage, PAYLOAD, LIMIT)
                    self.assertEqual(list(self.root.iterdir()), [prior])
                    self.assertEqual(prior.read_bytes(), b"prior run")
        spool._commit_once(self.stage, PAYLOAD, LIMIT)
        self.assertEqual(self.stage.read_bytes(), PAYLOAD)

    def test_file_sync_failure_reclaims_only_the_owned_uncommitted_inode(self):
        for error_number in CAPACITY_ERRORS:
            with self.subTest(errno=error_number), patch.object(spool.os, "fsync", side_effect=OSError(error_number, "quota")):
                with self.assertRaisesRegex(EvidenceError, "durably stage"):
                    spool._commit_once(self.stage, PAYLOAD, LIMIT)
                self.assertFalse(self.stage.exists())
                self.assertFalse(self.pending.exists())

    def test_committed_rename_ack_loss_repeats_sync_without_replacing_evidence(self):
        with patch.object(spool, "_sync_directory", side_effect=OSError(errno.ENOSPC, "directory sync")):
            with self.assertRaisesRegex(EvidenceError, "durably stage"):
                spool._commit_once(self.stage, PAYLOAD, LIMIT)
        original = self.stage.stat()
        self.assertEqual(self.stage.read_bytes(), PAYLOAD)
        self.assertFalse(self.pending.exists())
        with patch.object(spool, "_sync_directory", wraps=spool._sync_directory) as sync:
            spool._commit_once(self.stage, PAYLOAD, LIMIT)
            sync.assert_called_once_with(self.root)
        self.assertEqual(self.stage.stat().st_ino, original.st_ino)
        with self.assertRaisesRegex(EvidenceError, "differs"):
            spool._commit_once(self.stage, b"different data", LIMIT)
        self.assertEqual(self.stage.read_bytes(), PAYLOAD)

    def test_interrupted_child_leaves_a_reusable_fixed_pending_slot(self):
        code = (
            "import os, sys\n"
            "fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)\n"
            "os.write(fd, bytes.fromhex(sys.argv[2]))\n"
            "os._exit(17)\n"
        )
        for name, data in (("partial.stage", PAYLOAD[:5]), ("complete.stage", PAYLOAD)):
            with self.subTest(name=name):
                stage = self.root / name
                pending = self.root / f".{name}.pending"
                child = subprocess.run((sys.executable, "-B", "-c", code, str(pending), data.hex()), timeout=10, check=False)
                self.assertEqual(child.returncode, 17)
                old_inode = pending.stat().st_ino
                self.assertEqual(pending.read_bytes(), data)
                spool._commit_once(stage, PAYLOAD, LIMIT)
                self.assertEqual(stage.read_bytes(), PAYLOAD)
                self.assertFalse(pending.exists())
                if data == PAYLOAD:
                    self.assertEqual(stage.stat().st_ino, old_inode)

    @unittest.skipUnless(os.name == "nt", "requires Windows path and handle timestamp handling")
    def test_pending_recovery_accepts_cached_path_times_with_same_bytes_and_inode(self):
        inspect_pending = spool._pending_stage_info
        for field in ("st_mtime_ns", "st_ctime_ns"):
            with self.subTest(field=field):
                self.pending.write_bytes(PAYLOAD)
                inode = self.pending.stat().st_ino

                def stale_path_time(path, maximum):
                    return _with_changed_timestamp(inspect_pending(path, maximum), field)

                with patch.object(spool, "_pending_stage_info", side_effect=stale_path_time):
                    spool._commit_once(self.stage, PAYLOAD, LIMIT)
                self.assertEqual(self.stage.read_bytes(), PAYLOAD)
                self.assertEqual(self.stage.stat().st_ino, inode)
                self.assertFalse(self.pending.exists())
                self.stage.unlink()

    def test_pending_recovery_rejects_timestamp_changes_on_the_same_handle(self):
        self.pending.write_bytes(PAYLOAD)
        self.pending.chmod(0o600)
        fstat = os.fstat
        reads = 0

        def change_second_read(fd):
            nonlocal reads
            info = fstat(fd)
            reads += 1
            return _with_changed_timestamp(info, "st_mtime_ns") if reads == 2 else info

        with patch.object(spool.os, "fstat", side_effect=change_second_read):
            with self.assertRaisesRegex(EvidenceError, "changed during verification"):
                spool._commit_once(self.stage, PAYLOAD, LIMIT)
        self.assertEqual(self.pending.read_bytes(), PAYLOAD)
        self.assertFalse(self.stage.exists())

    def test_pending_recovery_rechecks_bytes_after_closing_the_handle(self):
        self.pending.write_bytes(PAYLOAD)
        self.pending.chmod(0o600)
        recover_pending = spool._recover_pending_stage
        different = b"X" * len(PAYLOAD)

        def recover_then_change(path, payload, maximum):
            original = recover_pending(path, payload, maximum)
            path.write_bytes(different)
            return original

        with patch.object(spool, "_recover_pending_stage", side_effect=recover_then_change):
            with self.assertRaisesRegex(EvidenceError, "bytes differ"):
                spool._commit_once(self.stage, PAYLOAD, LIMIT)
        self.assertEqual(self.pending.read_bytes(), different)
        self.assertFalse(self.stage.exists())

    def test_refuses_unexpected_pending_entry_without_erasing_it(self):
        self.pending.mkdir()
        with self.assertRaisesRegex(EvidenceError, "protected derivative slot"):
            spool._commit_once(self.stage, PAYLOAD, LIMIT)
        self.assertTrue(self.pending.is_dir())
        self.pending.rmdir()
        oversized = b"A" * (LIMIT + 1)
        self.pending.write_bytes(oversized)
        self.pending.chmod(0o600)
        with self.assertRaisesRegex(EvidenceError, "protected derivative slot"):
            spool._commit_once(self.stage, PAYLOAD, LIMIT)
        self.assertEqual(self.pending.read_bytes(), oversized)
        self.assertFalse(self.stage.exists())

    @unittest.skipUnless(os.name == "posix", "requires native protected symbolic-link handling")
    def test_rejects_linked_pending_slot_and_keeps_unexpected_target(self):
        target = self.root / "prior-state"
        target.write_bytes(b"keep me")
        target.chmod(0o600)
        for link in (lambda: self.pending.symlink_to(target), lambda: os.link(target, self.pending)):
            link()
            with self.assertRaisesRegex(EvidenceError, "protected derivative slot"):
                spool._commit_once(self.stage, PAYLOAD, LIMIT)
            self.assertEqual(target.read_bytes(), b"keep me")
            self.assertFalse(self.stage.exists())
            self.pending.unlink()


class BlackoutUnreservedCapacityTests(unittest.TestCase):
    def setUp(self):
        lab = self.fixture = fixture.SmokeEvidenceTests()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.directory = lab.root / ".blackout-smoke" / fixture.RUN
        self.directory.mkdir(parents=True)
        self.pending = self.directory / ".reservation.json.pending"
        self.record = lab.terminal(outcome=Outcome.FAILED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE, pending=True)
        self.budget = Budget(fixture.RUN, monotonic() + 15)

    def test_only_safe_unreserved_terminal_run_can_acknowledge_without_bundle(self):
        self.pending.write_bytes(b"unfinished reservation")
        self.pending.chmod(0o600)
        for record in (
            replace(self.record, exit_code=0), replace(self.record, evidence=EvidenceStatus.PARTIAL),
            replace(self.record, cleanup=CleanupStatus.FAILED), replace(self.record, end_utc=None),
        ):
            with self.subTest(record=record), self.assertRaisesRegex(EvidenceError, "no durable reservation"):
                self.fixture.store.publish_terminal(record, self.budget)
            self.assertTrue(self.pending.is_file())
        self.assertIsNone(self.fixture.store.publish_terminal(self.record, self.budget))
        self.assertFalse(self.pending.exists())
        self.assertFalse((self.fixture.root / fixture.RUN).exists())

    def test_missing_reservation_with_staged_or_published_evidence_refuses_acknowledgement(self):
        publication = self.directory.parent / PUBLICATION_DIRECTORY
        publication.mkdir()
        for new in (self.directory / "console.stage", self.directory / "resources.stage", publication / fixture.RUN,
                    self.fixture.root / fixture.RUN):
            with self.subTest(path=new.name):
                new.mkdir()
                with self.assertRaisesRegex(EvidenceError, "has no reservation"):
                    self.fixture.store.publish_terminal(self.record, self.budget)
                self.assertTrue(new.is_dir())
                new.rmdir()
