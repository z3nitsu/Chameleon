# SPDX-License-Identifier: GPL-3.0-or-later
"""Check journal measurements against private, on-disk SQLite controller state."""

from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import journal_storage
from chameleon.__main__ import main
from chameleon.controller import Controller
from chameleon.controller_lease_observation import observe_controller_lease
from chameleon.evidence_manifest import EvidenceError
from chameleon.paired_run_journal import PairedRunJournal
from chameleon.paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
from chameleon.smoke_cli import _CONTROLLER_DB, _MUTATION_DB
from chameleon.smoke_journal import Mutation, SmokeJournal
import test_controller as fixture


PIN = fixture.LAB_BINDING_SHA256
LEASE = _CONTROLLER_DB + ".lease"


@unittest.skipUnless(sys.platform == "linux", "requires Linux allocation and controller lease observations")
class JournalStorageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.backend = fixture.RecordingBackend()
        self.publisher = fixture.RecordingPublisher()
        self.controller = Controller(self.state / _CONTROLLER_DB, fixture.LAB_ID, self.backend,
                                     lab_binding_sha256=PIN, publisher=self.publisher)

    def _single(self):
        return SmokeJournal(self.state / _MUTATION_DB, deployment_sha256=PIN)

    def _paired(self):
        analysis = SmokeJournal(self.state / _ANALYSIS_DB, deployment_sha256="a" * 64)
        simulator = SmokeJournal(self.state / _SIMULATOR_DB, deployment_sha256="b" * 64)
        PairedRunJournal(
            self.state / _PAIRED_RUN_DB, deployment_sha256=PIN,
            analysis=analysis, simulator=simulator, provider_generation=(101, 123),
        )
        return analysis, simulator

    def _measure(self):
        return journal_storage.measure_journal_storage(self.state, deployment_sha256=PIN)

    def _snapshot(self):
        result = {}
        for path in self.state.iterdir():
            info = path.lstat()
            result[path.name] = (info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_blocks, path.read_bytes())
        return result

    def _check(self, profile, *, runs, events):
        before = self._snapshot()
        connect = sqlite3.connect

        def read_only(database, **options):
            self.assertTrue(options.get("uri"))
            self.assertIn("mode=ro", database)
            return connect(database, **options)

        with patch("sqlite3.connect", side_effect=read_only):
            report = self._measure()
        self.assertEqual(self._snapshot(), before)
        self.assertNotIn(str(self.state), json.dumps(report))
        self.assertEqual((report["schema_version"], report["scope"]), (2, "managed-journal-storage"))
        boot = Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()
        self.assertEqual(report["host_boot_sha256"], sha256(boot).hexdigest())
        self.assertNotIn(boot.decode(), json.dumps(report))
        self.assertEqual((report["profile"], report["deployment_sha256"]), (profile, PIN))
        self.assertRegex(report["state_identity_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual((report["run_count"], report["event_count"]), (runs, events))
        self.assertIs(report["live_containment_verified"], False)
        start, end = (datetime.fromisoformat(report[key]) for key in ("checked_from_utc", "checked_until_utc"))
        self.assertEqual((start.utcoffset(), end.utcoffset()), (timedelta(), timedelta()))
        self.assertLessEqual(start, end)
        self.assertEqual(report["stat_block_bytes"], 512)
        names = {"controller": _CONTROLLER_DB, "analysis": _MUTATION_DB, "lease": LEASE}
        if profile == "paired":
            names.update(analysis=_ANALYSIS_DB, simulator=_SIMULATOR_DB, paired=_PAIRED_RUN_DB)
        self.assertEqual(report["files"].keys(), names.keys())
        logical = allocated = 0
        for role, name in names.items():
            item = report["files"][role]
            if name == LEASE and name not in before:
                self.assertIsNone(item)
                continue
            info = (self.state / name).stat()
            self.assertRegex(item["identity_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual((item["logical_bytes"], item["allocated_bytes"]), (info.st_size, info.st_blocks * 512))
            logical += info.st_size
            allocated += info.st_blocks * 512
        self.assertEqual((report["total_logical_bytes"], report["total_allocated_bytes"]), (logical, allocated))
        return report

    def test_missing_invalid_or_changed_host_boot_fails_closed(self):
        self._single()
        boot = journal_storage.read_host_boot_id()
        zero = "00000000-0000-0000-0000-000000000000"
        for readings in ([OSError()], [zero], ["unknown"], [boot, zero]):
            with self.subTest(readings=readings), patch.object(journal_storage, "read_host_boot_id", side_effect=readings):
                with self.assertRaises(EvidenceError):
                    self._measure()

    def test_single_before_first_lease_and_after_publication(self):
        self._single()
        before = self._check("single", runs=0, events=0)
        self.assertFalse((self.state / LEASE).exists())
        self.assertEqual(before["run_ids_sha256"], sha256(b"").hexdigest())
        run = self.controller.run(fixture.SPEC)
        after = self._check("single", runs=1, events=len(self.controller.events(run.run_id)))
        expected = sha256(sha256(b"").digest() + bytes.fromhex(run.run_id)).digest()
        self.assertEqual(after["run_ids_sha256"], expected.hex())
        self.assertEqual(before["state_identity_sha256"], after["state_identity_sha256"])
        self.assertEqual(before["files"]["controller"]["identity_sha256"],
                         after["files"]["controller"]["identity_sha256"])
        (self.state / LEASE).unlink()
        with self.assertRaises(EvidenceError):
            self._measure()
        self.assertFalse((self.state / LEASE).exists())

    def test_paired_counts_both_roles_and_requires_settled_calls(self):
        journals = self._paired()
        run = self.controller.run(fixture.SPEC)
        for role in journals:
            intent = role.begin(run.run_id, Mutation.RESTORE)
            with self.assertRaises(EvidenceError):
                self._measure()
            self.assertEqual(role.pending(), intent)
            role.acknowledge(intent)
        self._check("paired", runs=1, events=len(self.controller.events(run.run_id)))

    def test_held_lease_is_refused_and_still_held_by_the_same_process(self):
        self._single()
        with self.controller._lease():
            lease = self.state / LEASE
            before = observe_controller_lease(lease)
            self.assertEqual(before[0], "observed")
            with self.assertRaises(EvidenceError):
                self._measure()
            self.assertEqual(observe_controller_lease(lease), before)

    def test_unavailable_second_lease_read_cannot_confirm_the_first(self):
        self._single()
        self.controller.run(fixture.SPEC)
        readings = [("not-observed", None), ("unavailable", None)]
        with patch.object(journal_storage, "observe_controller_lease", side_effect=readings):
            with self.assertRaises(EvidenceError):
                self._measure()

    def test_failed_cleanup_or_unpublished_evidence_blocks_measurement(self):
        self._single()
        self.backend.hooks["reset"] = fixture._fail
        self.assertTrue(self.controller.run(fixture.SPEC).recovery_required)
        with self.assertRaises(EvidenceError):
            self._measure()
        self.backend.hooks.clear()
        self.assertFalse(self.controller.recover().pending)

        def unavailable(_record, _budget):
            raise RuntimeError("publication failed")

        self.publisher.hook = unavailable
        record = self.controller.run(fixture.SPEC)
        self.assertTrue(record.publication_pending)
        with self.assertRaises(EvidenceError):
            self._measure()
        self.assertEqual(self.controller.get(record.run_id), record)
        # A contradictory pending bit cannot hide an unacknowledged publication.
        with closing(sqlite3.connect(self.state / _CONTROLLER_DB)) as db, db:
            db.execute("UPDATE runs SET pending=0 WHERE publication_pending=1")
        with self.assertRaises(EvidenceError):
            self._measure()

    def test_refuses_sidecars_for_journals_and_lease(self):
        self._paired()
        self.controller.run(fixture.SPEC)
        for name in (_CONTROLLER_DB, _PAIRED_RUN_DB, _ANALYSIS_DB, _SIMULATOR_DB, LEASE):
            for suffix in ("-journal", "-wal", "-shm"):
                with self.subTest(name=name, suffix=suffix):
                    sidecar = self.state / (name + suffix)
                    sidecar.write_bytes(b"preserve")
                    with self.assertRaises(EvidenceError):
                        self._measure()
                    self.assertEqual(sidecar.read_bytes(), b"preserve")
                    sidecar.unlink()

    def test_refuses_incomplete_mixed_and_crossed_profiles(self):
        self._paired()
        simulator = self.state / _SIMULATOR_DB
        saved = simulator.rename(self.root / "original")
        with self.assertRaises(EvidenceError):
            self._measure()
        self.assertFalse(simulator.exists())
        saved.rename(simulator)
        self._single()
        with self.assertRaises(EvidenceError):
            self._measure()
        (self.state / _MUTATION_DB).unlink()
        with closing(sqlite3.connect(simulator)) as db, db:
            db.execute("UPDATE deployment SET sha256 = ?", ("c" * 64,))
        with self.assertRaises(EvidenceError):
            self._measure()

    def test_refuses_writable_or_aliased_files_and_nonprivate_state(self):
        self._single()
        journal = self.state / _MUTATION_DB
        for target, mode in ((journal, 0o620), (self.state, 0o750)):
            target.chmod(mode)
            with self.assertRaises(EvidenceError):
                self._measure()
            target.chmod(0o700 if target == self.state else 0o600)
        alias = self.root / "alias"
        os.link(journal, alias)
        with self.assertRaises(EvidenceError):
            self._measure()
        journal.unlink()
        journal.symlink_to(alias)
        with self.assertRaises(EvidenceError):
            self._measure()

    def test_detects_in_place_change_or_identical_replacement_during_observation(self):
        self._single()
        self.controller.run(fixture.SPEC)
        journal = self.state / _MUTATION_DB
        replacement = self.root / "replacement"
        replacement.write_bytes(journal.read_bytes())

        def readings(replace):
            yield "not-observed", None
            if replace:
                replacement.replace(journal)
            else:
                info = journal.stat()
                os.utime(journal, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
            yield "not-observed", None

        for replace in (False, True):
            with self.subTest(replace=replace), patch.object(
                journal_storage, "observe_controller_lease", side_effect=readings(replace)
            ) as observe:
                with self.assertRaises(EvidenceError):
                    self._measure()
                self.assertEqual(observe.call_count, 2)

    def _cli(self, *args, success=True):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(["evidence", *args])
        self.assertEqual(code, 0 if success else 1, err.getvalue())
        output, empty = (out, err) if success else (err, out)
        self.assertEqual(empty.getvalue(), "")
        self.assertNotIn(str(self.state), output.getvalue())
        self.assertIs(json.loads(output.getvalue())["ok"], success)
        return output.getvalue().encode()

    def test_cli_compares_only_pinned_measurements(self):
        self._single()
        measure = ("measure-journal-storage", str(self.state), "--deployment-sha256")
        self._cli(*measure, "0" * 64, success=False)
        before = self.root / "before.json"
        before.write_bytes(self._cli(*measure, PIN))
        self.controller.run(fixture.SPEC)
        after = self.root / "after.json"
        after.write_bytes(self._cli(*measure, PIN))
        compare = ("compare-journal-storage", "--before", str(before), "--before-sha256",
                   sha256(before.read_bytes()).hexdigest(), "--after", str(after), "--after-sha256")
        result = json.loads(self._cli(*compare, sha256(after.read_bytes()).hexdigest()))
        self.assertEqual(result["run_count"], {"before": 0, "after": 1, "delta": 1})
        self.assertIs(result["files"]["lease"]["created"], True)
        self._cli(*compare, "0" * 64, success=False)
