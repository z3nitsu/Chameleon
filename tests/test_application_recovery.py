# SPDX-License-Identifier: GPL-3.0-or-later
"""Crash cut points under a real directory lease, with simulated guest ownership."""

from dataclasses import asdict
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.application_backup import backup_runs, restore_backup, verify_backup
from chameleon.application_quarantine import _MARKER
from chameleon.application_repair import enroll_storage, storage_health
from chameleon.application_run import _capture, recover_application, run_application, verify_run
from chameleon.application_storage import journal_capacity
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.linux_file_publication import rename_noreplace
from chameleon.qemu_guard_identity import QemuGuardIdentity, QemuGuardIdentityError
from test_application_run import image, stage_facts


class Crash(BaseException):
    pass


def before_final_rename(fd, source, destination):
    if source == "active":
        raise Crash
    rename_noreplace(fd, source, destination)


def completed(image, serial, budget, record):
    for name, facts in stage_facts().items():
        if name == "retired":
            os.write(serial, b"CHAMELEON READY 1\nCHAMELEON RESULT exit 0 -\nCHAMELEON END 1\n")
        record(name, facts)


@unittest.skipUnless(sys.platform == "linux", "Linux directory and serial locks")
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.runs = root / "runs"
        self.store = root / "objects"
        self.runs.mkdir(mode=0o700)
        self.store.mkdir(mode=0o700)
        self.active = self.runs / "active"
        self.image = image(self.runs)
        self.enterContext(patch("chameleon.application_run.prepare_guest", return_value=self.image))
        self.launch = self.enterContext(patch("chameleon.application_run.provision"))
        self.prove = self.enterContext(patch("chameleon.application_recovery.prove_qemu_guard_absent", return_value=True))
        self.owner = QemuGuardIdentity(
            72, "6840b104-2af1-4c25-8f53-bfea46f7876f", 456, 8, 91, 4, 4026531836, 4, 22, 8, 1, 7, 200,
        )

    def run_guest(self):
        return run_application(self.store / "profile", self.store, "0" * 64, plan_sha256=self.image.digest, authorized=True)

    def crash(self, after):
        def drop(image, serial, budget, record):
            if after != "start":
                record("dispatch", {"argv_sha256": "a" * 64})
            if after == "owner":
                record("owner", asdict(self.owner))
                os.write(serial, b"partial")
            raise Crash

        self.launch.side_effect = drop
        with self.assertRaises(Crash):
            self.run_guest()
        return json.loads((self.active / "start.json").read_bytes())["run_id"]

    def witnessed(self):
        state, witness = self.runs.parent / "state", self.runs.parent / "witness"
        for directory in (state, witness):
            directory.mkdir(mode=0o700)
        self.enterContext(patch("chameleon.application_registry._check_devices", return_value=None))
        self.enterContext(patch.dict(os.environ, CHAMELEON_STORAGE_STATE=str(state),
                                     CHAMELEON_STORAGE_WITNESS=str(witness)))
        enroll_storage(self.runs)
        return witness

    def test_witness_rejects_missing_run_even_with_idle_confirmation(self):
        witness = self.witnessed()
        run_id = self.crash("start")
        report = storage_health(self.runs)
        self.assertEqual(report["witnessed_run"], run_id)
        saved = self.active.rename(self.runs.parent / "offline")
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs, idle_incident=report["incident_sha256"])
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_called_once()
        saved.rename(self.active)
        self.assertEqual(recover_application(self.runs)["recovered"]["run_id"], run_id)
        self.assertFalse(storage_health(self.runs)["quarantined"])
        self.assertEqual(len(list(witness.iterdir())), 1)

    def test_witness_clearance_failure_verifies_published_run_on_retry(self):
        witness = self.witnessed()
        run_id = self.crash("start")
        running, = witness.glob("running-*")
        sync = os.fsync
        failed = False

        def fail(fd):
            nonlocal failed
            if not failed and os.path.samestat(os.fstat(fd), witness.stat()) and not running.exists():
                failed = True
                raise OSError(errno.EIO, "witness sync")
            sync(fd)

        with patch("os.fsync", fail), self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        self.assertTrue(failed)
        self.assertTrue(running.exists())
        path = self.runs / run_id / "receipt.json"
        original = path.read_bytes()
        saved = path.rename(self.runs.parent / "missing")
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        saved.rename(path)
        self.assertIsNone(recover_application(self.runs)["recovered"])
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(storage_health(self.runs)["quarantined"])

    def test_witness_failure_prevents_guest_provisioning(self):
        self.witnessed()
        with patch("chameleon.application_witness.Witness.record_run", side_effect=OSError(errno.EIO, "write")):
            with self.assertRaises(ConfigurationError):
                self.run_guest()
        self.launch.assert_not_called()
        self.assertTrue(storage_health(self.runs)["quarantined"])
        self.assertEqual(recover_application(self.runs)["recovered"]["cleanup"], "not-started")
        self.assertFalse(storage_health(self.runs)["quarantined"])

    def test_unconfirmed_cleanup_retains_witness_beyond_journal_loss(self):
        self.witnessed()

        def dispatch(image, serial, budget, record):
            record("dispatch", stage_facts()["dispatch"])
            raise OSError("cleanup unknown")

        self.launch.side_effect = dispatch
        result = self.run_guest()
        self.assertEqual(result["cleanup"], "unconfirmed")
        self.assertEqual(storage_health(self.runs)["witnessed_run"], result["run_id"])
        self.active.rename(self.runs.parent / "offline")
        with self.assertRaises(ConfigurationError):
            journal_capacity([self.runs])
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_called_once()

    def test_completed_launch_clears_witness(self):
        self.witnessed()
        self.launch.side_effect = completed
        self.assertTrue(self.run_guest()["ok"])
        self.assertFalse(storage_health(self.runs)["quarantined"])

    def test_backup_rebuilds_one_private_root_for_multiple_runs_without_reexecution(self):
        self.witnessed()
        self.launch.side_effect = completed
        source = storage_health(self.runs)["enrollment_sha256"]
        runs = [(self.runs / result["run_id"], result["receipt_sha256"])
                for result in (self.run_guest(), self.run_guest())]
        backup = self.runs.parent / "backup"
        destination = self.runs.parent / "new"
        pin = backup_runs(backup, runs, [])["backup_sha256"]
        self.assertEqual(verify_backup(backup, pin)["runs"], 2)
        self.runs.rename(self.runs.parent / "lost")
        for name in ("CHAMELEON_STORAGE_STATE", "CHAMELEON_STORAGE_WITNESS"):
            path = Path(os.environ[name])
            path.rename(path.with_suffix(".lost"))
            path.mkdir(mode=0o700)
        report = restore_backup(backup, destination, pin)
        self.assertEqual(set(report["enrollments"]), {source})
        for directory, digest in runs:
            self.assertTrue(verify_run(destination / source / directory.name, digest)["run_ok"])
        self.assertEqual(self.launch.call_count, 2)

    def check_corruption(self, path, changed, outcome="interrupted"):
        run = json.loads((self.active / "start.json").read_bytes())["run_id"]
        original = path.read_bytes()
        self.assertNotEqual(changed, original)
        self.assertEqual(len(changed), len(original))
        path.write_bytes(changed)
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.assertEqual(path.read_bytes(), changed)
        path.write_bytes(original)
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_called_once()
        self.prove.assert_not_called()

        recovered = recover_application(self.runs)["recovered"]
        self.assertEqual(recovered["run_id"], run)
        directory = self.runs / run
        self.assertEqual((directory / path.name).read_bytes(), original)
        verified = verify_run(directory, recovered["receipt_sha256"])
        self.assertEqual(verified["outcome"], outcome)
        self.assertEqual(verified["run_ok"], outcome == "completed")

    def test_changed_owner_blocks_recovery_before_guard_lookup(self):
        self.crash("owner")
        owner = self.active / "owner.json"
        event = json.loads(owner.read_bytes())
        event["facts"]["pid"] += 1
        self.check_corruption(owner, canonical_json(event))
        self.assertEqual(self.prove.call_args.args[0], self.owner)

    def test_changed_console_after_retirement_requires_explicit_recovery(self):
        def stop(*args):
            completed(*args)
            raise Crash

        self.launch.side_effect = stop
        with self.assertRaises(Crash):
            self.run_guest()
        self.assertTrue((self.active / "retired.json").exists())
        self.assertFalse((self.active / "receipt.json").exists())
        console = self.active / "console.raw"
        self.check_corruption(console, console.read_bytes().replace(b"exit 0", b"exit 1"))

    def test_changed_installed_receipt_requires_explicit_recovery(self):
        self.launch.side_effect = completed
        with patch("chameleon.application_run.rename_noreplace", before_final_rename), self.assertRaises(Crash):
            self.run_guest()
        path = self.active / "receipt.json"
        receipt = json.loads(path.read_bytes())
        receipt["finished_ns"] ^= 1
        self.check_corruption(path, canonical_json(receipt), "completed")

    def test_transient_capture_error_cannot_certify_a_different_result(self):
        def faulty_capture(*args):
            return _capture(*args).replace(b"exit 0", b"exit 1")

        self.launch.side_effect = completed
        with patch("chameleon.application_run._capture", faulty_capture), self.assertRaises(ConfigurationError):
            self.run_guest()
        self.assertIn(b"exit 0", (self.active / "console.raw").read_bytes())
        self.assertFalse((self.active / "receipt.json").exists())
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_called_once()
        recovered = recover_application(self.runs)["recovered"]
        verified = verify_run(self.runs / recovered["run_id"], recovered["receipt_sha256"])
        self.assertEqual((verified["outcome"], verified["cleanup"]), ("interrupted", "retired"))

    def test_unreadable_retirement_console_preserves_cleanup_without_certifying_evidence(self):
        self.launch.side_effect = completed
        with patch("chameleon.application_run._read", side_effect=OSError(errno.EIO, "metadata error")):
            with self.assertRaises(ConfigurationError):
                self.run_guest()
        retired = json.loads((self.active / "retired.json").read_bytes())
        self.assertTrue(retired["facts"]["reaped"])
        self.assertIsNone(retired["journal_sha256"])
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        with self.assertRaisesRegex(ConfigurationError, "quarantined"):
            self.run_guest()
        self.assertFalse((self.active / "receipt.json").exists())
        self.launch.assert_called_once()

    def test_metadata_failure_quarantines_until_explicit_recovery(self):
        run = self.crash("dispatch")
        for code in (errno.ESTALE, errno.EUCLEAN):
            with self.subTest(code=code), patch("chameleon.application_recovery.journal_names",
                                                side_effect=OSError(code, "metadata error")):
                with self.assertRaises(ConfigurationError):
                    recover_application(self.runs)
            with self.assertRaisesRegex(ConfigurationError, "quarantined"):
                journal_capacity([self.runs])
            with self.assertRaisesRegex(ConfigurationError, "quarantined"):
                self.run_guest()
        self.launch.assert_called_once()
        self.assertEqual(recover_application(self.runs)["recovered"]["run_id"], run)
        self.assertFalse((self.runs / _MARKER).exists())
        self.assertTrue(journal_capacity([self.runs])["filesystems"])

    def test_metadata_error_looking_up_marker_also_blocks_automatic_retry(self):
        from chameleon import boot_artifacts

        self.crash("dispatch")
        lookup = boot_artifacts._entry_stat
        failed = False

        def fault(name, parent):
            nonlocal failed
            if name == _MARKER and not failed:
                failed = True
                raise OSError(errno.EIO, "directory read")
            return lookup(name, parent)

        with patch.object(boot_artifacts, "_entry_stat", fault), self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        self.assertTrue(failed)
        with self.assertRaisesRegex(ConfigurationError, "quarantined"):
            self.run_guest()
        self.launch.assert_called_once()
        self.assertEqual(recover_application(self.runs)["recovered"]["outcome"], "interrupted")

    def test_failed_quarantine_clear_sync_restores_marker_and_checks_final_pin(self):
        run = self.restore_damaged_start()
        marker = self.runs / _MARKER
        sync = os.fsync
        parent = self.runs.stat()
        failed = False

        def fail_clear(fd):
            nonlocal failed
            if not failed and os.path.samestat(os.fstat(fd), parent) and not marker.exists():
                failed = True
                raise OSError(errno.EIO, "marker removal sync")
            sync(fd)

        with patch("os.fsync", side_effect=fail_clear), self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        self.assertTrue(failed)
        receipt = self.runs / run / "receipt.json"
        self.assertEqual(json.loads(marker.read_bytes())["receipt_sha256"], sha256(receipt.read_bytes()).hexdigest())
        with self.assertRaisesRegex(ConfigurationError, "quarantined"):
            self.run_guest()
        self.assertIsNone(recover_application(self.runs)["recovered"])
        self.assertFalse(marker.exists())

    def restore_damaged_start(self):
        run = self.crash("dispatch")
        start = self.active / "start.json"
        original = start.read_bytes()
        start.write_bytes(original[:-1])
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        start.write_bytes(original)
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_called_once()
        return run

    def test_repaired_start_and_crash_after_rename_require_finalized_verification(self):
        run = self.restore_damaged_start()

        def stop(fd, source, destination):
            rename_noreplace(fd, source, destination)
            if source == "active":
                raise Crash

        with patch("chameleon.application_recovery.rename_noreplace", stop), self.assertRaises(Crash):
            recover_application(self.runs)
        self.assertFalse(self.active.exists())
        path = self.runs / run / "receipt.json"
        original = path.read_bytes()
        path.write_bytes(original[:-1])
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        path.write_bytes(original)
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_called_once()
        self.assertIsNone(recover_application(self.runs)["recovered"])
        verified = verify_run(path.parent, sha256(original).hexdigest())
        self.assertEqual(verified["outcome"], "interrupted")
        self.launch.side_effect = completed
        self.assertTrue(self.run_guest()["ok"])

    def test_quarantine_symlink_refused_even_when_target_is_a_valid_marker(self):
        run = self.restore_damaged_start()
        marker = self.runs / _MARKER
        target = self.store / "original-marker"
        marker.rename(target)
        original = target.read_bytes()
        before = target.stat()
        marker.symlink_to(target)
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_called_once()
        self.assertTrue(marker.is_symlink())
        self.assertTrue(os.path.samestat(before, target.stat()))
        self.assertEqual(target.read_bytes(), original)
        marker.unlink()
        target.rename(marker)
        self.assertEqual(recover_application(self.runs)["recovered"]["run_id"], run)

    def test_recovery_checks_exact_guard_and_preserves_partial_when_absent(self):
        run = self.crash("owner")
        self.prove.return_value = False
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_called_once()
        self.assertEqual(self.prove.call_args.args[0], self.owner)
        self.assertFalse((self.active / "receipt.json").exists())
        self.prove.return_value = True
        result = recover_application(self.runs)["recovered"]
        self.assertEqual((result["run_id"], result["cleanup"]), (run, "absent"))
        self.assertEqual((self.runs / run / "console.raw").read_bytes(), b"partial")
        verified = verify_run(self.runs / run, result["receipt_sha256"])
        self.assertFalse(verified["run_ok"])
        self.assertEqual(verified["outcome"], "interrupted")
        self.assertIsNone(recover_application(self.runs)["recovered"])

    def test_inherited_console_lease_blocks_attempt_before_guard_identity(self):
        import fcntl

        run = self.crash("dispatch")
        with (self.active / "console.raw").open("rb") as guard:
            fcntl.flock(guard.fileno(), fcntl.LOCK_EX)
            with self.assertRaises(ConfigurationError):
                recover_application(self.runs)
        self.launch.side_effect = OSError
        result = self.run_guest()
        self.assertEqual(result["recovered"]["run_id"], run)
        self.assertNotEqual(result["run_id"], run)
        self.assertEqual(result["recovered"]["cleanup"], "not-started")
        self.prove.assert_not_called()

    def test_interrupted_receipt_write_preserves_the_journal_for_retry(self):
        run = self.crash("start")
        with patch("chameleon.application_recovery.rename_noreplace", side_effect=OSError):
            with self.assertRaises(ConfigurationError):
                recover_application(self.runs)
        self.assertTrue(self.active.exists())
        self.assertEqual(recover_application(self.runs)["recovered"]["run_id"], run)

    def test_console_sync_failure_prevents_activation_and_dispatch(self):
        sync = os.fsync

        def fail_console(fd):
            for console in self.runs.glob(".starting-*/console.raw"):
                if os.path.samestat(console.stat(), os.fstat(fd)):
                    raise OSError(errno.EIO, "empty console sync")
            sync(fd)

        with patch("os.fsync", side_effect=fail_console), self.assertRaises(ConfigurationError):
            self.run_guest()
        self.launch.assert_not_called()
        self.assertFalse(self.active.exists())
        self.assertIsNone(recover_application(self.runs)["recovered"])

    def test_failed_directory_sync_after_each_stage_never_seals_a_stale_receipt(self):
        sync = os.fsync
        facts = stage_facts()

        def provider(image, serial, budget, record):
            record("dispatch", facts["dispatch"])
            try:
                for name in ("owner", "admitted", "resumed"):
                    record(name, facts[name])
            finally:
                record("retired", facts["retired"])

        self.launch.side_effect = provider
        for stage in facts:
            with self.subTest(stage=stage):
                failed = False

                def fail_once(fd):
                    nonlocal failed
                    if (not failed and (self.active / (stage + ".json")).exists()
                            and os.path.samestat(self.active.stat(), os.fstat(fd))):
                        failed = True
                        raise OSError(errno.EIO, "stage directory sync")
                    sync(fd)

                with patch("os.fsync", side_effect=fail_once), self.assertRaises(ConfigurationError):
                    self.run_guest()
                self.assertTrue(failed)
                self.assertFalse((self.active / "receipt.json").exists())
                expected = {name for name in facts if (self.active / (name + ".json")).exists()}
                self.assertIn(stage, expected)
                recovered = recover_application(self.runs)["recovered"]
                path = self.runs / recovered["run_id"]
                self.assertEqual(set(json.loads((path / "receipt.json").read_bytes())["stages"]), expected)
                verified = verify_run(path, recovered["receipt_sha256"])
                self.assertEqual(verified["outcome"], "interrupted")
                self.assertEqual(verified["cleanup"], "not-started" if stage == "dispatch" else "retired")
                self.assertIsNone(recover_application(self.runs)["recovered"])
        self.prove.assert_not_called()

    def test_retirement_flushes_final_console_and_preserves_cleanup_on_sync_failure(self):
        sync = os.fsync
        console = self.active / "console.raw"
        retired = self.active / "retired.json"

        def provider(image, serial, budget, record):
            for stage, facts in stage_facts().items():
                if stage == "retired":
                    os.write(serial, b"last guest output")
                record(stage, facts)

        self.launch.side_effect = provider
        for fail in (False, True):
            with self.subTest(fail=fail):
                flushed = False

                def observe(fd):
                    nonlocal flushed
                    if console.exists() and os.path.samestat(console.stat(), os.fstat(fd)) and not flushed:
                        self.assertFalse(retired.exists())
                        self.assertEqual(console.read_bytes(), b"last guest output")
                        flushed = True
                        if fail:
                            raise OSError(errno.ENOSPC, "console writeback failed")
                    sync(fd)

                with patch("os.fsync", side_effect=observe):
                    if fail:
                        with self.assertRaises(ConfigurationError):
                            self.run_guest()
                    else:
                        self.run_guest()
                self.assertTrue(flushed)
                if fail:
                    self.assertTrue(retired.exists())
                    self.assertFalse((self.active / "receipt.json").exists())
                    result = recover_application(self.runs)["recovered"]
                    self.assertEqual((result["outcome"], result["cleanup"]), ("interrupted", "retired"))
                    self.assertFalse(result["run_ok"])

    def test_durable_receipt_wins_over_crash_during_final_publication(self):
        run = self.crash("start")
        with patch("chameleon.application_recovery.rename_noreplace", before_final_rename), self.assertRaises(Crash):
            recover_application(self.runs)
        original = (self.active / "receipt.json").read_bytes()
        self.assertEqual(recover_application(self.runs)["recovered"]["run_id"], run)
        self.assertEqual((self.runs / run / "receipt.json").read_bytes(), original)

    def test_second_crash_keeps_interrupted_receipt_over_staged_success(self):
        def stop(fd, source, destination):
            if destination == "receipt.json":
                raise Crash
            rename_noreplace(fd, source, destination)

        self.launch.side_effect = completed
        with patch("chameleon.application_recovery.rename_noreplace", side_effect=stop), self.assertRaises(Crash):
            self.run_guest()
        pending, = self.active.glob(".writing-*")
        staged = pending.read_bytes()
        self.assertTrue(json.loads(staged)["ok"])
        self.assertFalse((self.active / "receipt.json").exists())

        with patch("chameleon.application_recovery.rename_noreplace", before_final_rename), self.assertRaises(Crash):
            recover_application(self.runs)
        installed = (self.active / "receipt.json").read_bytes()
        old = recover_application(self.runs)["recovered"]
        path = self.runs / old["run_id"]
        self.assertEqual(old["receipt_sha256"], sha256(installed).hexdigest())
        self.assertEqual((path / pending.name).read_bytes(), staged)
        result = verify_run(path, old["receipt_sha256"])
        self.assertEqual((result["outcome"], result["cleanup"]), ("interrupted", "retired"))
        self.assertFalse(result["run_ok"])
        self.assertIsNone(recover_application(self.runs)["recovered"])
        self.launch.assert_called_once()

    def test_unproven_owner_after_boot_change_blocks_recovery_and_new_launch(self):
        self.crash("owner")
        self.prove.side_effect = QemuGuardIdentityError("different boot")
        before = {p.name: p.read_bytes() for p in self.active.iterdir()}
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        with self.assertRaises(ConfigurationError):
            self.run_guest()
        self.assertEqual({p.name: p.read_bytes() for p in self.active.iterdir()}, before)
        self.launch.assert_called_once()

    def test_torn_or_legacy_identity_and_untrusted_console_are_quarantined(self):
        self.crash("owner")
        owner = self.active / "owner.json"
        original = owner.read_bytes()
        for data in (original[:-1], original.replace(b'"pidfd_inode"', b'"missing"'), b"{}"):
            owner.write_bytes(data)
            with self.assertRaises(ConfigurationError):
                recover_application(self.runs)
        owner.write_bytes(original)
        path = self.active / "console.raw"
        path.rename(self.store / "original")
        path.write_bytes(b"replacement")
        path.chmod(0o600)
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        self.prove.assert_not_called()
