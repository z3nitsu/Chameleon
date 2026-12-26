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

from chameleon.application_run import recover_application, run_application, verify_run
from chameleon.config import ConfigurationError
from chameleon.linux_file_publication import rename_noreplace
from chameleon.qemu_guard_identity import QemuGuardIdentity, QemuGuardIdentityError
from test_application_run import image, stage_facts


class Crash(BaseException):
    pass


def before_final_rename(fd, source, destination):
    if source == "active":
        raise Crash
    rename_noreplace(fd, source, destination)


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
        def completed(image, serial, budget, record):
            for name, facts in stage_facts().items():
                record(name, facts)
            os.write(serial, b"CHAMELEON READY 1\nCHAMELEON RESULT exit 0 -\nCHAMELEON END 1\n")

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
