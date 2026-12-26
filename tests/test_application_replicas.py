# SPDX-License-Identifier: GPL-3.0-or-later
"""Select a complete pinned archive before starting replacement enrollment."""

from contextlib import redirect_stderr, redirect_stdout
import errno
from io import StringIO
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from chameleon import application_backup as archive
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
import test_application_backup as backups


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux operator required")
class ReplicaTests(unittest.TestCase):
    def setUp(self):
        self.fixture = backups.BackupTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.primary = self.fixture.backup
        self.replica = self.fixture.base / "replica"
        self.target = self.fixture.dest
        self.pin = self.fixture.create()
        self.fixture.domains("new")

    def replicate(self):
        result = archive.replicate_backup(self.primary, self.replica, self.pin)
        self.assertIs(result["created"], True)
        self.assertEqual(result["backup_sha256"], self.pin)

    def restore(self):
        return archive.restore_backup(self.primary, self.target, self.pin, replicas=[self.replica])

    def record_install(self, *args, **kwargs):
        # The publication worker has its own address space.
        with (self.fixture.base / "installs").open("a") as stream:
            print("attempt", file=stream)
        raise OSError(errno.EDQUOT, "quota")

    def console(self, tree, index=0):
        return tree / self.fixture.sources[index] / self.fixture.runs[index][0].name / "console.raw"

    def test_replication_is_idempotent_and_never_repairs_in_place(self):
        self.replicate()
        saved = self.console(self.replica)
        self.assertFalse(saved.samefile(self.console(self.primary)))
        inode = saved.stat().st_ino
        retry = archive.replicate_backup(self.primary, self.replica, self.pin)
        self.assertIs(retry["created"], False)
        self.assertEqual(saved.stat().st_ino, inode)
        saved.write_bytes(b"preserve")
        with self.assertRaises(ConfigurationError):
            archive.replicate_backup(self.primary, self.replica, self.pin)
        self.assertEqual(saved.read_bytes(), b"preserve")
        self.assertTrue(archive.verify_backup(self.primary, self.pin)["ok"])

    def test_primary_preferred_and_changed_replacement_preserved(self):
        self.replicate()
        self.assertEqual(self.restore()["source_index"], 0)
        changed = self.console(self.target)
        changed.write_bytes(b"keep")
        self.primary.rename(self.primary.with_suffix(".offline"))
        with self.assertRaises(ConfigurationError):
            self.restore()
        self.assertEqual(changed.read_bytes(), b"keep")

    def test_audit_reports_every_copy_and_cli_fails_on_degraded_set(self):
        self.replicate()
        missing = self.fixture.base / "absent"
        result = archive.verify_backup(self.primary, self.pin, replicas=[self.replica])
        self.assertEqual(result, dict(ok=True, backup_sha256=self.pin, verified_copies=[True, True], independent=True))
        self.console(self.primary).write_bytes(b"changed")
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(["application", "verify-backup", str(self.primary), "--replica", str(missing),
                         "--replica", str(self.replica), "--sha256", self.pin])
        self.assertEqual(code, 1)
        self.assertNotIn(str(self.fixture.base), out.getvalue() + err.getvalue())
        self.assertEqual(json.loads(out.getvalue()), dict(ok=False, backup_sha256=self.pin,
                                                         verified_copies=[False, False, True], independent=False))

    def test_same_device_blocks_replication_and_redundancy_claim(self):
        with patch.object(archive.registry, "_check_devices", side_effect=ConfigurationError("same device")):
            with self.assertRaises(ConfigurationError):
                archive.replicate_backup(self.primary, self.replica, self.pin)
            self.assertFalse(self.replica.exists())
        self.replicate()
        with patch.object(archive.registry, "_check_devices", side_effect=ConfigurationError("same device")):
            result = archive.verify_backup(self.primary, self.pin, replicas=[self.replica])
        self.assertEqual(result["verified_copies"], [True, True])
        self.assertFalse(result["independent"])
        self.assertFalse(result["ok"])

    def test_protect_unused_or_damaged_copy_before_writing_any_domain(self):
        self.replicate()
        for copy in (self.replica, self.primary):
            if copy == self.primary:
                self.console(copy).write_bytes(b"bad")
            for name in (self.target.parent, Path(os.environ["CHAMELEON_STORAGE_STATE"]),
                         Path(os.environ["CHAMELEON_STORAGE_WITNESS"])):
                def check(left, right):
                    if os.path.samefile(left, copy) and os.path.samefile(right, name):
                        raise ConfigurationError("overlap")

                with self.subTest(copy=copy, domain=name), patch.object(archive.registry, "_check_devices", check):
                    with patch.object(archive, "_install", self.record_install), self.assertRaisesRegex(
                        ConfigurationError, "overlap"
                    ):
                        self.restore()
                    self.assertFalse((self.fixture.base / "installs").exists())

    def test_loss_between_bindings_resumes_from_replica_without_reinstalling(self):
        self.replicate()
        publish = archive.registry.publish_record

        def stop(fd, flags, name, raw):
            publish(fd, flags, name, raw)
            if name.startswith("binding-"):
                raise KeyboardInterrupt

        with patch.object(archive.registry, "publish_record", stop), self.assertRaises(KeyboardInterrupt):
            self.restore()
        self.assertFalse(self.target.exists())
        tree, = self.fixture.base.glob(".restoring-*")
        mapping = (tree / "restoration.json").read_bytes()
        self.primary.rename(self.primary.with_suffix(".offline"))
        with patch.object(archive, "_install", self.record_install):
            result = self.restore()
        self.assertFalse((self.fixture.base / "installs").exists())
        self.assertEqual(result["source_index"], 1)
        self.assertEqual((self.target / "restoration.json").read_bytes(), mapping)
        self.assertEqual(result, self.restore())

    def test_unavailable_medium_is_distinct_from_an_uncheckable_storage_policy(self):
        self.replicate()
        original = archive._open

        def fail_primary(stack, path, device=None):
            if path == self.primary:
                raise OSError(reason, "source")
            return original(stack, path, device)

        with patch.object(archive, "_open", fail_primary):
            for reason in (errno.EACCES, errno.EMFILE):
                with self.subTest(reason=reason), self.assertRaises(ConfigurationError):
                    self.restore()
                self.assertFalse(self.target.exists())
            reason = errno.EIO
            self.assertEqual(self.restore()["source_index"], 1)

    def test_reserved_paths_and_excessive_or_repeated_copies_are_rejected(self):
        stage = self.target.parent / (".restoring-" + archive.registry._key(self.target))
        state = Path(os.environ["CHAMELEON_STORAGE_STATE"])
        for replicas in ([stage], [stage / "child"], [state / "offline"], [self.primary],
                         [self.replica, self.replica], [self.fixture.base / str(n) for n in range(16)]):
            with self.subTest(replicas=replicas), self.assertRaises(ConfigurationError):
                archive.restore_backup(self.primary, self.target, self.pin, replicas=replicas)
        self.assertFalse(self.target.exists())

    def test_damaged_primary_uses_first_complete_copy_in_order(self):
        self.replicate()
        damaged = self.console(self.primary)
        damaged.write_bytes(b"corrupt")
        result = archive.restore_backup(self.primary, self.target, self.pin,
                                        replicas=[self.fixture.base / "missing", self.replica])
        self.assertEqual(result["source_index"], 2)
        self.assertEqual(damaged.read_bytes(), b"corrupt")
        self.assertEqual(self.console(self.target).read_bytes(), self.console(self.replica).read_bytes())

    def test_never_mix_two_incomplete_archives_or_change_the_pin(self):
        self.replicate()
        with self.assertRaises(ConfigurationError):
            archive.restore_backup(self.primary, self.target, "0" * 64, replicas=[self.replica])
        self.console(self.primary).write_bytes(b"bad alpha")
        self.console(self.replica, 1).write_bytes(b"bad beta")
        with patch.object(archive, "_install", self.record_install), self.assertRaises(ConfigurationError):
            self.restore()
        self.assertFalse((self.fixture.base / "installs").exists())
        self.assertFalse(self.target.exists())

    def test_fallback_cannot_write_under_or_over_an_archive_path(self):
        self.replicate()
        self.console(self.primary).write_bytes(b"damaged")
        for primary, target in ((self.target, self.target), (self.primary, self.primary / "child"),
                                (self.target / "missing", self.target)):
            with self.subTest(primary=primary), self.assertRaises(ConfigurationError):
                archive.restore_backup(primary, target, self.pin, replicas=[self.replica])
            self.assertFalse(target.exists())

    def test_destination_quota_error_does_not_trigger_another_install(self):
        self.replicate()
        with patch.object(archive, "_install", self.record_install), self.assertRaises(ConfigurationError):
            self.restore()
        self.assertEqual((self.fixture.base / "installs").read_text().splitlines(), ["attempt"])
        self.assertFalse(self.target.exists())

    def test_replication_write_failure_never_publishes_partial_archive(self):
        error = OSError(errno.ENOSPC, "full")
        with patch.object(archive, "write_private_file", side_effect=error), self.assertRaises(ConfigurationError):
            archive.replicate_backup(self.primary, self.replica, self.pin)
        self.assertFalse(self.replica.exists())
        self.replicate()

    def test_cli_missing_primary_uses_replica_without_disclosing_paths(self):
        def command(*args):
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                code = main(["application", *map(str, args), "--sha256", self.pin])
            self.assertEqual(code, 0, err.getvalue())
            self.assertNotIn(str(self.fixture.base), out.getvalue() + err.getvalue())
            report = json.loads(out.getvalue())
            self.assertEqual(report["backup_sha256"], self.pin)
            return report

        self.assertIs(command("replicate-backup", self.primary, self.replica)["created"], True)
        self.primary.rename(self.primary.with_suffix(".offline"))
        result = command("restore-backup", self.primary, self.target, "--replica", self.replica)
        self.assertEqual(result["source_index"], 1)
        self.assertEqual(set(result["enrollments"]), set(self.fixture.sources))
        self.assertFalse(self.primary.exists())
