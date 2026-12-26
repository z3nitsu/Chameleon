# SPDX-License-Identifier: GPL-3.0-or-later
"""Restore sealed shared journals after all three original storage paths disappear."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
import sys
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon import application_backup, application_registry
from chameleon.application_backup import backup_runs, restore_backup, verify_backup
from chameleon.application_integrity import journal_digest, protected
from chameleon.application_repair import enroll_storage, storage_health
from chameleon.application_roster import verify_shared
from chameleon.application_storage import journal_capacity
from chameleon.application_witness import watch_root
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
import test_application_roster as roster


def contents(directory):
    return {item.name: item.read_bytes() for item in directory.iterdir()}


def seal(directory):
    records = contents(directory)
    receipt = json.loads(records.pop("receipt.json"))
    records.pop("retired.json")
    stages = receipt["stages"]
    facts = stages["admitted"]["facts"]
    session = dict(version=1, session=facts["session"], group_sha256=facts["group_sha256"])
    console = (directory / "console.raw").stat()
    lease = dict(device=console.st_dev, inode=console.st_ino)
    start = json.loads(records["start.json"])
    for record in (start, receipt):
        record.update(console_lease=lease, service_session=session)
    records["start.json"] = canonical_json(protected(start))
    attempt = stages["retired"]["facts"]["services"]["attempts"][0]
    records["service-1.json"] = canonical_json(protected(dict(run_id=directory.name, observation=attempt)))
    for name, event in stages.items():
        if name != "retired":
            stages[name] = protected(event)
            records[name + ".json"] = canonical_json(stages[name])
    stages["retired"] = protected(dict(stages["retired"], journal_sha256=journal_digest(records)))
    records["retired.json"] = canonical_json(stages["retired"])
    records["receipt.json"] = canonical_json(protected(receipt))
    for name, data in records.items():
        roster.save(directory / name, data)
    return directory, sha256(records["receipt.json"]).hexdigest()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux operator required")
class BackupTests(unittest.TestCase):
    def setUp(self):
        fixture = roster.RosterTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.base = fixture.root
        self.backup = self.base / "backup"
        self.dest = self.base / "replacement"
        self.plans = [(fixture.path, fixture.pin)]
        self.journals = self.base / "journals"
        self.journals.mkdir(mode=0o700)
        self.enterContext(patch.dict(os.environ))
        # All directories share the test filesystem. Keep actual leases and storage checks.
        self.enterContext(patch("chameleon.application_registry._check_devices", return_value=None))
        self.state, self.witness = self.domains("original")
        self.runs, self.sources = [], []
        for name, (directory, _) in (("alpha", fixture.alpha), ("beta", fixture.member())):
            root = self.journals / name
            root.mkdir(mode=0o700)
            self.sources.append(enroll_storage(root)["enrollment_sha256"])
            self.runs.append(seal(directory.rename(root / directory.name)))
        self.report = verify_shared(*self.plans[0], self.runs)

    def domains(self, prefix):
        state, witness = (self.base / (prefix + suffix) for suffix in ("-state", "-witness"))
        for directory in (state, witness):
            directory.mkdir(mode=0o700)
        os.environ.update(CHAMELEON_STORAGE_STATE=str(state), CHAMELEON_STORAGE_WITNESS=str(witness))
        return state, witness

    def create(self):
        result = backup_runs(self.backup, self.runs, self.plans)
        self.assertTrue(result["ok"])
        pin = sha256((self.backup / "manifest.json").read_bytes()).hexdigest()
        self.assertEqual(result["backup_sha256"], pin)
        return pin

    def test_loss_of_all_domains_preserves_checkpoint_receipt_and_historical_lease(self):
        expected = [contents(directory) for directory, _ in self.runs]
        pin = self.create()
        for path in (self.journals, self.state, self.witness, self.plans[0][0]):
            path.rename(path.with_suffix(".offline"))
        self.domains("new")
        verified = verify_backup(self.backup, pin)
        self.assertTrue(verified["ok"])
        self.assertEqual(verified["backup_sha256"], pin)
        result = restore_backup(self.backup, self.dest, pin)
        self.assertTrue(result["ok"])
        self.assertEqual(result["backup_sha256"], pin)
        self.assertEqual(set(result["enrollments"]), set(self.sources))
        restored = []
        for source, (directory, digest), records in zip(self.sources, self.runs, expected, strict=True):
            root = self.dest / source
            health = storage_health(root)
            self.assertFalse(health["quarantined"])
            self.assertNotIn(health["enrollment_sha256"], self.sources)
            self.assertEqual(result["enrollments"][source], health["enrollment_sha256"])
            self.assertEqual(contents(root / directory.name), records)
            self.assertEqual(contents(self.backup / source / directory.name), records)
            restored.append((root / directory.name, digest))
        plan, digest = self.plans[0]
        self.assertEqual(verify_shared(plan.with_suffix(".offline"), digest, restored), self.report)
        before = [(path / "receipt.json").stat().st_ino for path, _ in restored]
        retry = restore_backup(self.backup, self.dest, pin)
        self.assertEqual(retry["enrollments"], result["enrollments"])
        self.assertEqual(before, [(path / "receipt.json").stat().st_ino for path, _ in restored])
        changed = restored[0][0] / "console.raw"
        changed.write_bytes(b"preserve damaged replacement")
        with self.assertRaises(ConfigurationError):
            restore_backup(self.backup, self.dest, pin)
        self.assertEqual(changed.read_bytes(), b"preserve damaged replacement")

    def test_require_complete_roster_and_matching_pins(self):
        alpha, beta = self.runs
        for index, (runs, plans) in enumerate((
            ([alpha], self.plans), ([alpha, alpha], self.plans), (self.runs, []),
            (self.runs, [(self.plans[0][0], "0" * 64)]), ([alpha, (beta[0], alpha[1])], self.plans),
        )):
            with self.subTest(index=index), self.assertRaises(ConfigurationError):
                backup_runs(self.base / str(index), runs, plans)

    def test_missing_session_cannot_turn_one_member_into_a_private_run(self):
        directory, _ = self.runs[0]
        records = contents(directory)
        receipt = json.loads(records.pop("receipt.json"))
        start = json.loads(records["start.json"])
        for data in (start, receipt):
            del data["integrity"], data["service_session"]
        records["start.json"] = canonical_json(protected(start))
        records.pop("retired.json")
        retired = receipt["stages"]["retired"]
        del retired["integrity"]
        retired["journal_sha256"] = journal_digest(records)
        receipt["stages"]["retired"] = protected(retired)
        records["retired.json"] = canonical_json(receipt["stages"]["retired"])
        records["receipt.json"] = canonical_json(protected(receipt))
        for name, raw in records.items():
            roster.save(directory / name, raw)
        with self.assertRaises(ConfigurationError):
            backup_runs(self.backup, [(directory, sha256(records["receipt.json"]).hexdigest())], [])
        self.assertFalse(self.backup.exists())

    def test_interrupted_enrollment_exposes_no_partial_roster(self):
        pin = self.create()
        self.domains("new")
        publish = application_registry.publish_record

        def stop(fd, flags, name, raw):
            publish(fd, flags, name, raw)
            if name.startswith("binding-"):
                raise KeyboardInterrupt

        with patch.object(application_registry, "publish_record", stop), self.assertRaises(KeyboardInterrupt):
            restore_backup(self.backup, self.dest, pin)
        self.assertFalse(self.dest.exists())
        tree, = self.base.glob(".restoring-*")
        for source in self.sources:
            with self.assertRaises(ConfigurationError):
                journal_capacity([tree / source])
        result = restore_backup(self.backup, self.dest, pin)
        self.assertEqual(set(result["enrollments"]), set(self.sources))
        self.assertFalse(tree.exists())

    def test_retry_after_final_rename_preserves_incident(self):
        pin = self.create()
        self.domains("new")
        rename = application_backup.rename_noreplace

        def stop(fd, source, name):
            rename(fd, source, name)
            if name == self.dest.name:
                raise KeyboardInterrupt

        with patch.object(application_backup, "rename_noreplace", stop), self.assertRaises(KeyboardInterrupt):
            restore_backup(self.backup, self.dest, pin)
        self.assertTrue(self.dest.exists())
        self.assertTrue(restore_backup(self.backup, self.dest, pin)["ok"])
        root = self.dest / self.sources[0]
        with watch_root(root, "launch"):
            pass
        with self.assertRaises(ConfigurationError):
            restore_backup(self.backup, self.dest, pin)
        self.assertTrue(storage_health(root)["quarantined"])

    def test_foreign_destination_and_extra_files_never_overwritten(self):
        pin = self.create()
        self.dest.mkdir(mode=0o700)
        sentinel = self.dest / "unrelated"
        sentinel.write_bytes(b"keep")
        with self.assertRaises(ConfigurationError):
            restore_backup(self.backup, self.dest, pin)
        self.assertEqual(contents(self.dest), {"unrelated": b"keep"})
        with self.assertRaises(ConfigurationError):
            enroll_storage(self.backup / self.sources[0])
        extra = self.backup / self.sources[0] / self.runs[0][0].name / (".writing-" + "a" * 32)
        extra.touch(mode=0o600)
        with self.assertRaises(ConfigurationError):
            verify_backup(self.backup, pin)
        self.assertTrue(extra.exists())

    def test_active_source_is_never_reconciled(self):
        active = self.runs[0][0].parent / "active"
        active.mkdir(mode=0o700)
        with self.assertRaises(ConfigurationError):
            self.create()
        self.assertEqual(contents(active), {})

    def test_existing_incident_survives_refused_backup(self):
        root = self.runs[0][0].parent
        with watch_root(root, "launch"):
            pass
        incident = self.witness / ("incident-" + self.sources[0])
        before = incident.read_bytes()
        with self.assertRaises(ConfigurationError):
            self.create()
        self.assertEqual(incident.read_bytes(), before)
        self.assertTrue(storage_health(root)["quarantined"])

    def test_quarantine_is_not_cleared_by_backup(self):
        directory, digest = self.runs[0]
        marker = directory.parent / ".quarantine.json"
        before = canonical_json(protected(dict(run_id=directory.name, receipt_sha256=digest, active_inode=None)))
        roster.save(marker, before)
        with self.assertRaises(ConfigurationError):
            self.create()
        self.assertEqual(marker.read_bytes(), before)

    def test_wrong_pin_tampering_and_symlink_rejected_before_restore(self):
        pin = self.create()
        self.domains("new")

        def refused(digest):
            with self.assertRaises(ConfigurationError):
                verify_backup(self.backup, digest)
            with self.assertRaises(ConfigurationError):
                restore_backup(self.backup, self.dest, digest)
            self.assertFalse(self.dest.exists())

        refused("0" * 64)
        saved = self.backup / self.sources[0] / self.runs[0][0].name / "service-1.json"
        saved.write_bytes(saved.read_bytes() + b" ")
        refused(pin)
        saved.unlink()
        saved.symlink_to(self.runs[0][0] / saved.name)
        refused(pin)

    def test_cli_reports_only_pinned_identities(self):
        def command(*args):
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                code = main(["application", *map(str, args)])
            self.assertNotIn(str(self.base), out.getvalue() + err.getvalue())
            self.assertEqual(code, 0, err.getvalue())
            result = json.loads(out.getvalue())
            self.assertTrue(result["ok"])
            return result["backup_sha256"]

        pin = command("backup-runs", self.backup, "--run", *self.runs[0], "--run", *self.runs[1],
                      "--plan", *self.plans[0])
        self.assertEqual(command("verify-backup", self.backup, "--sha256", pin), pin)
        self.domains("new")
        self.assertEqual(command("restore-backup", self.backup, self.dest, "--sha256", pin), pin)
