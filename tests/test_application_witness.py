# SPDX-License-Identifier: GPL-3.0-or-later
"""Witnessed storage loss with real directory renames and unprivileged Linux leases."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
from shutil import copytree
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon import boot_artifacts as boot
from chameleon.application_integrity import protected
from chameleon.application_repair import enroll_storage, storage_health
from chameleon.application_run import recover_application
from chameleon.application_storage import journal_capacity
from chameleon.application_witness import watch_root
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json

_STATE = "CHAMELEON_STORAGE_STATE"
_WITNESS = "CHAMELEON_STORAGE_WITNESS"


def different(pin):
    return ("1" if pin[0] == "0" else "0") + pin[1:]


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux operator required")
class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.base / "runs"
        self.state = self.base / "state"
        self.witness = self.base / "witness"
        for directory in (self.root, self.state, self.witness):
            directory.mkdir(mode=0o700)
        self.enterContext(patch.dict(os.environ, {_STATE: str(self.state), _WITNESS: str(self.witness)}))
        # Only physical separation is simulated. All three directories share the test filesystem.
        self.enterContext(patch("chameleon.application_registry._check_devices", return_value=None))
        self.enrollment = enroll_storage(self.root)["enrollment_sha256"]
        self.incident = self.witness / ("incident-" + self.enrollment)
        self.binding, = self.witness.glob("binding-*")

    def assert_healthy(self):
        health = storage_health(self.root)
        self.assertTrue(health["ok"])
        self.assertFalse(health["quarantined"])
        self.assertEqual(health["enrollment_sha256"], self.enrollment)
        self.assertFalse(self.incident.exists())
        self.assertEqual(journal_capacity([self.root])["filesystems"][0]["guests"], 1)

    def assert_blocked(self):
        with self.assertRaises(ConfigurationError):
            journal_capacity([self.root])
        with self.assertRaises(ConfigurationError):
            recover_application(self.root)

    def recover_idle(self, pin, *, success):
        with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
            code = main(["application", "recover", str(self.root), "--idle-incident-sha256", pin])
        self.assertEqual(code == 0, success)
        self.assertNotIn(str(self.base), err.getvalue() + out.getvalue())
        if success:
            self.assertIsNone(json.loads(out.getvalue())["recovered"])

    def exercise_loss(self, *directories):
        offline = [(d, d.rename(self.base / (d.name + "-offline"))) for d in directories]
        with self.assertRaises(ConfigurationError):
            storage_health(self.root)
        original = self.incident.read_bytes()
        for path, saved in offline:
            self.assertFalse(path.exists())
            saved.rename(path)
        self.assert_blocked()
        for _ in range(2):
            health = storage_health(self.root)
            self.assertTrue(health["quarantined"])
            self.assertEqual(health["incident_sha256"], sha256(original).hexdigest())
            self.assertEqual(self.incident.read_bytes(), original)
        pin = health["incident_sha256"]
        self.recover_idle(different(pin), success=False)
        self.assertEqual(self.incident.read_bytes(), original)
        self.assert_blocked()
        self.recover_idle(pin, success=True)
        self.recover_idle(pin, success=False)
        self.assert_healthy()

    def test_missing_journal(self):
        self.exercise_loss(self.root)

    def test_missing_registry(self):
        self.exercise_loss(self.state)

    def test_both_missing_before_root_lookup(self):
        self.exercise_loss(self.root, self.state)

    def test_empty_replacement_mounts_cannot_be_reenrolled(self):
        binding = self.binding.read_bytes()
        for path in (self.root, self.state):
            path.rename(self.base / (path.name + "-offline"))
            path.mkdir(mode=0o700)
        with self.assertRaises(ConfigurationError):
            enroll_storage(self.root)
        self.assertEqual(self.binding.read_bytes(), binding)
        self.assertFalse((self.root / ".storage.json").exists())
        self.assertFalse((self.state / self.binding.name).exists())

    def test_replaced_witness_with_copied_records_refused(self):
        old = self.witness.rename(self.base / "old")
        copytree(old, self.witness)
        self.assert_blocked()
        with self.assertRaises(ConfigurationError):
            storage_health(self.root)
        with self.assertRaises(ConfigurationError):
            enroll_storage(self.root)

    def test_neighbor_publication_during_auxiliary_open_preserves_identity(self):
        original = boot._entry_stat
        for directory in (self.witness, self.state):
            changed = False

            def publish(name, fd):
                nonlocal changed
                info = original(name, fd)
                if name == directory.name and not changed:
                    changed = True
                    (directory / "neighbor").touch(mode=0o600)
                    os.utime(directory, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
                return info

            with self.subTest(directory=directory), patch.object(boot, "_entry_stat", publish):
                self.assert_healthy()
                self.assertTrue(changed)

    def test_replacement_between_stat_and_open_is_refused(self):
        original = boot._entry_stat
        old = self.base / "original"

        def swap(name, fd):
            info = original(name, fd)
            if name == self.witness.name and not old.exists():
                self.witness.rename(old)
                copytree(old, self.witness)
            return info

        with patch.object(boot, "_entry_stat", swap), self.assertRaises(ConfigurationError):
            storage_health(self.root)
        self.assertTrue(old.exists())
        self.assertFalse(self.incident.exists())

    def test_enrollment_cannot_downgrade(self):
        del os.environ[_WITNESS]
        self.assert_blocked()
        with self.assertRaises(ConfigurationError):
            enroll_storage(self.root)
        del os.environ[_STATE]
        self.assert_blocked()

    def test_binding_pin_checked_before_incident_publication(self):
        with self.assertRaises(ConfigurationError):
            with watch_root(self.root, "recover", expected=different(self.enrollment)):
                self.fail("Unexpected access under a different enrollment")
        self.assertFalse(self.incident.exists())
        self.assert_healthy()

    def test_busy_witness_does_not_disturb_health_or_create_an_incident(self):
        import fcntl

        self.assert_healthy()
        with self.binding.open("rb") as lease:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(ConfigurationError):
                storage_health(self.root)
            self.assertFalse(self.incident.exists())
        self.assert_healthy()
        self.assert_healthy()

    def test_valid_checksum_cannot_move_incident_across_enrollments(self):
        raw = canonical_json(protected({"enrollment": different(self.enrollment), "id": "b" * 32}))
        self.incident.write_bytes(raw)
        self.incident.chmod(0o600)
        with self.assertRaises(ConfigurationError):
            storage_health(self.root)
        self.assert_blocked()
        self.recover_idle(sha256(raw).hexdigest(), success=False)
        self.assertEqual(self.incident.read_bytes(), raw)

    def test_orphan_run_marker_preserved(self):
        running = self.witness / ("running-" + self.enrollment)
        running.write_bytes(b"unexpected")
        running.chmod(0o600)
        with self.assertRaises(ConfigurationError):
            storage_health(self.root)
        self.assert_blocked()
        self.assertEqual(running.read_bytes(), b"unexpected")
        self.assertFalse(self.incident.exists())
