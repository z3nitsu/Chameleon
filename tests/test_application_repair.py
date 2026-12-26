# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise storage enrollment and interrupted operator repairs under real root leases."""

from contextlib import redirect_stderr, redirect_stdout
import errno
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
from chameleon import application_registry as registry, application_repair as repair
from chameleon.application_repair import begin_repair, enroll_storage, finish_repair, storage_health
from chameleon.application_run import recover_application
from chameleon.application_storage import journal_capacity
from chameleon.config import ConfigurationError

_STATE = "CHAMELEON_STORAGE_STATE"
_DEVICES = "chameleon.application_registry._check_devices"


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux operator required")
class StorageRepairTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.base / "runs"
        self.state = self.base / "state"
        self.root.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.enterContext(patch.dict(os.environ, {_STATE: str(self.state)}))

    def enroll(self):
        # Both private directories are on the test runner's temporary filesystem.
        self.enterContext(patch(_DEVICES, return_value=None))
        self.assertTrue(enroll_storage(self.root)["ok"])

    def assert_blocked(self):
        with self.assertRaises(ConfigurationError):
            journal_capacity([self.root])
        with self.assertRaises(ConfigurationError):
            recover_application(self.root)

    def assert_healthy(self):
        health = storage_health(self.root)
        self.assertTrue(health["ok"])
        self.assertIs(health["quarantined"], False)
        self.assertEqual(journal_capacity([self.root])["filesystems"][0]["guests"], 1)

    def test_same_filesystem_refused(self):
        with self.assertRaises(ConfigurationError):
            enroll_storage(self.root)

    def test_unsafe_or_overlapping_state_paths_refused(self):
        link = self.base / "link"
        link.symlink_to(self.state)
        nested = self.root / "nested"
        nested.mkdir(mode=0o700)
        exposed = self.base / "exposed"
        exposed.mkdir()
        exposed.chmod(0o750)
        with patch(_DEVICES, return_value=None):
            for path in (Path("state"), link, exposed, nested, self.root, self.base):
                with self.subTest(path=path), patch.dict(os.environ, {_STATE: str(path)}):
                    with self.assertRaises(ConfigurationError):
                        enroll_storage(self.root)

    def test_enrolled_root_cannot_fall_back_when_setting_is_missing(self):
        self.enroll()
        del os.environ[_STATE]
        self.assert_blocked()
        with self.assertRaises(ConfigurationError):
            storage_health(self.root)

    def assert_replacement_blocked(self, directory):
        self.enroll()
        original = directory.rename(self.base / "original")
        copytree(original, directory)
        self.assert_blocked()
        with self.assertRaises(ConfigurationError):
            storage_health(self.root)

    def test_replaced_registry_with_copied_records_refused(self):
        self.assert_replacement_blocked(self.state)

    def test_replaced_root_with_copied_records_refused(self):
        self.assert_replacement_blocked(self.root)

    def test_interrupted_repair_needs_matching_pin_then_explicit_recovery(self):
        self.enroll()
        self.assert_healthy()
        started = begin_repair(self.root)
        self.assertTrue(started["ok"])
        pin = started["repair_sha256"]
        self.assertRegex(pin, r"^[0-9a-f]{64}$")
        self.assert_blocked()
        wrong = ("1" if pin[0] == "0" else "0") + pin[1:]
        with self.assertRaises(ConfigurationError):
            finish_repair(self.root, wrong)
        self.assert_blocked()
        self.assertEqual(begin_repair(self.root)["repair_sha256"], pin)
        self.assertTrue(finish_repair(self.root, pin)["ok"])
        with self.assertRaises(ConfigurationError):
            journal_capacity([self.root])
        self.assertIsNone(recover_application(self.root)["recovered"])
        self.assert_healthy()
        self.assertIsNone(recover_application(self.root)["recovered"])

    def test_probe_io_failure_requires_explicit_recovery_after_storage_returns(self):
        self.enroll()
        with patch("chameleon.application_registry._probe", side_effect=OSError(errno.EIO, "probe failed")) as probe:
            with self.assertRaises(ConfigurationError):
                storage_health(self.root)
            probe.assert_called()
        with self.assertRaises(ConfigurationError):
            journal_capacity([self.root])
        self.assertIsNone(recover_application(self.root)["recovered"])
        self.assert_healthy()

    def test_partial_enrollment_resumes_but_completed_binding_cannot_be_recreated(self):
        with patch(_DEVICES, return_value=None):
            with patch.object(registry, "rename_noreplace", side_effect=OSError(errno.EIO, "rename")):
                with self.assertRaises(ConfigurationError):
                    enroll_storage(self.root)
            self.assert_blocked()
            self.assertEqual(enroll_storage(self.root), enroll_storage(self.root))
            self.assertTrue(storage_health(self.root)["quarantined"])
            recover_application(self.root)
            self.assert_healthy()
            binding, = self.state.glob("binding-*")
            binding.unlink()
            self.assert_blocked()
            with self.assertRaises(ConfigurationError):
                enroll_storage(self.root)

    def test_rechecked_rename_survives_interruption_before_directory_sync(self):
        self.enroll()
        pin = begin_repair(self.root)["repair_sha256"]
        rename = repair.rename_noreplace

        def interrupted(*args):
            rename(*args)
            raise KeyboardInterrupt

        with patch.object(repair, "rename_noreplace", interrupted), self.assertRaises(KeyboardInterrupt):
            finish_repair(self.root, pin)
        self.assertTrue(storage_health(self.root)["quarantined"])
        self.assertTrue(finish_repair(self.root, pin)["quarantined"])
        self.assertIsNone(recover_application(self.root)["recovered"])
        self.assert_healthy()

    def test_capacity_is_read_only_and_does_not_clear_a_fence(self):
        self.enroll()
        with patch.object(registry, "_probe") as probe:
            journal_capacity([self.root])
            begin_repair(self.root)
            self.assert_blocked()
            probe.assert_not_called()

    def test_metadata_fault_before_registry_authentication_leaves_local_fence(self):
        self.enroll()
        read = registry._read

        def fail_binding(fd, flags, name):
            if name.startswith("binding-"):
                raise OSError(errno.EIO, "registry metadata")
            return read(fd, flags, name)

        with patch.object(registry, "_read", fail_binding), self.assertRaises(ConfigurationError):
            recover_application(self.root)
        self.assertTrue((self.root / ".quarantine.json").is_file())
        self.assertTrue(storage_health(self.root)["quarantined"])
        recover_application(self.root)
        self.assert_healthy()

    def test_last_fence_is_restored_if_clearance_sync_runs_out_of_space(self):
        self.enroll()
        sync = os.fsync
        directory = self.state.stat()
        for code in (errno.ENOSPC, errno.EDQUOT):
            pin = begin_repair(self.root)["repair_sha256"]
            finish_repair(self.root, pin)
            marker, = self.state.glob("rechecked-*")
            failed = False

            def fail_clear(fd):
                nonlocal failed
                if not failed and os.path.samestat(os.fstat(fd), directory) and not marker.exists():
                    failed = True
                    raise OSError(code, "sync failed")
                sync(fd)

            with self.subTest(code=code), patch("os.fsync", fail_clear), self.assertRaises(ConfigurationError):
                recover_application(self.root)
            self.assertTrue(failed)
            self.assertTrue(storage_health(self.root)["quarantined"])
            with self.assertRaises(ConfigurationError):
                journal_capacity([self.root])
            self.assertIsNone(recover_application(self.root)["recovered"])
            self.assert_healthy()

    def test_unexpected_probe_file_is_never_removed(self):
        self.enroll()
        key = enroll_storage(self.root)["enrollment_sha256"]
        probe = self.root / (".probe-" + key)
        probe.write_bytes(b"other writer")
        probe.chmod(0o600)
        with self.assertRaises(ConfigurationError):
            storage_health(self.root)
        self.assert_blocked()
        self.assertEqual(probe.read_bytes(), b"other writer")
        probe.unlink()
        self.assertTrue(storage_health(self.root)["quarantined"])
        recover_application(self.root)
        self.assert_healthy()

    def test_cli_does_not_expose_private_paths_or_accept_duplicate_pins(self):
        self.enroll()

        def invoke(action, *args, success=True):
            with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
                code = main(["application", action, str(self.root), *args])
            self.assertEqual(code == 0, success)
            self.assertNotIn(str(self.base), err.getvalue() + out.getvalue())
            return json.loads(out.getvalue()) if success else None

        self.assertTrue(invoke("enroll-storage")["ok"])
        pin = invoke("begin-repair")["repair_sha256"]
        invoke("finish-repair", "--repair-sha256", pin, "--repair-sha256", pin, success=False)
        self.assert_blocked()
        self.assertTrue(invoke("finish-repair", "--repair-sha256", pin)["quarantined"])
        self.assertTrue(invoke("storage-health")["quarantined"])
        self.assertIsNone(invoke("recover")["recovered"])
        self.assertFalse(invoke("storage-health")["quarantined"])
