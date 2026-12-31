# SPDX-License-Identifier: GPL-3.0-or-later
"""Check fixture handle binding with simulated guest inputs and inert local files."""

from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path, PureWindowsPath
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_fixture_access as access
from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_locked_input import locked_windows_input
from test_windows_fixture_acl import FILE, FOLDER, SYSTEM, USER_PIN, descriptor


class FixtureAccessTests(unittest.TestCase):
    def setUp(self):
        self.image = PureWindowsPath(r"C:\ChameleonFixture\windows_observation.exe")
        self.enterContext(patch.object(access, "Path", PureWindowsPath))
        self.enterContext(patch.object(access.sys, "platform", "win32"))
        self.kernel, self.security = Mock(), Mock()
        self.kernel.GetDriveTypeW.return_value = 3
        self.kernel.CreateFileW.side_effect = [11, 22]
        self.kernel.CloseHandle.return_value = True
        self.load = self.enterContext(patch.object(access, "_api", return_value=(self.kernel, self.security)))
        self.parts = ((1, 111, 6), (1, 222, 7))
        self.inventory = self.enterContext(patch.object(access, "_inventory", return_value=self.parts))
        self.ids = self.enterContext(patch.object(access, "_file_id", side_effect=[(1, 111), (1, 222)]))
        self.access_lists = [descriptor(FOLDER), descriptor(FILE)]
        self.acl = self.enterContext(patch.object(access, "_descriptor", side_effect=self.access_lists * 2))
        self.lock = self.enterContext(patch.object(access, "locked_windows_input", return_value=nullcontext()))

    def check(self):
        return access.fixture_access(self.image, str(self.image), "ab" * 32, USER_PIN)

    def test_existing_image_and_directory_require_different_rights_and_stable_handles(self):
        with self.check():
            self.assertEqual(self.kernel.CreateFileW.call_args_list, [
                call(str(self.image.parent), 0x1200AB, 3, None, 3, 0x02200000, None),
                call(str(self.image), 0x1200A9, 1, None, 3, 0x00200000, None),
            ])
            self.assertEqual(self.lock.call_args.kwargs["expected_file_id"], (1, 222))
            self.kernel.CloseHandle.assert_not_called()
        self.assertEqual(self.inventory.call_count, 3)
        self.assertEqual(self.acl.call_count, 4)
        self.assertEqual(self.kernel.CloseHandle.call_args_list, [call(22), call(11)])

    def test_unplanned_alias_remote_device_and_relative_paths_refused_before_native_lookup(self):
        with self.assertRaises(EvidenceError), access.fixture_access(self.image, "another", "ab" * 32, USER_PIN):
            self.fail("Unexpected image accepted")
        for path in (r"\\host\share\ChameleonFixture\windows_observation.exe",
                     r"\\?\C:\ChameleonFixture\windows_observation.exe", r"ChameleonFixture\windows_observation.exe",
                     r"C:\other\ChameleonFixture\windows_observation.exe", r"C:\ChameleonFixture\renamed.exe"):
            self.image = PureWindowsPath(path)
            with self.assertRaises(EvidenceError), self.check():
                self.fail("Unexpected fixture path accepted")
        self.load.assert_not_called()

    def test_removable_and_unknown_drives_refused(self):
        for value in (0, 1, 2, 4, 5, 6):
            self.kernel.GetDriveTypeW.return_value = value
            with self.assertRaises(EvidenceError), self.check():
                self.fail("Non-fixed drive accepted")
        self.inventory.assert_not_called()

    def test_matching_name_but_different_file_or_volume_identity(self):
        for folder, image in (((1, 333), (1, 222)), ((1, 111), (2, 222)), ((1, 111), (1, 111))):
            self.kernel.CreateFileW.side_effect = [11, 22]
            self.ids.side_effect = [folder, image]
            with self.assertRaises(EvidenceError), self.check():
                self.fail("Different Windows file accepted")
        self.lock.assert_not_called()
        self.assertEqual(self.kernel.CloseHandle.call_count, 6)

    def test_acl_drift_even_between_trusted_owners_invalidates_sample(self):
        self.acl.side_effect = self.access_lists + [descriptor(FOLDER, owner=SYSTEM), descriptor(FILE)]
        with self.assertRaises(EvidenceError), self.check():
            pass
        self.assertEqual(self.kernel.CloseHandle.call_count, 2)

    def test_changed_inventory_fails_after_check(self):
        self.inventory.side_effect = [self.parts, self.parts, ((1, 111, 6), (1, 222, 8))]
        with self.assertRaises(EvidenceError), self.check():
            pass
        self.assertEqual(self.kernel.CloseHandle.call_count, 2)

    def test_inaccessible_image_and_failure_to_close_are_fatal(self):
        self.kernel.CreateFileW.side_effect = [11, PermissionError("private-location")]
        with self.assertRaises(EvidenceError) as caught, self.check():
            self.fail("Image opened")
        self.assertNotIn("private-", str(caught.exception))
        self.kernel.CloseHandle.assert_called_once_with(11)
        self.kernel.CreateFileW.side_effect = [11, 22]
        self.kernel.CloseHandle.side_effect = [False, True]
        with self.assertRaises(EvidenceError), self.check():
            pass
        self.assertEqual(self.kernel.CloseHandle.call_count, 3)


@unittest.skipUnless(sys.platform == "win32", "Windows file access and owner information")
class NativeFixtureAccessTests(unittest.TestCase):
    def test_existing_handles_bind_volume_file_id_access_list_and_single_link_hash(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        image = root / "windows_observation.exe"
        image.write_bytes(b"inert file")
        pin = sha256(image.read_bytes()).hexdigest()
        kernel, security = access._api()
        initial = access._inventory(image)
        with access._hold(kernel, root, directory=True) as parent, access._hold(kernel, image, directory=False) as file:
            for handle, path, state in ((parent, root, initial[0]), (file, image, initial[1])):
                self.assertTrue(access._file_id(kernel, handle) == state[:2])
                raw = access._descriptor(kernel, security, handle, path)
                self.assertTrue(raw == access._descriptor(kernel, security, handle, path))
                with self.assertRaises(EvidenceError):
                    access.check_fixture_acl(raw, USER_PIN, directory=path == root)
            with self.assertRaises(EvidenceError), locked_windows_input(
                image, pin, limit=64, installed_image=True, expected_file_id=initial[0][:2],
            ):
                self.fail("Directory identity accepted for image")
            with locked_windows_input(image, pin, limit=64, installed_image=True, expected_file_id=initial[1][:2]):
                with self.assertRaises(PermissionError), image.open("r+b"):
                    self.fail("Concurrent writer accepted")
                self.assertEqual(initial, access._inventory(image))
        extra = root / "unexpected"
        extra.write_bytes(b"preserve")
        with self.assertRaises(EvidenceError):
            access._inventory(image)
        self.assertEqual(extra.read_bytes(), b"preserve")

    def test_other_names_for_the_same_executable_prevent_qualification(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        folder = root / "folder"
        folder.mkdir()
        image = folder / "windows_observation.exe"
        image.write_bytes(b"inert data")
        (root / "alias").hardlink_to(image)
        with self.assertRaises(EvidenceError):
            access._inventory(image)
        with self.assertRaises(EvidenceError), locked_windows_input(
            image, sha256(image.read_bytes()).hexdigest(), limit=64, installed_image=True,
            expected_file_id=access._state(image.lstat(), exact=True)[:2],
        ):
            self.fail("Linked file accepted")
