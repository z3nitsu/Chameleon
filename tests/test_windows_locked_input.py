# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared Windows input locks and installed image policy."""

from hashlib import sha256
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_locked_input import _file_identity, _open_readonly, locked_windows_input


class WindowsInputTests(unittest.TestCase):
    def test_only_executable_suffix_bits_can_differ_on_the_installed_image(self):
        base = dict(st_dev=2, st_ino=3, st_mode=0o100666, st_uid=4, st_gid=5, st_nlink=2,
                    st_size=1024, st_mtime_ns=6, st_birthtime_ns=7)
        handle = Mock(**base)
        path = Mock(**(base | {"st_mode": 0o100777}))
        self.assertNotEqual(_file_identity(handle, installed_image=False), _file_identity(path, installed_image=False))
        original = _file_identity(handle, installed_image=True)
        self.assertEqual(original, _file_identity(path, installed_image=True))
        for key in base:
            changed = Mock(**(base | {key: base[key] ^ (0o200 if key == "st_mode" else 1)}))
            self.assertNotEqual(original, _file_identity(changed, installed_image=True))


@unittest.skipUnless(sys.platform == "win32", "Windows file sharing")
class NativeWindowsInputTests(unittest.TestCase):
    def test_conversion_failure_checks_handle_release(self):
        kernel = Mock()
        kernel.CreateFileW.return_value = 588
        with (
            patch("ctypes.WinDLL", return_value=kernel),
            patch("msvcrt.open_osfhandle", side_effect=OSError("private error")),
        ):
            for failure in (lambda _: 0, OSError("private error")):
                kernel.CloseHandle.reset_mock()
                kernel.CloseHandle.side_effect = failure
                with self.assertRaisesRegex(EvidenceError, "Cannot confirm closure"):
                    _open_readonly(Path("input.exe"))
                kernel.CloseHandle.assert_called_once_with(588)
            kernel.CloseHandle.side_effect = lambda _: 1
            with self.assertRaises(OSError):
                _open_readonly(Path("input.exe"))

    def test_locked_system_component_denies_writes_through_another_name(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        source, alias = root / "collector.exe", root / "second.exe"
        source.write_bytes(b"not executable")
        alias.hardlink_to(source)
        pin = sha256(source.read_bytes()).hexdigest()
        with self.assertRaises(EvidenceError), locked_windows_input(source, pin, limit=64):
            self.fail("Ordinary file with aliases accepted")
        for name, digest in ((source, "a" * 64), (Path("relative.exe"), pin), (root / "other.dll", pin)):
            with self.assertRaises(EvidenceError), locked_windows_input(name, digest, limit=64, installed_image=True):
                self.fail("Unexpected installed image accepted")
        with locked_windows_input(source, pin, limit=64, installed_image=True) as held:
            self.assertTrue(os.path.samefile(held, alias))
            with self.assertRaises(PermissionError), alias.open("r+b"):
                self.fail("Second name opened for writing")
        alias.write_bytes(b"closed")
