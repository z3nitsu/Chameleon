# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression cases for ELF identification without a loader."""

from hashlib import sha256
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.applications import _identify, inspect_application
from chameleon.config import ConfigurationError
from test_blackout_probe_build import synthetic_elf


class ApplicationFormatTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows drive types")
    def test_network_paths_refused_before_stat(self):
        with patch("ctypes.windll.kernel32.GetDriveTypeW", return_value=4), patch.object(Path, "lstat") as probe:
            for path in (Path("Z:/file"), Path("//server/share/file")):
                with self.assertRaises(ConfigurationError):
                    inspect_application(path)
            probe.assert_not_called()

    @unittest.skipIf(sys.platform == "linux", "Linux uses the pinned operator file reader")
    def test_descriptor_must_match_the_checked_path(self):
        directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        original, replacement = directory / "original", directory / "replacement"
        original.write_bytes(synthetic_elf())
        replacement.write_bytes(synthetic_elf(file_type=3))
        with replacement.open("rb") as stream, patch("chameleon.applications._read_regular", return_value=stream):
            with self.assertRaisesRegex(ConfigurationError, "changed before"):
                inspect_application(original)

    def test_describes_identity_without_echoing_a_loader_path(self):
        for kind, label in ((2, "ET_EXEC"), (3, "ET_DYN")):
            for interp in (False, True):
                with self.subTest(kind=kind, interp=interp):
                    data = synthetic_elf(file_type=kind, interp=interp)
                    self.assertEqual(_identify(data), {
                        "schema_version": 1, "ok": True, "execution_allowed": False,
                        "architecture": "x86_64", "elf_type": label, "has_interpreter": interp,
                        "size_bytes": len(data), "application_sha256": sha256(data).hexdigest(),
                    })

    def test_every_truncated_prefix_is_refused(self):
        data = synthetic_elf(interp=True)
        for length in range(len(data)):
            with self.subTest(length=length), self.assertRaises(ConfigurationError):
                _identify(data[:length])

    def test_wrong_target_invalid_offsets_and_unbacked_entry(self):
        for data in (
            synthetic_elf(machine=183), synthetic_elf(file_type=1), synthetic_elf(executable=False),
            synthetic_elf(interp=True, payload_offset=1 << 62),
        ):
            with self.assertRaises(ConfigurationError):
                _identify(data)
        for offset, fmt, value in (
            (4, "B", 1), (5, "B", 2), (6, "B", 0), (7, "B", 9), (20, "I", 2),
            (24, "Q", 0), (24, "Q", 0x400000 + len(synthetic_elf())),
            (32, "Q", 63), (32, "Q", 1 << 63), (52, "H", 48), (54, "H", 32),
            (56, "H", 0), (56, "H", 129), (64, "I", 0), (72, "Q", 1 << 63),
            (80, "Q", 0x400001), (96, "Q", 120), (104, "Q", 1), (104, "Q", 2**64 - 1),
            (112, "Q", 3),
        ):
            data = bytearray(synthetic_elf())
            struct.pack_into("<" + fmt, data, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ConfigurationError):
                _identify(bytes(data))

    def test_bad_interpreter_is_never_resolved(self):
        data = synthetic_elf(interp=True)
        for value in (b"../private\0", b"/bad\0extra\0", b"/no-nul-end"):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                _identify(data.replace(b"/synthetic\0", value))
