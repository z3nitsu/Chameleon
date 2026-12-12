# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the file boundary used by offline report comparisons."""

from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import saved_report
from chameleon.evidence import _read_regular
from chameleon.evidence_manifest import EvidenceError


class SavedReportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.report = self.root / "report.json"
        self.report.write_bytes(b"{}\n")

    def test_preserves_exact_bytes_and_rejects_oversize_before_opening(self):
        self.assertEqual(saved_report.read_saved_report(self.report, 3), b"{}\n")
        with patch.object(saved_report, "_read_regular", side_effect=AssertionError("unexpected open")):
            with self.assertRaises(saved_report.SavedReportTooLarge):
                saved_report.read_saved_report(self.report, 2)

    def test_rejects_links_and_irregular_files(self):
        alias = self.root / "alias"
        alias.hardlink_to(self.report)
        for entry in (alias, self.report, self.root, self.root / "absent"):
            with self.subTest(name=entry.name), self.assertRaises(EvidenceError):
                saved_report.read_saved_report(entry, 64 * 1024)

    def test_size_preserving_change_to_open_file_fails(self):
        path = self.report

        @contextmanager
        def changed(*args):
            with _read_regular(*args) as stream:
                class ChangedStream:
                    def fileno(self):
                        return stream.fileno()

                    def read(self, amount):
                        data = stream.read(amount)
                        previous = path.stat()
                        path.write_bytes(b"[]\n")
                        os.utime(path, ns=(previous.st_atime_ns, previous.st_mtime_ns - 2_000_000_000))
                        return data

                yield ChangedStream()

        with patch.object(saved_report, "_read_regular", changed):
            with self.assertRaisesRegex(EvidenceError, "changed during reading"):
                saved_report.read_saved_report(path, 32)
