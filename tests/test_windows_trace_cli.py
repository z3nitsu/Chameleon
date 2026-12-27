# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline Windows trace selection and whole-file validation."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from test_windows_trace import RUN, line, record


class WindowsTraceCommandTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = root / "observations.jsonl"
        self.first = line(record(), b"\r\n")
        self.last = line(record(4, "file-delete", {"path": "removed"}))
        self.path.write_bytes(self.first + self.last)
        self.pin = sha256(self.first + self.last).hexdigest()

    def invoke(self, *args, path=None, ok=True):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["evidence", "inspect-windows-trace", str(path or self.path), RUN, *args])
        self.assertEqual(code, 0 if ok else 1, err.getvalue())
        self.assertEqual((err if ok else out).getvalue(), "")
        result = json.loads((out if ok else err).getvalue())
        self.assertIs(result["ok"], ok)
        return result

    def test_summary_and_source_bytes_require_explicit_selection(self):
        summary = self.invoke("--trace-sha256", self.pin)
        self.assertEqual(summary["mode"], "offline-windows-trace")
        self.assertEqual(summary["event_count"], 2)
        self.assertEqual(summary["missing_sequences"], 2)
        self.assertEqual(summary["coverage"]["file-create"], {"status": "partial", "count": 1})
        self.assertEqual(summary["coverage"]["process-start"], {"status": "unavailable", "count": 0})
        self.assertNotIn("event", summary)
        self.assertNotIn("raw_base64", summary)
        for sequence, expected in ((1, self.first), (4, self.last)):
            result = self.invoke("--trace-sha256", self.pin, "--sequence", str(sequence))
            self.assertEqual(result["event"]["source_sequence"], sequence)
            self.assertEqual(b64decode(result["raw_base64"], validate=True), expected)
        self.invoke("--trace-sha256", self.pin, "--sequence", "2", ok=False)

    def test_invalid_tail_fails_before_returning_any_event(self):
        bad = self.first + line(dict(record(2), private_field="do not echo"))
        self.path.write_bytes(bad)
        for pin in (self.pin, sha256(bad).hexdigest()):
            result = self.invoke("--trace-sha256", pin, "--sequence", "1", ok=False)
            self.assertEqual(set(result), {"ok", "error"})
            self.assertNotIn("do not echo", result["error"])

    def test_ambiguous_options_rejected(self):
        for args in (
            ["--trace-sha256", "0" * 64, "--trace-sha256", self.pin],
            ["--trace-sha256", self.pin, "--trace-sha256", "0" * 64],
            ["--trace-sha256", self.pin, "--sequence", "1", "--sequence", "4"],
            ["--trace-sha", self.pin],
        ):
            with self.subTest(args=args), self.assertRaises(SystemExit) as error:
                self.invoke(*args)
            self.assertEqual(error.exception.code, 2)

    def test_hard_links_rejected(self):
        alias = self.path.with_name("alias")
        alias.hardlink_to(self.path)
        self.invoke("--trace-sha256", self.pin, path=alias, ok=False)

    @unittest.skipUnless(sys.platform == "win32", "Windows drive types")
    def test_remote_paths_rejected_before_stat(self):
        with patch("ctypes.windll.kernel32.GetDriveTypeW", return_value=4), patch.object(Path, "lstat") as probe:
            for path in ("Z:/trace", "//server/share/trace"):
                self.invoke("--trace-sha256", self.pin, path=path, ok=False)
            probe.assert_not_called()
