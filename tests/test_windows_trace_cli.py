# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline Windows trace selection and whole-file validation."""

from base64 import b64decode
from contextlib import chdir, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from test_windows_bundle import context_for, digest
from test_windows_sysmon import FILE, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line, record


class WindowsImportPreviewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-preview-"))).resolve()
        self.context = self.root / "private-context.json"
        self.trace = self.root / "private-trace"

    def preview(self, context, trace, *args, pin=None, expected=0):
        self.context.write_bytes(context)
        self.trace.write_bytes(trace)
        before = {path: path.stat().st_mtime_ns for path in (self.root, self.context, self.trace)}
        out, err = StringIO(), StringIO()
        with chdir(self.root), redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["evidence", "preview-windows-import", str(self.context), str(self.trace),
                             "--context-sha256", digest(context) if pin is None else pin, *args])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual(set(self.root.iterdir()), {self.context, self.trace})
        self.assertEqual({path: path.stat().st_mtime_ns for path in before}, before)
        self.assertEqual((self.context.read_bytes(), self.trace.read_bytes()), (context, trace))
        self.assertNotIn("private-", out.getvalue() + err.getvalue())
        self.assertEqual((out if expected else err).getvalue(), "")
        if expected == 2:
            self.assertTrue(err.getvalue())
            return
        result = json.loads((err if expected else out).getvalue())
        self.assertIs(result["ok"], expected == 0)
        if expected:
            self.assertEqual(set(result), {"ok", "error"})
            self.assertTrue(result["error"])
        return result

    def test_json_lines_and_sysmon_previews_select_by_record_number_without_writes(self):
        first = line(record(7), b"\r\n")
        lines = first + line(record(11))
        xml = sysmon_event(11, 257, TargetFilename=FILE)
        selection = sysmon_trace(sysmon_event(1, 244), xml, sysmon_event(5, 271))
        for version, data, trace, start, end, count, sequence, raw, kind, occurrences in (
            ("1", context_for(lines), lines, 7, 11, 2, 7, first, "file-create", 2),
            ("2", sysmon_context(selection), selection, 244, 271, 3, 257, xml, "file-create-or-overwrite", 1),
        ):
            with self.subTest(version=version):
                context = line(data, b"\r\n")
                summary = self.preview(context, trace)
                expected = {
                    "mode": "offline-windows-preview", "schema_version": 1, "experiment_id": RUN,
                    "collector_version": version, "context_sha256": digest(context), "trace_sha256": digest(trace),
                    "event_count": count, "first_sequence": start, "last_sequence": end,
                    "gaps_between_records": end - start + 1 - count,
                }
                self.assertEqual({key: summary[key] for key in expected}, expected)
                self.assertIsInstance(summary["limitations"], list)
                self.assertTrue(summary["limitations"])
                self.assertEqual(summary["coverage"][kind], {"status": "partial", "count": occurrences})
                self.assertEqual(summary["coverage"]["file-delete"], {"status": "unavailable", "count": 0})
                self.assertNotIn("event", summary)
                self.assertNotIn("raw_base64", summary)
                selected = self.preview(context, trace, "--sequence", str(sequence))
                event = selected.pop("event")
                self.assertEqual(b64decode(selected.pop("raw_base64"), validate=True), raw)
                self.assertEqual(selected, summary)
                self.assertEqual(event["event_id"], f"windows-{sequence}")
                self.assertEqual(event["source_sequence"], sequence)
                self.assertEqual(event["event_type"], kind)
                self.assertEqual(event["raw_ref"], {
                    "artifact_id": "windows-trace", "offset": trace.index(raw), "length": len(raw),
                })
                self.preview(context, trace, "--sequence", str(start + 1), expected=1)

    def test_no_preview_on_untrusted_context_trace_invalid_tail_or_missing_selection(self):
        first = line(record(1, payload={"path": "private-first"}))
        context = line(context_for(first))
        self.preview(context, first, "--sequence", "1", pin="0" * 64, expected=1)
        self.preview(context, first + line(record(2)), "--sequence", "1", expected=1)
        self.preview(line(context_for(first) | {"extra": "private-field"}), first, expected=1)
        for sequence in ("0", "2"):
            self.preview(context, first, "--sequence", sequence, expected=1)
        invalid = first + line(record(2) | {"extra": "private-tail"})
        self.preview(line(context_for(invalid)), invalid, "--sequence", "1", expected=1)
        xml = sysmon_trace(sysmon_event(1, 42), sysmon_event(11, 50, TargetFilename="private-selected"),
                           sysmon_event(5, 66, ProcessId="999"))
        self.preview(line(sysmon_context(xml)), xml, "--sequence", "50", expected=1)

    def test_duplicate_pin_or_sequence_is_a_syntax_error(self):
        trace = line(record())
        context = line(context_for(trace))
        self.preview(context, trace, "--context-sha256", digest(context), expected=2)
        self.preview(context, trace, "--sequence", "1", "--sequence", "1", expected=2)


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
