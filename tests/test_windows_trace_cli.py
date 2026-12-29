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
from chameleon.evidence import EvidenceBundle
from test_windows_bundle import context_for, digest
from test_windows_sysmon import FILE, GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line, record


class WindowsImportPreviewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-preview-"))).resolve()
        self.context = self.root / "private-context.json"
        self.trace = self.root / "private-trace"

    def preview(self, context, trace, *args, pin=None, expected=0, seal=False):
        self.context.write_bytes(context)
        self.trace.write_bytes(trace)
        before = {path: path.stat().st_mtime_ns for path in (self.root, self.context, self.trace)}
        command = ["import-windows-trace", str(self.root)] if seal else ["preview-windows-import"]
        out, err = StringIO(), StringIO()
        with chdir(self.root), redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["evidence", *command, str(self.context), str(self.trace),
                             "--context-sha256", digest(context) if pin is None else pin, *args])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, err.getvalue())
        files = {self.context, self.trace}
        if seal and not expected:
            files.add(self.root / RUN)
            del before[self.root]
        self.assertEqual(set(self.root.iterdir()), files)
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

    def test_private_selection_syntax_and_misplaced_pins_are_redacted(self):
        for args in (["--context-sha256", "private-pin"], ["--trace-sha256=private-pin"],
                     ["evidence", "preview-windows-import", "private-file", "trace", "--sequence", "private-typo"]):
            err = StringIO()
            with self.subTest(args=args), redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                main(args)
            self.assertEqual(raised.exception.code, 2)
            self.assertNotIn("private-", err.getvalue())

    def test_process_selection_binds_source_and_retained_bytes_without_leaking_reused_pid(self):
        # A previous lifetime has the same PID, image and hash. Only the GUID distinguishes it.
        other = GUID.replace("0123", "2345")
        excluded = (sysmon_event(1, 7, ProcessGuid=other),
                    sysmon_event(11, 9, ProcessGuid=other, TargetFilename="private-excluded"),
                    sysmon_event(5, 10, ProcessGuid=other))
        selected = (sysmon_event(1, 14), sysmon_event(11, 22, TargetFilename=FILE),
                    sysmon_event(12, 24), sysmon_event(5, 31))
        unrelated = sysmon_event(3, 19, ProcessId="61", ProcessGuid=GUID.replace("0123", "3456"))
        source = sysmon_trace(*excluded, selected[0], unrelated, *selected[1:])
        views = {"24": "64-bit"}
        context = line(sysmon_context(source, registry_views=views), b"\r\n")
        flag = "--select-process"
        for seal in (False, True):
            self.preview(context, source, seal=seal, expected=1)
        self.preview(context, source, flag, "--sequence", "9", expected=1)
        summary = self.preview(context, source, flag)
        self.assertTrue({"source_ref", "event", "raw_base64"}.isdisjoint(summary))
        preview = self.preview(context, source, flag, "--sequence", "22")
        raw = selected[1]
        self.assertEqual(preview["source_ref"], {"offset": source.index(raw), "length": len(raw)})
        self.assertEqual(b64decode(preview["raw_base64"], validate=True), raw)
        receipt = self.preview(context, source, flag, seal=True)
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual(bundle.manifest.sha256, receipt["manifest_sha256"])
        events = bundle.verify()
        self.assertEqual([event.source_sequence for event in events], [14, 22, 24, 31])
        self.assertEqual(tuple(bundle.inspect(event.raw_ref) for event in events), selected)
        self.assertEqual(events[1].to_dict(), preview["event"])
        with bundle.open_artifact("windows-trace") as stream:
            retained = stream.read()
        with bundle.open_artifact("windows-context") as stream:
            retained_context = stream.read()
        self.assertEqual(json.loads(retained_context), sysmon_context(retained, registry_views=views))
        self.assertEqual(events[1].raw_ref.offset, retained.index(raw))
        for result in (summary, preview, receipt):
            self.assertEqual(result["context_sha256"], digest(retained_context))
            self.assertEqual(result["trace_sha256"], digest(retained))
            self.assertEqual(result["selection"], {
                "schema_version": 1, "policy": "sysmon-process-guid",
                "source_context_sha256": digest(context), "source_trace_sha256": digest(source),
                "source_records": 8, "selected_records": 4, "excluded_records": 4,
            })
        for path in (self.root / RUN).rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(other.encode(), data)
                self.assertNotIn(unrelated, data)
                self.assertNotIn(b"private-excluded", data)

    def test_saved_evtx_distinguishes_archive_rendering_and_retained_process_bytes(self):
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"ElfFile\x00\xffprivate-binary-archive"
        context = line(sysmon_context(archive, source_format="sysmon-evtx"), b"\r\n")
        selected = (sysmon_event(1, 14), sysmon_event(11, 22, TargetFilename=FILE), sysmon_event(5, 31))
        excluded = sysmon_event(11, 19, ProcessGuid=GUID.replace("0123", "2345"),
                                TargetFilename="private-excluded")
        rendered = sysmon_trace(selected[0], excluded, *selected[1:])

        def run(*args, **kwargs):
            with patch("chameleon.windows_evtx.render_archive", return_value=rendered) as render:
                result = self.preview(context, archive, "--saved-evtx", *args, **kwargs)
                render.assert_called_once_with(self.trace, sha256_pin=digest(archive), include_registry_values=False,
                                               include_collector_events=False)
                return result

        xml_preview = self.preview(line(sysmon_context(rendered)), rendered, "--select-process", "--sequence", "22")
        run("--sequence", "19", expected=1)
        summary = run()
        preview = run("--sequence", "22")
        receipt = run(seal=True)
        for key in ("context_sha256", "trace_sha256", "event", "raw_base64", "coverage"):
            self.assertEqual(xml_preview[key], preview[key])
        self.assertNotEqual(xml_preview["selection"]["source_trace_sha256"], preview["selection"]["source_trace_sha256"])
        self.assertTrue({"rendered_xml_ref", "event", "raw_base64"}.isdisjoint(summary))
        raw = selected[1]
        self.assertEqual(preview["rendered_xml_ref"], {"offset": rendered.index(raw), "length": len(raw)})
        self.assertEqual(b64decode(preview["raw_base64"], validate=True), raw)
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual(bundle.manifest.sha256, receipt["manifest_sha256"])
        self.assertEqual({a.artifact_id for a in bundle.manifest.artifacts}, {"windows-trace", "windows-context"})
        self.assertEqual(bundle.manifest.run.collectors, (("windows-trace", "2"),))
        events = bundle.verify()
        self.assertEqual(tuple(bundle.inspect(event.raw_ref) for event in events), selected)
        self.assertEqual(events[1].to_dict(), preview["event"])
        with bundle.open_artifact("windows-trace") as stream:
            retained = stream.read()
        with bundle.open_artifact("windows-context") as stream:
            retained_context = stream.read()
        self.assertEqual(json.loads(retained_context), sysmon_context(retained))
        self.assertNotIn(b"private-excluded", retained)
        self.assertNotIn(archive, retained)
        self.assertEqual(events[1].raw_ref.offset, retained.index(raw))
        self.assertNotEqual(events[1].raw_ref.offset, preview["rendered_xml_ref"]["offset"])
        for result in (summary, preview, receipt):
            self.assertNotIn("source_ref", result)
            self.assertEqual(result["context_sha256"], digest(retained_context))
            self.assertEqual(result["trace_sha256"], digest(retained))
            self.assertEqual(result["selection"], {
                "schema_version": 1, "policy": "sysmon-saved-evtx",
                "source_context_sha256": digest(context), "source_trace_sha256": digest(archive),
                "rendered_xml_sha256": digest(rendered),
                "source_records": 4, "selected_records": 3, "excluded_records": 1,
            })

    def test_saved_evtx_requires_explicit_exclusive_flag_and_pinned_context_before_render(self):
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"ElfFile\x00\xffprivate-archive"
        context = line(sysmon_context(archive, source_format="sysmon-evtx"))
        flag = "--saved-evtx"
        for seal in (False, True):
            with self.subTest(seal=seal), patch("chameleon.windows_evtx.render_archive") as render:
                self.preview(context, archive, seal=seal, expected=1)
                self.preview(context, archive, "--select-process", seal=seal, expected=1)
                self.preview(context, archive, flag, pin="0" * 64, seal=seal, expected=1)
                self.preview(line(sysmon_context(archive)), archive, flag, seal=seal, expected=1)
                for invalid in (
                    {"computer": " "}, {"root_process_guid": "{00000000-0000-0000-0000-000000000000}"},
                    {"registry_views": {"01": "64-bit"}}, {"registry_views": {"1": "unspecified"}},
                ):
                    bad_context = line(sysmon_context(archive, source_format="sysmon-evtx", **invalid))
                    self.preview(bad_context, archive, flag, seal=seal, expected=1)
                self.preview(context, archive, flag, flag, seal=seal, expected=2)
                self.preview(context, archive, flag, "--select-process", seal=seal, expected=2)
                render.assert_not_called()
                render.return_value = sysmon_trace(sysmon_event(1, 10), sysmon_event(5, 12, ProcessId="999"))
                self.preview(context, archive, flag, seal=seal, expected=1)
                render.assert_called_once_with(self.trace, sha256_pin=digest(archive), include_registry_values=False,
                                               include_collector_events=False)

    def test_selection_requires_pinned_v2_and_rejects_ambiguous_sources_before_writes(self):
        start = sysmon_event(1, 10)
        other = GUID.replace("0123", "2345")
        source = sysmon_trace(start, sysmon_event(3, 12, ProcessGuid=other))
        context = line(sysmon_context(source))
        legacy = line(record())
        for seal in (False, True):
            def reject(data, trace, *args, **kwargs):
                self.preview(data, trace, "--select-process", *args, seal=seal, **kwargs)

            with self.subTest(seal=seal):
                reject(context, source, "--select-process", expected=2)
                reject(line(context_for(legacy)), legacy, expected=1)
                reject(context, source, pin="0" * 64, expected=1)
                reject(context, source + b"\n", expected=1)
                missing = sysmon_context(source)
                del missing["root_process_guid"]
                reject(line(missing), source, expected=1)
                reject(line(sysmon_context(source, root_process_guid=GUID.replace("0123", "3456"))),
                       source, expected=1)
                for tail in (
                    sysmon_event(3, 12, ProcessGuid=None),
                    sysmon_event(3, 12, ProcessGuid="bad"),
                    sysmon_event(3, 12, ProcessGuid="{00000000-0000-0000-0000-000000000000}"),
                    sysmon_event(3, 12, ProcessGuid=other, Image=None),
                    sysmon_event(3, 12, ProcessGuid=other, Image="  "),
                    sysmon_event(3, 12, ProcessGuid=other, UtcTime="2026-02-30 12:00:00.125"),
                    sysmon_event(3, 12, ProcessGuid=other, ProcessId="0"),
                    sysmon_event(3, 12, ProcessGuid=other).replace(b"LAB.example", b"OTHER.example"),
                    sysmon_event(3, 10, ProcessGuid=other), sysmon_event(3, 9, ProcessGuid=other),
                    sysmon_event(999, 12, ProcessGuid=other), sysmon_event(11, 12, TargetFilename=None),
                ):
                    invalid = sysmon_trace(start, tail)
                    args = () if seal else ("--sequence", "10")
                    reject(line(sysmon_context(invalid)), invalid, *args, expected=1)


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
