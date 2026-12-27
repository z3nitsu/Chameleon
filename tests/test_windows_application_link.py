# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline linkage between a pinned local PE and Sysmon evidence."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle
from chameleon.windows_application import inspect_application
from test_windows_application import pe_image
from test_windows_bundle import context_for, digest
from test_windows_sysmon import GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line, record


class WindowsApplicationLinkTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-link-"))).resolve()
        self.exe = self.root / "private-input.exe"
        self.exe.write_bytes(pe_image())
        self.pin = digest(pe_image())
        self.check = ("--windows-application", str(self.exe), self.pin)
        self.verify = ("verify", str(self.root), RUN)
        self.prepare(sysmon_trace(sysmon_event(1, 7, Hashes="SHA256=" + self.pin)))

    def prepare(self, trace, *, version=2, context_pin=None, archive=False):
        context = (sysmon_context if version == 2 else context_for)(trace)
        if archive:
            context["source_format"] = "sysmon-evtx"
        raw = line(context | {"application_sha256": context_pin or self.pin})
        source, log = self.root / "private-context", self.root / "private-trace"
        source.write_bytes(raw)
        log.write_bytes(trace)
        inputs = str(source), str(log), "--context-sha256", digest(raw)
        self.preview = ("preview-windows-import", *inputs)
        self.seal = ("import-windows-trace", str(self.root), *inputs)

    def invoke(self, *args, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["evidence", *args])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, err.getvalue())
        self.assertNotIn("private-", out.getvalue() + err.getvalue())
        self.assertEqual((out if expected else err).getvalue(), "")
        if expected == 2:
            self.assertTrue(err.getvalue())
            return
        result = json.loads((err if expected else out).getvalue())
        self.assertIs(result["ok"], expected == 0)
        if expected:
            self.assertNotIn("application_check", result)
        return result

    def test_matching_descriptor_is_external_to_the_bundle(self):
        expected = inspect_application(self.exe, sha256_pin=self.pin)
        preview = self.invoke(*self.preview, *self.check)
        receipt = self.invoke(*self.seal, *self.check)
        pin = ("--manifest-sha256", receipt["manifest_sha256"])
        verified = self.invoke(*self.verify, *pin, *self.check)
        for result in (preview, receipt, verified):
            self.assertEqual(result["application_check"], expected)
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual({a.artifact_id for a in bundle.manifest.artifacts}, {"windows-trace", "windows-context"})
        self.assertFalse(any(pe_image() in p.read_bytes() for p in (self.root / RUN).rglob("*") if p.is_file()))
        self.invoke(*self.verify, *self.check, expected=1)
        self.invoke(*self.verify, "--manifest-sha256", "0" * 64, *self.check, expected=1)
        self.invoke(*self.verify, *pin, *pin, *self.check, expected=2)
        self.invoke(*self.verify, *pin, "--windows-app", *self.check[1:], expected=2)
        self.exe.write_bytes(pe_image(2))
        self.invoke(*self.verify, *pin, *self.check, expected=1)
        self.invoke(*self.verify, *pin, *self.check[:2], digest(pe_image(2)), expected=1)
        self.assertNotIn("application_check", self.invoke(*self.verify, *pin))

    def test_mixed_export_and_archive_keep_the_match_with_the_selected_process(self):
        legitimate = sysmon_event(1, 8, Hashes="SHA256=" + self.pin)
        other = sysmon_event(1, 4, ProcessGuid=GUID.replace("0123", "2345"))
        rendered = sysmon_trace(other, legitimate)
        self.prepare(rendered)
        mixed = self.invoke(*self.preview, "--select-process", *self.check)
        self.assertEqual(mixed["selection"]["excluded_records"], 1)
        self.prepare(b"synthetic archive", archive=True)
        with patch("chameleon.windows_evtx.render_archive", return_value=rendered) as render:
            self.invoke(*self.seal, "--saved-evtx", *self.check[:2], "a" * 64, expected=1)
            render.assert_not_called()
            archived = self.invoke(*self.seal, "--saved-evtx", *self.check)
        self.assertEqual(archived["application_check"], mixed["application_check"])
        self.assertEqual(archived["trace_sha256"], mixed["trace_sha256"])
        self.assertEqual(archived["selection"]["policy"], "sysmon-saved-evtx")

    def test_digest_on_an_excluded_process_cannot_match_the_selected_application(self):
        other = sysmon_event(1, 4, ProcessGuid=GUID.replace("0123", "2345"), Hashes="SHA256=" + self.pin)
        self.prepare(sysmon_trace(other, sysmon_event(1, 7)))
        self.invoke(*self.seal, "--select-process", *self.check, expected=1)
        self.assertFalse((self.root / RUN).exists())

    def assert_unsealable(self):
        for command in (self.preview, self.seal):
            self.invoke(*command, *self.check, expected=1)
            self.assertFalse((self.root / RUN).exists())

    def test_matching_v1_context_alone_is_insufficient(self):
        self.prepare(line(record()), version=1)
        self.assert_unsealable()
        receipt = self.invoke(*self.seal)
        self.invoke(*self.verify, "--manifest-sha256", receipt["manifest_sha256"], *self.check, expected=1)

    def test_event_context_and_inspected_bytes_must_agree(self):
        for event_pin, context_pin in (("a" * 64, self.pin), (self.pin, "a" * 64), ("a" * 64, "a" * 64)):
            with self.subTest(event_pin=event_pin, context_pin=context_pin):
                self.prepare(sysmon_trace(sysmon_event(1, 7, Hashes="SHA256=" + event_pin)), context_pin=context_pin)
                self.assert_unsealable()

    def test_recheck_after_preview_before_publication(self):
        self.invoke(*self.preview, *self.check)
        self.exe.write_bytes(pe_image(2))
        self.assert_unsealable()

    def test_incomplete_and_duplicate_pairs_are_private_syntax_errors(self):
        for command in (self.preview, self.seal, self.verify):
            self.invoke(*command, *self.check[:2], expected=2)
            self.invoke(*command, *self.check, *self.check, expected=2)
        self.assertFalse((self.root / RUN).exists())
