# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only lookup of Sysmon process lifetimes for a separately pinned PE."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_application import inspect_application
from chameleon.windows_sysmon import parse_sysmon, select_process
from chameleon.windows_bundle import preview_windows_import, select_windows_process
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_sysmon import GUID, IMAGE, line, sysmon_context, sysmon_event, sysmon_trace


OTHER = GUID.replace("0123", "3456")
SECOND = GUID.replace("0123", "0001")
STAMP = "2026-12-08 15:00:00.125"


class WindowsProcessLookupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-lookup-"))).resolve()
        self.exe = self.root / "private-input.exe"
        self.trace = self.root / "private-log.xml"
        self.exe.write_bytes(pe_image())
        self.pin = digest(pe_image())
        self.hashes = "SHA256=" + self.pin
        self.start = sysmon_event(1, 7, Hashes=self.hashes, CommandLine="private-command")

    def lookup(self, raw, *args, expected=0, trace_pin=None, app_pin=None, computer="LAB.example"):
        self.trace.write_bytes(raw)
        argv = [
            "evidence", "find-windows-processes", str(self.trace), "--trace-sha256", trace_pin or digest(raw),
            "--computer", computer, "--windows-application", str(self.exe), app_pin or self.pin, *args,
        ]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(argv)
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual((out if expected else err).getvalue(), "")
        output = (err if expected else out).getvalue()
        for secret in ("private-", OTHER, "<Event", "raw_base64", "CommandLine"):
            self.assertNotIn(secret, output)
        self.assertEqual(set(self.root.iterdir()), {self.trace, self.exe})
        self.assertEqual(self.trace.read_bytes(), raw)
        if expected == 2:
            self.assertTrue(output)
            return
        result = json.loads(output)
        self.assertNotIn(IMAGE, str(result))
        self.assertIs(result["ok"], expected == 0)
        if expected:
            self.assertNotIn("candidates", result)
        else:
            self.assertEqual(result["application_check"], inspect_application(self.exe, sha256_pin=self.pin))
        return result

    def test_same_pid_distinct_lifetimes_in_start_order_without_auto_selection(self):
        later = "2026-12-08 15:01:02.008"
        raw = sysmon_trace(
            self.start, sysmon_event(12, 9), sysmon_event(12, 11), sysmon_event(5, 14),
            sysmon_event(1, 16, ProcessGuid=OTHER), sysmon_event(12, 18, ProcessGuid=OTHER),
            sysmon_event(5, 19, ProcessGuid=OTHER),
            sysmon_event(1, 23, ProcessGuid=SECOND, UtcTime=later, Hashes="MD5=" + "b" * 32 + "," + self.hashes.upper()),
        )
        result = self.lookup(raw)
        self.assertEqual((result["source_records"], result["starts_without_sha256"]), (8, 0))
        self.assertEqual(result["candidates"], [
            {"root_process_guid": GUID, "pid": 42, "start_sequence": 7, "utc_time": STAMP,
             "exit_sequence": 14, "registry_sequences": [9, 11]},
            {"root_process_guid": SECOND, "pid": 42, "start_sequence": 23, "utc_time": later,
             "exit_sequence": None, "registry_sequences": []},
        ])

    def test_candidate_guid_and_record_numbers_reproduce_the_selected_xml(self):
        raw = sysmon_trace(
            sysmon_event(1, 1, ProcessGuid=OTHER), self.start, sysmon_event(12, 9),
            sysmon_event(5, 11, ProcessGuid=GUID.upper()),
        )
        result = self.lookup(raw)
        self.assertEqual(result["source_trace_sha256"], digest(raw))
        self.assertNotIn("rendered_xml_sha256", result)
        candidate, = result["candidates"]
        registry_id, = candidate["registry_sequences"]
        context = line(sysmon_context(
            raw, application_sha256=self.pin, root_process_guid=candidate["root_process_guid"],
            registry_views={str(registry_id): "64-bit"},
        ))
        selected = select_windows_process(context, raw, context_sha256=digest(context))
        preview = preview_windows_import(selected.context, selected.trace, context_sha256=digest(selected.context))
        self.assertEqual(preview["first_sequence"], candidate["start_sequence"])
        self.assertEqual(preview["last_sequence"], candidate["exit_sequence"])
        self.assertEqual(preview["coverage"]["registry-key-create"]["count"], 1)

    def test_no_start_never_guesses_identity_or_infers_exclusion_from_a_pid(self):
        result = self.lookup(sysmon_trace(sysmon_event(11, 1, TargetFilename="private-target")))
        self.assertEqual(result["candidates"], [])
        self.assertEqual(result["starts_without_sha256"], 0)
        self.lookup(sysmon_trace(sysmon_event(5, 1), self.start), expected=1)
        self.lookup(b"<Events/>", expected=1)

    def test_missing_hashes_are_counted_separately_from_valid_nonmatches(self):
        raw = sysmon_trace(
            sysmon_event(1, 1, Hashes=None), sysmon_event(1, 3, ProcessGuid=SECOND, Hashes="-"),
            sysmon_event(1, 5, ProcessGuid=OTHER, Hashes="SHA1=" + "b" * 40),
            sysmon_event(1, 7, ProcessGuid=GUID.replace("0123", "9999")),
        )
        result = self.lookup(raw)
        self.assertEqual((result["source_records"], result["starts_without_sha256"]), (4, 3))
        self.assertEqual(result["candidates"], [])

    def test_absent_hash_never_matches_a_missing_digest_in_the_strict_readers(self):
        for value in ("", "-", "SHA1=" + "b" * 40):
            raw = sysmon_trace(sysmon_event(1, 1, Hashes=value))
            for reader in (parse_sysmon, select_process):
                with self.subTest(reader=reader.__name__, value=value), self.assertRaises(EvidenceError):
                    reader(raw, sysmon_context(raw, application_sha256=None))

    def test_invalid_tail_or_ambiguous_identity_never_returns_partial_candidates(self):
        for tail in (
            sysmon_event(1, 8, Hashes=self.hashes), sysmon_event(5, 8, ProcessId="99"),
            sysmon_event(5, 8, Image="private-replacement"), sysmon_event(5, 7, ProcessGuid=OTHER),
            sysmon_event(1, 8, ProcessGuid=OTHER, Hashes="SHA256=private-malformed"),
            sysmon_event(1, 8, ProcessGuid=OTHER, Hashes=self.hashes + "," + self.hashes.lower()),
            sysmon_event(5, 8, ProcessGuid=OTHER, UtcTime="2026-02-30 12:00:00.000"),
            sysmon_event(5, 8, ProcessGuid=OTHER).replace(b"LAB.example", b"private-computer"),
            b"<Event>",
        ):
            with self.subTest(tail=tail):
                self.lookup(sysmon_trace(self.start, tail), expected=1)
        self.lookup(sysmon_trace(self.start, sysmon_event(5, 8), sysmon_event(12, 9)), expected=1)

    def test_exact_computer_and_independent_pins_required(self):
        raw = sysmon_trace(self.start)
        self.lookup(raw, computer="lab.example", expected=1)
        self.lookup(raw, trace_pin="0" * 64, expected=1)
        self.lookup(raw, app_pin="0" * 64, expected=1)
        self.lookup(raw, "--windows-application", "private-extra", self.pin, expected=2)
        self.lookup(raw, "--trace-sha256", "private-pin", expected=2)

    def test_saved_archive_uses_archive_pin_and_same_candidate_shape(self):
        rendered = sysmon_trace(self.start)
        expected = self.lookup(rendered)["candidates"]
        self.trace.rename(self.trace.with_suffix(".evtx"))
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"ElfFile\x00\xffprivate-archive"
        with patch("chameleon.windows_evtx.render_archive", return_value=rendered) as render:
            result = self.lookup(archive, "--saved-evtx")
            render.assert_called_once_with(self.trace, sha256_pin=digest(archive))
        self.assertEqual(result["candidates"], expected)
        self.assertEqual(result["source_trace_sha256"], digest(archive))
        self.assertEqual(result["rendered_xml_sha256"], digest(rendered))
        with patch("chameleon.windows_evtx.render_archive") as render:
            self.lookup(archive, "--saved-evtx", app_pin="0" * 64, expected=1)
            render.assert_not_called()
