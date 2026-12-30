# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce a sealed process selection from privately retained Windows inputs."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle
from test_windows_application import pe_image
from test_windows_bundle import context_for, digest
from test_windows_sysmon import GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line, record


def collector_event(kind, sequence):
    fields = {
        4: dict(State="Started", Version="15", SchemaVersion="4.90"),
        16: dict(Configuration="private-config", ConfigurationFileHash="-"),
        255: dict(ID="foo", Description="private-error"),
    }
    return sysmon_event(kind, sequence, ProcessId=None, ProcessGuid=None, Image=None, **fields[kind])


class WindowsSourceLinkCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-link-"))).resolve()
        self.context = self.root / "private-context"
        self.source = self.root / "private-source"
        self.verify = ("verify", str(self.root), RUN)
        self.start = sysmon_event(1, 7, Hashes="SHA256=" + digest(pe_image()))
        self.other = sysmon_event(3, 9, ProcessGuid=GUID.replace("0123", "2345"), ProcessId="61")
        self.xml = sysmon_trace(self.start, self.other, sysmon_event(3, 22))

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
            self.assertNotIn("selection", result)
        return result

    def prepare(self, source, *, archive=False, **changes):
        context = sysmon_context(source, application_sha256=digest(pe_image()), **changes)
        if archive:
            context["source_format"] = "sysmon-evtx"
        raw = line(context)
        self.context.write_bytes(raw)
        self.source.write_bytes(source)
        inputs = (str(self.context), digest(raw), str(self.source))
        if archive:
            return ("--windows-evtx", *inputs, digest(self.xml))
        return ("--windows-xml", *inputs)

    def seal(self, *options):
        self.inputs = (str(self.context), str(self.source), "--context-sha256", digest(self.context.read_bytes()),
                       *options)
        receipt = self.invoke("import-windows-trace", str(self.root), *self.inputs)
        self.pinned = (*self.verify, "--manifest-sha256", receipt["manifest_sha256"])
        return receipt

    def check_link(self, receipt, link, ref, *extra):
        base = self.invoke(*self.pinned, *extra)
        summary = self.invoke(*self.pinned, *link, *extra)
        self.assertEqual(summary, base | {"selection": receipt["selection"]})
        sequence = ("--sequence", "22")
        preview = self.invoke("preview-windows-import", *self.inputs, *sequence)
        event = EvidenceBundle.open(self.root, RUN).verify()[1]
        selected = self.invoke(*self.pinned, *link, *sequence, *extra)
        self.assertEqual(selected, summary | {ref: preview[ref], "selected_ref": event.raw_ref.to_dict()})
        self.assertNotEqual(selected[ref]["offset"], selected["selected_ref"]["offset"])
        offset, length = selected[ref]["offset"], selected[ref]["length"]
        self.assertEqual(self.xml[offset:offset + length], EvidenceBundle.open(self.root, RUN).inspect(event.raw_ref))
        self.invoke(*self.pinned, *link, "--sequence", "9", expected=1)


class WindowsSourceLinkTests(WindowsSourceLinkCase):
    def test_xml_and_application_can_be_checked_together(self):
        link = self.prepare(self.xml)
        exe = self.root / "private-input.exe"
        exe.write_bytes(pe_image())
        self.check_link(self.seal("--select-process"), link, "source_ref",
                        "--windows-application", str(exe), digest(pe_image()))

    def test_archive_pin_covers_even_excluded_rendered_records(self):
        link = self.prepare(b"synthetic archive", archive=True)
        with patch("chameleon.windows_evtx.render_archive", return_value=self.xml) as render:
            receipt = self.seal("--saved-evtx")
            self.assertNotIn("collector_window", receipt["selection"])
            self.check_link(receipt, link, "rendered_xml_ref")
            self.assertFalse(any(c.kwargs.get("include_collector_events") for c in render.call_args_list))
            self.invoke(*self.pinned, *link[:-1], "private-pin", expected=1)
            self.invoke(*self.pinned, *link[:-1], "0" * 64, expected=1)
            render.return_value = self.xml.replace(self.other, self.other.replace(b"443", b"444"))
            self.invoke(*self.pinned, *link, expected=1)

    def check_collector_window(self, exit_sequence, outside, **options):
        link = self.prepare(b"synthetic archive", archive=True, collector_window="sysmon-v1", **options)
        with patch("chameleon.windows_evtx.render_archive", return_value=self.xml) as render:
            receipt = self.seal("--saved-evtx")
            self.assertEqual(receipt["selection"]["collector_window"], {
                "policy": "sysmon-v1", "start_sequence": 7, "exit_sequence": exit_sequence,
                "outside_records": outside,
            })
            self.check_link(receipt, link, "rendered_xml_ref")
            for call in render.call_args_list:
                self.assertIs(call.kwargs["include_collector_events"], True)
                self.assertIs(call.kwargs["include_registry_values"], "registry_value_names" in options)

    def test_collector_window_requires_an_explicit_archive_policy(self):
        with patch("chameleon.windows_evtx.render_archive") as render:
            for policy in ("private-unknown", None, True, {}):
                self.prepare(b"input", archive=True, collector_window=policy)
                self.invoke("preview-windows-import", str(self.context), str(self.source),
                            "--context-sha256", digest(self.context.read_bytes()), "--saved-evtx", expected=1)
            render.assert_not_called()
        self.prepare(self.xml, collector_window="sysmon-v1")
        for flags in ((), ("--select-process",)):
            self.invoke("preview-windows-import", str(self.context), str(self.source),
                        "--context-sha256", digest(self.context.read_bytes()), *flags, expected=1)

    def test_archive_collector_window_replays_only_outside_signals(self):
        self.xml = sysmon_trace(collector_event(4, 6), self.start, self.other, sysmon_event(3, 22),
                                sysmon_event(5, 23), collector_event(16, 24), collector_event(255, 25))
        self.check_collector_window(23, 3, registry_value_names={})

    def test_archive_collector_window_without_exit_replays_through_end(self):
        self.xml = sysmon_trace(collector_event(16, 6), self.start, self.other, sysmon_event(3, 22))
        self.check_collector_window(None, 1)

    def test_unrelated_exit_does_not_close_the_selected_window(self):
        other_exit = sysmon_event(5, 11, ProcessGuid=GUID.replace("0123", "2345"), ProcessId="61")
        self.xml = sysmon_trace(self.start, other_exit, collector_event(4, 15), sysmon_event(5, 23))
        self.prepare(b"synthetic archive", archive=True, collector_window="sysmon-v1")
        with patch("chameleon.windows_evtx.render_archive", return_value=self.xml):
            result = self.invoke("preview-windows-import", str(self.context), str(self.source),
                                 "--context-sha256", digest(self.context.read_bytes()), "--saved-evtx", expected=1)
            self.assertIn("record 15", str(result))

    def test_archive_collector_window_refuses_interruptions_and_invalid_outside_signals(self):
        self.prepare(b"synthetic archive", archive=True, collector_window="sysmon-v1")
        args = (str(self.context), str(self.source), "--context-sha256", digest(self.context.read_bytes()),
                "--saved-evtx")
        foreign = collector_event(4, 6).replace(b"LAB.example", b"private-other")
        cases = [(foreign, self.start), (collector_event(16, 8), self.start),
                 (collector_event(4, 6).replace(b"SchemaVersion", b"Unknown"), self.start),
                 (collector_event(255, 6).replace(b"2026-12-08", b"2026-13-08"), self.start)]
        for kind in (4, 16, 255):
            rows = (self.start, self.other, sysmon_event(3, 22), collector_event(kind, 23))
            cases.extend((rows, (*rows, sysmon_event(5, 24))))
        for index, rows in enumerate(cases):
            with self.subTest(case=index), patch("chameleon.windows_evtx.render_archive",
                                                 return_value=sysmon_trace(*rows)):
                self.invoke("preview-windows-import", *args, expected=1)
                self.invoke("import-windows-trace", str(self.root), *args, expected=1)
                self.assertFalse((self.root / RUN).exists())

    def test_archive_value_selection_reproduces_the_requested_query_and_exact_ranges(self):
        value = sysmon_event(13, 22, EventType="SetValue", TargetObject=r"HKU\Example\Mode", Details="sensitive")
        self.xml = sysmon_trace(self.start, self.other, value)
        link = self.prepare(b"synthetic archive", archive=True, registry_views={"22": "shared"},
                            registry_value_names={"22": "Mode"})
        with patch("chameleon.windows_evtx.render_archive", return_value=self.xml) as render:
            receipt = self.seal("--saved-evtx")
            self.assertEqual(receipt["selection"]["policy"], "sysmon-saved-evtx-values")
            self.check_link(receipt, link, "rendered_xml_ref")
            self.assertTrue(all(c.kwargs["include_registry_values"] is True for c in render.call_args_list))
            render.return_value = self.xml.replace(b"sensitive", b"different")
            self.invoke(*self.pinned, *link, expected=1)

    def test_empty_value_map_enables_query_and_never_discards_unmapped_writes(self):
        self.prepare(b"synthetic archive", archive=True, registry_value_names={})
        value = sysmon_event(13, 22, EventType="SetValue", TargetObject=r"HKU\Example\Mode")
        with patch("chameleon.windows_evtx.render_archive", return_value=sysmon_trace(self.start, value)) as render:
            self.invoke("import-windows-trace", str(self.root), str(self.context), str(self.source),
                        "--context-sha256", digest(self.context.read_bytes()), "--saved-evtx", expected=1)
            self.assertIs(render.call_args.kwargs["include_registry_values"], True)
        self.assertFalse((self.root / RUN).exists())

    def test_rejects_unpinned_inputs_and_valid_but_different_selections(self):
        link = self.prepare(self.xml)
        self.seal("--select-process")
        self.invoke(*self.verify, *link, expected=1)
        self.invoke(*self.verify, "--manifest-sha256", "0" * 64, *link, expected=1)
        self.invoke(*self.pinned, *link[:2], "0" * 64, link[3], expected=1)
        self.invoke(*self.pinned, *link[:2], "private-pin", link[3], expected=1)
        self.invoke(*self.pinned, "--sequence", "22", expected=1)
        self.source.write_bytes(self.xml + b"\n")
        self.invoke(*self.pinned, *link, expected=1)
        unrelated = sysmon_trace(sysmon_event(1, 33, Hashes="SHA256=" + digest(pe_image())))
        for candidate in (unrelated, self.xml.replace(b"443", b"444")):
            self.invoke(*self.pinned, *self.prepare(candidate), expected=1)
        changed = self.prepare(self.xml, ended_at="2026-12-09T12:00:04Z")
        self.invoke(*self.pinned, *changed, expected=1)

    def test_same_observations_do_not_excuse_changed_element_bytes(self):
        self.prepare(self.xml)
        self.seal("--select-process")
        alternate = self.xml.replace(b'<Data Name="Protocol">', b'<Data  Name="Protocol">')
        self.invoke(*self.pinned, *self.prepare(alternate), expected=1)

    def test_corrupt_retained_evidence_fails_before_opening_the_archive(self):
        link = self.prepare(b"synthetic archive", archive=True)
        with patch("chameleon.windows_evtx.render_archive", return_value=self.xml) as render:
            self.seal("--saved-evtx")
            render.reset_mock()
            (self.root / RUN / "artifact-windows-trace.raw").write_bytes(self.xml)
            self.invoke(*self.pinned, *link, expected=1)
            render.assert_not_called()

    def test_v1_bundle_cannot_be_linked_to_sysmon(self):
        trace = line(record())
        self.context.write_bytes(line(context_for(trace)))
        self.source.write_bytes(trace)
        self.seal()
        self.invoke(*self.pinned, *self.prepare(self.xml), expected=1)

    def test_incomplete_conflicting_and_duplicate_arguments_stay_private(self):
        xml = self.prepare(self.xml)
        archive = ("--windows-evtx", *xml[1:], digest(self.xml))
        for args in (xml[:-1], archive[:-1], xml + archive, xml + xml, archive + archive,
                     (*xml, "--sequence", "private-value"), (*xml, "--sequence", "7", "--sequence", "7"),
                     ("--windows-x", *xml[1:])):
            with self.subTest(args=args):
                self.invoke(*self.verify, *args, expected=2)
