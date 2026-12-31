# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic Win32 Event Log results only. No source file or native DLL is opened."""

from contextlib import contextmanager
import ctypes
from pathlib import PureWindowsPath
import unittest
from unittest.mock import patch

from chameleon import windows_event_reader as reader
from chameleon.evidence_manifest import (
    MAX_EVENT_BYTES, MAX_WINDOWS_TRACE_BYTES, MAX_WINDOWS_TRACE_EVENTS, EvidenceError,
)
from test_windows_sysmon import sysmon_event


_PATH = PureWindowsPath(r"C:\approved\input.evtx")
_QUERY = (
    "*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and (EventID=1 or EventID=3 or EventID=5 or "
    "EventID=11 or EventID=12 or EventID=23 or EventID=26)]]"
)
_QUERY_HANDLE = 10000


def collector_query(values):
    return _QUERY.replace("EventID=5", "EventID=4 or EventID=5").replace(
        "EventID=23", ("EventID=13 or " if values else "") + "EventID=16 or EventID=23",
    ).replace("EventID=26", "EventID=26 or EventID=255")


def rendered(xml):
    return xml.decode("utf-8").encode("utf-16-le") + b"\0\0"


class SyntheticEvents:
    def __init__(self, rows, *, fault=None):
        self.rows = rows
        self.fault = fault
        self.now = 1.0
        self.error = 5  # ERROR_ACCESS_DENIED
        self.queries = []
        self.issued = []
        self.rendered = []
        self.closed = []

    def EvtQuery(self, session, path, expression, flags):
        self.queries.append((session, path, expression, flags))
        return None if self.fault == "query" else _QUERY_HANDLE

    def EvtNext(self, query, size, handles, timeout, flags, returned):
        assert (query, size, len(handles), flags) == (_QUERY_HANDLE, 1, 1, 0)
        assert 0 < timeout <= 1000
        assert len(self.closed) == len(self.issued)
        if len(self.issued) == len(self.rows):
            self.error = {"next": 5, "timeout": 1460}.get(self.fault, 259)
            return False
        handle = len(self.issued) + 1
        handles[0] = handle
        self.issued.append(handle)
        returned._obj.value = 2 if self.fault == "count" else 1
        if self.fault == "failed-with-handle":
            self.error = 259
            return False
        if self.fault == "deadline":
            self.now += reader._TIMEOUT_SECONDS + 1
        return True

    def EvtRender(self, context, event, flags, capacity, buffer, used, properties):
        assert (context, flags) == (None, 1)
        assert capacity == ctypes.sizeof(buffer) == 2 * (MAX_EVENT_BYTES + 1)
        assert event == self.issued[-1] == len(self.rendered) + 1
        self.rendered.append(event)
        raw = self.rows[event - 1]
        used._obj.value = len(raw)
        properties._obj.value = 0
        if self.fault == "render" or len(raw) > capacity:
            self.error = 122  # ERROR_INSUFFICIENT_BUFFER
            return False
        buffer[:len(raw)] = raw
        return True

    def EvtClose(self, handle):
        self.closed.append(handle)
        return self.fault != ("close-query" if handle == _QUERY_HANDLE else "close-event")


class WindowsEventReaderTests(unittest.TestCase):
    @contextmanager
    def synthetic_api(self, api, platform="win32"):
        with (
            patch.object(reader.sys, "platform", platform),
            patch.object(reader, "_wevtapi", return_value=api),
            patch.object(reader, "_last_error", new=lambda: api.error),
            patch.object(reader.time, "monotonic", new=lambda: api.now),
        ):
            try:
                yield
            finally:
                query = [_QUERY_HANDLE] if api.queries and api.fault != "query" else []
                self.assertEqual(api.closed, api.issued + query)

    def read(self, api, path=_PATH, *, platform="win32", include_registry_values=False, include_collector_events=False):
        with self.synthetic_api(api, platform):
            return reader.read_sysmon_xml(path, include_registry_values=include_registry_values,
                                          include_collector_events=include_collector_events)

    def guest(self, api, **options):
        with self.synthetic_api(api):
            return reader.read_guest_sysmon_xml(operator_authorized=True, **options)

    def test_guest_requires_explicit_permission_and_has_no_source_override(self):
        with patch.object(reader, "_wevtapi") as load, patch.object(reader.sys, "platform", "win32"):
            for value in (False, None, 1, "true"):
                with self.subTest(authorization=value), self.assertRaises(EvidenceError):
                    reader.read_guest_sysmon_xml(operator_authorized=value)
            for value in (0, 1, None, "false"):
                with self.subTest(registry=value), self.assertRaises(EvidenceError):
                    reader.read_guest_sysmon_xml(operator_authorized=True, include_registry_values=value)
            overrides = ({"path": _PATH}, {"session": 123}, {"channel": "System"}, {"include_collector_events": False})
            for option in overrides:
                with self.subTest(option=option), self.assertRaises(TypeError):
                    reader.read_guest_sysmon_xml(operator_authorized=True, **option)
            with self.assertRaises(TypeError):
                reader.read_guest_sysmon_xml()
            with self.assertRaises(EvidenceError):
                reader.read_sysmon_xml(None)
            with patch.object(reader.sys, "platform", "linux"), self.assertRaises(EvidenceError):
                reader.read_guest_sysmon_xml(operator_authorized=True)
            load.assert_not_called()

    def test_guest_selects_the_local_forward_channel_with_collector_events(self):
        for values in (False, True):
            records = [sysmon_event(4, 1), sysmon_event(1, 2, Image="Démo.exe") + b"\r\n"]
            api = SyntheticEvents([rendered(row) for row in records])
            options = {"include_registry_values": True} if values else {}
            self.assertEqual(self.guest(api, **options), b"<Events>" + b"".join(records) + b"</Events>")
            expected = (None, "Microsoft-Windows-Sysmon/Operational", collector_query(values), 0x101)
            self.assertEqual(api.queries, [expected])
            self.assertEqual(api.rendered, [1, 2])

    def test_guest_fails_closed_and_releases_all_handles_without_falling_back_to_files(self):
        for fault in ("query", "next", "timeout", "deadline", "render", "close-event", "close-query",
                      "count", "failed-with-handle"):
            api = SyntheticEvents([rendered(sysmon_event(1, 1))], fault=fault)
            with self.subTest(fault=fault):
                with self.assertRaisesRegex(EvidenceError, "Sysmon channel"):
                    self.guest(api)
                self.assertEqual([query[-1] for query in api.queries], [0x101])
        with (
            patch.object(reader.sys, "platform", "win32"),
            patch.object(reader, "_wevtapi", side_effect=OSError("private source")),
            self.assertRaisesRegex(EvidenceError, "^Cannot read Windows Sysmon channel records$"),
        ):
            reader.read_guest_sysmon_xml(operator_authorized=True)

    def test_guest_selection_has_the_same_record_count_and_byte_limits(self):
        full = b"<Event>" + b"x" * (MAX_EVENT_BYTES - len(b"<Event></Event>")) + b"</Event>"
        for rows, reason in (
            ([], "No matching"), ([rendered(b"<Event>")], "Cannot read"),
            ([rendered(full + b" ")], "size limit"),
            ([rendered(full)] * (MAX_WINDOWS_TRACE_BYTES // MAX_EVENT_BYTES), "byte limit"),
            ([rendered(b"<Event/>")] * (MAX_WINDOWS_TRACE_EVENTS + 1), "event limit"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(EvidenceError, reason):
                self.guest(SyntheticEvents(rows))

    def test_file_query_preserves_rendered_utf8_and_record_order(self):
        path = PureWindowsPath(r"D:\approved files\試験.EVTX")
        records = [sysmon_event(1, 10, Image="Démo & \U0001f4c1.exe") + b"\r\n", sysmon_event(5, 20)]
        api = SyntheticEvents([rendered(row) for row in records])
        self.assertEqual(self.read(api, path), b"<Events>" + b"".join(records) + b"</Events>")
        self.assertEqual(api.queries, [(None, str(path), _QUERY, 0x102)])
        self.assertEqual(api.rendered, [1, 2])

    def test_registry_writes_are_opt_in_for_the_fixed_file_query(self):
        record = sysmon_event(13, 26, EventType="SetValue", TargetObject=r"HKU\Example\Mode")
        api = SyntheticEvents([rendered(record)])
        self.assertEqual(self.read(api, include_registry_values=True), b"<Events>" + record + b"</Events>")
        extended = _QUERY.replace("EventID=12 or ", "EventID=12 or EventID=13 or ")
        self.assertEqual(api.queries, [(None, str(_PATH), extended, 0x102)])
        api = SyntheticEvents([])
        with self.assertRaises(EvidenceError):
            self.read(api, include_registry_values="false")
        self.assertEqual(api.queries, [])

    def test_collector_query_includes_all_three_signals_independently_of_value_writes(self):
        for values in (False, True):
            api = SyntheticEvents([rendered(sysmon_event(1, 1))])
            self.read(api, include_registry_values=values, include_collector_events=True)
            self.assertEqual(api.queries, [(None, str(_PATH), collector_query(values), 0x102)])
        api = SyntheticEvents([])
        with self.assertRaises(EvidenceError):
            self.read(api, include_collector_events=1)
        self.assertFalse(api.queries)

    def test_refuses_nonlocal_or_ambiguous_sources_before_querying(self):
        for name in (
            "input.evtx", r"C:input.evtx", r"\approved\input.evtx", r"C:\approved\..\input.evtx",
            r"\\host\share\input.evtx", r"\\?\C:\approved\input.evtx", r"\\.\C:\approved\input.evtx",
            r"C:\approved\source:stream.evtx", "C:\\approved\\bad\0name.evtx", r"C:\approved\input.xml",
        ):
            api = SyntheticEvents([])
            with self.subTest(name=name):
                with self.assertRaises(EvidenceError):
                    self.read(api, PureWindowsPath(name))
                self.assertEqual(api.queries, [])
        api = SyntheticEvents([])
        with self.assertRaises(EvidenceError):
            self.read(api, platform="linux")
        self.assertEqual(api.queries, [])

    def test_native_failures_or_deadline_never_publish_partial_output(self):
        for fault in ("query", "next", "timeout", "deadline", "render", "close-event", "close-query",
                      "count", "failed-with-handle"):
            api = SyntheticEvents([rendered(sysmon_event(1, 1))], fault=fault)
            with self.subTest(fault=fault):
                with self.assertRaises(EvidenceError):
                    self.read(api)
                self.assertEqual(len(api.queries), 1)
                if fault in ("next", "timeout", "close-query"):
                    self.assertEqual(api.rendered, [1])
                if fault in ("deadline", "count", "failed-with-handle"):
                    self.assertEqual(api.issued, [1])
                    self.assertEqual(api.rendered, [])

    def test_empty_query_and_invalid_utf16_are_refused(self):
        with self.assertRaises(EvidenceError):
            self.read(SyntheticEvents([]))
        valid = rendered(sysmon_event(1, 1))
        for invalid in (b"", b"\0\0", valid[:-1], valid[:-2], valid + valid, b"\0\xd8" + valid):
            with self.subTest(size=len(invalid)), self.assertRaises(EvidenceError):
                self.read(SyntheticEvents([valid, invalid]))

    def test_each_handle_must_render_a_single_event(self):
        for raw in (b"<Events/>", b"<Event>", b"<Event/><Event/>", b"<Event><!--note--></Event>",
                    b'<?xml version="1.0"?><Event/>'):
            with self.subTest(raw=raw), self.assertRaises(EvidenceError):
                self.read(SyntheticEvents([rendered(raw)]))

    def test_limits_apply_to_utf8_and_include_the_events_wrapper(self):
        template = sysmon_event(1, 1, Extra="")
        full = sysmon_event(1, 1, Extra="x" * (MAX_EVENT_BYTES - len(template)))
        self.assertEqual(len(full), MAX_EVENT_BYTES)
        self.assertEqual(self.read(SyntheticEvents([rendered(full)])), b"<Events>" + full + b"</Events>")
        # Same number of UTF-16 units, one additional UTF-8 byte.
        expanded = full.replace(b"xxxx", "xxxé".encode(), 1)
        with self.assertRaises(EvidenceError):
            self.read(SyntheticEvents([rendered(expanded)]))
        count, remainder = divmod(MAX_WINDOWS_TRACE_BYTES - len(b"<Events></Events>"), MAX_EVENT_BYTES)
        last = sysmon_event(1, 1, Extra="x" * (remainder - len(template)))
        rows = [rendered(full)] * count
        self.assertEqual(len(self.read(SyntheticEvents(rows + [rendered(last)]))), MAX_WINDOWS_TRACE_BYTES)
        with self.assertRaises(EvidenceError):
            self.read(SyntheticEvents(rows + [rendered(full)]))

    def test_record_count_is_bounded_independently_of_bytes(self):
        row = rendered(sysmon_event(5, 1))
        raw = self.read(SyntheticEvents([row] * MAX_WINDOWS_TRACE_EVENTS))
        self.assertEqual(raw.count(b"</Event>"), MAX_WINDOWS_TRACE_EVENTS)
        with self.assertRaises(EvidenceError):
            self.read(SyntheticEvents([row] * (MAX_WINDOWS_TRACE_EVENTS + 1)))
