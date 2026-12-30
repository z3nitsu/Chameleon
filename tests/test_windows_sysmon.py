# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic Sysmon XML imported through the public offline bundle boundary."""

from datetime import datetime
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.evidence import EvidenceBundle, EvidenceError
from chameleon.evidence_manifest import EvidenceManifest, WINDOWS_KINDS
from chameleon.windows_bundle import import_windows_trace, select_windows_process
from test_windows_bundle import context_for, digest
from test_windows_trace import RUN, line


GUID = "{01234567-89ab-cdef-0123-456789abcdef}"
IMAGE = r"C:\Fixture\Démo & Test.exe"
FILE = r"C:\Fixture\筆記 & notes.txt"
KEY = r"HKLM\Software\Démo"


def sysmon_event(event_id, record_id, **fields):
    """One byte-exact XML record. Override EventData by name or omit a field with None."""
    data = {"UtcTime": "2026-12-08 15:00:00.125", "ProcessGuid": GUID, "ProcessId": "42", "Image": IMAGE}
    if event_id == 1:
        data.update(Hashes="SHA256=" + "a" * 64, ParentProcessId="7")
    elif event_id == 3:
        data.update(Initiated="true", Protocol="tcp", DestinationIp="192.0.2.10", DestinationPort="443")
    elif event_id == 12:
        data.update(EventType="CreateKey", TargetObject=KEY)
    elif event_id in (23, 26):
        data.update(TargetFilename=FILE)
    values = "".join(
        f'<Data Name="{escape(name)}">{escape(str(value))}</Data>'
        for name, value in (data | fields).items() if value is not None
    )
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        '<Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>'
        f"<EventID>{event_id}</EventID><EventRecordID>{record_id}</EventRecordID>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>LAB.example</Computer>"
        f"</System><EventData>{values}</EventData></Event>"
    ).encode("utf-8")


def sysmon_trace(*events):
    return b"\r\n".join((b"<Events>", *(events or (sysmon_event(1, 1),)), b"</Events>", b""))


def sysmon_context(trace, **overrides):
    return dict(context_for(trace), schema_version=2, source_format="sysmon-xml", computer="LAB.example",
                root_process_guid=GUID, registry_views={}) | overrides


class SysmonBundleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def reject(self, trace, context=None, pin=None):
        raw = line(sysmon_context(trace) if context is None else context)
        with self.assertRaises(EvidenceError):
            import_windows_trace(self.root, raw, trace, context_sha256=digest(raw) if pin is None else pin)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_guest_records_keep_exact_utf8_ranges_and_partial_scopes(self):
        rows = [
            sysmon_event(1, 7), sysmon_event(3, 9), sysmon_event(3, 10, Protocol="udp", DestinationPort="53"),
            sysmon_event(12, 12), sysmon_event(12, 13, EventType="DeleteKey", TargetObject=r"HKU\Fixture\Demo"),
            sysmon_event(11, 14, TargetFilename=FILE), sysmon_event(23, 15),
            sysmon_event(26, 19, TargetFilename=FILE + ".bak"), sysmon_event(5, 20),
        ]
        trace = sysmon_trace(*rows)
        context = line(sysmon_context(trace, registry_views={"12": "64-bit", "13": "32-bit"}))
        sealed = import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        self.assertEqual(sealed.run.collectors, (("windows-trace", "2"),))
        self.assertEqual(sealed.evidence_status.value, "partial")
        bundle = EvidenceBundle.open(self.root, RUN)
        events = bundle.verify()
        expected = [
            (7, "process-start", {"parent_pid": 7, "executable": IMAGE}),
            (9, "connection-attempt", {"protocol": "tcp", "destination_ip": "192.0.2.10", "destination_port": 443}),
            (10, "connection-attempt", {"protocol": "udp", "destination_ip": "192.0.2.10", "destination_port": 53}),
            (12, "registry-key-create", {"key_path": r"HKEY_LOCAL_MACHINE\Software\Démo", "view": "64-bit"}),
            (13, "registry-key-delete", {"key_path": r"HKEY_USERS\Fixture\Demo", "view": "32-bit"}),
            (14, "file-create-or-overwrite", {"path": FILE}),
            (15, "file-delete", {"path": FILE}), (19, "file-delete", {"path": FILE + ".bak"}),
            (20, "process-exit", {}),
        ]
        for event, original, (number, kind, payload) in zip(events, rows, expected, strict=True):
            self.assertEqual((event.source_sequence, event.event_id, event.event_type.value),
                             (number, f"windows-{number}", kind))
            self.assertEqual(event.to_dict()["payload"], {"pid": 42, **payload})
            self.assertEqual(event.observed_at.clock_domain, "windows-guest")
            self.assertEqual(datetime.fromisoformat(event.observed_at.timestamp),
                             datetime.fromisoformat("2026-12-08T15:00:00.125Z"))
            self.assertEqual(event.raw_ref.to_dict(), {
                "artifact_id": "windows-trace", "offset": trace.index(original), "length": len(original),
            })
            self.assertEqual(bundle.inspect(event.raw_ref), original)
        observed = {kind for _, kind, _ in expected}
        self.assertEqual({row.event_type.value for row in sealed.coverage if row.status.value == "partial"}, observed)
        for row in sealed.coverage:
            if row.event_type.value not in observed:
                self.assertEqual(row.status.value, "unavailable")

    def test_legacy_scope_inventory_omits_unobserved_file_create_or_overwrite(self):
        trace = sysmon_trace()
        context = line(sysmon_context(trace))
        sealed = import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        self.assertEqual({row.event_type for row in sealed.coverage}, set(WINDOWS_KINDS))
        manifest = sealed.to_dict()
        unavailable = next(row for row in manifest["coverage"] if row["event_type"] == "file-create")
        manifest["coverage"].append(dict(unavailable, event_type="file-create-or-overwrite"))
        with self.assertRaises(EvidenceError):
            EvidenceManifest.from_mapping(manifest)
        start = next(row for row in manifest["coverage"] if row["event_type"] == "process-start")
        manifest["coverage"][-1] = dict(start, event_type="file-create-or-overwrite")
        with self.assertRaises(EvidenceError):
            EvidenceManifest.from_mapping(manifest)

    def test_context_identity_pins_and_version_are_required_even_without_exit(self):
        trace = sysmon_trace()
        data = sysmon_context(trace)
        self.reject(trace, pin="0" * 64)
        self.reject(trace, context_for(trace))
        for field in ("computer", "root_process_guid", "registry_views", "source_format"):
            with self.subTest(missing=field):
                self.reject(trace, {k: v for k, v in data.items() if k != field})
        for field, value in (
            ("trace_sha256", "0" * 64), ("application_sha256", "b" * 64), ("computer", "OTHER.example"),
            ("root_process_guid", GUID.replace("0123", "1234")), ("schema_version", 1), ("schema_version", 2.0),
            ("schema_version", 3), ("source_format", "xml"), ("extra", True),
        ):
            with self.subTest(field=field, value=value):
                self.reject(trace, data | {field: value})
        context = line(data)
        sealed = import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        self.assertEqual(sealed.event_count, 1)
        self.assertEqual(EvidenceBundle.open(self.root, RUN).verify()[0].event_type.value, "process-start")

    def test_malformed_xml_dtd_duplicate_fields_and_wrong_provider_are_rejected(self):
        trace = sysmon_trace()
        for invalid in (
            b"<Events/>", trace[:-5], trace + trace, b"<!DOCTYPE Events>" + trace,
            b'<!DOCTYPE Events [<!ENTITY name "LAB.example">]>' + trace.replace(b"LAB.example", b"&name;"),
            trace.replace(b"LAB.example", b"\xff"), trace.replace(b"xmlns=", b"other="),
            trace.replace(b"Microsoft-Windows-Sysmon", b"Other", 1), trace.replace(b"5770385f", b"57703850"),
            trace.replace(b"/Operational", b"/Other"), trace.replace(b"</System>", b"<EventID>1</EventID></System>"),
            trace.replace(b"</EventData>", b'<Data Name="ProcessId">42</Data></EventData>'),
        ):
            with self.subTest(case=digest(invalid)):
                self.reject(invalid)

    def test_misspelled_executable_flag_cannot_hide_deletion_evidence(self):
        for kind in (23, 26):
            with self.subTest(deletion=kind):
                self.reject(sysmon_trace(sysmon_event(1, 4), sysmon_event(kind, 5, isExecutable="true")))

    def test_one_root_process_with_increasing_record_ids_and_optional_final_exit(self):
        start = sysmon_event(1, 4)
        for records in (
            [sysmon_event(3, 1)], [sysmon_event(1, 0)], [start, sysmon_event(1, 5)],
            [start, sysmon_event(3, 4)], [start, sysmon_event(3, 3)],
            [start, sysmon_event(5, 5), sysmon_event(26, 6)],
            [start, sysmon_event(5, 5).replace(b"LAB.example", b"OTHER.example")],
        ):
            self.reject(sysmon_trace(*records))
        for fields in ({"ProcessId": "43"}, {"ProcessGuid": GUID.replace("0123", "1234")},
                       {"Image": IMAGE + ".other"}, {"UtcTime": "2026-02-30 15:00:00.125"},
                       *({name: None} for name in ("UtcTime", "ProcessGuid", "ProcessId", "Image"))):
            with self.subTest(fields=fields):
                self.reject(sysmon_trace(start, sysmon_event(3, 5, **fields)))

    def test_selected_and_excluded_records_use_the_same_process_identity_checks(self):
        other = GUID.replace("0123", "2345")
        for fields in ({"Image": "  "}, {"Image": " - "}, {"ParentProcessGuid": GUID.upper()},
                       {"ParentProcessGuid": "invalid"}, {"ParentProcessId": "42"}):
            with self.subTest(fields=fields):
                start = sysmon_event(1, 1, **fields)
                self.reject(sysmon_trace(start))
                for selected, mixed in ((GUID, sysmon_trace(start)),
                                        (other, sysmon_trace(start, sysmon_event(1, 2, ProcessGuid=other)))):
                    context = line(sysmon_context(mixed, root_process_guid=selected))
                    with self.assertRaises(EvidenceError):
                        select_windows_process(context, mixed, context_sha256=digest(context))
        for parent in (None, "-", "{00000000-0000-0000-0000-000000000000}", other.upper()):
            trace = sysmon_trace(sysmon_event(1, 1, ParentProcessGuid=parent))
            context = line(sysmon_context(trace))
            self.assertEqual(select_windows_process(context, trace, context_sha256=digest(context)).source_records, 1)

    def test_incomplete_ambiguous_and_unsupported_observations(self):
        for name in ("Initiated", "Protocol", "DestinationIp", "DestinationPort"):
            with self.subTest(missing=name):
                self.reject(sysmon_trace(sysmon_event(1, 1), sysmon_event(3, 2, **{name: None})))
        for fields in ({"ParentProcessId": None}, {"Hashes": None}, {"Hashes": "SHA256=" + "b" * 64},
                       {"Hashes": "SHA256=" + "a" * 64 + ",SHA256=" + "b" * 64}):
            with self.subTest(fields=fields):
                self.reject(sysmon_trace(sysmon_event(1, 1, **fields)))
        for kind, fields in (
            (11, {"TargetFilename": None}), (11, {"TargetFilename": ""}), (13, {"TargetObject": KEY}), (999, {}),
            (3, {"Initiated": "false"}), (3, {"Protocol": "icmp"}), (3, {"DestinationIp": "fixture.test"}),
            (3, {"DestinationPort": "65536"}), (23, {"TargetFilename": None}), (26, {"TargetFilename": ""}),
        ):
            with self.subTest(kind=kind, fields=fields):
                self.reject(sysmon_trace(sysmon_event(1, 1), sysmon_event(kind, 2, **fields)))

    def test_record_bounds_namespace_and_ambiguous_identity(self):
        trace = sysmon_trace()
        for invalid in (
            trace.replace(b"<System>", b'<System xmlns="urn:other">'),
            trace.replace(b"<EventData>", b'<EventData><Data Name="ProcessID">100</Data>'),
            trace.replace(b"<EventData>", b'<EventData><Data Name="RuleName"><x/></Data>'),
            trace.replace(b"<EventData>", b"<EventData>hidden"),
            trace.replace(b"<EventData>", b"<EventData><?test data?>"),
            trace.replace(b"<EventData>", b"<EventData><!--comment-->"),
            trace.decode().encode("utf-16"), b" " * (4 * 1024 * 1024) + trace,
            sysmon_trace(sysmon_event(1, 2**53)), sysmon_trace(sysmon_event(1, 1, ParentProcessId="42")),
            sysmon_trace(sysmon_event(1, 1, Hashes="\u017fHA256=" + "a" * 64)),
            sysmon_trace(sysmon_event(1, 1, Hashes="SHA256=" + "a" * 64 + ", SHA256=" + "b" * 64)),
            sysmon_trace(sysmon_event(1, 1, Hashes="SHA256=" + "a" * 64 + ",sha256=" + "b" * 64)),
        ):
            with self.subTest(case=digest(invalid)):
                self.reject(invalid)
        record = sysmon_event(1, 2**53 - 1, Hashes="SHA1=" + "b" * 40 + ",SHA256=" + "A" * 64)
        padding = b" " * (32768 - len(record))
        self.reject(sysmon_trace(record.replace(b"</Event>", padding + b" </Event>")))
        source = sysmon_trace(record.replace(b"</Event>", padding + b"</Event>"))
        context = line(sysmon_context(source))
        import_windows_trace(self.root, context, source, context_sha256=digest(context))
        event, = EvidenceBundle.open(self.root, RUN).verify()
        self.assertEqual((event.source_sequence, event.raw_ref.length), (2**53 - 1, 32768))

    def test_mixed_input_limits_include_every_excluded_record(self):
        start = sysmon_event(1, 1)
        other = GUID.replace("0123", "2345")
        rows = [sysmon_event(26, n, ProcessGuid=other) for n in range(2, 4097)]
        source = sysmon_trace(start, *rows)
        context = line(sysmon_context(source))
        result = select_windows_process(context, source, context_sha256=digest(context))
        self.assertEqual(result.source_records, 4096)
        self.assertEqual(result.trace, b"<Events>" + start + b"</Events>")
        for invalid in (sysmon_trace(start, *rows, sysmon_event(26, 4097, ProcessGuid=other)),
                        sysmon_trace(start, sysmon_event(3, 2, ProcessGuid=other, RuleName="x" * 32768))):
            context = line(sysmon_context(invalid))
            with self.assertRaises(EvidenceError):
                select_windows_process(context, invalid, context_sha256=digest(context))

    def test_mixed_selection_has_distinct_reproducible_source_and_output_ranges(self):
        start = sysmon_event(1, 13)
        data = sysmon_event(11, 22, TargetFilename=FILE).replace(b'"', b"'")
        other = sysmon_event(3, 14, ProcessGuid=GUID.replace("0123", "2345"))
        for input_bytes in (sysmon_trace(start, data), sysmon_trace(start, other, data)):
            context = line(sysmon_context(input_bytes))
            result = select_windows_process(context, input_bytes, context_sha256=digest(context))
            self.assertEqual(result.trace, b"<Events>" + start + data + b"</Events>")
            self.assertEqual(result.source_ranges[22], (input_bytes.index(data), len(data)))
            self.assertNotEqual(result.source_ranges[22][0], result.trace.index(data))
            self.assertEqual(result.source_trace_sha256, digest(input_bytes))

    def test_overlong_selection_refused_before_allocation(self):
        trace = sysmon_trace(sysmon_event(1, 1), *(sysmon_event(26, n) for n in range(2, 4098)))
        self.assertLess(len(trace), 4 * 1024 * 1024)
        self.reject(trace)

    def test_misspelled_optional_fields_never_look_absent(self):
        start = sysmon_event(1, 1)
        for trace in (
            sysmon_trace(sysmon_event(1, 1, ParentProcessGUID=GUID)),
            sysmon_trace(start, sysmon_event(3, 2, SourceIsIPv6="true")),
            sysmon_trace(start, sysmon_event(3, 2, destinationIsIpv6="true", Initiated="false",
                                            SourceIp="192.0.2.1", SourcePort="12")),
            sysmon_trace(start, sysmon_event(3, 2, SourceIP="192.0.2.1")),
        ):
            self.reject(trace)
            context = line(sysmon_context(trace))
            with self.assertRaises(EvidenceError):
                select_windows_process(context, trace, context_sha256=digest(context))
        trace = sysmon_trace(start, sysmon_event(3, 2, AdditionalField="unchanged"))
        context = line(sysmon_context(trace))
        selected = select_windows_process(context, trace, context_sha256=digest(context))
        self.assertIn(b"AdditionalField", selected.trace)

    def test_registry_mappings_require_exact_explicit_views(self):
        start = sysmon_event(1, 1)
        trace = sysmon_trace(start, sysmon_event(12, 3))
        for views in ({}, {"03": "64-bit"}, {"3": "other"}, {"1": "shared", "3": "64-bit"}, []):
            with self.subTest(views=views):
                self.reject(trace, sysmon_context(trace, registry_views=views))
        for fields in ({"EventType": "SetValue"}, {"TargetObject": r"HKCU\Software\Demo"},
                       {"TargetObject": "HKLM"}, {"TargetObject": r"HKU\\Demo"}):
            with self.subTest(fields=fields):
                trace = sysmon_trace(start, sysmon_event(12, 3, **fields))
                self.reject(trace, sysmon_context(trace, registry_views={"3": "64-bit"}))
