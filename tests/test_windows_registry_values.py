# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic Sysmon registry value observations with independently supplied names."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.evidence import EvidenceBundle, EvidenceError
from chameleon.evidence_manifest import canonical_json
from chameleon.research_api import ResearchAPI
from chameleon.windows_bundle import import_windows_trace, select_windows_process
from chameleon.windows_sysmon import find_processes
from test_windows_bundle import digest
from test_windows_comparison import BEFORE, AFTER
from test_windows_sysmon import GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line


NAME = r"Suite\Item"
TARGET = r"HKLM\Software\Demo\Suite\Item"
START = sysmon_event(1, 1)
SET = sysmon_event(13, 3, EventType="SetValue", TargetObject=TARGET, Details="private-秘密")
DELETE = sysmon_event(12, 7, EventType="DeleteValue", TargetObject=r"HKU\Fixture\Demo\(Default)")
VIEWS = {"3": "64-bit", "7": "32-bit"}
NAMES = {"3": NAME, "7": ""}


class WindowsRegistryValueTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def reject(self, trace, **metadata):
        context = line(sysmon_context(trace, **metadata))
        with self.assertRaises(EvidenceError) as caught:
            import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        self.assertNotIn("private-", str(caught.exception))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_literal_backslash_and_default_name_keep_exact_ranges_without_projecting_details(self):
        trace = sysmon_trace(START, SET, DELETE)
        context = line(sysmon_context(trace, registry_views=VIEWS, registry_value_names=NAMES))
        sealed = import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        bundle = EvidenceBundle.open(self.root, RUN)
        _, written, removed = bundle.verify()
        for event, row, sequence, kind, key in (
            (written, SET, 3, "registry-value-set", r"HKEY_LOCAL_MACHINE\Software\Demo"),
            (removed, DELETE, 7, "registry-value-delete", r"HKEY_USERS\Fixture\Demo"),
        ):
            self.assertEqual((event.source_sequence, event.event_type.value), (sequence, kind))
            self.assertEqual(event.to_dict()["payload"], {
                "pid": 42, "key_path": key, "value_name": NAMES[str(sequence)], "view": VIEWS[str(sequence)],
            })
            self.assertEqual((event.raw_ref.offset, event.raw_ref.length), (trace.index(row), len(row)))
            self.assertEqual(bundle.inspect(event.raw_ref), row)
            self.assertNotIn("private-", str(event.to_dict()))
        self.assertNotIn("private-", str(sealed.to_dict()))
        self.assertEqual(sealed.evidence_status.value, "partial")
        self.assertEqual({c.event_type.value for c in sealed.coverage if c.status.value == "partial"},
                         {"process-start", "registry-value-set", "registry-value-delete"})

    def test_lookup_and_selection_use_only_the_selected_process_registry_ids(self):
        other = sysmon_event(13, 2, EventType="SetValue", TargetObject=TARGET, Details="excluded",
                             ProcessGuid=GUID.replace("0123", "3456"))
        trace = sysmon_trace(START, other, SET, DELETE)
        lookup = find_processes(trace, computer="LAB.example", trace_sha256=digest(trace), application_sha256="a" * 64)
        candidate, = lookup["candidates"]
        self.assertEqual(candidate["registry_sequences"], [3, 7])
        self.assertNotIn("private-", str(lookup))
        data = sysmon_context(trace, registry_views=VIEWS, registry_value_names=NAMES)
        context = line(data)
        selected = select_windows_process(context, trace, context_sha256=digest(context))
        self.assertNotIn(other, selected.trace)
        import_windows_trace(self.root, selected.context, selected.trace, context_sha256=digest(selected.context))
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual([bundle.inspect(e.raw_ref) for e in bundle.verify()], [START, SET, DELETE])
        for field, value in (("registry_views", "64-bit"), ("registry_value_names", NAME)):
            bad = line(data | {field: data[field] | {"2": value}})
            with self.subTest(field=field), self.assertRaises(EvidenceError):
                select_windows_process(bad, trace, context_sha256=digest(bad))

    def test_comparison_tracks_value_identity_not_data_and_keeps_uncertainty(self):
        for run, guid in ((BEFORE, GUID), (AFTER, GUID.replace("0123", "3456"))):
            rows = [START, SET]
            views, names = {"3": "64-bit"}, {"3": NAME}
            if run == AFTER:
                rows[1] = sysmon_event(13, 3, EventType="SetValue", TargetObject=TARGET, Details="private-other")
                rows.append(DELETE)
                views, names = VIEWS, NAMES
            trace = sysmon_trace(*rows).replace(GUID.encode(), guid.encode())
            context = line(sysmon_context(trace, experiment_id=run, root_process_guid=guid,
                                          registry_views=views, registry_value_names=names))
            import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        api = ResearchAPI(self.root)
        report = api.compare([BEFORE], [AFTER]).to_dict()
        findings = {item["event_type"]: item for item in report["findings"]}
        written = findings["registry-value-set"]
        self.assertEqual(written["classification"], "observed-in-both")
        self.assertEqual(written["normalized"]["value_name"], NAME)
        self.assertEqual(written["normalized"]["process"]["anchor"], "selected-sysmon-process")
        deletion = findings["registry-value-delete"]
        self.assertEqual(deletion["classification"], "indeterminate")
        self.assertEqual(deletion["candidate"]["runs"][0]["references"][0]["event_id"], "windows-7")
        self.assertNotIn(b"private-", canonical_json(report))
        self.assertEqual(api.verify_saved_report(canonical_json(report))["report"], report)

    def test_literal_default_and_unnamed_value_with_same_suffix_stay_distinct(self):
        for run, guid, name in ((BEFORE, GUID, ""), (AFTER, GUID.replace("0123", "3456"), "(Default)")):
            trace = sysmon_trace(START, DELETE).replace(GUID.encode(), guid.encode())
            context = line(sysmon_context(trace, experiment_id=run, root_process_guid=guid,
                                          registry_views={"7": "32-bit"}, registry_value_names={"7": name}))
            import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        report = ResearchAPI(self.root).compare([BEFORE], [AFTER]).to_dict()
        rows = [f for f in report["findings"] if f["event_type"] == "registry-value-delete"]
        self.assertCountEqual([f["normalized"]["value_name"] for f in rows], ["", "(Default)"])
        self.assertTrue(all(f["classification"] == "indeterminate" for f in rows))

    def test_names_and_views_must_be_exact_and_consumed(self):
        trace = sysmon_trace(START, SET, DELETE)
        self.reject(trace, registry_views=VIEWS)
        for names in (
            None, [], {}, {"3": NAME}, {"7": ""}, {"03": NAME, "7": ""}, {"4": NAME, "7": ""},
            NAMES | {"1": NAME}, NAMES | {"3": False}, NAMES | {"7": None},
            NAMES | {"3": ""}, NAMES | {"3": "tem"}, NAMES | {"3": r"Suite\item"}, NAMES | {"7": "Default"},
        ):
            with self.subTest(names=names):
                self.reject(trace, registry_views=VIEWS, registry_value_names=names)
        for views in ({}, {"3": "64-bit"}, {"7": "32-bit"}, VIEWS | {"1": "shared"}, VIEWS | {"7": "unknown"}):
            with self.subTest(views=views):
                self.reject(trace, registry_views=views, registry_value_names=NAMES)

    def test_wrong_operation_or_default_marker_is_rejected(self):
        for kind, operation, target, name in (
            (13, "DeleteValue", TARGET, NAME), (12, "SetValue", TARGET, NAME),
            (13, None, TARGET, NAME), (12, "CreateKey", TARGET, NAME),
            (12, "DeleteValue", r"HKLM\Software\Demo\Default", ""),
            (13, "SetValue", r"HKLM\Software\Demo\(default)", ""),
        ):
            with self.subTest(kind=kind, operation=operation, target=target):
                row = sysmon_event(kind, 3, EventType=operation, TargetObject=target, Details="private-value")
                self.reject(sysmon_trace(START, row), registry_views={"3": "64-bit"}, registry_value_names={"3": name})
