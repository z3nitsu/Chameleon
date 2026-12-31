# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce every planned trial from its own pinned, synthetic saved archive."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence import EvidenceError
from chameleon.evidence_manifest import canonical_json
from chameleon.research_api import ResearchAPI
from chameleon.windows_bundle import import_windows_trace, select_saved_archive
from test_windows_bundle import digest
from test_windows_collector_profile import configuration
from test_windows_observation import SID
from test_windows_observation_study import CHANGE, FIRST, SECOND, SID_PIN, study_inputs, study_receipt
from test_windows_source_link import collector_event
from test_windows_trace import line


class WindowsStudyArchiveTests(unittest.TestCase):
    def prepare(self, *, missing_exit=False, profile=False, require_profile=False, initial=False, extended=(),
                prelaunch=False, require_prelaunch=False):
        root = self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-study-"))).resolve()
        receipt = study_receipt(require_collector_profile=require_profile, accept_initial_pair=initial,
                                require_prelaunch=require_prelaunch)
        plan = root / "private-plan.json"
        plan.write_bytes(canonical_json(receipt))
        self.plan = ["--study-plan", str(plan), receipt["plan_sha256"]]
        app, launches, records = study_inputs(
            root, controls=(FIRST, SECOND), candidates=(CHANGE,), lab=receipt["plan"]["lab"],
            world=receipt["plan"]["world"], edits={CHANGE: {9: None}} if missing_exit else None,
        )
        self.args = ["evidence", "review-windows-study", str(root), "--windows-application", str(app[0]), app[1],
                     "--user-sid-sha256", SID_PIN]
        for condition, (path, pin) in launches.items():
            self.args.extend([f"--{condition}-invocation", str(path), pin])

        # Both controls occur in the mixed export, so reusing one rendering could reproduce both selections.
        later = records[SECOND][2].replace(b"<EventRecordID>", b"<EventRecordID>1")
        controls = records[FIRST][2].split(b"</Events>")[0] + later.split(b"<Events>")[1]
        self.xml, self.rows, self.selections = {}, {}, {}
        self.render = self.enterContext(patch("chameleon.windows_evtx.render_archive", side_effect=self.render_xml))
        for run, (_, raw, trace) in records.items():
            context, archive = root / f"private-{run}.json", root / f"private-{run}.evtx"
            archive.write_bytes(b"private-archive-" + run.encode())
            data = json.loads(raw) | dict(source_format="sysmon-evtx", trace_sha256=digest(archive.read_bytes()),
                                          collector_window="sysmon-v1")
            if run == FIRST and not prelaunch:
                trace = controls
            if run == SECOND and not prelaunch:
                data["registry_views"] = {"14": "64-bit"}
                trace = controls.replace(b"</Events>", collector_event(4, 20) + b"</Events>")
            if run in extended:
                data["registry_value_names"] = {}
            if run == CHANGE:
                self.signal = collector_event(255, 10).replace(b"LAB.example", data["computer"].encode())
                if not missing_exit and not prelaunch:
                    trace = trace.replace(b"</Events>", self.signal + b"</Events>")
            if profile or require_profile:
                pin = receipt["plan"]["inputs"]["collector_config_sha256"]
                data.update(collector_window=receipt["plan"].get("collector_window", "sysmon-v2"),
                            collector_config_sha256=pin)
                # Leave space for the two collector records in the same channel.
                trace = trace.replace(b"<EventRecordID>", b"<EventRecordID>2")
                data["registry_views"] = {"2" + key: view for key, view in data["registry_views"].items()}
                prefix = collector_event(4, 1) + configuration(2, "SHA256=" + pin)
                prefix = prefix.replace(b"LAB.example", data["computer"].encode())
                trace = trace.replace(b"<Events>", b"<Events>" + prefix)
                if prelaunch:
                    trace = trace.replace(b"\r\n", b"")
                    data["prelaunch"] = {"source_records": 2,
                                         "rendered_xml_sha256": digest(b"<Events>" + prefix + b"</Events>")}
            self.xml[archive] = trace
            context.write_bytes(line(data))
            pin = digest(context.read_bytes())
            selected = select_saved_archive(context.read_bytes(), archive, context_sha256=pin)
            import_windows_trace(root, selected.context, selected.trace, context_sha256=digest(selected.context))
            self.selections[run] = selected.receipt(None)["selection"]
            self.rows[run] = ["--trial-evtx", run, str(context), pin, str(archive), digest(self.xml[archive])]

        report = root / "private-comparison.json"
        comparison = ResearchAPI(root).compare([FIRST, SECOND], [CHANGE]).to_dict()
        report.write_bytes(canonical_json({"ok": True, **comparison}) + b"\n")
        self.args.extend(["--comparison", str(report), digest(report.read_bytes())])
        self.render.reset_mock()

    def render_xml(self, path, *, sha256_pin, include_registry_values, include_collector_events):
        if sha256_pin != digest(path.read_bytes()):
            raise EvidenceError("Archive digest mismatch")
        return self.xml[path]

    def review(self, *rows, planned=True, success=False):
        args = self.args + (self.plan if planned else []) + sum(rows, [])
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(args)
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})
        self.assertEqual(code, 0 if success else 1, err.getvalue())
        self.assertFalse((err if success else out).getvalue())
        raw = (out if success else err).getvalue()
        for secret in ("private-", "lab.example", "chameleonfixture", SID.lower(), "11114567-89ab"):
            self.assertNotIn(secret, raw.lower())
        result = json.loads(raw)
        self.assertIs(result["ok"], success)
        if success:
            self.assertEqual(raw.encode(), canonical_json(result) + b"\n")
        else:
            self.assertNotIn("archive_selections", result)
        return result

    def test_reverse_order_reproduces_exact_selections_without_upgrading_coverage(self):
        self.prepare()
        previous = self.review(success=True)
        self.assertEqual(previous["schema_version"], 2)
        self.assertNotIn("archive_selections", previous)
        self.render.assert_not_called()
        result = self.review(*reversed(self.rows.values()), success=True)
        self.assertEqual(result["schema_version"], 3)
        self.assertEqual(result["archive_selections"], self.selections)
        self.assertEqual(result["plan_sha256"], self.plan[-1])
        self.assertEqual(result["cohorts"], previous["cohorts"])
        self.assertEqual(result["profile_status"], "matching")
        self.assertEqual(result["evidence_status"], "partial")
        self.assertIs(result["execution_allowed"], False)
        for field in ("containment", "outcome", "cleanup"):
            self.assertEqual(result[field], "unverified")
        self.assertEqual({call.args[0] for call in self.render.call_args_list}, self.xml.keys())
        for call in self.render.call_args_list:
            self.assertIs(call.kwargs["include_collector_events"], True)
            self.assertIs(call.kwargs["include_registry_values"], False)
        self.assertEqual(self.review(*self.rows.values(), success=True), result)

    def test_empty_value_maps_request_the_extended_query_for_every_trial(self):
        self.prepare(require_profile=True, initial=True, extended=(FIRST, SECOND, CHANGE))
        result = self.review(*self.rows.values(), success=True)
        self.assertEqual(result["archive_selections"], self.selections)
        self.assertEqual({row["policy"] for row in self.selections.values()}, {"sysmon-saved-evtx-values"})
        self.assertTrue(all(call.kwargs["include_registry_values"] for call in self.render.call_args_list))

    def test_review_rechecks_each_prelaunch_prefix_and_refuses_mixed_checks(self):
        self.prepare(require_profile=True, prelaunch=True)
        result = self.review(*self.rows.values(), success=True)
        self.assertEqual(result["archive_selections"], self.selections)
        self.assertEqual(result["evidence_status"], "partial")
        self.assertFalse(result["execution_allowed"])
        row = self.rows[SECOND]
        context = Path(row[2])
        data = json.loads(context.read_bytes())
        self.assertEqual(self.selections[SECOND]["collector_window"]["prelaunch"], data["prelaunch"])
        data["prelaunch"]["rendered_xml_sha256"] = "ab" * 32
        context.write_bytes(line(data))
        row[3] = digest(context.read_bytes())
        self.assertIn("prelaunch", self.review(*self.rows.values())["error"])
        del data["prelaunch"]
        context.write_bytes(line(data))
        row[3] = digest(context.read_bytes())
        self.assertIn("same Sysmon", self.review(*self.rows.values())["error"])

    def test_mixed_archive_queries_fail_across_cohorts_and_between_controls(self):
        for version, extended in ((1, (CHANGE,)), (2, (FIRST, SECOND)), (3, (SECOND,))):
            with self.subTest(version=version):
                self.prepare(require_profile=version >= 2, initial=version == 3, extended=extended)
                rows = list(self.rows.values())
                for order in (rows, rows[::-1]):
                    with self.subTest(first=order[0][1]):
                        self.assertIn("same Sysmon archive query", self.review(*order)["error"])

    def test_pinned_prelaunch_plan_refuses_uniformly_stripped_archive_checks(self):
        for initial in (False, True):
            with self.subTest(initial=initial):
                self.prepare(require_profile=True, initial=initial, prelaunch=True, require_prelaunch=True)
                self.assertIn("every planned", self.review()["error"])
                result = self.review(*self.rows.values(), success=True)
                self.assertEqual(result["archive_selections"], self.selections)
                for row in self.rows.values():
                    path = Path(row[2])
                    data = json.loads(path.read_bytes())
                    del data["prelaunch"]
                    path.write_bytes(line(data))
                    row[3] = digest(path.read_bytes())
                self.assertIn("prelaunch", self.review(*self.rows.values())["error"])

    def test_profile_plan_requires_matching_archives_even_when_all_trials_agree(self):
        self.prepare(require_profile=True)
        self.assertIn("every planned", self.review()["error"])
        self.render.assert_not_called()
        result = self.review(*self.rows.values(), success=True)
        self.assertEqual(result["archive_selections"], self.selections)
        self.assertEqual(result["plan_sha256"], self.plan[-1])
        self.assertIs(result["execution_allowed"], False)
        for row in self.rows.values():
            context = Path(row[2])
            data = json.loads(context.read_bytes())
            data["collector_window"] = "sysmon-v1"
            del data["collector_config_sha256"]
            context.write_bytes(line(data))
            row[3] = digest(context.read_bytes())
        self.assertIn("recorded Sysmon profile", self.review(*self.rows.values())["error"])

    def test_archives_must_use_one_policy_and_the_planned_profile(self):
        self.prepare(profile=True)
        result = self.review(*self.rows.values(), success=True)
        self.assertEqual(result["archive_selections"], self.selections)
        self.assertEqual(result["evidence_status"], "partial")
        row = self.rows[CHANGE]
        context, archive = Path(row[2]), Path(row[4])
        data = json.loads(context.read_bytes())
        legacy = data | {"collector_window": "sysmon-v1"}
        del legacy["collector_config_sha256"]
        context.write_bytes(line(legacy))
        row[3] = digest(context.read_bytes())
        self.assertIn("same Sysmon", self.review(*self.rows.values())["error"])
        # A matching context and rendering still cannot replace the independent plan.
        old = data["collector_config_sha256"]
        new = "cd" * 32
        context.write_bytes(line(data | {"collector_config_sha256": new}))
        row[3] = digest(context.read_bytes())
        self.xml[archive] = self.xml[archive].replace(old.encode(), new.encode())
        row[5] = digest(self.xml[archive])
        self.assertIn("configuration differs", self.review(*self.rows.values())["error"])

    def test_missing_exit_keeps_the_window_open_through_the_last_queried_record(self):
        self.prepare(missing_exit=True)
        result = self.review(*self.rows.values(), success=True)
        self.assertEqual(result["profile_status"], "incomplete")
        self.assertIsNone(result["archive_selections"][CHANGE]["collector_window"]["exit_sequence"])
        self.assertEqual(result["cohorts"]["changed"]["trials"][0]["missing"], ["process-exit"])
        row = self.rows[CHANGE]
        archive = Path(row[4])
        self.xml[archive] = self.xml[archive].replace(b"</Events>", self.signal + b"</Events>")
        row[5] = digest(self.xml[archive])
        error = self.review(*self.rows.values())
        self.assertIn("record 10", error["error"])

    def test_all_assignments_and_pin_syntax_checked_before_render(self):
        self.prepare()
        first, second, changed = self.rows.values()
        self.review(first, second, changed, planned=False)
        self.review(first, second)
        self.review(first, second, changed, first)
        self.review(first, second[:-1] + [first[-1]], changed)
        for index, replacement in ((1, FIRST), (1, "44" * 16), (3, "private-pin"), (5, "private-pin")):
            with self.subTest(index=index, replacement=replacement):
                row = changed.copy()
                row[index] = replacement
                self.review(first, second, row)
        self.render.assert_not_called()

    def test_wrong_pins_and_changed_archive_refused(self):
        self.prepare()
        first, second, changed = self.rows.values()
        self.review(first[:2] + second[2:], second[:2] + first[2:], changed)
        self.render.assert_not_called()
        for index in (3, 5):
            row = changed.copy()
            row[index] = "0" * 64
            self.review(first, second, row)
        archive = Path(changed[4])
        original = self.xml[archive]
        self.xml[archive] = original.replace(b"private-error", b"private-changed")
        self.review(first, second, changed)
        self.xml[archive] = original
        archive.write_bytes(b"private-replacement")
        self.review(first, second, changed)

    def test_reused_archive_with_distinct_processes_and_missing_policy_refused(self):
        self.prepare()
        first, second, changed = self.rows.values()
        context = Path(second[2])
        data = json.loads(context.read_bytes())
        context.write_bytes(line({k: v for k, v in data.items() if k != "collector_window"}))
        second[3] = digest(context.read_bytes())
        self.review(first, second, changed)
        self.assertEqual([call.args[0] for call in self.render.call_args_list], [Path(first[4])])
        duplicate = Path(first[4]).read_bytes()
        Path(second[4]).write_bytes(duplicate)
        context.write_bytes(line(data | {"trace_sha256": digest(duplicate)}))
        second[3] = digest(context.read_bytes())
        self.review(first, second, changed)

    def test_repinned_render_cannot_hide_interruption_or_change_selected_bytes(self):
        self.prepare()
        first, second, changed = self.rows.values()
        archive = Path(first[4])
        original = self.xml[archive]
        before_exit = original.index(b"<Event xmlns", original.index(b"<EventRecordID>5<"))
        for altered in (original[:before_exit] + collector_event(16, 6) + original[before_exit:],
                        original.replace(b'<Data Name="Image">', b'<Data  Name="Image">', 1)):
            self.xml[archive] = altered
            first[5] = digest(altered)
            self.review(first, second, changed)
