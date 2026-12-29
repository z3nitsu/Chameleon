# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline Windows observations across the CLI, research API and strict comparisons."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.comparison_verification import verify_comparison_report
from chameleon.evidence import EvidenceBundle, EvidenceError
from chameleon.evidence_allocation import EvidenceAllocationError, measure_evidence_allocation
from chameleon.evidence_manifest import canonical_json
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.windows_bundle import import_windows_trace
from test_registry_events import KEY, registry_bundle
from test_windows_bundle import context_for, digest
from test_windows_sysmon import GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import line, record


BEFORE, AFTER = "d8" * 16, "e8" * 16


def sources(run_id):
    pid = 17 if run_id == BEFORE else 19
    rows = [
        record(1, "process-start", {"pid": pid, "parent_pid": 0, "executable": r"C:\Fixture\study.exe"}),
        record(2, "registry-value-set", dict(KEY, pid=pid, value_name="Mode")),
        record(3, "connection-attempt", {"pid": pid, "protocol": "tcp", "destination_ip": "192.0.2.5",
                                         "destination_port": 443}),
    ]
    if run_id == AFTER:
        rows.append(record(4, "file-modify", {"pid": pid, "path": r"C:\Fixture\note.txt"}))
    trace = b"".join(line(dict(row, experiment_id=run_id), b"\r\n") for row in rows)
    return line(dict(context_for(trace), experiment_id=run_id)), trace


def windows_comparison(root):
    for run_id in (BEFORE, AFTER):
        context, trace = sources(run_id)
        import_windows_trace(root, context, trace, context_sha256=digest(context))
    return ResearchAPI(root).compare([BEFORE], [AFTER]).to_dict()


class WindowsComparisonTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.api = ResearchAPI(self.root)

    def test_import_command_verifies_context_before_creating_a_run(self):
        context, trace = sources(BEFORE)
        for name, raw in (("context.json", context), ("trace.jsonl", trace)):
            (self.root / name).write_bytes(raw)
        for pin, expected in (("0" * 64, 1), (digest(context), 0)):
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                result = main(["evidence", "import-windows-trace", str(self.root),
                               str(self.root / "context.json"), str(self.root / "trace.jsonl"), "--context-sha256", pin])
            self.assertEqual(result, expected, err.getvalue())
            if result:
                self.assertNotIn("study.exe", err.getvalue())
                self.assertFalse(out.getvalue())
                self.assertFalse((self.root / BEFORE).exists())
        receipt = json.loads(out.getvalue())
        self.assertEqual((receipt["outcome"], receipt["cleanup"]), ("unverified", "unverified"))
        self.assertEqual(receipt["evidence_status"], "partial")
        args = {"manifest_sha256": receipt["manifest_sha256"]}
        page = self.api.events(BEFORE, **args)
        self.assertEqual(len(page.events), 3)
        self.assertFalse(page.observed_absence)
        item = self.api.inspect(BEFORE, "windows-2", **args)
        self.assertEqual(b64decode(item.data), trace.splitlines(keepends=True)[1])
        with self.assertRaises(ResearchAPIError) as refused:
            self.api.prepare_replay(BEFORE, **args)
        self.assertEqual(refused.exception.problem, ResearchProblem.INCOMPATIBLE)

    def test_only_positive_observations_can_match_and_reports_reopen(self):
        report = windows_comparison(self.root)
        findings = {f["event_type"]: f for f in report["findings"]}
        self.assertEqual(findings["registry-value-set"]["classification"], "observed-in-both")
        self.assertEqual(findings["connection-attempt"]["classification"], "observed-in-both")
        changed = findings["file-modify"]
        self.assertEqual(changed["classification"], "indeterminate")
        self.assertEqual(changed["baseline"]["indeterminate_runs"], 1)
        self.assertIsNone(changed["baseline"]["runs"][0]["observed_count"])
        self.assertEqual(changed["candidate"]["complete_count_runs"], 0)
        self.assertEqual(changed["candidate"]["runs"][0]["references"][0]["event_id"], "windows-4")
        raw = canonical_json(report)
        self.assertEqual(self.api.verify_saved_report(raw)["report"], report)
        path = self.root / "report.json"
        path.write_bytes(raw)
        self.assertEqual(verify_comparison_report(path, self.root).report_sha256, digest(raw))
        changed["classification"] = "candidate-only"
        with self.assertRaises(ResearchAPIError):
            self.api.verify_saved_report(canonical_json(report))

    def test_selected_sysmon_process_matches_across_filtered_records_and_different_pids(self):
        for run_id, pid, guid in ((BEFORE, "45", GUID), (AFTER, "77", GUID.replace("0123", "abcd"))):
            identity = {"ProcessId": pid, "ProcessGuid": guid}
            rows = [sysmon_event(1, 244, **identity), sysmon_event(3, 257, **identity)]
            if run_id == AFTER:
                rows.append(sysmon_event(26, 266, **identity))
            trace = sysmon_trace(*rows, sysmon_event(5, 271, **identity))
            context = line(sysmon_context(trace, experiment_id=run_id, root_process_guid=guid))
            (self.root / "context.json").write_bytes(context)
            (self.root / "selection.xml").write_bytes(trace)
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                result = main(["evidence", "import-windows-trace", str(self.root), str(self.root / "context.json"),
                               str(self.root / "selection.xml"), "--context-sha256", digest(context)])
            self.assertEqual(result, 0, err.getvalue())
            receipt = json.loads(out.getvalue())
            self.assertEqual((receipt["outcome"], receipt["cleanup"]), ("unverified", "unverified"))
            pin = {"manifest_sha256": receipt["manifest_sha256"]}
            tree = self.api.process_tree(run_id, **pin)
            self.assertEqual(tree["matching_count"], 1)
            self.assertEqual(tree["nodes"][0]["parent_status"], "unresolved")
            self.assertEqual(tree["nodes"][0]["exit"]["event_id"], "windows-271")
            self.assertEqual(b64decode(self.api.inspect(run_id, "windows-257", **pin).data), rows[1])

        deletion = self.api.file_activity(AFTER, **pin)["records"][0]
        self.assertEqual(deletion["process_start"]["event_id"], "windows-244")
        report = self.api.compare([BEFORE], [AFTER]).to_dict()
        findings = {f["event_type"]: f for f in report["findings"]}
        self.assertEqual(findings["connection-attempt"]["classification"], "observed-in-both")
        self.assertEqual(findings["process-start"]["normalized"]["process"]["anchor"], "selected-sysmon-process")
        self.assertEqual(findings["file-delete"]["classification"], "indeterminate")
        self.assertEqual(self.api.verify_saved_report(canonical_json(report))["report"], report)
        context, trace = sources("d7" * 16)
        imported = import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        with self.assertRaises(ResearchAPIError) as mixed:
            self.api.compare([AFTER], [imported.run.experiment_id])
        self.assertEqual(mixed.exception.problem, ResearchProblem.INCOMPATIBLE)

    def test_sysmon_11_retains_ambiguous_file_operation_and_source_link_across_gaps(self):
        path = r"C:\Fixture\Résumé & notes.txt"
        candidate_guid = GUID.replace("0123", "abcd")
        observation = sysmon_event(11, 266, TargetFilename=path, ProcessGuid=candidate_guid)
        for run_id, guid in ((BEFORE, GUID), (AFTER, candidate_guid)):
            rows = [sysmon_event(1, 244, ProcessGuid=guid)]
            if run_id == AFTER:
                rows.append(observation)
            trace = sysmon_trace(*rows, sysmon_event(5, 271, ProcessGuid=guid))
            context = line(sysmon_context(trace, experiment_id=run_id, root_process_guid=guid))
            manifest = import_windows_trace(self.root, context, trace, context_sha256=digest(context))

        report = self.api.compare([BEFORE], [AFTER]).to_dict()
        finding, = [f for f in report["findings"] if f["event_type"].startswith("file-")]
        self.assertEqual(finding["event_type"], "file-create-or-overwrite")
        self.assertEqual(finding["classification"], "indeterminate")
        self.assertIsNone(finding["baseline"]["runs"][0]["observed_count"])
        self.assertEqual(finding["normalized"]["path"], path)
        reference, = finding["candidate"]["runs"][0]["references"]
        self.assertEqual(reference["event_id"], "windows-266")
        pin = {"manifest_sha256": manifest.sha256}
        activity, = self.api.file_activity(AFTER, **pin)["records"]
        self.assertEqual(activity["attribution"], "linked")
        self.assertEqual(activity["process_start"]["event_id"], "windows-244")
        event = activity["event"]
        self.assertEqual(event["event_type"], finding["event_type"])
        self.assertEqual(event["payload"]["path"], path)
        self.assertEqual(event["event_id"], reference["event_id"])
        self.assertEqual(event["raw_ref"], reference["raw_ref"])
        self.assertEqual(b64decode(self.api.inspect(AFTER, reference["event_id"], **pin).data), observation)
        self.assertEqual(self.api.verify_saved_report(canonical_json(report))["report"], report)

    def test_rehashed_xml_and_context_cannot_change_the_sealed_observations(self):
        trace = sysmon_trace(sysmon_event(1, 20), sysmon_event(3, 21))
        context = line(sysmon_context(trace, experiment_id=BEFORE))
        manifest = import_windows_trace(self.root, context, trace, context_sha256=digest(context)).to_dict()
        changed = trace.replace(b"192.0.2.10", b"192.0.2.11")
        updated = context.replace(digest(trace).encode(), digest(changed).encode())
        for entry in manifest["artifacts"]:
            name = entry["artifact_id"]
            raw = {"windows-trace": changed, "windows-context": updated}[name]
            (self.root / BEFORE / f"artifact-{name}.raw").write_bytes(raw)
            entry["sha256"] = digest(raw)
        (self.root / BEFORE / "manifest.json").write_bytes(canonical_json(manifest) + b"\n")
        with self.assertRaisesRegex(EvidenceError, "disagrees"):
            EvidenceBundle.open(self.root, BEFORE).verify()
        with self.assertRaises(ResearchAPIError):
            self.api.inspect(BEFORE, "windows-20")

    def test_incompatible_sources_cannot_be_pooled(self):
        windows_comparison(self.root)
        other = registry_bundle(self.root)
        with self.assertRaises(ResearchAPIError) as mixed:
            self.api.compare([BEFORE], [other.manifest.run.experiment_id])
        self.assertEqual(mixed.exception.problem, ResearchProblem.INCOMPATIBLE)
        context, trace = sources("d7" * 16)
        changed = line(dict(json.loads(context), application_sha256="4" * 64))
        imported = import_windows_trace(self.root, changed, trace, context_sha256=digest(changed))
        with self.assertRaises(ResearchAPIError) as incompatible:
            self.api.compare([AFTER], [imported.run.experiment_id])
        self.assertEqual(incompatible.exception.problem, ResearchProblem.INCOMPATIBLE)

    def test_rehashed_unrelated_event_blocks_inspection_and_comparison(self):
        windows_comparison(self.root)
        directory = self.root / BEFORE
        original = EvidenceBundle.open(self.root, BEFORE).manifest
        if sys.platform == "linux":
            measure_evidence_allocation(self.root, BEFORE, manifest_sha256=original.sha256)
        log = directory / "events.jsonl"
        altered = log.read_bytes().replace(b"192.0.2.5", b"192.0.2.6")
        self.assertNotEqual(digest(altered), original.events.sha256)
        log.write_bytes(altered)
        data = original.to_dict()
        data["events"]["sha256"] = digest(altered)
        (directory / "manifest.json").write_bytes(canonical_json(data) + b"\n")
        bundle = EvidenceBundle.open(self.root, BEFORE)
        with self.assertRaises(EvidenceError):
            bundle.events()
        with self.assertRaises(ResearchAPIError):
            self.api.inspect(BEFORE, "windows-1")
        with self.assertRaises(ResearchAPIError):
            self.api.compare([BEFORE], [AFTER])
        if sys.platform == "linux":
            with self.assertRaises(EvidenceAllocationError):
                measure_evidence_allocation(self.root, BEFORE, manifest_sha256=bundle.manifest.sha256)
