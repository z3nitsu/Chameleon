# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import canonical_json
from chameleon.events import RawReference
from chameleon.worlds import load_world, validate_world


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
COLLECTOR = "test-source"
FIXTURE = "test-fixture"


class ComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.next_id = 1

    def bundle(
        self,
        world: str,
        observations: tuple[tuple[str, dict], ...] = (),
        *,
        file_coverage: str | None = "complete",
        clock_domain: str = "controller",
        window_duration_ms: int = 1000,
        window_offset_ms: int = 0,
        changes: dict | None = None,
        timeout: int = 60,
        outcome: str = "completed",
        exit_code: int | None = 0,
    ) -> EvidenceBundle:
        index = self.next_id
        self.next_id += 1
        run_id = f"{index:032x}"
        start = datetime(2026, 12, 8, 0, 0, tzinfo=UTC) + timedelta(seconds=index * 10)
        plan = load_world(EXAMPLES / f"{world}.v1.json")
        configuration = plan.settings()
        configuration["experiment"]["timeout_seconds"] = timeout
        plan = validate_world(configuration)
        metadata = {
            "experiment_id": run_id,
            "fixture": {"id": FIXTURE, "sha256": "1" * 64},
            "lab": {
                "binding_sha256": "2" * 64,
                "baseline_sha256": "3" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                "snapshot_name": "approved-snapshot",
            },
            "world": plan.settings(),
            "world_sha256": plan.sha256,
            "started_at": start.isoformat(),
            "collectors": [{"id": COLLECTOR, "version": "0.1"}],
            "required_coverage": [{"collector_id": COLLECTOR, "event_type": "lifecycle"}],
            "replay_of": None,
        } | (changes or {})

        def clock(delta_ms: int) -> dict:
            return {
                "basis": "utc",
                "clock_domain": clock_domain,
                "timestamp": (start + timedelta(milliseconds=delta_ms)).isoformat(),
            }

        writer = EvidenceWriter(self.root, metadata)
        lines = [json.dumps(payload, sort_keys=True).encode("utf-8") + b"\n" for _, payload in observations]
        writer.add_artifact("source-log", COLLECTOR, io.BytesIO(b"".join(lines)))
        offset = 0
        for sequence, ((event_type, payload), line) in enumerate(zip(observations, lines, strict=True), 1):
            writer.add_event({
                "schema_version": 1,
                "experiment_id": run_id,
                "event_id": f"event-{sequence}",
                "event_type": event_type,
                "collector": metadata["collectors"][0],
                "source_sequence": sequence,
                "observed_at": clock(window_offset_ms + 10),
                "raw_ref": {"artifact_id": "source-log", "offset": offset, "length": len(line)},
                "payload": payload,
            })
            offset += len(line)

        def coverage(kind: str, status: str) -> dict:
            has_window = status in ("complete", "partial")
            return {
                "collector_id": COLLECTOR,
                "event_type": kind,
                "status": status,
                "window_start": clock(window_offset_ms) if has_window else None,
                "window_end": clock(window_offset_ms + window_duration_ms) if has_window else None,
                "artifact_id": "source-log" if has_window else None,
            }

        entries = {"lifecycle": "complete"}
        if file_coverage is not None:
            entries["file-create"] = file_coverage
        for kind, _ in observations:
            if kind != "file-create":
                entries.setdefault(kind, "complete")
        writer.seal(
            ended_at=(start + timedelta(seconds=4)).isoformat(),
            outcome=outcome,
            exit_code=exit_code,
            cleanup="verified",
            coverage=[coverage(kind, status) for kind, status in entries.items()],
            limitations=["Synthetic experiment observations from the comparison tests."],
        )
        return EvidenceBundle.open(self.root, run_id)

    @staticmethod
    def file(path: str, **details) -> tuple[str, dict]:
        return "file-create", {"path": path, **details}

    def test_registry_actor_gaps_limit_only_compatible_value_observations(self) -> None:
        key = {"key_path": r"HKEY_USERS\S-1-5-18\Software\Example", "view": "shared", "value_name": "Flag"}
        baseline = self.bundle("ghost-internet", (("registry-value-set", key),))
        candidate = self.bundle("broken-internet", (
            ("process-start", {"pid": 5, "parent_pid": 0, "executable": r"C:\Fixture\Example.exe"}),
            ("registry-value-set", dict(key, pid=5)),
            ("registry-value-set", dict(key, pid=5, value_name="Other")),
        ))
        report = compare_bundles([baseline], [candidate]).to_dict()
        rows = [f for f in report["findings"] if f["event_type"] == "registry-value-set"]
        same = [f for f in rows if f["normalized"]["value_name"] == "Flag"]
        self.assertEqual([f["classification"] for f in same], ["indeterminate", "indeterminate"])
        other, = [f for f in rows if f["normalized"]["value_name"] == "Other"]
        self.assertEqual(other["classification"], "candidate-only")

    def test_registry_views_are_distinct_from_each_other_and_file_activity(self) -> None:
        key = {"key_path": r"HKEY_LOCAL_MACHINE\Software\Example", "view": "32-bit", "value_name": "Flag"}
        change = ("registry-value-set", key)
        other = ("registry-value-set", dict(key, view="64-bit"))
        baseline = self.bundle("ghost-internet", (change, self.file(key["key_path"])))
        candidate = self.bundle("broken-internet", (other,))
        report = compare_bundles([baseline], [candidate]).to_dict()
        rows = [f for f in report["findings"] if f["event_type"] == "registry-value-set"]
        self.assertEqual(len(rows), 2)
        self.assertEqual({f["normalized"]["view"] for f in rows}, {"32-bit", "64-bit"})
        for row in rows:
            side = "baseline" if row["normalized"]["view"] == "32-bit" else "candidate"
            self.assertEqual(row[side]["observed_runs"], 1)
            self.assertEqual(row[side]["runs"][0]["references"][0]["event_id"], "event-1")
        self.assertEqual(sum(f["event_type"] == "file-create" for f in report["findings"]), 1)

    def test_repeated_baseline_counts_presence_absence_and_raw_provenance(self) -> None:
        b1 = self.bundle("ghost-internet", (
            self.file("/shared"), self.file("/ordinary-variation"), self.file("/ordinary-variation"),
        ))
        b2 = self.bundle("ghost-internet", (self.file("/shared"),))
        c1 = self.bundle("broken-internet", (self.file("/shared"), self.file("/candidate-observation")))
        report = compare_bundles([b2, b1], [c1]).to_dict()
        for side, bundles in (("baseline", (b1, b2)), ("candidate", (c1,))):
            expected = []
            for bundle in bundles:
                identifier = bundle.manifest.run.experiment_id
                sealed_bytes = (self.root / identifier / "manifest.json").read_bytes()
                self.assertTrue(sealed_bytes.endswith(b"\n"))
                expected.append((identifier, sha256(sealed_bytes).hexdigest()))
            self.assertEqual([(run["experiment_id"], run["manifest_sha256"]) for run in report[side]["runs"]], expected)
        self.assertEqual(report["baseline"]["world"]["name"], "ghost-internet")
        self.assertEqual(report["candidate"]["world"]["name"], "broken-internet")
        by_class = {finding["classification"]: finding for finding in report["findings"]}
        self.assertEqual(set(by_class), {"baseline-only", "candidate-only", "observed-in-both"})
        variable = by_class["baseline-only"]["baseline"]
        self.assertEqual(variable["total_runs"], 2)
        self.assertEqual(variable["observed_runs"], 1)
        self.assertEqual(variable["observed_absence_runs"], 1)
        self.assertTrue(variable["observed_count_variability"])
        self.assertEqual([run["observed_count"] for run in variable["runs"]], [2, 0])
        shared = by_class["observed-in-both"]["baseline"]
        self.assertFalse(shared["observed_count_variability"])
        observation = by_class["candidate-only"]["candidate"]["runs"][0]["references"][0]
        self.assertEqual(observation["experiment_id"], c1.manifest.run.experiment_id)
        self.assertEqual(observation["event_id"], "event-2")
        raw = c1.inspect(RawReference.from_mapping(observation["raw_ref"]))
        self.assertEqual(json.loads(raw), {"path": "/candidate-observation"})
        self.assertEqual(compare_bundles([b1, b2], [c1]).to_dict(), report)
        response = subprocess.run(
            [
                sys.executable, "-B", "-m", "chameleon", "compare", str(self.root),
                "--baseline", b1.manifest.run.experiment_id, b2.manifest.run.experiment_id,
                "--candidate", c1.manifest.run.experiment_id,
            ],
            cwd=EXAMPLES.parent, capture_output=True, timeout=10, check=True,
        )
        self.assertEqual(response.stdout, canonical_json({"ok": True, **report}) + b"\n")

    def test_missing_incomplete_unsupported_and_untrusted_coverage_block_absence(self) -> None:
        candidate = self.bundle("broken-internet", (self.file("/candidate"),))
        cases = [
            ({"file_coverage": None}, "coverage-missing"),
            ({"file_coverage": "partial"}, "coverage-partial"),
            ({"file_coverage": "unavailable"}, "coverage-unavailable"),
            ({"file_coverage": "unsupported"}, "coverage-unsupported"),
            ({"clock_domain": "guest"}, "clock-domain-unqualified"),
            ({"window_offset_ms": 10}, "observation-window-mismatch"),
            ({"window_duration_ms": 999}, "observation-window-mismatch"),
        ]
        for options, reason in cases:
            with self.subTest(options=options):
                baseline = self.bundle("ghost-internet", **options)
                report = compare_bundles([baseline], [candidate]).to_dict()
                self.assertEqual(report["findings"][0]["classification"], "indeterminate")
                no_observation = report["findings"][0]["baseline"]["runs"][0]
                self.assertEqual(no_observation["status"], "indeterminate")
                self.assertEqual(no_observation["comparison_limited_by"], reason)
                self.assertIsNone(no_observation["observed_count"])

    def test_presence_in_only_incomplete_candidate_scope_is_not_comparable(self) -> None:
        baseline = self.bundle("ghost-internet")
        c1 = self.bundle("broken-internet", (self.file("/candidate"),), file_coverage="partial")
        c2 = self.bundle("broken-internet")
        finding = compare_bundles([baseline], [c1, c2]).to_dict()["findings"][0]
        self.assertEqual(finding["classification"], "indeterminate")
        self.assertEqual(finding["baseline"]["observed_absence_runs"], 1)
        self.assertEqual(finding["candidate"]["observed_runs"], 1)
        self.assertEqual(finding["candidate"]["complete_observed_runs"], 0)

    def test_incomplete_outcome_blocks_absence_even_when_collector_coverage_is_complete(self) -> None:
        candidate = self.bundle("broken-internet", (self.file("/candidate"),))
        cases = (("timed-out", None), ("failed", 1), ("interrupted", 1), ("cancelled", 0))
        for outcome, exit_code in cases:
            with self.subTest(outcome=outcome, exit_code=exit_code):
                baseline = self.bundle("ghost-internet", outcome=outcome, exit_code=exit_code)
                finding = compare_bundles([baseline], [candidate]).to_dict()["findings"][0]
                self.assertEqual(finding["classification"], "indeterminate")
                self.assertEqual(
                    finding["baseline"]["runs"][0]["comparison_limited_by"], "fixture-completion-unconfirmed"
                )

    def test_unmatched_attribution_blocks_absence_in_otherwise_complete_scope(self) -> None:
        baseline = self.bundle("ghost-internet", (self.file("/could-match", pid=111),))
        candidate = self.bundle("broken-internet", (self.file("/could-match"),))
        report = compare_bundles([baseline], [candidate]).to_dict()
        finding = report["findings"][0]
        self.assertEqual(finding["classification"], "indeterminate")
        self.assertEqual(finding["baseline"]["runs"][0]["comparison_limited_by"], "unmatchable-observations")
        scope = next(scope for scope in report["scopes"] if scope["event_type"] == "file-create")
        unmatched = scope["runs"][0]
        self.assertEqual(unmatched["unmatchable_event_count"], 1)
        ref = RawReference.from_mapping(unmatched["unmatchable_examples"][0]["raw_ref"])
        self.assertEqual(json.loads(baseline.inspect(ref))["pid"], 111)

    def test_a_compatible_incomplete_attribution_blocks_only_the_affected_keys(self) -> None:
        baseline = self.bundle("ghost-internet", (self.file("/same"),))
        candidate = self.bundle("broken-internet", (
            ("process-start", {"pid": 111, "parent_pid": 0, "executable": "/bin/fixture"}),
            self.file("/same", pid=111),
            self.file("/unrelated", pid=111),
        ))
        report = compare_bundles([baseline], [candidate]).to_dict()
        files = [finding for finding in report["findings"] if finding["event_type"] == "file-create"]
        self.assertEqual(
            [finding["classification"] for finding in files if finding["normalized"]["path"] == "/same"],
            ["indeterminate", "indeterminate"],
        )
        other = next(finding for finding in files if finding["normalized"]["path"] == "/unrelated")
        self.assertEqual(other["classification"], "candidate-only")
        attributed = next(
            finding for finding in files if finding["normalized"]["path"] == "/same" and "process" in finding["normalized"]
        )
        self.assertEqual(
            attributed["baseline"]["runs"][0]["comparison_limited_by"], "possible-match-with-unknown-fields"
        )
        scope = next(scope for scope in report["scopes"] if scope["event_type"] == "file-create")
        self.assertEqual(scope["runs"][0]["distinct_keys_with_unknown_optional_fields"], 1)

    def test_unknown_dns_answers_and_http_host_are_not_exact_key_absences(self) -> None:
        name = {"name": "fixture.test", "query_type": 1, "response_code": 0}
        request = {"method": "GET", "target": "/fixture"}
        response = {"status_code": 200, "request_event_id": "event-2"}
        baseline = self.bundle("ghost-internet", (
            ("dns-response", name),
            ("http-request", request),
            ("http-response", response),
        ))
        candidate = self.bundle("broken-internet", (
            ("dns-response", name | {"answers": []}),
            ("http-request", request | {"host": "fixture.test"}),
            ("http-response", response),
        ))
        report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual(len(report["findings"]), 6)
        self.assertTrue(all(finding["classification"] == "indeterminate" for finding in report["findings"]))
        for finding in report["findings"]:
            rows = [entry["runs"][0] for entry in (finding["baseline"], finding["candidate"])]
            observed = next(row for row in rows if row["status"] == "observed")
            absent = next(row for row in rows if row["status"] == "indeterminate")
            self.assertEqual(observed["observed_count"], 1)
            self.assertEqual(absent["comparison_limited_by"], "possible-match-with-unknown-fields")

    def test_conflicting_known_provenance_still_supports_distinct_findings(self) -> None:
        request = {"method": "GET", "target": "/fixture"}
        baseline = self.bundle("ghost-internet", (("http-request", request | {"host": "a.test"}),))
        candidate = self.bundle("broken-internet", (("http-request", request | {"host": "b.test"}),))
        report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual({finding["classification"] for finding in report["findings"]}, {"candidate-only", "baseline-only"})

    def test_matching_exact_key_and_incomplete_key_retains_a_lower_count_bound(self) -> None:
        details = {"name": "fixture.test", "query_type": 1, "response_code": 0}
        unknown = ("dns-response", details)
        empty = ("dns-response", details | {"answers": []})
        baseline = self.bundle("ghost-internet", (unknown, empty))
        candidate = self.bundle("broken-internet", (empty,))
        report = compare_bundles([baseline], [candidate]).to_dict()
        exact = next(finding for finding in report["findings"] if "answers" in finding["normalized"])
        self.assertEqual(exact["classification"], "observed-in-both")
        observed = exact["baseline"]["runs"][0]
        self.assertEqual(observed["observed_count"], 1)
        self.assertFalse(observed["count_complete"])
        self.assertEqual(observed["comparison_limited_by"], "possible-match-with-unknown-fields")

    def test_reports_declared_outcomes_wall_duration_and_observed_resources(self) -> None:
        baseline = self.bundle("ghost-internet", (
            ("resource-sample", {"scope": "guest", "memory_bytes": 15}),
            ("resource-sample", {"scope": "guest", "memory_bytes": 20, "cpu_time_ns": 300}),
            ("resource-sample", {"scope": "process", "pid": 3, "memory_bytes": 5}),
        ))
        candidate = self.bundle("broken-internet", outcome="timed-out", exit_code=None)
        report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual(report["findings"], [])
        before = report["baseline"]["runs"][0]
        after = report["candidate"]["runs"][0]
        self.assertEqual(before["recorded_wall_duration_us"], 4_000_000)
        self.assertEqual(after["outcome"], "timed-out")
        self.assertIsNone(after["exit_code"])
        self.assertEqual(before["process_resource_samples_not_aggregated"], 1)
        by_metric = {metric["metric"]: metric for metric in report["resource_measurements"]}
        memory = by_metric["memory_bytes"]
        self.assertEqual((memory["observed_samples"], memory["minimum_observed"], memory["maximum_observed"]), (2, 15, 20))
        minimum_raw = baseline.inspect(RawReference.from_mapping(memory["minimum_reference"]["raw_ref"]))
        maximum_raw = baseline.inspect(RawReference.from_mapping(memory["maximum_reference"]["raw_ref"]))
        self.assertEqual(json.loads(minimum_raw)["memory_bytes"], 15)
        self.assertEqual(json.loads(maximum_raw)["memory_bytes"], 20)
        self.assertEqual(by_metric["cpu_time_ns"]["observed_samples"], 1)

    def test_empty_complete_quiet_runs_have_scope_records_without_fabricated_events(self) -> None:
        baseline = self.bundle("ghost-internet")
        candidate = self.bundle("broken-internet")
        report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual(report["findings"], [])
        scope = next(scope for scope in report["scopes"] if scope["event_type"] == "file-create")
        self.assertEqual(scope["matched_controller_window_us"], {"start_offset": 0, "duration": 1_000_000})
        self.assertTrue(all(row["absence_blocked_by"] is None for row in scope["runs"]))

    def test_incompatible_metadata_run_identity_and_cohort_world_are_refused(self) -> None:
        baseline = self.bundle("ghost-internet")
        candidate = self.bundle("broken-internet")
        cases = (
            ({"fixture": {"id": "other-fixture", "sha256": "1" * 64}}, "fixture"),
            ({"fixture": {"id": FIXTURE, "sha256": "4" * 64}}, "fixture"),
            ({"lab": baseline.manifest.run.to_dict()["lab"] | {"baseline_sha256": "5" * 64}}, "lab"),
            ({"lab": baseline.manifest.run.to_dict()["lab"] | {"snapshot_name": "old-snapshot"}}, "lab"),
            ({"collectors": [{"id": COLLECTOR, "version": "0.2"}]}, "collectors"),
            (
                {"required_coverage": [{"collector_id": COLLECTOR, "event_type": "file-create"}]},
                "required coverage",
            ),
        )
        for changes, problem in cases:
            with self.subTest(changes=changes), self.assertRaisesRegex(ComparisonError, problem):
                compare_bundles([baseline], [self.bundle("broken-internet", changes=changes)])
        with self.assertRaisesRegex(ComparisonError, "configured timeouts"):
            compare_bundles([baseline], [self.bundle("broken-internet", timeout=120)])
        with self.assertRaisesRegex(ComparisonError, "one effective world"):
            compare_bundles([baseline, candidate], [self.bundle("broken-internet")])
        with self.assertRaisesRegex(ComparisonError, "duplicate"):
            compare_bundles([baseline], [baseline])
        with self.assertRaisesRegex(ComparisonError, "Each cohort"):
            compare_bundles([], [candidate])

    def test_corrupted_raw_bytes_prevent_comparison_even_if_event_log_is_intact(self) -> None:
        baseline = self.bundle("ghost-internet", (self.file("/before"),))
        candidate = self.bundle("broken-internet", (self.file("/after"),))
        artifact = self.root / baseline.manifest.run.experiment_id / "artifact-source-log.raw"
        artifact.write_bytes(b"x" * artifact.stat().st_size)
        with self.assertRaisesRegex(ComparisonError, "Evidence verification failed"):
            compare_bundles([baseline], [candidate])

    def test_findings_scopes_and_raw_reference_truncation_are_explicit(self) -> None:
        baseline = self.bundle("ghost-internet", (self.file("/a"), self.file("/a"), self.file("/a"), self.file("/b")))
        candidate = self.bundle("broken-internet", (self.file("/c"),))
        with patch("chameleon.comparison.MAX_FINDINGS", 1), patch("chameleon.comparison.MAX_SCOPE_REPORTS", 1):
            report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual(report["omitted_findings"], 2)
        self.assertEqual(report["omitted_scopes"], 1)
        row = report["findings"][0]["baseline"]["runs"][0]
        self.assertEqual(row["observed_count"], 3)
        self.assertEqual(len(row["references"]), 2)
        self.assertEqual(row["omitted_references"], 1)
        with patch("chameleon.comparison.MAX_COMPARISON_EVENTS", 1), self.assertRaisesRegex(
            ComparisonError, "combined event log budget"
        ):
            compare_bundles([baseline], [candidate])
        with patch("chameleon.comparison.MAX_COMPARISON_RAW_BYTES", 1), self.assertRaisesRegex(
            ComparisonError, "combined raw evidence budget"
        ):
            compare_bundles([baseline], [candidate])

    def test_canonical_report_byte_limit_truncates_large_observed_keys(self) -> None:
        observations = tuple(self.file(f"/{index:02}-" + "x" * 3000) for index in range(20))
        baseline = self.bundle("ghost-internet", observations)
        candidate = self.bundle("broken-internet")
        limit = 32 * 1024
        with patch("chameleon.comparison.MAX_REPORT_BYTES", limit):
            report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertGreater(report["omitted_findings"], 0)
        self.assertGreater(len(report["findings"]), 0)
        self.assertEqual(len(report["findings"]) + report["omitted_findings"], len(observations))
        self.assertLessEqual(len(json.dumps(report, sort_keys=True, separators=(",", ":")).encode()), limit)
