# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the descriptive report against sealed synthetic fixture bundles."""

import base64
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.comparison import MAX_RUNS_PER_COHORT, ComparisonError, ComparisonLimitError, compare_bundles
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError
from chameleon.events import RawReference
from chameleon.fixture_profile_report import report_fixture_profiles
from chameleon.fixture_receipts import MAX_FIXTURE_STDOUT_BYTES
from chameleon.network_smoke_evidence import ingest_network_smoke_capture
from chameleon.network_smoke_trace import normalize_network_smoke_trace
from chameleon.paired_network_smoke_evidence import PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR
from chameleon.worlds import validate_world
from test_fixture_receipts import network
from test_network_smoke_evidence import metadata, result, transcript


class FixtureProfileReportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.next_run = 1

    def bundle(
        self, *, world="blackout", timeout=60, fixture_exit=None, stdout=None, stdout_collector="fixture-stdout",
        paired=False, changes=None, add_foreign_trace=False, forged_trace_ref=False,
        interrupted_trace=False, interrupted_exit_code=None, run_id=None,
    ) -> EvidenceBundle:
        if run_id is None:
            run_id = f"{self.next_run:032x}"
            self.next_run += 1
        initial = metadata(run_id, world)
        if timeout != 60:
            plan = validate_world(initial["world"] | {"experiment": {"timeout_seconds": timeout, "restore_snapshot": True}})
            initial.update(world=plan.settings(), world_sha256=plan.sha256)
        if paired:
            initial["lab"] = {
                "binding_sha256": "4" * 64, "vm_uuid": "12345678-1234-4234-8234-123456789abd",
                "snapshot_name": "paired-analysis", "baseline_sha256": "3" * 64,
            }
            initial["collectors"] += [PAIRED_ENROLLMENT_COLLECTOR.to_dict(), PAIRED_STARTUP_COLLECTOR.to_dict()]
        if add_foreign_trace:
            initial["collectors"].append({"id": "foreign-trace", "version": "1"})
        if changes:
            initial.update(changes)
        writer = EvidenceWriter(self.root, initial)
        coverage, limitations, exit_code = [], [], None
        if fixture_exit is not None:
            observed = ingest_network_smoke_capture(writer, result(transcript(fixture_exit)[0]))
            coverage = [item.to_dict() for item in observed.coverage]
            limitations = list(observed.limitations)
            exit_code = observed.exit_code
        if stdout is not None:
            writer.add_artifact("fixture-stdout", stdout_collector, BytesIO(stdout))
        if add_foreign_trace:
            writer.add_artifact("foreign-process-log", "foreign-trace", BytesIO(b"unrelated process record\n"))
            writer.add_event({
                "schema_version": 1, "experiment_id": run_id, "event_id": "foreign-exit",
                "event_type": "process-exit", "collector": {"id": "foreign-trace", "version": "1"},
                "source_sequence": 1,
                "observed_at": {"clock_domain": "guest-strace", "basis": "utc", "timestamp": "2026-12-08T00:00:01Z"},
                "raw_ref": {"artifact_id": "foreign-process-log", "offset": 0, "length": 24},
                "payload": {"pid": 55, "exit_code": 19},
            })
        if forged_trace_ref or interrupted_trace:
            raw_trace = transcript(0)[1]
            writer.add_artifact("network-smoke-trace", "network-smoke-strace", BytesIO(raw_trace))
            start, terminal = normalize_network_smoke_trace(raw_trace, experiment_id=run_id, artifact_id="network-smoke-trace").events
            if forged_trace_ref:
                writer.add_event(start.to_dict() | {
                    "raw_ref": {"artifact_id": "network-smoke-trace", "offset": 1, "length": 20},
                })
            else:
                writer.add_event(terminal.to_dict())
                writer.add_event(terminal.to_dict() | {
                    "event_id": "network-fixture-exit", "event_type": "fixture-exit", "source_sequence": 3,
                    "payload": {"fixture_id": "network-smoke", "exit_code": 0},
                })
        writer.seal(
            ended_at="2026-12-08T00:00:02Z", outcome="completed" if exit_code is not None else "cancelled",
            exit_code=interrupted_exit_code if interrupted_trace else exit_code,
            cleanup="verified", coverage=coverage, limitations=limitations,
        )
        return EvidenceBundle.open(self.root, run_id)

    def test_describes_distinct_profiles_without_changing_strict_comparison(self):
        before = self.bundle(fixture_exit=1)
        after = self.bundle(world="ghost-internet", fixture_exit=0, paired=True, timeout=65, add_foreign_trace=True)
        report = report_fixture_profiles([before], [after])
        self.assertEqual(report["scope"], "descriptive-fixture-profiles")
        self.assertNotIn("findings", report)
        self.assertEqual({row["field"] for row in report["differences"]}, {
            "lab.binding_sha256", "lab.vm_uuid", "lab.snapshot_name", "lab.baseline_sha256", "collectors",
            "world_sha256", "world.name", "world.network", "timeout_seconds",
        })
        self.assertEqual(report["candidate"]["identity"]["world"], after.manifest.run.to_dict()["world"])
        for side, bundle, code in (("baseline", before, 1), ("candidate", after, 0)):
            run = report[side]["runs"][0]
            sealed_bytes = (self.root / run["experiment_id"] / "manifest.json").read_bytes()
            self.assertEqual(run["experiment_id"], bundle.manifest.run.experiment_id)
            self.assertTrue(sealed_bytes.endswith(b"\n"))
            self.assertEqual(run["manifest_sha256"], sha256(sealed_bytes).hexdigest())
            self.assertEqual((run["outcome"], run["cleanup"], run["evidence_status"], run["recorded_exit_code"]),
                             ("completed", "verified", "complete", code))
            receipts = run["fixture_receipts"]
            self.assertEqual(receipts["terminal"]["exit_code"], code)
            for label in ("dns", "http", "terminal"):
                item = receipts[label]
                original = bundle.inspect(RawReference.from_mapping(item["raw_ref"]))
                self.assertIn(item["event"].encode("ascii"), original)
            self.assertEqual([item["event_type"] for item in run["trace"]["references"]],
                             ["process-start", "process-exit"])
            recorded_exit = run["trace"]["recorded_exit_reference"]
            self.assertEqual(recorded_exit["event_type"], "fixture-exit")
            exit_ref = RawReference.from_mapping(recorded_exit["raw_ref"])
            self.assertIn(f"exited with {code}".encode("ascii"), bundle.inspect(exit_ref))
        self.assertEqual(report["baseline"]["probe_receipt_counts"]["dns"]["unavailable"], 1)
        self.assertEqual(report["candidate"]["runs"][0]["fixture_receipts"]["dns"]["rcode"], 3)
        self.assertEqual(report["candidate"]["runs"][0]["fixture_receipts"]["http"]["status_code"], 503)
        with self.assertRaisesRegex(ComparisonError, "incompatible lab"):
            compare_bundles([before], [after])

    def test_cli_inspects_exact_fixture_receipts_only_from_the_report_manifest(self):
        baseline = self.bundle(fixture_exit=1)
        original = self.bundle(world="ghost-internet", fixture_exit=0, paired=True)
        descriptor, = report_fixture_profiles([baseline], [original])["candidate"]["runs"]
        run_id = descriptor["experiment_id"]
        pin = descriptor["manifest_sha256"]
        for kind, raw_line in zip(("dns", "http", "terminal"), transcript(0)[2].splitlines(keepends=True), strict=True):
            with self.subTest(kind=kind):
                stdout, stderr = StringIO(), StringIO()
                args = ["evidence", "inspect-fixture-receipt", str(self.root), run_id, kind, "--manifest-sha256", pin]
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(main(args), 0, stderr.getvalue())
                self.assertEqual(stderr.getvalue(), "")
                self.assertEqual(json.loads(stdout.getvalue()), {
                    "ok": True, "experiment_id": run_id, "manifest_sha256": pin, "event_id": kind,
                    "raw_ref": descriptor["fixture_receipts"][kind]["raw_ref"],
                    "encoding": "base64", "data": base64.b64encode(raw_line).decode("ascii"),
                })

        (self.root / run_id).rename(self.root / "original-bundle")
        replacement = self.bundle(world="ghost-internet", fixture_exit=1, paired=True, run_id=run_id)
        replacement.verify()
        self.assertNotEqual(replacement.manifest.sha256, pin)
        with replacement.open_artifact("fixture-stdout") as raw:
            self.assertEqual(raw.read(), transcript(1)[2])

        stdout, stderr = StringIO(), StringIO()
        args = ["evidence", "inspect-fixture-receipt", str(self.root), run_id, "dns", "--manifest-sha256", pin]
        with (
            patch.object(EvidenceBundle, "verify", side_effect=AssertionError("Read evidence before checking the manifest")),
            redirect_stdout(stdout), redirect_stderr(stderr),
        ):
            self.assertEqual(main(args), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("manifest no longer matches", json.loads(stderr.getvalue())["error"])

    def test_cli_fixture_receipt_requires_manifest_pin(self):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(SystemExit) as rejected:
            main(["evidence", "inspect-fixture-receipt", str(self.root), "a" * 32, "dns"])
        self.assertEqual(rejected.exception.code, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("--manifest-sha256", stderr.getvalue())

    def test_partial_receipts_keep_source_and_distinguish_missing_kinds(self):
        missing = self.bundle()
        empty = self.bundle(stdout=b"")
        raw = network("dns_reply", outcome="unavailable", error="timeout") + b'{"truncated":'
        partial = self.bundle(stdout=raw)
        candidate = self.bundle(world="ghost-internet", paired=True)
        report = report_fixture_profiles([partial, empty, missing], [candidate])["baseline"]
        missing_run, empty_run, partial_run = report["runs"]
        self.assertEqual(missing_run["fixture_receipts"]["status"], "missing-artifact")
        self.assertEqual(empty_run["fixture_receipts"]["status"], "missing")
        receipts = partial_run["fixture_receipts"]
        self.assertEqual(receipts["status"], "incomplete")
        self.assertIsNone(receipts["http"])
        self.assertIsNone(receipts["terminal"])
        self.assertEqual((receipts["dns"]["outcome"], receipts["dns"]["error"]), ("unavailable", "timeout"))
        self.assertEqual(partial.inspect(RawReference.from_mapping(receipts["dns"]["raw_ref"])), raw.splitlines(keepends=True)[0])
        self.assertEqual(report["probe_receipt_counts"]["dns"], {
            "observed": 0, "unavailable": 1, "missing_artifact": 1, "missing_receipt": 1,
        })
        self.assertEqual(report["probe_receipt_counts"]["http"], {
            "observed": 0, "unavailable": 0, "missing_artifact": 1, "missing_receipt": 2,
        })

    def test_refuses_duplicate_and_mixed_cohorts_or_wrong_fixture_digest(self):
        baseline = self.bundle()
        candidate = self.bundle(world="ghost-internet", paired=True)
        for mixed in (self.bundle(world="ghost-internet"), self.bundle(paired=True), self.bundle(timeout=65),
                      self.bundle(add_foreign_trace=True), self.bundle(changes={"required_coverage": []})):
            with self.subTest(mixed=mixed.manifest.run.experiment_id), self.assertRaisesRegex(ComparisonError, "cohort requires matching"):
                report_fixture_profiles([baseline, mixed], [candidate])
        with self.assertRaisesRegex(ComparisonError, "duplicate experiment ID"):
            report_fixture_profiles([baseline], [baseline])
        with self.assertRaises(ComparisonError):
            report_fixture_profiles([baseline] * (MAX_RUNS_PER_COHORT + 1), [candidate])
        unrelated = self.bundle(changes={"fixture": {"id": "network-smoke", "sha256": "f" * 64}})
        with self.assertRaisesRegex(ComparisonError, "exact reviewed network-smoke fixture"):
            report_fixture_profiles([baseline], [unrelated])

    def test_requires_receipt_artifact_integrity_narrow_size_and_collector(self):
        candidate = self.bundle(world="ghost-internet", paired=True)
        too_large = self.bundle(stdout=b"x" * (MAX_FIXTURE_STDOUT_BYTES + 1))
        with self.assertRaises(ComparisonLimitError):
            report_fixture_profiles([too_large], [candidate])
        wrong = self.bundle(stdout=b"", stdout_collector="network-smoke-console")
        with self.assertRaisesRegex(EvidenceError, "unrecognized collector"):
            report_fixture_profiles([wrong], [candidate])
        valid = self.bundle(fixture_exit=0)
        path = self.root / valid.manifest.run.experiment_id / "artifact-fixture-stdout.raw"
        path.write_bytes(path.read_bytes() + b"changed")
        with self.assertRaises(EvidenceError):
            report_fixture_profiles([valid], [candidate])

    def test_refuses_resealed_trace_event_that_does_not_match_original_trace(self):
        forged = self.bundle(forged_trace_ref=True)
        self.assertEqual(len(forged.verify()), 1)
        with self.assertRaisesRegex(EvidenceError, "sealed process record differs"):
            report_fixture_profiles([forged], [self.bundle(world="ghost-internet", paired=True)])

    def test_retained_exit_reference_conflicts_with_noncompleted_controller_exit_only_when_present(self):
        candidate = self.bundle(world="ghost-internet", paired=True)
        interrupted = self.bundle(interrupted_trace=True)
        run = report_fixture_profiles([interrupted], [candidate])["baseline"]["runs"][0]
        self.assertIsNone(run["recorded_exit_code"])
        self.assertEqual(run["trace"]["recorded_exit_reference"]["payload"]["exit_code"], 0)
        conflict = self.bundle(interrupted_trace=True, interrupted_exit_code=1)
        self.assertEqual(len(conflict.verify()), 2)
        with self.assertRaisesRegex(EvidenceError, "controller exit contradicts"):
            report_fixture_profiles([conflict], [candidate])


if __name__ == "__main__":
    unittest.main()
