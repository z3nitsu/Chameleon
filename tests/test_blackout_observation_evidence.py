# SPDX-License-Identifier: GPL-3.0-or-later
"""Reverify sealed Blackout evidence against its original supervisor records."""

from base64 import b64decode, b64encode
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
import json
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.blackout_observation_evidence import BlackoutObservationEvidenceError, verify_blackout_observations
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.events import EventType, RawReference
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR, encode_qemu_resource_capture
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.smoke_capture import Stream, decode_smoke_capture
from fixtures import blackout_smoke_supervisor as supervisor
import test_smoke_evidence as smoke


_TRACE_COUNTS = {"process-start": 2, "process-exit": 2, "file-create": 1, "file-modify": 2, "file-delete": 1}


class BlackoutObservationEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = smoke.SmokeEvidenceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def seal(self, *, run_id=smoke.RUN, evidence=EvidenceStatus.COMPLETE, console_bytes=None, outcome=None, overflow=False):
        store = self.fixture.store
        store.reserve(run_id, **self.fixture.args)
        if console_bytes is None and evidence is not EvidenceStatus.UNAVAILABLE:
            console_bytes = smoke.console()
        if console_bytes is not None:
            store.stage_capture(
                run_id, smoke.capture(console_bytes, overflow=overflow), interrupted=evidence is not EvidenceStatus.COMPLETE,
            )
        default_outcome, exit_code = {
            EvidenceStatus.COMPLETE: (Outcome.COMPLETED, 0),
            EvidenceStatus.PARTIAL: (Outcome.CANCELLED, None),
            EvidenceStatus.UNAVAILABLE: (Outcome.INTERRUPTED, None),
        }[evidence]
        if outcome is None:
            outcome = default_outcome
        return store.publish(self.fixture.terminal(run_id=run_id, outcome=outcome, exit_code=exit_code, evidence=evidence))

    def reseal(self, original, name, *, artifacts=None, events=None, coverage=None, **terminal):
        root = self.fixture.root / name
        root.mkdir()
        manifest = original.manifest
        writer = EvidenceWriter(root, manifest.run.to_dict())
        replacements = artifacts or {}
        for artifact in manifest.artifacts:
            if artifact.artifact_id in replacements:
                writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(replacements[artifact.artifact_id]))
            else:
                with original.open_artifact(artifact.artifact_id) as stream:
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, stream)
        for event in ([item.to_dict() for item in original.verify()] if events is None else events):
            writer.add_event(event)
        record = {
            "ended_at": manifest.ended_at, "outcome": manifest.outcome.value,
            "exit_code": manifest.exit_code, "cleanup": manifest.cleanup.value,
            "coverage": [item.to_dict() for item in manifest.coverage] if coverage is None else coverage,
            "limitations": list(manifest.limitations),
        }
        writer.seal(**(record | terminal))
        rebuilt = EvidenceBundle.open(root, manifest.run.experiment_id)
        rebuilt.verify()
        self.assertNotEqual(rebuilt.manifest.sha256, manifest.sha256)
        return rebuilt

    def readback(self, bundle):
        report = verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["scope"], "retained-blackout-observations")
        self.assertEqual(report["experiment_id"], bundle.manifest.run.experiment_id)
        self.assertEqual(report["manifest_sha256"], bundle.manifest.sha256)
        return report

    def assert_reseal_refused(self, bundle):
        # The candidate pin matches the resealed input, isolating source verification.
        with self.assertRaises(BlackoutObservationEvidenceError):
            self.readback(bundle)
        with self.assertRaises(BlackoutObservationEvidenceError):
            self.collection_report(bundle)

    def collection_report(self, bundle):
        return verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256, include_collection=True)

    def test_collection_report_recovers_frame_ranges_and_preserves_the_original_cli_format(self):
        original = b"boot\n" + smoke.console().replace(b"\n", b"\r\n") + b"shutdown\n"
        bundle = self.seal(console_bytes=original)
        basic = self.readback(bundle)
        detailed = self.collection_report(bundle)
        self.assertEqual(detailed["schema_version"], 2)
        self.assertEqual({key: detailed[key] for key in basic}, basic | {"schema_version": 2})
        self.assertEqual(detailed["fixture"], bundle.manifest.run.to_dict()["fixture"])
        self.assertEqual((detailed["outcome"], detailed["cleanup"]), ("completed", "verified"))
        self.assertFalse(detailed["prefix_limitation_recorded"] or detailed["interruption_limitation_recorded"])
        data = detailed["collection"]
        self.assertEqual(data["wait"], {
            "outcome": "exited", "returncode": 0, "stderr_bytes": 0, "stderr_omission": None, "failure": None,
        })
        self.assertEqual((data["trace"]["root_exit_code"], data["fixture"]["reported_exit_code"]), (0, 0))
        self.assertEqual([row["stream"] for row in data["frames"]], ["stdout", "trace", "wait"])
        for row in data["frames"]:
            raw = bundle.inspect(RawReference.from_mapping(row["console_ref"]))
            self.assertTrue(raw.startswith(smoke.PREFIX + row["stream"].upper().encode() + b" "))
            self.assertTrue(raw.endswith(b"\r\n"))
            with bundle.open_artifact(row["artifact_id"]) as stream:
                self.assertEqual(b64decode(raw.split()[-1], validate=True), stream.read())
        for flags, expected in (([], basic), (["--include-collection"], detailed)):
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                status = main(["evidence", "verify-blackout-observations", str(self.fixture.root), smoke.RUN,
                               "--manifest-sha256", bundle.manifest.sha256, *flags])
            self.assertEqual((status, stderr.getvalue()), (0, ""))
            self.assertEqual(json.loads(stdout.getvalue()), expected | {"ok": True})

    def test_missing_console_and_unavailable_or_invalid_wait_are_distinct(self):
        missing = self.seal(evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(self.collection_report(missing)["collection"])
        for character, raw, invalid, problem in (
            ("b", smoke.console(wait_bytes=b"malformed private-data"), True, None),
            ("c", smoke.console().split(smoke.PREFIX + b"WAIT")[0], False, "missing-end"),
        ):
            bundle = self.seal(run_id=character * 32, evidence=EvidenceStatus.PARTIAL, console_bytes=raw)
            report = self.collection_report(bundle)
            data = report["collection"]
            self.assertEqual((data["invalid_wait"], data["wait"], data["framing_problem"]), (invalid, None, problem))
            self.assertEqual(report["prefix_limitation_recorded"], bool(problem))
            self.assertTrue(report["interruption_limitation_recorded"])
            self.assertNotIn("private-data", json.dumps(report))
            self.assertIsNone(report["exit_code"])

    def test_collecting_a_partial_trace_exposes_sanitized_reasons_and_original_issue_offsets(self):
        capture = supervisor._Capture(outcome="exited", returncode=0)
        capture.trace.append(smoke.trace()[:-1])
        capture.stdout.append(b"untrusted fixture bytes")
        capture.stderr.append(b"private tracer message")
        output = BytesIO()
        supervisor._emit(output, capture)
        bundle = self.seal(evidence=EvidenceStatus.PARTIAL, console_bytes=output.getvalue())
        report = self.collection_report(bundle)
        data = report["collection"]
        self.assertEqual(data["wait"]["stderr_bytes"], len(capture.stderr.buffer))
        for message in (b"private tracer message", b"untrusted fixture bytes"):
            for value in (message, b64encode(message)):
                self.assertNotIn(value.decode(), json.dumps(report))
        for name, original in (("trace", smoke.trace().splitlines()[-1]), ("fixture", bytes(capture.stdout.buffer))):
            self.assertGreater(data[name]["issue_count"], 0)
            reference = RawReference.from_mapping(data[name]["first_issue"]["raw_ref"])
            self.assertEqual(bundle.inspect(reference), original)
        self.assertIsNone(report["exit_code"])

    def test_unavailable_wait_keeps_bounded_error_and_omission_references(self):
        output = BytesIO()
        supervisor._emit(output, supervisor._Capture.unavailable(supervisor._Failure("launch", "os-error", 13)))
        bundle = self.seal(evidence=EvidenceStatus.UNAVAILABLE, console_bytes=output.getvalue())
        data = self.collection_report(bundle)["collection"]
        self.assertEqual(data["wait"]["failure"], {"stage": "launch", "kind": "os-error", "errno": 13})
        self.assertEqual((data["wait"]["returncode"], data["wait"]["stderr_bytes"]), (None, None))
        self.assertFalse(data["invalid_wait"])
        self.assertIsNone(data["fixture"])
        self.assertIsNone(data["trace"])
        for row in data["frames"][:2]:
            self.assertEqual((row["artifact_id"], row["omission"]), (None, "unavailable"))
            self.assertTrue(bundle.inspect(RawReference.from_mapping(row["console_ref"])).endswith(b"OMITTED unavailable\n"))

    def test_complete_managed_run_replays_exact_events_and_exit(self):
        bundle = self.seal()
        report = self.readback(bundle)
        self.assertEqual(set(report), {
            "schema_version", "scope", "experiment_id", "manifest_sha256", "evidence_status", "exit_code",
            "event_counts", "coverage", "sources",
        })
        self.assertEqual((report["evidence_status"], report["exit_code"]), ("complete", 0))
        self.assertEqual(report["event_counts"], _TRACE_COUNTS)
        self.assertEqual(report["coverage"], [scope.to_dict() for scope in bundle.manifest.coverage])
        console = smoke.console()
        expected_sources = {
            "smoke-console": console, "fixture-stdout": smoke.stdout(), "smoke-trace": smoke.trace(),
            "smoke-wait": next(frame.data for frame in decode_smoke_capture(console, artifact_id="smoke-console").frames
                               if frame.stream is Stream.WAIT),
        }
        self.assertEqual(report["sources"], {
            name: {"sha256": sha256(raw).hexdigest(), "size_bytes": len(raw)} for name, raw in expected_sources.items()
        })
        events = bundle.verify()
        self.assertEqual(len(events), 8)
        create = next(event for event in events if event.event_type is EventType.FILE_CREATE)
        original_row = next(line for line in smoke.trace().splitlines(keepends=True) if b"openat(AT_FDCWD" in line)
        self.assertEqual(bundle.inspect(create.raw_ref), original_row)

    def test_interrupted_trace_retains_positives_without_promoting_coverage_or_exit(self):
        bundle = self.seal(evidence=EvidenceStatus.PARTIAL)
        report = self.readback(bundle)
        self.assertEqual((report["evidence_status"], report["exit_code"]), ("partial", None))
        self.assertEqual(report["event_counts"], _TRACE_COUNTS)
        self.assertEqual(report["coverage"], [scope.to_dict() for scope in bundle.manifest.coverage])
        self.assertEqual({scope["status"] for scope in report["coverage"]}, {"partial"})

    def test_missing_capture_remains_unavailable(self):
        bundle = self.seal(evidence=EvidenceStatus.UNAVAILABLE)
        report = self.readback(bundle)
        self.assertEqual((report["evidence_status"], report["exit_code"]), ("unavailable", None))
        self.assertEqual((report["event_counts"], report["sources"]), ({}, {}))
        self.assertEqual(report["coverage"], [scope.to_dict() for scope in bundle.manifest.coverage])
        self.assertEqual({scope["status"] for scope in report["coverage"]}, {"unavailable"})
        self.assertEqual(bundle.manifest.artifacts, ())

        prefix = b"Kernel boot output before the fixture supervisor\n"
        retained = self.seal(run_id="b" * 32, evidence=EvidenceStatus.UNAVAILABLE, console_bytes=prefix)
        readback = self.readback(retained)
        self.assertEqual((readback["evidence_status"], readback["exit_code"], readback["event_counts"]), ("unavailable", None, {}))
        self.assertEqual(readback["sources"], {"smoke-console": {"sha256": sha256(prefix).hexdigest(), "size_bytes": len(prefix)}})

    def test_interrupted_resource_only_bundle_keeps_only_its_sample(self):
        store = self.fixture.store
        store.reserve(smoke.RUN, **self.fixture.args, resource_capture=True)
        original = encode_qemu_resource_capture(((25, smoke.qemu_sample()),), experiment_id=smoke.RUN)
        store.stage_resources(smoke.RUN, original)
        bundle = store.publish(self.fixture.terminal(outcome=Outcome.INTERRUPTED, evidence=EvidenceStatus.PARTIAL, exit_code=None))
        report = self.readback(bundle)
        self.assertEqual(
            (report["evidence_status"], report["exit_code"], report["event_counts"]), ("partial", None, {"resource-sample": 1}),
        )
        self.assertEqual(report["sources"], {
            QEMU_RESOURCE_COLLECTOR.id: {"sha256": sha256(original).hexdigest(), "size_bytes": len(original)},
        })
        self.assertEqual(report["coverage"], [scope.to_dict() for scope in bundle.manifest.coverage])

    def test_independent_manifest_pin_is_required_before_reading_artifacts(self):
        bundle = self.seal()
        with (
            patch.object(EvidenceBundle, "verify", side_effect=AssertionError("artifact access before pin check")),
            patch.object(EvidenceBundle, "open_artifact", side_effect=AssertionError("artifact access before pin check")),
        ):
            for pin in ("0" * 64, "invalid-pin"):
                with self.subTest(pin=pin), self.assertRaises(BlackoutObservationEvidenceError):
                    verify_blackout_observations(bundle, manifest_sha256=pin)
                with self.assertRaises(BlackoutObservationEvidenceError):
                    verify_blackout_observations(bundle, manifest_sha256=pin, include_collection=True)
            with self.assertRaises(BlackoutObservationEvidenceError):
                verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256, include_collection=1)

    def test_resealed_semantically_wrong_trace_events_are_refused(self):
        bundle = self.seal()
        baseline = self.seal(run_id="b" * 32)
        historical = compare_bundles([baseline], [bundle], normalization_version=1).to_dict()
        self.assertEqual(historical["findings"], [])
        current = compare_bundles([baseline], [bundle]).to_dict()
        self.assertEqual(current["normalization_version"], 2)
        self.assertEqual(len(current["findings"]), 7)
        self.assertEqual({row["classification"] for row in current["findings"]}, {"observed-in-both"})
        self.assertEqual(prepare_bundle_replay(bundle).source_experiment_id, bundle.manifest.run.experiment_id)
        for mutation in ("locator", "payload"):
            records = [item.to_dict() for item in bundle.verify()]
            created = next(record for record in records if record["event_type"] == "file-create")
            if mutation == "locator":
                created["raw_ref"]["offset"] += 1
            else:
                created["payload"]["path"] = "/tmp/chameleon-blackout-abcd1234/other.txt"
            with self.subTest(mutation=mutation):
                resealed = self.reseal(bundle, mutation, events=records)
                self.assert_reseal_refused(resealed)
                for version in (1, 2):
                    with self.assertRaisesRegex(ComparisonError, "Blackout observation verification failed"):
                        compare_bundles([baseline], [resealed], normalization_version=version)
                with self.assertRaisesRegex(ReplayError, "Replay source Blackout observations failed verification"):
                    prepare_bundle_replay(resealed)

    def test_research_reads_refuse_omitted_deletion_before_filtering_or_inspection(self):
        original = self.seal()
        retained = [event.to_dict() for event in original.verify() if event.event_type is not EventType.FILE_DELETE]
        altered = self.reseal(original, "dropped-delete", events=retained)
        self.assertIs(altered.manifest.evidence_status, EvidenceStatus.COMPLETE)
        self.assert_reseal_refused(altered)
        api = ResearchAPI(self.fixture.root / "dropped-delete")
        event_id = retained[0]["event_id"]
        pin = altered.manifest.sha256
        for action, extra in (("verify", []), ("inspect", [event_id])):
            with self.subTest(action=action), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                code = main(["evidence", action, str(self.fixture.root / "dropped-delete"), smoke.RUN,
                             *extra, "--manifest-sha256", pin])
                self.assertEqual((code, out.getvalue()), (1, ""))
                self.assertIs(json.loads(err.getvalue())["ok"], False)
        for method, args, options in (
            (api.events, (), {"event_type": EventType.FILE_DELETE}),
            (api.event_window, (event_id,), {}),
            (api.inspect, (event_id,), {}),
        ):
            with self.subTest(method=method.__name__):
                with self.assertRaises(ResearchAPIError) as refusal:
                    method(smoke.RUN, *args, manifest_sha256=pin, **options)
                self.assertIs(refusal.exception.problem, ResearchProblem.UNAVAILABLE)

    def test_research_reads_preserve_partial_positives_and_unavailable_coverage(self):
        api = ResearchAPI(self.fixture.root)
        for run_id, status in (
            (smoke.RUN, EvidenceStatus.COMPLETE), ("b" * 32, EvidenceStatus.PARTIAL), ("c" * 32, EvidenceStatus.UNAVAILABLE),
        ):
            with self.subTest(status=status):
                bundle = self.seal(run_id=run_id, evidence=status)
                pin = bundle.manifest.sha256
                page = api.events(run_id, event_type=EventType.FILE_DELETE, manifest_sha256=pin)
                self.assertIs(page.evidence_status, status)
                scope, = page.coverage
                self.assertEqual((scope.event_type, scope.status.value), (EventType.FILE_DELETE, status.value))
                if status is EvidenceStatus.UNAVAILABLE:
                    self.assertEqual((page.matching_count, page.events), (0, ()))
                    continue
                event, = page.events
                raw = api.inspect(run_id, event.event_id, manifest_sha256=pin)
                self.assertEqual(raw.raw_ref, event.raw_ref)
                self.assertEqual(b64decode(raw.data, validate=True), bundle.inspect(event.raw_ref))

    def test_resealed_stream_or_recorded_exit_must_agree_with_original_sources(self):
        bundle = self.seal()
        framed = decode_smoke_capture(smoke.console(), artifact_id="smoke-console")
        wait = next(frame.data for frame in framed.frames if frame.stream is Stream.WAIT)
        self.assertIsNotNone(wait)
        for artifact, replacement in (("fixture-stdout", smoke.stdout().replace(b'": ', b'":', 1)), ("smoke-wait", wait + b" ")):
            with self.subTest(artifact=artifact):
                self.assert_reseal_refused(self.reseal(bundle, artifact, artifacts={artifact: replacement}))
        self.assert_reseal_refused(self.reseal(bundle, "wrong-exit", exit_code=1))

    def test_resealed_interruption_may_not_promote_or_invent_coverage(self):
        bundle = self.seal(evidence=EvidenceStatus.PARTIAL)
        coverage = [scope.to_dict() for scope in bundle.manifest.coverage]
        promoted = [coverage[0] | {"status": "complete"}, *coverage[1:]]
        promoted_all = [scope | {"status": "complete"} for scope in coverage]
        unknown = coverage + [{
            "collector_id": coverage[0]["collector_id"], "event_type": "dns-query", "status": "unsupported",
            "artifact_id": None, "window_start": None, "window_end": None,
        }]
        for name, altered in (("promoted", promoted), ("promoted-all", promoted_all), ("foreign", unknown)):
            with self.subTest(name=name):
                self.assert_reseal_refused(self.reseal(bundle, name, coverage=altered))

    def test_full_frames_and_agreed_exit_cannot_promote_interrupted_coverage(self):
        interrupted = self.seal(evidence=EvidenceStatus.PARTIAL, outcome=Outcome.INTERRUPTED)
        memo = "Collection was interrupted or finalized during recovery."
        self.assertIn(memo, interrupted.manifest.limitations)
        promoted = [scope.to_dict() | {"status": "complete"} for scope in interrupted.manifest.coverage]
        cancelled_without_memo = [text for text in interrupted.manifest.limitations if text != memo]
        for name, terminal in (
            ("interrupted-with-memo", {}),
            ("cancelled-without-memo", {"outcome": "cancelled", "limitations": cancelled_without_memo}),
        ):
            with self.subTest(name=name):
                resealed = self.reseal(interrupted, name, coverage=promoted, exit_code=0, **terminal)
                self.assertIs(resealed.manifest.evidence_status, EvidenceStatus.COMPLETE)
                with self.assertRaisesRegex(BlackoutObservationEvidenceError, "coverage contradicts"):
                    self.readback(resealed)

        already_complete = self.seal(run_id="b" * 32, outcome=Outcome.INTERRUPTED)
        self.assertNotIn(memo, already_complete.manifest.limitations)
        report = self.readback(already_complete)
        self.assertEqual((report["evidence_status"], report["exit_code"]), ("complete", 0))

    def test_bounded_prefix_with_complete_supervisor_frames_cannot_claim_exit(self):
        raw = smoke.console()
        self.assertIsNone(decode_smoke_capture(raw, artifact_id="smoke-console").problem)
        bounded = self.seal(evidence=EvidenceStatus.PARTIAL, console_bytes=raw, outcome=Outcome.FAILED, overflow=True)
        self.assertIn(
            "The retained console is a bounded prefix or has incomplete supervisor framing.", bounded.manifest.limitations,
        )
        report = self.readback(bounded)
        self.assertEqual((report["evidence_status"], report["exit_code"], report["event_counts"]), ("partial", None, _TRACE_COUNTS))
        unverified_exit = "Trace, fixture stdout and supervisor wait did not establish an agreed fixture exit."
        limitations = [text for text in bounded.manifest.limitations if text != unverified_exit]
        forged = self.reseal(bounded, "bounded-prefix-invented-exit", exit_code=0, limitations=limitations)
        with self.assertRaisesRegex(BlackoutObservationEvidenceError, "recorded Blackout exit"):
            self.readback(forged)


if __name__ == "__main__":
    unittest.main()
