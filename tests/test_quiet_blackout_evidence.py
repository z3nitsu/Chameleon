# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify quiet Blackout evidence with synthetic guest records and the real store."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import unittest

from chameleon.__main__ import main
from chameleon.blackout_observation_evidence import BlackoutObservationEvidenceError, verify_blackout_observations
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageRecord, CoverageStatus
from chameleon.events import ClockBasis, EventType, ObservationTime
from chameleon.qemu_resource_capture import encode_qemu_resource_capture
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.resource_qualification import verify_qemu_resources
from chameleon.smoke_backend import smoke_replay_lifecycle, smoke_replay_resources, smoke_run_spec
from fixtures import blackout_smoke_supervisor as supervisor
import test_smoke_evidence as smoke


_RUN = "c" * 32
_QUIET = "blackout-quiet"
_DIGEST = "b9f506d5e8bf37c81e88fd1afd482df27f989582dc532ab8530f65f0ead0932c"
_COLLECTOR = "blackout-quiet-strace"
_TRACE = "smoke-trace"
_RECEIPT = b'{"event":"parent_completed","exit_code":0,"fixture_id":"blackout-quiet","schema_version":1,"source":"fixture"}\n'
_FILE_KINDS = (EventType.FILE_CREATE, EventType.FILE_DELETE, EventType.FILE_MODIFY)
_POSITIVE_COUNTS = {"process-start": 1, "process-exit": 1}


def _line(body: bytes, microsecond: int) -> bytes:
    return f"250   1796742000.{microsecond:06} ".encode("ascii") + body + b"\n"


_START = _line(b'execve("/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", "/fixture/blackout_quiet.py"], []) = 0', 1)
_OPEN = _line(b'openat(AT_FDCWD</>, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache>', 2)
_MUTATION = _line(b'unlink("/tmp/quiet-unexpected") = 0', 3)
_QUOTED = json.dumps(_RECEIPT.decode("ascii")).encode("ascii")
_LENGTH = str(len(_RECEIPT)).encode("ascii")
_WRITE = _line(b"write(1<pipe:[617]>, " + _QUOTED + b", " + _LENGTH + b") = " + _LENGTH, 4)
_EXIT = _line(b"exit_group(0) = ?", 5)
_TERMINAL = _line(b"+++ exited with 0 +++", 6)
_CLEAN = _START + _OPEN + _WRITE + _EXIT + _TERMINAL
_CONFLICTING = _START + _OPEN + _MUTATION + _WRITE + _EXIT + _TERMINAL


def _console(trace: bytes) -> bytes:
    capture = supervisor._Capture(outcome="exited", returncode=0)
    capture.stdout.append(_RECEIPT)
    capture.trace.append(trace)
    console = BytesIO()
    supervisor._emit(console, capture)
    return console.getvalue()


def _complete_coverage(kind: EventType) -> CoverageRecord:
    first = ObservationTime("guest-strace", ClockBasis.UTC, "2026-12-08T15:00:00.000001+00:00")
    end = ObservationTime("guest-strace", ClockBasis.UTC, "2026-12-08T15:00:00.000007+00:00")
    return CoverageRecord(_COLLECTOR, kind, CoverageStatus.COMPLETE, first, end, _TRACE)


class QuietBlackoutEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = smoke.SmokeEvidenceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.spec = smoke_run_spec(self.fixture.world, fixture_id=_QUIET)

    def seal(
        self, *, run_id=_RUN, trace=_CLEAN, interrupted=False, resources=False,
        outcome=Outcome.COMPLETED, evidence=EvidenceStatus.COMPLETE, exit_code=0,
    ):
        store = self.fixture.store
        store.reserve(run_id, **(self.fixture.args | {"spec": self.spec}), resource_capture=resources)
        if resources:
            store.stage_resources(run_id, encode_qemu_resource_capture(((25, smoke.qemu_sample()),), experiment_id=run_id))
        observed = store.stage_capture(run_id, smoke.capture(_console(trace)), interrupted=interrupted)
        self.assertIs(observed.evidence_status, evidence)
        record = self.fixture.terminal(run_id=run_id, spec=self.spec, outcome=outcome, evidence=evidence, exit_code=exit_code)
        store.publish(record)
        return EvidenceBundle.open(self.fixture.root, run_id)

    def verify(self, bundle):
        return verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256)

    def reseal(self, original, root, *, metadata, **terminal):
        root.mkdir(exist_ok=True)
        manifest = original.manifest
        writer = EvidenceWriter(root, metadata)
        for artifact in manifest.artifacts:
            with original.open_artifact(artifact.artifact_id) as source:
                writer.add_artifact(artifact.artifact_id, artifact.collector_id, source)
        events = original.verify()
        for event in events:
            writer.add_event(event.to_dict())
        recorded = {
            "ended_at": manifest.ended_at, "outcome": manifest.outcome.value, "exit_code": manifest.exit_code,
            "cleanup": manifest.cleanup.value, "coverage": [scope.to_dict() for scope in manifest.coverage],
            "limitations": list(manifest.limitations),
        }
        writer.seal(**(recorded | terminal))
        resealed = EvidenceBundle.open(root, manifest.run.experiment_id)
        self.assertEqual(resealed.verify(), events)
        return resealed

    def test_complete_report_has_only_root_events_and_three_scoped_absences(self):
        source = Path(supervisor.__file__).with_name("blackout_quiet.py").read_bytes()
        self.assertEqual(self.spec.fixture_sha256, _DIGEST)
        self.assertEqual(sha256(source).hexdigest(), _DIGEST)
        self.assertIn(_RECEIPT.rstrip(b"\n"), source)

        bundle = self.seal()
        report = self.verify(bundle)
        self.assertEqual((report["evidence_status"], report["exit_code"], report["event_counts"]), ("complete", 0, _POSITIVE_COUNTS))
        scopes = _FILE_KINDS + (EventType.PROCESS_EXIT, EventType.PROCESS_START)
        self.assertEqual(bundle.manifest.coverage, tuple(_complete_coverage(kind) for kind in scopes))
        self.assertEqual(report["observed_absence"], [_complete_coverage(kind).to_dict() for kind in _FILE_KINDS])
        self.assertEqual(report["sources"]["fixture-stdout"]["sha256"], sha256(_RECEIPT).hexdigest())
        self.assertEqual(report["sources"][_TRACE], {"sha256": sha256(_CLEAN).hexdigest(), "size_bytes": len(_CLEAN)})
        start, exit_event = bundle.verify()
        self.assertEqual((start.raw_ref.offset, exit_event.raw_ref.offset), (0, len(_CLEAN) - len(_TERMINAL)))
        self.assertEqual((bundle.inspect(start.raw_ref), bundle.inspect(exit_event.raw_ref)), (_START, _TERMINAL))

        plan = prepare_bundle_replay(bundle)
        self.assertEqual((plan.source_experiment_id, plan.run_spec(), plan.required_coverage),
                         (_RUN, self.spec, bundle.manifest.run.required_coverage))
        self.assertFalse(smoke_replay_resources(plan))
        self.assertFalse(smoke_replay_lifecycle(plan))

    def test_timeline_absences_follow_verified_scopes_independently_of_pagination(self):
        bundle = self.seal(resources=True)
        pin = bundle.manifest.sha256
        api = ResearchAPI(self.fixture.root)
        expected = self.verify(bundle)["observed_absence"]
        for offset in (0, 1, 3):
            page = api.events(_RUN, after=offset, limit=1, manifest_sha256=pin)
            self.assertEqual(page.to_dict()["observed_absence"], expected)
            self.assertEqual(len(page.events), int(offset < 3))
        for kind in _FILE_KINDS:
            page = api.events(_RUN, event_type=kind, collector_id=_COLLECTOR, manifest_sha256=pin)
            self.assertEqual((page.events, page.matching_count), ((), 0))
            self.assertEqual(page.observed_absence, (_complete_coverage(kind),))
            self.assertEqual(page.coverage, page.observed_absence)
        for filters in ({"collector_id": "host-qemu-stat"}, {"event_type": "process-exit"},
                        {"event_type": "file-delete", "collector_id": "missing"}):
            page = api.events(_RUN, manifest_sha256=pin, **filters)
            self.assertEqual(page.observed_absence, ())
        with self.assertRaises(ResearchAPIError) as refusal:
            api.events(_RUN, event_type="file-create", manifest_sha256="0" * 64)
        self.assertIs(refusal.exception.problem, ResearchProblem.INCOMPATIBLE)

    def test_optional_resource_sample_keeps_quiet_absences_and_replay_policy(self):
        bundle = self.seal(resources=True)
        report = self.verify(bundle)
        self.assertEqual(report["event_counts"], _POSITIVE_COUNTS | {"resource-sample": 1})
        self.assertEqual(report["observed_absence"], [_complete_coverage(kind).to_dict() for kind in _FILE_KINDS])
        self.assertTrue(smoke_replay_resources(prepare_bundle_replay(bundle)))
        resource = verify_qemu_resources(bundle, manifest_sha256=bundle.manifest.sha256)
        analysis = resource["resources"]["analysis"]
        self.assertEqual((analysis["status"], analysis["sample_count"]), ("sampled", 1))

    def test_partial_collection_or_conflicting_mutation_does_not_promote_absence(self):
        for run_id, trace, interrupted, outcome, exit_code, counts in (
            ("d" * 32, _CLEAN[:-1], False, Outcome.FAILED, None, {"process-start": 1}),
            ("e" * 32, _CLEAN, True, Outcome.CANCELLED, None, _POSITIVE_COUNTS),
            ("f" * 32, _CONFLICTING, False, Outcome.FAILED, 0, _POSITIVE_COUNTS),
        ):
            with self.subTest(outcome=outcome, trace=trace[-24:], interrupted=interrupted):
                bundle = self.seal(run_id=run_id, trace=trace, interrupted=interrupted, outcome=outcome,
                                   evidence=EvidenceStatus.PARTIAL, exit_code=exit_code)
                report = self.verify(bundle)
                self.assertEqual((report["evidence_status"], report["exit_code"]), ("partial", exit_code))
                self.assertEqual((report["observed_absence"], report["event_counts"]), ([], counts))
                page = ResearchAPI(self.fixture.root).events(run_id, event_type="file-delete")
                self.assertEqual((page.events, page.observed_absence), ((), ()))
                self.assertEqual([scope.status for scope in bundle.manifest.coverage if scope.event_type in _FILE_KINDS],
                                 [CoverageStatus.UNAVAILABLE] * 3)
                with self.assertRaises(ReplayError):
                    prepare_bundle_replay(bundle)

    def test_resealed_coverage_cannot_hide_a_conflicting_mutation(self):
        original = self.seal(trace=_CONFLICTING, outcome=Outcome.FAILED, evidence=EvidenceStatus.PARTIAL)
        manifest = original.manifest
        forged = self.reseal(
            original, self.fixture.root / "resealed", metadata=manifest.run.to_dict(), outcome=Outcome.COMPLETED.value,
            coverage=[_complete_coverage(scope.event_type).to_dict() for scope in manifest.coverage],
            limitations=[item for item in manifest.limitations if item != "Collection was interrupted or finalized during recovery."],
        )
        self.assertIs(forged.manifest.evidence_status, EvidenceStatus.COMPLETE)
        with self.assertRaisesRegex(BlackoutObservationEvidenceError, "coverage differs"):
            self.verify(forged)
        with self.assertRaises(ResearchAPIError) as refusal:
            ResearchAPI(self.fixture.root / "resealed").events(
                _RUN, event_type="file-delete", manifest_sha256=forged.manifest.sha256,
            )
        self.assertIs(refusal.exception.problem, ResearchProblem.UNAVAILABLE)
        with self.assertRaisesRegex(ReplayError, "observations failed verification"):
            prepare_bundle_replay(forged)

    def test_structurally_valid_altered_quiet_profiles_fail_semantic_entry_points(self):
        originals = (self.seal(), self.seal(run_id="d" * 32))
        compare_bundles(originals[:1], originals[1:])
        for alteration in ("extra-collector", "foreign-fixture"):
            with self.subTest(alteration=alteration):
                root = self.fixture.root / alteration
                resealed = []
                for original in originals:
                    metadata = original.manifest.run.to_dict()
                    if alteration == "extra-collector":
                        metadata["collectors"] = [*metadata["collectors"], {"id": "generic-extra", "version": "1"}]
                    else:
                        metadata["fixture"] = {"id": "foreign-fixture", "sha256": "1" * 64}
                    bundle = self.reseal(original, root, metadata=metadata)
                    self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.COMPLETE)
                    self.assertEqual(bundle.manifest.coverage, original.manifest.coverage)
                    resealed.append(bundle)

                with self.assertRaisesRegex(ComparisonError, "Blackout observation verification failed"):
                    compare_bundles(resealed[:1], resealed[1:])

                api = ResearchAPI(root)
                for bundle in resealed:
                    with self.assertRaisesRegex(ReplayError, "Blackout observations failed verification"):
                        prepare_bundle_replay(bundle)
                    with self.assertRaises(ResearchAPIError) as refusal:
                        api.events(bundle.manifest.run.experiment_id)
                    self.assertIs(refusal.exception.problem, ResearchProblem.UNAVAILABLE)

    def test_cli_exposes_absence_only_for_the_quiet_profile(self):
        quiet = self.seal()
        store = self.fixture.store
        store.reserve(smoke.RUN, **self.fixture.args)
        store.stage_capture(smoke.RUN, smoke.capture(smoke.console()))
        legacy = store.publish(self.fixture.terminal())
        for bundle in (quiet, legacy):
            manifest = bundle.manifest
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                status = main(["evidence", "verify-blackout-observations", str(self.fixture.root), manifest.run.experiment_id,
                               "--manifest-sha256", manifest.sha256])
            self.assertEqual((status, stderr.getvalue()), (0, ""))
            report = json.loads(stdout.getvalue())
            self.assertIs(report["ok"], True)
            self.assertEqual("observed_absence" in report, manifest.run.fixture_id == _QUIET)
            page = ResearchAPI(self.fixture.root).events(manifest.run.experiment_id, manifest_sha256=manifest.sha256)
            self.assertEqual(page.to_dict()["observed_absence"], report.get("observed_absence", []))


if __name__ == "__main__":
    unittest.main()
