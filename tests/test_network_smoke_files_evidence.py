# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from unittest.mock import patch

import test_network_smoke_store as spool_fixture
import test_paired_network_smoke_backend as paired_fixture
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus
from chameleon.events import EventType, RawReference
from chameleon.fixture_profile_report import report_fixture_profiles
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256, NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.network_smoke_evidence import (
    NETWORK_SMOKE_COLLECTORS, NETWORK_SMOKE_REQUIRED_COVERAGE, network_smoke_collection_profile,
)
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
from chameleon.paired_network_smoke_evidence import read_paired_network_smoke_provenance
from chameleon.replay import prepare_bundle_replay
from fixtures import blackout_smoke_supervisor as supervisor
from test_fixture_receipts import network


_PATH = b"/tmp/chameleon-network-abcdefgh/activity.txt"
_TRACE_ARTIFACT = "network-smoke-trace"
_EXEC = (
    b'72 1760001000.000000 execve("/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", '
    b'"/fixture/network_smoke_files.py"], NULL) = 0\n'
)
_OPEN = (
    b'72 1760001000.001000 openat(AT_FDCWD, "' + _PATH
    + b'", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 3<' + _PATH + b'>\n'
)
_WRITE = b'72 1760001000.002000 write(3<' + _PATH + b'>, "chameleon network fixture\\n", 26) = 26\n'
_CLOSE = b'72 1760001000.003000 close(3<' + _PATH + b'>) = 0\n'
_UNLINK = b'72 1760001000.004000 unlink("' + _PATH + b'") = 0\n'
_FILE_RECORDS = {
    EventType.FILE_CREATE: _OPEN,
    EventType.FILE_MODIFY: _WRITE,
    EventType.FILE_DELETE: _UNLINK,
}


def _transcript(fixture_exit=1, *, include_unlink=True, directory=b"abcdefgh"):
    terminal = b"72 1760001000.010000 +++ exited with %d +++\n" % fixture_exit
    trace = _EXEC + _OPEN + _WRITE + _CLOSE + (_UNLINK if include_unlink else b"") + terminal
    trace = trace.replace(_PATH, _PATH.replace(b"abcdefgh", directory))
    if fixture_exit:
        _, _, stdout = spool_fixture.transcript(fixture_exit)
    else:
        stdout = (
            network("dns_reply", outcome="observed", rcode=0)
            + network("http_reply", outcome="observed", status_code=200)
            + network("fixture_completed", exit_code=0)
        )
    capture = supervisor._Capture(outcome="exited", returncode=fixture_exit)
    capture.trace.append(trace)
    capture.stdout.append(stdout)
    output = BytesIO()
    supervisor._emit(output, capture, prefix=supervisor._NETWORK_PREFIX)
    return output.getvalue(), trace, stdout, terminal


class NetworkSmokeFilesEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = spool_fixture.NetworkSmokeStoreTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def seal(self, fixture_sha256, raw, *, run_id="a" * 32, interrupted=False, outcome=Outcome.COMPLETED):
        fixture = self.fixture
        spec = replace(fixture.spec, fixture_sha256=fixture_sha256)
        fixture.store.reserve(run_id, **(fixture.reservation | {"spec": spec}))
        staged = fixture.store.stage_capture(run_id, spool_fixture.result(raw), interrupted=interrupted)
        reopened = NetworkSmokeEvidenceStore(fixture.root)
        self.assertEqual(reopened.observation(run_id), staged)
        record = fixture.terminal(run_id=run_id, spec=spec, outcome=outcome, exit_code=staged.exit_code,
                                  evidence=staged.evidence_status)
        return reopened.publish(record), spec

    def assert_file_references(self, bundle, trace, expected_kinds):
        file_events = [event for event in bundle.verify() if event.event_type in _FILE_RECORDS]
        self.assertEqual([event.event_type for event in file_events], expected_kinds)
        for event in file_events:
            line = _FILE_RECORDS[event.event_type]
            self.assertEqual(event.raw_ref, RawReference(_TRACE_ARTIFACT, trace.index(line), len(line)))
            self.assertEqual(bundle.inspect(event.raw_ref), line)
            self.assertEqual((event.payload.pid, event.payload.path), (72, _PATH.decode("ascii")))
            self.assertEqual((event.collector.id, event.collector.version), ("network-smoke-strace", "2"))

    def test_seals_complete_v2_filesystem_and_exit_evidence_with_original_bytes(self):
        raw, trace, stdout, terminal = _transcript()
        bundle, spec = self.seal(NETWORK_SMOKE_FILES_FIXTURE_SHA256, raw)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.COMPLETE)
        self.assertEqual(bundle.manifest.exit_code, 1)
        self.assertEqual(prepare_bundle_replay(bundle).run_spec(), spec)
        self.assertEqual(bundle.manifest.run.to_dict()["fixture"]["sha256"], NETWORK_SMOKE_FILES_FIXTURE_SHA256)
        self.assert_file_references(bundle, trace, list(_FILE_RECORDS))
        events = bundle.verify()
        self.assertEqual([event.event_type for event in events], [
            EventType.PROCESS_START, *_FILE_RECORDS, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT,
        ])
        self.assertEqual(events[0].raw_ref, RawReference(_TRACE_ARTIFACT, 0, len(_EXEC)))
        self.assertEqual(bundle.inspect(events[0].raw_ref), _EXEC)
        self.assertEqual(events[-2].raw_ref, events[-1].raw_ref)
        self.assertEqual(bundle.inspect(events[-1].raw_ref), terminal)
        self.assertEqual(events[-1].payload.exit_code, 1)
        for name, expected in (("fixture-stdout", stdout), (_TRACE_ARTIFACT, trace), ("network-smoke-console", raw)):
            self.assertEqual(bundle.inspect(RawReference(name, 0, len(expected))), expected)
        self.assertEqual({scope.event_type for scope in bundle.manifest.coverage}, {
            EventType.PROCESS_START, EventType.PROCESS_EXIT, *_FILE_RECORDS,
        })
        self.assertTrue(all(scope.status is CoverageStatus.COMPLETE for scope in bundle.manifest.coverage))

    def test_missing_delete_and_interruption_do_not_create_complete_coverage(self):
        for run_id, include_unlink, interrupted in (("b" * 32, False, False), ("c" * 32, True, True)):
            with self.subTest(include_unlink=include_unlink, interrupted=interrupted):
                raw, trace, _, _ = _transcript(include_unlink=include_unlink)
                bundle, _ = self.seal(NETWORK_SMOKE_FILES_FIXTURE_SHA256, raw, run_id=run_id,
                                      interrupted=interrupted, outcome=Outcome.CANCELLED)
                self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
                self.assert_file_references(bundle, trace, list(_FILE_RECORDS) if include_unlink else [
                    EventType.FILE_CREATE, EventType.FILE_MODIFY,
                ])
                coverage = {scope.event_type: scope.status for scope in bundle.manifest.coverage}
                self.assertNotIn(CoverageStatus.COMPLETE, coverage.values())
                self.assertIs(coverage[EventType.FILE_DELETE],
                              CoverageStatus.PARTIAL if include_unlink else CoverageStatus.UNAVAILABLE)

    def test_legacy_coverage_is_unchanged_and_reports_refuse_cross_version_cohorts(self):
        raw, _, _ = spool_fixture.transcript(1)
        legacy, old_spec = self.seal(NETWORK_SMOKE_FIXTURE_SHA256, raw, run_id="d" * 32)
        current, _ = self.seal(NETWORK_SMOKE_FILES_FIXTURE_SHA256, _transcript()[0], run_id="e" * 32)
        profile = network_smoke_collection_profile(NETWORK_SMOKE_FIXTURE_SHA256)
        self.assertEqual(profile.collectors, NETWORK_SMOKE_COLLECTORS)
        self.assertEqual(profile.required_coverage, NETWORK_SMOKE_REQUIRED_COVERAGE)
        self.assertEqual(legacy.manifest.run.required_coverage, NETWORK_SMOKE_REQUIRED_COVERAGE)
        self.assertEqual(prepare_bundle_replay(legacy).run_spec(), old_spec)
        self.assertIs(legacy.manifest.evidence_status, EvidenceStatus.COMPLETE)
        self.assertEqual([event.event_type for event in legacy.verify()], [
            EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT,
        ])
        for method in (compare_bundles, report_fixture_profiles):
            with self.subTest(method=method.__name__), self.assertRaises(ComparisonError):
                method([legacy], [current])

    def test_strict_comparison_verifies_resealed_filesystem_locators_against_original_trace(self):
        baseline, _ = self.seal(NETWORK_SMOKE_FILES_FIXTURE_SHA256, _transcript()[0])
        run_id = "7" * 32
        writer = EvidenceWriter(self.fixture.root, baseline.manifest.run.to_dict() | {"experiment_id": run_id})
        for artifact in baseline.manifest.artifacts:
            payload = baseline.inspect(RawReference(artifact.artifact_id, 0, artifact.size_bytes))
            writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(payload))
        for event in baseline.verify():
            record = event.to_dict() | {"experiment_id": run_id}
            if event.event_type is EventType.FILE_MODIFY:
                record["raw_ref"] = event.raw_ref.to_dict() | {"offset": event.raw_ref.offset + 1}
            writer.add_event(record)
        writer.seal(
            ended_at=baseline.manifest.ended_at, outcome="completed", exit_code=1, cleanup="verified",
            coverage=[item.to_dict() for item in baseline.manifest.coverage], limitations=list(baseline.manifest.limitations),
        )
        forged = EvidenceBundle.open(self.fixture.root, run_id)
        forged.verify()
        with self.assertRaisesRegex(ComparisonError, "Trace verification failed"):
            compare_bundles([baseline], [forged])

    def test_matching_v2_runs_keep_separate_raw_paths_and_missing_delete_is_indeterminate(self):
        baseline, _ = self.seal(NETWORK_SMOKE_FILES_FIXTURE_SHA256, _transcript()[0], run_id="1" * 32)
        candidate, _ = self.seal(NETWORK_SMOKE_FILES_FIXTURE_SHA256, _transcript(directory=b"ijklmno1")[0],
                                 run_id="2" * 32)
        comparison = compare_bundles([baseline], [candidate]).to_dict()
        kinds = {event.value for event in _FILE_RECORDS}
        files = [finding for finding in comparison["findings"] if finding["event_type"] in kinds]
        self.assertEqual(len(files), 3)
        self.assertEqual({finding["event_type"] for finding in files}, kinds)
        for finding in files:
            self.assertEqual(finding["classification"], "observed-in-both")
            for side, bundle, directory in (("baseline", baseline, b"abcdefgh"), ("candidate", candidate, b"ijklmno1")):
                reference, = finding[side]["runs"][0]["references"]
                raw = bundle.inspect(RawReference.from_mapping(reference["raw_ref"]))
                self.assertIn(_PATH.replace(b"abcdefgh", directory), raw)

        descriptive = report_fixture_profiles([baseline], [candidate])
        self.assertEqual(descriptive["fixture"]["sha256"], NETWORK_SMOKE_FILES_FIXTURE_SHA256)
        references = descriptive["baseline"]["runs"][0]["trace"]["references"]
        described_files = [entry for entry in references if entry["event_type"] in kinds]
        self.assertEqual([entry["event_type"] for entry in described_files], [kind.value for kind in _FILE_RECORDS])
        for entry in described_files:
            raw = baseline.inspect(RawReference.from_mapping(entry["raw_ref"]))
            self.assertEqual(raw, _FILE_RECORDS[EventType(entry["event_type"])])
        partial_raw, _, _, _ = _transcript(include_unlink=False, directory=b"ijklmno1")
        partial, _ = self.seal(NETWORK_SMOKE_FILES_FIXTURE_SHA256, partial_raw, run_id="3" * 32, outcome=Outcome.CANCELLED)
        comparison = compare_bundles([baseline], [partial]).to_dict()
        removed, = (finding for finding in comparison["findings"] if finding["event_type"] == "file-delete")
        self.assertEqual(removed["classification"], "indeterminate")
        self.assertEqual(removed["candidate"]["observed_absence_runs"], 0)

    def test_paired_session_selects_the_profile_of_the_reenrolled_analysis_image(self):
        scenario = paired_fixture.PairedNetworkSmokeBackendTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        previous_digest = scenario.lab.sha256
        pair = scenario.fixture
        analysis = pair.analysis
        archive_sha256 = sha256(b"synthetic paired v2 analysis image").hexdigest()
        image = replace(analysis.image, fixture_sha256=NETWORK_SMOKE_FILES_FIXTURE_SHA256, archive_sha256=archive_sha256)
        path_policy = replace(analysis.boot_policy, initrd=replace(analysis.boot_policy.initrd, sha256=archive_sha256))
        boot = replace(analysis.boot, initrd=replace(analysis.boot.initrd, sha256=archive_sha256))
        pair.analysis = replace(analysis, image=image, boot=boot, boot_policy=path_policy)
        pair.a_paused = replace(pair.a_paused, enrollment=pair.analysis, boot=boot)
        scenario.paused[paired_fixture.ANALYSIS] = pair.a_paused
        scenario.lab = replace(scenario.lab, analysis=replace(scenario.lab.analysis, image=image, boot=path_policy),
                               simulator=replace(scenario.lab.simulator, peer_boot=path_policy))
        self.assertNotEqual(scenario.lab.sha256, previous_digest)

        raw, trace, _, _ = _transcript(0)
        capture = paired_fixture._ScriptedRole.capture_admitted

        def capture_with_files(role, budget, paused):
            original = capture(role, budget, paused)
            return replace(original, data=raw, size_bytes=len(raw))

        with patch.object(paired_fixture._ScriptedRole, "capture_admitted", new=capture_with_files):
            run = scenario.session().run()
        self.assertEqual(run.spec.fixture_sha256, NETWORK_SMOKE_FILES_FIXTURE_SHA256)
        self.assertEqual((run.outcome, run.exit_code, run.cleanup, run.evidence, run.pending),
                         (Outcome.COMPLETED, 0, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, False))
        bundle = scenario.bundle()
        self.assertEqual(read_paired_network_smoke_provenance(bundle).analysis_image, image)
        self.assertEqual(prepare_bundle_replay(bundle).run_spec(), run.spec)
        self.assert_file_references(bundle, trace, list(_FILE_RECORDS))


if __name__ == "__main__":
    unittest.main()
