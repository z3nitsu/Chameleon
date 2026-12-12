# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise immutable HTTP stage and replay artifacts with synthetic guest bytes."""

from base64 import b64encode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import network_smoke_store as storage, smoke_evidence
from chameleon.__main__ import main
from chameleon.collection import ingest_http_log
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.comparison_verification import ReportVerificationError, verify_comparison_report
from chameleon.config import decode_json_object
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import MAX_EVENT_BYTES, CoverageRecord, CoverageStatus, EvidenceError, canonical_json
from chameleon.events import EventType, RawReference
from chameleon.fixture_receipts import FixtureId
from chameleon.http_log import HTTP_LOG_COLLECTOR
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.paired_dns_capture_evidence import PAIRED_TRANSPORT_PCAP_COLLECTOR
from chameleon.paired_http_console import encode_http_console_row, encode_http_console_source
from chameleon.paired_http_evidence import (
    PAIRED_HTTP_CONSOLE_ARTIFACT, PAIRED_HTTP_INDEX, PAIRED_HTTP_LOG_ARTIFACT, PairedHttpEvidence,
)
from chameleon.paired_network_smoke_evidence import PairedNetworkSmokeProvenance, PairedNetworkSmokeRole
from chameleon.pcap import PCAP_COLLECTOR
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.worlds import validate_world
from test_http_log import LINE
from test_network_smoke_definition import BOOT as ANALYSIS_BOOT, PAIRED_IMAGE, PEER as ANALYSIS_PEER, inputs
from test_network_smoke_evidence import result, transcript
from test_network_smoke_store import DEPLOYMENT, RUN
from test_paired_dns_capture_evidence import NAMESPACE, SOCKET, capture, envelope
from test_simulator_paired_console import link_frame, ready_frame
from test_simulator_paired_definition import BOOT, BOOT_POLICY, IMAGE, PEER, bind


_CANDIDATE = "d" * 32


def _read_artifact(bundle, artifact):
    return b"".join(
        bundle.inspect(RawReference(artifact.artifact_id, offset, min(MAX_EVENT_BYTES, artifact.size_bytes - offset)))
        for offset in range(0, artifact.size_bytes, MAX_EVENT_BYTES)
    )


class PairedHttpStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store = storage.NetworkSmokeEvidenceStore(self.root)
        self.stage = self.root / ".network-smoke" / RUN / "paired-http.stage"
        analysis, _ = inputs(paired=True)
        self.paired = PairedNetworkSmokeProvenance(
            deployment_sha256=DEPLOYMENT, pair_enrollment_sha256="3" * 64,
            analysis=PairedNetworkSmokeRole.from_binding(analysis, ANALYSIS_BOOT),
            simulator=PairedNetworkSmokeRole.from_binding(bind(), BOOT_POLICY),
            analysis_image=PAIRED_IMAGE, analysis_peer=ANALYSIS_PEER, simulator_image=IMAGE,
            simulator_boot=BOOT, simulator_peer=PEER,
        )
        world = self.paired.simulator_boot.world
        self.spec = RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FIXTURE_SHA256, world.sha256, world.timeout_seconds)
        self.reservation = {
            "spec": self.spec, "world": world, "lab_binding_sha256": DEPLOYMENT, "vm_uuid": analysis.domain_uuid,
            "snapshot_name": analysis.snapshot_name, "baseline_sha256": analysis.snapshot_xml_sha256,
            "paired": self.paired, "capture_http": True,
        }
        self.prefix = b"boot chatter\n" + link_frame() + encode_http_console_source(BOOT) + ready_frame()
        self.evidence = self._evidence(self.prefix + encode_http_console_row(LINE, offset=0))

    def _reserve(self, *, run_id=RUN, **changes):
        self.store.reserve(run_id, **(self.reservation | changes))

    def _prepare(self, *, run_id=RUN, analysis=True, **changes):
        self._reserve(run_id=run_id, **changes)
        self.store.stage_simulator_readiness(run_id, self.prefix)
        if analysis:
            self.store.stage_capture(run_id, result(transcript(0)[0]))

    def _publish_http_run(self, run_id, *, retain_capture=True):
        self._prepare(run_id=run_id)
        if retain_capture:
            evidence = self._evidence(self.prefix + encode_http_console_row(LINE, offset=0), run_id=run_id)
            self.store.stage_http_capture(run_id, evidence)
        return self.store.publish(self._terminal(run_id=run_id))

    def _evidence(self, console, *, run_id=RUN, prefix=None):
        return PairedHttpEvidence.from_capture(
            run_id=run_id, provenance=self.paired, startup_prefix=self.prefix if prefix is None else prefix,
            capture=ConsoleCaptureResult(console, CaptureEnd.EOF, len(console), LogIdentity(1, 2)),
        )

    def _terminal(self, **changes):
        return replace(RunRecord(
            RUN, "paired-analysis-lab", DEPLOYMENT, self.spec, "2026-12-08T00:00:00Z", "2026-12-08T00:00:02Z",
            Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, True, True,
        ), **changes)

    @staticmethod
    def _http_coverage(bundle):
        return tuple(record for record in bundle.manifest.coverage if record.collector_id == HTTP_LOG_COLLECTOR.id)

    @staticmethod
    def _http_artifacts(bundle):
        return {record.artifact_id: record for record in bundle.manifest.artifacts if record.collector_id == HTTP_LOG_COLLECTOR.id}

    def test_http_only_reservation_publishes_exact_artifacts_and_replays_positive_events(self):
        self._prepare()
        console = self.prefix + b"chatter\n" * 4200 + encode_http_console_row(LINE, offset=0)
        evidence = self._evidence(console)
        self.store.stage_http_capture(RUN, evidence)
        reservation = decode_json_object((self.stage.parent / "reservation.json").read_bytes())
        self.assertEqual(reservation["schema_version"], 5)
        self.assertIs(reservation["http_access"], True)
        self.assertNotIn("dns_scope", reservation)
        self.assertNotIn("include_tcp", reservation)
        self.assertTrue(len(console) > MAX_EVENT_BYTES)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        terminal = self._terminal()
        self.assertIsNone(reopened.publish_terminal(terminal, Budget(RUN, monotonic() + 5)))
        bundle = reopened.publish(terminal)
        plan = prepare_bundle_replay(bundle)
        self.assertEqual(plan.run_spec(), self.spec)
        self.assertIn((HTTP_LOG_COLLECTOR.id, HTTP_LOG_COLLECTOR.version), plan.collectors)
        self.assertNotIn(PCAP_COLLECTOR.id, dict(plan.collectors))
        self.assertNotIn(HTTP_LOG_COLLECTOR.id, {source for source, _ in plan.required_coverage})
        self.assertEqual(storage.read_paired_http_evidence(bundle), evidence)
        expected = {
            PAIRED_HTTP_CONSOLE_ARTIFACT: console, PAIRED_HTTP_INDEX: evidence.index_bytes, PAIRED_HTTP_LOG_ARTIFACT: LINE,
        }
        artifacts = self._http_artifacts(bundle)
        self.assertEqual(artifacts.keys(), expected.keys())
        for name, raw in expected.items():
            with self.subTest(name=name):
                self.assertEqual(artifacts[name].sha256, sha256(raw).hexdigest())
                self.assertEqual(_read_artifact(bundle, artifacts[name]), raw)
        events = tuple(event for event in bundle.verify() if event.collector == HTTP_LOG_COLLECTOR)
        coverage = self._http_coverage(bundle)
        self.assertEqual(events, evidence.normalize().events)
        self.assertEqual([event.event_type for event in events], [EventType.HTTP_REQUEST, EventType.HTTP_RESPONSE])
        for item, event in zip(coverage, events, strict=True):
            self.assertIs(item.status, CoverageStatus.PARTIAL)
            self.assertEqual(item.artifact_id, PAIRED_HTTP_LOG_ARTIFACT)
            self.assertEqual(item.event_type, event.event_type)
            self.assertEqual(bundle.inspect(event.raw_ref), LINE)
        reopened.stage_http_capture(RUN, evidence)

    def test_selected_but_unstaged_has_unavailable_coverage_and_stays_immutable(self):
        self._prepare()
        bundle = self.store.publish(self._terminal())
        self.assertEqual(self._http_artifacts(bundle), {})
        self.assertEqual([item.status for item in self._http_coverage(bundle)], [CoverageStatus.UNAVAILABLE] * 2)
        self.assertTrue(any("no console export was committed" in item for item in bundle.manifest.limitations))
        with self.assertRaisesRegex(EvidenceError, "after paired evidence publication"):
            self.store.stage_http_capture(RUN, self.evidence)
        with self.assertRaisesRegex(EvidenceError, "lacks the three reviewed"):
            storage.read_paired_http_evidence(bundle)

    def test_empty_export_keeps_source_artifacts_without_negative_evidence(self):
        self._prepare()
        empty = self._evidence(self.prefix)
        self.store.stage_http_capture(RUN, empty)
        bundle = self.store.publish(self._terminal())
        self.assertEqual(storage.read_paired_http_evidence(bundle), empty)
        self.assertEqual(self._http_artifacts(bundle)[PAIRED_HTTP_LOG_ARTIFACT].size_bytes, 0)
        self.assertEqual([item.status for item in self._http_coverage(bundle)], [CoverageStatus.UNAVAILABLE] * 2)
        self.assertFalse(any(event.collector == HTTP_LOG_COLLECTOR for event in bundle.verify()))

    def test_combined_v5_reservation_distinguishes_packet_and_http_coverage(self):
        scope = (NAMESPACE, SOCKET.ifindex)
        self._prepare(dns_scope=scope, include_tcp=True)
        dns = envelope(capture(), run_id=RUN, include_tcp=True)
        self.store.stage_dns_capture(RUN, dns)
        self.store.stage_http_capture(RUN, self.evidence)
        reservation = decode_json_object((self.stage.parent / "reservation.json").read_bytes())
        self.assertEqual(reservation["schema_version"], 5)
        self.assertIs(reservation["include_tcp"], True)
        self.assertEqual(reservation["dns_scope"]["ifindex"], SOCKET.ifindex)
        bundle = storage.NetworkSmokeEvidenceStore(self.root).publish(self._terminal())
        self.assertEqual(dict(bundle.manifest.run.collectors)[PCAP_COLLECTOR.id], PAIRED_TRANSPORT_PCAP_COLLECTOR.version)
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle, expected_scope=scope, include_tcp=True), dns)
        self.assertEqual(storage.read_paired_http_evidence(bundle), self.evidence)
        self.assertEqual([item.status for item in self._http_coverage(bundle)], [CoverageStatus.PARTIAL] * 2)
        self.assertTrue(all(item.status is CoverageStatus.UNAVAILABLE for item in bundle.manifest.coverage
                            if item.collector_id == PCAP_COLLECTOR.id))

    def test_stage_requires_same_run_previously_committed_startup_and_selected_profile(self):
        self._reserve()
        with self.assertRaisesRegex(EvidenceError, "reservation and startup prefix"):
            self.store.stage_http_capture(RUN, self.evidence)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        other_startup = b"other\n" + self.prefix
        for foreign in (
            self._evidence(self.evidence.console, run_id="b" * 32),
            self._evidence(b"other\n" + self.evidence.console, prefix=other_startup),
        ):
            with self.assertRaisesRegex(EvidenceError, "differs from its paired reservation"):
                self.store.stage_http_capture(RUN, foreign)
        self.assertFalse(self.stage.exists())
        with self.assertRaisesRegex(EvidenceError, "differs"):
            self._reserve(capture_http=False)

    def test_legacy_paired_reservation_refuses_http_and_keeps_collector_unselected(self):
        self._prepare(capture_http=False)
        with self.assertRaisesRegex(EvidenceError, "reservation and startup prefix"):
            self.store.stage_http_capture(RUN, self.evidence)
        self.assertFalse(self.stage.exists())
        bundle = self.store.publish(self._terminal())
        self.assertNotIn(HTTP_LOG_COLLECTOR.id, dict(bundle.manifest.run.collectors))
        self.assertEqual(self._http_coverage(bundle), ())
        with self.assertRaisesRegex(EvidenceError, "lacks the reviewed optional"):
            storage.read_paired_http_evidence(bundle)

    def test_atomic_stage_retries_exact_bytes_and_rejects_changes(self):
        self._prepare(analysis=False)
        with patch.object(smoke_evidence, "_sync_directory", side_effect=OSError("lost staging acknowledgement")):
            with self.assertRaisesRegex(EvidenceError, "durably stage"):
                self.store.stage_http_capture(RUN, self.evidence)
        exact = self.stage.read_bytes()
        self.assertEqual(exact, self.evidence.index_bytes + len(self.evidence.console).to_bytes(4, "big")
                         + self.evidence.console + self.evidence.raw_log)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        reopened.stage_http_capture(RUN, self.evidence)
        conflicting = self._evidence(self.evidence.console + b"other console output\n")
        with self.assertRaisesRegex(EvidenceError, "differs"):
            reopened.stage_http_capture(RUN, conflicting)
        self.assertEqual(self.stage.read_bytes(), exact)
        self.stage.write_bytes(exact[:-1])
        interrupted = self._terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        with self.assertRaisesRegex(EvidenceError, "staged HTTP access evidence is invalid"):
            reopened.publish(interrupted)
        self.assertFalse((self.root / RUN).exists())

    def test_interrupted_run_preserves_positive_http_as_partial(self):
        self._prepare(analysis=False)
        self.store.stage_http_capture(RUN, self.evidence)
        interrupted = self._terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIs(self.store.publish_terminal(interrupted, Budget(RUN, monotonic() + 5)), EvidenceStatus.PARTIAL)
        bundle = self.store.publish(interrupted)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertEqual(storage.read_paired_http_evidence(bundle), self.evidence)
        self.assertEqual([item.status for item in self._http_coverage(bundle)], [CoverageStatus.PARTIAL] * 2)
        self.assertEqual(ResearchAPI(self.root).events(RUN, manifest_sha256=bundle.manifest.sha256).events, bundle.verify())

    def test_interrupted_http_run_cannot_retain_a_guest_trace_without_its_console(self):
        self._prepare()
        self.store.stage_http_capture(RUN, self.evidence)
        original = self.store.publish(self._terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.PARTIAL))
        self.assertEqual(ResearchAPI(self.root).events(RUN, manifest_sha256=original.manifest.sha256).events, original.verify())
        altered = self._reseal(original, omitted_artifact="network-smoke-console")
        self.assertTrue(any(event.event_type is EventType.PROCESS_START for event in altered.verify()))
        with self.assertRaises(ResearchAPIError) as failure:
            ResearchAPI(altered._path.parent).events(RUN, event_type=EventType.HTTP_RESPONSE, manifest_sha256=altered.manifest.sha256)
        self.assertIs(failure.exception.problem, ResearchProblem.UNAVAILABLE)

    def _reseal(
        self, original, *, omitted_artifact=None, change_raw=False, change_event=False, change_coverage=False,
        change_locator=False, omit_http_response_coverage=False, alias_http=False, add_unavailable_http=False,
    ):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        manifest = original.manifest
        metadata = manifest.run.to_dict()
        artifact_aliases = {}
        if alias_http:
            for collector in metadata["collectors"]:
                if collector["id"] == HTTP_LOG_COLLECTOR.id:
                    collector["id"] = "another-http-source"
            artifact_aliases = {name: f"alternate-{name}" for name in self._http_artifacts(original)}
        if add_unavailable_http:
            metadata["collectors"].append(HTTP_LOG_COLLECTOR.to_dict())
        writer = EvidenceWriter(root, metadata)
        for record in manifest.artifacts:
            if record.artifact_id == omitted_artifact:
                continue
            data = _read_artifact(original, record)
            if change_raw and record.artifact_id == PAIRED_HTTP_LOG_ARTIFACT:
                data = data.replace(b"200", b"503")
            collector = "another-http-source" if alias_http and record.collector_id == HTTP_LOG_COLLECTOR.id else record.collector_id
            writer.add_artifact(artifact_aliases.get(record.artifact_id, record.artifact_id), collector, BytesIO(data))
        for event in original.verify():
            if event.raw_ref.artifact_id == omitted_artifact:
                continue
            data = event.to_dict()
            if change_event and event.event_type is EventType.HTTP_RESPONSE:
                data["payload"]["status_code"] = 503
            if change_locator and event.event_type is EventType.HTTP_RESPONSE:
                data["raw_ref"]["offset"] += 1
                data["raw_ref"]["length"] -= 1
            if alias_http and event.collector == HTTP_LOG_COLLECTOR:
                data["collector"]["id"] = "another-http-source"
                data["raw_ref"]["artifact_id"] = artifact_aliases[event.raw_ref.artifact_id]
            writer.add_event(data)
        coverage = []
        for item in manifest.coverage:
            if omitted_artifact is not None and item.artifact_id == omitted_artifact:
                continue
            if change_coverage and item.collector_id == HTTP_LOG_COLLECTOR.id:
                item = replace(item, status=CoverageStatus.COMPLETE)
            if (omit_http_response_coverage and item.collector_id == HTTP_LOG_COLLECTOR.id
                    and item.event_type is EventType.HTTP_RESPONSE):
                continue
            if alias_http and item.collector_id == HTTP_LOG_COLLECTOR.id:
                item = replace(item, collector_id="another-http-source", artifact_id=artifact_aliases.get(item.artifact_id))
            coverage.append(item.to_dict())
        if add_unavailable_http:
            coverage.extend(
                CoverageRecord(HTTP_LOG_COLLECTOR.id, kind, CoverageStatus.UNAVAILABLE, None, None, None).to_dict()
                for kind in (EventType.HTTP_REQUEST, EventType.HTTP_RESPONSE)
            )
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=coverage, limitations=list(manifest.limitations),
        )
        altered = EvidenceBundle.open(root, manifest.run.experiment_id)
        altered.verify()
        return altered

    def test_replay_refuses_individually_resealed_http_artifact_event_and_coverage_changes(self):
        self._prepare()
        self.store.stage_http_capture(RUN, self.evidence)
        bundle = self.store.publish(self._terminal())
        for changes, message in (
            ({"omitted_artifact": PAIRED_HTTP_LOG_ARTIFACT}, "lacks the three reviewed"),
            ({"change_raw": True}, "sealed HTTP access evidence is invalid"),
            ({"change_event": True}, "sealed HTTP observations or coverage differ"),
            ({"change_coverage": True}, "sealed HTTP observations or coverage differ"),
        ):
            with self.subTest(changes=changes):
                altered = self._reseal(bundle, **changes)
                with self.assertRaisesRegex(EvidenceError, message):
                    storage.read_paired_http_evidence(altered)
                with self.assertRaises(ReplayError):
                    prepare_bundle_replay(altered, manifest_sha256=altered.manifest.sha256)

    def test_strict_comparison_replays_retained_http_events_and_their_coverage(self):
        baseline = self._publish_http_run(RUN)
        candidate = self._publish_http_run(_CANDIDATE)
        report = compare_bundles((baseline,), (candidate,)).to_dict()
        http = [finding for finding in report["findings"] if finding["collector_id"] == HTTP_LOG_COLLECTOR.id]
        self.assertEqual({finding["event_type"] for finding in http}, {"http-request", "http-response"})
        self.assertTrue(all(finding["classification"] == "observed-in-both" for finding in http))

        for change in ("change_event", "change_locator", "change_coverage"):
            with self.subTest(change=change):
                altered = self._reseal(candidate, **{change: True})
                with self.assertRaisesRegex(ComparisonError, "Evidence verification failed") as failure:
                    compare_bundles((baseline,), (altered,))
                self.assertIsInstance(failure.exception.__cause__, storage.NetworkSmokeStoreError)

    def test_cli_and_research_readers_bind_paired_http_status_to_the_retained_log(self):
        original = self._publish_http_run(RUN)
        altered = self._reseal(original, change_event=True)
        response = next(event for event in original.verify() if event.event_type is EventType.HTTP_RESPONSE)
        changed = next(event for event in altered.verify() if event.event_id == response.event_id)
        self.assertEqual((response.payload.status_code, changed.payload.status_code), (200, 503))
        self.assertEqual(altered.inspect(changed.raw_ref), LINE)
        encoded = b64encode(LINE).decode("ascii")

        def invoke(bundle, action, *args):
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                code = main(["evidence", action, str(bundle._path.parent), RUN, *args, "--manifest-sha256", bundle.manifest.sha256])
            return code, out.getvalue(), err.getvalue()

        for action, args in (("verify", ()), ("inspect", (response.event_id,))):
            with self.subTest(command=action):
                code, out, err = invoke(original, action, *args)
                self.assertEqual((code, err), (0, ""))
                report = json.loads(out)
                self.assertIs(report["ok"], True)
                if action == "inspect":
                    self.assertEqual(report["event"], response.to_dict())
                    self.assertEqual(report["raw_base64"], encoded)
                code, out, err = invoke(altered, action, *args)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertIs(json.loads(err)["ok"], False)

        api = ResearchAPI(self.root)
        pin = original.manifest.sha256
        page = api.events(RUN, event_type=EventType.HTTP_RESPONSE, manifest_sha256=pin)
        self.assertEqual(page.events, (response,))
        self.assertEqual(api.inspect(RUN, response.event_id, manifest_sha256=pin).data, encoded)
        api = ResearchAPI(altered._path.parent)
        for reader, args in ((api.events, ()), (api.inspect, (response.event_id,))):
            with self.subTest(reader=reader.__name__):
                with self.assertRaises(ResearchAPIError) as failure:
                    reader(RUN, *args, manifest_sha256=altered.manifest.sha256)
                self.assertIs(failure.exception.problem, ResearchProblem.UNAVAILABLE)

    def test_strict_comparison_keeps_unavailable_http_when_capture_was_not_retained(self):
        baseline = self._publish_http_run(RUN)
        candidate = self._publish_http_run(_CANDIDATE, retain_capture=False)
        report = compare_bundles((baseline,), (candidate,)).to_dict()
        http = [finding for finding in report["findings"] if finding["collector_id"] == HTTP_LOG_COLLECTOR.id]
        self.assertEqual(len(http), 2)
        self.assertTrue(all(finding["classification"] == "indeterminate" for finding in http))
        altered = self._reseal(candidate, omit_http_response_coverage=True)
        with self.assertRaisesRegex(ComparisonError, "Evidence verification failed"):
            compare_bundles((baseline,), (altered,))

    def test_strict_comparison_refuses_paired_http_aliased_as_a_generic_collector(self):
        for run_ids, retained in (((RUN, _CANDIDATE), True), (("e" * 32, "f" * 32), False)):
            with self.subTest(retained=retained):
                baseline, candidate = (
                    self._reseal(self._publish_http_run(run_id, retain_capture=retained), alias_http=True)
                    for run_id in run_ids
                )
                with self.assertRaises(ComparisonError) as failure:
                    compare_bundles((baseline,), (candidate,))
                self.assertIn("require the reviewed HTTP collector", str(failure.exception.__cause__))

    def test_strict_comparison_refuses_unavailable_http_claim_for_a_disabled_world(self):
        settings = BOOT.world.settings()
        settings["name"] = "custom"
        settings["network"]["http"] = {"enabled": False}
        world = validate_world(settings)
        boot = enroll_simulator_boot(world, replace(BOOT.pins, http_sha256=None))
        peer = replace(self.paired.simulator_peer, boot_enrollment_sha256=boot.sha256)
        paired = replace(self.paired, simulator_boot=boot, simulator_peer=peer, simulator_image=replace(
            self.paired.simulator_image, enrollment_sha256=boot.sha256, peer_enrollment_sha256=peer.sha256,
        ))
        spec = replace(self.spec, world_sha256=world.sha256)
        bundles = []
        for run_id in (RUN, _CANDIDATE):
            self._reserve(run_id=run_id, paired=paired, spec=spec, world=world, capture_http=False)
            bundle = self.store.publish(self._terminal(
                run_id=run_id, spec=spec, outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE,
            ))
            bundles.append(self._reseal(bundle, add_unavailable_http=True))
        with self.assertRaises(ComparisonError) as failure:
            compare_bundles(bundles[:1], bundles[1:])
        self.assertIn("requires HTTP enabled in the enrolled simulator world", str(failure.exception.__cause__))

    def test_strict_comparison_accepts_unpaired_http_log_with_the_same_raw_artifact_name(self):
        metadata = self._publish_http_run(RUN).manifest.run.to_dict()
        metadata.update(collectors=[HTTP_LOG_COLLECTOR.to_dict()], required_coverage=[])
        root = self.root / "generic"
        root.mkdir()
        bundles = []
        for run_id in (RUN, _CANDIDATE):
            writer = EvidenceWriter(root, metadata | {"experiment_id": run_id})
            ingest_http_log(writer, LINE, artifact_id=PAIRED_HTTP_LOG_ARTIFACT)
            writer.seal(ended_at="2026-12-08T00:00:02Z", outcome="failed", exit_code=None, cleanup="verified",
                        coverage=[], limitations=[])
            bundles.append(EvidenceBundle.open(root, run_id))
        report = compare_bundles(bundles[:1], bundles[1:]).to_dict()
        self.assertEqual({finding["classification"] for finding in report["findings"]}, {"observed-in-both"})

    def test_saved_report_with_current_pins_cannot_reopen_a_resealed_false_http_observation(self):
        baseline = self._publish_http_run(RUN)
        candidate = self._publish_http_run(_CANDIDATE)
        report_path = self.root / "comparison.json"
        valid = compare_bundles((baseline,), (candidate,)).to_dict()
        report_path.write_bytes(canonical_json(valid) + b"\n")
        self.assertEqual(verify_comparison_report(report_path, self.root).kind, "strict")

        altered = self._reseal(candidate, change_locator=True)
        with patch("chameleon.comparison.verify_paired_http_events"):
            altered_report = compare_bundles((baseline,), (altered,)).to_dict()
        report_path.write_bytes(canonical_json(altered_report) + b"\n")
        with self.assertRaisesRegex(ReportVerificationError, "Evidence required by the report failed verification"):
            verify_comparison_report(report_path, self.root, candidate_root=altered._path.parent)
