# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay resource measurements from original bytes in sealed network fixture bundles."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.events import Event, RawReference
from chameleon.network_smoke_store import PAIRED_RESOURCE_ARTIFACTS
from chameleon.paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS, PairedResourceCapture, encode_paired_resources
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR, encode_qemu_resource_capture, normalize_qemu_resource_capture
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.replay_verification import verify_replay_bundles
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.resource_qualification import ResourceQualificationError, verify_qemu_resource_events, verify_qemu_resources
from chameleon.smoke_journal import ProcessGeneration
from test_network_smoke_evidence import result, transcript
from test_network_smoke_store import DEPLOYMENT, RUN
import test_network_smoke_store as single_fixture
import test_paired_network_smoke_store as paired_fixture
from test_qemu_resource_capture import frame, observation


class ResourceQualificationTests(unittest.TestCase):
    def setUp(self):
        self.lab = paired_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        analysis_generation, simulator_generation = (100, 200), (101, 201)
        self.capture = PairedResourceCapture(
            RUN, DEPLOYMENT, analysis_generation, simulator_generation,
            (
                (100_000_000, observation(pid=100, start=200, rss=900)),
                (1_400_000_000, observation(pid=100, start=200, user=39, system=7, rss=320)),
            ),
            ((115_000_000, observation(pid=101, start=201, user=12, rss=188)),),
        )

    def _seal(self, *, selected=True, capture=None, run_id=RUN, lab=None, retain_role_identities=False):
        if lab is None:
            lab = self.lab
        store = lab.store
        with patch.object(paired_fixture, "RUN", run_id):
            store.reserve(run_id, **lab.reservation, capture_resources=selected)
            store.stage_simulator_readiness(
                run_id, lab.prefix, host_admission=lab._host_admission(retain_role_identities=retain_role_identities),
            )
            if capture is not None:
                store.stage_resources(run_id, capture)
                store.verify_resource_generations(
                    run_id, generations=(capture.analysis_generation, capture.simulator_generation),
                )
            console, _, _ = transcript(0)
            store.stage_capture(run_id, result(console))
            store.publish(lab.terminal())
        return EvidenceBundle.open(lab.root, run_id)

    def _verify(self, bundle):
        return verify_qemu_resources(bundle, manifest_sha256=bundle.manifest.sha256)

    def _seal_zero_nic(self, samples):
        lab = single_fixture.NetworkSmokeStoreTests()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        lab.store.reserve(RUN, **lab.reservation, capture_resources=samples is not None)
        if samples is not None:
            lab.store.stage_zero_nic_admission(RUN, ProcessGeneration(1, 100, 200))
            if samples:
                lab.store.stage_zero_nic_resources(RUN, encode_qemu_resource_capture(samples, experiment_id=RUN))
        lab.store.stage_capture(RUN, result(lab.raw))
        return lab.store.publish(lab.terminal())

    def _reseal(self, original, *, events=None, artifacts=None, root=None):
        manifest = original.manifest
        if root is None:
            root = Path(self.enterContext(TemporaryDirectory())).resolve()
        writer = EvidenceWriter(root, manifest.run.to_dict())
        for record in manifest.artifacts:
            artifact = record.artifact_id
            with original.open_artifact(artifact) as source:
                raw = source.read()
            if artifacts is not None and artifact in artifacts:
                raw = artifacts[artifact]
            writer.add_artifact(artifact, record.collector_id, BytesIO(raw))
        retained_events = original.verify() if events is None else events
        for event in retained_events:
            writer.add_event(event.to_dict())
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=[scope.to_dict() for scope in manifest.coverage],
            limitations=list(manifest.limitations),
        )
        rewritten = EvidenceBundle.open(root, manifest.run.experiment_id)
        rewritten.verify()
        self.assertNotEqual(rewritten.manifest.sha256, manifest.sha256)
        return rewritten

    def _assert_reference(self, bundle, locator, event, sample):
        self.assertEqual(locator, {"event_id": event.event_id, "raw_ref": event.raw_ref.to_dict()})
        reference = RawReference.from_mapping(locator["raw_ref"])
        self.assertEqual(bundle.inspect(reference), frame(*sample))

    def _assert_no_samples(self, report, collector, status):
        self.assertEqual(report, {
            "collector_id": collector.id, "status": status, "sample_count": 0,
            "sample_interval_ns": None, "cpu_counter_delta_ns": None, "peak_sampled_rss_bytes": None,
            "first_sample": None, "last_sample": None, "peak_rss_sample": None,
        })

    def test_reconstructs_role_measurements_and_exact_raw_record_locators(self):
        bundle = self._seal(capture=self.capture, retain_role_identities=True)
        report = self._verify(bundle)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["scope"], "retained-qemu-resource-samples")
        self.assertEqual(report["experiment_id"], RUN)
        self.assertEqual(report["manifest_sha256"], bundle.manifest.sha256)
        self.assertEqual(report["paired_generation_verification"], "admission-bound")
        self.assertEqual(report["retained_bytes"], {
            "raw_artifacts": sum(record.size_bytes for record in bundle.manifest.artifacts),
            "normalized_events": bundle.manifest.events.size_bytes,
        })

        analysis_collector, simulator_collector = PAIRED_RESOURCE_COLLECTORS
        events = bundle.verify()
        first, last = (event for event in events if event.collector == analysis_collector)
        simulator_event, = (event for event in events if event.collector == simulator_collector)
        analysis, simulator = (report["resources"][role] for role in ("analysis", "simulator"))
        self.assertEqual(set(report["resources"]), {"analysis", "simulator"})
        self.assertEqual(analysis["collector_id"], analysis_collector.id)
        self.assertEqual(analysis["status"], "sampled")
        self.assertEqual(analysis["sample_count"], 2)
        self.assertEqual(analysis["sample_interval_ns"], 1_300_000_000)
        self.assertEqual(analysis["cpu_counter_delta_ns"], 90_000_000)
        self.assertEqual(analysis["peak_sampled_rss_bytes"], 900 * 4096)
        self._assert_reference(bundle, analysis["first_sample"], first, self.capture.analysis_samples[0])
        self._assert_reference(bundle, analysis["last_sample"], last, self.capture.analysis_samples[1])
        self._assert_reference(bundle, analysis["peak_rss_sample"], first, self.capture.analysis_samples[0])

        self.assertEqual(simulator["collector_id"], simulator_collector.id)
        self.assertEqual(simulator["status"], "sampled")
        self.assertEqual(simulator["sample_count"], 1)
        self.assertIsNone(simulator["sample_interval_ns"])
        self.assertIsNone(simulator["cpu_counter_delta_ns"])
        self.assertEqual(simulator["peak_sampled_rss_bytes"], 188 * 4096)
        for key in ("first_sample", "last_sample", "peak_rss_sample"):
            self._assert_reference(bundle, simulator[key], simulator_event, self.capture.simulator_samples[0])

    def test_samples_for_one_role_do_not_replace_unavailable_other_role(self):
        capture = replace(self.capture, simulator_samples=())
        report = self._verify(self._seal(capture=capture))
        self.assertEqual(report["paired_generation_verification"], "legacy-unbound")
        self.assertEqual(report["resources"]["analysis"]["status"], "sampled")
        self._assert_no_samples(report["resources"]["simulator"], PAIRED_RESOURCE_COLLECTORS[1], "unavailable")

    def test_unselected_paired_collectors_are_not_reported_as_unavailable(self):
        report = self._verify(self._seal(selected=False))["resources"]
        for role, collector in zip(("analysis", "simulator"), PAIRED_RESOURCE_COLLECTORS, strict=True):
            self._assert_no_samples(report[role], collector, "not-selected")

    def test_zero_nic_reports_only_the_admitted_analysis_process(self):
        samples = self.capture.analysis_samples
        bundle = self._seal_zero_nic(samples)
        report = self._verify(bundle)
        self.assertEqual(report["zero_nic_generation_verification"], "admission-bound")
        self.assertNotIn("paired_generation_verification", report)
        self.assertEqual(set(report["resources"]), {"analysis"})
        summary = report["resources"]["analysis"]
        self.assertEqual(summary["collector_id"], QEMU_RESOURCE_COLLECTOR.id)
        self.assertEqual((summary["status"], summary["sample_count"]), ("sampled", 2))
        self.assertEqual(summary["sample_interval_ns"], 1_300_000_000)
        self.assertEqual(summary["cpu_counter_delta_ns"], 90_000_000)
        self.assertEqual(summary["peak_sampled_rss_bytes"], 900 * 4096)
        first, last = (event for event in bundle.verify() if event.collector == QEMU_RESOURCE_COLLECTOR)
        self._assert_reference(bundle, summary["peak_rss_sample"], first, samples[0])
        self._assert_reference(bundle, summary["last_sample"], last, samples[1])

    def test_unsampled_zero_nic_does_not_claim_a_verified_generation(self):
        report = self._verify(self._seal_zero_nic(()))
        self.assertNotIn("zero_nic_generation_verification", report)
        self.assertNotIn("paired_generation_verification", report)
        self.assertEqual(set(report["resources"]), {"analysis"})
        self._assert_no_samples(report["resources"]["analysis"], QEMU_RESOURCE_COLLECTOR, "unavailable")
        with self.assertRaises(ResourceQualificationError):
            self._verify(self._seal_zero_nic(None))

    def test_zero_nic_rejects_resealed_generation_even_with_the_same_normalized_metrics(self):
        timestamp, sample = self.capture.analysis_samples[0]
        original = self._seal_zero_nic(((timestamp, sample),))
        event, = (item for item in original.verify() if item.collector == QEMU_RESOURCE_COLLECTOR)
        replacement = observation(pid=100, start=201, rss=sample.rss_pages)
        raw = encode_qemu_resource_capture(((timestamp, replacement),), experiment_id=RUN)
        rewritten = self._reseal(original, artifacts={event.raw_ref.artifact_id: raw})
        events = rewritten.verify()
        self.assertEqual(events, original.verify())
        with self.assertRaises(ResourceQualificationError):
            self._verify(rewritten)
        with self.assertRaises(ResourceQualificationError):
            verify_qemu_resource_events(rewritten, events)

    def _seal_standalone(self, root):
        metadata = self._seal_zero_nic(None).manifest.run.to_dict()
        writer = EvidenceWriter(root, metadata | {"collectors": [QEMU_RESOURCE_COLLECTOR.to_dict()], "required_coverage": []})
        raw = encode_qemu_resource_capture(self.capture.analysis_samples, experiment_id=RUN)
        writer.add_artifact("standalone-samples", QEMU_RESOURCE_COLLECTOR.id, BytesIO(raw))
        events = normalize_qemu_resource_capture(raw, experiment_id=RUN, artifact_id="standalone-samples")
        for sample in events:
            writer.add_event(sample.to_dict())
        writer.seal(ended_at="2026-12-08T00:00:02Z", outcome="failed", exit_code=None, cleanup="verified",
                    coverage=[], limitations=[])
        return EvidenceBundle.open(root, RUN)

    def test_standalone_network_samples_do_not_claim_managed_admission(self):
        bundle = self._seal_standalone(Path(self.enterContext(TemporaryDirectory())).resolve())
        verify_qemu_resource_events(bundle, bundle.verify())
        with self.assertRaises(ResourceQualificationError):
            self._verify(bundle)

    def test_public_readers_reconstruct_standalone_samples_even_with_a_fresh_manifest_pin(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        bundle = self._seal_standalone(root)
        first, last = bundle.verify()
        pin = bundle.manifest.sha256
        expected = frame(*self.capture.analysis_samples[-1])
        api = ResearchAPI(root)
        self.assertEqual(api.events(RUN, manifest_sha256=pin).events, (first, last))
        self.assertEqual(b64decode(api.inspect(RUN, last.event_id, manifest_sha256=pin).data, validate=True), expected)

        def cli(directory, digest, action, *args):
            with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as error:
                code = main(["evidence", action, str(directory), RUN, *args, "--manifest-sha256", digest])
            return code, output.getvalue(), error.getvalue()

        for action in (("verify",), ("inspect", last.event_id)):
            code, output, error = cli(root, pin, *action)
            self.assertEqual((code, error), (0, ""))
            report = json.loads(output)
            self.assertIs(report["ok"], True)
            if action[0] == "inspect":
                self.assertEqual(report["event"], last.to_dict())
                self.assertEqual(b64decode(report["raw_base64"], validate=True), expected)

        data = last.to_dict()
        data["payload"]["memory_bytes"] += 4096
        changed = Event.from_mapping(data)
        other = Path(self.enterContext(TemporaryDirectory())).resolve()
        rewritten = self._reseal(bundle, events=(first, changed), root=other)
        self.assertEqual(rewritten.manifest.artifacts, bundle.manifest.artifacts)
        pin = rewritten.manifest.sha256
        with self.assertRaises(ResourceQualificationError):
            verify_qemu_resource_events(rewritten, rewritten.verify())
        api = ResearchAPI(other)
        for method, args in ((api.events, ()), (api.inspect, (last.event_id,))):
            with self.subTest(method=method.__name__):
                with self.assertRaises(ResearchAPIError) as caught:
                    method(RUN, *args, manifest_sha256=pin)
                self.assertEqual(caught.exception.problem, ResearchProblem.UNAVAILABLE)
        for action in (("verify",), ("inspect", last.event_id)):
            with self.subTest(command=action[0]):
                code, output, error = cli(other, pin, *action)
                self.assertEqual(code, 1)
                self.assertEqual(output, "")
                self.assertIs(json.loads(error)["ok"], False)

    def test_rejects_a_different_manifest_pin(self):
        bundle = self._seal(capture=self.capture)
        with self.assertRaises(ResourceQualificationError):
            verify_qemu_resources(bundle, manifest_sha256="0" * 64)

    def test_paired_replay_refuses_resealed_analysis_rss_with_unchanged_raw_samples(self):
        source = self._seal(capture=self.capture, retain_role_identities=True)
        self.lab.reservation.update(replay_of=RUN, replay_source_manifest_sha256=source.manifest.sha256)
        replay_id = "1" * 32
        replay = self._seal(
            capture=replace(self.capture, run_id=replay_id), run_id=replay_id, retain_role_identities=True,
        )
        pin = replay.manifest.sha256
        plan = prepare_bundle_replay(replay, manifest_sha256=pin)
        self.assertEqual(ResearchAPI(self.lab.root).prepare_replay(replay_id, manifest_sha256=pin), plan)
        lineage = verify_replay_bundles(source, replay)
        self.assertEqual(lineage["source"]["manifest_sha256"], source.manifest.sha256)
        self.assertEqual(lineage["replay"]["manifest_sha256"], pin)

        events = list(replay.verify())
        index = next(i for i, event in enumerate(events) if event.collector == PAIRED_RESOURCE_COLLECTORS[0])
        data = events[index].to_dict()
        data["payload"]["memory_bytes"] += 4096
        events[index] = Event.from_mapping(data)
        other = Path(self.enterContext(TemporaryDirectory())).resolve()
        rewritten = self._reseal(replay, events=events, root=other)
        self.assertEqual(rewritten.manifest.artifacts, replay.manifest.artifacts)
        pin = rewritten.manifest.sha256
        with self.subTest(operation="prepare"), self.assertRaises(ReplayError):
            prepare_bundle_replay(rewritten, manifest_sha256=pin)
        with self.subTest(operation="lineage"), self.assertRaises(ReplayError):
            verify_replay_bundles(source, rewritten)
        with self.subTest(operation="research"), self.assertRaises(ResearchAPIError):
            ResearchAPI(other).prepare_replay(replay_id, manifest_sha256=pin)

    def test_rejects_a_foreign_resource_event_even_without_coverage(self):
        original = self._seal(selected=False)
        events = original.verify()
        guest_event = events[0]
        foreign = Event.from_mapping(guest_event.to_dict() | {
            "event_id": "foreign-resource-sample",
            "event_type": "resource-sample",
            "source_sequence": max(event.source_sequence for event in events if event.collector == guest_event.collector) + 1,
            "payload": {"scope": "host", "cpu_time_ns": 0, "memory_bytes": 0},
        })
        rewritten = self._reseal(original, events=(*events, foreign))
        with self.assertRaises(ResourceQualificationError):
            self._verify(rewritten)

    def test_rejects_resealed_counters_or_locators_even_with_the_new_manifest_pin(self):
        original = self._seal(capture=self.capture)
        events = original.verify()
        sample = next(event for event in events if event.collector == PAIRED_RESOURCE_COLLECTORS[0])
        data = sample.to_dict()
        changes = {
            "rss": data | {"payload": data["payload"] | {"memory_bytes": sample.payload.memory_bytes + 4096}},
            "locator": data | {"raw_ref": data["raw_ref"] | {"offset": sample.raw_ref.offset + 1}},
        }
        for label, changed in changes.items():
            with self.subTest(field=label):
                altered = Event.from_mapping(changed)
                rewritten = self._reseal(original, events=tuple(altered if event is sample else event for event in events))
                self.assertEqual(rewritten.manifest.artifacts, original.manifest.artifacts)
                with self.assertRaises(ResourceQualificationError):
                    self._verify(rewritten)

    def test_rejects_resealed_raw_records_swapped_between_roles(self):
        original = self._seal(capture=replace(self.capture, analysis_samples=self.capture.analysis_samples[:1]))
        analysis_id, simulator_id = PAIRED_RESOURCE_ARTIFACTS
        with original.open_artifact(analysis_id) as analysis, original.open_artifact(simulator_id) as simulator:
            swapped = {analysis_id: simulator.read(), simulator_id: analysis.read()}
        # Equal extents keep the original locators in bounds after the swap.
        self.assertEqual(len(swapped[analysis_id]), len(swapped[simulator_id]))
        rewritten = self._reseal(original, artifacts=swapped)
        with self.assertRaises(ResourceQualificationError):
            self._verify(rewritten)

        candidate_lab = paired_fixture.PairedNetworkSmokeStoreTests()
        self.addCleanup(candidate_lab.doCleanups)
        candidate_lab.setUp()
        candidate_id = "1" * 32
        candidate = self._seal(capture=replace(self.capture, run_id=candidate_id), run_id=candidate_id, lab=candidate_lab)
        compare_bundles([original], [candidate])
        with self.assertRaises(ComparisonError):
            compare_bundles([rewritten], [candidate])

    def test_rejects_resealed_resource_generations_swapped_against_original_admission(self):
        original_capture = replace(self.capture, analysis_samples=self.capture.analysis_samples[:1])
        original = self._seal(capture=original_capture, retain_role_identities=True)
        analysis_time, _ = original_capture.analysis_samples[0]
        simulator_time, _ = original_capture.simulator_samples[0]
        swapped = replace(
            original_capture, analysis_generation=original_capture.simulator_generation,
            simulator_generation=original_capture.analysis_generation,
            analysis_samples=((analysis_time, observation(pid=101, start=201, rss=900)),),
            simulator_samples=((simulator_time, observation(pid=100, start=200, user=12, rss=188)),),
        )
        analysis_id, simulator_id = PAIRED_RESOURCE_ARTIFACTS
        rewritten = self._reseal(original, artifacts={
            analysis_id: encode_paired_resources(replace(swapped, simulator_samples=())),
            simulator_id: encode_paired_resources(replace(swapped, analysis_samples=())),
        })
        self.assertEqual(rewritten.verify(), original.verify())
        self.assertEqual(rewritten.manifest.coverage, original.manifest.coverage)
        with self.assertRaisesRegex(ResourceQualificationError, "generations differ from the sealed host admission"):
            self._verify(rewritten)


if __name__ == "__main__":
    unittest.main()
