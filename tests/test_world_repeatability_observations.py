# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from io import BytesIO
from unittest.mock import patch

import test_network_smoke_files_evidence as files_fixture
import test_paired_http_store as paired_fixture
from chameleon.controller import Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter, _raw_path
from chameleon.events import EventType, RawReference
from chameleon.network_smoke_enrollment import (
    NETWORK_SMOKE_FILES_FIXTURE_SHA256, NETWORK_SMOKE_FIXTURE_SHA256, SimulatorNeighborEnrollment,
)
from chameleon.network_smoke_store import PAIRED_RESOURCE_ARTIFACTS
from chameleon.paired_http_console import encode_http_console_row
from chameleon.paired_network_smoke_evidence import PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_ARTIFACT
from chameleon.paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR
from chameleon.smoke_capture import Stream, decode_network_smoke_capture
from chameleon.world_repeatability_observations import (
    WorldRepeatabilityObservationError, _protocol, assess_world_repeatability_run,
)
from fixtures import blackout_smoke_supervisor as supervisor
from test_fixture_network_corroboration import exchange, stage_paired_readiness
from test_fixture_receipts import network
from test_http_log import LINE
from test_network_smoke_evidence import result
from test_network_smoke_store import RUN
from test_paired_dns_capture_evidence import capture, envelope
from test_paired_dns_capture_store import _SCOPE


class WorldRepeatabilityObservationsTests(unittest.TestCase):
    def setUp(self):
        self.files = files_fixture.NetworkSmokeFilesEvidenceTests()
        self.addCleanup(self.files.doCleanups)
        self.files.setUp()
        self.world = self.files.fixture.world

    def blackout(self, *, run_id="a" * 32, include_unlink=True, interrupted=False, legacy=False):
        digest = NETWORK_SMOKE_FIXTURE_SHA256 if legacy else NETWORK_SMOKE_FILES_FIXTURE_SHA256
        raw = files_fixture.spool_fixture.transcript(1)[0] if legacy else files_fixture._transcript(include_unlink=include_unlink)[0]
        return self.files.seal(digest, raw, run_id=run_id, interrupted=interrupted,
                               outcome=Outcome.COMPLETED if include_unlink else Outcome.CANCELLED)[0]

    def paired(self, *, dns_code=0, http_code=200, timeout_dns=False, retain_scope=False, permanent=False):
        staged = paired_fixture.PairedHttpStoreTests()
        self.addCleanup(staged.doCleanups)
        staged.setUp()
        digest = NETWORK_SMOKE_FILES_FIXTURE_SHA256
        staged.spec = replace(staged.spec, fixture_sha256=digest)
        staged.paired = replace(staged.paired, analysis_image=replace(staged.paired.analysis_image, fixture_sha256=digest))
        if permanent:
            a, s = staged.paired.analysis_peer, staged.paired.simulator_peer
            neighbor = SimulatorNeighborEnrollment(s.simulator_mac, s.link_policy_sha256)
            staged.paired = replace(
                staged.paired,
                analysis_image=replace(staged.paired.analysis_image, simulator_neighbor_sha256=neighbor.sha256),
                simulator_image=replace(staged.paired.simulator_image, analysis_neighbor_sha256=a.sha256),
            )
        staged.reservation.update(spec=staged.spec, paired=staged.paired)
        stage_paired_readiness(staged, retain_scope=retain_scope)
        if timeout_dns:
            _, trace, _, _ = files_fixture._transcript(fixture_exit=1)
            stdout = (
                network("dns_reply", outcome="unavailable", error="timeout")
                + network("http_reply", outcome="observed", status_code=200)
                + network("fixture_completed", exit_code=1)
            )
            recorded = supervisor._Capture(outcome="exited", returncode=1)
            recorded.trace.append(trace)
            recorded.stdout.append(stdout)
            output = BytesIO()
            supervisor._emit(output, recorded, prefix=supervisor._NETWORK_PREFIX)
            raw = output.getvalue()
        else:
            raw, _, _, _ = files_fixture._transcript(fixture_exit=0)
        staged.store.stage_capture(RUN, result(raw))
        frames = exchange(rcode=dns_code)
        staged.store.stage_dns_capture(RUN, envelope(capture(*frames), run_id=RUN, kernel_packets=3, kernel_drops=1))
        line = LINE.replace(b'"status":"200"', b'"status":"503"') if http_code == 503 else LINE
        staged.store.stage_http_capture(RUN, staged._evidence(staged.prefix + encode_http_console_row(line, offset=0)))
        return staged.store.publish(staged._terminal(exit_code=int(timeout_dns))), staged.paired.simulator_boot.world, frames, line

    def assess(self, bundle, *, world=None, scope=None):
        return assess_world_repeatability_run(
            bundle, world=self.world if world is None else world, manifest_sha256=bundle.manifest.sha256, dns_scope=scope,
        )

    def reseal(self, bundle, *, run_id, omit=None, replacements=None, extra_artifacts=(), extra_collectors=()):
        manifest = bundle.manifest
        root = self.files.fixture.root
        metadata = manifest.run.to_dict() | {"experiment_id": run_id}
        metadata["collectors"].extend({"id": source.id, "version": source.version} for source in extra_collectors)
        writer = EvidenceWriter(root, metadata)
        replacements = {} if replacements is None else replacements
        for artifact in manifest.artifacts:
            if artifact.artifact_id in replacements:
                writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(replacements[artifact.artifact_id]))
            else:
                with bundle.open_artifact(artifact.artifact_id) as stream:
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, stream)
        for artifact_id, collector, payload in extra_artifacts:
            writer.add_artifact(artifact_id, collector, BytesIO(payload))
        for event in bundle.verify():
            if event.event_type is not omit:
                writer.add_event(event.to_dict() | {"experiment_id": run_id})
        writer.seal(ended_at=manifest.ended_at, outcome="completed", exit_code=manifest.exit_code, cleanup="verified",
                    coverage=[scope.to_dict() for scope in manifest.coverage], limitations=list(manifest.limitations))
        return EvidenceBundle.open(root, run_id)

    def test_blackout_counts_only_its_recorded_unavailable_replies(self):
        bundle = self.blackout()
        report = self.assess(bundle)
        self.assertTrue(report["matches"])
        self.assertEqual(report["issues"], [])
        self.assertIsNone(report["paired_readiness"])
        self.assertEqual(report["recorded_exit_code"], report["expected_exit_code"])
        self.assertEqual(report["expected_exit_code"], 1)
        self.assertIn(b"+++ exited with 1 +++", bundle.inspect(RawReference.from_mapping(report["trace_exit"]["raw_ref"])))
        wait = report["supervisor_wait"]
        self.assertEqual(wait["exit_code"], 1)
        self.assertIn(b'"returncode":1', bundle.inspect(RawReference.from_mapping(wait["raw_ref"])))
        self.assertTrue(bundle.inspect(RawReference.from_mapping(wait["console_frame"])).startswith(b"CHAMELEON_NETWORK_SMOKE_V1 WAIT "))
        for kind in ("dns", "http"):
            with self.subTest(kind=kind):
                protocol = report[kind]
                self.assertEqual(protocol["status"], "expected-unavailable")
                self.assertIsNone(protocol["expected_code"])
                self.assertEqual(protocol["independent"]["status"], "not-selected")
                self.assertIn(b'"outcome": "unavailable"', bundle.inspect(RawReference.from_mapping(protocol["fixture_receipt"]["raw_ref"])))
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "selected DNS collector"):
            self.assess(bundle, scope=_SCOPE)
        resealed = self.reseal(bundle, run_id="f" * 32, extra_artifacts=((PAIRED_STARTUP_ARTIFACT, "network-smoke-console", b"foreign"),))
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "paired deployment"):
            self.assess(resealed)

    def test_permanent_peer_policy_is_disclosed_from_sealed_enrollment(self):
        bundle, world, _, _ = self.paired(permanent=True)
        report = self.assess(bundle, world=world, scope=_SCOPE)
        self.assertTrue(report["matches"])
        self.assertEqual(report["paired_readiness"]["enrolled_neighbor_mode"], "permanent")

    def test_resource_review_rejects_foreign_artifacts_in_a_resealed_unpaired_run(self):
        bundle = self.reseal(
            self.blackout(), run_id="f" * 32,
            extra_artifacts=(("host-qemu-stat", "network-smoke-console", b"unrecognized resource record"),),
        )
        bundle.verify()
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "unpaired network smoke"):
            assess_world_repeatability_run(
                bundle, world=self.world, manifest_sha256=bundle.manifest.sha256, dns_scope=None, include_resources=True,
            )

    def test_resource_selection_requires_a_boolean(self):
        bundle = self.blackout()
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "boolean"):
            assess_world_repeatability_run(
                bundle, world=self.world, manifest_sha256=bundle.manifest.sha256, dns_scope=None, include_resources=1,
            )

    def assert_resource_refusal(self, bundle, world, message):
        bundle.verify()
        for include in (False, True):
            with self.subTest(include=include), self.assertRaisesRegex(WorldRepeatabilityObservationError, message):
                assess_world_repeatability_run(
                    bundle, world=world, manifest_sha256=bundle.manifest.sha256, dns_scope=None, include_resources=include,
                )

    def test_resource_visibility_cannot_hide_a_paired_collector_on_blackout(self):
        bundle = self.reseal(
            self.blackout(), run_id="f" * 32, extra_collectors=PAIRED_RESOURCE_COLLECTORS,
            extra_artifacts=((QEMU_RESOURCE_COLLECTOR.id, PAIRED_RESOURCE_COLLECTORS[0].id, b"foreign"),),
        )
        self.assert_resource_refusal(bundle, self.world, "unpaired network smoke")

    def test_resource_visibility_cannot_hide_an_unselected_artifact_on_a_paired_run(self):
        original, world, _, _ = self.paired(retain_scope=True)
        self.assertTrue(self.assess(original, world=world)["matches"])
        bundle = self.reseal(
            original, run_id=RUN,
            extra_artifacts=((PAIRED_RESOURCE_ARTIFACTS[0], PAIRED_ENROLLMENT_COLLECTOR.id, b"foreign"),),
        )
        self.assert_resource_refusal(bundle, world, "unselected QEMU")

    def test_connected_requires_both_correlated_sources_and_the_independent_dns_pin(self):
        bundle, world, frames, line = self.paired()
        report = self.assess(bundle, world=world, scope=_SCOPE)
        self.assertTrue(report["matches"])
        self.assertEqual(report["expected_exit_code"], 0)
        self.assertEqual(report["evidence_status"], "complete")
        self.assertEqual(report["paired_readiness"]["enrolled_neighbor_mode"], "dynamic")
        self.assertIn(b"CHAMELEON_SIMULATOR_LINK_V1 ", bundle.inspect(RawReference.from_mapping(report["paired_readiness"]["link"])))
        self.assertEqual([report[kind]["expected_code"] for kind in ("dns", "http")], [0, 200])
        self.assertEqual([report[kind]["status"] for kind in ("dns", "http")], ["corroborated", "corroborated"])
        self.assertEqual(report["dns"]["independent"]["health"]["kernel_drops"], 1)
        dns_pair, = report["dns"]["independent"]["pairs"]
        self.assertEqual(bundle.inspect(RawReference.from_mapping(dns_pair["response"]["raw_ref"]))[16:], frames[1])
        http_pair, = report["http"]["independent"]["pairs"]
        self.assertEqual(bundle.inspect(RawReference.from_mapping(http_pair["response"]["raw_ref"])), line)
        missing = self.assess(bundle, world=world)
        self.assertFalse(missing["matches"])
        self.assertEqual(missing["dns"]["independent"]["status"], "scope-required")
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "DNS evidence.*scope"):
            self.assess(bundle, world=world, scope=(_SCOPE[0], _SCOPE[1] + 1))

    def test_connected_uses_sealed_admission_with_no_external_dns_scope(self):
        bundle, world, _, _ = self.paired(retain_scope=True)
        report = self.assess(bundle, world=world)
        self.assertTrue(report["matches"])
        self.assertEqual(report["dns"]["status"], "corroborated")
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "DNS evidence.*scope"):
            self.assess(bundle, world=world, scope=(_SCOPE[0], _SCOPE[1] + 1))

    def test_unshaped_timeout_and_conflicting_http_evidence_remain_unmet(self):
        bundle, world, _, _ = self.paired(timeout_dns=True, http_code=503)
        report = self.assess(bundle, world=world, scope=_SCOPE)
        self.assertFalse(report["matches"])
        self.assertEqual(report["issues"], ["dns-observation-not-met", "http-observation-not-met"])
        self.assertEqual(report["dns"]["fixture_receipt"]["error"], "timeout")
        self.assertEqual(report["http"]["independent"]["pairs"][0]["code"], 503)
        self.assertEqual(report["expected_exit_code"], 1)

    def test_interruption_and_missing_file_coverage_cannot_pass(self):
        report = self.assess(self.blackout(include_unlink=False, interrupted=True))
        self.assertFalse(report["matches"])
        self.assertIn("outcome-not-completed", report["issues"])
        self.assertIn("required-coverage-incomplete", report["issues"])

    def test_wrong_manifest_and_legacy_profile_refuse_before_artifact_reads(self):
        bundle = self.blackout()
        legacy = self.blackout(run_id="b" * 32, legacy=True)
        with patch.object(EvidenceBundle, "verify", side_effect=AssertionError("read before validating pins")):
            with self.assertRaisesRegex(WorldRepeatabilityObservationError, "selected manifest"):
                assess_world_repeatability_run(bundle, world=self.world, manifest_sha256="0" * 64, dns_scope=None)
            with self.assertRaisesRegex(WorldRepeatabilityObservationError, "filesystem fixture"):
                self.assess(legacy)

    def test_resealed_required_trace_omission_and_changed_stdout_reject(self):
        bundle = self.blackout()
        run_id = bundle.manifest.run.experiment_id
        resealed = self.reseal(bundle, run_id="c" * 32, omit=EventType.FILE_DELETE)
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "coverage differs"):
            self.assess(resealed)
        _raw_path(self.files.fixture.root / run_id, "fixture-stdout").write_bytes(b"changed local artifact")
        with self.assertRaises(WorldRepeatabilityObservationError):
            self.assess(bundle)

    def test_resealed_wait_must_match_its_console_frame_and_trace_exit(self):
        _, trace, stdout, _ = files_fixture._transcript()
        recorded = supervisor._Capture(outcome="exited", returncode=0)
        recorded.trace.append(trace)
        recorded.stdout.append(stdout)
        output = BytesIO()
        supervisor._emit(output, recorded, prefix=supervisor._NETWORK_PREFIX)
        console = output.getvalue()
        parsed = decode_network_smoke_capture(console, artifact_id="network-smoke-console")
        new_wait = next(frame.data for frame in parsed.frames if frame.stream is Stream.WAIT)
        bundle = self.blackout()
        supplied = {"network-smoke-wait": new_wait}
        unbound = self.reseal(bundle, run_id="d" * 32, replacements=supplied)
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "original analysis console frame"):
            self.assess(unbound)
        contradictory = self.reseal(bundle, run_id="e" * 32, replacements=supplied | {"network-smoke-console": console})
        with self.assertRaisesRegex(WorldRepeatabilityObservationError, "supervisor wait does not agree"):
            self.assess(contradictory)

    def test_shaped_timeout_requires_replayed_independent_source_and_no_conflicting_linked_code(self):
        cases = (
            ("matched", [0], "timeout", 0, "recorded-timeout"),
            ("matched", [3], "timeout", 0, "not-met"),
            ("no-linked-exchange", [], "timeout", 0, "recorded-timeout"),
            ("no-linked-exchange", [], "socket-error", 0, "not-met"),
            ("scope-required", [], "timeout", 0, "not-met"),
            ("missing-artifacts", [], "timeout", 0, "not-met"),
            ("not-selected", [], "timeout", 0, "not-met"),
            ("ambiguous", [0, 0], "timeout", 0, "not-met"),
            ("matched", [0], "timeout", None, "not-met"),
            ("not-selected", [], "socket-error", None, "expected-unavailable"),
            ("no-linked-exchange", [], "invalid-reply", None, "not-met"),
        )
        for status, pairs, error, code, expected in cases:
            with self.subTest(source=status, pairs=pairs, error=error, code=code):
                observation = {
                    "status": "unavailable", "fixture_receipt": {"outcome": "unavailable", "error": error},
                    "independent": {"status": status, "pairs": [{"code": item} for item in pairs]},
                }
                evaluated = _protocol(observation, expected_code=code, code_field="rcode", shaped=True, fixture_complete=True)
                self.assertEqual(evaluated["status"], expected)
                self.assertEqual(evaluated["independent"], observation["independent"])


if __name__ == "__main__":
    unittest.main()
