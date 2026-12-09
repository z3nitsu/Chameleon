# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise paired resource staging and sealed replay with synthetic samples."""

from dataclasses import replace
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import network_smoke_store as storage, smoke_evidence
from chameleon.config import decode_json_object
from chameleon.controller import Budget, EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, EvidenceError
from chameleon.paired_resource_evidence import (
    PAIRED_RESOURCE_COLLECTORS, PairedResourceCapture, encode_paired_resources, read_paired_resources,
)
from chameleon.smoke_evidence import SmokeResourceWriteError
import test_paired_http_store as fixture
from test_network_smoke_store import DEPLOYMENT, RUN
from test_paired_dns_capture_evidence import NAMESPACE, SOCKET, capture, envelope
from test_qemu_resource_capture import observation


class PairedResourceStoreTests(unittest.TestCase):
    def setUp(self):
        self.fixture = lab = fixture.PairedHttpStoreTests()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.store = lab.store
        self.run_directory = lab.stage.parent
        self.stage = self.run_directory / "paired-qemu-resources.stage"
        analysis, simulator = (872, 8413), (973, 19991)
        self.analysis_samples = (
            (100, observation(pid=analysis[0], start=analysis[1])),
            (130, observation(pid=analysis[0], start=analysis[1], user=39, rss=290)),
        )
        self.simulator_samples = ((110, observation(pid=simulator[0], start=simulator[1], rss=303)),)
        self.resource_capture = PairedResourceCapture(
            RUN, DEPLOYMENT, analysis, simulator, self.analysis_samples, self.simulator_samples,
        )

    def _prepare(self, *, analysis=True, **options):
        self.fixture._prepare(analysis=analysis, **({"capture_http": False, "capture_resources": True} | options))

    @staticmethod
    def _coverage(bundle):
        sources = {collector.id for collector in PAIRED_RESOURCE_COLLECTORS}
        return [item for item in bundle.manifest.coverage if item.collector_id in sources]

    def test_v6_append_and_recovery_seal_distinct_partial_role_artifacts(self):
        self._prepare()
        encoded = decode_json_object((self.run_directory / "reservation.json").read_bytes())
        self.assertEqual(encoded["schema_version"], 6)
        self.assertIs(encoded["resources"], True)
        self.assertNotIn("http_access", encoded)
        first = replace(self.resource_capture, analysis_samples=self.analysis_samples[:1], simulator_samples=())
        self.store.stage_resources(RUN, first)
        self.assertEqual(self.stage.read_bytes(), encode_paired_resources(first))
        reopened = storage.NetworkSmokeEvidenceStore(self.fixture.root)
        reopened.stage_resources(RUN, self.resource_capture)
        self.assertEqual(self.stage.read_bytes(), encode_paired_resources(self.resource_capture))
        record = self.fixture._terminal()
        self.assertIsNone(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = reopened.publish(record)
        self.assertEqual(storage.read_paired_resource_evidence(bundle), self.resource_capture)
        artifacts = {item.artifact_id: item for item in bundle.manifest.artifacts}
        roles = (replace(self.resource_capture, simulator_samples=()), replace(self.resource_capture, analysis_samples=()))
        for role, samples, artifact, collector, scope in zip(
            roles, (self.analysis_samples, self.simulator_samples), storage.PAIRED_RESOURCE_ARTIFACTS,
            PAIRED_RESOURCE_COLLECTORS, self._coverage(bundle), strict=True,
        ):
            with self.subTest(role=collector.id):
                raw = fixture._read_artifact(bundle, artifacts[artifact])
                self.assertEqual(raw, encode_paired_resources(role))
                self.assertEqual(read_paired_resources(raw, run_id=RUN, deployment_sha256=DEPLOYMENT), role)
                self.assertEqual(artifacts[artifact].collector_id, collector.id)
                self.assertIs(scope.status, CoverageStatus.PARTIAL)
                self.assertEqual((scope.window_start.timestamp, scope.window_end.timestamp), (samples[0][0], samples[-1][0] + 1))
                self.assertEqual(scope.artifact_id, artifact)
                for event, (_, sample) in zip((e for e in bundle.verify() if e.collector == collector), samples, strict=True):
                    self.assertIsNone(event.payload.pid)
                    self.assertEqual(event.payload.scope, "host")
                    self.assertEqual(event.payload.memory_bytes, sample.rss_bytes)
                    self.assertTrue(bundle.inspect(event.raw_ref).endswith(sample.raw_stat))
        reopened.stage_resources(RUN, self.resource_capture)
        extended = replace(self.resource_capture, analysis_samples=self.analysis_samples + ((137, self.analysis_samples[-1][1]),))
        with self.assertRaisesRegex(EvidenceError, "published experiment"):
            reopened.stage_resources(RUN, extended)

    def test_single_sampled_role_promotes_interrupted_run_to_partial(self):
        self._prepare(analysis=False)
        first = replace(self.resource_capture, analysis_samples=())
        self.store.stage_resources(RUN, first)
        interrupted = self.fixture._terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIs(self.store.publish_terminal(interrupted, Budget(RUN, monotonic() + 5)), EvidenceStatus.PARTIAL)
        bundle = self.store.publish(interrupted)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertEqual(storage.read_paired_resource_evidence(bundle), first)
        self.assertNotIn(storage.PAIRED_RESOURCE_ARTIFACTS[0], {item.artifact_id for item in bundle.manifest.artifacts})
        self.assertEqual([item.status for item in self._coverage(bundle)], [CoverageStatus.UNAVAILABLE, CoverageStatus.PARTIAL])

    def test_selected_but_unsampled_roles_verify_exactly_unavailable(self):
        self._prepare()
        self.store.verify_resource_generations(RUN, generations=None)
        bundle = self.store.publish(self.fixture._terminal())
        self.assertIsNone(storage.read_paired_resource_evidence(bundle))
        self.assertEqual([item.status for item in self._coverage(bundle)], [CoverageStatus.UNAVAILABLE] * 2)
        self.assertFalse(set(storage.PAIRED_RESOURCE_ARTIFACTS) & {item.artifact_id for item in bundle.manifest.artifacts})
        with self.assertRaisesRegex(EvidenceError, "published experiment"):
            self.store.stage_resources(RUN, self.resource_capture)

    def test_v6_preserves_independent_tcp_dns_and_http_selection(self):
        scope = (NAMESPACE, SOCKET.ifindex)
        self._prepare(capture_http=True, dns_scope=scope, include_tcp=True)
        dns = envelope(capture(), run_id=RUN, include_tcp=True)
        self.store.stage_dns_capture(RUN, dns)
        self.store.stage_http_capture(RUN, self.fixture.evidence)
        self.store.stage_resources(RUN, self.resource_capture)
        reservation = decode_json_object((self.run_directory / "reservation.json").read_bytes())
        self.assertEqual(reservation["schema_version"], 6)
        self.assertIs(reservation["http_access"], True)
        self.assertIs(reservation["include_tcp"], True)
        bundle = storage.NetworkSmokeEvidenceStore(self.fixture.root).publish(self.fixture._terminal())
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle, expected_scope=scope, include_tcp=True), dns)
        self.assertEqual(storage.read_paired_http_evidence(bundle), self.fixture.evidence)
        self.assertEqual(storage.read_paired_resource_evidence(bundle), self.resource_capture)

    def test_stage_requires_exact_run_deployment_startup_and_earlier_samples(self):
        self.fixture._reserve(capture_http=False, capture_resources=True)
        with self.assertRaisesRegex(EvidenceError, "reservation and startup prefix"):
            self.store.stage_resources(RUN, self.resource_capture)
        self.store.stage_simulator_readiness(RUN, self.fixture.prefix)
        for foreign in (replace(self.resource_capture, run_id="f" * 32), replace(self.resource_capture, deployment_sha256="9" * 64)):
            with self.subTest(foreign=foreign), self.assertRaisesRegex(EvidenceError, "exact paired run"):
                self.store.stage_resources(RUN, foreign)
        first = replace(self.resource_capture, simulator_samples=())
        self.store.stage_resources(RUN, first)
        for different in (
            replace(first, simulator_generation=(224, 735)), replace(first, analysis_samples=self.analysis_samples[:1]),
            replace(first, analysis_samples=((101, self.analysis_samples[0][1]), self.analysis_samples[1])),
            replace(self.resource_capture, analysis_samples=()),
        ):
            with self.subTest(different=different), self.assertRaisesRegex(EvidenceError, "preserve both generations and earlier samples"):
                self.store.stage_resources(RUN, different)
        self.assertEqual(self.stage.read_bytes(), encode_paired_resources(first))
        pins = (first.analysis_generation, first.simulator_generation)
        reopened = storage.NetworkSmokeEvidenceStore(self.fixture.root)
        reopened.verify_resource_generations(RUN, generations=pins)
        for different in (None, pins[::-1], (pins[0], (pins[1][0], pins[1][1] + 1))):
            with self.subTest(generations=different), self.assertRaisesRegex(EvidenceError, "durable paired process generations"):
                reopened.verify_resource_generations(RUN, generations=different)

    def test_legacy_unselected_reservation_refuses_staging_and_read(self):
        self._prepare(capture_resources=False)
        with self.assertRaisesRegex(EvidenceError, "reservation and startup prefix"):
            self.store.stage_resources(RUN, self.resource_capture)
        with self.assertRaisesRegex(EvidenceError, "differs"):
            self.fixture._reserve(capture_http=False, capture_resources=True)
        bundle = self.store.publish(self.fixture._terminal())
        self.assertEqual(self._coverage(bundle), [])
        with self.assertRaisesRegex(EvidenceError, "lacks the reviewed optional"):
            storage.read_paired_resource_evidence(bundle)

    def test_lost_spool_ack_retries_exact_prefix_and_truncation_blocks_publication(self):
        self._prepare()
        with patch.object(smoke_evidence, "_sync_directory", side_effect=OSError("resource sync did not acknowledge")):
            with self.assertRaises(SmokeResourceWriteError):
                self.store.stage_resources(RUN, self.resource_capture)
        original = self.stage.read_bytes()
        reopened = storage.NetworkSmokeEvidenceStore(self.fixture.root)
        reopened.stage_resources(RUN, self.resource_capture)
        self.assertEqual(self.stage.read_bytes(), original)
        self.stage.write_bytes(original[:-1])
        with self.assertRaisesRegex(EvidenceError, "QEMU resource evidence is invalid"):
            reopened.publish(self.fixture._terminal())
        self.assertFalse((self.fixture.root / RUN).exists())

    def test_resealed_wrong_pins_events_or_coverage_refuse_replay(self):
        self._prepare()
        self.store.stage_resources(RUN, self.resource_capture)
        bundle = self.store.publish(self.fixture._terminal())
        analysis_artifact = storage.PAIRED_RESOURCE_ARTIFACTS[0]
        analysis_collector = PAIRED_RESOURCE_COLLECTORS[0]
        wrong_pin = encode_paired_resources(replace(self.resource_capture, simulator_generation=(224, 735), simulator_samples=()))
        for change in ("pins", "event", "coverage"):
            with self.subTest(change=change):
                root = Path(self.enterContext(TemporaryDirectory())).resolve()
                manifest = bundle.manifest
                writer = EvidenceWriter(root, manifest.run.to_dict())
                for record in manifest.artifacts:
                    data = fixture._read_artifact(bundle, record)
                    if change == "pins" and record.artifact_id == analysis_artifact:
                        data = wrong_pin
                    writer.add_artifact(record.artifact_id, record.collector_id, BytesIO(data))
                for event in bundle.verify():
                    data = event.to_dict()
                    if change == "event" and event.collector == analysis_collector:
                        data["payload"]["memory_bytes"] += 1
                    writer.add_event(data)
                coverage = [
                    replace(item, status=CoverageStatus.COMPLETE).to_dict()
                    if change == "coverage" and item.collector_id == analysis_collector.id else item.to_dict()
                    for item in manifest.coverage
                ]
                writer.seal(
                    ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
                    cleanup=manifest.cleanup.value, coverage=coverage, limitations=list(manifest.limitations),
                )
                forged = EvidenceBundle.open(root, RUN)
                forged.verify()
                with self.assertRaisesRegex(EvidenceError, "sealed paired QEMU resource"):
                    storage.read_paired_resource_evidence(forged)
