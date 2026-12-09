# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise managed DNS staging and publication with synthetic capture bytes."""

import unittest
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

from chameleon import network_smoke_store as storage, smoke_evidence
from chameleon.config import decode_json_object
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, EvidenceError, canonical_json
from chameleon.events import EventType, RawReference
from chameleon.fixture_receipts import FixtureId
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.pcap import PCAP_COLLECTOR
from chameleon.worlds import load_world
from test_network_smoke_definition import BOOT as ANALYSIS_BOOT, PAIRED_IMAGE, PEER as ANALYSIS_PEER, inputs
from test_network_smoke_evidence import result, transcript
from test_network_smoke_store import DEPLOYMENT, EXAMPLES, RUN
from test_paired_dns_capture_evidence import NAMESPACE, SOCKET, capture, envelope
from test_pcap import A_RECORD, dns, frame
from test_simulator_paired_console import link_frame, ready_frame
from test_simulator_paired_definition import BOOT, BOOT_POLICY, IMAGE, PEER, bind


_SCOPE = (NAMESPACE, SOCKET.ifindex)


def _peer_frame(payload, *, response=False):
    raw = frame(payload, response=response)
    analysis = bytes.fromhex(ANALYSIS_PEER.analysis_mac.replace(":", ""))
    simulator = bytes.fromhex(PEER.simulator_mac.replace(":", ""))
    return (analysis + simulator if response else simulator + analysis) + raw[12:]


class PairedDnsCaptureStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store = storage.NetworkSmokeEvidenceStore(self.root)
        self.stage = self.root / ".network-smoke" / RUN
        analysis_binding, _ = inputs(paired=True)
        provenance = storage.PairedNetworkSmokeProvenance(
            deployment_sha256=DEPLOYMENT, pair_enrollment_sha256="3" * 64,
            analysis=storage.PairedNetworkSmokeRole.from_binding(analysis_binding, ANALYSIS_BOOT),
            simulator=storage.PairedNetworkSmokeRole.from_binding(bind(), BOOT_POLICY),
            analysis_image=PAIRED_IMAGE, analysis_peer=ANALYSIS_PEER, simulator_image=IMAGE, simulator_boot=BOOT, simulator_peer=PEER,
        )
        self.world = provenance.simulator_boot.world
        self.spec = RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FIXTURE_SHA256, self.world.sha256, self.world.timeout_seconds)
        self.reservation = {
            "spec": self.spec, "world": self.world, "lab_binding_sha256": DEPLOYMENT, "vm_uuid": analysis_binding.domain_uuid,
            "snapshot_name": analysis_binding.snapshot_name, "baseline_sha256": analysis_binding.snapshot_xml_sha256,
            "paired": provenance, "dns_scope": _SCOPE,
        }
        self.prefix = link_frame() + ready_frame()
        self.query = _peer_frame(dns())
        self.reply = _peer_frame(dns(flags=0x8400, answers=(A_RECORD,)), response=True)
        self.evidence = envelope(capture(self.query, self.reply), run_id=RUN, kernel_packets=4, kernel_drops=1)

    def reserve(self, **changes):
        self.store.reserve(RUN, **(self.reservation | changes))

    def prepare(self, *, analysis=True):
        self.reserve()
        self.store.stage_simulator_readiness(RUN, self.prefix)
        if analysis:
            self.store.stage_capture(RUN, result(transcript(0)[0]))

    def terminal(self, **changes):
        return replace(RunRecord(
            RUN, "paired-analysis-lab", DEPLOYMENT, self.spec, "2026-12-08T00:00:00Z", "2026-12-08T00:00:02Z",
            Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, True, True,
        ), **changes)

    def dns_coverage(self, bundle):
        return [item for item in bundle.manifest.coverage if item.collector_id == PCAP_COLLECTOR.id]

    def test_completed_run_seals_both_raw_artifacts_and_only_partial_dns_scopes(self):
        self.prepare()
        self.store.stage_dns_capture(RUN, self.evidence)
        self.assertEqual(decode_json_object((self.stage / "reservation.json").read_bytes())["schema_version"], 3)
        self.assertEqual((self.stage / "paired-dns.stage").read_bytes(), self.evidence.metadata_bytes + self.evidence.pcap)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertEqual(reopened.observation(RUN).evidence_status, EvidenceStatus.COMPLETE)
        record = self.terminal()
        self.assertIsNone(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = reopened.publish(record)
        self.assertEqual(dict(bundle.manifest.run.collectors)[PCAP_COLLECTOR.id], PCAP_COLLECTOR.version)
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE), self.evidence)
        for name, expected in ((storage.DNS_PCAP_ARTIFACT, self.evidence.pcap),
                               (storage.DNS_METADATA_ARTIFACT, self.evidence.metadata_bytes)):
            self.assertEqual(bundle.inspect(RawReference(name, 0, len(expected))), expected)
        self.assertEqual([item.status for item in self.dns_coverage(bundle)], [CoverageStatus.PARTIAL, CoverageStatus.PARTIAL])
        events = [event for event in bundle.verify() if event.collector == PCAP_COLLECTOR]
        self.assertEqual([event.event_type for event in events], [EventType.DNS_QUERY, EventType.DNS_RESPONSE])
        for event, packet in zip(events, (self.query, self.reply), strict=True):
            self.assertEqual(bundle.inspect(event.raw_ref)[16:], packet)
        reopened.stage_dns_capture(RUN, self.evidence)
        with self.assertRaisesRegex(EvidenceError, "differs"):
            reopened.stage_dns_capture(RUN, replace(self.evidence, kernel_packets=10))

    def test_selected_missing_is_unavailable_and_cannot_be_added_after_publication(self):
        self.prepare()
        bundle = self.store.publish(self.terminal())
        self.assertEqual(dict(bundle.manifest.run.collectors)[PCAP_COLLECTOR.id], "1")
        self.assertEqual([item.status for item in self.dns_coverage(bundle)], [CoverageStatus.UNAVAILABLE] * 2)
        self.assertTrue(any("selected and no capture" in text for text in bundle.manifest.limitations))
        self.assertEqual([item for item in bundle.manifest.artifacts if item.collector_id == PCAP_COLLECTOR.id], [])
        with self.assertRaisesRegex(EvidenceError, "after paired evidence publication"):
            self.store.stage_dns_capture(RUN, self.evidence)
        with self.assertRaisesRegex(EvidenceError, "lacks the two reviewed"):
            storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE)

    def test_combined_profile_cannot_seal_or_replay_a_dns_only_capture(self):
        with self.assertRaisesRegex(EvidenceError, "explicit paired packet scope"):
            self.reserve(dns_scope=None, include_tcp=True)
        self.reserve(include_tcp=True)
        self.assertEqual(decode_json_object((self.stage / "reservation.json").read_bytes())["schema_version"], 4)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        self.store.stage_capture(RUN, result(transcript(0)[0]))
        with self.assertRaisesRegex(EvidenceError, "reserved protocol scope"):
            self.store.stage_dns_capture(RUN, self.evidence)
        self.assertFalse((self.stage / "paired-dns.stage").exists())
        combined = replace(self.evidence, include_tcp=True)
        self.store.stage_dns_capture(RUN, combined)
        bundle = storage.NetworkSmokeEvidenceStore(self.root).publish(self.terminal())
        self.assertEqual(dict(bundle.manifest.run.collectors)[PCAP_COLLECTOR.id], "2")
        self.assertEqual([(item.event_type, item.status) for item in self.dns_coverage(bundle)], [
            (EventType.CONNECTION_ATTEMPT, CoverageStatus.UNAVAILABLE), (EventType.CONNECTION_OUTCOME, CoverageStatus.UNAVAILABLE),
            (EventType.DNS_QUERY, CoverageStatus.PARTIAL), (EventType.DNS_RESPONSE, CoverageStatus.PARTIAL),
        ])
        self.assertEqual(bundle.inspect(RawReference(storage.TRANSPORT_PCAP_ARTIFACT, 0, len(combined.pcap))), combined.pcap)
        with self.assertRaisesRegex(EvidenceError, "optional DNS capture collector"):
            storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE)
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE, include_tcp=True), combined)

    def test_header_only_retains_capture_without_positive_or_absence_claim(self):
        self.prepare(analysis=False)
        empty = envelope(capture(), run_id=RUN, kernel_packets=2, kernel_drops=2)
        self.store.stage_dns_capture(RUN, empty)
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(self.store.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = self.store.publish(record)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.UNAVAILABLE)
        self.assertEqual(bundle.verify(), ())
        self.assertEqual([item.status for item in self.dns_coverage(bundle)], [CoverageStatus.UNAVAILABLE] * 2)
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle, expected_scope=_SCOPE), empty)

    def test_dns_only_interrupted_run_promotes_to_partial_with_one_positive_scope(self):
        self.prepare(analysis=False)
        observed = envelope(capture(self.query), run_id=RUN)
        self.store.stage_dns_capture(RUN, observed)
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIs(self.store.publish_terminal(record, Budget(RUN, monotonic() + 5)), EvidenceStatus.PARTIAL)
        bundle = self.store.publish(record)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertEqual([item.status for item in self.dns_coverage(bundle)], [CoverageStatus.PARTIAL, CoverageStatus.UNAVAILABLE])
        self.assertEqual([event.event_type for event in bundle.verify()], [EventType.DNS_QUERY])
        self.assertIsNone(bundle.manifest.exit_code)

    def test_dns_requires_matching_reservation_scope_run_and_prior_startup(self):
        for scope in ([NAMESPACE, SOCKET.ifindex], (NAMESPACE, True), (NAMESPACE, 0), (None, 1)):
            with self.subTest(scope=scope), self.assertRaisesRegex(EvidenceError, "namespace and analysis interface"):
                self.reserve(dns_scope=scope)
        blackout = load_world(EXAMPLES / "blackout.v1.json")
        with self.assertRaisesRegex(EvidenceError, "requires a paired"):
            self.reserve(world=blackout, spec=replace(self.spec, world_sha256=blackout.sha256), paired=None)
        self.reserve()
        with self.assertRaisesRegex(EvidenceError, "earlier simulator startup"):
            self.store.stage_dns_capture(RUN, self.evidence)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        with self.assertRaisesRegex(EvidenceError, "evidence is invalid"):
            self.store.stage_dns_capture(RUN, replace(self.evidence, run_id="e" * 32))
        foreign = replace(SOCKET, ifindex=SOCKET.ifindex + 1)
        wrong = replace(self.evidence, before=replace(self.evidence.before, identity=foreign),
                        after=replace(self.evidence.after, identity=foreign))
        with self.assertRaisesRegex(EvidenceError, "reserved namespace and interface scope"):
            self.store.stage_dns_capture(RUN, wrong)
        self.assertFalse((self.stage / "paired-dns.stage").exists())

    def test_refuses_valid_pcap_with_a_foreign_ethernet_peer(self):
        self.prepare(analysis=False)
        foreign = self.query[:6] + b"\x02\x10\x01\x01\x01\x99" + self.query[12:]
        observed = envelope(capture(foreign), run_id=RUN)
        self.assertEqual(len(observed.normalize(artifact_id=storage.DNS_PCAP_ARTIFACT).events), 1)
        with self.assertRaisesRegex(EvidenceError, "paired DNS capture evidence is invalid"):
            self.store.stage_dns_capture(RUN, observed)
        self.assertFalse((self.stage / "paired-dns.stage").exists())

    def test_original_paired_profile_stays_version_two_without_dns_collector(self):
        self.reserve(dns_scope=None)
        self.assertEqual(decode_json_object((self.stage / "reservation.json").read_bytes())["schema_version"], 2)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        with self.assertRaisesRegex(EvidenceError, "enrolled paired capture selection"):
            self.store.stage_dns_capture(RUN, self.evidence)
        bundle = self.store.publish(self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE))
        self.assertNotIn(PCAP_COLLECTOR.id, dict(bundle.manifest.run.collectors))

    def test_stage_retry_retains_exact_envelope_and_tamper_blocks_publication(self):
        self.prepare(analysis=False)
        path = self.stage / "paired-dns.stage"
        with patch.object(smoke_evidence, "_sync_directory", side_effect=OSError("lost staging acknowledgement")):
            with self.assertRaisesRegex(EvidenceError, "durably stage"):
                self.store.stage_dns_capture(RUN, self.evidence)
        original = path.read_bytes()
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        reopened.stage_dns_capture(RUN, self.evidence)
        self.assertEqual(path.read_bytes(), original)
        path.write_bytes(original[:-1] + bytes((original[-1] ^ 1,)))
        with self.assertRaisesRegex(EvidenceError, "DNS capture evidence is invalid"):
            reopened.publish(self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.PARTIAL))
        self.assertFalse((self.root / RUN).exists())

    def test_sealed_reader_rejects_resealed_changed_dns_record_and_scope(self):
        self.prepare()
        self.store.stage_dns_capture(RUN, self.evidence)
        bundle = self.store.publish(self.terminal())
        with self.assertRaisesRegex(EvidenceError, "reserved namespace and interface scope"):
            storage.read_paired_dns_capture_evidence(bundle, expected_scope=(NAMESPACE, SOCKET.ifindex + 1))
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        manifest = bundle.manifest
        writer = EvidenceWriter(root, manifest.run.to_dict())
        for artifact in manifest.artifacts:
            data = bundle.inspect(RawReference(artifact.artifact_id, 0, artifact.size_bytes))
            writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(data))
        for event in bundle.verify():
            data = event.to_dict()
            if event.event_type is EventType.DNS_QUERY:
                data["payload"]["name"] = "altered.test"
            writer.add_event(data)
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=[item.to_dict() for item in manifest.coverage],
            limitations=list(manifest.limitations),
        )
        changed = EvidenceBundle.open(root, RUN)
        changed.verify()
        with self.assertRaisesRegex(EvidenceError, "sealed DNS records or coverage differ"):
            storage.read_paired_dns_capture_evidence(changed, expected_scope=_SCOPE)

    def test_selected_scope_is_immutable_and_canonical_in_the_reservation(self):
        self.reserve()
        with self.assertRaisesRegex(EvidenceError, "differs"):
            self.reserve(dns_scope=(NAMESPACE, SOCKET.ifindex + 1))
        data = self.stage / "reservation.json"
        payload = decode_json_object(data.read_bytes())
        payload["dns_scope"]["unknown"] = True
        data.write_bytes(canonical_json(payload) + b"\n")
        with self.assertRaisesRegex(EvidenceError, "canonical enrollment"):
            self.store.stage_simulator_readiness(RUN, self.prefix)


if __name__ == "__main__":
    unittest.main()
