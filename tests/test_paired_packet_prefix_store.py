# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain interrupted TAP prefixes without claiming packet observations or coverage."""

from dataclasses import replace
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import network_smoke_store as storage, smoke_evidence
from chameleon.config import decode_json_object
from chameleon.controller import Budget, EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import CoverageStatus, EvidenceError, canonical_json
from chameleon.events import EventType
from chameleon.paired_dns_capture_evidence import PairedPacketPrefix
from chameleon.pcap import PCAP_COLLECTOR
from test_network_smoke_store import RUN
from test_paired_dns_capture_evidence import AFTER, BEFORE, NAMESPACE, SOCKET, auxdata, capture, tcp_control
import test_paired_packet_inspection as packet_fixture


class PairedPacketPrefixStoreTests(unittest.TestCase):
    def setUp(self):
        fixture = packet_fixture.PairedPacketInspectionTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.capture = fixture.capture
        self.store = self.capture.store
        self.admission = fixture.admission
        self.path = self.capture.stage / "paired-dns.stage"
        self.query, self.reply = fixture.query, fixture.reply
        self.prefix = self.make_prefix(self.query, self.reply)
        self.failed = self.capture.terminal(outcome=Outcome.FAILED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)

    def make_prefix(self, *frames, tcp=False):
        return PairedPacketPrefix(
            run_id=RUN, before=BEFORE, after=AFTER, pcap=capture(*frames).to_bytes(), packet_records=len(frames),
            limit=None, include_tcp=tcp, packet_auxdata=tuple(auxdata(frame, 9) for frame in frames),
        )

    def assert_diagnostic_only(self, bundle, prefix):
        events = bundle.verify()
        storage.verify_paired_packet_events(bundle, verified_events=events)
        self.assertEqual(storage.read_paired_packet_prefix(bundle), prefix)
        receipt = decode_json_object(prefix.metadata_bytes)
        self.assertEqual(receipt["capture_completeness"], "incomplete")
        self.assertFalse({"kernel_packets", "kernel_drops", "closed"} & receipt.keys())
        with self.assertRaises(EvidenceError):
            storage.read_paired_dns_capture_evidence(bundle, expected_scope=self.admission.capture_scope,
                                                     include_tcp=prefix.include_tcp)
        artifacts = {a.artifact_id for a in bundle.manifest.artifacts if a.collector_id == PCAP_COLLECTOR.id}
        expected = {
            storage.PACKET_PREFIX_PCAP_ARTIFACT: prefix.pcap,
            storage.PACKET_PREFIX_METADATA_ARTIFACT: prefix.metadata_bytes,
        }
        self.assertEqual(artifacts, expected.keys())
        for name, raw in expected.items():
            with bundle.open_artifact(name) as stream:
                self.assertEqual(stream.read(), raw)
        self.assertFalse(any(event.collector.id == PCAP_COLLECTOR.id for event in events))
        kinds = {EventType.DNS_QUERY, EventType.DNS_RESPONSE}
        if prefix.include_tcp:
            kinds.update((EventType.CONNECTION_ATTEMPT, EventType.CONNECTION_OUTCOME))
        scopes = self.capture.dns_coverage(bundle)
        self.assertEqual({item.event_type for item in scopes}, kinds)
        for scope in scopes:
            self.assertIs(scope.status, CoverageStatus.UNAVAILABLE)
            self.assertEqual((scope.window_start, scope.window_end, scope.artifact_id), (None, None, None))

    def test_restart_retains_exact_prefix_without_upgrading_unavailable_evidence(self):
        self.capture.prepare(analysis=False, host_admission=self.admission)
        self.store.stage_packet_prefix(RUN, self.prefix)
        reopened = storage.NetworkSmokeEvidenceStore(self.capture.root)
        self.assertIs(reopened.observation(RUN, interrupted=True).evidence_status, EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(reopened.publish_terminal(self.failed, Budget(RUN, monotonic() + 5)))
        bundle = reopened.publish(self.failed)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.UNAVAILABLE)
        self.assertEqual(bundle.verify(), ())
        self.assert_diagnostic_only(bundle, self.prefix)
        reopened.stage_packet_prefix(RUN, self.prefix)
        self.assertEqual(reopened.publish(self.failed).manifest.sha256, bundle.manifest.sha256)

    def test_combined_prefix_preserves_independent_interrupted_analysis_events(self):
        self.capture.prepare(include_tcp=True, host_admission=self.admission)
        syn = self.query[:12] + tcp_control(0x02, 10)[12:]
        prefix = self.make_prefix(self.query, syn, self.reply, tcp=True)
        self.store.stage_packet_prefix(RUN, prefix)
        bundle = self.store.publish(replace(self.failed, evidence=EvidenceStatus.PARTIAL))
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.PARTIAL)
        self.assertIn(EventType.PROCESS_START, [event.event_type for event in bundle.verify()])
        self.assert_diagnostic_only(bundle, prefix)

    def test_prefix_cannot_replace_a_closed_capture(self):
        self.capture.prepare(host_admission=self.admission)
        self.store.stage_dns_capture(RUN, self.capture.evidence)
        with self.assertRaises(EvidenceError):
            self.store.stage_packet_prefix(RUN, self.prefix)
        bundle = self.store.publish(self.capture.terminal())
        self.assertEqual(storage.read_paired_dns_capture_evidence(bundle), self.capture.evidence)
        with self.assertRaises(EvidenceError):
            storage.read_paired_packet_prefix(bundle)

    def test_prefix_cannot_be_added_after_publication_without_a_capture(self):
        self.capture.prepare(analysis=False, host_admission=self.admission)
        bundle = self.store.publish(self.failed)
        with self.assertRaises(EvidenceError):
            self.store.stage_packet_prefix(RUN, self.prefix)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.store.publish(self.failed).manifest.sha256, bundle.manifest.sha256)

    def test_lost_acknowledgement_allows_only_identical_retry_and_tamper_blocks_publication(self):
        self.capture.prepare(analysis=False, host_admission=self.admission)
        with patch.object(smoke_evidence, "_sync_directory", side_effect=OSError("lost staging acknowledgement")):
            with self.assertRaises(EvidenceError):
                self.store.stage_packet_prefix(RUN, self.prefix)
        original = self.path.read_bytes()
        reopened = storage.NetworkSmokeEvidenceStore(self.capture.root)
        reopened.stage_packet_prefix(RUN, self.prefix)
        with self.assertRaises(EvidenceError):
            reopened.stage_packet_prefix(RUN, self.make_prefix(self.query))
        with self.assertRaises(EvidenceError):
            reopened.stage_dns_capture(RUN, self.capture.evidence)
        self.assertEqual(self.path.read_bytes(), original)
        self.path.write_bytes(original[:-1] + bytes((original[-1] ^ 1,)))
        with self.assertRaises(EvidenceError):
            reopened.publish(self.failed)
        self.assertFalse((self.capture.root / RUN).exists())

    def test_requires_prior_startup_and_a_separately_recorded_scope(self):
        self.capture.reserve()
        with self.assertRaises(EvidenceError):
            self.store.stage_packet_prefix(RUN, self.prefix)
        admission = replace(self.admission, capture_scope=None)
        self.store.stage_simulator_readiness(RUN, self.capture.prefix, host_admission=admission)
        with self.assertRaises(EvidenceError):
            self.store.stage_packet_prefix(RUN, self.prefix)
        self.assertFalse(self.path.exists())

    def test_legacy_startup_without_host_admission_cannot_authorize_a_prefix(self):
        self.capture.prepare(analysis=False)
        with self.assertRaises(EvidenceError):
            self.store.stage_packet_prefix(RUN, self.prefix)
        self.assertFalse(self.path.exists())

    def test_rejects_another_run_interface_protocol_profile_or_foreign_frame(self):
        self.capture.prepare(analysis=False, host_admission=self.admission)
        other = replace(SOCKET, ifindex=SOCKET.ifindex + 1)
        wrong = replace(self.prefix, before=replace(BEFORE, identity=other), after=replace(AFTER, identity=other))
        foreign = self.query[:6] + bytes.fromhex("021001010199") + self.query[12:]
        for kind, prefix in (
            ("run", replace(self.prefix, run_id="e" * 32)),
            ("interface", wrong),
            ("protocol", replace(self.prefix, include_tcp=True)),
            ("peer", self.make_prefix(foreign, self.reply)),
        ):
            with self.subTest(kind=kind), self.assertRaises(EvidenceError):
                self.store.stage_packet_prefix(RUN, prefix)
        self.assertFalse(self.path.exists())

    def assert_rejected(self, bundle):
        verified = bundle.verify()
        with self.assertRaises(EvidenceError):
            storage.read_paired_packet_prefix(bundle, expected_scope=self.admission.capture_scope)
        with self.assertRaises(EvidenceError):
            storage.verify_paired_packet_events(bundle, verified_events=verified)

    def test_resealed_artifacts_must_match_admission_peer_and_receipt_type(self):
        self.capture.prepare(analysis=False, host_admission=self.admission)
        self.store.stage_packet_prefix(RUN, self.prefix)
        bundle = self.store.publish(self.failed)
        with bundle.open_artifact(storage.PAIRED_STARTUP_INDEX) as stream:
            index = decode_json_object(stream.read())
        other = replace(self.admission, capture_scope=(NAMESPACE, SOCKET.ifindex + 1))
        foreign = self.make_prefix(self.query[:6] + bytes.fromhex("021001010199") + self.query[12:], self.reply)
        for kind, changes in (
            ("missing scope", {storage.PAIRED_STARTUP_INDEX: canonical_json(
                index | {"host_admission": replace(self.admission, capture_scope=None).to_dict()}) + b"\n"}),
            ("changed scope", {storage.PAIRED_STARTUP_INDEX: canonical_json(
                index | {"host_admission": other.to_dict()}) + b"\n"}),
            ("changed PCAP", {storage.PACKET_PREFIX_PCAP_ARTIFACT: foreign.pcap}),
            ("changed peer", {storage.PACKET_PREFIX_PCAP_ARTIFACT: foreign.pcap,
                              storage.PACKET_PREFIX_METADATA_ARTIFACT: foreign.metadata_bytes}),
            ("closed receipt", {storage.PACKET_PREFIX_METADATA_ARTIFACT: self.capture.evidence.metadata_bytes}),
        ):
            with self.subTest(kind=kind):
                self.assert_rejected(self.capture._reseal(bundle, artifact_replacements=changes))

    def test_prefix_requires_explicit_unavailable_coverage_and_limitation_on_readback(self):
        self.capture.prepare(analysis=False, host_admission=self.admission)
        self.store.stage_packet_prefix(RUN, self.prefix)
        bundle = self.store.publish(self.failed)
        self.assert_rejected(self.capture._reseal(bundle, change="omit-coverage"))
        self.assert_rejected(self.capture._reseal(bundle, change="alias"))
        manifest = bundle.manifest.to_dict()
        manifest["limitations"] = []
        (self.capture.root / RUN / "manifest.json").write_bytes(canonical_json(manifest) + b"\n")
        self.assert_rejected(EvidenceBundle.open(self.capture.root, RUN))
