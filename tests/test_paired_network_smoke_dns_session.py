# SPDX-License-Identifier: GPL-3.0-or-later
"""Compose the opt-in DNS session with portable journals and evidence storage."""

from contextlib import contextmanager
from threading import Event
import unittest
from unittest.mock import patch, sentinel

from chameleon import paired_network_smoke_backend as backend, paired_network_smoke_session as session
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome
from chameleon.evidence_manifest import CoverageStatus
from chameleon.events import ConnectionAttempt, ConnectionOutcome, DnsResponse, EventType, RawReference
from chameleon.network_smoke_store import (
    DNS_METADATA_ARTIFACT, DNS_PCAP_ARTIFACT, TRANSPORT_METADATA_ARTIFACT, TRANSPORT_PCAP_ARTIFACT,
    read_paired_dns_capture_evidence,
)
from chameleon.packet_capture_pcap import PacketCapturePcap, iter_managed_pcap
from chameleon.packet_socket_observation import PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity
from chameleon.paired_dns_capture import PairedDnsCaptureError, PairedDnsCaptureResult
from chameleon.paired_dns_capture_evidence import PAIRED_TRANSPORT_PCAP_COLLECTOR, PairedDnsCaptureEvidence
from chameleon.paired_dns_filter import matches_paired_dns_frame
from chameleon.pcap import PCAP_COLLECTOR
from chameleon.replay import ReplayError
from chameleon.simulation import HTTP_PORT, SIMULATOR_ADDRESS
from chameleon.smoke_journal import Mutation
import test_paired_network_smoke_backend as fixture
from test_pcap import A_RECORD, dns, frame
from test_tcp_control_observation import ACK, SYN, SYN_ACK, _frame as tcp_frame


ANALYSIS = fixture.ANALYSIS
SIMULATOR = fixture.SIMULATOR


class _PollingRole(fixture._ScriptedRole):
    def __init__(self, test, lab, journal, require_mutation):
        super().__init__(test.scenario, lab, journal, require_mutation)
        self.test = test

    def wait_for_shutdown(self, budget, paused, *, poll=None):
        self.test.assertIsNotNone(poll)
        self.test.assertEqual(self.state, "running")
        poll(budget)
        return super().wait_for_shutdown(budget, paused)

    def stop(self, budget):
        super().stop(budget)
        self.test.timeline.append(("stop", self.role, self.test.handle_open))


class PairedNetworkSmokeDnsSessionTests(unittest.TestCase):
    def setUp(self):
        self.scenario = fixture.PairedNetworkSmokeBackendTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.timeline = []
        self.startups = []
        self.finish_budgets = []
        self.open_profiles = []
        self.handle_open = False
        self.reject_open = False
        topology = self.scenario.lab.analysis.topology
        self.scope = (topology.namespace, topology.analysis_ifindex)
        self.identity = PacketSocketIdentity(topology.analysis_ifindex, 91234, 1000)
        self.before = PacketSocketExclusivity(topology.namespace, 300, 301, self.identity)
        self.configure_capture()
        self.enterContext(patch.object(session, "PairedDomainControl", side_effect=self.role_control))
        self.enterContext(patch.object(backend, "open_paired_dns_capture", side_effect=self.open_capture))
        self.enterContext(patch.object(backend, "observe_paired_startup", side_effect=self.observe_startup))

    def configure_capture(self, *, include_tcp=False):
        self.include_tcp = include_tcp
        topology = self.scenario.lab.analysis.topology
        after = PacketSocketExclusivity(topology.namespace, 350, 351, self.identity)
        closed = PacketSocketAbsence(topology.namespace, 360, 361)
        writer = PacketCapturePcap()
        analysis_mac = bytes.fromhex(topology.link.analysis.mac_address.replace(":", ""))
        simulator_mac = bytes.fromhex(topology.link.simulator.mac_address.replace(":", ""))
        query = frame(dns())
        answer = frame(dns(flags=0x8400, answers=(A_RECORD,)), response=True)
        packets = [(query, False), (answer, True)]
        if include_tcp:
            packets.insert(1, (tcp_frame(SYN, 10), False))
            packets.extend(((tcp_frame(SYN_ACK, 30, 11, response=True), True), (tcp_frame(ACK, 11, 31), False)))
        self.frames = []
        for ordinal, (packet, reply) in enumerate(packets):
            macs = analysis_mac + simulator_mac if reply else simulator_mac + analysis_mac
            packet = macs + packet[12:]
            self.assertTrue(matches_paired_dns_frame(topology, packet, include_tcp=include_tcp))
            self.frames.append(packet)
            writer.append(packet, seconds=1_780_537_621, nanoseconds=456_123_001 + ordinal)
        self.result = PairedDnsCaptureResult(
            self.scenario.run_id, self.before, after, closed, writer.to_bytes(), writer.record_count, writer.record_count + 1, 1, None,
        )
        self.dns_evidence = PairedDnsCaptureEvidence.from_capture(self.result, include_tcp=include_tcp)

    def role_control(self, lab, journal, *, operator_authorized, require_mutation):
        self.assertIs(operator_authorized, True)
        role = _PollingRole(self, lab, journal, require_mutation)
        self.scenario.roles[lab.role] = role
        return role

    def observe_startup(self, policy, paused, view, budget, *, first=None, socket_identity=None, **options):
        observed = self.scenario.observe_startup(policy, paused, view, budget, first=first, **options)
        self.startups.append((first, observed, socket_identity))
        if socket_identity is not None:
            self.assertTrue(self.handle_open)
            self.assertEqual(socket_identity, self.identity)
            self.assertEqual(first, self.startups[-2][1])
        self.timeline.append(("startup", socket_identity))
        return observed

    @contextmanager
    def open_capture(self, startup, budget, *, operator_authorized, include_tcp=False):
        budget.check()
        self.assertIs(operator_authorized, True)
        self.assertIs(include_tcp, self.include_tcp)
        self.open_profiles.append(include_tcp)
        self.assertEqual(startup, self.startups[-1][1])
        self.assertIsNotNone(self.startups[-1][0])
        self.assertEqual(self.scenario.states, {ANALYSIS: "paused", SIMULATOR: "running"})
        self.timeline.append(("open",))
        if self.reject_open:
            raise PairedDnsCaptureError("scripted socket setup refusal")
        self.handle_open = True
        try:
            yield self
        finally:
            self.handle_open = False
            self.timeline.append(("close",))

    def verify_socket(self, budget):
        budget.check()
        self.assertTrue(self.handle_open)
        self.assertEqual(self.scenario.states, {ANALYSIS: "paused", SIMULATOR: "running"})
        self.timeline.append(("verify",))
        return self.before

    def drain(self, budget):
        budget.check()
        self.assertTrue(self.handle_open)
        self.assertEqual(self.scenario.states[ANALYSIS], "running")
        self.timeline.append(("drain",))
        return False

    def finish(self, budget):
        budget.check()
        self.assertTrue(self.handle_open)
        self.assertEqual(self.scenario.states[ANALYSIS], "off")
        self.assertTrue(self.scenario.roles[ANALYSIS].journal.acknowledged(budget.run_id, Mutation.RESUME))
        self.finish_budgets.append(budget)
        self.timeline.append(("finish", self.scenario.states[SIMULATOR]))
        return self.result

    def session(self, *, capture_tcp=False):
        return session.PairedNetworkSmokeSession(
            self.scenario.lab, self.scenario.root, operator_authorized=True, capture_dns=True, capture_tcp=capture_tcp,
        )

    def assert_dns_bundle(self):
        bundle = self.scenario.bundle()
        self.scenario.assert_retained_host_admission(bundle, capture_scope=self.scope)
        self.assertEqual(read_paired_dns_capture_evidence(bundle, expected_scope=self.scope), self.dns_evidence)
        packets = [item for item in bundle.verify() if item.collector == PCAP_COLLECTOR]
        self.assertEqual([item.event_type for item in packets], [EventType.DNS_QUERY, EventType.DNS_RESPONSE])
        for event, frame_bytes in zip(packets, self.frames, strict=True):
            self.assertEqual(bundle.inspect(event.raw_ref)[16:], frame_bytes)
        self.assertEqual({item.status for item in bundle.manifest.coverage if item.collector_id == PCAP_COLLECTOR.id},
                         {CoverageStatus.PARTIAL})

    def test_opt_in_arms_after_readiness_rechecks_before_resume_and_seals_capture(self):
        record = self.session().run()
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.exit_code, record.pending),
                         (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, 0, False))
        self.assertEqual(self.timeline, [
            ("startup", None), ("startup", None), ("open",), ("verify",), ("startup", self.identity), ("verify",),
            ("drain",), ("finish", "running"), ("close",), ("stop", ANALYSIS, False), ("stop", SIMULATOR, False),
        ])
        self.assertEqual(self.open_profiles, [False])
        self.assert_dns_bundle()

    def test_socket_setup_failure_blocks_analysis_and_resets_both_domains(self):
        self.reject_open = True
        record = self.session().run()
        self.assertEqual((record.cleanup, record.evidence, record.exit_code, record.pending),
                         (CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, None, False))
        self.assertNotIn((ANALYSIS, Mutation.RESUME), self.scenario.mutations)
        self.assertEqual(self.scenario.mutations[-1], (SIMULATOR, Mutation.RESET))
        self.assertEqual(self.scenario.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.assertEqual(self.timeline, [
            ("startup", None), ("startup", None), ("open",), ("stop", ANALYSIS, False), ("stop", SIMULATOR, False),
        ])
        bundle = self.scenario.bundle()
        self.assertFalse({DNS_PCAP_ARTIFACT, DNS_METADATA_ARTIFACT} & {item.artifact_id for item in bundle.manifest.artifacts})
        self.assertEqual({item.status for item in bundle.manifest.coverage if item.collector_id == PCAP_COLLECTOR.id},
                         {CoverageStatus.UNAVAILABLE})

    def test_cancellation_after_analysis_resume_finishes_capture_after_both_stops(self):
        self.scenario.cancel_analysis_after_ack = True
        cancellation = Event()
        record = self.session().run(cancellation=cancellation)
        self.assertTrue(cancellation.is_set())
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.exit_code, record.pending),
                         (Outcome.CANCELLED, CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL, None, False))
        self.assertEqual(self.timeline[-4:], [
            ("stop", ANALYSIS, True), ("stop", SIMULATOR, True), ("finish", "off"), ("close",),
        ])
        self.assertNotIn(("drain",), self.timeline)
        self.assertEqual(len(self.finish_budgets), 1)
        self.assertIsNone(self.finish_budgets[0].cancellation)
        self.assertEqual(self.scenario.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.assert_dns_bundle()

    def test_replay_requires_the_same_dns_policy_and_verifies_sealed_capture_before_dispatch(self):
        source = self.session().run()
        default = session.PairedNetworkSmokeSession(self.scenario.lab, self.scenario.root, operator_authorized=True)
        with (
            patch.object(Controller, "run", return_value=sentinel.replayed) as dispatch,
            patch.object(session, "read_paired_dns_capture_evidence", wraps=read_paired_dns_capture_evidence) as read,
        ):
            with self.assertRaisesRegex(ReplayError, "collector policy"):
                default.replay(source.run_id)
            dispatch.assert_not_called()
            read.assert_not_called()
            self.assertIs(self.session().replay(source.run_id), sentinel.replayed)
        dispatch.assert_called_once_with(source.spec, cancellation=None)
        read.assert_called_once()
        self.assertEqual(read.call_args.kwargs, {"expected_scope": self.scope, "include_tcp": False})

    def test_combined_session_seals_ordered_dns_and_tcp_controls_and_binds_replay_profile(self):
        self.configure_capture(include_tcp=True)
        mixed = self.session(capture_tcp=True)
        record = mixed.run()
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.exit_code, record.pending),
                         (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, 0, False))
        self.assertEqual(self.open_profiles, [True])
        bundle = self.scenario.bundle()
        self.assertEqual(read_paired_dns_capture_evidence(bundle, expected_scope=self.scope, include_tcp=True), self.dns_evidence)
        self.assertEqual(dict(bundle.manifest.run.collectors)[PCAP_COLLECTOR.id], "2")
        artifacts = {item.artifact_id for item in bundle.manifest.artifacts}
        self.assertTrue({TRANSPORT_PCAP_ARTIFACT, TRANSPORT_METADATA_ARTIFACT} <= artifacts)
        self.assertFalse({DNS_PCAP_ARTIFACT, DNS_METADATA_ARTIFACT} & artifacts)
        packets = [event for event in bundle.verify() if event.collector.id == PCAP_COLLECTOR.id]
        query, attempt, response, outcome = packets
        self.assertEqual((query.event_type, attempt.event_type, response.event_type, outcome.event_type), (
            EventType.DNS_QUERY, EventType.CONNECTION_ATTEMPT, EventType.DNS_RESPONSE, EventType.CONNECTION_OUTCOME,
        ))
        self.assertEqual(attempt.payload, ConnectionAttempt("tcp", SIMULATOR_ADDRESS, HTTP_PORT, None))
        self.assertEqual(outcome.payload, ConnectionOutcome("connected", attempt.event_id, None, None))
        self.assertEqual(response.payload, DnsResponse(query.payload.name, query.payload.query_type, 0, (SIMULATOR_ADDRESS,)))
        records = tuple(iter_managed_pcap(self.result.pcap))
        for sequence, (event, original) in enumerate(zip(packets, (records[0], records[1], records[2], records[4]), strict=True), 1):
            self.assertEqual((event.collector, event.source_sequence), (PAIRED_TRANSPORT_PCAP_COLLECTOR, sequence))
            self.assertEqual(event.raw_ref, RawReference(TRANSPORT_PCAP_ARTIFACT, original.offset, original.length))
            self.assertEqual(bundle.inspect(event.raw_ref)[16:], original.frame)
        coverage = {(item.event_type, item.status) for item in bundle.manifest.coverage if item.collector_id == PCAP_COLLECTOR.id}
        self.assertEqual(coverage, {(event.event_type, CoverageStatus.PARTIAL) for event in packets})

        with (
            patch.object(Controller, "run", return_value=sentinel.replayed) as dispatch,
            patch.object(session, "read_paired_dns_capture_evidence", wraps=read_paired_dns_capture_evidence) as read,
        ):
            with self.assertRaisesRegex(ReplayError, "collector policy"):
                self.session().replay(record.run_id)
            read.assert_not_called()
            dispatch.assert_not_called()
            self.assertIs(mixed.replay(record.run_id), sentinel.replayed)
        dispatch.assert_called_once_with(record.spec, cancellation=None)
        read.assert_called_once()
        self.assertEqual(read.call_args.kwargs, {"expected_scope": self.scope, "include_tcp": True})
