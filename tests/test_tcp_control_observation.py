# SPDX-License-Identifier: GPL-3.0-or-later

"""Synthetic captures for the reviewed TCP control profile."""

from ipaddress import IPv4Address
from struct import pack
import unittest

from chameleon.events import MAX_COUNTER, ConnectionAttempt, ConnectionOutcome, EventType
from chameleon.packet_capture_pcap import PacketCapturePcap, PacketCapturePcapError, iter_managed_pcap
from chameleon.pcap import PcapError
from chameleon.simulation import ANALYSIS_ADDRESS, HTTP_PORT, SIMULATOR_ADDRESS
from chameleon.tcp_control_observation import (
    TCP_CONTROL_COLLECTOR, TcpControlIssue, TcpControlResult, describe_tcp_tap, normalize_tcp_control_pcap,
)


RUN_ID = "a" * 32
ARTIFACT_ID = "paired-transport-pcap"
SYN = 0x02
SYN_ACK = 0x12
ACK = 0x10
RST_ACK = 0x14
_ANALYSIS_IP = IPv4Address(ANALYSIS_ADDRESS).packed
_SIMULATOR_IP = IPv4Address(SIMULATOR_ADDRESS).packed
_ANALYSIS_MAC = bytes.fromhex("020000000001")
_SIMULATOR_MAC = bytes.fromhex("020000000002")


def _frame(
    flags: int, sequence: int, acknowledgment: int = 0, *, response: bool = False,
    peer_port: int = 49152, service_port: int = HTTP_PORT, options: bytes = b"",
) -> bytes:
    ethernet = _ANALYSIS_MAC + _SIMULATOR_MAC if response else _SIMULATOR_MAC + _ANALYSIS_MAC
    source_ip, destination_ip = (_SIMULATOR_IP, _ANALYSIS_IP) if response else (_ANALYSIS_IP, _SIMULATOR_IP)
    source_port, destination_port = (service_port, peer_port) if response else (peer_port, service_port)
    ip = pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(options), 0, 0x4000, 64, 6, 0, source_ip, destination_ip)
    tcp = pack(
        "!HHIIBBHHH", source_port, destination_port, sequence, acknowledgment,
        (5 + len(options) // 4) << 4, flags, 1, 0, 0,
    )
    return ethernet + b"\x08\x00" + ip + tcp + options


def _capture(*frames: bytes, nanos: tuple[int, ...] | None = None) -> bytes:
    pcap = PacketCapturePcap()
    for frame, nanoseconds in zip(frames, tuple(range(len(frames))) if nanos is None else nanos, strict=True):
        pcap.append(frame, seconds=1_780_537_621, nanoseconds=nanoseconds)
    return pcap.to_bytes()


def _observe(raw: bytes, source_sequence_start: int = 1) -> TcpControlResult:
    return normalize_tcp_control_pcap(
        raw, experiment_id=RUN_ID, artifact_id=ARTIFACT_ID, source_sequence_start=source_sequence_start,
    )


class TcpControlObservationTests(unittest.TestCase):
    def test_interval_refuses_invalid_artifact_or_implicit_capture_health(self):
        for name, gaps in (("../foreign", False), (ARTIFACT_ID, None), (ARTIFACT_ID, 0)):
            with self.subTest(name=name, gaps=gaps), self.assertRaises(PcapError):
                describe_tcp_tap(_capture(), artifact_id=name, capture_gaps=gaps)

    def test_interval_requires_a_single_unambiguous_completed_setup(self):
        syn, reply, ack = _frame(SYN, 10), _frame(SYN_ACK, 30, 11, response=True), _frame(ACK, 11, 31)
        for packets, status in (
            ((), "unavailable"),
            ((syn,), "unavailable"),
            ((syn, reply), "unavailable"),
            ((syn, _frame(RST_ACK, 0, 11, response=True)), "unavailable"),
            ((syn, reply, _frame(ACK, 11, 32)), "ambiguous"),
            ((syn, _frame(SYN_ACK, 30, 12, response=True), ack), "ambiguous"),
            ((syn, _frame(SYN_ACK, 30, 11, response=True, peer_port=49153), ack), "ambiguous"),
            ((syn, ack, reply), "ambiguous"),
            ((syn, reply, ack, _frame(SYN, 11)), "ambiguous"),
            ((syn, reply, ack, _frame(SYN, 10, peer_port=49153)), "ambiguous"),
            ((syn, syn, reply, ack), "ambiguous"),
            ((syn, reply, reply, ack), "ambiguous"),
            ((syn, reply, ack, ack), "ambiguous"),
            ((syn, reply, ack, _frame(SYN_ACK, 31, 11, response=True)), "ambiguous"),
        ):
            with self.subTest(packets=packets):
                report = describe_tcp_tap(_capture(*packets), artifact_id=ARTIFACT_ID, capture_gaps=False)
                self.assertEqual(report["status"], status)
                for key in ("syn", "syn_ack", "ack", "syn_to_syn_ack_ns"):
                    self.assertIsNone(report[key])

    def test_nonincreasing_timestamps_or_capture_gaps_withhold_setup_interval(self):
        frames = (_frame(SYN, 10), _frame(SYN_ACK, 30, 11, response=True), _frame(ACK, 11, 31))
        for stamps in ((3, 2, 4), (1, 2, 1), (1, 1, 2), (1, 2, 2)):
            with self.subTest(stamps=stamps):
                report = describe_tcp_tap(_capture(*frames, nanos=stamps), artifact_id=ARTIFACT_ID, capture_gaps=False)
                self.assertEqual(report["status"], "timestamps-not-increasing")
                self.assertIsNone(report["syn_to_syn_ack_ns"])
        report = describe_tcp_tap(_capture(*frames), artifact_id=ARTIFACT_ID, capture_gaps=True)
        self.assertEqual(report["status"], "capture-gaps")
        self.assertIsNone(report["syn_to_syn_ack_ns"])
        self.assertIsNotNone(report["syn_ack"])

    def test_interval_uses_wrapped_sequences_and_ignores_later_unrelated_acknowledgments(self):
        raw = _capture(
            _frame(SYN, 0xFFFFFFFF), _frame(SYN_ACK, 0xFFFFFFFF, 0, response=True), _frame(ACK, 0, 0),
            _frame(ACK, 19, 72), _frame(ACK, 19, 72), nanos=(12, 63, 64, 67, 71),
        )
        report = describe_tcp_tap(raw, artifact_id=ARTIFACT_ID, capture_gaps=False)
        self.assertEqual(report["status"], "paired-timestamps")
        self.assertEqual(report["syn_to_syn_ack_ns"], 51)

    def test_records_attempt_and_connected_with_exact_original_packet_references(self):
        raw = _capture(
            _frame(SYN, 10), _frame(SYN, 2, service_port=HTTP_PORT + 1),
            _frame(SYN_ACK, 30, 11, response=True), _frame(ACK, 11, 31),
            nanos=(2000, 3000, 4000, 4567),
        )
        result = _observe(raw, 9)
        attempt, outcome = result.events
        self.assertEqual([attempt.event_id, outcome.event_id], ["pcap-tcp-9", "pcap-tcp-12"])
        self.assertEqual(attempt.event_type, EventType.CONNECTION_ATTEMPT)
        self.assertEqual(outcome.event_type, EventType.CONNECTION_OUTCOME)
        self.assertEqual(attempt.payload, ConnectionAttempt("tcp", SIMULATOR_ADDRESS, HTTP_PORT, None))
        self.assertEqual(outcome.payload, ConnectionOutcome("connected", attempt.event_id, None, None))
        self.assertTrue(outcome.observed_at.timestamp.endswith(".000004+00:00"))
        records = tuple(iter_managed_pcap(raw))
        for event, source_sequence, record in zip(result.events, (9, 12), (records[0], records[3]), strict=True):
            self.assertEqual(event.experiment_id, RUN_ID)
            self.assertEqual(event.collector, TCP_CONTROL_COLLECTOR)
            self.assertEqual(event.source_sequence, source_sequence)
            self.assertEqual(event.raw_ref.artifact_id, ARTIFACT_ID)
            self.assertEqual((event.raw_ref.offset, event.raw_ref.length), (record.offset, record.length))
            self.assertEqual(raw[record.offset + 16:record.offset + event.raw_ref.length], record.frame)
        self.assertEqual(result.health.capture_completeness, "unknown")
        self.assertEqual(result.health.timestamp_resolution, "nanoseconds")
        self.assertEqual(result.health.submicrosecond_timestamps, 1)
        self.assertEqual(result.health.packet_records, 4)
        self.assertEqual(result.health.control_records, 3)
        self.assertEqual(result.health.unresolved_attempts, 0)
        self.assertEqual(dict(result.health.issues), {TcpControlIssue.OUTSIDE_SCOPE: 1})

    def test_unsigned_sequence_wrap_and_equal_capture_timestamps_are_supported(self):
        raw = _capture(_frame(SYN, 0xFFFFFFFF), _frame(SYN_ACK, 0xFFFFFFFF, 0, response=True),
                       _frame(ACK, 0, 0), nanos=(7, 7, 7))
        result = _observe(raw)
        self.assertEqual(result.events[-1].payload, ConnectionOutcome("connected", "pcap-tcp-1", None, None))
        self.assertEqual(result.health.issues, ())

    def test_direct_reset_is_a_failed_outcome_referencing_the_first_reset(self):
        reply = _frame(RST_ACK, 0, 0, response=True)
        raw = _capture(_frame(SYN, 0xFFFFFFFF), reply, reply)
        result = _observe(raw)
        self.assertEqual(result.events[-1].payload, ConnectionOutcome("failed", "pcap-tcp-1", None, None))
        self.assertEqual(result.events[-1].source_sequence, 2)
        self.assertEqual(result.events[-1].raw_ref.offset, tuple(iter_managed_pcap(raw))[1].offset)
        self.assertEqual(dict(result.health.issues), {TcpControlIssue.RETRANSMITTED_CONTROL: 1})

    def test_repeated_control_signatures_share_the_first_locator(self):
        initial = _frame(SYN, 10, options=b"\x02\x04\x05\xb4")
        repeated = _frame(SYN, 10, options=b"\x02\x04\x02\x18")
        reply = _frame(SYN_ACK, 30, 11, response=True)
        ack = _frame(ACK, 11, 31)
        raw = _capture(initial, repeated, reply, reply, ack, ack)
        result = _observe(raw)
        self.assertEqual([event.source_sequence for event in result.events], [1, 5])
        self.assertEqual(result.events[-1].payload.outcome, "connected")
        self.assertEqual(dict(result.health.issues), {TcpControlIssue.RETRANSMITTED_CONTROL: 3})

    def test_later_conflicting_packets_withhold_an_earlier_reset_outcome(self):
        opening = (_frame(SYN, 10), _frame(RST_ACK, 0, 11, response=True))
        for conflicting in (_frame(SYN_ACK, 30, 11, response=True), _frame(ACK, 11, 31),
                            _frame(RST_ACK, 0, 12, response=True)):
            with self.subTest(conflicting=conflicting):
                result = _observe(_capture(*opening, conflicting))
                self.assertEqual([event.event_type for event in result.events], [EventType.CONNECTION_ATTEMPT])
                self.assertEqual(result.health.unresolved_attempts, 1)
                self.assertEqual(dict(result.health.issues)[TcpControlIssue.AMBIGUOUS_TUPLE], 1)

    def test_cannot_match_conflicting_or_out_of_order_sequence_fields(self):
        initial, reply, ack = _frame(SYN, 10), _frame(SYN_ACK, 30, 11, response=True), _frame(ACK, 11, 31)
        for packets in (
            (initial, _frame(SYN_ACK, 30, 12, response=True), ack),
            (initial, reply, _frame(ACK, 12, 31)),
            (initial, reply, _frame(ACK, 11, 32)),
            (initial, reply, _frame(ACK, 11, 31, response=True)),
            (initial, _frame(RST_ACK, 1, 11, response=True)),
            (initial, _frame(RST_ACK, 0, 12, response=True)),
            (initial, _frame(RST_ACK, 0, 11)),
            (initial, ack, reply, ack),
            (reply, initial, ack),
            (initial, reply, _frame(SYN_ACK, 31, 11, response=True), ack),
            (initial, reply, ack, _frame(RST_ACK, 0, 11, response=True)),
        ):
            with self.subTest(packets=packets):
                result = _observe(_capture(*packets))
                self.assertEqual([event.event_type for event in result.events], [EventType.CONNECTION_ATTEMPT])
                self.assertEqual(result.health.unresolved_attempts, 1)
                self.assertEqual(dict(result.health.issues)[TcpControlIssue.AMBIGUOUS_TUPLE], 1)

    def test_later_unrelated_control_can_follow_a_confirmed_handshake(self):
        result = _observe(_capture(
            _frame(SYN, 10), _frame(SYN_ACK, 30, 11, response=True), _frame(ACK, 11, 31),
            _frame(RST_ACK, 30, 51, response=True), _frame(ACK, 51, 171),
        ))
        self.assertEqual(result.events[-1].payload.outcome, "connected")
        self.assertEqual(dict(result.health.issues), {TcpControlIssue.UNCORRELATED_CONTROL: 2})

    def test_reused_peer_port_retains_positive_attempts_and_keeps_other_tuples_independent(self):
        other = 49153
        result = _observe(_capture(
            _frame(SYN, 10), _frame(SYN, 20, peer_port=other), _frame(SYN_ACK, 30, 11, response=True),
            _frame(ACK, 11, 31), _frame(SYN, 99), _frame(RST_ACK, 0, 21, response=True, peer_port=other),
        ))
        self.assertEqual([event.source_sequence for event in result.events], [1, 2, 5, 6])
        self.assertEqual(
            [event.event_type for event in result.events],
            [EventType.CONNECTION_ATTEMPT] * 3 + [EventType.CONNECTION_OUTCOME],
        )
        self.assertEqual(result.events[-1].payload, ConnectionOutcome("failed", "pcap-tcp-2", None, None))
        self.assertEqual(result.health.unresolved_attempts, 2)
        self.assertEqual(dict(result.health.issues)[TcpControlIssue.AMBIGUOUS_TUPLE], 1)

    def test_submicrosecond_regression_withholds_timing_dependent_outcome(self):
        result = _observe(_capture(
            _frame(SYN, 10), _frame(SYN_ACK, 30, 11, response=True), _frame(ACK, 11, 31), nanos=(9001, 9000, 9002),
        ))
        self.assertEqual([event.event_type for event in result.events], [EventType.CONNECTION_ATTEMPT])
        self.assertEqual(dict(result.health.issues), {TcpControlIssue.CLOCK_ORDER: 1})
        self.assertEqual(result.health.unresolved_attempts, 1)

    def test_empty_unmatched_or_missing_packets_make_no_outcome(self):
        for packets, event_count, issues in (
            ((), 0, {}),
            ((_frame(SYN, 10),), 1, {}),
            ((_frame(SYN, 10), _frame(SYN_ACK, 30, 11, response=True)), 1, {}),
            ((_frame(RST_ACK, 0, 11, response=True),), 0, {TcpControlIssue.UNCORRELATED_CONTROL: 1}),
            ((_frame(SYN, 10, 7),), 0, {TcpControlIssue.UNCORRELATED_CONTROL: 1}),
        ):
            with self.subTest(packets=packets):
                result = _observe(_capture(*packets))
                self.assertEqual(
                    [event.event_type for event in result.events], [EventType.CONNECTION_ATTEMPT] * event_count,
                )
                self.assertEqual(result.health.unresolved_attempts, event_count)
                self.assertEqual(result.health.capture_completeness, "unknown")
                self.assertEqual(dict(result.health.issues), issues)

    def test_rejects_invalid_identity_sequence_and_malformed_managed_capture(self):
        raw = _capture(_frame(SYN, 10), _frame(RST_ACK, 0, 11, response=True))
        for invalid in (b"", bytearray(raw), raw[:-1], raw + b"\0"):
            with self.subTest(invalid=invalid), self.assertRaises(PacketCapturePcapError):
                _observe(invalid)
        for start in (True, 0, -1, MAX_COUNTER, MAX_COUNTER + 1):
            with self.subTest(start=start), self.assertRaises(PcapError):
                _observe(raw, start)
        for run_id, artifact_id in (("foreign", ARTIFACT_ID), (RUN_ID, "../foreign")):
            with self.subTest(run_id=run_id, artifact_id=artifact_id), self.assertRaises(PcapError):
                normalize_tcp_control_pcap(_capture(), experiment_id=run_id, artifact_id=artifact_id)
        self.assertEqual(_observe(raw, MAX_COUNTER - 1).events[-1].source_sequence, MAX_COUNTER)
