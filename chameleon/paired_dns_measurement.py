# SPDX-License-Identifier: GPL-3.0-or-later
"""Match guest DNS measurements to exact records in a paired TAP capture."""

from dataclasses import dataclass, field
from hashlib import sha256
from typing import Literal

from .events import RawReference
from .evidence_manifest import artifact_id as validate_artifact_id
from .network_smoke_enrollment import AnalysisPeerEnrollment
from .packet_capture_pcap import ManagedPcapRecord, iter_managed_pcap
from .paired_dns_capture_evidence import PairedDnsCaptureEvidence, paired_udp_checksum_form
from .paired_dns_measurement_protocol import MAX_REPLY_BYTES, TERMINAL_CLIENT_PORT, TERMINAL_TRANSACTION_ID, build_query
from .paired_dns_measurement_receipts import PairedDnsMeasurementAttempt, decode_paired_dns_measurement_receipts
from .pcap import _PacketIssue, _udp
from .simulator_dns import SimulatorDnsError, verify_dns_readiness_reply
from .simulator_peer_enrollment import SimulatorPeerEnrollment


class PairedDnsMeasurementError(ValueError):
    """The supplied observations cannot support an exact paired measurement."""


@dataclass(frozen=True, slots=True)
class PairedDnsMeasurementMatch:
    receipt: PairedDnsMeasurementAttempt
    query: RawReference
    response: RawReference | None

    @property
    def send_to_observation_bounds_ns(self) -> tuple[int, int] | None:
        """Report guest userspace elapsed bounds from the bracketed send."""
        if self.receipt.reply is None:
            return None
        attempt = self.receipt
        return attempt.observed_ns - attempt.send_finished_ns, attempt.observed_ns - attempt.send_started_ns


@dataclass(frozen=True, slots=True)
class PairedDnsMeasurementWindow:
    """Verified attempts, their exact query frames, and the separate terminal query."""

    attempts: tuple[PairedDnsMeasurementMatch, ...]
    terminal_query: RawReference
    terminal_response: RawReference | None
    terminal_query_frame_sha256: str
    terminal_frame: bytes = field(repr=False)
    attempt_query_frames: tuple[bytes, ...] = field(repr=False)


def match_paired_dns_measurement(
    stdout: bytes, capture: PairedDnsCaptureEvidence, *, analysis: AnalysisPeerEnrollment,
    simulator: SimulatorPeerEnrollment, expected_response: Literal["address", "nxdomain"],
    capture_artifact_id: str, stdout_artifact_id: str,
) -> tuple[PairedDnsMeasurementMatch, ...]:
    """Match every attempt within one caller-verified run and capture scope.

    A guest deadline remains a guest observation even if the TAP saw a reply.
    Capture accounting describes the socket sample. The caller verifies shared
    run provenance and capture admission before using these measurements.
    """
    matches, _, _, _ = _match_paired_dns_measurement(
        stdout, capture, analysis=analysis, simulator=simulator, expected_response=expected_response,
        capture_artifact_id=capture_artifact_id, stdout_artifact_id=stdout_artifact_id, include_terminal=False,
    )
    return matches


def match_paired_dns_measurement_window(
    stdout: bytes, capture: PairedDnsCaptureEvidence, *, analysis: AnalysisPeerEnrollment,
    simulator: SimulatorPeerEnrollment, expected_response: Literal["address", "nxdomain"],
    capture_artifact_id: str, stdout_artifact_id: str,
) -> PairedDnsMeasurementWindow:
    """Match the eight attempts and the reviewed terminal query without counting it as an attempt."""
    matches, query, response, attempt_query_frames = _match_paired_dns_measurement(
        stdout, capture, analysis=analysis, simulator=simulator, expected_response=expected_response,
        capture_artifact_id=capture_artifact_id, stdout_artifact_id=stdout_artifact_id, include_terminal=True,
    )
    if query is None:
        raise PairedDnsMeasurementError("The paired capture does not contain its scheduled terminal DNS query")
    return PairedDnsMeasurementWindow(
        matches, RawReference(capture_artifact_id, query.offset, query.length),
        None if response is None else RawReference(capture_artifact_id, response.offset, response.length),
        sha256(query.frame).hexdigest(), query.frame, attempt_query_frames,
    )


def _match_paired_dns_measurement(
    stdout: bytes, capture: PairedDnsCaptureEvidence, *, analysis: AnalysisPeerEnrollment,
    simulator: SimulatorPeerEnrollment, expected_response: Literal["address", "nxdomain"],
    capture_artifact_id: str, stdout_artifact_id: str, include_terminal: bool,
) -> tuple[
    tuple[PairedDnsMeasurementMatch, ...], ManagedPcapRecord | None, ManagedPcapRecord | None, tuple[bytes, ...],
]:
    validate_artifact_id(capture_artifact_id)
    if capture_artifact_id == stdout_artifact_id:
        raise PairedDnsMeasurementError("Guest stdout and TAP capture require distinct artifact identities")
    receipts = decode_paired_dns_measurement_receipts(stdout, artifact_id=stdout_artifact_id)
    if receipts.reported_exit_code != 0:
        raise PairedDnsMeasurementError("A complete guest DNS measurement transcript is required")
    if type(capture) is not PairedDnsCaptureEvidence or capture.include_tcp:
        raise PairedDnsMeasurementError("A closed paired DNS-only capture is required")
    if capture.kernel_drops or capture.limit is not None or capture.kernel_packets != capture.packet_records:
        raise PairedDnsMeasurementError("The paired capture has drops or incomplete socket accounting")
    if type(expected_response) is not str or expected_response not in ("address", "nxdomain"):
        raise PairedDnsMeasurementError("An enrolled simulator DNS response is required")
    capture.require_peer_frames(analysis, simulator)

    attempts = {attempt.client_port: attempt for attempt in receipts.attempts}
    schedule = {port: (attempt.index, attempt.transaction_id) for port, attempt in attempts.items()}
    if include_terminal:
        schedule[TERMINAL_CLIENT_PORT] = (len(attempts), TERMINAL_TRANSACTION_ID)
    queries: dict[int, ManagedPcapRecord] = {}
    responses: dict[int, tuple[ManagedPcapRecord, bytes]] = {}
    for record in iter_managed_pcap(capture.pcap):
        if paired_udp_checksum_form(record.frame) is None:
            raise PairedDnsMeasurementError("A retained DNS frame has an invalid IPv4 header, extent or UDP checksum")
        try:
            datagram = _udp(memoryview(record.frame))
        except _PacketIssue as exc:
            raise PairedDnsMeasurementError("A retained record is outside the paired UDP measurement") from exc
        port = datagram.client_port
        planned = schedule.get(port)
        if planned is None:
            raise PairedDnsMeasurementError("A retained UDP record does not belong to a scheduled DNS attempt")
        index, transaction = planned
        if datagram.response:
            if port not in queries or port in responses or len(datagram.data) > MAX_REPLY_BYTES:
                raise PairedDnsMeasurementError("A retained DNS response is unpaired, repeated or oversized")
            # The fixture completes each receive before issuing the next query.
            # A cutoff without a received datagram leaves later TAP replies possible.
            if port in attempts and attempts[port].reply is not None and len(queries) > index + 1:
                raise PairedDnsMeasurementError("The TAP recorded a guest-reported DNS reply after the next query")
            try:
                verify_dns_readiness_reply(datagram.data, transaction=transaction, expected=expected_response)
            except SimulatorDnsError as exc:
                raise PairedDnsMeasurementError("A retained DNS response differs from the scheduled transaction or enrolled reply") from exc
            responses[port] = record, datagram.data
        else:
            if index != len(queries) or datagram.data != build_query(transaction):
                if port == TERMINAL_CLIENT_PORT:
                    raise PairedDnsMeasurementError("The terminal DNS query is early, repeated or differs from its scheduled payload")
                raise PairedDnsMeasurementError("A retained DNS query differs from the unique ordered schedule")
            queries[port] = record

    if not attempts.keys() <= queries.keys():
        raise PairedDnsMeasurementError("The paired capture does not contain every scheduled DNS query")
    terminal_query = queries.get(TERMINAL_CLIENT_PORT)
    terminal_response = responses.get(TERMINAL_CLIENT_PORT)
    matches = []
    for port, attempt in attempts.items():
        query = queries[port]
        response = responses.get(port)
        if attempt.reply is not None and (response is None or response[1] != attempt.reply):
            raise PairedDnsMeasurementError("A guest DNS datagram differs from the retained TAP response")
        reply_record = response[0] if response is not None else None
        matches.append(PairedDnsMeasurementMatch(
            attempt, RawReference(capture_artifact_id, query.offset, query.length),
            None if reply_record is None else RawReference(capture_artifact_id, reply_record.offset, reply_record.length),
        ))
    terminal_reply_record = None if terminal_response is None else terminal_response[0]
    attempt_query_frames = tuple(queries[port].frame for port in attempts) if include_terminal else ()
    return tuple(matches), terminal_query, terminal_reply_record, attempt_query_frames
