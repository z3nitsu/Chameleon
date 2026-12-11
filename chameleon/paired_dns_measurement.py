# SPDX-License-Identifier: GPL-3.0-or-later
"""Match guest DNS measurements to exact records in a paired TAP capture."""

from dataclasses import dataclass
from typing import Literal

from .events import RawReference
from .evidence_manifest import artifact_id as validate_artifact_id
from .network_smoke_enrollment import AnalysisPeerEnrollment
from .packet_capture_pcap import ManagedPcapRecord, iter_managed_pcap
from .paired_dns_capture_evidence import PairedDnsCaptureEvidence
from .paired_dns_measurement_protocol import MAX_REPLY_BYTES, build_query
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
    queries: dict[int, ManagedPcapRecord] = {}
    responses: dict[int, tuple[ManagedPcapRecord, bytes]] = {}
    for record in iter_managed_pcap(capture.pcap):
        try:
            datagram = _udp(memoryview(record.frame))
        except _PacketIssue as exc:
            raise PairedDnsMeasurementError("A retained record is outside the paired UDP measurement") from exc
        port = datagram.client_port
        attempt = attempts.get(port)
        if attempt is None:
            raise PairedDnsMeasurementError("A retained UDP record does not belong to a scheduled DNS attempt")
        if datagram.response:
            if port not in queries or port in responses or len(datagram.data) > MAX_REPLY_BYTES:
                raise PairedDnsMeasurementError("A retained DNS response is unpaired, repeated or oversized")
            try:
                verify_dns_readiness_reply(datagram.data, transaction=attempt.transaction_id, expected=expected_response)
            except SimulatorDnsError as exc:
                raise PairedDnsMeasurementError("A retained DNS response differs from the scheduled transaction or enrolled reply") from exc
            responses[port] = record, datagram.data
        else:
            if attempt.index != len(queries) or datagram.data != build_query(attempt.transaction_id):
                raise PairedDnsMeasurementError("A retained DNS query differs from the unique ordered schedule")
            queries[port] = record

    if queries.keys() != attempts.keys():
        raise PairedDnsMeasurementError("The paired capture does not contain every scheduled DNS query")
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
    return tuple(matches)
