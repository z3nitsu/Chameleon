# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the DNS exchange at the interruption point of a paired qualification."""

from .config import ConfigurationError
from .events import MAX_COUNTER
from .network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from .packet_capture_pcap import iter_managed_pcap
from .paired_dns_capture_evidence import PairedDnsCaptureEvidence, PairedPacketPrefix, paired_udp_checksum_form
from .paired_dns_filter import matches_enrolled_dns_frame
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .pcap import _PacketIssue, _udp
from .simulator_dns import SimulatorDnsError, build_dns_readiness_query, verify_dns_readiness_reply


_DNS_HEADER_BYTES = 12


def require_interruption_profile(lab: PairedNetworkSmokeLab) -> None:
    """Refuse an incompatible world or fixture before starting the pair."""
    if type(lab) is not PairedNetworkSmokeLab or lab.analysis.image.fixture_sha256 != NETWORK_SMOKE_FILES_FIXTURE_SHA256:
        raise ConfigurationError("Interruption qualification requires the paired network-smoke v2 fixture")
    network = lab.world.settings()["network"]
    dns = network["dns"]
    if dns["mode"] != "simulated" or network["packet_loss_percent"] == 100:
        raise ConfigurationError("Interruption qualification requires a responding simulated DNS service")


def verify_interrupted_exchange(prefix: PairedPacketPrefix, *, lab: PairedNetworkSmokeLab, run_id: str) -> None:
    """Require one fixture exchange on the analysis TAP without inferring delivery or capture completeness."""
    require_interruption_profile(lab)
    if type(prefix) is not PairedPacketPrefix or type(run_id) is not str or prefix.run_id != run_id:
        raise ConfigurationError("An interrupted packet prefix from the selected run is required")
    topology = lab.analysis.topology
    if prefix.before.namespace != topology.namespace or prefix.before.identity.ifindex != topology.analysis_ifindex:
        raise ConfigurationError("The interrupted capture differs from the enrolled analysis TAP")
    if prefix.include_tcp or prefix.limit is not None or prefix.packet_records != 2:
        raise ConfigurationError("The interrupted capture must contain exactly two DNS records without a capture limit")
    _verify_exchange(prefix, lab)


def verify_reference_exchange(sample: PairedDnsCaptureEvidence, lab: PairedNetworkSmokeLab) -> None:
    """Apply the trigger's DNS checks to an earlier closed capture, which can also contain TCP."""
    if type(sample) is not PairedDnsCaptureEvidence or sample.limit is not None or sample.kernel_drops:
        raise ConfigurationError("Interruption requires a closed reference capture without limits or socket drops")
    _verify_exchange(sample, lab)


def latest_capture_end_ns(sample: PairedDnsCaptureEvidence | PairedPacketPrefix, lab: PairedNetworkSmokeLab) -> int:
    """Bound host observations from socket opening, which follows the execution budget start."""
    return min(MAX_COUNTER, sample.before.before_ns + lab.run_spec.timeout_seconds * 1_000_000_000)


def _verify_exchange(sample: PairedDnsCaptureEvidence | PairedPacketPrefix, lab: PairedNetworkSmokeLab) -> None:
    # A successful reference also closes the socket before execution returns.
    last = sample.closed if isinstance(sample, PairedDnsCaptureEvidence) else sample.after
    if last.after_ns > latest_capture_end_ns(sample, lab):
        raise ConfigurationError("The packet observation exceeds the enrolled execution window")
    dns = lab.world.settings()["network"]["dns"]
    analysis, simulator = lab.analysis.peer_enrollment, lab.simulator.peer_enrollment
    try:
        sample.require_peer_frames(analysis, simulator)
        request, reply = (
            record for record in iter_managed_pcap(sample.pcap)
            if not sample.include_tcp or matches_enrolled_dns_frame(analysis, simulator, record.frame)
        )
        query = _udp(memoryview(request.frame))
        answer = _udp(memoryview(reply.frame))
    except (ValueError, _PacketIssue) as exc:
        raise ConfigurationError("The interrupted capture differs from the enrolled DNS peers or UDP framing") from exc
    if (
        query.response or not answer.response or query.client_port != answer.client_port
        or query.client_ip != answer.client_ip
        or (request.seconds, request.nanoseconds) > (reply.seconds, reply.nanoseconds)
    ):
        raise ConfigurationError("The interrupted capture lacks an ordered DNS exchange on one client socket")
    # A TAP can retain just the checksum seed before offload completion. That
    # seed covers no payload, so validate the original DNS bytes independently.
    if any(paired_udp_checksum_form(record.frame) not in ("full", "partial") for record in (request, reply)):
        raise ConfigurationError("The interrupted capture lacks valid IPv4 and full or partial UDP checksums")
    transaction = int.from_bytes(query.data[:2], "big")
    if query.data != build_dns_readiness_query(transaction):
        raise ConfigurationError("The interrupted DNS query differs from the reviewed fixture")
    if answer.data[_DNS_HEADER_BYTES:len(query.data)] != query.data[_DNS_HEADER_BYTES:]:
        raise ConfigurationError("The interrupted DNS answer does not echo the fixture question exactly")
    try:
        verify_dns_readiness_reply(answer.data, transaction=transaction, expected=dns["response"])
    except SimulatorDnsError as exc:
        raise ConfigurationError("The interrupted DNS answer differs from the query or enrolled simulator response") from exc
