# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile a receive-only filter for paired DNS and opt-in TCP controls."""

from dataclasses import dataclass
from ipaddress import IPv4Address
from struct import unpack_from
from typing import NamedTuple

from .link_topology import LinkTopologyError, LinkTopologyPolicy
from .network_smoke_enrollment import AnalysisPeerEnrollment
from .packet_capture_pcap import PCAP_SNAPLEN
from .simulation import ANALYSIS_ADDRESS, DNS_PORT, HTTP_PORT, SIMULATOR_ADDRESS
from .simulator_peer_enrollment import SimulatorPeerEnrollment


PAIRED_DNS_CAPTURE_BYTES = PCAP_SNAPLEN

_ETHERNET_BYTES = 14
_IPV4_BYTES = 20
_UDP_HEADER_BYTES = 8
_MIN_IP_BYTES = _IPV4_BYTES + _UDP_HEADER_BYTES + 12
_MAX_IP_BYTES = _IPV4_BYTES + _UDP_HEADER_BYTES + 512
_MAX_PADDING_BYTES = PAIRED_DNS_CAPTURE_BYTES - _ETHERNET_BYTES - _MAX_IP_BYTES
_IPV4_ETHERTYPE = 0x0800
_IPV4_WITHOUT_OPTIONS = 0x45
_UDP = 17
_TCP = 6
_TCP_MIN_HEADER_BYTES = 20
_TCP_CONTROL_FLAGS = (0x02, 0x12, 0x10, 0x14)
_ANALYSIS_IP = int(IPv4Address(ANALYSIS_ADDRESS))
_SIMULATOR_IP = int(IPv4Address(SIMULATOR_ADDRESS))
# Reserved, more-fragments and offset bits. The don't-fragment flag is valid.
_FRAGMENT_BITS = 0xBFFF

_ETH_DESTINATION = 0
_ETH_SOURCE = 6
_ETHERTYPE = 12
_IP_VERSION_LENGTH = 14
_IP_TOTAL_LENGTH = 16
_IP_FRAGMENT = 20
_IP_PROTOCOL = 23
_IP_SOURCE = 26
_IP_DESTINATION = 30
_UDP_SOURCE = 34
_UDP_DESTINATION = 36
_UDP_LENGTH = 38
_TCP_SOURCE = 34
_TCP_DESTINATION = 36
_TCP_OFFSET = 46
_TCP_FLAGS = 47

# Linux classic BPF UAPI, as combined opcodes for sock_filter records.
_LOAD_WORD = 0x20  # BPF_LD | BPF_W | BPF_ABS
_LOAD_HALF = 0x28
_LOAD_BYTE = 0x30
_LOAD_INDIRECT_BYTE = 0x50  # BPF_LD | BPF_B | BPF_IND
_LOAD_LENGTH = 0x80  # BPF_LD | BPF_W | BPF_LEN
_ADD = 0x04  # BPF_ALU | BPF_ADD | BPF_K
_SUBTRACT = 0x14
_SUBTRACT_INDEX = 0x1C
_SHIFT_RIGHT = 0x74  # BPF_ALU | BPF_RSH | BPF_K
_TO_INDEX = 0x07  # BPF_MISC | BPF_TAX
_EQUAL = 0x15  # BPF_JMP | BPF_JEQ | BPF_K
_EQUAL_INDEX = 0x1D
_GREATER = 0x25
_AT_LEAST = 0x35
_AT_LEAST_INDEX = 0x3D
_HAS_BITS = 0x45
_RETURN = 0x06  # BPF_RET | BPF_K
_VLAN_TAG_PRESENT = (-0x1000 + 48) & 0xFFFFFFFF  # SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT
_DROP = -1  # Internal jump target replaced with the offset of the final reject.


class PairedDnsFilterInstruction(NamedTuple):
    """One portable record with the fields of Linux's sock_filter UAPI."""

    code: int
    jt: int
    jf: int
    k: int


@dataclass(frozen=True, slots=True)
class TcpControlSegment:
    """Fixed HTTP flow direction, peer port, and unmodified TCP control fields."""

    response: bool
    peer_port: int
    sequence: int
    acknowledgment: int
    flags: int


@dataclass(frozen=True, slots=True)
class _Endpoint:
    ip: int
    mac: bytes


def _endpoints(topology: LinkTopologyPolicy) -> tuple[_Endpoint, _Endpoint]:
    if type(topology) is not LinkTopologyPolicy:
        raise LinkTopologyError("Paired DNS requires the exact enrolled link topology")
    link = topology.link
    return _peer_endpoints(link.analysis.mac_address, link.simulator.mac_address)


def _peer_endpoints(analysis_mac: str, simulator_mac: str) -> tuple[_Endpoint, _Endpoint]:
    return (
        _Endpoint(_ANALYSIS_IP, bytes.fromhex(analysis_mac.replace(":", ""))),
        _Endpoint(_SIMULATOR_IP, bytes.fromhex(simulator_mac.replace(":", ""))),
    )


def _statement(code: int, value: int = 0) -> PairedDnsFilterInstruction:
    return PairedDnsFilterInstruction(code, 0, 0, value)


def _require(code: int, value: int = 0) -> PairedDnsFilterInstruction:
    return PairedDnsFilterInstruction(code, 0, _DROP, value)


def _forbid(code: int, value: int) -> PairedDnsFilterInstruction:
    return PairedDnsFilterInstruction(code, _DROP, 0, value)


def _match_direction(
    source: _Endpoint, destination: _Endpoint, *, reply: bool, tcp: bool,
) -> tuple[PairedDnsFilterInstruction, ...]:
    source_port, destination_port = (_TCP_SOURCE, _TCP_DESTINATION) if tcp else (_UDP_SOURCE, _UDP_DESTINATION)
    server_port, peer_port = (source_port, destination_port) if reply else (destination_port, source_port)
    expected_port = HTTP_PORT if tcp else DNS_PORT
    return (
        _statement(_LOAD_WORD, _IP_DESTINATION), _require(_EQUAL, destination.ip),
        _statement(_LOAD_WORD, _ETH_SOURCE), _require(_EQUAL, int.from_bytes(source.mac[:4], "big")),
        _statement(_LOAD_HALF, _ETH_SOURCE + 4), _require(_EQUAL, int.from_bytes(source.mac[4:], "big")),
        _statement(_LOAD_WORD, _ETH_DESTINATION), _require(_EQUAL, int.from_bytes(destination.mac[:4], "big")),
        _statement(_LOAD_HALF, _ETH_DESTINATION + 4), _require(_EQUAL, int.from_bytes(destination.mac[4:], "big")),
        _statement(_LOAD_HALF, server_port), _require(_EQUAL, expected_port),
        _statement(_LOAD_HALF, peer_port), _forbid(_EQUAL, 0),
        _statement(_RETURN, PAIRED_DNS_CAPTURE_BYTES),
    )


def _match_peers(analysis: _Endpoint, simulator: _Endpoint, *, tcp: bool) -> tuple[PairedDnsFilterInstruction, ...]:
    request = _match_direction(analysis, simulator, reply=False, tcp=tcp)
    return (
        _statement(_LOAD_WORD, _IP_SOURCE), PairedDnsFilterInstruction(_EQUAL, 0, len(request), analysis.ip),
        *request, _require(_EQUAL, simulator.ip), *_match_direction(simulator, analysis, reply=True, tcp=tcp),
    )


def _tcp_zero_padding() -> tuple[PairedDnsFilterInstruction, ...]:
    # X holds the end of the IP packet. Each five-instruction block checks
    # one trailing byte, or skips the rest when that byte is beyond the frame.
    instructions = []
    for offset in range(_MAX_PADDING_BYTES):
        skip = (_MAX_PADDING_BYTES - offset - 1) * 5 + 2
        instructions.extend((
            _statement(_LOAD_LENGTH), _statement(_SUBTRACT_INDEX), PairedDnsFilterInstruction(_GREATER, 0, skip, offset),
            _statement(_LOAD_INDIRECT_BYTE, offset), _require(_EQUAL, 0),
        ))
    return tuple(instructions)


def _tcp_filter(analysis: _Endpoint, simulator: _Endpoint) -> tuple[PairedDnsFilterInstruction, ...]:
    flag_jumps = tuple(PairedDnsFilterInstruction(_EQUAL, len(_TCP_CONTROL_FLAGS) - index - 1, 0, value)
                       for index, value in enumerate(_TCP_CONTROL_FLAGS[:-1]))
    return (
        _require(_EQUAL, _TCP),
        _statement(_LOAD_BYTE, _TCP_OFFSET), _forbid(_HAS_BITS, 0x0F), _require(_AT_LEAST, 0x50),
        # Data offset holds a count of 32-bit words in the high nibble.
        _statement(_SHIFT_RIGHT, 2), _statement(_ADD, _IPV4_BYTES), _statement(_TO_INDEX),
        _statement(_LOAD_HALF, _IP_TOTAL_LENGTH), _require(_EQUAL_INDEX),
        _statement(_ADD, _ETHERNET_BYTES), _statement(_TO_INDEX), _statement(_LOAD_LENGTH), _require(_AT_LEAST_INDEX),
        _statement(_SUBTRACT_INDEX), _forbid(_GREATER, _MAX_PADDING_BYTES),
        *_tcp_zero_padding(),
        _statement(_LOAD_BYTE, _TCP_FLAGS), *flag_jumps, _require(_EQUAL, _TCP_CONTROL_FLAGS[-1]),
        *_match_peers(analysis, simulator, tcp=True),
    )


def _check_include_tcp(include_tcp: bool) -> None:
    if type(include_tcp) is not bool:
        raise LinkTopologyError("Paired TCP control observation requires an explicit Boolean")


def compile_paired_dns_filter(topology: LinkTopologyPolicy, *, include_tcp: bool = False) -> tuple[PairedDnsFilterInstruction, ...]:
    """Build classic BPF for a Linux AF_PACKET SOCK_RAW Ethernet receive socket.

    Attach before enabling receive, on the single independently enrolled device.
    The caller owns socket binding and keeps promiscuous membership disabled.
    Packet loads use network byte order. The Linux VLAN metadata test also
    rejects frames whose VLAN header has been stripped into skb metadata.
    The opt-in branch checks the TCP offset against the whole IP payload and
    permits bounded zero Ethernet padding. Option TLVs are checked separately
    by the portable frame matcher.
    """
    analysis, simulator = _endpoints(topology)
    _check_include_tcp(include_tcp)
    prefix = (
        _statement(_LOAD_WORD, _VLAN_TAG_PRESENT), _require(_EQUAL, 0),
        _statement(_LOAD_LENGTH),
        _require(_AT_LEAST, _ETHERNET_BYTES + _MIN_IP_BYTES), _forbid(_GREATER, PAIRED_DNS_CAPTURE_BYTES),
        _statement(_LOAD_HALF, _ETHERTYPE), _require(_EQUAL, _IPV4_ETHERTYPE),
        _statement(_LOAD_BYTE, _IP_VERSION_LENGTH), _require(_EQUAL, _IPV4_WITHOUT_OPTIONS),
        _statement(_LOAD_HALF, _IP_FRAGMENT), _forbid(_HAS_BITS, _FRAGMENT_BITS),
        _statement(_LOAD_BYTE, _IP_PROTOCOL),
    )
    udp = (
        _statement(_LOAD_HALF, _IP_TOTAL_LENGTH), _require(_AT_LEAST, _MIN_IP_BYTES), _forbid(_GREATER, _MAX_IP_BYTES),
        # Require the full IP packet and at most the fixed padding allowance.
        _statement(_ADD, _ETHERNET_BYTES), _statement(_TO_INDEX), _statement(_LOAD_LENGTH), _require(_AT_LEAST_INDEX),
        _statement(_SUBTRACT_INDEX), _forbid(_GREATER, _MAX_PADDING_BYTES),
        _statement(_LOAD_HALF, _IP_TOTAL_LENGTH), _statement(_SUBTRACT, _IPV4_BYTES), _statement(_TO_INDEX),
        _statement(_LOAD_HALF, _UDP_LENGTH), _require(_EQUAL_INDEX),
        *_match_peers(analysis, simulator, tcp=False),
    )
    if include_tcp:
        program = (*prefix, PairedDnsFilterInstruction(_EQUAL, 0, len(udp), _UDP), *udp, *_tcp_filter(analysis, simulator), _statement(_RETURN))
    else:
        program = (*prefix, _require(_EQUAL, _UDP), *udp, _statement(_RETURN))
    reject = len(program) - 1
    return tuple(
        PairedDnsFilterInstruction(code, reject - index - 1 if jt == _DROP else jt,
                                   reject - index - 1 if jf == _DROP else jf, value)
        for index, (code, jt, jf, value) in enumerate(program)
    )


def matches_paired_dns_frame(topology: LinkTopologyPolicy, frame: bytes, *, include_tcp: bool = False) -> bool:
    """Match bounded Ethernet bytes after the kernel's socket filter.

    The caller rejects receive truncation and VLAN metadata before relying on
    the byte-only match. Header checks do not establish a DNS transaction or
    delivery. Parse DNS solely within the declared UDP payload extent.
    """
    return _matches_frame(*_endpoints(topology), frame, include_tcp=include_tcp)


def matches_enrolled_dns_frame(
    analysis: AnalysisPeerEnrollment, simulator: SimulatorPeerEnrollment, frame: bytes, *, include_tcp: bool = False,
) -> bool:
    """Recheck retained Ethernet bytes using the recorded guest identities."""
    if (
        type(analysis) is not AnalysisPeerEnrollment or type(simulator) is not SimulatorPeerEnrollment
        or analysis.link_policy_sha256 != simulator.link_policy_sha256 or analysis.analysis_mac == simulator.simulator_mac
    ):
        raise LinkTopologyError("Paired DNS requires distinct peers on the same enrolled link")
    return _matches_frame(*_peer_endpoints(analysis.analysis_mac, simulator.simulator_mac), frame, include_tcp=include_tcp)


def _matches_frame(analysis: _Endpoint, simulator: _Endpoint, frame: bytes, *, include_tcp: bool) -> bool:
    _check_include_tcp(include_tcp)
    if include_tcp and type(frame) is bytes and len(frame) > _IP_PROTOCOL and frame[_IP_PROTOCOL] == _TCP:
        segment = decode_tcp_control_frame(frame)
        if segment is None:
            return False
        source, destination = (simulator, analysis) if segment.response else (analysis, simulator)
        return frame[:_ETHERTYPE] == destination.mac + source.mac
    if type(frame) is not bytes or not _ETHERNET_BYTES + _MIN_IP_BYTES <= len(frame) <= PAIRED_DNS_CAPTURE_BYTES:
        return False
    ip_bytes = unpack_from("!H", frame, _IP_TOTAL_LENGTH)[0]
    padding = len(frame) - _ETHERNET_BYTES - ip_bytes
    if (
        frame[_IP_VERSION_LENGTH] != _IPV4_WITHOUT_OPTIONS or frame[_IP_PROTOCOL] != _UDP
        or unpack_from("!H", frame, _ETHERTYPE)[0] != _IPV4_ETHERTYPE
        or unpack_from("!H", frame, _IP_FRAGMENT)[0] & _FRAGMENT_BITS
        or not _MIN_IP_BYTES <= ip_bytes <= _MAX_IP_BYTES or not 0 <= padding <= _MAX_PADDING_BYTES
    ):
        return False
    sport, dport, udp_bytes = unpack_from("!HHH", frame, _UDP_SOURCE)
    if udp_bytes != ip_bytes - _IPV4_BYTES:
        return False
    source_ip, destination_ip = unpack_from("!II", frame, _IP_SOURCE)
    source_mac = frame[_ETH_SOURCE:_ETH_SOURCE + 6]
    destination_mac = frame[_ETH_DESTINATION:_ETH_DESTINATION + 6]
    endpoints = (_Endpoint(source_ip, source_mac), _Endpoint(destination_ip, destination_mac))
    return bool(
        (endpoints == (analysis, simulator) and dport == DNS_PORT and sport)
        or (endpoints == (simulator, analysis) and sport == DNS_PORT and dport)
    )


def _valid_tcp_options(options: bytes) -> bool:
    offset = 0
    while offset < len(options):
        kind = options[offset]
        if kind == 0:
            return not any(options[offset + 1:])
        if kind == 1:
            offset += 1
            continue
        if offset + 2 > len(options):
            return False
        length = options[offset + 1]
        if length < 2 or offset + length > len(options):
            return False
        offset += length
    return True


def decode_tcp_control_frame(frame: bytes) -> TcpControlSegment | None:
    """Decode one payload-free HTTP TCP control frame with fixed IPv4 endpoints.

    The caller verifies the enrolled directional MACs separately. Well-framed
    TCP options are retained as header bytes and are not interpreted here.
    """
    if type(frame) is not bytes or not _ETHERNET_BYTES + _IPV4_BYTES + _TCP_MIN_HEADER_BYTES <= len(frame) <= PAIRED_DNS_CAPTURE_BYTES:
        return None
    offset = frame[_TCP_OFFSET]
    flags = frame[_TCP_FLAGS]
    ip_bytes = unpack_from("!H", frame, _IP_TOTAL_LENGTH)[0]
    packet_end = _ETHERNET_BYTES + ip_bytes
    if (
        frame[_IP_VERSION_LENGTH] != _IPV4_WITHOUT_OPTIONS or frame[_IP_PROTOCOL] != _TCP
        or unpack_from("!H", frame, _ETHERTYPE)[0] != _IPV4_ETHERTYPE
        or unpack_from("!H", frame, _IP_FRAGMENT)[0] & _FRAGMENT_BITS
        or offset & 0x0F or offset < 0x50 or flags not in _TCP_CONTROL_FLAGS
        or ip_bytes != _IPV4_BYTES + (offset >> 2) or not 0 <= len(frame) - packet_end <= _MAX_PADDING_BYTES
        or any(frame[packet_end:]) or not _valid_tcp_options(frame[_TCP_SOURCE + _TCP_MIN_HEADER_BYTES:packet_end])
    ):
        return None
    source, destination = unpack_from("!II", frame, _IP_SOURCE)
    sport, dport, sequence, acknowledgment = unpack_from("!HHII", frame, _TCP_SOURCE)
    if (source, destination) == (_ANALYSIS_IP, _SIMULATOR_IP) and dport == HTTP_PORT and sport:
        return TcpControlSegment(False, sport, sequence, acknowledgment, flags)
    if (source, destination) == (_SIMULATOR_IP, _ANALYSIS_IP) and sport == HTTP_PORT and dport:
        return TcpControlSegment(True, dport, sequence, acknowledgment, flags)
    return None
