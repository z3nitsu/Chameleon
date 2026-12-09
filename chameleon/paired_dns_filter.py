# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile a receive-only filter for the enrolled pair's IPv4 UDP DNS frames."""

from dataclasses import dataclass
from ipaddress import IPv4Address
from struct import unpack_from
from typing import NamedTuple

from .link_topology import LinkTopologyError, LinkTopologyPolicy
from .network_smoke_enrollment import AnalysisPeerEnrollment
from .packet_capture_pcap import PCAP_SNAPLEN
from .simulation import ANALYSIS_ADDRESS, DNS_PORT, SIMULATOR_ADDRESS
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

# Linux classic BPF UAPI, as combined opcodes for sock_filter records.
_LOAD_WORD = 0x20  # BPF_LD | BPF_W | BPF_ABS
_LOAD_HALF = 0x28
_LOAD_BYTE = 0x30
_LOAD_LENGTH = 0x80  # BPF_LD | BPF_W | BPF_LEN
_ADD = 0x04  # BPF_ALU | BPF_ADD | BPF_K
_SUBTRACT = 0x14
_SUBTRACT_INDEX = 0x1C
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
        _Endpoint(int(IPv4Address(ANALYSIS_ADDRESS)), bytes.fromhex(analysis_mac.replace(":", ""))),
        _Endpoint(int(IPv4Address(SIMULATOR_ADDRESS)), bytes.fromhex(simulator_mac.replace(":", ""))),
    )


def _statement(code: int, value: int = 0) -> PairedDnsFilterInstruction:
    return PairedDnsFilterInstruction(code, 0, 0, value)


def _require(code: int, value: int = 0) -> PairedDnsFilterInstruction:
    return PairedDnsFilterInstruction(code, 0, _DROP, value)


def _forbid(code: int, value: int) -> PairedDnsFilterInstruction:
    return PairedDnsFilterInstruction(code, _DROP, 0, value)


def _match_direction(source: _Endpoint, destination: _Endpoint, *, reply: bool) -> tuple[PairedDnsFilterInstruction, ...]:
    server_port = _UDP_SOURCE if reply else _UDP_DESTINATION
    peer_port = _UDP_DESTINATION if reply else _UDP_SOURCE
    return (
        _statement(_LOAD_WORD, _IP_DESTINATION), _require(_EQUAL, destination.ip),
        _statement(_LOAD_WORD, _ETH_SOURCE), _require(_EQUAL, int.from_bytes(source.mac[:4], "big")),
        _statement(_LOAD_HALF, _ETH_SOURCE + 4), _require(_EQUAL, int.from_bytes(source.mac[4:], "big")),
        _statement(_LOAD_WORD, _ETH_DESTINATION), _require(_EQUAL, int.from_bytes(destination.mac[:4], "big")),
        _statement(_LOAD_HALF, _ETH_DESTINATION + 4), _require(_EQUAL, int.from_bytes(destination.mac[4:], "big")),
        _statement(_LOAD_HALF, server_port), _require(_EQUAL, DNS_PORT),
        _statement(_LOAD_HALF, peer_port), _forbid(_EQUAL, 0),
        _statement(_RETURN, PAIRED_DNS_CAPTURE_BYTES),
    )


def compile_paired_dns_filter(topology: LinkTopologyPolicy) -> tuple[PairedDnsFilterInstruction, ...]:
    """Build classic BPF for a Linux AF_PACKET SOCK_RAW Ethernet receive socket.

    Attach before enabling receive, on the single independently enrolled device.
    The caller owns socket binding and keeps promiscuous membership disabled.
    Packet loads use network byte order. The Linux VLAN metadata test also
    rejects frames whose VLAN header has been stripped into skb metadata.
    """
    analysis, simulator = _endpoints(topology)
    request = _match_direction(analysis, simulator, reply=False)
    program = (
        _statement(_LOAD_WORD, _VLAN_TAG_PRESENT), _require(_EQUAL, 0),
        _statement(_LOAD_LENGTH),
        _require(_AT_LEAST, _ETHERNET_BYTES + _MIN_IP_BYTES), _forbid(_GREATER, PAIRED_DNS_CAPTURE_BYTES),
        _statement(_LOAD_HALF, _ETHERTYPE), _require(_EQUAL, _IPV4_ETHERTYPE),
        _statement(_LOAD_BYTE, _IP_VERSION_LENGTH), _require(_EQUAL, _IPV4_WITHOUT_OPTIONS),
        _statement(_LOAD_HALF, _IP_FRAGMENT), _forbid(_HAS_BITS, _FRAGMENT_BITS),
        _statement(_LOAD_BYTE, _IP_PROTOCOL), _require(_EQUAL, _UDP),
        _statement(_LOAD_HALF, _IP_TOTAL_LENGTH), _require(_AT_LEAST, _MIN_IP_BYTES), _forbid(_GREATER, _MAX_IP_BYTES),
        # Require the full IP packet and at most the fixed padding allowance.
        _statement(_ADD, _ETHERNET_BYTES), _statement(_TO_INDEX), _statement(_LOAD_LENGTH), _require(_AT_LEAST_INDEX),
        _statement(_SUBTRACT_INDEX), _forbid(_GREATER, _MAX_PADDING_BYTES),
        _statement(_LOAD_HALF, _IP_TOTAL_LENGTH), _statement(_SUBTRACT, _IPV4_BYTES), _statement(_TO_INDEX),
        _statement(_LOAD_HALF, _UDP_LENGTH), _require(_EQUAL_INDEX),
        _statement(_LOAD_WORD, _IP_SOURCE), PairedDnsFilterInstruction(_EQUAL, 0, len(request), analysis.ip),
        *request,
        _require(_EQUAL, simulator.ip), *_match_direction(simulator, analysis, reply=True),
        _statement(_RETURN),
    )
    reject = len(program) - 1
    return tuple(
        PairedDnsFilterInstruction(code, reject - index - 1 if jt == _DROP else jt,
                                   reject - index - 1 if jf == _DROP else jf, value)
        for index, (code, jt, jf, value) in enumerate(program)
    )


def matches_paired_dns_frame(topology: LinkTopologyPolicy, frame: bytes) -> bool:
    """Match bounded Ethernet bytes after the kernel's socket filter.

    The caller rejects receive truncation and VLAN metadata before relying on
    the byte-only match. Header checks do not establish a DNS transaction or
    delivery. Parse DNS solely within the declared UDP payload extent.
    """
    return _matches_frame(*_endpoints(topology), frame)


def matches_enrolled_dns_frame(analysis: AnalysisPeerEnrollment, simulator: SimulatorPeerEnrollment, frame: bytes) -> bool:
    """Recheck retained Ethernet bytes using the recorded guest identities."""
    if (
        type(analysis) is not AnalysisPeerEnrollment or type(simulator) is not SimulatorPeerEnrollment
        or analysis.link_policy_sha256 != simulator.link_policy_sha256 or analysis.analysis_mac == simulator.simulator_mac
    ):
        raise LinkTopologyError("Paired DNS requires distinct peers on the same enrolled link")
    return _matches_frame(*_peer_endpoints(analysis.analysis_mac, simulator.simulator_mac), frame)


def _matches_frame(analysis: _Endpoint, simulator: _Endpoint, frame: bytes) -> bool:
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
