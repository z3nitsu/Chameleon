# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded untagged Ethernet framing for isolated ARP and IPv4 transport."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from struct import Struct, iter_unpack

MAX_ETHERNET_FRAME_BYTES = 1514
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

_MIN_ETHERNET_FRAME_BYTES = 60  # Excludes the FCS.
_ETHERNET = Struct("!6s6sH")
ETHERNET_HEADER_BYTES = _ETHERNET.size
_ARP = Struct("!HHBBH6s4s6s4s")
_IPV4 = Struct("!BBHHHBBH4s4s")
_UDP = Struct("!HHHH")
_TCP = Struct("!HHIIBBHHH")
_IPV4_PSEUDO = Struct("!4s4sBBH")
_IPV4_PAYLOAD_OFFSET = _ETHERNET.size + _IPV4.size
_IPV4_TYPE = 0x0800
_IPV4_DONT_FRAGMENT = 0x4000
_ARP_TYPE = 0x0806
_UDP_PROTOCOL = 17
_TCP_PROTOCOL = 6
_TCP_FIXED_OPTION_LENGTHS = {2: 4, 3: 3, 4: 2, 8: 10}  # MSS, Window Scale, SACK Permitted, Timestamps.
_ZERO_MAC = b"\0" * 6
_BROADCAST_MAC = b"\xff" * 6
_MAX_UDP_BODY_BYTES = MAX_ETHERNET_FRAME_BYTES - _ETHERNET.size - _IPV4.size - _UDP.size
_MAX_TCP_BODY_BYTES = MAX_ETHERNET_FRAME_BYTES - _IPV4_PAYLOAD_OFFSET - _TCP.size


@dataclass(frozen=True, slots=True)
class ArpRequest:
    source_mac: bytes
    destination_mac: bytes
    source_address: str
    target_address: str
    target_mac: bytes


@dataclass(frozen=True, slots=True)
class UdpFrame:
    source_mac: bytes
    destination_mac: bytes
    source_address: str
    destination_address: str
    source_port: int
    destination_port: int
    payload: bytes


@dataclass(frozen=True, slots=True)
class TcpFrame:
    source_mac: bytes
    destination_mac: bytes
    source_address: str
    destination_address: str
    source_port: int
    destination_port: int
    sequence: int
    acknowledgment: int
    flags: int
    payload: bytes
    window: int = 65535
    maximum_segment_size: int | None = None


def valid_unicast_mac(value: object) -> bool:
    """Recognize a nonzero six-byte Ethernet unicast address."""
    return type(value) is bytes and len(value) == 6 and value != _ZERO_MAC and value[0] & 1 == 0


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(word for word, in iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _zero_padding(frame: bytes, end: int) -> bool:
    return end <= len(frame) <= max(end, _MIN_ETHERNET_FRAME_BYTES) and not any(frame[end:])


def _decode_arp(frame: bytes, source_mac: bytes, destination_mac: bytes) -> ArpRequest | None:
    if not _zero_padding(frame, _ETHERNET.size + _ARP.size):
        return None
    hardware, protocol, hardware_len, protocol_len, operation, sender, source, target_mac, target = _ARP.unpack_from(
        frame, _ETHERNET.size,
    )
    if (
        (hardware, protocol, hardware_len, protocol_len, operation) != (1, _IPV4_TYPE, 6, 4, 1)
        or sender != source_mac or (target_mac != _ZERO_MAC and not valid_unicast_mac(target_mac))
        or (destination_mac != _BROADCAST_MAC and not valid_unicast_mac(destination_mac))
    ):
        return None
    return ArpRequest(source_mac, destination_mac, str(IPv4Address(source)), str(IPv4Address(target)), target_mac)


def _ipv4_transport(frame: bytes, protocol: int, header_bytes: int) -> tuple[bytes, bytes, int] | None:
    start = _ETHERNET.size
    if len(frame) < _IPV4_PAYLOAD_OFFSET + header_bytes:
        return None
    version, _, total, _, fragment, ttl, observed_protocol, _, source, target = _IPV4.unpack_from(frame, start)
    end = start + total
    if (
        version != 0x45 or fragment & ~_IPV4_DONT_FRAGMENT or ttl == 0 or observed_protocol != protocol
        or total < _IPV4.size + header_bytes or not _zero_padding(frame, end)
        or _checksum(frame[start:_IPV4_PAYLOAD_OFFSET]) != 0
    ):
        return None
    return source, target, end


def _decode_udp(frame: bytes, source_mac: bytes, destination_mac: bytes) -> UdpFrame | None:
    if not valid_unicast_mac(destination_mac):
        return None
    transport = _ipv4_transport(frame, _UDP_PROTOCOL, _UDP.size)
    if transport is None:
        return None
    source, target, end = transport
    source_port, destination_port, length, check = _UDP.unpack_from(frame, _IPV4_PAYLOAD_OFFSET)
    if source_port == 0 or destination_port == 0 or length != end - _IPV4_PAYLOAD_OFFSET or check == 0:
        return None
    pseudo = _IPV4_PSEUDO.pack(source, target, 0, _UDP_PROTOCOL, length)
    if _checksum(pseudo + frame[_IPV4_PAYLOAD_OFFSET:end]) != 0:
        return None
    return UdpFrame(
        source_mac, destination_mac, str(IPv4Address(source)), str(IPv4Address(target)),
        source_port, destination_port, frame[_IPV4_PAYLOAD_OFFSET + _UDP.size:end],
    )


def decode_network_frame(frame: bytes) -> ArpRequest | UdpFrame | None:
    """Parse the reviewed ARP and UDP frames without inferring attachment identity."""
    if type(frame) is not bytes or not _ETHERNET.size <= len(frame) <= MAX_ETHERNET_FRAME_BYTES:
        return None
    destination, source, protocol = _ETHERNET.unpack_from(frame)
    if not valid_unicast_mac(source):
        return None
    if protocol == _ARP_TYPE:
        return _decode_arp(frame, source, destination)
    if protocol == _IPV4_TYPE:
        return _decode_udp(frame, source, destination)
    return None


def _tcp_mss(options: bytes) -> int | None:
    """Return the advertised MSS, zero for no MSS, or None for invalid options."""
    offset = 0
    mss = 0
    while offset < len(options):
        kind = options[offset]
        if kind == 0:
            return None if any(options[offset + 1:]) else mss
        if kind == 1:
            offset += 1
            continue
        if offset + 1 >= len(options):
            return None
        length = options[offset + 1]
        fixed = _TCP_FIXED_OPTION_LENGTHS.get(kind)
        if length < 2 or offset + length > len(options) or (fixed is not None and length != fixed):
            return None
        if kind == 2:
            if mss:
                return None
            mss = int.from_bytes(options[offset + 2:offset + length], "big")
            if mss == 0:
                return None
        if kind == 5 and (length < 10 or (length - 2) % 8):  # SACK carries one or more sequence ranges.
            return None
        offset += length
    return mss


def decode_tcp_frame(frame: bytes) -> TcpFrame | None:
    """Parse one bounded TCP segment with an exact IPv4 checksum context."""
    if type(frame) is not bytes or not _IPV4_PAYLOAD_OFFSET + _TCP.size <= len(frame) <= MAX_ETHERNET_FRAME_BYTES:
        return None
    destination_mac, source_mac, ethertype = _ETHERNET.unpack_from(frame)
    if ethertype != _IPV4_TYPE or not valid_unicast_mac(source_mac) or not valid_unicast_mac(destination_mac):
        return None
    transport = _ipv4_transport(frame, _TCP_PROTOCOL, _TCP.size)
    if transport is None:
        return None
    source, target, end = transport
    start = _IPV4_PAYLOAD_OFFSET
    source_port, destination_port, sequence, acknowledgment, offset_and_reserved, flags, window, _, _ = _TCP.unpack_from(
        frame, start,
    )
    header_bytes = (offset_and_reserved >> 4) * 4
    payload_start = start + header_bytes
    if (
        source_port == 0 or destination_port == 0 or offset_and_reserved & 0x0F
        or header_bytes < _TCP.size or payload_start > end
    ):
        return None
    mss = _tcp_mss(frame[start + _TCP.size:payload_start])
    pseudo = _IPV4_PSEUDO.pack(source, target, 0, _TCP_PROTOCOL, end - start)
    if mss is None or _checksum(pseudo + frame[start:end]) != 0:
        return None
    return TcpFrame(
        source_mac, destination_mac, str(IPv4Address(source)), str(IPv4Address(target)),
        source_port, destination_port, sequence, acknowledgment, flags, frame[payload_start:end],
        window=window, maximum_segment_size=mss or None,
    )


def _route_ipv4_frame(frame: bytes, router_mac: bytes, guest_mac: bytes) -> bytes | None:
    if not valid_unicast_mac(router_mac) or not valid_unicast_mac(guest_mac) or router_mac == guest_mac:
        return None
    ip_start = _ETHERNET.size
    ip = bytearray(frame[ip_start:_IPV4_PAYLOAD_OFFSET])
    if ip[8] <= 1:
        return None
    ip_end = ip_start + int.from_bytes(ip[2:4], "big")
    ip[8] -= 1
    ip[10:12] = b"\0\0"
    ip[10:12] = _checksum(bytes(ip)).to_bytes(2, "big")
    ethernet = _ETHERNET.pack(guest_mac, router_mac, _IPV4_TYPE)
    return (ethernet + bytes(ip) + frame[_IPV4_PAYLOAD_OFFSET:ip_end]).ljust(_MIN_ETHERNET_FRAME_BYTES, b"\0")


def route_udp_frame(frame: bytes, *, router_mac: bytes, guest_mac: bytes) -> bytes | None:
    """Rewrite one reviewed UDP frame for a caller-authorized IPv4 next hop."""
    if not isinstance(decode_network_frame(frame), UdpFrame):
        return None
    return _route_ipv4_frame(frame, router_mac, guest_mac)


def route_tcp_frame(frame: bytes, *, router_mac: bytes, guest_mac: bytes) -> bytes | None:
    """Rewrite IPv4 and Ethernet next-hop fields while preserving the TCP segment."""
    if decode_tcp_frame(frame) is None:
        return None
    return _route_ipv4_frame(frame, router_mac, guest_mac)


def _packed_ipv4(address: str) -> bytes:
    if type(address) is not str or not 1 <= len(address) <= 15:
        raise ValueError("Network reply requires canonical IPv4 addresses")
    try:
        parsed = IPv4Address(address)
    except ValueError:
        raise ValueError("Network reply requires canonical IPv4 addresses") from None
    if str(parsed) != address:
        raise ValueError("Network reply requires canonical IPv4 addresses")
    return parsed.packed


def _ipv4_reply_header(source: bytes, destination: bytes, protocol: int, transport_bytes: int) -> bytes:
    header = _IPV4.pack(0x45, 0, _IPV4.size + transport_bytes, 0, _IPV4_DONT_FRAGMENT, 64, protocol, 0, source, destination)
    return header[:10] + _checksum(header).to_bytes(2, "big") + header[12:]


def encode_arp_reply(request: ArpRequest, *, frontend_mac: bytes) -> bytes:
    """Construct the ARP reply for the selected frontend's admitted request."""
    if (
        type(request) is not ArpRequest or not valid_unicast_mac(frontend_mac)
        or not valid_unicast_mac(request.source_mac) or request.source_mac == frontend_mac
        or type(request.destination_mac) is not bytes or request.destination_mac not in (_BROADCAST_MAC, frontend_mac)
        or type(request.target_mac) is not bytes or request.target_mac not in (_ZERO_MAC, frontend_mac)
    ):
        raise ValueError("ARP reply requires the original request and matching frontend")
    frontend = _packed_ipv4(request.target_address)
    peer = _packed_ipv4(request.source_address)
    ethernet = _ETHERNET.pack(request.source_mac, frontend_mac, _ARP_TYPE)
    body = _ARP.pack(1, _IPV4_TYPE, 6, 4, 2, frontend_mac, frontend, request.source_mac, peer)
    return (ethernet + body).ljust(_MIN_ETHERNET_FRAME_BYTES, b"\0")


def encode_udp_reply(request: UdpFrame, payload: bytes, *, frontend_mac: bytes) -> bytes:
    """Construct a checksummed, unfragmented UDP reply on the original tuple."""
    if (
        type(request) is not UdpFrame or not valid_unicast_mac(frontend_mac)
        or not valid_unicast_mac(request.source_mac) or request.source_mac == frontend_mac
        or type(request.destination_mac) is not bytes or request.destination_mac != frontend_mac
        or any(type(port) is not int or not 1 <= port <= 65535 for port in (request.source_port, request.destination_port))
    ):
        raise ValueError("UDP reply requires the original request and matching frontend")
    if type(payload) is not bytes or len(payload) > _MAX_UDP_BODY_BYTES:
        raise ValueError("UDP reply payload exceeds the Ethernet frame bound")
    return _encode_udp_frame(UdpFrame(
        frontend_mac, request.source_mac, request.destination_address, request.source_address,
        request.destination_port, request.source_port, payload,
    ))


def _encode_udp_frame(frame: UdpFrame) -> bytes:
    """Serialize a validated frame tuple in the broker's reviewed wire profile."""
    source, destination = _packed_ipv4(frame.source_address), _packed_ipv4(frame.destination_address)
    payload = frame.payload
    udp_bytes = _UDP.size + len(payload)
    udp = _UDP.pack(frame.source_port, frame.destination_port, udp_bytes, 0) + payload
    pseudo = _IPV4_PSEUDO.pack(source, destination, 0, _UDP_PROTOCOL, udp_bytes)
    udp_checksum = _checksum(pseudo + udp) or 0xFFFF
    udp = udp[:6] + udp_checksum.to_bytes(2, "big") + udp[_UDP.size:]
    ip = _ipv4_reply_header(source, destination, _UDP_PROTOCOL, udp_bytes)
    ethernet = _ETHERNET.pack(frame.destination_mac, frame.source_mac, _IPV4_TYPE)
    return (ethernet + ip + udp).ljust(_MIN_ETHERNET_FRAME_BYTES, b"\0")


def encode_tcp_reply(
    request: TcpFrame, *, frontend_mac: bytes, sequence: int, acknowledgment: int, flags: int,
    payload: bytes = b"", window: int = 1024,
) -> bytes:
    """Construct an option-free segment on an admitted fixture TCP tuple."""
    if (
        type(request) is not TcpFrame or not valid_unicast_mac(frontend_mac)
        or not valid_unicast_mac(request.source_mac) or request.source_mac == frontend_mac
        or type(request.destination_mac) is not bytes or request.destination_mac != frontend_mac
        or any(type(port) is not int or not 1 <= port <= 65535 for port in (request.source_port, request.destination_port))
    ):
        raise ValueError("TCP reply requires the original request and matching frontend")
    if any(type(value) is not int or not 0 <= value <= maximum for value, maximum in (
        (sequence, 0xFFFFFFFF), (acknowledgment, 0xFFFFFFFF), (flags, 0xFF), (window, 0xFFFF),
    )):
        raise ValueError("TCP reply header fields exceed their unsigned wire ranges")
    if type(payload) is not bytes or len(payload) > _MAX_TCP_BODY_BYTES:
        raise ValueError("TCP reply payload exceeds the Ethernet frame bound")

    frontend = _packed_ipv4(request.destination_address)
    peer = _packed_ipv4(request.source_address)
    tcp = _TCP.pack(request.destination_port, request.source_port, sequence, acknowledgment, 0x50, flags, window, 0, 0)
    tcp += payload
    pseudo = _IPV4_PSEUDO.pack(frontend, peer, 0, _TCP_PROTOCOL, len(tcp))
    tcp = tcp[:16] + _checksum(pseudo + tcp).to_bytes(2, "big") + tcp[18:]
    ip = _ipv4_reply_header(frontend, peer, _TCP_PROTOCOL, len(tcp))
    ethernet = _ETHERNET.pack(request.source_mac, frontend_mac, _IPV4_TYPE)
    return (ethernet + ip + tcp).ljust(_MIN_ETHERNET_FRAME_BYTES, b"\0")
