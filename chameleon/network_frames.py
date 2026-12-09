# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded untagged Ethernet framing for an isolated ARP and IPv4 UDP adapter."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from struct import Struct, iter_unpack

MAX_ETHERNET_FRAME_BYTES = 1514

_MIN_ETHERNET_FRAME_BYTES = 60  # Excludes the FCS.
_ETHERNET = Struct("!6s6sH")
ETHERNET_HEADER_BYTES = _ETHERNET.size
_ARP = Struct("!HHBBH6s4s6s4s")
_IPV4 = Struct("!BBHHHBBH4s4s")
_UDP = Struct("!HHHH")
_UDP_PSEUDO = Struct("!4s4sBBH")
_IPV4_TYPE = 0x0800
_IPV4_DONT_FRAGMENT = 0x4000
_ARP_TYPE = 0x0806
_UDP_PROTOCOL = 17
_ZERO_MAC = b"\0" * 6
_BROADCAST_MAC = b"\xff" * 6
_MAX_UDP_BODY_BYTES = MAX_ETHERNET_FRAME_BYTES - _ETHERNET.size - _IPV4.size - _UDP.size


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


def _decode_udp(frame: bytes, source_mac: bytes, destination_mac: bytes) -> UdpFrame | None:
    start = _ETHERNET.size
    udp_start = start + _IPV4.size
    if len(frame) < udp_start + _UDP.size or not valid_unicast_mac(destination_mac):
        return None
    version, _, total, _, fragment, ttl, protocol, _, source, target = _IPV4.unpack_from(frame, start)
    end = start + total
    if (
        version != 0x45 or fragment & ~_IPV4_DONT_FRAGMENT or ttl == 0 or protocol != _UDP_PROTOCOL
        or total < _IPV4.size + _UDP.size or not _zero_padding(frame, end)
        or _checksum(frame[start:udp_start]) != 0
    ):
        return None
    source_port, destination_port, length, check = _UDP.unpack_from(frame, udp_start)
    if source_port == 0 or destination_port == 0 or length != total - _IPV4.size or check == 0:
        return None
    pseudo = _UDP_PSEUDO.pack(source, target, 0, _UDP_PROTOCOL, length)
    if _checksum(pseudo + frame[udp_start:end]) != 0:
        return None
    return UdpFrame(
        source_mac, destination_mac, str(IPv4Address(source)), str(IPv4Address(target)),
        source_port, destination_port, frame[udp_start + _UDP.size:end],
    )


def decode_network_frame(frame: bytes) -> ArpRequest | UdpFrame | None:
    """Parse only the reviewed Ethernet frame shapes, without inferring attachment identity."""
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


def route_udp_frame(frame: bytes, *, router_mac: bytes, guest_mac: bytes) -> bytes | None:
    """Rewrite one reviewed UDP frame for a caller-authorized IPv4 next hop."""
    if not valid_unicast_mac(router_mac) or not valid_unicast_mac(guest_mac) or router_mac == guest_mac:
        return None
    if not isinstance(decode_network_frame(frame), UdpFrame):
        return None

    ip_start = _ETHERNET.size
    udp_start = ip_start + _IPV4.size
    ip = bytearray(frame[ip_start:udp_start])
    if ip[8] <= 1:
        return None
    ip_end = ip_start + int.from_bytes(ip[2:4], "big")
    ip[8] -= 1
    ip[10:12] = b"\0\0"
    ip[10:12] = _checksum(bytes(ip)).to_bytes(2, "big")
    ethernet = _ETHERNET.pack(guest_mac, router_mac, _IPV4_TYPE)
    return (ethernet + bytes(ip) + frame[udp_start:ip_end]).ljust(_MIN_ETHERNET_FRAME_BYTES, b"\0")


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
    frontend = _packed_ipv4(request.destination_address)
    peer = _packed_ipv4(request.source_address)
    udp_bytes = _UDP.size + len(payload)
    udp = _UDP.pack(request.destination_port, request.source_port, udp_bytes, 0) + payload
    pseudo = _UDP_PSEUDO.pack(frontend, peer, 0, _UDP_PROTOCOL, udp_bytes)
    udp_checksum = _checksum(pseudo + udp) or 0xFFFF
    udp = udp[:6] + udp_checksum.to_bytes(2, "big") + udp[_UDP.size:]
    ip = _IPV4.pack(0x45, 0, _IPV4.size + udp_bytes, 0, _IPV4_DONT_FRAGMENT, 64, _UDP_PROTOCOL, 0, frontend, peer)
    ip = ip[:10] + _checksum(ip).to_bytes(2, "big") + ip[12:]
    ethernet = _ETHERNET.pack(request.source_mac, frontend_mac, _IPV4_TYPE)
    return (ethernet + ip + udp).ljust(_MIN_ETHERNET_FRAME_BYTES, b"\0")
