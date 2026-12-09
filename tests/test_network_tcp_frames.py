# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify TCP Ethernet bytes independently of the production frame codec."""

import unittest
from dataclasses import replace
from ipaddress import IPv4Address
from struct import pack

from chameleon.network_frames import (
    MAX_ETHERNET_FRAME_BYTES, TCP_ACK, TCP_CWR, TCP_ECE, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG,
    TcpFrame, UdpFrame, decode_network_frame, decode_tcp_frame, encode_tcp_reply, route_tcp_frame, route_udp_frame,
)
from test_network_dns_port import udp_query


_SOURCE_MAC = bytes.fromhex("025400001001")
_DESTINATION_MAC = bytes.fromhex("0254000010fe")
_ROUTER_MAC = bytes.fromhex("0254000020fe")
_GUEST_MAC = bytes.fromhex("025400002002")
_SOURCE_IP = IPv4Address("192.0.2.10")
_DESTINATION_IP = IPv4Address("198.51.100.5")
_SOURCE_PORT = 40_001
_DESTINATION_PORT = 8080
_SEQ = 0xABCDEF89
_ACK = 0xFEDC5678
_IP_START = 14
_TCP_START = 34
_LINUX_SYN_OPTIONS = bytes.fromhex("020405b40402080a112233440000000001030307")


def checksum(data: bytes) -> int:
    total = 0
    for offset in range(0, len(data), 2):
        word = data[offset:offset + 2].ljust(2, b"\0")
        total += int.from_bytes(word, "big")
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def pseudo_header(length: int) -> bytes:
    return _SOURCE_IP.packed + _DESTINATION_IP.packed + b"\x00\x06" + length.to_bytes(2, "big")


def tcp_frame(
    *, options: bytes = b"", payload: bytes = b"", flags: int = TCP_ACK, reserved: int = 0, offset: int | None = None,
    source_port: int = _SOURCE_PORT, destination_port: int = _DESTINATION_PORT, tcp_checksum: int | None = None,
    fragment: int = 0x4000, ttl: int = 64, version: int = 0x45, window: int = 4096,
    source_mac: bytes = _SOURCE_MAC, destination_mac: bytes = _DESTINATION_MAC,
) -> bytes:
    words = 5 + len(options) // 4 if offset is None else offset
    tcp = pack("!HHIIBBHHH", source_port, destination_port, _SEQ, _ACK, (words << 4) | reserved, flags, window, 0, 0)
    tcp += options + payload
    tcp_check = checksum(pseudo_header(len(tcp)) + tcp) if tcp_checksum is None else tcp_checksum
    tcp = tcp[:16] + tcp_check.to_bytes(2, "big") + tcp[18:]
    ip = pack("!BBHHHBBH4s4s", version, 0x21, 20 + len(tcp), 0x5152, fragment, ttl, 6, 0,
              _SOURCE_IP.packed, _DESTINATION_IP.packed)
    ip = ip[:10] + checksum(ip).to_bytes(2, "big") + ip[12:]
    return destination_mac + source_mac + b"\x08\x00" + ip + tcp


class TcpEthernetFrameTests(unittest.TestCase):
    def test_parses_linux_syn_options_and_exposes_exact_header_identity(self):
        flags = TCP_SYN | TCP_ACK | TCP_ECE | TCP_CWR
        frame = tcp_frame(options=_LINUX_SYN_OPTIONS, flags=flags)
        result = decode_tcp_frame(frame)
        self.assertEqual(result, TcpFrame(
            _SOURCE_MAC, _DESTINATION_MAC, str(_SOURCE_IP), str(_DESTINATION_IP),
            _SOURCE_PORT, _DESTINATION_PORT, _SEQ, _ACK, flags, b"", window=4096, maximum_segment_size=1460,
        ))
        self.assertEqual((TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK, TCP_URG, TCP_ECE, TCP_CWR),
                         (1, 2, 4, 8, 16, 32, 64, 128))

    def test_reads_wire_window_and_rejects_ambiguous_mss(self):
        no_mss = decode_tcp_frame(tcp_frame(window=0))
        self.assertEqual((no_mss.window, no_mss.maximum_segment_size), (0, None))
        maximum = decode_tcp_frame(tcp_frame(window=65535, flags=TCP_SYN, options=bytes.fromhex("0204ffff")))
        self.assertEqual((maximum.window, maximum.maximum_segment_size), (65535, 65535))
        for options in ("020405b4020405b4", "020405b402040218", "02040000"):
            with self.subTest(options=options):
                frame = tcp_frame(flags=TCP_SYN, options=bytes.fromhex(options))
                self.assertIsNone(decode_tcp_frame(frame))
                self.assertIsNone(route_tcp_frame(frame, router_mac=_ROUTER_MAC, guest_mac=_GUEST_MAC))

    def test_accepts_bounded_sack_unknown_options_and_exact_ethernet_padding(self):
        for options in (bytes.fromhex("050a00000001000000020000"), bytes.fromhex("fd03a000"), b"\x01" * 40):
            frame = tcp_frame(options=options, payload=b"abc")
            with self.subTest(options=options):
                self.assertEqual(decode_tcp_frame(frame).payload, b"abc")
        ack = tcp_frame()
        self.assertEqual(decode_tcp_frame(ack), decode_tcp_frame(ack.ljust(60, b"\0")))
        self.assertIsNone(decode_tcp_frame(ack.ljust(61, b"\0")))
        self.assertIsNone(decode_tcp_frame(ack + b"\x01"))
        largest = tcp_frame(payload=b"x" * 1460)
        self.assertEqual(len(largest), MAX_ETHERNET_FRAME_BYTES)
        self.assertEqual(decode_tcp_frame(largest).payload, b"x" * 1460)
        self.assertIsNone(decode_tcp_frame(tcp_frame(payload=b"x" * 1461)))

    def test_accepts_checksum_zero_only_when_the_complete_tcp_sum_matches(self):
        template = tcp_frame(payload=b"\0\0", tcp_checksum=0)
        segment = template[_TCP_START:]
        compensation = checksum(pseudo_header(len(segment)) + segment).to_bytes(2, "big")
        valid_zero = tcp_frame(payload=compensation, tcp_checksum=0)
        self.assertEqual(valid_zero[_TCP_START + 16:_TCP_START + 18], b"\0\0")
        self.assertEqual(decode_tcp_frame(valid_zero).payload, compensation)
        wrong_zero = valid_zero[:-1] + bytes((valid_zero[-1] ^ 1,))
        self.assertIsNone(decode_tcp_frame(wrong_zero))

    def test_refuses_invalid_ip_and_tcp_headers_before_any_forwarding(self):
        good = tcp_frame(payload=b"test")
        invalid = (
            good[:_TCP_START + 19], good[:12] + b"\x81\x00\x00\x11" + good[12:],
            good[:24] + bytes((good[24] ^ 1,)) + good[25:], good[:-1] + bytes((good[-1] ^ 1,)),
            tcp_frame(source_port=0), tcp_frame(destination_port=0), tcp_frame(reserved=1), tcp_frame(reserved=8),
            tcp_frame(offset=4), tcp_frame(offset=15), tcp_frame(version=0x46), tcp_frame(fragment=0x2000),
            tcp_frame(fragment=1), tcp_frame(fragment=0x8000), tcp_frame(ttl=0),
            tcp_frame(source_mac=b"\xff" * 6), tcp_frame(destination_mac=b"\xff" * 6), bytearray(good),
        )
        for frame in invalid:
            with self.subTest(frame=frame):
                self.assertIsNone(decode_tcp_frame(frame))
                self.assertIsNone(route_tcp_frame(frame, router_mac=_ROUTER_MAC, guest_mac=_GUEST_MAC))

    def test_refuses_malformed_bounded_options_even_with_valid_checksums(self):
        for encoded in (
            "01010102", "fe010000", "fe050000", "00010000", "02030000", "03040000", "04030000",
            "05020000", "050900000000000000000000", "080803040506070800000000",
        ):
            with self.subTest(option=encoded):
                frame = tcp_frame(options=bytes.fromhex(encoded))
                self.assertIsNone(decode_tcp_frame(frame))

    def test_rewrites_only_ipv4_ttl_checksum_and_ethernet_fields(self):
        incoming = tcp_frame(options=_LINUX_SYN_OPTIONS, payload=b"odd bytes", ttl=2)
        forwarded = route_tcp_frame(incoming, router_mac=_ROUTER_MAC, guest_mac=_GUEST_MAC)
        expected = tcp_frame(options=_LINUX_SYN_OPTIONS, payload=b"odd bytes", ttl=1,
                             source_mac=_ROUTER_MAC, destination_mac=_GUEST_MAC)
        self.assertEqual(forwarded, expected)
        self.assertEqual(forwarded[_TCP_START:], incoming[_TCP_START:])
        self.assertEqual(checksum(forwarded[_IP_START:_TCP_START]), 0)
        self.assertIsNone(route_tcp_frame(forwarded, router_mac=_ROUTER_MAC, guest_mac=_GUEST_MAC))
        before = tcp_frame()
        after = route_tcp_frame(before, router_mac=_ROUTER_MAC, guest_mac=_GUEST_MAC)
        self.assertEqual(len(after), 60)
        self.assertEqual(after[len(before):], b"\0" * (60 - len(before)))
        self.assertIsNone(route_tcp_frame(before, router_mac=_GUEST_MAC, guest_mac=_GUEST_MAC))
        self.assertIsNone(route_tcp_frame(before, router_mac=_ROUTER_MAC, guest_mac=b"\0" * 6))

    def test_reply_inverts_tuple_and_writes_checked_option_free_fields(self):
        request = decode_tcp_frame(tcp_frame(options=_LINUX_SYN_OPTIONS, flags=TCP_SYN))
        flags = TCP_PSH | TCP_ACK
        raw = encode_tcp_reply(request, frontend_mac=_DESTINATION_MAC, sequence=0xFFFFFFFF, acknowledgment=_SEQ,
                               flags=flags, payload=b"hello", window=0)
        self.assertEqual(raw[:_IP_START], _SOURCE_MAC + _DESTINATION_MAC + b"\x08\x00")
        self.assertEqual(raw[_TCP_START + 12], 0x50)
        self.assertEqual(len(raw), 60)
        ip_end = _IP_START + int.from_bytes(raw[_IP_START + 2:_IP_START + 4], "big")
        self.assertEqual(raw[ip_end:], b"\0")
        self.assertEqual(checksum(raw[_IP_START:_TCP_START]), 0)
        pseudo = _DESTINATION_IP.packed + _SOURCE_IP.packed + pack("!BBH", 0, 6, ip_end - _TCP_START)
        self.assertEqual(checksum(pseudo + raw[_TCP_START:ip_end]), 0)
        self.assertEqual(decode_tcp_frame(raw), TcpFrame(
            _DESTINATION_MAC, _SOURCE_MAC, str(_DESTINATION_IP), str(_SOURCE_IP),
            _DESTINATION_PORT, _SOURCE_PORT, 0xFFFFFFFF, _SEQ, flags, b"hello", window=0,
        ))

    def test_reply_accepts_exact_maximum_payload_and_default_window(self):
        request = decode_tcp_frame(tcp_frame())
        payload = b"x" * 1460
        raw = encode_tcp_reply(request, frontend_mac=_DESTINATION_MAC, sequence=0, acknowledgment=0xFFFFFFFF,
                               flags=TCP_ACK, payload=payload)
        self.assertEqual(len(raw), MAX_ETHERNET_FRAME_BYTES)
        reply = decode_tcp_frame(raw)
        self.assertEqual((reply.payload, reply.window), (payload, 1024))

    def test_reply_refuses_invalid_wire_values_and_unmatched_frontend(self):
        request = decode_tcp_frame(tcp_frame())
        arguments = {"frontend_mac": _DESTINATION_MAC, "sequence": 0, "acknowledgment": 0, "flags": TCP_ACK}
        for field, bad_values in (
            ("frontend_mac", (_ROUTER_MAC, _SOURCE_MAC, b"\xff" * 6)),
            ("sequence", (-1, 0x100000000, True)),
            ("acknowledgment", (-1, 0x100000000, False)),
            ("flags", (-1, 256, True)),
            ("window", (-1, 65536, True)),
            ("payload", (bytes(1461), bytearray())),
        ):
            for bad_value in bad_values:
                with self.subTest(field=field, value=bad_value), self.assertRaises(ValueError):
                    encode_tcp_reply(request, **(arguments | {field: bad_value}))
        for bad_request in (
            replace(request, source_port=0), replace(request, destination_port=True),
            replace(request, source_address="192.0.002.10"), replace(request, destination_address=5),
        ):
            with self.subTest(request=bad_request), self.assertRaises(ValueError):
                encode_tcp_reply(bad_request, **arguments)

    def test_tcp_does_not_enter_the_existing_udp_decoder_or_rewriter(self):
        tcp = tcp_frame()
        udp = udp_query()
        self.assertIsNone(decode_network_frame(tcp))
        self.assertIsNone(route_udp_frame(tcp, router_mac=_ROUTER_MAC, guest_mac=_GUEST_MAC))
        self.assertIsInstance(decode_network_frame(udp), UdpFrame)
        self.assertIsNone(decode_tcp_frame(udp))
        self.assertIsNone(route_tcp_frame(udp, router_mac=_ROUTER_MAC, guest_mac=_GUEST_MAC))
