# SPDX-License-Identifier: GPL-3.0-or-later
"""Check paired TCP admission and classic socket filter behavior without sockets."""

from hashlib import sha256
from struct import pack
import unittest

from chameleon.link_topology import LinkTopologyError
from chameleon.network_smoke_enrollment import enroll_analysis_peer
from chameleon.paired_dns_filter import (
    PAIRED_DNS_CAPTURE_BYTES, TcpControlSegment, compile_paired_dns_filter, decode_tcp_control_frame,
    matches_enrolled_dns_frame, matches_paired_dns_frame,
)
from test_paired_dns_filter import ANALYSIS_IP, ANALYSIS_MAC, SIMULATOR_IP, SIMULATOR_MAC, TOPOLOGY, change, packet
from test_simulator_paired_definition import PEER as SIMULATOR_PEER


_TCP_SYN = 0x02
_TCP_SYN_ACK = 0x12
_TCP_ACK = 0x10
_TCP_RST_ACK = 0x14
_PEER_PORT = 49137
_SERVICE_PORT = 8080
_SEQUENCE = 0xFEDCBA98
_ACKNOWLEDGMENT = 0xFFFFFFFF
_DEFAULT_PROGRAM_SHA256 = "dd559237ae6ac56cef7e84cbd6a31e29284a894fffbce67b2937a8cf549a1ae4"
_TIMESTAMP_OPTION = b"\x01\x01\x08\x0a" + pack("!II", 42, 29)
_SYN_OPTIONS = b"\x02\x04\x05\xb4\x04\x02\x08\x0a" + pack("!II", 42, 0) + b"\x01\x03\x03\x07"


def tcp_packet(*, reply=False, flags=_TCP_ACK, options=b"", payload=b"", padding=b"", peer_port=_PEER_PORT, service_port=_SERVICE_PORT):
    source, destination = (SIMULATOR_IP, ANALYSIS_IP) if reply else (ANALYSIS_IP, SIMULATOR_IP)
    macs = ANALYSIS_MAC + SIMULATOR_MAC if reply else SIMULATOR_MAC + ANALYSIS_MAC
    sport, dport = (service_port, peer_port) if reply else (peer_port, service_port)
    extent = 40 + len(options) + len(payload)
    ipv4 = pack("!BBHHHBBH4s4s", 0x45, 0, extent, 1, 0x4000, 64, 6, 0, source, destination)
    tcp = pack("!HHIIBBHHH", sport, dport, _SEQUENCE, _ACKNOWLEDGMENT,
               ((20 + len(options)) // 4) << 4, flags, 65535, 0, 0)
    return macs + b"\x08\x00" + ipv4 + tcp + options + payload + padding


def execute(program, raw, *, tagged=False):
    """Interpret the cBPF instructions independently of the Python frame parser."""
    pc = value = index = 0
    for _ in program:
        code, yes, no, operand = program[pc]
        pc += 1
        mode, kind = code & 0xE0, code & 0x07
        if kind == 0:
            if mode == 0x80:
                value = len(raw)
            elif mode == 0x20 and operand == 0xFFFFF030:
                value = int(tagged)
            elif mode in (0x20, 0x40):
                start = operand if mode == 0x20 else operand + index
                end = start + {0: 4, 8: 2, 16: 1}[code & 0x18]
                if end > len(raw):
                    return 0
                value = int.from_bytes(raw[start:end], "big")
            else:
                raise AssertionError(f"unknown load {code:#x}")
        elif kind == 7 and code == 7:
            index = value
        elif kind == 6 and code == 6:
            return operand
        else:
            register = index if code & 8 else operand
            op = code & 0xF0
            if kind == 4:
                value = {0x00: lambda: value + register, 0x10: lambda: value - register,
                         0x70: lambda: value >> register}[op]() & 0xFFFFFFFF
            elif kind == 5:
                condition = {0x10: value == register, 0x20: value > register, 0x30: value >= register,
                             0x40: bool(value & register)}[op]
                pc += yes if condition else no
            else:
                raise AssertionError(f"unknown instruction {code:#x}")
    raise AssertionError("expected an explicit classic socket filter return")


class PairedTcpFilterTests(unittest.TestCase):
    def setUp(self):
        self.udp = compile_paired_dns_filter(TOPOLOGY)
        self.combined = compile_paired_dns_filter(TOPOLOGY, include_tcp=True)
        self.analysis_peer = enroll_analysis_peer(TOPOLOGY.link)

    def check_admission(self, raw, expected):
        self.assertIs(matches_paired_dns_frame(TOPOLOGY, raw, include_tcp=True), expected)
        self.assertIs(matches_enrolled_dns_frame(self.analysis_peer, SIMULATOR_PEER, raw, include_tcp=True), expected)
        self.assertEqual(execute(self.combined, raw), PAIRED_DNS_CAPTURE_BYTES if expected else 0)

    def test_default_canonical_udp_program_and_behavior_are_unchanged(self):
        self.assertEqual(sha256(b"".join(pack("<HBBI", *item) for item in self.udp)).hexdigest(), _DEFAULT_PROGRAM_SHA256)
        self.assertEqual(compile_paired_dns_filter(TOPOLOGY, include_tcp=False), self.udp)
        for index, (code, yes, no, operand) in enumerate(self.combined):
            pack("<HBBI", code, yes, no, operand)
            if code & 0x07 == 5:
                self.assertLess(index + 1 + max(yes, no), len(self.combined))
        for datagram in (packet(), packet(reply=True, payload_bytes=512, padding=22), packet()[:-1], packet(payload_bytes=513)):
            with self.subTest(datagram=datagram[:40]):
                self.assertEqual(execute(self.combined, datagram), execute(self.udp, datagram))
                self.assertEqual(matches_paired_dns_frame(TOPOLOGY, datagram, include_tcp=True), matches_paired_dns_frame(TOPOLOGY, datagram))
        raw_tcp = tcp_packet()
        self.assertEqual(execute(self.udp, raw_tcp), 0)
        self.assertFalse(matches_paired_dns_frame(TOPOLOGY, raw_tcp))
        self.assertFalse(matches_enrolled_dns_frame(self.analysis_peer, SIMULATOR_PEER, raw_tcp))

    def test_exact_controls_decode_wire_fields_and_allow_framed_options(self):
        for reply, flags, options in (
            (False, _TCP_SYN, _SYN_OPTIONS), (True, _TCP_SYN_ACK, _SYN_OPTIONS),
            (False, _TCP_ACK, _TIMESTAMP_OPTION), (True, _TCP_ACK, _TIMESTAMP_OPTION),
            (False, _TCP_RST_ACK, b""), (True, _TCP_RST_ACK, b"\x01\x00\x00\x00"),
        ):
            with self.subTest(reply=reply, flags=flags):
                raw = tcp_packet(reply=reply, flags=flags, options=options, padding=b"\0" * 22)
                self.check_admission(raw, True)
                self.assertEqual(decode_tcp_control_frame(raw), TcpControlSegment(
                    reply, _PEER_PORT, _SEQUENCE, _ACKNOWLEDGMENT, flags,
                ))

    def test_kernel_rejects_tcp_payload_even_without_a_push_flag(self):
        for reply in (False, True):
            for flags in (_TCP_SYN, _TCP_SYN_ACK, _TCP_ACK, _TCP_RST_ACK):
                with self.subTest(reply=reply, flags=flags):
                    self.check_admission(tcp_packet(reply=reply, flags=flags, options=_TIMESTAMP_OPTION, payload=b"x"), False)
                    self.check_admission(tcp_packet(reply=reply, flags=flags, padding=b"trailing bytes"), False)
        for flags in (0x00, 0x01, 0x04, 0x08, 0x11, 0x18, 0x30, 0x42, 0x82, 0xC2):
            with self.subTest(flags=flags):
                self.check_admission(tcp_packet(flags=flags), False)

    def test_enrolled_mac_ipv4_and_port_are_checked_in_both_directions(self):
        raw = tcp_packet()
        for invalid in (
            tcp_packet(peer_port=0), tcp_packet(reply=True, peer_port=0), tcp_packet(service_port=80),
            tcp_packet(reply=True, service_port=53), change(raw, 34, pack("!HH", _SERVICE_PORT, _PEER_PORT)),
            change(raw, 26, SIMULATOR_IP + ANALYSIS_IP), change(raw, 30, b"\xc0\x00\x02\x03"),
            change(raw, 0, b"\xff" * 6), change(raw, 6, b"\x06" * 6),
        ):
            with self.subTest(invalid=invalid[:40]):
                self.check_admission(invalid, False)
        with self.assertRaises(LinkTopologyError):
            compile_paired_dns_filter(TOPOLOGY, include_tcp=1)

    def test_rejects_vlan_fragment_incoherent_lengths_padding_and_partial_frames(self):
        raw = tcp_packet(options=_SYN_OPTIONS)
        for extent in range(len(raw)):
            with self.subTest(extent=extent):
                self.check_admission(raw[:extent], False)
        for invalid in (
            raw[:12] + b"\x81\x00\x00\x01" + raw[12:], change(raw, 14, b"\x46"),
            change(raw, 20, b"\x20\x00"), change(raw, 20, b"\x00\x01"), change(raw, 20, b"\x80\x00"),
            change(raw, 46, b"\x40"), change(raw, 46, b"\x51"), change(raw, 46, b"\xf0"),
            change(raw, 16, pack("!H", 59)), change(raw, 16, pack("!H", 61)), raw + b"\0" * 23,
        ):
            with self.subTest(invalid=invalid[:48]):
                self.check_admission(invalid, False)
        self.assertEqual(execute(self.combined, raw, tagged=True), 0)

    def test_portable_parser_rejects_malformed_option_records_within_the_declared_header(self):
        for options in (b"\x02\x01\x00\x00", b"\x02\x05\x00\x00", b"\x01\x01\x01\x02", b"\x00\x01\x00\x00"):
            with self.subTest(options=options):
                raw = tcp_packet(options=options)
                self.assertIsNone(decode_tcp_control_frame(raw))
                self.assertFalse(matches_paired_dns_frame(TOPOLOGY, raw, include_tcp=True))
                self.assertFalse(matches_enrolled_dns_frame(self.analysis_peer, SIMULATOR_PEER, raw, include_tcp=True))
