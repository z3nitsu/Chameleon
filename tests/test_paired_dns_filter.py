# SPDX-License-Identifier: GPL-3.0-or-later
"""Evaluate the emitted Linux filter on bytes without a capture socket."""

from dataclasses import replace
from struct import pack
import unittest

from chameleon.link_topology import LinkTopologyError, LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.paired_dns_filter import PAIRED_DNS_CAPTURE_BYTES, compile_paired_dns_filter, matches_paired_dns_frame
from test_simulator_link import POLICY


TOPOLOGY = LinkTopologyPolicy(
    link=POLICY, namespace=NetworkNamespaceIdentity(boot_id="11111111-1111-4111-8111-111111111111", device=4, inode=112),
    analysis_ifindex=13, simulator_ifindex=14,
)
ANALYSIS_IP, SIMULATOR_IP = bytes((192, 0, 2, 1)), bytes((192, 0, 2, 2))
ANALYSIS_MAC = bytes.fromhex(POLICY.analysis.mac_address.replace(":", ""))
SIMULATOR_MAC = bytes.fromhex(POLICY.simulator.mac_address.replace(":", ""))


def packet(*, reply=False, payload_bytes=26, padding=0):
    macs = ANALYSIS_MAC + SIMULATOR_MAC if reply else SIMULATOR_MAC + ANALYSIS_MAC
    source, dest = (SIMULATOR_IP, ANALYSIS_IP) if reply else (ANALYSIS_IP, SIMULATOR_IP)
    sport, dport = (53, 49152) if reply else (49152, 53)
    ipv4 = pack("!BBHHHBBH4s4s", 0x45, 0, 28 + payload_bytes, 1, 0x4000, 64, 17, 0, source, dest)
    udp = pack("!HHHH", sport, dport, 8 + payload_bytes, 0)
    return macs + b"\x08\x00" + ipv4 + udp + bytes(payload_bytes + padding)


def change(frame, offset, value):
    return frame[:offset] + value + frame[offset + len(value):]


def execute(program, frame, *, tagged=False):
    """Run the cBPF subset used here with Linux packet loads and jump offsets."""
    pc = accumulator = index = 0
    widths = {0x20: 4, 0x28: 2, 0x30: 1}
    for _ in program:
        opcode, yes, no, operand = program[pc]
        pc += 1
        if opcode in widths:
            if opcode == 0x20 and operand == 0xFFFFF030:
                accumulator = int(tagged)
                continue
            limit = operand + widths[opcode]
            if limit > len(frame):
                return 0
            accumulator = int.from_bytes(frame[operand:limit], "big")
        elif opcode == 0x80:
            accumulator = len(frame)
        elif opcode == 0x04:
            accumulator = (accumulator + operand) & 0xFFFFFFFF
        elif opcode == 0x14:
            accumulator = (accumulator - operand) & 0xFFFFFFFF
        elif opcode == 0x1C:
            accumulator = (accumulator - index) & 0xFFFFFFFF
        elif opcode == 0x07:
            index = accumulator
        elif opcode == 0x15:
            pc += yes if accumulator == operand else no
        elif opcode == 0x1D:
            pc += yes if accumulator == index else no
        elif opcode == 0x25:
            pc += yes if accumulator > operand else no
        elif opcode == 0x35:
            pc += yes if accumulator >= operand else no
        elif opcode == 0x3D:
            pc += yes if accumulator >= index else no
        elif opcode == 0x45:
            pc += yes if accumulator & operand else no
        elif opcode == 0x06:
            return operand
        else:
            raise AssertionError(f"Unknown cBPF instruction {opcode:#x}")
    raise AssertionError("The filter did not reach a return within its forward-only instruction bound")


class PairedDnsFilterTests(unittest.TestCase):
    def setUp(self):
        self.program = compile_paired_dns_filter(TOPOLOGY)

    def assert_admission(self, frame, expected):
        self.assertIs(matches_paired_dns_frame(TOPOLOGY, frame), expected)
        self.assertEqual(execute(self.program, frame), PAIRED_DNS_CAPTURE_BYTES if expected else 0)

    def test_both_directions_and_the_allowed_ip_and_frame_extents(self):
        for reply in (False, True):
            with self.subTest(reply=reply):
                for payload_bytes in (12, 26, 511, 512):
                    self.assert_admission(packet(reply=reply, payload_bytes=payload_bytes), True)
                self.assert_admission(packet(reply=reply, payload_bytes=12, padding=6), True)
                self.assert_admission(packet(reply=reply, payload_bytes=12, padding=22), True)
                self.assert_admission(packet(reply=reply, payload_bytes=12, padding=23), False)
                self.assert_admission(packet(reply=reply, payload_bytes=512, padding=22), True)
                self.assert_admission(packet(reply=reply, payload_bytes=512, padding=23), False)
                self.assert_admission(packet(reply=reply, payload_bytes=513), False)
                self.assert_admission(packet(reply=reply, payload_bytes=11), False)
                self.assert_admission(change(packet(reply=reply), 20, b"\x00\x00"), True)

    def test_rejects_other_addresses_protocols_tags_fragments_and_port_directions(self):
        request, reply = packet(), packet(reply=True)
        alternatives = {
            "VLAN": request[:12] + b"\x81\x00\x00\x01" + request[12:],
            "802.1ad": request[:12] + b"\x88\xa8\x00\x01" + request[12:],
            "non-IPv4": change(request, 12, b"\x86\xdd"),
            "bad-version": change(request, 14, b"\x65"),
            "IPv4-options": change(request, 14, b"\x46"),
            "more-fragments": change(request, 20, b"\x20\x00"),
            "fragment-offset": change(request, 20, b"\x00\x01"),
            "reserved-fragment-flag": change(request, 20, b"\xc0\x00"),
            "TCP": change(request, 23, b"\x06"),
            "foreign-IP": change(request, 26, bytes((192, 0, 2, 3))),
            "foreign-destination-IP": change(reply, 30, bytes((192, 0, 2, 3))),
            "foreign-MAC-prefix": change(request, 6, b"\x06"),
            "foreign-MAC-suffix": change(request, 11, b"\x93"),
            "foreign-destination-MAC": change(reply, 0, b"\xff" * 6),
            "reversed-MACs": SIMULATOR_MAC + ANALYSIS_MAC + reply[12:],
            "reversed-IP": change(reply, 26, ANALYSIS_IP + SIMULATOR_IP),
            "wrong-request-port": change(request, 36, pack("!H", 54)),
            "wrong-reply-port": change(reply, 34, pack("!H", 54)),
            "reversed-request-ports": change(request, 34, pack("!HH", 53, 49152)),
            "reversed-reply-ports": change(reply, 34, pack("!HH", 49152, 53)),
            "zero-request-peer-port": change(request, 34, b"\x00\x00"),
            "zero-reply-peer-port": change(reply, 36, b"\x00\x00"),
        }
        for name, frame in alternatives.items():
            with self.subTest(name=name):
                self.assert_admission(frame, False)

    def test_rejects_truncation_and_inconsistent_ip_and_udp_lengths(self):
        frame = packet(payload_bytes=95)
        for extent in range(len(frame)):
            with self.subTest(extent=extent):
                self.assert_admission(frame[:extent], False)
        for offset, value in ((16, 0), (16, 540), (16, 541), (38, 0), (38, 102), (38, 104)):
            with self.subTest(offset=offset, value=value):
                self.assert_admission(change(frame, offset, pack("!H", value)), False)

    def test_kernel_filter_rejects_vlan_metadata_on_an_untagged_byte_view(self):
        self.assert_admission(packet(), True)
        self.assertEqual(execute(self.program, packet(), tagged=True), 0)
        self.assertEqual(execute(self.program, packet(reply=True), tagged=True), 0)

    def test_compilation_checks_enrollment_and_matches_exact_mac_pins(self):
        expected = replace(POLICY.analysis, mac_address="ca:91:23:05:87:44")
        other = replace(TOPOLOGY, link=replace(POLICY, analysis=expected))
        alternate = compile_paired_dns_filter(other)
        self.assertNotEqual(alternate, self.program)
        self.assertEqual(self.program, compile_paired_dns_filter(TOPOLOGY))
        self.assertEqual(pack("=HBBI", *self.program[0]), pack("=HBBI", 0x20, 0, 0, 0xFFFFF030))
        for index, (code, yes, no, value) in enumerate(self.program):
            pack("=HBBI", code, yes, no, value)
            if code & 0x07 == 0x05:
                self.assertLess(index + 1 + max(yes, no), len(self.program))
        retargeted = change(packet(), 6, bytes.fromhex("ca9123058744"))
        self.assertTrue(matches_paired_dns_frame(other, retargeted))
        self.assertEqual(execute(alternate, retargeted), PAIRED_DNS_CAPTURE_BYTES)
        self.assertFalse(matches_paired_dns_frame(other, packet()))
        self.assertEqual(execute(alternate, packet()), 0)
        with self.assertRaises(LinkTopologyError):
            compile_paired_dns_filter(POLICY)
        with self.assertRaises(LinkTopologyError):
            matches_paired_dns_frame(POLICY, packet())
        self.assertFalse(matches_paired_dns_frame(TOPOLOGY, bytearray(packet())))
