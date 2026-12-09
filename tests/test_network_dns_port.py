# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic Ethernet qualification on enrolled private QEMU-format streams."""

import errno
import select
import socket
import struct
import tempfile
import unittest
from contextlib import ExitStack
from dataclasses import replace
from ipaddress import IPv4Address
from pathlib import Path
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.network_dns_port import DnsEthernetPort, DnsEthernetSession, respond_to_dns_frame
from chameleon.network_environment import validate_network_environment
from chameleon.network_policy import DnsService, NetworkPolicy
from chameleon.qemu_stream_network import QemuFrameStream, QemuFrameStreamError
from chameleon.simulator_dns import build_dns_readiness_query
from chameleon.worlds import validate_world
from test_network_policy import (
    BROKEN, DNS_FRONTEND, GHOST, HTTP_FRONTEND, SLOW, attachment_for, machine_settings, policy_fixture,
)


GUEST_MAC = bytes.fromhex("020000000010")
FRONTEND_MAC = bytes.fromhex("020000000053")
OTHER_MAC = bytes.fromhex("020000000099")
BROADCAST = b"\xff" * 6
ZERO_MAC = b"\x00" * 6
GHOST_ADDRESS = "10.60.1.10"
UDP_CLIENT_PORT = 49322
DNS_PORT = 53
TRANSACTION = 0x1839
QUESTION = build_dns_readiness_query(TRANSACTION)


def packed(address):
    return IPv4Address(address).packed


def checksum(data):
    words = data + b"\x00" * (len(data) % 2)
    total = sum(word for (word,) in struct.iter_unpack("!H", words))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def udp_pseudo_header(source, target, length):
    return source + target + struct.pack("!BBH", 0, 17, length)


def udp_query(*, source=GHOST_ADDRESS, target=DNS_FRONTEND, source_mac=GUEST_MAC, dest_mac=FRONTEND_MAC,
              port=DNS_PORT, question=QUESTION, fragments=0, protocol=17):
    source_ip, target_ip = packed(source), packed(target)
    udp = struct.pack("!HHHH", UDP_CLIENT_PORT, port, 8 + len(question), 0) + question
    udp_checksum = checksum(udp_pseudo_header(source_ip, target_ip, len(udp)) + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", udp_checksum) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0x9312, fragments, 64, protocol, 0, source_ip, target_ip)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return dest_mac + source_mac + b"\x08\x00" + ip + udp


def arp_request(*, source=GHOST_ADDRESS, target=DNS_FRONTEND, source_mac=GUEST_MAC, dest_mac=BROADCAST,
                sender_mac=GUEST_MAC, target_mac=ZERO_MAC):
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, sender_mac, packed(source), target_mac, packed(target))
    return dest_mac + source_mac + b"\x08\x06" + arp


def register_port(binding, machine=GHOST, guest_mac=GUEST_MAC):
    return DnsEthernetPort(binding.instance_id, attachment_for(binding, machine), guest_mac, FRONTEND_MAC)


def frame_with_length(frame):
    return struct.pack("!I", len(frame)) + frame


def recv_exact(channel, length):
    data = bytearray()
    while len(data) < length:
        chunk = channel.recv(length - len(data))
        if not chunk:
            raise AssertionError("Private stream ended during a QEMU frame")
        data.extend(chunk)
    return bytes(data)


class NetworkDnsPortTests(unittest.TestCase):
    def setUp(self):
        _, self.primary, other = policy_fixture()
        document = other.plan.settings()
        ghost = next(machine for machine in document["machines"] if machine["id"] == GHOST)
        ghost["world"] = machine_settings(self.primary, BROKEN)["world"]
        self.separate = replace(other, plan=validate_network_environment(document))
        self.policy = NetworkPolicy((self.primary, self.separate))
        self.port = register_port(self.primary)

    def assert_udp_reply(self, frame, *, guest_address, answer, guest_mac=GUEST_MAC):
        self.assertEqual(frame[:14], guest_mac + FRONTEND_MAC + b"\x08\x00")
        ip = frame[14:34]
        self.assertEqual(ip[0], 0x45)
        self.assertEqual(ip[9], 17)
        self.assertEqual(ip[12:20], packed(DNS_FRONTEND) + packed(guest_address))
        self.assertEqual(checksum(ip), 0)
        ip_extent, = struct.unpack_from("!H", ip, 2)
        self.assertEqual(len(frame), 14 + ip_extent)
        udp = frame[34:]
        port, target_port, extent, integrity = struct.unpack_from("!HHHH", udp)
        self.assertEqual((port, target_port, extent), (DNS_PORT, UDP_CLIENT_PORT, len(udp)))
        self.assertNotEqual(integrity, 0)
        self.assertEqual(checksum(udp_pseudo_header(ip[12:16], ip[16:20], extent) + udp), 0)
        if answer is None:
            expected_dns = struct.pack("!6H", TRANSACTION, 0x8403, 1, 0, 0, 0) + QUESTION[12:]
        else:
            expected_dns = (
                struct.pack("!6H", TRANSACTION, 0x8400, 1, 1, 0, 0) + QUESTION[12:]
                + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + packed(answer)
            )
        self.assertEqual(udp[8:], expected_dns)

    def test_arp_reply_has_exact_approved_ethernet_and_sender_bytes(self):
        arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2,
                          FRONTEND_MAC, packed(DNS_FRONTEND), GUEST_MAC, packed(GHOST_ADDRESS))
        expected = (GUEST_MAC + FRONTEND_MAC + b"\x08\x06" + arp).ljust(60, b"\x00")
        for request in (arp_request(), arp_request(dest_mac=FRONTEND_MAC, target_mac=FRONTEND_MAC)):
            with self.subTest(request=request):
                response = respond_to_dns_frame(self.policy, self.port, request)
                self.assertIsNotNone(response)
                self.assertEqual((response.kind, response.frame), ("arp", expected))
                self.assertEqual(response.decision.service, DnsService("shared-dns", DNS_FRONTEND, "address", HTTP_FRONTEND))

    def test_shared_frontend_uses_each_machines_world(self):
        for machine, guest_mac, answer in ((GHOST, GUEST_MAC, HTTP_FRONTEND), (BROKEN, OTHER_MAC, None)):
            with self.subTest(machine=machine):
                settings = machine_settings(self.primary, machine)
                response = respond_to_dns_frame(self.policy, register_port(self.primary, machine, guest_mac),
                                                udp_query(source=settings["address"], source_mac=guest_mac))
                self.assertIsNotNone(response)
                self.assertEqual(response.kind, "dns")
                self.assertEqual(response.decision.source.machine_id, machine)
                self.assertEqual(response.decision.world_sha256, validate_world(settings["world"]).sha256)
                self.assertEqual(response.decision.environment_sha256, self.primary.plan.sha256)
                self.assert_udp_reply(response.frame, guest_address=settings["address"], answer=answer, guest_mac=guest_mac)

    def test_udp_rejects_unapproved_peer_and_wire_claims(self):
        original = udp_query()
        invalid = {
            "guest IP": udp_query(source=machine_settings(self.primary, BROKEN)["address"]),
            "guest MAC": udp_query(source_mac=OTHER_MAC),
            "frontend MAC": udp_query(dest_mac=OTHER_MAC),
            "broadcast DNS": udp_query(dest_mac=BROADCAST),
            "other service on local segment": udp_query(target=HTTP_FRONTEND),
            "DNS in another segment": udp_query(target="10.60.2.53"),
            "wrong DNS port": udp_query(port=5353),
            "TCP IP protocol": udp_query(protocol=6),
            "IPv4 more fragments": udp_query(fragments=0x2000),
            "IPv4 fragment offset": udp_query(fragments=0x0001),
            "VLAN": original[:12] + b"\x81\x00\x00\x01" + original[12:],
            "wrong IPv4 checksum": original[:24] + bytes((original[24] ^ 1,)) + original[25:],
            "wrong nonzero UDP checksum": original[:40] + bytes((original[40] ^ 1,)) + original[41:],
            "zero UDP checksum": original[:40] + b"\x00\x00" + original[42:],
            "unapproved question": udp_query(question=QUESTION.replace(b"fixture", b"outside")),
        }
        for case, frame in invalid.items():
            with self.subTest(case=case):
                self.assertIsNone(respond_to_dns_frame(self.policy, self.port, frame))

    def test_arp_rejects_unapproved_mac_ip_and_frontend(self):
        for changes in (
            {"source_mac": OTHER_MAC, "sender_mac": OTHER_MAC}, {"sender_mac": OTHER_MAC}, {"dest_mac": OTHER_MAC},
            {"target_mac": OTHER_MAC}, {"source": machine_settings(self.primary, BROKEN)["address"]},
            {"target": "10.60.2.53"}, {"target": HTTP_FRONTEND},
        ):
            with self.subTest(changes=changes):
                self.assertIsNone(respond_to_dns_frame(self.policy, self.port, arp_request(**changes)))

    def test_port_refuses_foreign_stale_or_mislabeled_enrollment(self):
        attachment = self.port.attachment
        ports = (
            replace(self.port, instance_id=self.separate.instance_id),
            replace(self.port, attachment=attachment_for(self.separate, GHOST)),
            replace(self.port, attachment=replace(attachment, generation="old-generation")),
            replace(self.port, attachment=replace(attachment, machine_id=BROKEN)),
            replace(self.port, attachment=replace(attachment, network_id="finance")),
        )
        for port in ports:
            with self.subTest(port=port):
                self.assertIsNone(respond_to_dns_frame(self.policy, port, arp_request()))
                self.assertIsNone(respond_to_dns_frame(self.policy, port, udp_query()))

    def test_qualification_declines_shaped_machine_on_both_protocols(self):
        port = register_port(self.primary, SLOW)
        address = machine_settings(self.primary, SLOW)["address"]
        self.assertIsNone(respond_to_dns_frame(self.policy, port, arp_request(source=address)))
        self.assertIsNone(respond_to_dns_frame(self.policy, port, udp_query(source=address)))

    def scripted_channel(self, *frames):
        channel = Mock(spec=socket.socket)
        channel.family = socket.AF_UNIX
        channel.getsockopt.return_value = socket.SOCK_STREAM
        channel.getsockname.return_value = ""
        channel.getpeername.return_value = ""
        channel.recv.side_effect = [part for frame in frames for part in (struct.pack("!I", len(frame)), frame)]
        return channel

    def test_scripted_sessions_enforce_stream_attribution_with_identical_guest_bytes(self):
        with ExitStack() as stack:
            stack.enter_context(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
            frame = udp_query()
            a_channel = self.scripted_channel(udp_query(dest_mac=OTHER_MAC), frame)
            b_channel = self.scripted_channel(frame)
            a_stream = stack.enter_context(QemuFrameStream(a_channel))
            b_stream = stack.enter_context(QemuFrameStream(b_channel))
            a_session = DnsEthernetSession(self.policy, self.port, a_stream)
            b_session = DnsEthernetSession(self.policy, register_port(self.separate), b_stream)

            self.assertIsNone(a_session.serve_frame(deadline=monotonic() + 2))
            a_channel.sendall.assert_not_called()
            b_channel.recv.assert_not_called()

            a = a_session.serve_frame(deadline=monotonic() + 2)
            self.assertIsNotNone(a)
            self.assertEqual(a.decision.source.instance_id, self.primary.instance_id)
            self.assert_udp_reply(a.frame, guest_address=GHOST_ADDRESS, answer=HTTP_FRONTEND)
            a_channel.sendall.assert_called_once_with(frame_with_length(a.frame))
            b_channel.sendall.assert_not_called()

            b = b_session.serve_frame(deadline=monotonic() + 2)
            self.assertIsNotNone(b)
            self.assertEqual(b.decision.source.instance_id, self.separate.instance_id)
            self.assertNotEqual(a.decision.environment_sha256, b.decision.environment_sha256)
            self.assertNotEqual(a.decision.world_sha256, b.decision.world_sha256)
            self.assert_udp_reply(b.frame, guest_address=GHOST_ADDRESS, answer=None)
            b_channel.sendall.assert_called_once_with(frame_with_length(b.frame))
            a_channel.sendall.assert_called_once()

    def test_session_refuses_another_exchange_while_reading(self):
        with patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True):
            channel = self.scripted_channel()
            with QemuFrameStream(channel) as stream:
                session = DnsEthernetSession(self.policy, self.port, stream)

                def clean_eof_with_reentry(_length):
                    with self.assertRaisesRegex(QemuFrameStreamError, "already has an active exchange"):
                        session.serve_frame(deadline=monotonic() + 2)
                    return b""

                channel.recv.side_effect = clean_eof_with_reentry
                self.assertIsNone(session.serve_frame(deadline=monotonic() + 2))
            channel.recv.assert_called_once_with(4)
            channel.sendall.assert_not_called()

    def open_private_pair(self, stack):
        family = getattr(socket, "AF_UNIX", None)
        if family is None:
            self.skipTest("Python has no AF_UNIX support")
        try:
            channel, guest = socket.socketpair(family, socket.SOCK_STREAM)
        except (NotImplementedError, ValueError):
            # Windows exposes AF_UNIX sockets even when its socketpair shim only accepts IP.
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="cdns"))
            path = str(Path(directory) / "local.sock")
            listener = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
            listener.bind(path)
            listener.listen(1)
            listener.settimeout(2)
            guest = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
            guest.settimeout(2)
            guest.connect(path)
            channel, _ = listener.accept()
        except OSError as exc:
            if exc.errno not in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
                raise
            self.skipTest("The OS does not support private AF_UNIX streams")
        else:
            stack.enter_context(guest)
        stack.enter_context(channel)
        self.assertEqual((channel.family, guest.family), (family, family))
        guest.settimeout(2)
        return stack.enter_context(QemuFrameStream(channel)), guest

    def test_private_ports_route_identical_addresses_to_their_own_stream(self):
        with ExitStack() as stack:
            a_stream, a_guest = self.open_private_pair(stack)
            b_stream, b_guest = self.open_private_pair(stack)
            a_session = DnsEthernetSession(self.policy, self.port, a_stream)
            b_session = DnsEthernetSession(self.policy, register_port(self.separate), b_stream)
            request = frame_with_length(udp_query())

            rejected = frame_with_length(udp_query(dest_mac=OTHER_MAC))
            a_guest.sendall(rejected + request)
            b_guest.sendall(request)
            self.assertIsNone(a_session.serve_frame(deadline=monotonic() + 2))
            self.assertEqual(select.select([a_guest, b_guest], [], [], 0)[0], [])

            a = a_session.serve_frame(deadline=monotonic() + 2)
            self.assertIsNotNone(a)
            self.assertEqual(a.decision.source.instance_id, self.primary.instance_id)
            self.assertEqual(select.select([b_guest], [], [], 0)[0], [])
            self.assertEqual(recv_exact(a_guest, 4 + len(a.frame)), frame_with_length(a.frame))
            self.assert_udp_reply(a.frame, guest_address=GHOST_ADDRESS, answer=HTTP_FRONTEND)

            b = b_session.serve_frame(deadline=monotonic() + 2)
            self.assertIsNotNone(b)
            self.assertEqual(b.decision.source.instance_id, self.separate.instance_id)
            self.assertNotEqual(a.decision.environment_sha256, b.decision.environment_sha256)
            self.assertNotEqual(a.decision.world_sha256, b.decision.world_sha256)
            self.assertEqual(select.select([a_guest], [], [], 0)[0], [])
            self.assertEqual(recv_exact(b_guest, 4 + len(b.frame)), frame_with_length(b.frame))
            self.assert_udp_reply(b.frame, guest_address=GHOST_ADDRESS, answer=None)


if __name__ == "__main__":
    unittest.main()
