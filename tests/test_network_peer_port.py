# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoped Ethernet routing for approved peer grants over synthetic frames."""

import unittest
from dataclasses import replace
from struct import pack, unpack_from

from chameleon.network_dns_port import DnsEthernetPort
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_peer_port import EthernetPeerRouter
from test_network_dns_port import BROADCAST, OTHER_MAC, arp_request, checksum, packed, udp_pseudo_header, udp_query
from test_network_environment import grant
from test_network_policy import BROKEN, DNS_ONLY, FINANCE, GHOST, SLOW, machine_settings, policy_fixture


UDP_PORT = 6444
PAYLOAD = b"peer-data"
ROUTER_MACS = {
    "engineering": bytes.fromhex("020000000101"),
    "finance": bytes.fromhex("020000000201"),
    "inspection": bytes.fromhex("020000000301"),
}


def ports_for(environment):
    return {
        attachment.machine_id: EthernetPort(
            environment.instance_id, attachment, bytes([2, 0, 0, 0, 0, index]), ROUTER_MACS[attachment.network_id],
        )
        for index, attachment in enumerate(environment.attachments, 1)
    }


def with_ttl(frame, ttl):
    header = bytearray(frame[14:34])
    header[8] = ttl
    header[10:12] = b"\0\0"
    header[10:12] = pack("!H", checksum(header))
    return frame[:14] + bytes(header) + frame[34:]


class NetworkPeerPortTests(unittest.TestCase):
    def setUp(self):
        _, primary, self.separate = policy_fixture()
        document = primary.plan.settings()
        document["allow"].extend((
            grant(GHOST, FINANCE, "udp", UDP_PORT),
            grant(GHOST, BROKEN, "udp", UDP_PORT),
            grant(FINANCE, BROKEN, "tcp", UDP_PORT),
            grant(SLOW, GHOST, "udp", UDP_PORT),
        ))
        self.environment = replace(primary, plan=validate_network_environment(document))
        self.ports = ports_for(self.environment)
        self.router = EthernetPeerRouter(self.environment, tuple(self.ports.values()))

    def address(self, machine):
        return machine_settings(self.environment, machine)["address"]

    def packet(self, source_machine=GHOST, target_machine=FINANCE, **overrides):
        port = self.ports[source_machine]
        settings = {
            "source": self.address(source_machine), "target": self.address(target_machine), "source_mac": port.guest_mac,
            "dest_mac": port.frontend_mac, "port": UDP_PORT, "question": PAYLOAD,
        }
        return udp_query(**(settings | overrides))

    def arp(self, source_machine=GHOST, target_machine=BROKEN, **overrides):
        port = self.ports[source_machine]
        settings = {
            "source": self.address(source_machine), "target": self.address(target_machine), "source_mac": port.guest_mac,
            "sender_mac": port.guest_mac,
        }
        return arp_request(**(settings | overrides))

    def test_dns_port_remains_an_alias_for_the_shared_ethernet_port(self):
        self.assertIs(DnsEthernetPort, EthernetPort)

    def test_declared_udp_crosses_segments_to_one_port_with_a_valid_decremented_ttl(self):
        ingress, egress = self.ports[GHOST], self.ports[FINANCE]
        self.assertNotEqual(ingress.attachment.segment_id, egress.attachment.segment_id)
        packet = with_ttl(self.packet(), 23)
        delivery = self.router.route(ingress, packet)
        self.assertIsNotNone(delivery)
        self.assertEqual((delivery.kind, delivery.egress), ("udp", egress))
        self.assertEqual(delivery.decision.source.machine_id, GHOST)
        self.assertEqual(delivery.decision.destination, egress.attachment)
        self.assertEqual(delivery.decision.environment_sha256, self.environment.plan.sha256)
        self.assertIsNone(delivery.decision.service)
        routed = delivery.frame
        self.assertEqual(routed[:14], egress.guest_mac + egress.frontend_mac + b"\x08\x00")
        self.assertEqual(len(routed), 60)
        self.assertEqual(routed[len(packet):], b"\x00" * (60 - len(packet)))
        original_ip, observed_ip = packet[14:34], routed[14:34]
        self.assertEqual(observed_ip[8], 22)
        self.assertEqual(checksum(observed_ip), 0)
        self.assertEqual(observed_ip[:8], original_ip[:8])
        self.assertEqual(observed_ip[9], original_ip[9])
        self.assertEqual(observed_ip[12:], packed(self.address(GHOST)) + packed(self.address(FINANCE)))
        self.assertEqual(routed[34:len(packet)], packet[34:])
        self.assertEqual(routed[42:len(packet)], PAYLOAD)
        self.assertEqual(unpack_from("!H", routed, 36)[0], UDP_PORT)
        self.assertEqual(checksum(udp_pseudo_header(observed_ip[12:16], observed_ip[16:20], len(packet) - 34)
                                  + routed[34:len(packet)]), 0)

    def test_same_segment_denies_by_default_even_for_a_direct_destination_mac(self):
        source = self.ports[GHOST]
        for destination, changes in (
            (DNS_ONLY, {}), (DNS_ONLY, {"dest_mac": self.ports[DNS_ONLY].guest_mac}),
            (BROKEN, {"dest_mac": self.ports[BROKEN].guest_mac}),
        ):
            with self.subTest(destination=destination, changes=changes):
                self.assertIsNone(self.router.route(source, self.packet(GHOST, destination, **changes)))
        self.assertIsNotNone(self.router.route(source, self.packet(GHOST, BROKEN)))

    def test_never_routes_reverse_wrong_port_tcp_only_or_shaped_source(self):
        for source, destination, changes in (
            (FINANCE, GHOST, {}), (GHOST, FINANCE, {"port": UDP_PORT + 1}), (FINANCE, BROKEN, {}),
            (SLOW, GHOST, {}), (GHOST, FINANCE, {"target": "10.60.2.53"}),
        ):
            with self.subTest(source=source, destination=destination, changes=changes):
                self.assertIsNone(self.router.route(self.ports[source], self.packet(source, destination, **changes)))

    def test_foreign_or_stale_ingress_does_not_gain_access_with_identical_wire_addresses(self):
        other_ports = ports_for(self.separate)
        other_port = other_ports[GHOST]
        enrolled = self.ports[GHOST]
        self.assertEqual((other_port.guest_mac, other_port.frontend_mac), (enrolled.guest_mac, enrolled.frontend_mac))
        self.assertEqual(machine_settings(self.separate, GHOST)["address"], self.address(GHOST))
        self.assertEqual(machine_settings(self.separate, FINANCE)["address"], self.address(FINANCE))
        frame = self.packet()
        self.assertIsNotNone(self.router.route(enrolled, frame))
        self.assertIsNone(EthernetPeerRouter(self.separate, tuple(other_ports.values())).route(other_port, frame))
        for port in (
            other_port, replace(enrolled, instance_id=self.separate.instance_id),
            replace(enrolled, attachment=replace(enrolled.attachment, generation="old-generation")),
            replace(enrolled, guest_mac=OTHER_MAC),
        ):
            with self.subTest(port=port):
                self.assertIsNone(self.router.route(port, frame))

    def test_ignores_spoofed_or_malformed_packets_and_expired_ttl(self):
        valid = self.packet()
        for label, packet in (
            ("spoofed IPv4", self.packet(source=self.address(BROKEN))),
            ("spoofed MAC", self.packet(source_mac=OTHER_MAC)),
            ("wrong router MAC", self.packet(dest_mac=OTHER_MAC)), ("broadcast", self.packet(dest_mac=BROADCAST)),
            ("truncated", valid[:-1]), ("bad UDP integrity", valid[:-1] + bytes([valid[-1] ^ 1])),
            ("expired TTL", with_ttl(valid, 1)),
        ):
            with self.subTest(label=label):
                self.assertIsNone(self.router.route(self.ports[GHOST], packet))

    def test_arp_for_a_udp_grant_is_a_private_reply_to_the_ingress_port(self):
        ingress = self.ports[GHOST]
        for machine in (BROKEN, FINANCE):
            with self.subTest(machine=machine):
                target = self.ports[machine]
                expected = (
                    ingress.guest_mac + ingress.frontend_mac + b"\x08\x06" + pack(
                        "!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, ingress.frontend_mac, packed(self.address(machine)),
                        ingress.guest_mac, packed(self.address(GHOST)),
                    )
                ).ljust(60, b"\0")
                delivery = self.router.route(ingress, self.arp(GHOST, machine))
                self.assertIsNotNone(delivery)
                self.assertEqual((delivery.kind, delivery.egress, delivery.frame), ("arp", ingress, expected))
                self.assertEqual(delivery.decision.destination, target.attachment)

    def test_arp_does_not_proxy_unauthorized_targets_or_spoofed_senders(self):
        for source, destination, changes in (
            (GHOST, DNS_ONLY, {}), (BROKEN, GHOST, {}), (FINANCE, BROKEN, {}), (SLOW, GHOST, {}),
            (GHOST, BROKEN, {"source": self.address(DNS_ONLY)}),
            (GHOST, BROKEN, {"source_mac": OTHER_MAC, "sender_mac": OTHER_MAC}),
            (GHOST, BROKEN, {"target_mac": OTHER_MAC}), (GHOST, BROKEN, {"dest_mac": OTHER_MAC}),
        ):
            with self.subTest(source=source, destination=destination, changes=changes):
                self.assertIsNone(self.router.route(self.ports[source], self.arp(source, destination, **changes)))

    def test_router_requires_exact_complete_enrolled_attachment_inventory(self):
        ports = tuple(self.ports.values())
        for case, invalid in (
            ("missing", ports[1:]), ("repeated attachment", (ports[0], ports[0], *ports[2:])),
            ("foreign", (ports_for(self.separate)[ports[0].attachment.machine_id], *ports[1:])),
            ("stale", (replace(ports[0], attachment=replace(ports[0].attachment, generation="stale")), *ports[1:])),
        ):
            with self.subTest(case=case), self.assertRaises(ValueError):
                EthernetPeerRouter(self.environment, invalid)


if __name__ == "__main__":
    unittest.main()
