# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify exact broker frames against the enrolled UDP probe's guest records."""

import unittest
from dataclasses import replace
from hashlib import sha256
from struct import pack

from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_frames import UdpFrame, decode_network_frame, route_udp_frame
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.scoped_route_probe_console import expected_scoped_route_readiness
from chameleon.udp_peer_probe import encode_udp_peer_probe_record
from chameleon.udp_peer_probe_capture import project_udp_peer_probe_trace
from chameleon.udp_peer_probe_enrollment import (
    CONTROL_PAYLOAD, CONTROL_PORT, DENIED_PAYLOAD, PROBE_PAYLOAD, RECEIVER_PORT, SENDER_PORT,
    enrolled_udp_payload,
)
from chameleon.udp_peer_probe_evidence import UdpPeerProbeEvidenceError, verify_udp_peer_probe_evidence
from chameleon.udp_peer_probe_trace import UdpPeerProbeTraceError, UdpProbeTraceRecord, encode_udp_peer_probe_trace
from test_network_dns_port import arp_request, checksum, udp_pseudo_header, udp_query
from test_network_peer_port import ROUTER_MACS, with_ttl
from test_network_policy import FINANCE, GHOST
from test_udp_peer_probe import (
    FORWARD, RECEIVER_IP, RECEIVER_MAC, REVERSE_CONTROL, SENDER_IP, SENDER_MAC, compile_probes, document,
)


def binding(*, instance_id="enrolled"):
    settings = document(FORWARD, REVERSE_CONTROL)
    segments = {"engineering", "finance"}
    settings["networks"] = [item for item in settings["networks"] if item["id"] in segments]
    settings["machines"] = [item for item in settings["machines"] if item["id"] in (GHOST, FINANCE, "vault")]
    for service in settings["services"]:
        service["frontends"] = [frontend for frontend in service["frontends"] if frontend["network"] in segments]
    attachments = tuple(NetworkAttachment(machine, network, "adapter-1", f"{instance_id}-{network}", f"port-{machine}", "generation-1")
                        for machine, network in ((GHOST, "engineering"), (FINANCE, "finance")))
    return NetworkEnvironmentBindings(instance_id, validate_network_environment(settings), attachments)


def packet(port, source, target, source_port, target_port, payload):
    frame = udp_query(source=source, target=target, source_mac=port.guest_mac,
                      dest_mac=port.frontend_mac, port=target_port, question=payload)
    udp = pack("!H", source_port) + frame[36:40] + b"\0\0" + frame[42:]
    check = checksum(udp_pseudo_header(frame[26:30], frame[30:34], len(udp)) + udp) or 0xFFFF
    return frame[:34] + udp[:6] + pack("!H", check) + udp[8:]


def transcript(routes, probe):
    return (b"\xffkernel startup\r\n" + expected_scoped_route_readiness(routes)
            + encode_udp_peer_probe_record(probe, phase="started") + b"guest status\n"
            + encode_udp_peer_probe_record(probe, phase="success") + b"poweroff\n")


class UdpPeerProbeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.prepare_fixture()

    def prepare_fixture(self, *, tagged=False, instance_id="enrolled"):
        self.tagged = tagged
        self.environment = binding(instance_id=instance_id)
        sender_attachment, receiver_attachment = self.environment.attachments
        self.sender = EthernetPort(self.environment.instance_id, sender_attachment, bytes.fromhex(SENDER_MAC.replace(":", "")),
                                   ROUTER_MACS[sender_attachment.network_id])
        self.receiver = EthernetPort(self.environment.instance_id, receiver_attachment, bytes.fromhex(RECEIVER_MAC.replace(":", "")),
                                     ROUTER_MACS[receiver_attachment.network_id])
        self.router = EthernetPeerRouter(self.environment, (self.sender, self.receiver))
        self.sender_probe, self.receiver_probe = compile_probes(self.environment.plan, instance_id if tagged else None)
        sender_routes = compile_scoped_guest_routes(self.environment.plan, GHOST, SENDER_MAC)
        receiver_routes = compile_scoped_guest_routes(self.environment.plan, FINANCE, RECEIVER_MAC)
        self.sender_console = transcript(sender_routes, self.sender_probe)
        self.receiver_console = transcript(receiver_routes, self.receiver_probe)
        probe = enrolled_udp_payload(PROBE_PAYLOAD, self.sender_probe)
        denied = enrolled_udp_payload(DENIED_PAYLOAD, self.receiver_probe)
        control = enrolled_udp_payload(CONTROL_PAYLOAD, self.receiver_probe)
        self.records = (
            self.replay(self.sender, packet(self.sender, SENDER_IP, RECEIVER_IP, SENDER_PORT, RECEIVER_PORT, probe)),
            self.replay(self.receiver, packet(self.receiver, RECEIVER_IP, SENDER_IP, RECEIVER_PORT, SENDER_PORT, denied)),
            self.replay(self.receiver, packet(self.receiver, RECEIVER_IP, SENDER_IP, RECEIVER_PORT, CONTROL_PORT, control)),
        )
        self.trace = encode_udp_peer_probe_trace(self.records)

    def replay(self, port, raw):
        delivery = self.router.route(port, raw)
        egress = (delivery.egress, delivery.frame) if delivery is not None else (None, None)
        return UdpProbeTraceRecord(port, raw, *egress)

    def verify(self, **changes):
        fields = {
            "sender": self.sender, "receiver": self.receiver,
            "sender_console": self.sender_console, "receiver_console": self.receiver_console, "broker_trace": self.trace,
            "tagged": self.tagged,
        }
        return verify_udp_peer_probe_evidence(self.environment, **(fields | changes))

    def test_positive_replays_two_exact_deliveries_and_one_denial_with_raw_locators(self):
        evidence = self.verify()
        self.assertIsNone(evidence.traffic_tag_sha256)
        self.assertNotIn("traffic_tag_sha256", evidence.to_dict())
        self.assertEqual((evidence.environment_sha256, evidence.instance_id), (self.environment.plan.sha256, self.environment.instance_id))
        self.assertEqual((evidence.sender.role, evidence.sender.probe_sha256), ("sender", self.sender_probe.sha256))
        self.assertEqual((evidence.receiver.role, evidence.receiver.probe_sha256), ("receiver", self.receiver_probe.sha256))
        self.assertEqual(evidence.sender.route.console_sha256, sha256(self.sender_console).hexdigest())
        self.assertEqual(evidence.receiver.route.console_sha256, sha256(self.receiver_console).hexdigest())
        self.assertEqual(evidence.broker_sha256, sha256(self.trace).hexdigest())
        self.assertEqual(tuple(item.outcome for item in evidence.exchanges), ("probe-forwarded", "reply-denied", "control-forwarded"))
        offset = 0
        for exchange, row, raw in zip(evidence.exchanges, self.trace.splitlines(keepends=True), self.records, strict=True):
            self.assertEqual((exchange.offset, exchange.length), (offset, len(row)))
            self.assertEqual(self.trace[exchange.offset:exchange.offset + exchange.length], row)
            self.assertEqual(exchange.ingress_sha256, sha256(raw.ingress_frame).hexdigest())
            egress_sha256 = sha256(raw.egress_frame).hexdigest() if raw.egress_frame is not None else None
            self.assertEqual(exchange.egress_sha256, egress_sha256)
            offset += len(row)
        self.assertEqual(offset, len(self.trace))

    def test_tagged_transcript_binds_each_udp_payload_and_exact_retained_row(self):
        self.prepare_fixture(tagged=True)
        evidence = self.verify(broker_trace=self.project(self.completed_capture()))
        tag = evidence.traffic_tag_sha256
        self.assertRegex(tag, r"^[0-9a-f]{64}$")
        self.assertEqual(tag, self.sender_probe.traffic_tag_sha256)
        self.assertEqual(tag, self.receiver_probe.traffic_tag_sha256)
        self.assertEqual(tag, evidence.to_dict()["traffic_tag_sha256"])
        for base, record, exchange, row in zip(
            (PROBE_PAYLOAD, DENIED_PAYLOAD, CONTROL_PAYLOAD), self.records, evidence.exchanges,
            self.trace.splitlines(keepends=True), strict=True,
        ):
            with self.subTest(outcome=exchange.outcome):
                frames = (record.ingress_frame,) if record.egress_frame is None else (record.ingress_frame, record.egress_frame)
                for frame in frames:
                    decoded = decode_network_frame(frame)
                    self.assertIsInstance(decoded, UdpFrame)
                    self.assertEqual(decoded.payload, base + b"\0" + bytes.fromhex(tag))
                self.assertEqual(self.trace[exchange.offset:exchange.offset + exchange.length], row)

    def test_refuses_each_foreign_instance_payload_on_matching_local_ports_and_consoles(self):
        self.prepare_fixture(tagged=True)
        foreign = UdpPeerProbeEvidenceTests()
        foreign.prepare_fixture(tagged=True, instance_id="other-environment")
        self.assertEqual(foreign.environment.plan.sha256, self.environment.plan.sha256)
        self.assertEqual((foreign.sender.guest_mac, foreign.receiver.guest_mac), (self.sender.guest_mac, self.receiver.guest_mac))
        self.assertNotEqual(foreign.verify().traffic_tag_sha256, self.verify().traffic_tag_sha256)
        for index, (local, other) in enumerate(zip(self.records, foreign.records, strict=True)):
            with self.subTest(record=index):
                substituted = self.replay(local.ingress, other.ingress_frame)
                self.assertEqual((substituted.egress, substituted.egress_frame), (local.egress, other.egress_frame))
                rows = (*self.records[:index], substituted, *self.records[index + 1:])
                with self.assertRaisesRegex(UdpPeerProbeEvidenceError, "UDP fixture datagram"):
                    self.verify(broker_trace=encode_udp_peer_probe_trace(rows))

    def completed_capture(self):
        exchanges = []
        for record in self.records:
            routed = self.router.route(record.ingress, record.ingress_frame)
            delivery = None if routed is None else EthernetDelivery(
                record.ingress, routed.egress, routed.decision, routed.kind, routed.frame,
            )
            exchanges.append(EthernetExchange(record.ingress, record.ingress_frame, delivery))
        arp_request_frame = arp_request(
            source=SENDER_IP, target=RECEIVER_IP, source_mac=self.sender.guest_mac, sender_mac=self.sender.guest_mac,
        )
        reply = self.router.route(self.sender, arp_request_frame)
        self.assertIsNotNone(reply)
        arp = EthernetExchange(
            self.sender, arp_request_frame, EthernetDelivery(self.sender, reply.egress, reply.decision, reply.kind, reply.frame),
        )
        wrong_source = arp_request(
            source=RECEIVER_IP, target=SENDER_IP, source_mac=self.sender.guest_mac, sender_mac=self.sender.guest_mac,
        )
        self.assertIsNone(self.router.route(self.sender, wrong_source))
        dropped_arp = EthernetExchange(self.sender, wrong_source, None)
        # The sender worker can record completion after both responses are already captured.
        return EthernetServiceResult(
            self.environment.instance_id, "ports-closed", None,
            (EthernetPortCapture(self.receiver, tuple(exchanges[1:]), True, (30, 40)),
             EthernetPortCapture(self.sender, (arp, dropped_arp, exchanges[0]), True, (10, 20, 50))),
            False, 5, 55, self.environment.plan.sha256,
        )

    def project(self, result):
        return project_udp_peer_probe_trace(result, environment=self.environment, sender=self.sender, receiver=self.receiver)

    def test_broker_projection_retains_exact_bytes_in_protocol_order_without_sorting_completion_times(self):
        raw = self.project(self.completed_capture())
        self.assertEqual(raw, self.trace)
        self.assertEqual(self.verify(broker_trace=raw), self.verify())

    def test_broker_projection_requires_closed_exact_ports_and_every_datagram(self):
        result = self.completed_capture()
        receiver, sender = result.captures
        stale = replace(self.receiver, attachment=replace(self.receiver.attachment, generation="stale-receiver"))
        for changes in (
            dict(reason="deadline"), dict(cleanup_failed=True), dict(environment_sha256="1" * 64),
            dict(captures=(replace(receiver, eof=False), sender)), dict(captures=(replace(receiver, port=stale), sender)),
            dict(captures=(replace(receiver, exchanges=receiver.exchanges[:1]), sender)),
            dict(captures=(receiver, replace(sender, exchanges=sender.exchanges * 2))),
        ):
            with self.subTest(changes=tuple(changes)), self.assertRaises(UdpPeerProbeTraceError):
                self.project(replace(result, **changes))

    def test_broker_projection_preserves_receiver_ingress_order_for_policy_verification(self):
        result = self.completed_capture()
        receiver, sender = result.captures
        raw = self.project(replace(result, captures=(replace(receiver, exchanges=receiver.exchanges[::-1]), sender)))
        with self.assertRaises(UdpPeerProbeEvidenceError):
            self.verify(broker_trace=raw)

    def test_rejects_wrong_ingress_or_stale_generation_independent_of_ethernet_bytes(self):
        first, denied, control = self.records
        stale = replace(self.sender, attachment=replace(self.sender.attachment, generation="old-generation"))
        for altered in (replace(first, ingress=self.receiver, egress=self.sender), replace(first, ingress=stale),
                        replace(first, ingress=replace(self.sender, instance_id="foreign"),
                                egress=replace(self.receiver, instance_id="foreign"))):
            with self.subTest(ingress=altered.ingress), self.assertRaises(UdpPeerProbeEvidenceError):
                self.verify(broker_trace=encode_udp_peer_probe_trace((altered, denied, control)))
        with self.assertRaises(UdpPeerProbeEvidenceError):
            self.verify(sender=stale)

    def test_rejects_router_valid_datagrams_with_the_wrong_probe_payload_or_udp_source_port(self):
        _, denied, control = self.records
        for source_port, payload in ((SENDER_PORT, b"other payload"), (CONTROL_PORT, PROBE_PAYLOAD)):
            with self.subTest(source_port=source_port, payload=payload):
                ingress = packet(self.sender, SENDER_IP, RECEIVER_IP, source_port, RECEIVER_PORT, payload)
                forwarded = self.replay(self.sender, ingress)
                self.assertEqual(forwarded.egress, self.receiver)
                self.assertIsNotNone(forwarded.egress_frame)
                with self.assertRaises(UdpPeerProbeEvidenceError):
                    self.verify(broker_trace=encode_udp_peer_probe_trace((forwarded, denied, control)))

    def test_rejects_forged_egress_bytes_wrong_destination_and_false_denial_or_forwarding(self):
        first, denied, control = self.records
        false_egress = route_udp_frame(denied.ingress_frame, router_mac=self.sender.frontend_mac, guest_mac=self.sender.guest_mac)
        wrong_port = replace(self.receiver, attachment=replace(self.receiver.attachment, port_id="different-port"))
        self.assertIsNotNone(false_egress)
        self.assertIsNotNone(first.egress_frame)
        for label, records in (
            ("valid packet with wrong routed TTL", (replace(first, egress_frame=with_ttl(first.egress_frame, 61)), denied, control)),
            ("wrong egress port", (replace(first, egress=wrong_port), denied, control)),
            ("denied packet falsely forwarded", (first, replace(denied, egress=self.sender, egress_frame=false_egress), control)),
            ("required control falsely denied", (first, denied, replace(control, egress=None, egress_frame=None))),
            ("expired input is not a policy denial", (first, replace(denied, ingress_frame=with_ttl(denied.ingress_frame, 1)), control)),
        ):
            with self.subTest(label=label), self.assertRaises(UdpPeerProbeEvidenceError):
                self.verify(broker_trace=encode_udp_peer_probe_trace(records))

    def test_rejects_wrong_order_or_noncanonical_broker_trace(self):
        first, denied, control = self.records
        for trace in (encode_udp_peer_probe_trace((first, control, denied)), self.trace[:-1], self.trace + b"\n",
                      self.trace.replace(b'"version":1', b'"version": 1', 1)):
            with self.subTest(extent=len(trace)), self.assertRaises(UdpPeerProbeEvidenceError):
                self.verify(broker_trace=trace)

    def test_valid_broker_trace_does_not_override_foreign_or_failed_guest_evidence(self):
        for consoles in (
            {"sender_console": self.receiver_console},
            {"receiver_console": self.receiver_console + b"CHAMELEON_SCOPED_PROBE BOOT_FAILURE network\n"},
            {"sender_console": self.sender_console[:self.sender_console.index(b"guest status")]},
        ):
            with self.subTest(roles=tuple(consoles)), self.assertRaises(UdpPeerProbeEvidenceError):
                self.verify(**consoles)


if __name__ == "__main__":
    unittest.main()
