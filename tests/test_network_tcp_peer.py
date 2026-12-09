# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoped TCP routing with synthetic ports, segments, and egress writes."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import socket
from struct import pack, unpack_from
from threading import Event, Lock
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon.controller import Budget
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.network_dns_port import DnsEthernetSession
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet_shaping import ImpairmentObservation, SimulatedPacketLoss
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.network_policy import NetworkImpairment, NetworkPolicy
from chameleon.network_tcp_peer import TcpPeerRouter
from chameleon.qemu_ethernet_environment import open_enrolled_qemu_ethernet_environment
from chameleon.qemu_stream_network import QemuFrameStream
from test_network_dns_port import OTHER_MAC, arp_request, checksum, frame_with_length, packed
from test_network_environment import grant
from test_network_peer_port import ports_for
from test_network_policy import BROKEN, FINANCE, GHOST, SLOW, machine_settings, policy_fixture
from test_qemu_dns_environment import NAMESPACE, candidate, receipt, without_shaping


CLIENT_PORT = 41008
SERVER_PORT = 6443
CLIENT_ISN = 1000
SERVER_ISN = 8000
SYN, RST, PSH, ACK = 0x02, 0x04, 0x08, 0x10


def _pseudo_header(source, target, length):
    return pack("!4s4sBBH", source, target, 0, 6, length)


def tcp_peer_frame(*, source, target, source_mac, destination_mac, source_port, destination_port,
                   sequence, acknowledgment, flags, payload=b"", ttl=46):
    source, target = packed(source), packed(target)
    tcp = pack("!HHIIBBHHH", source_port, destination_port, sequence, acknowledgment, 0x50, flags, 4096, 0, 0) + payload
    tcp_checksum = checksum(_pseudo_header(source, target, len(tcp)) + tcp)
    tcp = tcp[:16] + pack("!H", tcp_checksum) + tcp[18:]
    ip = pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 124, 0x4000, ttl, 6, 0, source, target)
    ip = ip[:10] + pack("!H", checksum(ip)) + ip[12:]
    return (destination_mac + source_mac + b"\x08\x00" + ip + tcp).ljust(60, b"\0")


class NetworkTcpPeerTests(unittest.TestCase):
    def setUp(self):
        _, primary, self.separate = policy_fixture()
        document = primary.plan.settings()
        document["allow"] = [grant(GHOST, FINANCE, "tcp", SERVER_PORT)]
        self.environment = replace(primary, plan=validate_network_environment(document))
        self.policy = NetworkPolicy((self.environment,))
        self.ports = ports_for(self.environment)
        self.sender, self.recipient = self.ports[GHOST], self.ports[FINANCE]
        self.router = TcpPeerRouter(self.policy, tuple(self.ports.values()))
        self.write = Mock()
        self.deadline = monotonic() + 10

    def address(self, machine):
        return machine_settings(self.environment, machine)["address"]

    def packet(self, *, reverse=False, **overrides):
        source, target = (FINANCE, GHOST) if reverse else (GHOST, FINANCE)
        port = self.ports[source]
        if reverse:
            options = dict(source_port=SERVER_PORT, destination_port=CLIENT_PORT, sequence=SERVER_ISN,
                           acknowledgment=CLIENT_ISN + 1, flags=SYN | ACK)
        else:
            options = dict(source_port=CLIENT_PORT, destination_port=SERVER_PORT, sequence=CLIENT_ISN,
                           acknowledgment=0, flags=SYN)
        options.update(source=self.address(source), target=self.address(target), source_mac=port.guest_mac,
                       destination_mac=port.frontend_mac)
        return tcp_peer_frame(**(options | overrides))

    def send(self, *, reverse=False, ingress=None, **overrides):
        if ingress is None:
            ingress = self.recipient if reverse else self.sender
        return self.router.forward(ingress, self.packet(reverse=reverse, **overrides), deadline=self.deadline, write=self.write)

    def establish(self):
        self.assertIsNotNone(self.send())
        self.assertIsNotNone(self.send(reverse=True))
        self.assertIsNotNone(self.send(flags=ACK, sequence=CLIENT_ISN + 1, acknowledgment=SERVER_ISN + 1))

    def assert_routed(self, delivery, *, egress, original):
        self.assertIsNotNone(delivery)
        self.assertEqual((delivery.kind, delivery.egress), ("tcp", egress))
        wire = delivery.frame
        self.assertEqual(wire[:14], egress.guest_mac + egress.frontend_mac + b"\x08\x00")
        self.assertEqual(wire[22], original[22] - 1)
        self.assertEqual(checksum(wire[14:34]), 0)
        self.assertEqual(wire[26:34], original[26:34])
        self.assertEqual(wire[34:], original[34:])
        tcp_bytes = unpack_from("!H", wire, 16)[0] - 20
        self.assertEqual(checksum(_pseudo_header(wire[26:30], wire[30:34], tcp_bytes) + wire[34:34 + tcp_bytes]), 0)
        self.write.assert_called_with(egress, wire, self.deadline)

    def test_directional_grant_forwards_handshake_and_bidirectional_data_on_the_original_tuple(self):
        self.assertNotEqual(self.sender.attachment.segment_id, self.recipient.attachment.segment_id)
        self.assertFalse(self.policy.decide(self.recipient.ingress(self.address(FINANCE), self.address(GHOST),
                                                                  protocol="tcp", destination_port=CLIENT_PORT)))
        self.assertIsNone(self.send(reverse=True))
        self.assertIsNone(self.send(reverse=True, flags=SYN, acknowledgment=0, destination_port=SERVER_PORT))
        self.write.assert_not_called()

        syn = self.send()
        self.assert_routed(syn, egress=self.recipient, original=self.packet())
        self.assertEqual(syn.decision.destination, self.recipient.attachment)
        self.assertEqual(syn.decision.environment_sha256, self.environment.plan.sha256)
        self.assert_routed(self.send(reverse=True), egress=self.sender, original=self.packet(reverse=True))
        third = dict(flags=ACK, sequence=CLIENT_ISN + 1, acknowledgment=SERVER_ISN + 1)
        self.assert_routed(self.send(**third), egress=self.recipient, original=self.packet(**third))
        body = third | dict(flags=PSH | ACK, payload=b"question")
        self.assert_routed(self.send(**body), egress=self.recipient, original=self.packet(**body))
        reply = dict(reverse=True, flags=PSH | ACK, sequence=SERVER_ISN + 1,
                     acknowledgment=CLIENT_ISN + 1 + len(body["payload"]), payload=b"answer")
        self.assert_routed(self.send(**reply), egress=self.sender, original=self.packet(**reply))
        self.assertEqual(self.write.call_count, 5)

    def test_wrong_handshake_tuple_acknowledgment_or_ingress_never_writes(self):
        self.assertIsNone(self.send(destination_port=SERVER_PORT + 1))
        self.assertIsNone(self.send(flags=PSH | ACK, payload=b"before handshake"))
        self.write.assert_not_called()
        self.assertIsNotNone(self.send())
        self.write.reset_mock()

        wrong_replies = (
            dict(acknowledgment=CLIENT_ISN), dict(source_port=SERVER_PORT + 1), dict(destination_port=CLIENT_PORT + 1),
            dict(ingress=self.ports[BROKEN]), dict(source=self.address(BROKEN)), dict(target=self.address(BROKEN)),
            dict(source_mac=OTHER_MAC), dict(destination_mac=OTHER_MAC),
            dict(ingress=replace(self.recipient, attachment=replace(self.recipient.attachment, generation="old-generation"))),
        )
        for overrides in wrong_replies:
            with self.subTest(overrides=overrides):
                self.assertIsNone(self.send(reverse=True, **overrides))
        self.assertIsNone(self.send(flags=ACK, sequence=CLIENT_ISN + 1, acknowledgment=SERVER_ISN + 1))
        self.write.assert_not_called()
        self.assertIsNotNone(self.send(reverse=True))
        self.write.reset_mock()
        self.assertIsNone(self.send(flags=ACK, sequence=CLIENT_ISN + 2, acknowledgment=SERVER_ISN + 1))
        self.assertIsNone(self.send(flags=ACK, sequence=CLIENT_ISN + 1, acknowledgment=SERVER_ISN))
        self.write.assert_not_called()
        self.assertIsNotNone(self.send(flags=ACK, sequence=CLIENT_ISN + 1, acknowledgment=SERVER_ISN + 1))

    def test_wrong_source_address_drops_before_waiting_on_its_claimed_tuple(self):
        self.assertIsNotNone(self.send())
        self.write.reset_mock()
        other = self.ports[BROKEN]
        with patch.object(self.router, "_gate", side_effect=AssertionError("Spoofed TCP ingress waited for a flow")):
            self.assertIsNone(self.send(reverse=True, ingress=other, source_mac=other.guest_mac,
                                        destination_mac=other.frontend_mac))
        self.write.assert_not_called()

    def test_tcp_neighbor_replies_stay_on_each_enrolled_requester_link(self):
        default = EthernetPeerRouter(self.environment, tuple(self.ports.values()))
        enabled = EthernetPeerRouter(self.environment, tuple(self.ports.values()), tcp_peers=True)
        for source, target in ((GHOST, FINANCE), (FINANCE, GHOST), (BROKEN, FINANCE)):
            port = self.ports[source]
            frame = arp_request(source=self.address(source), target=self.address(target),
                                source_mac=port.guest_mac, sender_mac=port.guest_mac)
            self.assertIsNone(default.route(port, frame))
            result = enabled.route(port, frame)
            if source == BROKEN:
                self.assertIsNone(result)
            else:
                self.assertEqual((result.kind, result.egress), ("arp", port))
                self.assertEqual(result.frame[:12], port.guest_mac + port.frontend_mac)

    def test_an_overlapping_environment_cannot_borrow_an_active_tuple(self):
        independent = replace(self.separate, plan=self.environment.plan)
        separate_ports = ports_for(independent)
        policy = NetworkPolicy((self.environment, independent))
        self.router = TcpPeerRouter(policy, tuple(self.ports.values()))
        independent_router = TcpPeerRouter(policy, tuple(separate_ports.values()))
        independent_sender, independent_recipient = separate_ports[GHOST], separate_ports[FINANCE]
        for machine in (GHOST, FINANCE):
            self.assertEqual(machine_settings(independent, machine)["address"], self.address(machine))
            self.assertEqual(separate_ports[machine].guest_mac, self.ports[machine].guest_mac)
            self.assertEqual(separate_ports[machine].frontend_mac, self.ports[machine].frontend_mac)
        self.establish()
        self.write.reset_mock()
        self.assertIsNone(self.send(ingress=independent_sender))
        self.assertIsNone(self.send(reverse=True, ingress=independent_recipient, flags=PSH | ACK,
                                    sequence=SERVER_ISN + 1, payload=b"unrelated"))
        self.write.assert_not_called()
        independent_write = Mock()
        self.assertIsNone(independent_router.forward(independent_recipient, self.packet(reverse=True),
                                                     deadline=self.deadline, write=independent_write))
        independent_write.assert_not_called()
        delivery = independent_router.forward(independent_sender, self.packet(), deadline=self.deadline,
                                               write=independent_write)
        self.assertEqual(delivery.egress, independent_recipient)
        self.assertEqual(delivery.decision.source.instance_id, independent.instance_id)
        independent_write.assert_called_once_with(independent_recipient, delivery.frame, self.deadline)
        self.write.assert_not_called()

    def test_failed_writer_propagates_error_and_does_not_leave_return_permission(self):
        failure = OSError("scripted egress failure")
        self.write.side_effect = failure
        with self.assertRaises(OSError) as caught:
            self.send()
        self.assertIs(caught.exception, failure)
        self.write.assert_called_once()

        self.write.side_effect = None
        self.write.reset_mock()
        self.assertIsNone(self.send(reverse=True))
        self.write.assert_not_called()
        self.establish()
        self.write.side_effect = failure
        with self.assertRaises(OSError) as caught:
            self.send(reverse=True, flags=PSH | ACK, sequence=SERVER_ISN + 1, payload=b"reply")
        self.assertIs(caught.exception, failure)
        self.write.side_effect = None
        self.write.reset_mock()
        self.assertIsNone(self.send(reverse=True))
        self.write.assert_not_called()
        self.establish()

    def test_planned_loss_releases_initial_reservation_and_preserves_committed_flow(self):
        document = self.environment.plan.settings()
        shaped = machine_settings(self.environment, SLOW)["world"]
        for machine in document["machines"]:
            if machine["id"] in (GHOST, FINANCE):
                machine["world"] = shaped
        self.environment = replace(self.environment, plan=validate_network_environment(document))
        self.policy = NetworkPolicy((self.environment,))
        all_ports = tuple(self.ports.values())
        self.router = TcpPeerRouter(self.policy, all_ports, max_flows=1)
        self.assertIsNone(self.send())
        self.write.assert_not_called()

        with self.assertRaises(ValueError):
            TcpPeerRouter(self.policy, all_ports, apply_shaping=1)
        self.router = TcpPeerRouter(self.policy, all_ports, max_flows=1, apply_shaping=True)
        impairment = NetworkImpairment(150, 5, 1)

        def drop(egress, frame, _deadline):
            raise SimulatedPacketLoss(ImpairmentObservation(impairment, 1, egress, frame, "loss", 0))

        self.write.side_effect = drop
        with self.assertRaises(SimulatedPacketLoss) as lost:
            self.send()
        self.assertEqual(lost.exception.observation.egress, self.recipient)
        self.write.reset_mock(side_effect=True)
        self.assertIsNone(self.send(reverse=True))
        self.write.assert_not_called()
        self.assertIsNotNone(self.send())

        self.write.side_effect = drop
        with self.assertRaises(SimulatedPacketLoss):
            self.send(reverse=True)
        self.write.reset_mock(side_effect=True)
        third = dict(flags=ACK, sequence=CLIENT_ISN + 1, acknowledgment=SERVER_ISN + 1)
        self.assertIsNone(self.send(**third))
        self.write.assert_not_called()
        self.assertIsNotNone(self.send(reverse=True))
        self.assertIsNotNone(self.send(**third))

        self.write.side_effect = drop
        with self.assertRaises(SimulatedPacketLoss):
            self.send(reverse=True, flags=RST | ACK, sequence=SERVER_ISN + 1)
        self.write.reset_mock(side_effect=True)
        self.assertIsNone(self.send(source_port=CLIENT_PORT + 1))
        self.assertIsNotNone(self.send(**(third | dict(flags=PSH | ACK, payload=b"still connected"))))

    def test_concurrent_return_waits_for_forward_write_and_refuses_after_its_failure(self):
        writing, contending, release = Event(), Event(), Event()
        failure = OSError("scripted initial egress failed after waiting")
        reverse_write = Mock()
        lock = Lock()

        def acquire(*, timeout):
            if lock.locked():
                contending.set()
            return lock.acquire(timeout=timeout)

        def block_then_fail(_egress, _frame, _deadline):
            writing.set()
            if not release.wait(5):
                raise AssertionError("The test failed to release the pending write")
            raise failure

        gate = SimpleNamespace(lock=SimpleNamespace(acquire=acquire, release=lock.release), users=0)
        self.write.side_effect = block_then_fail
        with patch("chameleon.network_tcp_peer._FlowGate", return_value=gate), ThreadPoolExecutor(max_workers=2) as workers:
            outward = workers.submit(self.send)
            try:
                self.assertTrue(writing.wait(2))
                reply = workers.submit(self.router.forward, self.recipient, self.packet(reverse=True),
                                       deadline=self.deadline, write=reverse_write)
                self.assertTrue(contending.wait(2))
                self.assertFalse(reply.done())
                reverse_write.assert_not_called()
            finally:
                release.set()
            with self.assertRaises(OSError) as caught:
                outward.result(timeout=2)
            self.assertIs(caught.exception, failure)
            self.assertIsNone(reply.result(timeout=2))
            reverse_write.assert_not_called()
            self.write.assert_called_once()

    def test_a_late_handshake_reply_uses_original_flow_expiry_and_write_timeout_removes_it(self):
        start = 100.0
        self.deadline = start + 30
        timeout = TimeoutError("scripted egress wait exhausted the effective write budget")
        with patch("chameleon.network_tcp_peer.monotonic", return_value=start) as clock:
            self.assertIsNotNone(self.send())
            self.write.reset_mock()
            self.write.side_effect = timeout
            clock.return_value = start + 14
            with self.assertRaises(TimeoutError) as caught:
                self.send(reverse=True)
            self.assertIs(caught.exception, timeout)
            self.write.assert_called_once()
            egress, _, deadline = self.write.call_args.args
            self.assertEqual((egress, deadline), (self.sender, start + 15))

            self.write.reset_mock(side_effect=True)
            clock.return_value = start + 14.5
            self.assertIsNone(self.send(reverse=True))
            self.write.assert_not_called()

    def test_flow_limit_denies_new_tuple_until_exact_reset_releases_capacity(self):
        self.router = TcpPeerRouter(self.policy, tuple(self.ports.values()), max_flows=1)
        self.establish()
        self.write.reset_mock()
        self.assertIsNone(self.send(source_port=CLIENT_PORT + 1))
        reset = dict(reverse=True, flags=RST | ACK, sequence=SERVER_ISN + 1)
        self.assertIsNone(self.send(**(reset | dict(sequence=SERVER_ISN + 2))))
        self.assertIsNone(self.send(source_port=CLIENT_PORT + 1))
        self.write.assert_not_called()

        self.assert_routed(self.send(**reset), egress=self.sender, original=self.packet(**reset))
        self.write.reset_mock()
        self.assertIsNone(self.send(reverse=True))
        self.write.assert_not_called()
        self.assertIsNotNone(self.send(source_port=CLIENT_PORT + 1))
        self.write.assert_called_once()

    def test_public_qemu_context_writes_the_handshake_only_with_tcp_peer_scope(self):
        environment = without_shaping(self.environment)
        namespace = PinnedNetworkNamespace(41, 42, NAMESPACE)

        @contextmanager
        def activate(broker, *, policy, enrollment, attachment, duplex, **kwargs):
            self.assertTrue(duplex)
            with QemuFrameStream(broker, duplex=duplex) as stream:
                yield DnsEthernetSession(policy, enrollment.port, stream), attachment

        with patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True), patch.object(
            namespace, "recheck",
        ), patch.object(QemuFrameStream, "_wait_ready"), patch(
            "chameleon.qemu_dns_environment._open_verified_dns_session", side_effect=activate,
        ), patch("chameleon.qemu_dns_environment._inspect_enrolled_qemu_dns_port") as inspect:
            for scope in ("udp-qualification-v1", "tcp-peer-qualification-v1"):
                with self.subTest(scope=scope):
                    candidates = tuple(
                        candidate(environment, item.machine_id, identity)
                        for identity, item in enumerate(environment.attachments, 30)
                    )
                    by_machine = {item.enrollment.port.attachment.machine_id: item for item in candidates}
                    receipts = {item.broker: receipt(item, i) for i, item in enumerate(candidates, 1)}
                    inspect.side_effect = lambda broker, **kwargs: receipts[broker]
                    ghost, finance = by_machine[GHOST], by_machine[FINANCE]
                    frames = []
                    for sender, reverse in ((ghost, False), (finance, True)):
                        port = sender.enrollment.port
                        frame = self.packet(reverse=reverse, source_mac=port.guest_mac, destination_mac=port.frontend_mac)
                        sender.broker.recv.side_effect = [frame_with_length(frame)[:4], frame]
                        sender.broker.send.side_effect = len
                        frames.append(frame)
                    deadline = monotonic() + 5
                    budget = Budget("tcp-peer-fake-qemu", deadline)
                    with open_enrolled_qemu_ethernet_environment(
                        environment, candidates, namespace=namespace, budget=budget, operator_authorized=True, scope=scope,
                    ) as runtime:
                        sent = runtime.observe_frame(ghost.enrollment.port, deadline=deadline)
                        returned = runtime.observe_frame(finance.enrollment.port, deadline=deadline)
                        self.assertEqual([sent.ingress_frame, returned.ingress_frame], frames)
                        if scope == "udp-qualification-v1":
                            self.assertIsNone(sent.delivery)
                            self.assertIsNone(returned.delivery)
                            for item in candidates:
                                item.broker.send.assert_not_called()
                        else:
                            for exchange, destination in ((sent, finance), (returned, ghost)):
                                delivery = exchange.delivery
                                self.assertEqual((delivery.kind, delivery.egress), ("tcp", destination.enrollment.port))
                                destination.broker.send.assert_called_once()
                                wire = bytes(destination.broker.send.call_args.args[0])
                                self.assertEqual(wire, frame_with_length(delivery.frame))
                            for machine in set(by_machine) - {GHOST, FINANCE}:
                                by_machine[machine].broker.send.assert_not_called()
                    for item in candidates:
                        item.broker.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
