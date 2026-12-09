# SPDX-License-Identifier: GPL-3.0-or-later
"""Ethernet group dispatch with real policy and framing on scripted sockets."""

import errno
import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from struct import unpack_from
from threading import Event
from time import monotonic
from unittest.mock import patch

from chameleon.controller import Budget
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.network_dns_port import DnsEthernetSession
from chameleon.network_environment import validate_network_environment
from chameleon.network_policy import NetworkPolicy
from chameleon.qemu_dns_environment import _open_enrolled_qemu_frame_ports
from chameleon.qemu_ethernet_environment import EthernetExchange, open_enrolled_qemu_ethernet_environment
from chameleon.qemu_stream_network import QemuFrameStream, QemuFrameStreamError
from test_network_dns_port import QUESTION, arp_request, checksum, frame_with_length, udp_query
from test_network_environment import grant
from test_network_peer_port import PAYLOAD, ROUTER_MACS, UDP_PORT
from test_network_policy import BROKEN, FINANCE, GHOST, machine_settings, policy_fixture
from test_qemu_dns_environment import NAMESPACE, UDP_SCOPE, candidate, receipt, with_machine_world, without_shaping


class QemuEthernetEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        _, primary, self.independent = policy_fixture()
        primary = without_shaping(primary)
        document = primary.plan.settings()
        document["allow"].append(grant(GHOST, FINANCE, "udp", UDP_PORT))
        self.binding = replace(primary, plan=validate_network_environment(document))
        self.candidates = tuple(self.make_candidate(identifier, index)
                                for index, identifier in enumerate(reversed(self.binding.attachments), 30))
        self.by_machine = {item.enrollment.port.attachment.machine_id: item for item in self.candidates}
        self.receipts = tuple(receipt(item, index) for index, item in enumerate(self.candidates, 1))
        self.namespace = PinnedNetworkNamespace(41, 42, NAMESPACE)
        self.enterContext(patch.object(self.namespace, "recheck"))
        self.budget = Budget("ethernet-fixture", monotonic() + 15)
        self.on_ready = self.enterContext(patch.object(QemuFrameStream, "_wait_ready", autospec=True))
        self.admit = self.enterContext(patch("chameleon.qemu_ethernet_environment._open_enrolled_qemu_frame_ports",
                                             side_effect=self.open_scripted_ports))

    def make_candidate(self, attachment, identity):
        item = candidate(self.binding, attachment.machine_id, identity)
        port = replace(item.enrollment.port, frontend_mac=ROUTER_MACS[attachment.network_id])
        item.broker.recv.side_effect = AssertionError("Received on a port with no scripted frame")
        item.broker.send.side_effect = len
        return replace(item, enrollment=replace(item.enrollment, port=port))

    @contextmanager
    def open_scripted_ports(self, binding, candidates, *, namespace, budget, operator_authorized, duplex, scope):
        self.assertIs(binding, self.binding)
        self.assertEqual(candidates, self.candidates)
        self.assertIs(namespace, self.namespace)
        self.assertIs(budget, self.budget)
        self.assertIs(operator_authorized, True)
        self.assertIs(duplex, True)
        self.assertEqual(scope, UDP_SCOPE)
        policy = NetworkPolicy((binding,))
        with ExitStack() as stack:
            streams = tuple(stack.enter_context(QemuFrameStream(item.broker, duplex=duplex)) for item in candidates)
            yield tuple((DnsEthernetSession(policy, item.enrollment.port, stream), observed)
                        for item, stream, observed in zip(candidates, streams, self.receipts, strict=True))

    def open_environment(self, *, scope=UDP_SCOPE):
        scope_option = {} if scope is None else {"scope": scope}
        return open_enrolled_qemu_ethernet_environment(self.binding, self.candidates, namespace=self.namespace,
                                                       budget=self.budget, operator_authorized=True, **scope_option)

    def test_complete_default_does_not_admit_any_port_of_unsupported_topology(self):
        self.binding = with_machine_world(self.binding, GHOST, "slow-internet")
        self.admit.side_effect = _open_enrolled_qemu_frame_ports
        with patch("chameleon.qemu_dns_environment._inspect_enrolled_qemu_dns_port") as proof:
            with self.assertRaises(QemuFrameStreamError), self.open_environment(scope=None):
                self.fail("The default scope exposed a runtime without the requested shaping")
        proof.assert_not_called()
        for port in self.candidates:
            self.assertEqual(port.broker.mock_calls, [])

    def port(self, machine):
        return self.by_machine[machine].enrollment.port

    def incoming(self, machine, *frames):
        self.by_machine[machine].broker.recv.side_effect = [
            part for frame in frames for part in (frame_with_length(frame)[:4], frame)
        ]

    def packet(self, machine, target, *, port=UDP_PORT, payload=PAYLOAD):
        sender = self.port(machine)
        return udp_query(source=machine_settings(self.binding, machine)["address"], target=target,
                         source_mac=sender.guest_mac, dest_mac=sender.frontend_mac, port=port, question=payload)

    def peer_packet(self, source=GHOST, destination=FINANCE):
        return self.packet(source, machine_settings(self.binding, destination)["address"])

    def dns_packet(self, machine):
        target = "10.60.2.53" if machine == FINANCE else "10.60.1.53"
        return self.packet(machine, target, port=53, payload=QUESTION)

    def assert_only_sent(self, machine, frame):
        for label, candidate_port in self.by_machine.items():
            if label == machine:
                candidate_port.broker.send.assert_called_once()
                self.assertEqual(bytes(candidate_port.broker.send.call_args.args[0]), frame_with_length(frame))
            else:
                candidate_port.broker.send.assert_not_called()

    def test_routes_one_cross_segment_udp_frame_to_its_egress_with_the_same_deadline(self):
        packet = self.peer_packet()
        self.incoming(GHOST, packet)
        read = QemuFrameStream.read_frame
        write = QemuFrameStream.write_frame
        same_deadline = monotonic() + 4
        with self.open_environment() as runtime, patch.object(
            QemuFrameStream, "read_frame", autospec=True, side_effect=read,
        ) as observed_read, patch.object(QemuFrameStream, "write_frame", autospec=True, side_effect=write) as observed_write:
            self.assertEqual(runtime.ports, tuple(item.enrollment.port for item in self.candidates))
            self.assertEqual(runtime.attachments, self.receipts)
            exchange = runtime.observe_frame(self.port(GHOST), deadline=same_deadline)
            self.assertIsInstance(exchange, EthernetExchange)
            self.assertEqual((exchange.ingress, exchange.ingress_frame), (self.port(GHOST), packet))
            result = exchange.delivery
            self.assertIsNotNone(result)
            self.assertEqual((result.kind, result.ingress, result.egress), ("udp", self.port(GHOST), self.port(FINANCE)))
            self.assertEqual(result.decision.destination, self.port(FINANCE).attachment)
            self.assertEqual(result.frame[:12], self.port(FINANCE).guest_mac + self.port(FINANCE).frontend_mac)
            self.assertEqual(result.frame[22], 63)
            self.assertEqual(checksum(result.frame[14:34]), 0)
            self.assert_only_sent(FINANCE, result.frame)
            self.assertEqual(observed_read.call_count, 1)
            self.assertEqual(observed_write.call_count, 1)
            self.assertEqual(observed_read.call_args.kwargs["deadline"], same_deadline)
            self.assertEqual(observed_write.call_args.kwargs["deadline"], same_deadline)
        for item in self.candidates:
            item.broker.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            item.broker.close.assert_called_once_with()
        previous_reads = self.by_machine[GHOST].broker.recv.call_count
        with self.assertRaisesRegex(QemuFrameStreamError, "closed"):
            runtime.serve_frame(self.port(GHOST), deadline=monotonic() + 2)
        self.assertEqual(self.by_machine[GHOST].broker.recv.call_count, previous_reads)

    def test_observe_distinguishes_consumed_drops_from_clean_ingress_eof(self):
        ingress = self.port(FINANCE)
        prohibited = self.peer_packet(FINANCE, GHOST)
        malformed = b"\0" * 12 + b"\x12\x34\x00\xff"
        sender = self.by_machine[FINANCE].broker
        sender.recv.side_effect = (
            frame_with_length(prohibited)[:4], prohibited, frame_with_length(malformed)[:4], malformed, b"",
        )
        deadline = monotonic() + 4
        with self.open_environment() as runtime:
            self.assertEqual(runtime.observe_frame(ingress, deadline=deadline), EthernetExchange(ingress, prohibited, None))
            self.assertEqual(runtime.observe_frame(ingress, deadline=deadline), EthernetExchange(ingress, malformed, None))
            self.assertIsNone(runtime.observe_frame(ingress, deadline=deadline))
            sender.close.assert_called_once_with()
            for candidate_port in self.candidates:
                candidate_port.broker.send.assert_not_called()

    def test_local_peer_arp_and_dns_stay_on_ingress_while_undeclared_reverse_produces_no_write(self):
        ghost = self.port(GHOST)
        proxy = arp_request(source=machine_settings(self.binding, GHOST)["address"],
                            target=machine_settings(self.binding, FINANCE)["address"],
                            source_mac=ghost.guest_mac, sender_mac=ghost.guest_mac)
        self.incoming(GHOST, proxy, self.dns_packet(GHOST))
        self.incoming(FINANCE, self.peer_packet(FINANCE, GHOST))
        with self.open_environment() as runtime:
            self.assertIsNone(runtime.serve_frame(self.port(FINANCE), deadline=monotonic() + 4))
            for item in self.candidates:
                item.broker.send.assert_not_called()
            responses = [runtime.serve_frame(ghost, deadline=monotonic() + 4) for _ in range(2)]
            self.assertTrue(all(response is not None for response in responses))
            self.assertEqual([(reply.kind, reply.ingress, reply.egress) for reply in responses],
                             [("arp", ghost, ghost), ("dns", ghost, ghost)])
            self.assertEqual(unpack_from("!H", responses[1].frame, 44)[0], 0x8400)
            sent = self.by_machine[GHOST].broker.send.call_args_list
            self.assertEqual([bytes(args.args[0]) for args in sent], [frame_with_length(reply.frame) for reply in responses])
            for machine, item in self.by_machine.items():
                if machine != GHOST:
                    item.broker.send.assert_not_called()

    def test_foreign_ingress_or_generation_fails_before_frame_io(self):
        approved = self.port(GHOST)
        foreign = next(item for item in self.independent.attachments if item.machine_id == GHOST)
        forgeries = (
            replace(approved, instance_id=self.independent.instance_id, attachment=foreign),
            replace(approved, attachment=replace(approved.attachment, generation="stale")),
        )
        with self.open_environment() as runtime:
            for ingress in forgeries:
                with self.subTest(ingress=ingress), self.assertRaises(QemuFrameStreamError):
                    runtime.serve_frame(ingress, deadline=monotonic() + 4)
            for item in self.candidates:
                item.broker.recv.assert_not_called()
                item.broker.send.assert_not_called()

    def test_failed_destination_write_does_not_report_delivery_or_close_other_ports(self):
        self.incoming(GHOST, self.peer_packet(), self.dns_packet(GHOST))
        self.incoming(BROKEN, self.dns_packet(BROKEN))
        destination = self.by_machine[FINANCE].broker
        destination.send.side_effect = (4, OSError(errno.EPIPE, "scripted destination closed after frame length"))
        with self.open_environment() as runtime:
            with self.assertRaises(QemuFrameStreamError):
                runtime.observe_frame(self.port(GHOST), deadline=monotonic() + 4)
            self.assertEqual(destination.send.call_count, 2)
            whole_record, remainder = [bytes(args.args[0]) for args in destination.send.call_args_list]
            self.assertEqual(remainder, whole_record[4:])
            destination.close.assert_called_once_with()
            for machine, item in self.by_machine.items():
                if machine != FINANCE:
                    item.broker.send.assert_not_called()
                    item.broker.close.assert_not_called()
            first = runtime.serve_frame(self.port(GHOST), deadline=monotonic() + 4)
            second = runtime.serve_frame(self.port(BROKEN), deadline=monotonic() + 4)
            self.assertEqual((first.kind, first.egress, second.kind, second.egress),
                             ("dns", self.port(GHOST), "dns", self.port(BROKEN)))
            self.assertEqual(unpack_from("!H", second.frame, 44)[0], 0x8403)
            self.assertEqual(destination.send.call_count, 2)
        destination.close.assert_called_once_with()

    def test_service_reservation_blocks_direct_reads_and_restores_them_on_release(self):
        self.incoming(GHOST, self.dns_packet(GHOST), self.dns_packet(GHOST))
        ingress = self.port(GHOST)
        deadline = monotonic() + 4
        with self.open_environment() as runtime:
            with self.assertRaisesRegex(QemuFrameStreamError, "requires a service reservation"):
                runtime._observe_service_frame(ingress, deadline=deadline)
            runtime._claim_service()
            with self.assertRaisesRegex(QemuFrameStreamError, "already has a service reservation"):
                runtime._claim_service()
            with self.assertRaisesRegex(QemuFrameStreamError, "reserved for service"):
                runtime.observe_frame(ingress, deadline=deadline)
            with self.assertRaisesRegex(QemuFrameStreamError, "reserved for service"):
                runtime.serve_frame(self.port(FINANCE), deadline=deadline)
            for candidate_port in self.candidates:
                candidate_port.broker.recv.assert_not_called()
                candidate_port.broker.send.assert_not_called()
            self.assertEqual(runtime._observe_service_frame(ingress, deadline=deadline).delivery.kind, "dns")
            runtime._release_service()
            self.assertEqual(runtime.serve_frame(ingress, deadline=deadline).kind, "dns")

    def test_supervisor_can_close_with_active_service_before_release(self):
        ingress = self.port(GHOST)
        waiting, release = Event(), Event()

        def readiness(_stream, _channel, _deadline, *, writing=False):
            waiting.set()
            if not release.wait(4):
                raise AssertionError("Test never released the scripted blocked read")

        self.on_ready.side_effect = readiness
        with self.open_environment() as runtime, ThreadPoolExecutor(max_workers=1) as worker:
            runtime._claim_service()
            pending = worker.submit(runtime._observe_service_frame, ingress, deadline=monotonic() + 6)
            try:
                self.assertTrue(waiting.wait(2))
                with self.assertRaisesRegex(QemuFrameStreamError, "active exchange"):
                    runtime._release_service()
                runtime.close()
            finally:
                release.set()
            with self.assertRaisesRegex(QemuFrameStreamError, "closed"):
                pending.result(timeout=2)
            runtime._release_service()
            with self.assertRaisesRegex(QemuFrameStreamError, "closed"):
                runtime._claim_service()
        for candidate_port in self.candidates:
            candidate_port.broker.recv.assert_not_called()
            candidate_port.broker.send.assert_not_called()
            candidate_port.broker.close.assert_called_once_with()

    def test_egress_can_send_while_its_own_read_waits_and_second_read_is_refused(self):
        self.incoming(FINANCE, self.dns_packet(FINANCE))
        self.incoming(GHOST, self.peer_packet())
        finance = self.by_machine[FINANCE].broker
        waiting = Event()
        release = Event()

        def readiness(_stream, channel, _deadline, *, writing=False):
            if channel is finance and not writing:
                waiting.set()
                if not release.wait(5):
                    raise AssertionError("Test never released the scripted blocked read")

        self.on_ready.side_effect = readiness
        with self.open_environment() as runtime, ThreadPoolExecutor(max_workers=2) as workers:
            pending = workers.submit(runtime.serve_frame, self.port(FINANCE), deadline=monotonic() + 8)
            try:
                self.assertTrue(waiting.wait(2))
                with self.assertRaisesRegex(QemuFrameStreamError, "active direct exchange"):
                    runtime._claim_service()
                with self.assertRaises(QemuFrameStreamError):
                    runtime.serve_frame(self.port(FINANCE), deadline=monotonic() + 2)
                other = workers.submit(runtime.serve_frame, self.port(GHOST), deadline=monotonic() + 3)
                datagram = other.result(timeout=2)
                self.assertEqual((datagram.kind, datagram.egress), ("udp", self.port(FINANCE)))
                self.assertFalse(pending.done())
                self.assert_only_sent(FINANCE, datagram.frame)
                finance.recv.assert_not_called()
            finally:
                release.set()
            response = pending.result(timeout=2)
            self.assertEqual((response.kind, response.egress), ("dns", self.port(FINANCE)))
            self.assertEqual(unpack_from("!H", response.frame, 44)[0], 0x8403)
            self.assertEqual(finance.send.call_count, 2)
            runtime._claim_service()
            runtime._release_service()


if __name__ == "__main__":
    unittest.main()
