# SPDX-License-Identifier: GPL-3.0-or-later
"""Private TCP service integration using synthetic Ethernet traffic only."""

from dataclasses import dataclass
from struct import pack, unpack_from
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import network_tcp_service
from chameleon.network_ethernet_shaping import EthernetEgressShaper, EthernetShapingTimeout, ImpairmentObservation, SimulatedPacketLoss
from chameleon.network_policy import NetworkImpairment
from chameleon.network_service_wire import MAX_HTTP_REQUEST_BYTES
from chameleon.network_tcp_service import TcpServicePort
from chameleon.qemu_network_scope import require_qemu_network_scope
from chameleon.qemu_stream_network import QemuFrameStreamError
from chameleon.simulation import DNS_PORT, HTTP_PORT, HTTP_PROXY_PORT
from chameleon.simulator_http import build_http_readiness_request, verify_http_readiness_reply
from test_network_dns_port import OTHER_MAC, QUESTION, arp_request, checksum, packed
from test_network_peer_port import ports_for
from test_network_policy import BROKEN, DNS_FRONTEND, DNS_ONLY, GHOST, HTTP_FRONTEND, SLOW, machine_settings, policy_fixture
from test_network_service_dispatch import PROXY_REQUEST, outage_policy, proxy_policy, proxy_reply
from test_network_tcp_peer import ACK, CLIENT_ISN, CLIENT_PORT, PSH, RST, SYN, _pseudo_header, tcp_peer_frame
from test_qemu_dns_environment import without_shaping


DNS_REQUEST = pack("!H", len(QUESTION)) + QUESTION
HTTP_REQUEST = build_http_readiness_request()
FIN = 0x01


@dataclass(frozen=True)
class SentSegment:
    sequence: int
    acknowledgment: int
    flags: int
    payload: bytes


class NetworkTcpServiceTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.environment, self.independent = policy_fixture()
        self.ports = ports_for(self.environment)
        self.write = Mock()
        self.deadline = monotonic() + 8

    def address(self, machine):
        return machine_settings(self.environment, machine)["address"]

    def frame(self, machine, *, http=False, http_port=HTTP_PORT, **overrides):
        port = self.ports[machine]
        options = dict(source=self.address(machine), target=HTTP_FRONTEND if http else DNS_FRONTEND,
                       source_mac=port.guest_mac, destination_mac=port.frontend_mac, source_port=CLIENT_PORT,
                       destination_port=http_port if http else DNS_PORT, sequence=CLIENT_ISN,
                       acknowledgment=0, flags=SYN)
        return tcp_peer_frame(**(options | overrides))

    def forward(self, endpoint, machine, *, http=False, **overrides):
        return endpoint.forward(self.frame(machine, http=http, **overrides), deadline=self.deadline, write=self.write)

    def inspect(self, reply, machine, *, http=False, http_port=HTTP_PORT, client_port=CLIENT_PORT):
        self.assertIsNotNone(reply)
        self.assertEqual(reply.kind, "tcp-service")
        self.assertEqual(reply.decision.source.machine_id, machine)
        self.assertEqual(reply.decision.environment_sha256, self.environment.plan.sha256)
        self.assertIsNone(reply.decision.destination)
        self.assertEqual(reply.decision.service.service_id, "shared-web" if http else "shared-dns")
        self.assertEqual(self.write.call_args.args[:2], (self.ports[machine], reply.frame))
        self.assertLessEqual(self.write.call_args.args[2], self.deadline)

        wire, port = reply.frame, self.ports[machine]
        self.assertEqual(wire[:14], port.guest_mac + port.frontend_mac + b"\x08\x00")
        ip = wire[14:34]
        source, target = ip[12:16], ip[16:20]
        self.assertEqual((source, target), (packed(HTTP_FRONTEND if http else DNS_FRONTEND), packed(self.address(machine))))
        self.assertEqual(checksum(ip), 0)
        self.assertEqual(ip[9], 6)
        tcp_length = unpack_from("!H", ip, 2)[0] - 20
        tcp = wire[34:34 + tcp_length]
        self.assertEqual(checksum(_pseudo_header(source, target, tcp_length) + tcp), 0)
        source_port, destination_port, sequence, acknowledgment, offset, flags = unpack_from("!HHIIBB", tcp)
        self.assertEqual((source_port, destination_port), (http_port if http else DNS_PORT, client_port))
        return SentSegment(sequence, acknowledgment, flags, tcp[(offset >> 4) * 4:])

    def handshake(self, endpoint, machine, *, http=False, http_port=HTTP_PORT, client_port=CLIENT_PORT):
        syn = self.forward(endpoint, machine, http=http, http_port=http_port, source_port=client_port)
        observed = self.inspect(syn, machine, http=http, http_port=http_port, client_port=client_port)
        self.assertEqual((observed.flags, observed.acknowledgment, observed.payload), (SYN | ACK, CLIENT_ISN + 1, b""))
        next_sequence = (observed.sequence + 1) % 2**32
        self.assertIsNone(self.forward(endpoint, machine, http=http, http_port=http_port, source_port=client_port,
                                       sequence=CLIENT_ISN + 1, acknowledgment=next_sequence, flags=ACK))
        return next_sequence

    def request(self, endpoint, machine, data, *, acknowledgment, http=False, position=0, **overrides):
        options = dict(flags=PSH | ACK, sequence=CLIENT_ISN + 1 + position, acknowledgment=acknowledgment, payload=data)
        return self.forward(endpoint, machine, http=http, **(options | overrides))

    def test_same_dns_frontend_returns_each_statically_selected_world_over_tcp(self):
        configurations = set()
        for machine, rcode in ((GHOST, 0), (BROKEN, 3)):
            with self.subTest(machine=machine):
                endpoint = TcpServicePort(self.policy, self.ports[machine])
                acknowledgment = self.handshake(endpoint, machine)
                first = self.inspect(self.request(endpoint, machine, DNS_REQUEST[:1], acknowledgment=acknowledgment), machine)
                self.assertEqual((first.flags, first.acknowledgment, first.payload), (ACK, CLIENT_ISN + 2, b""))
                reply = self.request(endpoint, machine, DNS_REQUEST[1:], acknowledgment=acknowledgment, position=1)
                observed = self.inspect(reply, machine)
                self.assertEqual(observed.sequence, acknowledgment)
                self.assertEqual(observed.acknowledgment, CLIENT_ISN + 1 + len(DNS_REQUEST))
                self.assertEqual(observed.flags & (ACK | FIN), ACK | FIN)
                self.assertEqual(unpack_from("!H", observed.payload)[0], len(observed.payload) - 2)
                identifier, flags, questions, answers, authority, additional = unpack_from("!6H", observed.payload, 2)
                self.assertEqual(identifier, unpack_from("!H", QUESTION)[0])
                self.assertEqual((flags, questions, answers, authority, additional), (0x8400 | rcode, 1, int(rcode == 0), 0, 0))
                self.assertEqual(observed.payload[14:2 + len(QUESTION)], QUESTION[12:])
                self.assertEqual(observed.payload[2 + len(QUESTION):],
                                 b"\xc0\x0c" + pack("!HHIH", 1, 1, 30, 4) + packed(HTTP_FRONTEND) if rcode == 0 else b"")
                configurations.add(reply.decision.world_sha256)
        self.assertEqual(len(configurations), 2)

    def test_same_http_frontend_reads_split_headers_and_returns_each_fixed_body(self):
        split = len(HTTP_REQUEST) - 1
        for machine, status in ((GHOST, 200), (BROKEN, 503)):
            with self.subTest(machine=machine):
                endpoint = TcpServicePort(self.policy, self.ports[machine])
                acknowledgment = self.handshake(endpoint, machine, http=True)
                first = self.inspect(self.request(endpoint, machine, HTTP_REQUEST[:split], http=True,
                                                  acknowledgment=acknowledgment), machine, http=True)
                self.assertEqual((first.flags, first.acknowledgment, first.payload), (ACK, CLIENT_ISN + 1 + split, b""))
                reply = self.request(endpoint, machine, HTTP_REQUEST[split:], http=True, acknowledgment=acknowledgment,
                                     position=split)
                complete = self.inspect(reply, machine, http=True)
                self.assertEqual(complete.flags & (ACK | FIN), ACK | FIN)
                self.assertEqual(complete.acknowledgment, CLIENT_ISN + 1 + len(HTTP_REQUEST))
                verify_http_readiness_reply(complete.payload, expected_status=status)

    def test_proxy_answers_arp_and_split_requests_only_on_the_enrolled_port(self):
        self.policy, self.environment = proxy_policy(self.environment, self.independent)
        proxy = dict(http=True, http_port=HTTP_PROXY_PORT)
        for machine, status in ((GHOST, 200), (BROKEN, 503)):
            with self.subTest(machine=machine):
                port = self.ports[machine]
                endpoint = TcpServicePort(self.policy, port, max_connections=1)
                arp = arp_request(source=self.address(machine), target=HTTP_FRONTEND,
                                  source_mac=port.guest_mac, sender_mac=port.guest_mac)
                answer = endpoint.forward(arp, deadline=self.deadline, write=self.write)
                self.assertEqual(answer.kind, "arp")
                self.write.assert_called_with(port, answer.frame, self.deadline)
                self.write.reset_mock()
                self.assertIsNone(self.forward(endpoint, machine, http=True))
                self.write.assert_not_called()
                ack = self.handshake(endpoint, machine, **proxy)
                position = 0
                for end in (10, len(PROXY_REQUEST) - 1, len(PROXY_REQUEST)):
                    reply = self.request(endpoint, machine, PROXY_REQUEST[position:end],
                                         acknowledgment=ack, position=position, **proxy)
                    observed = self.inspect(reply, machine, **proxy)
                    self.assertEqual((observed.sequence, observed.acknowledgment), (ack, CLIENT_ISN + 1 + end))
                    if end < len(PROXY_REQUEST):
                        self.assertEqual((observed.flags, observed.payload), (ACK, b""))
                    else:
                        self.assertEqual((observed.flags, observed.payload), (PSH | ACK | FIN, proxy_reply(status)))
                    position = end

    def test_proxy_resets_invalid_requests_without_using_the_direct_service(self):
        self.policy, self.environment = proxy_policy(self.environment, self.independent)
        proxy = dict(http=True, http_port=HTTP_PROXY_PORT)
        endpoint = TcpServicePort(self.policy, self.ports[GHOST], max_connections=1)
        for request in (HTTP_REQUEST, PROXY_REQUEST * 2, b"x" * (MAX_HTTP_REQUEST_BYTES + 1)):
            with self.subTest(length=len(request)):
                ack = self.handshake(endpoint, GHOST, **proxy)
                self.write.reset_mock()
                rejected = self.request(endpoint, GHOST, request, acknowledgment=ack, **proxy)
                reset = self.inspect(rejected, GHOST, **proxy)
                self.assertEqual((reset.flags, reset.payload), (RST | ACK, b""))
                self.write.assert_called_once()

    def test_outage_counts_completed_http_requests_in_order_across_connections(self):
        for proxy, port, request in ((False, HTTP_PORT, HTTP_REQUEST), (True, HTTP_PROXY_PORT, PROXY_REQUEST)):
            with self.subTest(proxy=proxy):
                policy, self.environment = outage_policy(self.environment, self.independent, proxy=proxy)
                endpoint = TcpServicePort(policy, self.ports[GHOST])
                route = dict(http=True, http_port=port)
                dns_ack = self.handshake(endpoint, GHOST)
                dns = self.request(endpoint, GHOST, DNS_REQUEST, acknowledgment=dns_ack)
                self.assertTrue(self.inspect(dns, GHOST).payload)
                bad_ack = self.handshake(endpoint, GHOST, **route)
                bad = self.request(endpoint, GHOST, request.replace(b"GET ", b"PUT "), acknowledgment=bad_ack, **route)
                self.assertEqual(self.inspect(bad, GHOST, **route).flags, RST | ACK)

                # The first connection to start a valid request will finish second.
                pending = self.handshake(endpoint, GHOST, **route)
                for _ in range(2):
                    part = self.request(endpoint, GHOST, request[:-1], acknowledgment=pending, **route)
                    observed = self.inspect(part, GHOST, **route)
                    self.assertEqual((observed.flags, observed.payload), (ACK, b""))
                for client_port, status in ((CLIENT_PORT + 1, 200), (CLIENT_PORT, 503), (CLIENT_PORT + 2, 200)):
                    with self.subTest(client_port=client_port, status=status):
                        if client_port == CLIENT_PORT:
                            ack, position = pending, len(request) - 1
                        else:
                            ack = self.handshake(endpoint, GHOST, client_port=client_port, **route)
                            position = 0
                        options = dict(**route, acknowledgment=ack, source_port=client_port, position=position)
                        reply = self.request(endpoint, GHOST, request[position:], **options)
                        result = self.inspect(reply, GHOST, client_port=client_port, **route)
                        self.assertEqual(result.flags, PSH | ACK | FIN)
                        if proxy:
                            self.assertEqual(result.payload, proxy_reply(status))
                        else:
                            verify_http_readiness_reply(result.payload, expected_status=status)
                        replay = self.request(endpoint, GHOST, request[position:], **options)
                        self.assertEqual(replay.frame, reply.frame)

    def test_lost_http_response_consumes_one_ordinal_and_replays_the_cached_frame(self):
        policy, self.environment = outage_policy(self.environment, self.independent, proxy=True, shaped=True)
        endpoint = TcpServicePort(policy, self.ports[SLOW], apply_shaping=True)
        route = dict(http=True, http_port=HTTP_PROXY_PORT)
        shaper = EthernetEgressShaper(SLOW, NetworkImpairment(0, 5, 52))
        transport, revoked = Mock(), Event()
        self.write.side_effect = lambda port, frame, deadline: shaper.transmit(
            port, frame, deadline=deadline, revoked=revoked, write=transport,
        )
        for index, status in enumerate((200, 503, 200)):
            client_port = CLIENT_PORT + index
            ack = self.handshake(endpoint, SLOW, client_port=client_port, **route)
            options = dict(**route, acknowledgment=ack, source_port=client_port)
            if index == 0:
                with self.assertRaises(SimulatedPacketLoss) as lost:
                    self.request(endpoint, SLOW, PROXY_REQUEST, **options)
                self.assertEqual(lost.exception.observation.attempt, 2)
                transport.assert_called_once()
            reply = self.request(endpoint, SLOW, PROXY_REQUEST, **options)
            if index == 0:
                self.assertEqual(reply.frame, lost.exception.observation.frame)
            result = self.inspect(reply, SLOW, client_port=client_port, **route)
            self.assertEqual(result.payload, proxy_reply(status))
        self.assertEqual(transport.call_count, 6)

    def test_does_not_answer_disabled_foreign_spoofed_peer_or_unauthorized_destinations(self):
        endpoint = TcpServicePort(self.policy, self.ports[GHOST])
        for overrides in (
            dict(target="198.51.100.4"), dict(target="10.60.2.53"), dict(target=self.address(BROKEN)),
            dict(source=self.address(BROKEN)), dict(source_mac=OTHER_MAC), dict(destination_mac=OTHER_MAC),
            dict(destination_port=HTTP_PORT), dict(destination_port=DNS_PORT + 1),
            dict(flags=PSH | ACK, payload=DNS_REQUEST), dict(ttl=0),
        ):
            with self.subTest(overrides=overrides):
                self.assertIsNone(self.forward(endpoint, GHOST, **overrides))
        self.assertIsNone(self.forward(TcpServicePort(self.policy, self.ports[DNS_ONLY]), DNS_ONLY, http=True))
        self.assertIsNone(self.forward(TcpServicePort(self.policy, self.ports[SLOW]), SLOW))
        self.write.assert_not_called()

    def test_invalid_application_bytes_reset_only_the_bound_connection(self):
        for http, invalid in (
            (False, DNS_REQUEST.replace(b"fixture", b"outside")), (False, DNS_REQUEST + b"x"),
            (True, HTTP_REQUEST.replace(b"fixture.test", b"external.invalid")), (True, b"X" * 1025),
        ):
            with self.subTest(http=http, length=len(invalid)):
                endpoint = TcpServicePort(self.policy, self.ports[GHOST], max_connections=1)
                acknowledgment = self.handshake(endpoint, GHOST, http=http)
                self.write.reset_mock()
                rejected = self.request(endpoint, GHOST, invalid, acknowledgment=acknowledgment, http=http)
                reset = self.inspect(rejected, GHOST, http=http)
                self.assertEqual((reset.flags, reset.payload), (RST | ACK, b""))
                self.write.assert_called_once()
                self.write.reset_mock()
                self.assertIsNone(self.request(endpoint, GHOST, HTTP_REQUEST if http else DNS_REQUEST,
                                               acknowledgment=acknowledgment, http=http))
                self.write.assert_not_called()

    def test_http_frontend_arp_returns_only_to_the_original_port(self):
        machine = GHOST
        port = self.ports[machine]
        endpoint = TcpServicePort(self.policy, port)
        source = self.address(machine)
        request = arp_request(source=source, target=HTTP_FRONTEND, source_mac=port.guest_mac, sender_mac=port.guest_mac)
        result = endpoint.forward(request, deadline=self.deadline, write=self.write)
        expected = (port.guest_mac + port.frontend_mac + b"\x08\x06" + pack(
            "!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, port.frontend_mac, packed(HTTP_FRONTEND), port.guest_mac, packed(source),
        )).ljust(60, b"\0")
        self.assertEqual((result.kind, result.frame, result.decision.service.service_id), ("arp", expected, "shared-web"))
        self.write.assert_called_once_with(port, expected, self.deadline)
        self.write.reset_mock()
        for target, address in (("198.51.100.4", source), (HTTP_FRONTEND, self.address(BROKEN)), ("10.60.2.80", source)):
            with self.subTest(target=target, address=address):
                spoof = arp_request(source=address, target=target, source_mac=port.guest_mac, sender_mac=port.guest_mac)
                self.assertIsNone(endpoint.forward(spoof, deadline=self.deadline, write=self.write))
        self.write.assert_not_called()

    def test_http_arp_rejects_invalid_or_elapsed_deadlines_before_any_write(self):
        port = self.ports[GHOST]
        endpoint = TcpServicePort(self.policy, port)
        request = arp_request(source=self.address(GHOST), target=HTTP_FRONTEND,
                              source_mac=port.guest_mac, sender_mac=port.guest_mac)
        with patch("chameleon.network_tcp_service.monotonic", return_value=100.0):
            with self.assertRaises(ValueError):
                endpoint.forward(request, deadline=float("nan"), write=self.write)
            with self.assertRaises(TimeoutError):
                endpoint.forward(request, deadline=100.0, write=self.write)
        self.write.assert_not_called()

    def test_duplicate_syn_and_last_request_replay_the_original_bytes(self):
        endpoint = TcpServicePort(self.policy, self.ports[GHOST], max_connections=1)
        syn = self.forward(endpoint, GHOST)
        duplicate = self.forward(endpoint, GHOST)
        self.assertEqual(duplicate.frame, syn.frame)
        first = self.inspect(duplicate, GHOST)
        self.write.reset_mock()
        self.assertIsNone(self.forward(endpoint, GHOST, source_port=CLIENT_PORT + 1))
        self.write.assert_not_called()

        acknowledgment = (first.sequence + 1) % 2**32
        for overrides in (dict(source_port=CLIENT_PORT + 1), dict(destination_port=HTTP_PORT),
                          dict(source=self.address(BROKEN)), dict(acknowledgment=first.sequence)):
            with self.subTest(overrides=overrides):
                self.assertIsNone(self.request(endpoint, GHOST, DNS_REQUEST,
                                               **(dict(acknowledgment=acknowledgment) | overrides)))
        self.write.assert_not_called()
        response = self.request(endpoint, GHOST, DNS_REQUEST, acknowledgment=acknowledgment)
        replay = self.request(endpoint, GHOST, DNS_REQUEST, acknowledgment=acknowledgment)
        self.assertEqual(replay.frame, response.frame)
        self.assertEqual(self.write.call_count, 2)

    def test_duplicate_client_fin_keeps_the_final_ack_only_during_close_grace(self):
        self.deadline = 130.0
        endpoint = TcpServicePort(self.policy, self.ports[GHOST])
        with patch("chameleon.network_tcp_service.monotonic", return_value=100.0) as clock:
            acknowledgment = self.handshake(endpoint, GHOST)
            response = self.inspect(self.request(endpoint, GHOST, DNS_REQUEST, acknowledgment=acknowledgment), GHOST)
            client_fin = {
                "flags": FIN | ACK, "sequence": CLIENT_ISN + 1 + len(DNS_REQUEST),
                "acknowledgment": (response.sequence + len(response.payload) + 1) % 2**32,
            }
            first = self.forward(endpoint, GHOST, **client_fin)
            self.assertEqual(self.inspect(first, GHOST).flags, ACK)
            clock.return_value = 101.0
            retried = self.forward(endpoint, GHOST, **client_fin)
            self.assertEqual(retried.frame, first.frame)
            clock.return_value = 102.0
            self.write.reset_mock()
            self.assertIsNone(self.forward(endpoint, GHOST, **client_fin))
            self.write.assert_not_called()

    def test_failed_egress_discards_the_connection_and_allows_same_tuple_retry(self):
        endpoint = TcpServicePort(self.policy, self.ports[GHOST], max_connections=1)
        failure = TimeoutError("the scripted service reply did not reach egress")
        acknowledgment = self.handshake(endpoint, GHOST)
        self.write.reset_mock()
        self.write.side_effect = failure
        with self.assertRaises(TimeoutError) as caught:
            self.request(endpoint, GHOST, DNS_REQUEST, acknowledgment=acknowledgment)
        self.assertIs(caught.exception, failure)
        self.write.assert_called_once()

        self.write.reset_mock(side_effect=True)
        self.assertIsNone(self.request(endpoint, GHOST, DNS_REQUEST, acknowledgment=acknowledgment))
        self.write.assert_not_called()
        acknowledgment = self.handshake(endpoint, GHOST)
        self.assertIsNotNone(self.request(endpoint, GHOST, DNS_REQUEST, acknowledgment=acknowledgment))

    def test_planned_loss_commits_syn_and_caches_the_service_response_for_retry(self):
        port = self.ports[SLOW]
        with self.assertRaises(ValueError):
            TcpServicePort(self.policy, port, apply_shaping=1)
        endpoint = TcpServicePort(self.policy, port, max_connections=1, apply_shaping=True)
        impairment = NetworkImpairment(150, 5, 1)

        def drop(egress, frame, _deadline):
            raise SimulatedPacketLoss(ImpairmentObservation(impairment, 1, egress, frame, "loss", 0))

        self.write.side_effect = drop
        with self.assertRaises(SimulatedPacketLoss) as lost_syn:
            self.forward(endpoint, SLOW)
        self.write.reset_mock(side_effect=True)
        syn = self.forward(endpoint, SLOW)
        self.assertEqual(syn.frame, lost_syn.exception.observation.frame)
        started = self.inspect(syn, SLOW)
        acknowledgment = (started.sequence + 1) % 2**32
        self.assertIsNone(self.forward(endpoint, SLOW, sequence=CLIENT_ISN + 1,
                                       acknowledgment=acknowledgment, flags=ACK))

        self.write.side_effect = drop
        with self.assertRaises(SimulatedPacketLoss) as lost_reply:
            self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=acknowledgment)
        self.write.reset_mock(side_effect=True)
        with patch("chameleon.network_tcp_service.classify_tcp_service_request") as classify:
            retried = self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=acknowledgment, flags=ACK)
        classify.assert_not_called()
        self.assertEqual(retried.frame, lost_reply.exception.observation.frame)
        self.assertEqual(self.inspect(retried, SLOW).flags, PSH | ACK | FIN)

        self.write.side_effect = OSError("scripted egress failure on an opted-in service")
        with self.assertRaises(OSError):
            self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=acknowledgment)
        self.write.reset_mock(side_effect=True)
        self.assertIsNone(self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=acknowledgment))
        self.write.assert_not_called()

    def test_shaped_final_ack_grace_includes_two_delays_but_respects_original_expiry(self):
        self.deadline = 130.0
        for close, last_retry, expiration in ((100.0, 102.2, 102.31), (113.0, 114.99, 115.0)):
            with self.subTest(close=close):
                endpoint = TcpServicePort(self.policy, self.ports[SLOW], apply_shaping=True)
                with patch("chameleon.network_tcp_service.monotonic", return_value=100.0) as clock:
                    acknowledgment = self.handshake(endpoint, SLOW)
                    response = self.inspect(self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=acknowledgment), SLOW)
                    fin = dict(flags=FIN | ACK, sequence=CLIENT_ISN + 1 + len(DNS_REQUEST),
                               acknowledgment=(response.sequence + len(response.payload) + 1) % 2**32)
                    clock.return_value = close
                    final = self.forward(endpoint, SLOW, **fin)
                    self.assertEqual(self.inspect(final, SLOW).flags, ACK)
                    clock.return_value = last_retry
                    self.assertEqual(self.forward(endpoint, SLOW, **fin).frame, final.frame)
                    clock.return_value = expiration
                    self.write.reset_mock()
                    self.assertIsNone(self.forward(endpoint, SLOW, **fin))
                    self.write.assert_not_called()

    def test_shaped_reply_drops_on_its_connection_expiry_and_propagates_stage_timeout(self):
        shaper = EthernetEgressShaper(SLOW, NetworkImpairment(150, 0, None))
        revoked = Event()
        transport_write = Mock()
        start = 100.0
        expiry = start + network_tcp_service._CONNECTION_SECONDS
        other_port = CLIENT_PORT + 1
        for connection_deadline_first in (True, False):
            with (
                self.subTest(connection_deadline_first=connection_deadline_first),
                patch("chameleon.network_tcp_service.monotonic", return_value=start) as clock,
                patch("chameleon.network_ethernet_shaping.monotonic", clock),
                patch("chameleon.network_ethernet_shaping.monotonic_ns",
                      side_effect=lambda: round(clock.return_value * 1_000_000_000)),
            ):
                endpoint = TcpServicePort(self.policy, self.ports[SLOW], max_connections=2, apply_shaping=True)
                self.deadline = start + 30
                acknowledgment = self.handshake(endpoint, SLOW)
                clock.return_value = start + 1
                other_acknowledgment = self.handshake(endpoint, SLOW, client_port=other_port)
                self.deadline = start + 30 if connection_deadline_first else expiry - 0.05
                clock.return_value = expiry - 0.1

                def expire_before_write(delay):
                    self.assertGreater(delay, 0)
                    clock.return_value = min(expiry, self.deadline)
                    return False

                self.write.side_effect = lambda port, frame, deadline: shaper.transmit(
                    port, frame, deadline=deadline, revoked=revoked, write=transport_write,
                )
                with patch.object(revoked, "wait", side_effect=expire_before_write):
                    if connection_deadline_first:
                        self.assertIsNone(self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=acknowledgment))
                    else:
                        with self.assertRaises(EthernetShapingTimeout):
                            self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=acknowledgment)
                transport_write.assert_not_called()
                self.write.reset_mock(side_effect=True)
                self.deadline = start + 30
                self.assertIsNone(self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=acknowledgment))
                self.write.assert_not_called()
                later = self.request(endpoint, SLOW, DNS_REQUEST, acknowledgment=other_acknowledgment, source_port=other_port)
                self.assertTrue(self.inspect(later, SLOW, client_port=other_port).payload)

    def test_full_adapter_checks_tcp_service_and_impairment_capabilities(self):
        require_qemu_network_scope(without_shaping(self.environment).plan, scope="complete", peer_routing=True)
        require_qemu_network_scope(self.environment.plan, scope="complete", peer_routing=True)
        with self.assertRaisesRegex(QemuFrameStreamError, "latency"):
            require_qemu_network_scope(self.environment.plan, scope="tcp-peer-qualification-v1", peer_routing=True)


if __name__ == "__main__":
    unittest.main()
