# SPDX-License-Identifier: GPL-3.0-or-later
"""Round-trip reviewed fixture messages over private, test-owned endpoints."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from ipaddress import IPv4Address
import socket
from struct import unpack_from
from threading import Barrier
import unittest

from chameleon.network_service_dispatch import respond_to_network_service, serve_network_service
from chameleon.network_service_wire import MAX_DNS_REQUEST_BYTES
from chameleon.simulation import DNS_PORT, HTTP_PORT
from chameleon.simulator_dns import build_dns_readiness_query
from chameleon.simulator_http import build_http_readiness_request, verify_http_readiness_reply
from test_network_policy import BROKEN, DNS_FRONTEND, DNS_ONLY, FINANCE, GHOST, HTTP_FRONTEND, SLOW, ingress_for, policy_fixture


TRANSACTION = 0xA257
DNS_QUERY = build_dns_readiness_query(TRANSACTION)
HTTP_REQUEST = build_http_readiness_request()


def receive_exact(channel, size):
    result = bytearray()
    while len(result) < size:
        chunk = channel.recv(size - len(result))
        if not chunk:
            raise AssertionError("unexpected end of test-owned channel")
        result.extend(chunk)
    return bytes(result)


class NetworkServiceDispatchTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.primary, self.separate = policy_fixture()

    def _dns_ingress(self, machine_id, transport="udp"):
        return ingress_for(self.primary, machine_id, DNS_FRONTEND, transport, DNS_PORT)

    def _http_ingress(self, machine_id):
        return ingress_for(self.primary, machine_id, HTTP_FRONTEND, "tcp", HTTP_PORT)

    def _assert_dns_a(self, reply, address):
        self.assertEqual(unpack_from("!6H", reply), (TRANSACTION, 0x8400, 1, 1, 0, 0))
        self.assertEqual(reply[12:len(DNS_QUERY)], DNS_QUERY[12:])
        self.assertEqual(unpack_from("!HHIH", reply, len(DNS_QUERY) + 2), (1, 1, 30, 4))
        self.assertEqual(reply[len(DNS_QUERY):len(DNS_QUERY) + 2], b"\xc0\x0c")
        self.assertEqual(reply[len(DNS_QUERY) + 12:], IPv4Address(address).packed)

    def test_dns_message_uses_the_selected_local_target_or_nxdomain(self):
        ghost = respond_to_network_service(self.policy, self._dns_ingress(GHOST), DNS_QUERY)
        self.assertEqual(ghost.decision.source.machine_id, GHOST)
        self._assert_dns_a(ghost.reply, HTTP_FRONTEND)
        dns_only = respond_to_network_service(self.policy, self._dns_ingress(DNS_ONLY), DNS_QUERY)
        self._assert_dns_a(dns_only.reply, DNS_FRONTEND)
        broken = respond_to_network_service(self.policy, self._dns_ingress(BROKEN), DNS_QUERY)
        self.assertEqual(unpack_from("!6H", broken.reply), (TRANSACTION, 0x8403, 1, 0, 0, 0))
        self.assertEqual(broken.reply[12:], DNS_QUERY[12:])
        self.assertNotEqual(broken.decision.world_sha256, ghost.decision.world_sha256)

    def test_denies_untrusted_ingress_peer_payload_and_out_of_profile_application_messages(self):
        http = self._http_ingress(GHOST)
        dns = self._dns_ingress(GHOST)
        local_host = HTTP_REQUEST.replace(b"fixture.test", f"{HTTP_FRONTEND}:{HTTP_PORT}".encode("ascii"))
        accepted = respond_to_network_service(self.policy, http, local_host)
        verify_http_readiness_reply(accepted.reply, expected_status=200)
        allowed_peer = ingress_for(self.primary, FINANCE, "10.60.1.11", "tcp", 443)
        self.assertIsNotNone(self.policy.decide(allowed_peer).destination)
        for request, message in (
            (replace(http, generation="previous-generation"), HTTP_REQUEST),
            (replace(http, instance_id=self.separate.instance_id), HTTP_REQUEST),
            (replace(http, source_address="10.60.1.12"), HTTP_REQUEST),
            (replace(http, protocol="udp"), HTTP_REQUEST),
            (allowed_peer, HTTP_REQUEST),
            (http, HTTP_REQUEST.replace(b"fixture.test", b"outside.invalid")),
            (http, HTTP_REQUEST.replace(b"fixture.test", b"10.60.2.80:8080")),
            (http, HTTP_REQUEST.replace(b"Connection:", b"X-Forwarded-For: 10.60.1.12\r\nConnection:")),
            (http, HTTP_REQUEST + HTTP_REQUEST),
            (dns, DNS_QUERY[:-1]),
            (dns, DNS_QUERY.replace(b"fixture", b"outside")),
            (dns, len(DNS_QUERY).to_bytes(2, "big") + DNS_QUERY),
        ):
            with self.subTest(ingress=request, message=message):
                self.assertIsNone(respond_to_network_service(self.policy, request, message))

    def test_two_concurrent_owned_streams_get_distinct_http_worlds_at_one_frontend(self):
        ready = Barrier(3, timeout=3)

        def exchange_once(ingress, channel):
            ready.wait()
            return serve_network_service(self.policy, ingress, channel)

        with ExitStack() as owned:
            executor = owned.enter_context(ThreadPoolExecutor(max_workers=2))
            channels = []
            for machine_id, status in ((GHOST, 200), (BROKEN, 503)):
                client, adapter = socket.socketpair()
                owned.enter_context(client)
                owned.enter_context(adapter)
                client.settimeout(3)
                adapter.settimeout(0.75)
                future = executor.submit(exchange_once, self._http_ingress(machine_id), adapter)
                channels.append((machine_id, status, client, adapter, future))
            ready.wait()
            for _, _, client, _, _ in channels:
                client.sendall(HTTP_REQUEST[:-2])
            for _, _, client, _, _ in reversed(channels):
                client.sendall(HTTP_REQUEST[-2:])

            worlds = set()
            for machine_id, status, client, adapter, future in channels:
                with self.subTest(machine_id=machine_id):
                    exchange = future.result(timeout=3)
                    self.assertIsNotNone(exchange)
                    self.assertEqual(exchange.decision.source.machine_id, machine_id)
                    self.assertEqual(exchange.decision.service.frontend_address, HTTP_FRONTEND)
                    verify_http_readiness_reply(receive_exact(client, len(exchange.reply)), expected_status=status)
                    self.assertEqual(adapter.gettimeout(), 0.75)
                    worlds.add(exchange.decision.world_sha256)
            self.assertEqual(len(worlds), 2)

    def test_tcp_dns_length_frame_preserves_the_application_message_and_restores_timeout(self):
        client, adapter = socket.socketpair()
        with client, adapter:
            client.settimeout(2)
            adapter.settimeout(0.5)
            client.sendall(len(DNS_QUERY).to_bytes(2, "big") + DNS_QUERY)
            exchange = serve_network_service(self.policy, self._dns_ingress(SLOW, "tcp"), adapter)
            length = int.from_bytes(receive_exact(client, 2), "big")
            self.assertEqual(length, len(exchange.reply))
            self.assertEqual(receive_exact(client, length), exchange.reply)
            self._assert_dns_a(exchange.reply, HTTP_FRONTEND)
            self.assertEqual(exchange.decision.shaping.delay_ms, 150)
            self.assertEqual(adapter.gettimeout(), 0.5)

    def test_denied_channel_stays_unread_and_malformed_or_stalled_streams_restore_timeout(self):
        client, adapter = socket.socketpair()
        with client, adapter:
            adapter.settimeout(0.5)
            client.sendall(HTTP_REQUEST)
            denied = replace(self._http_ingress(GHOST), adapter_id="other-adapter")
            self.assertIsNone(serve_network_service(self.policy, denied, adapter))
            self.assertEqual(receive_exact(adapter, len(HTTP_REQUEST)), HTTP_REQUEST)
        client, adapter = socket.socketpair()
        with client, adapter:
            adapter.settimeout(0.5)
            with self.assertRaises(TimeoutError):
                serve_network_service(self.policy, self._http_ingress(GHOST), adapter, timeout_seconds=0.05)
            self.assertEqual(adapter.gettimeout(), 0.5)

        excessive_length = (MAX_DNS_REQUEST_BYTES + 1).to_bytes(2, "big")
        truncated = len(DNS_QUERY).to_bytes(2, "big") + DNS_QUERY[:-1]
        for message in (excessive_length, truncated):
            with self.subTest(message=message):
                client, adapter = socket.socketpair()
                with client, adapter:
                    adapter.settimeout(0.5)
                    client.sendall(message)
                    client.shutdown(socket.SHUT_WR)
                    self.assertIsNone(serve_network_service(self.policy, self._dns_ingress(GHOST, "tcp"), adapter))
                    self.assertEqual(adapter.gettimeout(), 0.5)

    def test_udp_dns_uses_one_datagram_between_owned_loopback_sockets(self):
        for message in (DNS_QUERY, DNS_QUERY.ljust(MAX_DNS_REQUEST_BYTES + 2, b"\0")):
            with (self.subTest(size=len(message)), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client,
                  socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as adapter):
                client.bind(("127.0.0.1", 0))
                adapter.bind(("127.0.0.1", 0))
                client.connect(adapter.getsockname())
                adapter.connect(client.getsockname())
                client.settimeout(2)
                self.assertEqual(client.send(message), len(message))
                exchange = serve_network_service(self.policy, self._dns_ingress(GHOST), adapter)
                self.assertIsNone(adapter.gettimeout())
                if message == DNS_QUERY:
                    self.assertEqual(client.recv(513), exchange.reply)
                    self._assert_dns_a(exchange.reply, HTTP_FRONTEND)
                else:
                    self.assertIsNone(exchange)
                    client.settimeout(0.05)
                    with self.assertRaises(TimeoutError):
                        client.recv(513)
