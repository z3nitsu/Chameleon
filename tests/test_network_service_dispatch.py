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

from chameleon.network_environment import validate_network_environment
from chameleon.network_policy import NetworkPolicy
from chameleon.network_service_dispatch import classify_tcp_service_request, respond_to_network_service, serve_network_service
from chameleon.network_service_wire import MAX_DNS_REQUEST_BYTES, MAX_HTTP_REQUEST_BYTES
from chameleon.simulation import DNS_PORT, HTTP_PORT, HTTP_PROXY_PORT
from chameleon.simulator_dns import build_dns_readiness_query
from chameleon.simulator_http import build_http_readiness_request, verify_http_readiness_reply
from test_network_policy import BROKEN, DNS_FRONTEND, DNS_ONLY, FINANCE, GHOST, HTTP_FRONTEND, SLOW, ingress_for, policy_fixture


TRANSACTION = 0xA257
DNS_QUERY = build_dns_readiness_query(TRANSACTION)
HTTP_REQUEST = build_http_readiness_request()
PROXY_REQUEST = b"GET http://fixture.test/fixture HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n"


def proxy_policy(primary, separate):
    document = primary.plan.settings()
    document["version"] = 3
    for machine in document["machines"]:
        machine.update(rate_bps=None, http_proxy=machine["id"] in (GHOST, BROKEN))
    primary = replace(primary, plan=validate_network_environment(document))
    return NetworkPolicy((primary, separate)), primary


def outage_policy(primary, separate, *, proxy, shaped=False):
    document = primary.plan.settings()
    document["version"] = 4
    for machine in document["machines"]:
        selected = machine["id"] == (SLOW if shaped else GHOST)
        machine.update(rate_bps=None, http_proxy=selected and proxy,
                       http_outage={"first": 2, "count": 1} if selected else None)
        if selected and shaped:
            # This seed drops only the second of the first seven dev-worker writes.
            machine["world"]["network"].update(latency_ms=0, loss_seed=52)
    primary = replace(primary, plan=validate_network_environment(document))
    return NetworkPolicy((primary, separate)), primary


def proxy_reply(status):
    line = {200: b"200 OK", 503: b"503 Service Unavailable"}[status]
    return (b"HTTP/1.1 " + line + b"\r\nVia: 1.1 chameleon\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 18\r\nConnection: close\r\n\r\nChameleon fixture\n")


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

    def test_proxy_is_selected_by_machine_and_group_before_reading_the_request(self):
        policy, primary = proxy_policy(self.primary, self.separate)
        self.assertEqual((HTTP_PORT, HTTP_PROXY_PORT), (8080, 3128))
        for machine, status in ((GHOST, 200), (BROKEN, 503)):
            with self.subTest(machine=machine):
                proxy = ingress_for(primary, machine, HTTP_FRONTEND, "tcp", HTTP_PROXY_PORT)
                exchange = respond_to_network_service(policy, proxy, PROXY_REQUEST)
                self.assertEqual(exchange.reply, proxy_reply(status))
                self.assertEqual(exchange.decision.source.instance_id, primary.instance_id)
                self.assertEqual(exchange.decision.environment_sha256, primary.plan.sha256)
                self.assertIsNone(policy.decide(replace(proxy, destination_port=HTTP_PORT)))
                self.assertIsNone(policy.decide(replace(proxy, protocol="udp")))
                direct = ingress_for(self.separate, machine, HTTP_FRONTEND, "tcp", HTTP_PORT)
                self.assertEqual(direct.source_address, proxy.source_address)
                self.assertIsNone(policy.decide(replace(direct, destination_port=HTTP_PROXY_PORT)))
                self.assertIsNone(respond_to_network_service(policy, direct, PROXY_REQUEST))
                ordinary = respond_to_network_service(policy, direct, HTTP_REQUEST)
                verify_http_readiness_reply(ordinary.reply, expected_status=status)
                self.assertNotIn(b"Via:", ordinary.reply)
        # A different machine on the same segment still uses direct HTTP.
        direct = ingress_for(primary, SLOW, HTTP_FRONTEND, "tcp", HTTP_PORT)
        self.assertIsNone(policy.decide(replace(direct, destination_port=HTTP_PROXY_PORT)))
        verify_http_readiness_reply(respond_to_network_service(policy, direct, HTTP_REQUEST).reply, expected_status=200)

    def test_proxy_accepts_only_the_exact_absolute_fixture_request(self):
        policy, primary = proxy_policy(self.primary, self.separate)
        ingress = ingress_for(primary, GHOST, HTTP_FRONTEND, "tcp", HTTP_PROXY_PORT)
        decision = policy.decide(ingress)
        for boundary in (1, 10, len(PROXY_REQUEST) - 1):
            self.assertEqual(classify_tcp_service_request(decision, PROXY_REQUEST[:boundary]), ("more", None))
        self.assertEqual(classify_tcp_service_request(decision, PROXY_REQUEST), ("complete", proxy_reply(200)))
        for request in (
            HTTP_REQUEST, b"CONNECT fixture.test:443 HTTP/1.1\r\nHost: fixture.test\r\n\r\n",
            PROXY_REQUEST.replace(b"http://", b"https://"),
            PROXY_REQUEST.replace(b"//fixture.test", b"//other.invalid"),
            PROXY_REQUEST.replace(b"//fixture.test", b"//fixture.test:80"),
            PROXY_REQUEST.replace(b"Host: fixture.test", b"Host: other.invalid"),
            PROXY_REQUEST.replace(b"Host:", b"host:"),
            PROXY_REQUEST.replace(b"/fixture HTTP", b"/fixture?x HTTP"),
            PROXY_REQUEST.replace(b"Connection:", b"X-Test: 1\r\nConnection:"),
            PROXY_REQUEST + b"x", PROXY_REQUEST * 2, b"x" * (MAX_HTTP_REQUEST_BYTES + 1),
        ):
            with self.subTest(request=request[:100]):
                self.assertIsNone(respond_to_network_service(policy, ingress, request))
                self.assertEqual(classify_tcp_service_request(decision, request), ("invalid", None))

    def test_stateless_dispatch_cannot_bypass_an_http_outage(self):
        for proxy, port, request in ((False, HTTP_PORT, HTTP_REQUEST), (True, HTTP_PROXY_PORT, PROXY_REQUEST)):
            with self.subTest(proxy=proxy):
                policy, primary = outage_policy(self.primary, self.separate, proxy=proxy)
                ingress = ingress_for(primary, GHOST, HTTP_FRONTEND, "tcp", port)
                decision = policy.decide(ingress)
                self.assertIsNotNone(decision)
                self.assertIsNone(respond_to_network_service(policy, ingress, request))
                self.assertEqual(classify_tcp_service_request(decision, request), ("invalid", None))
                self.assertEqual(classify_tcp_service_request(decision, request[:-1]), ("invalid", None))
                for ordinal in (True, 0, -1, 2.0, "2"):
                    self.assertEqual(classify_tcp_service_request(decision, request, http_ordinal=ordinal),
                                     ("invalid", None))
                client, adapter = socket.socketpair()
                with client, adapter:
                    client.settimeout(2)
                    adapter.settimeout(2)
                    client.sendall(request)
                    self.assertIsNone(serve_network_service(policy, ingress, adapter))
                    self.assertEqual(receive_exact(adapter, len(request)), request)
                    adapter.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
                dns = ingress_for(primary, GHOST, DNS_FRONTEND, "udp", DNS_PORT)
                self._assert_dns_a(respond_to_network_service(policy, dns, DNS_QUERY).reply, HTTP_FRONTEND)
                direct = ingress_for(self.separate, GHOST, HTTP_FRONTEND, "tcp", HTTP_PORT)
                verify_http_readiness_reply(respond_to_network_service(policy, direct, HTTP_REQUEST).reply,
                                            expected_status=200)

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
