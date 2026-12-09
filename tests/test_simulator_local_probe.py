# SPDX-License-Identifier: GPL-3.0-or-later

import socket
import sys
import unittest
from errno import ECONNREFUSED
from pathlib import Path
from struct import pack
from time import monotonic
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from chameleon import simulator_local_probe as probe
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.route_netlink import RouteNetlinkError
from chameleon.simulation import HTTP_BODY, SIMULATOR_ADDRESS
from chameleon.simulator_dns import build_dns_readiness_query
from chameleon.simulator_http import HTTP_REPLY_LIMIT, build_http_readiness_request
from chameleon.simulator_readiness import SimulatorReadinessError, decode_simulator_readiness
from chameleon.worlds import load_world


ZONE = b"\x07fixture\x04test\x00\x00\x01\x00\x01"
IP = "192.0.2.2"
REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n" + HTTP_BODY.encode("ascii")
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def dns_reply(transaction):
    return pack("!6H", transaction, 0x8400, 1, 1, 0, 0) + ZONE + pack("!HHHIH4B", 0xC00C, 1, 1, 30, 4, 192, 0, 2, 2)


class LocalSimulatorProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.world = load_world(EXAMPLES / "ghost-internet.v1.json")
        identity = NetworkNamespaceIdentity(boot_id="01234567-89ab-4cde-8f01-23456789abcd", device=7, inode=42)
        self.pinned = PinnedNetworkNamespace(0, 1, identity)
        self.enterContext(patch.object(self.pinned, "recheck"))
        self.enterContext(patch.object(probe, "sys", SimpleNamespace(platform="linux")))
        self.loopback = self.enterContext(patch.object(probe, "_loopback_index", return_value=1))
        self.routes = self.enterContext(patch.object(probe, "require_simulator_local_route"))
        self.socket_factory = self.enterContext(patch.object(probe.socket, "socket"))
        self.enterContext(patch.object(probe, "os", SimpleNamespace(fstat=lambda _: SimpleNamespace(st_uid=123))))

    def client(self, local_port, service_port, *chunks):
        client = MagicMock()
        client.__enter__.return_value = client
        client.getsockname.return_value = (IP, local_port)
        client.getpeername.return_value = (IP, service_port)
        client.recv.side_effect = chunks
        return client

    def test_probes_fixed_local_endpoints_and_retains_actual_protocol_replies(self):
        udp_reply, tcp_reply = dns_reply(100), dns_reply(101)
        udp = self.client(45001, 53, udp_reply)
        tcp = self.client(45002, 53, b"\0", bytes([len(tcp_reply)]), tcp_reply[:4], tcp_reply[4:])
        http = self.client(45003, 8080, REPLY[:-1], REPLY[-1:], b"")
        self.socket_factory.side_effect = [udp, tcp, http]
        with patch.object(probe, "randbits", return_value=100):
            raw = probe.probe_local_simulator(self.world, pinned=self.pinned, operator_authorized=True)
        record = decode_simulator_readiness(raw, world=self.world)
        self.assertEqual((record.dns_udp.raw, record.dns_tcp.raw, record.http), (udp_reply, tcp_reply, REPLY))
        self.assertEqual(self.socket_factory.call_args_list, [
            call(socket.AF_INET, socket.SOCK_DGRAM), call(socket.AF_INET, socket.SOCK_STREAM),
            call(socket.AF_INET, socket.SOCK_STREAM),
        ])
        self.assertEqual(self.routes.call_args_list, [
            call(loopback=1, protocol=socket.IPPROTO_UDP, source_port=45001, port=53, uid=123),
            call(loopback=1, protocol=socket.IPPROTO_TCP, source_port=45002, port=53, uid=123),
            call(loopback=1, protocol=socket.IPPROTO_TCP, source_port=45003, port=8080, uid=123),
        ])
        for client, port in ((udp, 53), (tcp, 53), (http, 8080)):
            client.bind.assert_called_once_with((SIMULATOR_ADDRESS, 0))
            client.connect.assert_called_once_with((SIMULATOR_ADDRESS, port))
            client.__exit__.assert_called_once()
        udp.sendall.assert_called_once_with(build_dns_readiness_query(100))
        question = build_dns_readiness_query(101)
        tcp.sendall.assert_called_once_with(pack("!H", len(question)) + question)
        http.sendall.assert_called_once_with(build_http_readiness_request())

    def test_route_denial_precedes_any_connection_or_payload(self):
        client = self.client(45001, 53)
        self.socket_factory.return_value = client
        self.routes.side_effect = RouteNetlinkError("kernel denied the local path")
        with self.assertRaisesRegex(SimulatorReadinessError, "local transport"):
            probe.probe_local_simulator(self.world, pinned=self.pinned, operator_authorized=True)
        client.connect.assert_not_called()
        client.sendall.assert_not_called()
        client.__exit__.assert_called_once()

    def test_only_refusal_is_reported_as_a_retryable_endpoint(self):
        client = self.client(45001, 53)
        self.socket_factory.return_value = client
        client.connect.side_effect = ConnectionRefusedError(ECONNREFUSED, "starting")
        with self.assertRaisesRegex(probe.SimulatorLocalUnready, "has not opened"):
            probe.probe_local_simulator(self.world, pinned=self.pinned, operator_authorized=True)
        client.sendall.assert_not_called()
        client.connect.side_effect = TimeoutError
        with self.assertRaises(SimulatorReadinessError) as caught:
            probe.probe_local_simulator(self.world, pinned=self.pinned, operator_authorized=True)
        self.assertNotIsInstance(caught.exception, probe.SimulatorLocalUnready)

    def test_expired_caller_deadline_prevents_route_and_socket_access(self):
        with self.assertRaisesRegex(SimulatorReadinessError, "local transport"):
            probe.probe_local_simulator(
                self.world, pinned=self.pinned, operator_authorized=True, deadline=monotonic() - 1,
            )
        self.loopback.assert_not_called()
        self.socket_factory.assert_not_called()

    def test_unauthorized_or_wrong_loopback_cannot_open_a_connection(self):
        for authorized in (False, 1):
            with self.subTest(authorized=authorized), self.assertRaisesRegex(SimulatorReadinessError, "authorization"):
                probe.probe_local_simulator(self.world, pinned=self.pinned, operator_authorized=authorized)
        self.socket_factory.assert_not_called()
        client = self.client(45001, 53)
        self.socket_factory.return_value = client
        self.loopback.side_effect = [1, 2]
        with self.assertRaisesRegex(SimulatorReadinessError, "differs from enrollment"):
            probe.probe_local_simulator(self.world, pinned=self.pinned, operator_authorized=True)
        self.routes.assert_not_called()
        client.connect.assert_not_called()

    def test_http_overflow_and_expired_budget_stop_the_exchange(self):
        client = MagicMock()
        client.recv.return_value = b"x" * (HTTP_REPLY_LIMIT + 1)
        with self.assertRaisesRegex(SimulatorReadinessError, "byte limit"):
            probe._exchange_http(client, monotonic() + 1)
        client.recv.assert_called_once_with(HTTP_REPLY_LIMIT + 1)
        client.reset_mock()
        with self.assertRaises(TimeoutError):
            probe._exchange_http(client, monotonic() - 1)
        client.sendall.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "requires native Unix socket pairs")
class SocketStreamTests(unittest.TestCase):
    def test_dns_tcp_reads_one_declared_record_over_an_owned_socket_pair(self):
        raw = dns_reply(400)
        client, server = socket.socketpair(socket.AF_UNIX)
        with client, server:
            server.sendall(pack("!H", len(raw)) + raw)
            reply = probe._exchange_dns(client, 400, stream=True, deadline=monotonic() + 1)
            self.assertEqual(reply.raw, raw)
            query = build_dns_readiness_query(400)
            self.assertEqual(probe._read_exact(server, len(query) + 2, monotonic() + 1), pack("!H", len(query)) + query)

    def test_dns_tcp_rejects_truncated_payload_and_overlong_declared_size(self):
        for prefix in (pack("!H", 512) + b"x", pack("!H", 513)):
            client, server = socket.socketpair(socket.AF_UNIX)
            with client, server, self.subTest(prefix=prefix):
                server.sendall(prefix)
                server.shutdown(socket.SHUT_WR)
                with self.assertRaisesRegex(SimulatorReadinessError, "length|bounds"):
                    probe._exchange_dns(client, 400, stream=True, deadline=monotonic() + 1)

    def test_http_reads_until_peer_eof_over_an_owned_socket_pair(self):
        client, server = socket.socketpair(socket.AF_UNIX)
        with client, server:
            server.sendall(REPLY)
            server.shutdown(socket.SHUT_WR)
            self.assertEqual(probe._exchange_http(client, monotonic() + 1), REPLY)
            request = build_http_readiness_request()
            self.assertEqual(probe._read_exact(server, len(request), monotonic() + 1), request)
