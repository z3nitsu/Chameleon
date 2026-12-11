# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise a captured isolation matrix with rebound ports and ordinary IPv4 headers."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import socket
import sys
from threading import Event
from time import monotonic
import unittest

from chameleon.broker_isolation import _exercise
from chameleon.broker_isolation_capture import verify_isolation_broker_capture
from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.controller import Budget
from chameleon.evidence import EvidenceError
from chameleon.local_ethernet import open_local_ethernet_environments, serve_local_ethernet_environments
from chameleon.network_frames import UdpFrame, _checksum, _encode_udp_frame, decode_network_frame
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult


def _ipv4_header(frame, *, identification, ttl, dont_fragment):
    ip = bytearray(frame[14:34])
    ip[4:6] = identification.to_bytes(2, "big")
    ip[6:8] = b"\x40\x00" if dont_fragment else b"\x00\x00"
    ip[8] = ttl
    ip[10:12] = b"\x00\x00"
    ip[10:12] = _checksum(bytes(ip)).to_bytes(2, "big")
    return frame[:14] + bytes(ip) + frame[34:]


def _rebound_fixtures():
    fixtures = []
    for fixture in isolation_fixture():
        rebound_ports = {}
        for index, port in enumerate(fixture.ports, 1):
            attachment = replace(port.attachment, adapter_id="stream-test", segment_id=f"capture-{port.attachment.segment_id}",
                                 port_id=f"slot-{index}", generation=f"fixture-{fixture.binding.instance_id}-{index}")
            rebound_ports[port] = replace(port, attachment=attachment, guest_mac=bytes((2, 12, 0, 0, 0, index)),
                                          frontend_mac=bytes((2, 24, 0, 0, 0, index)))
        ports = tuple(rebound_ports.values())
        cases = []
        for index, case in enumerate(fixture.cases, 1):
            ingress = rebound_ports[case.ingress]
            wire = decode_network_frame(case.frame)
            assert isinstance(wire, UdpFrame)
            frame = _encode_udp_frame(replace(wire, source_mac=ingress.guest_mac, destination_mac=ingress.frontend_mac))
            frame = _ipv4_header(frame, identification=2500 + index, ttl=48 + index, dont_fragment=(index % 2 == 0))
            cases.append(replace(case, ingress=ingress, egress=rebound_ports.get(case.egress), frame=frame))
        binding = replace(fixture.binding, attachments=tuple(port.attachment for port in ports))
        fixtures.append(replace(fixture, binding=binding, ports=ports, cases=tuple(cases)))
    return tuple(fixtures)


def _capture(fixture):
    rows = {port: [] for port in fixture.ports}
    router = EthernetPeerRouter(fixture.binding, fixture.ports)
    for case in fixture.cases:
        reply = router.route(case.ingress, case.frame)
        delivery = None if reply is None else EthernetDelivery(case.ingress, reply.egress, reply.decision, reply.kind, reply.frame)
        rows[case.ingress].append(EthernetExchange(case.ingress, case.frame, delivery))
    return EthernetServiceResult(
        fixture.binding.instance_id, "ports-closed", None,
        tuple(EthernetPortCapture(port, tuple(exchanges), True, tuple(range(20, 20 + len(exchanges))))
              for port, exchanges in rows.items()),
        False, 10, 100, fixture.binding.plan.sha256,
    )


class BrokerIsolationCaptureTests(unittest.TestCase):
    def setUp(self):
        self.fixtures = _rebound_fixtures()
        self.groups = tuple((fixture.binding, fixture.ports) for fixture in self.fixtures)
        self.left, self.right = tuple(_capture(fixture) for fixture in self.fixtures)
        self.sender = self.left.captures[0]

    def _refuse_sender(self, sender):
        changed = replace(self.left, captures=(sender, *self.left.captures[1:]))
        with self.assertRaises(EvidenceError):
            verify_isolation_broker_capture(self.groups, (changed, self.right))

    def _refuse_denied(self, **changes):
        before, denied, *remaining = self.sender.exchanges
        changed = (before, replace(denied, **changes), *remaining)
        self._refuse_sender(replace(self.sender, exchanges=changed))

    def test_uses_rebound_ports_and_accepts_valid_noncanonical_wire_headers(self):
        self.assertEqual(verify_isolation_broker_capture(self.groups, (self.left, self.right)), (10, 100))
        reordered = tuple((binding, tuple(reversed(ports))) for binding, ports in reversed(self.groups))
        self.assertEqual(verify_isolation_broker_capture(reordered, (self.right, self.left)), (10, 100))

    def test_invalid_frames_are_not_evidence_of_denial(self):
        frame = self.sender.exchanges[1].ingress_frame
        self.assertIsInstance(decode_network_frame(frame), UdpFrame)
        for name, invalid in (
            ("ipv4 checksum", frame[:24] + bytes([frame[24] ^ 1]) + frame[25:]),
            ("udp checksum", frame[:40] + bytes([frame[40] ^ 1]) + frame[41:]),
            ("wrong frontend MAC", self.right.captures[1].port.frontend_mac + frame[6:]),
            ("zero TTL", _ipv4_header(frame, identification=13, ttl=0, dont_fragment=True)),
            ("exhausted TTL", _ipv4_header(frame, identification=13, ttl=1, dont_fragment=True)),
            ("truncation", frame[:32]),
        ):
            with self.subTest(name=name):
                self._refuse_denied(ingress_frame=invalid)

    def test_requires_each_denied_ingress_and_no_extra_writes(self):
        before, denied, *remaining = self.sender.exchanges
        self._refuse_sender(replace(self.sender, exchanges=(before, *remaining), completed_ns=self.sender.completed_ns[1:]))
        self._refuse_sender(replace(self.sender, exchanges=(before, denied, denied, *remaining),
                                    completed_ns=(*self.sender.completed_ns, self.sender.completed_ns[-1])))
        self.assertIsNotNone(before.delivery)
        self._refuse_denied(delivery=before.delivery)
        foreign_port = self.right.captures[2].port
        self._refuse_denied(delivery=replace(before.delivery, egress=foreign_port))
        escaped = replace(before, delivery=replace(before.delivery, egress=self.right.captures[1].port))
        self._refuse_sender(replace(self.sender, exchanges=(escaped, denied, *remaining)))

    def test_requires_complete_closure_and_the_original_generation(self):
        self._refuse_sender(replace(self.sender, eof=False))
        stale = replace(self.sender.port, attachment=replace(self.sender.port.attachment, generation="stale"))
        self._refuse_sender(replace(self.sender, port=stale))


@unittest.skipUnless(sys.platform == "linux" and hasattr(socket, "AF_UNIX"), "Requires six private Linux Unix socketpairs")
class BrokerIsolationStreamCaptureTests(unittest.TestCase):
    def test_six_private_ports_have_only_enrolled_writes_through_eof(self):
        fixtures = _rebound_fixtures()
        groups = tuple((fixture.binding, fixture.ports) for fixture in fixtures)
        cancellation = Event()
        with open_local_ethernet_environments(groups) as (runtimes, peers), ThreadPoolExecutor(max_workers=1) as pool:
            self.assertEqual(len(peers), 6)
            budget = Budget("isolation-capture", monotonic() + 10, cancellation)
            future = pool.submit(serve_local_ethernet_environments, runtimes, budget=budget,
                                 max_ports=6, max_frames_per_port=8)
            try:
                received = _exercise(fixtures, peers, budget.deadline)
                results = future.result(timeout=max(0, budget.deadline - monotonic()))
            finally:
                cancellation.set()

        self.assertEqual(verify_isolation_broker_capture(groups, results), (results[0].window_start_ns, results[0].window_end_ns))
        for fixture, result in zip(fixtures, results, strict=True):
            self.assertEqual(result.reason, "ports-closed")
            captures = {capture.port: capture for capture in result.captures}
            expected_reads = {port: [] for port in fixture.ports}
            indexes = dict.fromkeys(fixture.ports, 0)
            for case in fixture.cases:
                capture = captures[case.ingress]
                self.assertIs(capture.eof, True)
                exchange = capture.exchanges[indexes[case.ingress]]
                indexes[case.ingress] += 1
                self.assertEqual(exchange.ingress_frame, case.frame)
                if case.egress is None:
                    self.assertIsNone(exchange.delivery)
                    continue
                self.assertEqual(exchange.delivery.egress, case.egress)
                self.assertEqual(exchange.delivery.frame[22], case.frame[22] - 1)
                expected_reads[case.egress].append(exchange.delivery.frame.hex())
            for port in fixture.ports:
                self.assertEqual(received[port], expected_reads[port])


if __name__ == "__main__":
    unittest.main()
