# SPDX-License-Identifier: GPL-3.0-or-later

import json
import struct
import unittest
from dataclasses import replace
from hashlib import sha256
from ipaddress import IPv4Address
from unittest.mock import patch

from chameleon.dns_frontend_probe_console import encode_dns_frontend_result
from chameleon.dns_frontend_probe_enrollment import compile_dns_frontend_probe
from chameleon.dns_frontend_probe_evidence import (
    DnsFrontendProbeEvidenceError, replay_dns_frontend_broker_trace, verify_dns_frontend_probe_capture,
)
from chameleon.ethernet_broker_format import ROW_HEADER, ROW_MAGIC
from chameleon.evidence_manifest import canonical_json
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_dns_port import respond_to_dns_frame
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_policy import NetworkPolicy
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.scoped_route_probe_console import expected_scoped_route_readiness
from test_network_dns_port import arp_request, checksum, udp_pseudo_header
from test_network_environment import machine


FRONTEND = "192.0.2.53"


def _dns_frame(probe, port, *, source_port=None, payload=None):
    source = IPv4Address(probe.local_address).packed
    destination = IPv4Address(probe.frontend_address).packed
    payload = probe.query if payload is None else payload
    udp = struct.pack("!HHHH", source_port or probe.source_port, 53, 8 + len(payload), 0) + payload
    integrity = checksum(udp_pseudo_header(source, destination, len(udp)) + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", integrity) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0, source, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return (port.frontend_mac + port.guest_mac + b"\x08\x00" + ip + udp).ljust(60, b"\0")


def _broker_rows(raw):
    offset = 0
    while offset < len(raw):
        _, metadata_size, ingress_size, egress_size = ROW_HEADER.unpack_from(raw, offset)
        end = offset + ROW_HEADER.size + metadata_size + ingress_size + egress_size
        yield raw[offset:end]
        offset = end


def _broker_row_metadata(row, transform):
    magic, metadata_size, ingress_size, egress_size = ROW_HEADER.unpack_from(row)
    data_start = ROW_HEADER.size + metadata_size
    metadata = transform(row[ROW_HEADER.size:data_start])
    return ROW_HEADER.pack(magic, len(metadata), ingress_size, egress_size) + metadata + row[data_start:]


class DnsFrontendProbeEvidenceTests(unittest.TestCase):
    def setUp(self):
        settings = {
            "version": 1, "name": "shared-dns-study", "networks": [{"id": "study", "subnet": "192.0.2.0/24"}],
            "machines": [machine("a-client", "study", "192.0.2.10", "custom", "fixture-dns", None),
                         machine("b-client", "study", "192.0.2.11", "custom", "fixture-dns", None)],
            "services": [{"id": "fixture-dns", "kind": "dns", "frontends": [{"network": "study", "address": FRONTEND}]}],
            "allow": [],
        }
        for record, response in zip(settings["machines"], ("address", "nxdomain"), strict=True):
            record["world"]["network"].update(dns={"mode": "simulated", "response": response}, http={"enabled": False},
                                              latency_ms=0, packet_loss_percent=0)
        plan = validate_network_environment(settings)
        attachments = tuple(NetworkAttachment(item["id"], "study", "lab-adapter", "lab-segment", item["id"], "boot-1")
                            for item in settings["machines"])
        self.environment = NetworkEnvironmentBindings("study-1", plan, attachments)
        self.ports = tuple(EthernetPort("study-1", item, bytes((2, 0, 0, 0, 0, index)), bytes.fromhex("020000000053"))
                           for index, item in enumerate(attachments, 1))
        self.policy = NetworkPolicy((self.environment,))
        self.consoles = {}
        self.probes = []
        captures = []
        for index, port in enumerate(self.ports):
            machine_id, mac = port.attachment.machine_id, port.guest_mac.hex(":")
            routes = compile_scoped_guest_routes(plan, machine_id, mac)
            probe = compile_dns_frontend_probe(plan, machine_id, mac, instance_id=self.environment.instance_id)
            self.probes.append(probe)
            self.consoles[port] = expected_scoped_route_readiness(routes) + encode_dns_frontend_result(probe, probe.expected_reply)
            arp = arp_request(source=probe.local_address, target=FRONTEND, source_mac=port.guest_mac,
                              sender_mac=port.guest_mac)
            captures.append(EthernetPortCapture(
                port, (self.exchange(port, arp), self.exchange(port, _dns_frame(probe, port))), True,
                (100 + index, 150 + index),
            ))
        self.capture = EthernetServiceResult("study-1", "ports-closed", None, tuple(reversed(captures)), False,
                                             100, 200, plan.sha256)

    def exchange(self, port, frame):
        value = respond_to_dns_frame(self.policy, port, frame)
        delivery = EthernetDelivery(port, port, value.decision, value.kind, value.frame) if value is not None else None
        return EthernetExchange(port, frame, delivery)

    def verify(self, *, capture=None, ports=None, consoles=None):
        return verify_dns_frontend_probe_capture(
            self.environment, ports=self.ports if ports is None else ports,
            consoles=self.consoles if consoles is None else consoles,
            capture=self.capture if capture is None else capture,
        )

    def with_port_capture(self, **changes):
        left, right = self.capture.captures
        return replace(self.capture, captures=(replace(left, **changes), right))

    def replay(self, trace, *, start=100, end=200, consoles=None):
        return replay_dns_frontend_broker_trace(
            self.environment, ports=self.ports, consoles=self.consoles if consoles is None else consoles,
            broker_trace=trace, window_start_ns=start, window_end_ns=end,
        )

    def test_contrasting_replies_bind_original_broker_rows_and_console_payloads(self):
        report = self.verify()
        self.assertEqual((report.instance_id, report.environment_sha256, report.window_start_ns, report.window_end_ns),
                         ("study-1", self.environment.plan.sha256, 100, 200))
        self.assertEqual(report.broker_sha256, sha256(report.broker_trace).hexdigest())
        self.assertEqual([(row.machine_id, row.response) for row in report.exchanges],
                         [("a-client", "address"), ("b-client", "nxdomain")])
        reversed_capture = replace(self.capture, captures=tuple(reversed(self.capture.captures)))
        self.assertEqual(self.verify(capture=reversed_capture, ports=tuple(reversed(self.ports))), report)
        for index, (row, probe) in enumerate(zip(report.exchanges, self.probes, strict=True)):
            original = self.capture.captures[1 - index].exchanges[-1]
            raw = report.broker_trace[row.offset:row.offset + row.length]
            magic, metadata_size, ingress_size, egress_size = ROW_HEADER.unpack_from(raw)
            position = ROW_HEADER.size + metadata_size
            metadata = json.loads(raw[ROW_HEADER.size:position])
            self.assertEqual((magic, metadata["completed_ns"], metadata["port_sequence"]), (ROW_MAGIC, 150 + index, 2))
            self.assertEqual(metadata["payload"]["ingress_machine"], row.machine_id)
            self.assertEqual(metadata["payload"]["egress_machine"], row.machine_id)
            self.assertEqual(raw[position:position + ingress_size], original.ingress_frame)
            self.assertEqual(raw[position + ingress_size:], original.delivery.frame)
            self.assertEqual(egress_size, len(original.delivery.frame))
            self.assertEqual((row.ingress_sha256, row.egress_sha256),
                             (sha256(original.ingress_frame).hexdigest(), sha256(original.delivery.frame).hexdigest()))
            self.assertEqual((row.console.query, row.console.reply), (probe.query, probe.expected_reply))
            self.assertGreater(row.console.result.length, 0)

    def test_refuses_incomplete_or_foreign_capture_and_bad_clock(self):
        port, other = self.ports
        stale = replace(port, attachment=replace(port.attachment, generation="old-boot"))
        for capture in (
            replace(self.capture, reason="deadline"), replace(self.capture, cleanup_failed=True),
            replace(self.capture, instance_id="other-study"), replace(self.capture, environment_sha256="0" * 64),
            replace(self.capture, window_start_ns=True), self.with_port_capture(eof=False),
            self.with_port_capture(completed_ns=(101, 200)), self.with_port_capture(completed_ns=(151, 150)),
        ):
            with self.subTest(capture=capture):
                with self.assertRaises(DnsFrontendProbeEvidenceError):
                    self.verify(capture=capture)
        with self.assertRaises(DnsFrontendProbeEvidenceError):
            self.verify(ports=(stale, other))
        with self.assertRaises(DnsFrontendProbeEvidenceError):
            self.verify(consoles={port: self.consoles[other], other: self.consoles[port]})

    def test_refuses_wrong_same_port_datagrams_and_changed_reply_bytes(self):
        target, = self.capture.captures[:1]
        arp, query = target.exchanges
        probe = self.probes[1]
        wrong_port = 12344 if probe.source_port != 12344 else 12345
        wrong_transaction = bytes((probe.query[0] ^ 1,)) + probe.query[1:]
        altered_reply = query.delivery.frame[:-1] + bytes((query.delivery.frame[-1] ^ 1,))
        for changed in (
            self.exchange(target.port, _dns_frame(probe, target.port, source_port=wrong_port)),
            self.exchange(target.port, _dns_frame(probe, target.port, payload=wrong_transaction)),
            self.exchange(target.port, b"\x00" * 60),
            replace(query, delivery=replace(query.delivery, egress=self.ports[0])),
            replace(query, delivery=replace(query.delivery, frame=altered_reply)),
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(DnsFrontendProbeEvidenceError):
                    self.verify(capture=self.with_port_capture(exchanges=(arp, changed)))

    def test_refuses_missing_dns_duplicate_dns_and_neighbor_discovery_after_fixture(self):
        arp, query = self.capture.captures[0].exchanges
        for sequence in ((arp,), (arp, query, query), (arp, query, arp), (arp,) * 9 + (query,)):
            with self.subTest(size=len(sequence)):
                with self.assertRaises(DnsFrontendProbeEvidenceError):
                    self.verify(capture=self.with_port_capture(exchanges=sequence,
                                                               completed_ns=tuple(range(120, 120 + len(sequence)))))

    def test_retained_trace_is_bounded(self):
        with patch("chameleon.dns_frontend_probe_evidence.MAX_DNS_FRONTEND_BROKER_BYTES", 64):
            with self.assertRaisesRegex(DnsFrontendProbeEvidenceError, "trace exceeds"):
                self.verify()

    def test_offline_replay_matches_original_trace_locators_and_first_arp_time(self):
        original = self.verify()
        self.assertEqual(original.first_completed_ns, 100)
        self.assertLess(original.first_completed_ns, original.exchanges[0].completed_ns)
        self.assertEqual(self.replay(original.broker_trace), original)

    def test_offline_replay_refuses_corrupt_framing_and_unmatched_write(self):
        trace = self.verify().broker_trace
        rows = tuple(_broker_rows(trace))
        first = rows[0]
        magic, metadata_size, ingress_size, egress_size = ROW_HEADER.unpack_from(first)
        cases = {
            "missing rows": b"".join(rows[:2]),
            "trailing data": trace + b"\x00",
            "truncated egress": trace[:-1],
            "altered write": trace[:-1] + bytes((trace[-1] ^ 1,)),
            "wrong magic": b"CHE0" + trace[4:],
            "truncated header": trace[:ROW_HEADER.size - 1],
            "zero egress": ROW_HEADER.pack(magic, metadata_size, ingress_size, 0) + first[ROW_HEADER.size:-egress_size]
                          + b"".join(rows[1:]),
        }
        for label, raw in cases.items():
            with self.subTest(label=label), self.assertRaises(DnsFrontendProbeEvidenceError):
                self.replay(raw)
        with patch("chameleon.dns_frontend_probe_evidence.MAX_DNS_FRONTEND_BROKER_BYTES", len(trace) - 1):
            with self.assertRaisesRegex(DnsFrontendProbeEvidenceError, "byte limit"):
                self.replay(trace)

    def test_offline_replay_requires_canonical_order_and_metadata(self):
        trace = self.verify().broker_trace
        first, second, *rest = _broker_rows(trace)
        reordered = second + first + b"".join(rest)
        with self.assertRaisesRegex(DnsFrontendProbeEvidenceError, "canonical replay"):
            self.replay(reordered)
        rewrites = {
            "unknown metadata": lambda raw: canonical_json(json.loads(raw) | {"eof": True}),
            "duplicate metadata": lambda raw: b'{"completed_ns":100,' + raw[1:],
            "noncanonical JSON": lambda raw: raw + b" ",
            "false row sequence": lambda raw: canonical_json(json.loads(raw) | {"port_sequence": True}),
            "sequence gap": lambda raw: canonical_json(json.loads(raw) | {"port_sequence": 2}),
            "float timestamp": lambda raw: canonical_json(json.loads(raw) | {"completed_ns": 100.0}),
            "foreign instance": lambda raw: raw.replace(b'"study-1"', b'"study-2"'),
            "foreign destination": lambda raw: raw.replace(b'"egress_machine":"a-client"', b'"egress_machine":"b-client"'),
            "foreign origin": lambda raw: raw.replace(b'"ingress_machine":"a-client"', b'"ingress_machine":"b-client"'),
        }
        for label, rewrite in rewrites.items():
            with self.subTest(label=label), self.assertRaises(DnsFrontendProbeEvidenceError):
                self.replay(_broker_row_metadata(first, rewrite) + second + b"".join(rest))

    def test_offline_replay_requires_valid_window_and_independent_console(self):
        trace = self.verify().broker_trace
        for start, end in ((False, 200), (101, 200), (100, 151), (100, 1 << 64)):
            with self.subTest(start=start, end=end), self.assertRaises(DnsFrontendProbeEvidenceError):
                self.replay(trace, start=start, end=end)
        left, right = self.ports
        with self.assertRaises(DnsFrontendProbeEvidenceError):
            self.replay(trace, consoles={left: self.consoles[right], right: self.consoles[left]})
