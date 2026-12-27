# SPDX-License-Identifier: GPL-3.0-or-later
"""Check retained enterprise broker observations without a native VM."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.config import ConfigurationError, read_json_object
from chameleon.enterprise_demo_fixture import compile_enterprise_demo
from chameleon.evidence_manifest import canonical_json
from chameleon.network_environment import validate_network_environment
from chameleon.network_frames import (
    TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, UdpFrame, _encode_udp_frame, decode_network_frame, decode_tcp_frame,
    encode_tcp_reply, encode_udp_reply, route_tcp_frame,
)
from chameleon.network_service_wire import dns_reply, http_reply, http_response_bytes, proxy_response_bytes


_ROOT = Path(__file__).resolve().parents[1]
_TOPOLOGY = _ROOT / "examples" / "enterprise-network.v1.json"
_PROXY_TOPOLOGY = _ROOT / "examples" / "networks" / "enterprise-proxy.v3.json"
_SCOPE = "local-enterprise-network-demo"
_CLIENTS = [("workstation-a", "address", 200), ("workstation-b", "nxdomain", 503)]
_SERVER = "application-server"


def _packet_bytes(document):
    return canonical_json(document) + b"\n"


def _rows(exchanges):
    return [
        {"completed_ns": 11 + index, "ingress": ingress.hex(), "egress_machine": destination,
         "egress": None if reply is None else reply.hex()}
        for index, (ingress, destination, reply) in enumerate(exchanges)
    ]


def _client_capture(group, client, *, server_isn, peer_allowed):
    machine = client.port.attachment.machine_id
    frontend_mac = client.port.frontend_mac
    dns_query = client.dns_query()
    dns = decode_network_frame(dns_query)
    assert isinstance(dns, UdpFrame)
    response = dns_reply(dns.payload, response="address" if peer_allowed else "nxdomain",
                         answer_address=client.http_frontend if peer_allowed else None)
    assert response is not None
    dns_frame = encode_udp_reply(dns, response, frontend_mac=frontend_mac)

    http_open = client.http_syn()
    syn = decode_tcp_frame(http_open)
    assert syn is not None
    syn_ack = encode_tcp_reply(syn, frontend_mac=frontend_mac, sequence=server_isn,
                               acknowledgment=syn.sequence + 1, flags=TCP_SYN | TCP_ACK)
    http_get = client.http_request(server_isn)
    request = decode_tcp_frame(http_get)
    assert request is not None
    status = 200 if peer_allowed else 503
    if client.proxy:
        body = proxy_response_bytes(status)
    else:
        body = http_reply(request.payload, status_code=status, frontend_address=client.http_frontend)
    assert body is not None
    http_frame = encode_tcp_reply(request, frontend_mac=frontend_mac, sequence=server_isn + 1,
                                  acknowledgment=request.sequence + len(request.payload) + 1,
                                  flags=TCP_PSH | TCP_ACK | TCP_FIN, payload=body)
    http_ack = client.http_final_ack(server_isn, len(body))

    peer_syn = client.peer_syn(group.server_address)
    delivery = None
    if peer_allowed:
        delivery = route_tcp_frame(peer_syn, router_mac=group.server.frontend_mac, guest_mac=group.server.guest_mac)
        assert delivery is not None
    return {"machine_id": machine, "received": [frame.hex() for frame in (dns_frame, syn_ack, http_frame)],
            "exchanges": _rows(((dns_query, machine, dns_frame), (http_open, machine, syn_ack),
                               (http_get, machine, http_frame), (http_ack, None, None),
                               (peer_syn, _SERVER if peer_allowed else None, delivery)))}, delivery


def _offline_packet(*, proxy=False):
    plan = validate_network_environment(read_json_object(_PROXY_TOPOLOGY if proxy else _TOPOLOGY))
    instances = []
    for index, group in enumerate(compile_enterprise_demo(plan, instances=2)):
        first, second = group.clients
        allowed, delivery = _client_capture(group, first, server_isn=0x70000000 + index * 2, peer_allowed=True)
        denied, _ = _client_capture(group, second, server_isn=0x70000001 + index * 2, peer_allowed=False)
        assert delivery is not None
        instances.append({"instance_id": group.environment.instance_id, "ports": [
            allowed, denied, {"machine_id": _SERVER, "exchanges": [], "received": [delivery.hex()]},
        ]})
    return {"version": 2 if proxy else 1, "scope": _SCOPE, "topology": plan.settings(), "instance_count": len(instances),
            "window_start_ns": 10, "window_end_ns": 40, "instances": instances}


class EnterpriseDemoTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.packet = directory / "enterprise.json"

    def verify(self, raw, *, expected_digest=None, ok=True):
        self.packet.write_bytes(raw)
        args = ["network", "verify-enterprise-demo", str(self.packet)]
        if expected_digest is not None:
            args.extend(("--packet-sha256", expected_digest))
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(args)
        if ok:
            self.assertEqual((code, stderr.getvalue()), (0, ""), stderr.getvalue())
            return json.loads(stdout.getvalue())
        self.assertEqual((code, stdout.getvalue()), (1, ""))
        self.assertIs(json.loads(stderr.getvalue())["ok"], False)
        return None

    def assert_verified_report(self, report, raw, count, *, proxy=False):
        self.assertEqual(report["version"], 2 if proxy else 1)
        self.assertEqual((report["scope"], report["packet_sha256"], report["instance_count"]),
                         (_SCOPE, sha256(raw).hexdigest(), count))
        self.assertEqual([item["instance_id"] for item in report["instances"]],
                         [f"instance-{number:02d}" for number in range(1, count + 1)])
        for instance in report["instances"]:
            self.assertEqual(set(instance), {"instance_id", "clients", "peer_deliveries", "peer_denials"})
            expected = [{"machine_id": machine, "dns_response": dns, "http_status": status}
                        for machine, dns, status in _CLIENTS]
            if proxy:
                expected[0].update(http_proxy=True, http_port=3128)
                expected[1].update(http_proxy=False, http_port=8080)
                self.assertIs(instance["clients"][0]["http_proxy"], True)
                self.assertIs(instance["clients"][1]["http_proxy"], False)
            self.assertEqual(instance["clients"], expected)
            self.assertEqual((instance["peer_deliveries"], instance["peer_denials"]), (1, 1))

    def assert_proxy_routes(self, document):
        self.assertEqual((document["version"], document["topology"]["version"]), (2, 3))
        for instance in document["instances"]:
            for index, port in enumerate((3128, 8080)):
                workstation = instance["ports"][index]
                syn, request, ack = (decode_tcp_frame(bytes.fromhex(row["ingress"]))
                                     for row in workstation["exchanges"][1:4])
                response = decode_tcp_frame(bytes.fromhex(workstation["received"][2]))
                self.assertEqual((syn.destination_port, request.destination_port, ack.destination_port,
                                  response.source_port), (port,) * 4)
                if index == 0:
                    self.assertEqual(request.payload, b"GET http://fixture.test/fixture HTTP/1.1\r\n"
                                                      b"Host: fixture.test\r\nConnection: close\r\n\r\n")
                    self.assertTrue(response.payload.startswith(b"HTTP/1.1 200 OK\r\nVia: 1.1 chameleon\r\n"))
                else:
                    self.assertEqual(request.payload, b"GET /fixture HTTP/1.1\r\nHost: fixture.test:8080\r\n"
                                                      b"Connection: close\r\n\r\n")
                    self.assertTrue(response.payload.startswith(b"HTTP/1.1 503 Service Unavailable\r\n"))
                    self.assertNotIn(b"Via:", response.payload)

    def test_portable_cli_verifies_exact_input_and_checks_stale_pin(self):
        document = _offline_packet()
        raw = _packet_bytes(document)
        digest = sha256(raw).hexdigest()
        self.assertEqual(digest, "74ed9fd22249c227acfc03ed223ed3e0ba1efd4c233a38e55fb695046513a85a")
        report = self.verify(raw, expected_digest=digest)
        self.assert_verified_report(report, raw, 2)
        reformatted = json.dumps(document, indent=2).encode("ascii") + b"\n"
        self.assert_verified_report(self.verify(reformatted), reformatted, 2)
        self.verify(reformatted, expected_digest=digest, ok=False)
        self.verify(raw, expected_digest="0" * 64, ok=False)

    def test_proxy_enrollment_is_limited_to_workstations_that_issue_requests(self):
        topology = read_json_object(_PROXY_TOPOLOGY)
        for proxies in ({_SERVER}, {_SERVER, "workstation-a"}, {"workstation-b"}, {"workstation-a", "workstation-b"}):
            with self.subTest(proxies=proxies):
                for machine in topology["machines"]:
                    machine["http_proxy"] = machine["id"] in proxies
                plan = validate_network_environment(topology)
                if _SERVER in proxies:
                    with self.assertRaisesRegex(ConfigurationError, "Only workstations"):
                        compile_enterprise_demo(plan, instances=2)
                else:
                    for group in compile_enterprise_demo(plan, instances=2):
                        self.assertEqual(group.packet_version, 2)
                        for client in group.clients:
                            port = 3128 if client.port.attachment.machine_id in proxies else 8080
                            self.assertEqual(decode_tcp_frame(client.http_request(0)).destination_port, port)

    def test_proxy_roundtrip_keeps_the_other_workstation_direct(self):
        document = _offline_packet(proxy=True)
        plan = validate_network_environment(document["topology"])
        for group in compile_enterprise_demo(plan, instances=2):
            first, second = group.clients
            self.assertIs(first.proxy, True)
            self.assertIs(second.proxy, False)
            self.assertEqual((first.http_port, second.http_port), (3128, 8080))
        self.assert_proxy_routes(document)
        raw = _packet_bytes(document)
        report = self.verify(raw, expected_digest=sha256(raw).hexdigest())
        self.assert_verified_report(report, raw, 2, proxy=True)

    def test_rejects_reencoded_proxy_status_or_via_even_with_matching_receive(self):
        replies = {
            "wrong status": proxy_response_bytes(503),
            "missing Via": http_response_bytes(200),
            "wrong Via": proxy_response_bytes(200).replace(b"chameleon", b"alternate"),
        }
        for change, body in replies.items():
            with self.subTest(change=change):
                # Build both captures and the final ACK around the substituted reply.
                with patch(f"{__name__}.proxy_response_bytes", return_value=body):
                    document = _offline_packet(proxy=True)
                raw = _packet_bytes(document)
                self.verify(raw, expected_digest=sha256(raw).hexdigest(), ok=False)

    def test_proxy_rejects_wrong_workstation_or_instance(self):
        for change in ("destination", "workstation", "instance"):
            with self.subTest(change=change):
                document = _offline_packet(proxy=True)
                first, second = document["instances"]
                a, b, _ = first["ports"]
                if change == "destination":
                    a["exchanges"][2]["egress_machine"] = b["machine_id"]
                else:
                    other = b if change == "workstation" else second["ports"][0]
                    a["received"][2], other["received"][2] = other["received"][2], a["received"][2]
                self.verify(_packet_bytes(document), ok=False)

    def test_packet_version_and_observed_route_must_match_the_topology(self):
        direct, proxy = _offline_packet(), _offline_packet(proxy=True)
        for original, other in ((direct, proxy), (proxy, direct)):
            for field in ("version", "instances"):
                with self.subTest(version=original["version"], field=field):
                    document = {**original, field: other[field]}
                    self.verify(_packet_bytes(document), ok=False)
        for machine in proxy["topology"]["machines"]:
            machine["http_proxy"] = machine["id"] == "workstation-b"
        validate_network_environment(proxy["topology"])
        self.verify(_packet_bytes(proxy), ok=False)

    def test_refuses_crossed_streams_extra_receive_and_substituted_protocol(self):
        original = _offline_packet()

        def replace_protocol(document):
            row = document["instances"][0]["ports"][1]["exchanges"][-1]
            denied = decode_tcp_frame(bytes.fromhex(row["ingress"]))
            assert denied is not None
            row["ingress"] = _encode_udp_frame(UdpFrame(
                denied.source_mac, denied.destination_mac, denied.source_address, denied.destination_address,
                denied.source_port, denied.destination_port, b"fixed alternate transport",
            )).hex()

        def cross_instances(document):
            document["instances"][0]["ports"] = deepcopy(document["instances"][1]["ports"])

        def extra_receive(document):
            received = document["instances"][0]["ports"][0]["received"]
            received.append(received[0])

        def noncanonical_hex(document):
            row = document["instances"][0]["ports"][0]["exchanges"][0]
            row["ingress"] = row["ingress"].upper()

        for change in (cross_instances, extra_receive, replace_protocol, noncanonical_hex):
            with self.subTest(change=change.__name__):
                document = deepcopy(original)
                change(document)
                raw = _packet_bytes(document)
                self.verify(raw, expected_digest=sha256(raw).hexdigest(), ok=False)

    def test_rejects_duplicate_json_fields_in_pinned_bytes(self):
        raw = _packet_bytes(_offline_packet()).replace(b'"version":1', b'"version":1,"version":1', 1)
        self.verify(raw, expected_digest=sha256(raw).hexdigest(), ok=False)

    def test_a_shorter_broker_window_still_limits_each_exchange(self):
        document = _offline_packet()
        rows = document["instances"][0]["ports"][1]["exchanges"]
        rows[-1]["completed_ns"] = document["window_end_ns"]
        self.verify(_packet_bytes(document), ok=False)
        rows[-1]["completed_ns"] = rows[-2]["completed_ns"]
        self.verify(_packet_bytes(document))

    def test_each_port_must_finish_before_the_shared_deadline_even_if_teardown_runs_late(self):
        document = _offline_packet()
        start = 2**60 + 13
        deadline = start + 10_000_000_000
        document.update(window_start_ns=start, window_end_ns=deadline + 1_000_000_000)
        for instance in document["instances"]:
            for port in instance["ports"]:
                for index, row in enumerate(port["exchanges"]):
                    row["completed_ns"] = start + index
        # Preserve nanosecond differences beyond the exact range of floating point.
        for instance in document["instances"]:
            for port in instance["ports"][:2]:
                last = port["exchanges"][-1]
                last["completed_ns"] = deadline - 1
                self.verify(_packet_bytes(document))
                for late in (deadline, deadline + 1):
                    with self.subTest(instance=instance["instance_id"], machine=port["machine_id"], late=late):
                        last["completed_ns"] = late
                        raw = _packet_bytes(document)
                        self.verify(raw, expected_digest=sha256(raw).hexdigest(), ok=False)
                last["completed_ns"] = start + 4

    @unittest.skipUnless(sys.platform == "linux", "requires owned Linux Unix sockets")
    def test_linux_cli_observes_three_independent_enterprise_instances(self):
        self.check_linux_demo(_TOPOLOGY, proxy=False)

    @unittest.skipUnless(sys.platform == "linux", "requires owned Linux Unix sockets")
    def test_linux_cli_observes_proxy_and_direct_workstations_per_instance(self):
        self.check_linux_demo(_PROXY_TOPOLOGY, proxy=True)

    def check_linux_demo(self, topology, *, proxy):
        run = subprocess.run([sys.executable, "-B", "-m", "chameleon", "network", "demo-enterprise",
                              str(topology), "--instances", "3"], cwd=_ROOT, capture_output=True, timeout=25)
        self.assertEqual((run.returncode, run.stderr), (0, b""), run.stderr.decode())
        raw = run.stdout
        document = json.loads(raw)
        self.assertEqual((document["version"], document["scope"], document["instance_count"]),
                         (2 if proxy else 1, _SCOPE, 3))
        if proxy:
            self.assert_proxy_routes(document)
        self.assert_verified_report(self.verify(raw, expected_digest=sha256(raw).hexdigest()), raw, 3, proxy=proxy)
        for instance in document["instances"]:
            a, b, server = instance["ports"]
            self.assertEqual((a["machine_id"], b["machine_id"], server["machine_id"]),
                             ("workstation-a", "workstation-b", _SERVER))
            self.assertEqual(server["exchanges"], [])
            forwarded, denied = a["exchanges"][-1], b["exchanges"][-1]
            self.assertEqual((forwarded["egress_machine"], server["received"]), (_SERVER, [forwarded["egress"]]))
            self.assertEqual((denied["egress_machine"], denied["egress"]), (None, None))
            for workstation in (a, b):
                self.assertLess(workstation["exchanges"][-1]["completed_ns"] - document["window_start_ns"],
                                10_000_000_000)
                self.assertEqual(workstation["received"], [row["egress"] for row in workstation["exchanges"]
                                                          if row["egress_machine"] == workstation["machine_id"]])
        observed = [instance["ports"][2]["received"][0] for instance in document["instances"]]
        self.assertEqual(len(set(observed)), 3)


if __name__ == "__main__":
    unittest.main()
