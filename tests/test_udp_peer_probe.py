# SPDX-License-Identifier: GPL-3.0-or-later
"""Directed UDP qualification authority and bounded guest-side transport."""

import json
import socket
import unittest
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from unittest.mock import MagicMock, Mock, call, patch

from chameleon import udp_peer_probe as transport
from chameleon.config import read_json_object
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_network_scope import require_qemu_network_scope
from chameleon.udp_peer_probe_enrollment import (
    CONTROL_PAYLOAD, CONTROL_PORT, DENIED_PAYLOAD, MAX_UDP_PEER_PROBE_BYTES, PROBE_PAYLOAD, RECEIVER_PORT, SENDER_PORT,
    UdpPeerProbeEnrollmentError, compile_udp_peer_probe, decode_udp_peer_probe, enrolled_udp_payload, require_probe_routes,
)
from test_network_environment import EXAMPLES, enterprise, grant
from test_network_policy import FINANCE, GHOST, SLOW


SENDER_MAC = "02:00:00:00:00:48"
RECEIVER_MAC = "02:00:00:00:00:49"
SENDER_IP = "10.60.1.10"
RECEIVER_IP = "10.60.2.10"
FORWARD = grant(GHOST, FINANCE, "udp", RECEIVER_PORT)
REVERSE_CONTROL = grant(FINANCE, GHOST, "udp", CONTROL_PORT)
REVERSE_DENIED = grant(FINANCE, GHOST, "udp", SENDER_PORT)
RECV_LIMIT = max(len(PROBE_PAYLOAD), len(CONTROL_PAYLOAD), len(DENIED_PAYLOAD)) + 1


def document(*grants):
    settings = enterprise()
    settings["allow"] = list(grants)
    return settings


def compile_probes(plan, instance_id=None):
    return compile_udp_peer_probe(
        plan, sender=GHOST, receiver=FINANCE, sender_mac=SENDER_MAC, receiver_mac=RECEIVER_MAC, instance_id=instance_id,
    )


class UdpPeerProbeEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.plan = validate_network_environment(document(FORWARD, REVERSE_CONTROL))
        self.sender, self.receiver = compile_probes(self.plan)

    def test_two_role_udp_example_compiles_with_complete_managed_peer_scope(self):
        plan = validate_network_environment(read_json_object(EXAMPLES / "networks" / "udp-peer.json"))
        require_qemu_network_scope(plan, scope="complete", peer_routing=True)
        self.assertEqual({machine["id"]: machine["network"] for machine in plan.settings()["machines"]}, {
            "sender": "sender-segment", "receiver": "receiver-segment",
        })
        self.assertEqual(len(plan.rules), 2)
        self.assertTrue(plan.allows_machine_flow("sender", "receiver", "udp", RECEIVER_PORT))
        self.assertTrue(plan.allows_machine_flow("receiver", "sender", "udp", CONTROL_PORT))
        self.assertFalse(plan.allows_machine_flow("receiver", "sender", "udp", SENDER_PORT))

        sender, receiver = compile_udp_peer_probe(
            plan, sender="sender", receiver="receiver", sender_mac=SENDER_MAC, receiver_mac=RECEIVER_MAC,
        )
        for probe, role, mac, local, peer, destinations in (
            (sender, "sender", SENDER_MAC, "192.0.2.10", "198.51.100.10", ("192.0.2.53", "198.51.100.10")),
            (receiver, "receiver", RECEIVER_MAC, "198.51.100.10", "192.0.2.10", ("192.0.2.10", "198.51.100.53")),
        ):
            with self.subTest(role=role):
                routes = compile_scoped_guest_routes(plan, role, mac)
                self.assertEqual((probe.role, probe.local_address, probe.peer_address), (role, local, peer))
                self.assertEqual((routes.environment_sha256, routes.destinations), (plan.sha256, destinations))
                require_probe_routes(probe, routes)

    def test_fixed_udp_qualification_rejects_a_rate_limit_on_either_participant(self):
        for limited in (GHOST, FINANCE):
            data = document(FORWARD, REVERSE_CONTROL)
            data["version"] = 2
            for machine in data["machines"]:
                machine["rate_bps"] = 64_000 if machine["id"] == limited else None
            with self.subTest(machine=limited), self.assertRaises(UdpPeerProbeEnrollmentError):
                compile_probes(validate_network_environment(data))

    def test_compiled_roles_bind_both_directions_to_exact_route_sidecars(self):
        self.assertEqual((SENDER_PORT, RECEIVER_PORT, CONTROL_PORT), (40531, 40532, 40533))
        cases = ((self.sender, "sender", GHOST, SENDER_MAC, SENDER_IP, RECEIVER_IP),
                 (self.receiver, "receiver", FINANCE, RECEIVER_MAC, RECEIVER_IP, SENDER_IP))
        for probe, role, machine, mac, local, peer in cases:
            with self.subTest(role=role):
                routes = compile_scoped_guest_routes(self.plan, machine, mac)
                self.assertEqual((probe.role, probe.local_address, probe.peer_address), (role, local, peer))
                self.assertIn(peer, routes.destinations)
                self.assertEqual(probe.routes_sha256, sha256(routes.canonical_json).hexdigest())
                self.assertEqual(decode_udp_peer_probe(probe.canonical_json), probe)
                require_probe_routes(probe, routes)

    def test_rejects_missing_positive_or_control_in_wrong_protocol_and_allowed_negative(self):
        for case, grants in (
            ("missing forward", (REVERSE_CONTROL,)), ("missing reverse control", (FORWARD,)),
            ("wrong protocol", (FORWARD, REVERSE_CONTROL | {"protocol": "tcp"})),
            ("reverse sender port was granted", (FORWARD, REVERSE_CONTROL, REVERSE_DENIED)),
        ):
            with self.subTest(case=case), self.assertRaises(UdpPeerProbeEnrollmentError):
                compile_probes(validate_network_environment(document(*grants)))

    def test_rejects_traffic_impairment_requested_by_either_participant(self):
        for machine_id in (GHOST, FINANCE):
            settings = document(FORWARD, REVERSE_CONTROL)
            world = next(machine["world"] for machine in settings["machines"] if machine["id"] == SLOW)
            next(machine for machine in settings["machines"] if machine["id"] == machine_id)["world"] = world
            with self.subTest(machine=machine_id), self.assertRaises(UdpPeerProbeEnrollmentError):
                compile_probes(validate_network_environment(settings))

    def test_route_binding_refuses_valid_but_different_address_mac_or_plan(self):
        routes = compile_scoped_guest_routes(self.plan, GHOST, SENDER_MAC)
        modified = validate_network_environment(document(FORWARD, REVERSE_CONTROL) | {"name": "alternate-plan"})
        for changed in (replace(routes, address="10.60.1.18"), replace(routes, guest_mac="02:00:00:00:00:50"),
                        compile_scoped_guest_routes(modified, GHOST, SENDER_MAC),
                        compile_scoped_guest_routes(self.plan, FINANCE, RECEIVER_MAC)):
            with self.subTest(changed=changed), self.assertRaises(UdpPeerProbeEnrollmentError):
                require_probe_routes(self.sender, changed)
        require_probe_routes(self.sender, routes)

    def test_decoder_refuses_noncanonical_or_unbounded_enrollment(self):
        raw = self.sender.canonical_json
        for changed in (raw + b"\n", raw.replace(b'"version":1', b'"version":true'),
                        raw.replace(b'"version":1', b'"version":1,"version":1'),
                        raw.replace(b'"role":"sender"', b'"role":"other"'),
                        raw.replace(RECEIVER_IP.encode("ascii"), b"203.0.113.255"),
                        raw.ljust(MAX_UDP_PEER_PROBE_BYTES + 1, b" "), bytearray(raw)):
            with self.subTest(changed=changed), self.assertRaises(UdpPeerProbeEnrollmentError):
                decode_udp_peer_probe(changed)

    def test_tag_binds_the_canonical_plan_and_instance_while_legacy_bytes_are_exact(self):
        sender, receiver = compile_probes(self.plan, "first-lab")
        other, _ = compile_probes(self.plan, "second-lab")
        different_plan = validate_network_environment(document(FORWARD, REVERSE_CONTROL) | {"name": "alternate-plan"})
        revised, _ = compile_probes(different_plan, "first-lab")
        expected = sha256(b"chameleon.udp-peer.traffic-tag.v2\0" + bytes.fromhex(self.plan.sha256) + b"first-lab").hexdigest()
        self.assertEqual((sender.traffic_tag_sha256, receiver.traffic_tag_sha256), (expected, expected))
        self.assertEqual(len({expected, other.traffic_tag_sha256, revised.traffic_tag_sha256}), 3)
        self.assertEqual(sender.routes_sha256, other.routes_sha256)
        self.assertEqual(sender.local_address, other.local_address)
        self.assertEqual(compile_probes(self.plan, "first-lab"), (sender, receiver))
        self.assertIsNone(self.sender.traffic_tag_sha256)
        legacy = {"version": 1, "role": "sender", "local_address": SENDER_IP, "peer_address": RECEIVER_IP,
                  "routes_sha256": sender.routes_sha256}
        self.assertEqual(self.sender.canonical_json, json.dumps(legacy, sort_keys=True, separators=(",", ":")).encode("ascii"))
        self.assertEqual(json.loads(sender.canonical_json), legacy | {"version": 2, "traffic_tag_sha256": expected})
        for probe in (sender, receiver, self.sender):
            self.assertEqual(decode_udp_peer_probe(probe.canonical_json), probe)
        for base in (PROBE_PAYLOAD, DENIED_PAYLOAD, CONTROL_PAYLOAD):
            self.assertEqual(enrolled_udp_payload(base, self.sender), base)
            self.assertEqual(enrolled_udp_payload(base, sender), base + b"\0" + bytes.fromhex(expected))
            self.assertEqual(enrolled_udp_payload(base, receiver), enrolled_udp_payload(base, sender))

    def test_rejects_noncanonical_instance_and_tagged_schema_mismatches(self):
        for invalid in (False, "", "Leading", "a.b", "a\n", "a" * 65, "caf\u00e9"):
            with self.subTest(instance_id=invalid), self.assertRaises(UdpPeerProbeEnrollmentError):
                compile_probes(self.plan, invalid)
        sender, _ = compile_probes(self.plan, "first-lab")
        record = json.loads(sender.canonical_json)
        missing_tag = {key: value for key, value in record.items() if key != "traffic_tag_sha256"}
        for invalid in (
            record | {"version": 1}, record | {"version": 3}, missing_tag, record | {"unknown": "value"},
            record | {"traffic_tag_sha256": None}, record | {"traffic_tag_sha256": True},
            record | {"traffic_tag_sha256": "A" * 64}, record | {"traffic_tag_sha256": "a" * 63},
        ):
            with self.subTest(record=invalid), self.assertRaises(UdpPeerProbeEnrollmentError):
                decode_udp_peer_probe(json.dumps(invalid, sort_keys=True, separators=(",", ":")).encode("ascii"))
        with self.assertRaises(UdpPeerProbeEnrollmentError):
            enrolled_udp_payload(PROBE_PAYLOAD + b"x", sender)


class UdpPeerProbeTransportTests(unittest.TestCase):
    def setUp(self):
        self.sender, self.receiver = compile_probes(validate_network_environment(document(FORWARD, REVERSE_CONTROL)))
        self.clock = self.enterContext(patch.object(transport, "monotonic", return_value=100.0))
        self.deadline = 104.0
        self.output = BytesIO()
        self.source, self.control, self.listener = (self.new_socket() for _ in range(3))
        self.factory = Mock()
        self.enterContext(patch.object(transport.socket, "socket", self.factory))
        self.control.recvfrom.return_value = (CONTROL_PAYLOAD, (RECEIVER_IP, RECEIVER_PORT))
        self.listener.recvfrom.return_value = (PROBE_PAYLOAD, (SENDER_IP, SENDER_PORT))
        self.source.recvfrom.side_effect = self.expired_quiet_window

    def new_socket(self):
        channel = MagicMock(spec=socket.socket)
        channel.__enter__.return_value = channel

        def close_socket(*_args):
            channel.close()

        channel.__exit__.side_effect = close_socket
        channel.sendto.side_effect = lambda payload, _peer: len(payload)
        return channel

    def expired_quiet_window(self, _extent):
        wait = self.source.settimeout.call_args.args[0]
        self.clock.return_value += wait
        raise TimeoutError("scripted quiet interval expired")

    def run_probe(self, probe):
        self.factory.side_effect = ((self.source, self.control) if probe.role == "sender" else (self.listener,))
        transport.run_udp_peer_probe(probe, output=self.output, deadline=self.deadline)

    def assert_phases(self, probe, *phases):
        expected = []
        for phase in phases:
            record = {"version": 1, "role": probe.role, "phase": phase,
                      "probe_sha256": probe.sha256, "routes_sha256": probe.routes_sha256}
            payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
            expected.append(b"CHAMELEON_UDP_PEER_PROBE_V1 " + payload + b"\n")
        self.assertEqual(self.output.getvalue(), b"".join(expected))

    def test_sender_uses_exact_pinned_endpoints_and_requires_control_then_full_quiet_interval(self):
        self.run_probe(self.sender)
        self.assertEqual(self.factory.call_args_list, [call(socket.AF_INET, socket.SOCK_DGRAM)] * 2)
        self.source.bind.assert_called_once_with((SENDER_IP, SENDER_PORT))
        self.control.bind.assert_called_once_with((SENDER_IP, CONTROL_PORT))
        self.source.sendto.assert_called_once_with(PROBE_PAYLOAD, (RECEIVER_IP, RECEIVER_PORT))
        self.control.sendto.assert_not_called()
        self.control.recvfrom.assert_called_once_with(RECV_LIMIT)
        self.source.recvfrom.assert_called_once_with(RECV_LIMIT)
        self.assertEqual(self.clock.return_value, 100.5)
        self.assert_phases(self.sender, "started", "success")
        self.source.close.assert_called_once_with()
        self.control.close.assert_called_once_with()

    def test_receiver_validates_request_and_sends_only_reviewed_reverse_datagrams(self):
        self.run_probe(self.receiver)
        self.factory.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
        self.listener.bind.assert_called_once_with((RECEIVER_IP, RECEIVER_PORT))
        self.listener.recvfrom.assert_called_once_with(RECV_LIMIT)
        self.assertEqual(self.listener.sendto.call_args_list,
                         [call(DENIED_PAYLOAD, (SENDER_IP, SENDER_PORT)), call(CONTROL_PAYLOAD, (SENDER_IP, CONTROL_PORT))])
        self.assert_phases(self.receiver, "started", "success")
        self.listener.close.assert_called_once_with()

    def test_receiver_rejects_wrong_payload_source_ip_or_source_port_without_response(self):
        for datagram in (
            (PROBE_PAYLOAD + b"x", (SENDER_IP, SENDER_PORT)), (PROBE_PAYLOAD, ("10.60.1.12", SENDER_PORT)),
            (PROBE_PAYLOAD, (SENDER_IP, CONTROL_PORT)),
        ):
            with self.subTest(datagram=datagram):
                self.output = BytesIO()
                self.listener.reset_mock()
                self.listener.recvfrom.return_value = datagram
                with self.assertRaises(transport.UdpPeerProbeError):
                    self.run_probe(self.receiver)
                self.listener.sendto.assert_not_called()
                self.listener.close.assert_called_once_with()
                self.assert_phases(self.receiver, "started")

    def test_sender_rejects_wrong_control_and_a_datagram_on_the_denied_port(self):
        for datagram in ((CONTROL_PAYLOAD + b"x", (RECEIVER_IP, RECEIVER_PORT)),
                         (CONTROL_PAYLOAD, (RECEIVER_IP, CONTROL_PORT)), (CONTROL_PAYLOAD, ("10.60.2.12", RECEIVER_PORT))):
            with self.subTest(datagram=datagram):
                self.output = BytesIO()
                self.source.reset_mock()
                self.control.reset_mock()
                self.control.recvfrom.return_value = datagram
                with self.assertRaises(transport.UdpPeerProbeError):
                    self.run_probe(self.sender)
                self.source.recvfrom.assert_not_called()
                self.source.close.assert_called_once_with()
                self.control.close.assert_called_once_with()
                self.assert_phases(self.sender, "started")

        self.output = BytesIO()
        self.source.reset_mock()
        self.control.reset_mock()
        self.control.recvfrom.return_value = (CONTROL_PAYLOAD, (RECEIVER_IP, RECEIVER_PORT))
        self.source.recvfrom.side_effect = None
        self.source.recvfrom.return_value = (DENIED_PAYLOAD, (RECEIVER_IP, RECEIVER_PORT))
        with self.assertRaises(transport.UdpPeerProbeError):
            self.run_probe(self.sender)
        self.source.recvfrom.assert_called_once()
        self.source.close.assert_called_once_with()
        self.control.close.assert_called_once_with()
        self.assert_phases(self.sender, "started")

    def test_receiver_timeout_and_incomplete_send_never_emit_success_and_close(self):
        self.listener.recvfrom.side_effect = TimeoutError("scripted request timeout")
        with self.assertRaises(TimeoutError):
            self.run_probe(self.receiver)
        self.listener.sendto.assert_not_called()
        self.listener.close.assert_called_once_with()
        self.assert_phases(self.receiver, "started")

        self.output = BytesIO()
        self.listener.reset_mock()
        self.listener.recvfrom.side_effect = None
        self.listener.sendto.side_effect = lambda payload, _peer: len(payload) - 1
        with self.assertRaises(transport.UdpPeerProbeError):
            self.run_probe(self.receiver)
        self.listener.sendto.assert_called_once_with(DENIED_PAYLOAD, (SENDER_IP, SENDER_PORT))
        self.listener.close.assert_called_once_with()
        self.assert_phases(self.receiver, "started")

    def test_sender_cannot_report_success_without_the_complete_quiet_interval(self):
        def late_control(_extent):
            self.clock.return_value = self.deadline - 0.25
            return CONTROL_PAYLOAD, (RECEIVER_IP, RECEIVER_PORT)

        self.control.recvfrom.side_effect = late_control
        with self.assertRaises(TimeoutError):
            self.run_probe(self.sender)
        self.assert_phases(self.sender, "started")
        self.source.close.assert_called_once_with()
        self.control.close.assert_called_once_with()

    def test_tagged_roles_exchange_exact_payloads_and_preserve_the_quiet_window(self):
        sender, receiver = compile_probes(validate_network_environment(document(FORWARD, REVERSE_CONTROL)), "first-lab")
        suffix = b"\0" + bytes.fromhex(sender.traffic_tag_sha256)
        read_limit = RECV_LIMIT + len(suffix)

        self.control.recvfrom.return_value = (CONTROL_PAYLOAD + suffix, (RECEIVER_IP, RECEIVER_PORT))
        self.run_probe(sender)
        self.source.sendto.assert_called_once_with(PROBE_PAYLOAD + suffix, (RECEIVER_IP, RECEIVER_PORT))
        self.control.recvfrom.assert_called_once_with(read_limit)
        self.source.recvfrom.assert_called_once_with(read_limit)
        self.assertEqual(self.clock.return_value, 100.5)
        self.assert_phases(sender, "started", "success")

        self.output = BytesIO()
        self.listener.recvfrom.return_value = (PROBE_PAYLOAD + suffix, (SENDER_IP, SENDER_PORT))
        self.run_probe(receiver)
        self.listener.recvfrom.assert_called_once_with(read_limit)
        self.assertEqual(self.listener.sendto.call_args_list, [
            call(DENIED_PAYLOAD + suffix, (SENDER_IP, SENDER_PORT)),
            call(CONTROL_PAYLOAD + suffix, (SENDER_IP, CONTROL_PORT)),
        ])
        self.assert_phases(receiver, "started", "success")

    def test_tagged_roles_reject_foreign_or_legacy_payloads_at_matching_endpoints(self):
        plan = validate_network_environment(document(FORWARD, REVERSE_CONTROL))
        sender, receiver = compile_probes(plan, "first-lab")
        foreign, _ = compile_probes(plan, "second-lab")
        for wrong_payload in (PROBE_PAYLOAD, enrolled_udp_payload(PROBE_PAYLOAD, foreign),
                              enrolled_udp_payload(PROBE_PAYLOAD, receiver) + b"x"):
            with self.subTest(payload=wrong_payload):
                self.output = BytesIO()
                self.listener.reset_mock()
                self.listener.recvfrom.return_value = (wrong_payload, (SENDER_IP, SENDER_PORT))
                with self.assertRaises(transport.UdpPeerProbeError):
                    self.run_probe(receiver)
                self.listener.sendto.assert_not_called()
                self.assert_phases(receiver, "started")

        self.output = BytesIO()
        self.control.recvfrom.return_value = (enrolled_udp_payload(CONTROL_PAYLOAD, foreign), (RECEIVER_IP, RECEIVER_PORT))
        with self.assertRaises(transport.UdpPeerProbeError):
            self.run_probe(sender)
        self.source.recvfrom.assert_not_called()
        self.assert_phases(sender, "started")

        self.output = BytesIO()
        self.control.recvfrom.return_value = (enrolled_udp_payload(CONTROL_PAYLOAD, sender), (RECEIVER_IP, RECEIVER_PORT))
        self.source.recvfrom.side_effect = None
        self.source.recvfrom.return_value = (enrolled_udp_payload(DENIED_PAYLOAD, foreign), (RECEIVER_IP, RECEIVER_PORT))
        with self.assertRaises(transport.UdpPeerProbeError):
            self.run_probe(sender)
        self.source.recvfrom.assert_called_once()
        self.assert_phases(sender, "started")


if __name__ == "__main__":
    unittest.main()
