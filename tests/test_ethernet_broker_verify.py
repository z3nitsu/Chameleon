# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
from struct import Struct
from tempfile import TemporaryDirectory
import unittest

from chameleon.ethernet_broker_verify import verify_ethernet_broker_events
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from chameleon.network_dns_port import respond_to_dns_frame
from chameleon.network_environment import validate_network_environment
from chameleon.network_frames import TCP_ACK, TCP_SYN, UdpFrame, _encode_udp_frame, route_tcp_frame, route_udp_frame
from chameleon.network_policy import NetworkPolicy
from test_evidence import RUN_ID, metadata, seal
from test_network_dns_port import udp_query
from test_network_environment import grant
from test_network_peer_port import ports_for
from test_network_policy import BROKEN, FINANCE, GHOST, machine_settings, policy_fixture
from test_network_tcp_peer import tcp_peer_frame


_COLLECTOR = {"id": "ethernet-broker", "version": "1.0.0"}
_ONE = "ethernet-frames-1"
_TWO = "ethernet-frames-2"
_INPUT = bytes(range(14))
_OUTPUT = bytes(range(14, 28))
_HEADER = Struct("!4sHHH")
_NO_OUTPUT = {
    "environment_id": "test-environment", "ingress_machine": "sender", "ingress_network": "inbound",
    "disposition": "no-output",
}
_WRITTEN = _NO_OUTPUT | {
    "disposition": "written", "delivery_kind": "udp", "egress_machine": "receiver", "egress_network": "outbound",
}
_LOST = _NO_OUTPUT | {
    "disposition": "simulated-loss", "impairment_attempt": 1, "wait_ns": 0,
    "egress_machine": "receiver", "egress_network": "outbound",
}
_PEER_PORT = 8443
_CLIENT_PORT = 41001


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _row(
    *, payload=_NO_OUTPUT, time=100, ordinal=1, port_sequence=1, artifact=_ONE, offset=0,
    raw_metadata=None, ingress=_INPUT, egress=b"", magic=b"CHE1",
):
    if raw_metadata is None:
        raw_metadata = _json({"completed_ns": time, "payload": payload, "port_sequence": port_sequence})
    raw = _HEADER.pack(magic, len(raw_metadata), len(ingress), len(egress)) + raw_metadata + ingress + egress
    event = {
        "schema_version": 1, "experiment_id": RUN_ID, "event_id": f"ethernet-exchange-{ordinal}",
        "event_type": "ethernet-exchange", "collector": _COLLECTOR, "source_sequence": ordinal,
        "observed_at": {"clock_domain": "ethernet-broker", "basis": "monotonic", "timestamp": time},
        "raw_ref": {"artifact_id": artifact, "offset": offset, "length": len(raw)}, "payload": payload,
    }
    return raw, event


class EthernetBrokerVerificationTests(unittest.TestCase):
    def _bundle(self, artifacts, events, *, collector=_COLLECTOR):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        writer = EvidenceWriter(root, metadata() | {"collectors": [collector], "required_coverage": []})
        for name, raw in artifacts.items():
            writer.add_artifact(name, collector["id"], BytesIO(raw))
        for event in events:
            writer.add_event(event)
        seal(writer, [], outcome="interrupted", exit_code=None)
        return EvidenceBundle.open(root, RUN_ID), root / RUN_ID

    def _peer_fixture(self):
        _, environment, _ = policy_fixture()
        topology = environment.plan.settings()
        topology["allow"] = [grant(GHOST, FINANCE, kind, _PEER_PORT) for kind in ("udp", "tcp")]
        environment = replace(environment, plan=validate_network_environment(topology))
        hosts = ports_for(environment)
        addresses = {machine: machine_settings(environment, machine)["address"] for machine in hosts}
        enrollment = {(environment.instance_id, machine): port for machine, port in hosts.items()}
        return NetworkPolicy((environment,)), enrollment, hosts, addresses

    def _exchange_bundle(self, kind, source, destination, raw, output):
        payload = {
            "environment_id": source.instance_id, "ingress_machine": source.attachment.machine_id,
            "ingress_network": source.attachment.network_id,
            "egress_machine": destination.attachment.machine_id, "egress_network": destination.attachment.network_id,
        }
        if kind is None:
            payload.update(disposition="simulated-loss", impairment_attempt=1, wait_ns=0)
        else:
            payload.update(disposition="written", delivery_kind=kind)
        row, event = _row(payload=payload, ingress=raw, egress=output)
        return self._bundle({_ONE: row}, [event])[0]

    def _tcp(self, source, target, addresses, *, reverse=False, **changes):
        fields = {
            "source": addresses[source.attachment.machine_id], "target": addresses[target.attachment.machine_id],
            "source_mac": source.guest_mac, "destination_mac": source.frontend_mac,
            "source_port": _PEER_PORT if reverse else _CLIENT_PORT,
            "destination_port": _CLIENT_PORT if reverse else _PEER_PORT,
            "sequence": 800 if reverse else 100, "acknowledgment": 101 if reverse else 0,
            "flags": TCP_SYN | TCP_ACK if reverse else TCP_SYN,
        }
        return tcp_peer_frame(**(fields | changes))

    def test_enrolled_udp_tcp_and_tcp_return_match_exact_routed_frames(self):
        policy, enrollment, hosts, addresses = self._peer_fixture()
        sender, receiver = hosts[GHOST], hosts[FINANCE]
        udp = _encode_udp_frame(UdpFrame(sender.guest_mac, sender.frontend_mac, addresses[GHOST], addresses[FINANCE],
                                        _CLIENT_PORT, _PEER_PORT, b"reviewed peer bytes"))
        for kind, source, destination, raw, route in (
            ("udp", sender, receiver, udp, route_udp_frame),
            ("tcp", sender, receiver, self._tcp(sender, receiver, addresses), route_tcp_frame),
            ("tcp", receiver, sender, self._tcp(receiver, sender, addresses, reverse=True), route_tcp_frame),
        ):
            with self.subTest(kind=kind, source=source.attachment.machine_id):
                output = route(raw, router_mac=destination.frontend_mac, guest_mac=destination.guest_mac)
                self.assertIsNotNone(output)
                bundle = self._exchange_bundle(kind, source, destination, raw, output)
                verify_ethernet_broker_events(bundle, bundle.verify(), enrolled_ports=enrollment, policy=policy)

    def test_resealed_peer_rewrites_and_original_port_macs_are_checked(self):
        policy, enrollment, hosts, addresses = self._peer_fixture()
        sender, receiver = hosts[GHOST], hosts[FINANCE]
        udp = _encode_udp_frame(UdpFrame(sender.guest_mac, sender.frontend_mac, addresses[GHOST], addresses[FINANCE],
                                        _CLIENT_PORT, _PEER_PORT, b"reviewed peer bytes"))
        output = route_udp_frame(udp, router_mac=receiver.frontend_mac, guest_mac=receiver.guest_mac)
        self.assertIsNotNone(output)
        for original, routed, reason in (
            (udp, receiver.frontend_mac + output[6:], "exact routed frame"),
            (udp, output[:22] + bytes([output[22] ^ 1]) + output[23:], "exact routed frame"),
            (udp[:6] + receiver.guest_mac + udp[12:], output, "ingress MACs"),
            (receiver.guest_mac + udp[6:], output, "ingress MACs"),
            (udp[:42] + b"X" + udp[43:], output, "UDP ingress frame is invalid"),
        ):
            with self.subTest(reason=reason):
                bundle = self._exchange_bundle("udp", sender, receiver, original, routed)
                events = bundle.verify()
                verify_ethernet_broker_events(bundle, events)
                with self.assertRaisesRegex(EvidenceError, reason):
                    verify_ethernet_broker_events(bundle, events, enrolled_ports=enrollment, policy=policy)

    def test_resealed_routing_requires_direct_or_exact_tcp_return_grant(self):
        policy, enrollment, hosts, addresses = self._peer_fixture()
        sender, receiver, other = hosts[GHOST], hosts[FINANCE], hosts[BROKEN]
        udp = UdpFrame(sender.guest_mac, sender.frontend_mac, addresses[GHOST], addresses[FINANCE],
                       _CLIENT_PORT, _PEER_PORT, b"reviewed peer bytes")
        ungranted_udp = UdpFrame(receiver.guest_mac, receiver.frontend_mac, addresses[FINANCE], addresses[GHOST],
                                 _PEER_PORT, _CLIENT_PORT, b"reviewed peer bytes")
        for kind, source, destination, raw, route in (
            ("udp", receiver, sender, _encode_udp_frame(ungranted_udp), route_udp_frame),
            ("udp", sender, receiver, _encode_udp_frame(replace(udp, source_address=addresses[BROKEN])), route_udp_frame),
            ("udp", sender, other, _encode_udp_frame(udp), route_udp_frame),
            ("tcp", receiver, sender, self._tcp(receiver, sender, addresses, reverse=True, source_port=_PEER_PORT + 1),
             route_tcp_frame),
            ("tcp", receiver, sender, self._tcp(receiver, sender, addresses, reverse=True, flags=TCP_SYN, acknowledgment=0),
             route_tcp_frame),
        ):
            with self.subTest(kind=kind, source=source.attachment.machine_id, destination=destination.attachment.machine_id):
                output = route(raw, router_mac=destination.frontend_mac, guest_mac=destination.guest_mac)
                self.assertIsNotNone(output)
                bundle = self._exchange_bundle(kind, source, destination, raw, output)
                with self.assertRaisesRegex(EvidenceError, "directed grant"):
                    verify_ethernet_broker_events(bundle, bundle.verify(), enrolled_ports=enrollment, policy=policy)

    def test_legacy_format_only_loss_rows_do_not_require_peer_wire_claims(self):
        policy, enrollment, _, _ = self._peer_fixture()
        raw, event = _row(payload=_LOST, egress=_OUTPUT)
        bundle, _ = self._bundle({_ONE: raw}, [event])
        events = bundle.verify()
        verify_ethernet_broker_events(bundle, events)
        for arguments in ({"enrolled_ports": enrollment}, {"policy": policy}):
            with self.subTest(arguments=tuple(arguments)), self.assertRaisesRegex(EvidenceError, "requires both"):
                verify_ethernet_broker_events(bundle, events, **arguments)

    def test_enrolled_loss_retains_exact_authorized_routed_and_frontend_bytes(self):
        policy, enrollment, hosts, addresses = self._peer_fixture()
        sender, receiver = hosts[GHOST], hosts[FINANCE]
        datagram = UdpFrame(sender.guest_mac, sender.frontend_mac, addresses[GHOST], addresses[FINANCE],
                            _CLIENT_PORT, _PEER_PORT, b"reviewed peer bytes")
        granted = _encode_udp_frame(datagram)
        denied = _encode_udp_frame(replace(datagram, destination_port=_PEER_PORT + 1))
        routed = route_udp_frame(granted, router_mac=receiver.frontend_mac, guest_mac=receiver.guest_mac)
        unauthorized = route_udp_frame(denied, router_mac=receiver.frontend_mac, guest_mac=receiver.guest_mac)
        query = udp_query(source=addresses[GHOST], source_mac=sender.guest_mac, dest_mac=sender.frontend_mac)
        response = respond_to_dns_frame(policy, sender, query)
        self.assertIsNotNone(routed)
        self.assertIsNotNone(unauthorized)
        self.assertIsNotNone(response)

        for target, ingress, intended, failure in (
            (receiver, granted, routed, None), (sender, query, response.frame, None),
            (receiver, granted, granted, "exact routed frame"),
            (receiver, denied, unauthorized, "directed grant"),
            (sender, query, query, "exact enrolled response"),
        ):
            with self.subTest(target=target.attachment.machine_id, failure=failure):
                bundle = self._exchange_bundle(None, sender, target, ingress, intended)
                events = bundle.verify()
                verify_ethernet_broker_events(bundle, events)
                if failure is None:
                    verify_ethernet_broker_events(bundle, events, enrolled_ports=enrollment, policy=policy)
                else:
                    with self.assertRaisesRegex(EvidenceError, failure):
                        verify_ethernet_broker_events(bundle, events, enrolled_ports=enrollment, policy=policy)

    def test_verified_stream_and_projection_allow_independent_port_clock_order(self):
        first, event1 = _row(payload=_WRITTEN, time=200, egress=_OUTPUT)
        second, event2 = _row(payload=_NO_OUTPUT | {"ingress_machine": "other"}, time=100, ordinal=2, offset=len(first))
        third, event3 = _row(payload=_LOST, time=200, ordinal=3, port_sequence=2, artifact=_TWO, egress=_OUTPUT)
        bundle, _ = self._bundle({_ONE: first + second, _TWO: third, "ethernet-inventory": b"{}"},
                                 [event1, event2, event3])
        verify_ethernet_broker_events(bundle, bundle.verify())
        with bundle.open_artifact(_TWO) as stream:
            self.assertEqual(stream.read(_HEADER.size), third[:_HEADER.size])
            self.assertEqual(stream.read(len(third)), third[_HEADER.size:])
        self.assertTrue(stream.closed)

    def test_rejects_interleaved_artifacts_that_reorder_tcp_replay(self):
        first, start = _row()
        second, middle = _row(ordinal=2, port_sequence=2, artifact=_TWO)
        third, end = _row(ordinal=3, port_sequence=3, offset=len(first))
        bundle, _ = self._bundle({_ONE: first + third, _TWO: second}, [start, middle, end])
        with self.assertRaisesRegex(EvidenceError, "interleave"):
            verify_ethernet_broker_events(bundle, bundle.verify())

    def test_absence_allowed_but_missing_unknown_and_modified_artifacts_refused(self):
        absent, _ = self._bundle({"ethernet-inventory": b"{}"}, [])
        verify_ethernet_broker_events(absent, absent.verify())
        for name in ("not-retained", "../ethernet-inventory"):
            with self.subTest(name=name), self.assertRaises(EvidenceError), absent.open_artifact(name):
                self.fail("Unexpected artifact opened")

        raw, event = _row()
        bundle, path = self._bundle({_ONE: raw}, [event])
        retained = bundle.verify()
        (path / f"artifact-{_ONE}.raw").write_bytes(raw[:-1] + b"x")
        with self.assertRaisesRegex(EvidenceError, "integrity"):
            verify_ethernet_broker_events(bundle, retained)

    def test_resealed_metadata_cannot_change_the_port_sequence_timestamp_or_projection(self):
        expected = {"completed_ns": 100, "payload": _NO_OUTPUT, "port_sequence": 1}
        for spoof in (
            _json(expected | {"completed_ns": 101}), _json(expected | {"port_sequence": True}),
            _json(expected | {"port_sequence": 2}), _json(expected | {"payload": _NO_OUTPUT | {"ingress_machine": "other"}}),
            _json(expected)[:-1] + b',"port_sequence":1}', _json(expected) + b" ",
        ):
            with self.subTest(metadata=spoof):
                raw, event = _row(raw_metadata=spoof)
                bundle, _ = self._bundle({_ONE: raw}, [event])
                with self.assertRaisesRegex(EvidenceError, "metadata"):
                    verify_ethernet_broker_events(bundle, bundle.verify())

    def test_resealed_row_framing_and_disposition_are_checked(self):
        for edits in (
            {"ingress": _INPUT[:-1]}, {"egress": _OUTPUT}, {"payload": _WRITTEN},
            {"payload": _LOST}, {"payload": _WRITTEN, "egress": b"x" * 1515}, {"magic": b"CHE2"},
        ):
            with self.subTest(edits=edits):
                raw, event = _row(**edits)
                bundle, _ = self._bundle({_ONE: raw}, [event])
                with self.assertRaisesRegex(EvidenceError, "framing|disposition"):
                    verify_ethernet_broker_events(bundle, bundle.verify())

    def test_resealed_locators_must_tile_all_frame_artifacts(self):
        raw, event = _row()
        for shards, events in (
            ({_ONE: raw + b"trailing"}, [event]), ({_ONE: raw, _TWO: raw}, [event]), ({_TWO: raw}, []),
            ({_ONE: b" " + raw}, [event | {"raw_ref": event["raw_ref"] | {"offset": 1}}]),
            ({_ONE: raw}, [event | {"raw_ref": event["raw_ref"] | {"length": len(raw) - 1}}]),
        ):
            with self.subTest(shards=tuple(shards), events=events):
                bundle, _ = self._bundle(shards, events)
                with self.assertRaises(EvidenceError):
                    verify_ethernet_broker_events(bundle, bundle.verify())

    def test_collector_identity_event_sequence_and_port_clock_are_pinned(self):
        raw, event = _row()
        earlier, earlier_event = _row(time=99, port_sequence=2, ordinal=2, offset=len(raw))
        regressed, _ = self._bundle({_ONE: raw + earlier}, [event, earlier_event])
        with self.assertRaisesRegex(EvidenceError, "time"):
            verify_ethernet_broker_events(regressed, regressed.verify())
        for changed in (
            {"event_id": "ethernet-exchange-2"}, {"source_sequence": 2},
            {"event_type": "lifecycle", "payload": {"phase": "reserve"}},
            {"observed_at": event["observed_at"] | {"clock_domain": "another-clock"}},
        ):
            with self.subTest(changed=changed):
                bundle, _ = self._bundle({_ONE: raw}, [event | changed])
                with self.assertRaisesRegex(EvidenceError, "identity"):
                    verify_ethernet_broker_events(bundle, bundle.verify())
        bad_collector = _COLLECTOR | {"version": "2.0.0"}
        bundle, _ = self._bundle({_ONE: raw}, [event | {"collector": bad_collector}], collector=bad_collector)
        with self.assertRaisesRegex(EvidenceError, "version"):
            verify_ethernet_broker_events(bundle, bundle.verify())


if __name__ == "__main__":
    unittest.main()
