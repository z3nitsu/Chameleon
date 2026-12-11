# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise shaped UDP delivery over owned anonymous Linux sockets."""

import socket
import sys
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, monotonic_ns

from chameleon.config import read_json_object
from chameleon.controller import Budget
from chameleon.ethernet_broker_evidence import ingest_ethernet_broker_capture
from chameleon.ethernet_broker_format import ETHERNET_BROKER_COLLECTOR
from chameleon.ethernet_broker_inventory import verify_ethernet_broker_observations
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, canonical_json
from chameleon.events import Collector, EventType
from chameleon.local_ethernet import open_local_ethernet_environments, serve_local_ethernet_environments
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_policy import NetworkImpairment
from chameleon.udp_peer_probe_enrollment import CONTROL_PORT, RECEIVER_PORT
from chameleon.worlds import validate_world
from test_network_dns_port import udp_query
from test_network_peer_port import with_ttl


_TOPOLOGY = Path(__file__).resolve().parents[1] / "examples" / "networks" / "udp-peer.json"
_ADDRESSES = {"sender": "192.0.2.10", "receiver": "198.51.100.10"}
_PROFILE = NetworkImpairment(100, 43, 763)
_DELAY_NS = _PROFILE.delay_ms * 1_000_000
_LIFECYCLE = Collector("local-broker-lifecycle", "1.0.0")
# Golden loss sequence for logical ingress sender, seed 763 and 43% loss.
_OUTCOMES = ("loss", "written", "written", "written", "written", "written", "written", "loss")


def _groups():
    document = read_json_object(_TOPOLOGY)
    sender = next(machine for machine in document["machines"] if machine["id"] == "sender")
    sender["world"]["network"].update(
        latency_ms=_PROFILE.delay_ms, packet_loss_percent=_PROFILE.packet_loss_percent, loss_seed=_PROFILE.loss_seed,
    )
    plan = validate_network_environment(document)
    groups = []
    for instance in ("alpha", "beta"):
        attachments = tuple(
            NetworkAttachment(machine, f"{machine}-segment", "local-stream", f"{instance}-{machine}", machine, "generation")
            for machine in _ADDRESSES
        )
        ports = tuple(
            EthernetPort(instance, attachment, bytes((2, 0, 0, 0, 0, index)), bytes((2, 0, 0, 0, 1, index)))
            for index, attachment in enumerate(attachments, 1)
        )
        groups.append((NetworkEnvironmentBindings(instance, plan, attachments), ports))
    return tuple(groups), validate_world(sender["world"])


def _udp(source, target, port, label):
    return udp_query(
        source=_ADDRESSES[source.attachment.machine_id], target=_ADDRESSES[target.attachment.machine_id],
        source_mac=source.guest_mac, dest_mac=source.frontend_mac, port=port,
        question=f"local fixture {source.instance_id} {label}".encode("ascii"),
    )


def _routed(frame, target):
    # The test input has IPv4 TTL 64. The UDP segment stays byte-for-byte intact.
    return (target.guest_mac + target.frontend_mac + with_ttl(frame, 63)[12:]).ljust(60, b"\0")


@unittest.skipUnless(sys.platform == "linux" and hasattr(socket, "AF_UNIX"), "Requires Linux anonymous Unix sockets")
class LocalEthernetShapingTests(unittest.TestCase):
    def test_identical_addresses_get_independent_seeded_loss_and_real_delayed_delivery(self):
        groups, world = _groups()
        ports = tuple(pair for _, pair in groups)
        self.assertEqual(tuple(port.guest_mac for port in ports[0]), tuple(port.guest_mac for port in ports[1]))
        controls = {sender: _udp(receiver, sender, CONTROL_PORT, "control") for sender, receiver in ports}
        denied = {sender: _udp(sender, receiver, RECEIVER_PORT + 2, "outside grant") for sender, receiver in ports}
        forwards = {
            sender: tuple(_udp(sender, receiver, RECEIVER_PORT, f"attempt {attempt}")
                          for attempt in range(1, len(_OUTCOMES) + 1))
            for sender, receiver in ports
        }
        cancelled = Event()
        budget = Budget("local-ethernet-shaping", monotonic() + 10, cancelled)
        with (
            open_local_ethernet_environments(groups, complete=True) as (runtimes, peers),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            service = pool.submit(
                serve_local_ethernet_environments, runtimes, budget=budget, max_ports=4, max_frames_per_port=16,
            )
            try:
                for sender, receiver in ports:
                    peers[sender][0].write_frame(denied[sender], deadline=budget.deadline)
                    peers[receiver][0].write_frame(controls[sender], deadline=budget.deadline)
                for sender, _ in ports:
                    self.assertEqual(peers[sender][0].read_frame(deadline=budget.deadline), _routed(controls[sender], sender))

                for index, outcome in enumerate(_OUTCOMES):
                    sent_ns = {}
                    for sender, _ in ports:
                        sent_ns[sender] = monotonic_ns()
                        peers[sender][0].write_frame(forwards[sender][index], deadline=budget.deadline)
                    if outcome == "written":
                        for sender, receiver in ports:
                            frame = peers[receiver][0].read_frame(deadline=budget.deadline)
                            elapsed_ns = monotonic_ns() - sent_ns[sender]
                            self.assertEqual(frame, _routed(forwards[sender][index], receiver))
                            self.assertGreaterEqual(elapsed_ns, _DELAY_NS - 20_000_000)

                for _, channel in peers.values():
                    channel.shutdown(socket.SHUT_WR)
                results = service.result(timeout=3)
                for stream, _ in peers.values():
                    self.assertIsNone(stream.read_frame(deadline=budget.deadline))
            finally:
                cancelled.set()

        for (sender, receiver), result in zip(ports, results, strict=True):
            self.assertEqual(
                (result.instance_id, result.reason, result.cleanup_failed), (sender.instance_id, "ports-closed", False),
            )
            send_capture, receive_capture = result.captures
            self.assertEqual((send_capture.port, receive_capture.port), (sender, receiver))
            self.assertTrue(send_capture.eof and receive_capture.eof)
            rejected, *shaped = send_capture.exchanges
            self.assertEqual((rejected.ingress_frame, rejected.delivery, rejected.impairment), (denied[sender], None, None))
            for attempt, (exchange, outcome, raw) in enumerate(zip(shaped, _OUTCOMES, forwards[sender], strict=True), 1):
                observation = exchange.impairment
                self.assertIsNotNone(observation)
                self.assertEqual(exchange.ingress_frame, raw)
                self.assertEqual((observation.profile, observation.attempt, observation.outcome), (_PROFILE, attempt, outcome))
                expected = (receiver, _routed(raw, receiver))
                self.assertEqual((observation.egress, observation.frame), expected)
                if outcome == "loss":
                    self.assertEqual(observation.wait_ns, 0)
                    self.assertIsNone(exchange.delivery)
                else:
                    self.assertGreaterEqual(observation.wait_ns, _DELAY_NS)
                    self.assertIsNotNone(exchange.delivery)
                    self.assertEqual((exchange.delivery.egress, exchange.delivery.frame), expected)
            reverse, = receive_capture.exchanges
            self.assertEqual((reverse.ingress_frame, reverse.impairment), (controls[sender], None))
            self.assertIsNotNone(reverse.delivery)
            self.assertEqual((reverse.delivery.egress, reverse.delivery.frame), (sender, _routed(controls[sender], sender)))

        self._verify_retained_capture(tuple(environment for environment, _ in groups), results, world)

    def _verify_retained_capture(self, environments, results, world):
        root = Path(self.enterContext(TemporaryDirectory()))
        run_id = "a" * 32
        writer = EvidenceWriter(root, {
            "experiment_id": run_id,
            "fixture": {"id": "local-ethernet-shaping", "sha256": "b" * 64},
            "lab": {"binding_sha256": "c" * 64, "baseline_sha256": "d" * 64,
                    "snapshot_name": "test-snapshot", "vm_uuid": "12345678-1234-4234-8234-123456789abc"},
            "world": world.settings(), "world_sha256": world.sha256, "started_at": "2026-12-08T00:00:00Z",
            "collectors": [_LIFECYCLE.to_dict(), ETHERNET_BROKER_COLLECTOR.to_dict()], "replay_of": None,
            "required_coverage": [{"collector_id": _LIFECYCLE.id, "event_type": "lifecycle"}],
        })
        shutdown = canonical_json({result.instance_id: result.reason for result in results}) + b"\n"
        ended = {"clock_domain": "local-broker-lifecycle", "basis": "monotonic", "timestamp": results[0].window_end_ns}
        writer.add_artifact("local-broker-stop", _LIFECYCLE.id, BytesIO(shutdown))
        writer.add_event({
            "schema_version": 1, "experiment_id": run_id, "event_id": "broker-completed", "event_type": "lifecycle",
            "collector": _LIFECYCLE.to_dict(), "source_sequence": 1, "observed_at": ended, "payload": {"phase": "completed"},
            "raw_ref": {"artifact_id": "local-broker-stop", "offset": 0, "length": len(shutdown)},
        })
        lifecycle = {
            "collector_id": _LIFECYCLE.id, "event_type": "lifecycle", "status": "complete", "artifact_id": "local-broker-stop",
            "window_start": ended | {"timestamp": results[0].window_start_ns},
            "window_end": ended | {"timestamp": results[0].window_end_ns + 1},
        }
        coverage = ingest_ethernet_broker_capture(writer, environments, results)
        self.assertIs(coverage.status, CoverageStatus.PARTIAL)
        writer.seal(ended_at="2026-12-08T00:00:01Z", outcome="completed", exit_code=0, cleanup="verified",
                    coverage=[lifecycle, coverage.to_dict()], limitations=["Observations from owned local socketpairs."])
        bundle = EvidenceBundle.open(root, run_id)
        events = bundle.verify()
        verify_ethernet_broker_observations(bundle, events)
        payloads = tuple(event.to_dict()["payload"] for event in events if event.event_type is EventType.ETHERNET_EXCHANGE)
        for environment in environments:
            self.assertEqual(
                Counter(row["disposition"] for row in payloads if row["environment_id"] == environment.instance_id),
                {"written": 7, "simulated-loss": 2, "no-output": 1},
            )
