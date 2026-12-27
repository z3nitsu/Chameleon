# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise shaped peer and service delivery over owned anonymous Linux sockets."""

import socket
import sys
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, monotonic_ns

from chameleon.comparison import compare_bundles
from chameleon.comparison_verification import verify_comparison_report
from chameleon.config import read_json_object
from chameleon.controller import Budget
from chameleon.enterprise_demo_fixture import _client as enterprise_client
from chameleon.ethernet_broker_evidence import ingest_ethernet_broker_capture
from chameleon.ethernet_broker_format import ETHERNET_BROKER_COLLECTOR, ROW_HEADER
from chameleon.ethernet_broker_inventory import verify_ethernet_broker_observations
from chameleon.ethernet_stream import EthernetFrameStreamError
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, canonical_json
from chameleon.events import Collector, EventType
from chameleon.local_ethernet import open_local_ethernet_environments, serve_local_ethernet_environments
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_frames import decode_tcp_frame
from chameleon.network_policy import NetworkImpairment
from chameleon.replay import prepare_bundle_replay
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


def _groups(*, shaped, alpha_rate=None):
    document = read_json_object(_TOPOLOGY)
    sender = next(machine for machine in document["machines"] if machine["id"] == "sender")
    if shaped:
        sender["world"]["network"].update(
            latency_ms=_PROFILE.delay_ms, packet_loss_percent=_PROFILE.packet_loss_percent, loss_seed=_PROFILE.loss_seed,
        )
    plan = validate_network_environment(document)
    groups = []
    for instance in ("alpha", "beta"):
        instance_plan = plan
        if instance == "alpha" and alpha_rate is not None:
            capped = plan.settings()
            capped["version"] = 2
            for machine in capped["machines"]:
                machine["rate_bps"] = alpha_rate if machine["id"] == "sender" else None
            instance_plan = validate_network_environment(capped)
        attachments = tuple(
            NetworkAttachment(machine, f"{machine}-segment", "local-stream", f"{instance}-{machine}", machine, "generation")
            for machine in _ADDRESSES
        )
        ports = tuple(
            EthernetPort(instance, attachment, bytes((2, 0, 0, 0, 0, index)), bytes((2, 0, 0, 0, 1, index)))
            for index, attachment in enumerate(attachments, 1)
        )
        groups.append((NetworkEnvironmentBindings(instance, instance_plan, attachments), ports))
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
    def test_outage_changes_only_one_of_four_clients_in_overlapping_environments(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        topology = read_json_object(_TOPOLOGY.with_name("http-outage.v4.json"))
        scheduled = validate_network_environment(topology)
        world = validate_world(topology["machines"][0]["world"])
        topology["version"] = 2
        for machine in topology["machines"]:
            del machine["http_outage"], machine["http_proxy"]
        healthy = validate_network_environment(topology)
        groups, _ = _groups(shaped=False)
        groups = tuple((replace(env, plan=scheduled if env.instance_id == "alpha" else healthy), ports)
                       for env, ports in groups)
        self.assertEqual([port.guest_mac for port in groups[0][1]], [port.guest_mac for port in groups[1][1]])
        cancelled = Event()
        budget = Budget("local-ethernet-outage", monotonic() + 10, cancelled)
        with (
            open_local_ethernet_environments(groups, complete=True) as (runtimes, peers),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            service = pool.submit(
                serve_local_ethernet_environments, runtimes, budget=budget, max_ports=len(peers), max_frames_per_port=24,
            )
            try:
                self._exercise_http_rounds(peers, groups, budget.deadline)
                for _, channel in peers.values():
                    channel.shutdown(socket.SHUT_WR)
                results = service.result(timeout=3)
                for stream, _ in peers.values():
                    self.assertIsNone(stream.read_frame(deadline=budget.deadline))
            finally:
                cancelled.set()

        for (env, ports), result in zip(groups, results, strict=True):
            self.assertEqual((result.instance_id, result.reason, result.cleanup_failed), (env.instance_id, "ports-closed", False))
            for port, capture in zip(ports, result.captures, strict=True):
                self.assertTrue(capture.eof)
                self.assertEqual(capture.port, port)
                for exchange in capture.exchanges:
                    if exchange.delivery:
                        delivery = exchange.delivery
                        self.assertEqual(delivery.egress.instance_id, env.instance_id)
                        self.assertEqual(delivery.decision.source.machine_id, port.attachment.machine_id)
                        self.assertEqual(delivery.decision.environment_sha256, env.plan.sha256)
            # A denied peer port and an unplanned TEST-NET destination precede each allowed datagram.
            sender, receiver = result.captures
            self.assertEqual(len(sender.exchanges), 18)
            self.assertEqual(len(receiver.exchanges), 9)
            for index in (0, 6, 12):
                for rejected in sender.exchanges[index:index + 2]:
                    self.assertIsNone(rejected.delivery)
                    self.assertIsNone(rejected.impairment)
                self.assertEqual(sender.exchanges[index + 2].delivery.egress, receiver.port)
        self._seal_capture(root, "ac" * 16, tuple(env for env, _ in groups), results, world,
                           expected={"written": 15, "no-output": 12})

    def _exercise_http_rounds(self, peers, groups, deadline):
        def send(port, data):
            peers[port][0].write_frame(data, deadline=deadline)

        def receive(port):
            return peers[port][0].read_frame(deadline=deadline)

        # Read every reply before advancing to the next request in either instance.
        for number in (1, 2, 3):
            clients = []
            for group_index, (env, (sender, receiver)) in enumerate(groups):
                granted = _udp(sender, receiver, RECEIVER_PORT, f"round-{number}")
                send(sender, _udp(sender, receiver, RECEIVER_PORT + 2, "denied"))
                send(sender, udp_query(source=_ADDRESSES["sender"], target="203.0.113.20",
                                       source_mac=sender.guest_mac, dest_mac=sender.frontend_mac,
                                       port=RECEIVER_PORT, question=b"outside both plans"))
                send(sender, granted)
                self.assertEqual(receive(receiver), _routed(granted, receiver))
                for role, port in enumerate((sender, receiver)):
                    marker = 100 * group_index + 10 * role + number
                    prefix = "192.0.2" if port == sender else "198.51.100"
                    status = 503 if env.instance_id == "alpha" and port == sender and number == 2 else 200
                    client = enterprise_client(
                        port, _ADDRESSES[port.attachment.machine_id], f"{prefix}.53", f"{prefix}.80",
                        f"{prefix}.80", status, marker, _ADDRESSES["receiver"], proxy=False,
                    )
                    send(port, client.http_syn())
                    clients.append(client)
            pending = []
            for client in clients:
                reply = receive(client.port)
                isn = decode_tcp_frame(reply).sequence
                self.assertEqual(reply, client.expected_http_syn_ack(isn))
                send(client.port, client.http_request(isn))
                pending.append((client, isn))
            for client, isn in pending:
                frame = receive(client.port)
                self.assertEqual(frame, client.expected_http_response(isn))
                send(client.port, client.http_final_ack(isn, len(decode_tcp_frame(frame).payload)))

    def test_limited_adapter_refuses_the_whole_rate_capped_batch(self):
        groups, _ = _groups(shaped=False, alpha_rate=32_000)
        with self.assertRaisesRegex(EthernetFrameStreamError, "complete Ethernet"):
            with open_local_ethernet_environments(groups[::-1]):
                self.fail("Unexpected partial batch admission")

    def test_rate_only_applies_to_the_enrolled_sender_across_overlapping_groups(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        rate = 32_000
        baseline, plain = self._capture_bundle(root, run_id="a" * 32, shaped=False, padding=16)
        candidate, capped = self._capture_bundle(root, run_id="b" * 32, shaped=False, padding=16, alpha_rate=rate)
        self.assertNotEqual(plain, capped)
        report = compare_bundles([baseline], [candidate]).to_dict()
        saved = root / "comparison.json"
        saved.write_bytes(canonical_json(report))
        verify_comparison_report(saved, root)
        self.assertEqual(report["omitted_broker_measurements"], 0)
        rows = {(row["experiment_id"], row["environment_id"], row["ingress_machine"]): row
                for row in report["broker_measurements"]}
        self.assertEqual(len(rows), 8)
        for bundle in (baseline, candidate):
            run_id = bundle.manifest.run.experiment_id
            events = [event for event in bundle.verify() if event.event_type is EventType.ETHERNET_EXCHANGE]
            for instance in ("alpha", "beta"):
                for machine in ("sender", "receiver"):
                    row = rows[run_id, instance, machine]
                    limited_group = bundle is candidate and instance == "alpha"
                    self.assertEqual(row["plan_sha256"], capped if limited_group else plain)
                    self.assertEqual((row["configured_delay_ms"], row["configured_loss_percent"]), (0, 0))
                    self.assertEqual(row["observed_writes"], 8 if machine == "sender" else 1)
                    scoped = [event for event in events if (event.payload.environment_id, event.payload.ingress_machine)
                              == (instance, machine)]
                    if not limited_group or machine != "sender":
                        self.assertNotIn("configured_rate_bps", row)
                        self.assertIsNone(row["wait"])
                        self.assertTrue(all(event.payload.wait_ns is None for event in scoped))
                        continue
                    self.assertEqual(row["configured_rate_bps"], rate)
                    denied, *writes = scoped
                    self.assertEqual((denied.payload.disposition, denied.payload.wait_ns), ("no-output", None))
                    for index, event in enumerate(writes, 1):
                        _, _, _, size = ROW_HEADER.unpack_from(bundle.inspect(event.raw_ref))
                        self.assertEqual(event.payload.impairment_attempt, index)
                        self.assertGreaterEqual(event.payload.wait_ns * rate, size * 8_000_000_000)
                    low = min(writes, key=lambda event: event.payload.wait_ns)
                    high = max(writes, key=lambda event: event.payload.wait_ns)
                    wait = row["wait"]
                    self.assertEqual((wait["sample_count"], wait["min_ns"], wait["max_ns"]),
                                     (8, low.payload.wait_ns, high.payload.wait_ns))
                    self._assert_reference(bundle, wait["min_reference"], low)
                    self._assert_reference(bundle, wait["max_reference"], high)

    def test_identical_addresses_get_independent_seeded_loss_and_real_delayed_delivery(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        baseline, baseline_plan = self._capture_bundle(root, run_id="a" * 32, shaped=False)
        candidate, candidate_plan = self._capture_bundle(root, run_id="b" * 32, shaped=True)
        self.assertNotEqual(baseline_plan, candidate_plan)
        report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual((report["schema_version"], report["omitted_broker_measurements"]), (2, 0))
        measurements = {
            (row["experiment_id"], row["environment_id"], row["ingress_machine"]): row
            for row in report["broker_measurements"]
        }
        self.assertEqual(len(measurements), 8)

        for bundle, plan in ((baseline, baseline_plan), (candidate, candidate_plan)):
            run_id = bundle.manifest.run.experiment_id
            events = tuple(event for event in bundle.verify() if event.event_type is EventType.ETHERNET_EXCHANGE)
            for instance in ("alpha", "beta"):
                for machine in ("sender", "receiver"):
                    with self.subTest(run=run_id, instance=instance, machine=machine):
                        row = measurements[run_id, instance, machine]
                        self.assertEqual((row["plan_sha256"], row["ingress_network"]), (plan, f"{machine}-segment"))
                        scoped = tuple(event for event in events if (
                            event.payload.environment_id, event.payload.ingress_machine,
                        ) == (instance, machine))
                        counts = row["observed_writes"], row["observed_simulated_losses"], row["observed_no_outputs"]
                        profile = row["configured_delay_ms"], row["configured_loss_percent"], row["configured_loss_seed"]
                        if bundle is candidate and machine == "sender":
                            self.assertEqual(counts, (6, 2, 1))
                            self.assertEqual(profile, (_PROFILE.delay_ms, _PROFILE.packet_loss_percent, _PROFILE.loss_seed))
                            first_loss = next(event for event in scoped if event.payload.disposition == "simulated-loss")
                            self._assert_reference(bundle, row["simulated_loss_reference"], first_loss)
                            writes = tuple(event for event in scoped if event.payload.disposition == "written")
                            low = min(writes, key=lambda event: event.payload.wait_ns)
                            high = max(writes, key=lambda event: event.payload.wait_ns)
                            wait = row["wait"]
                            self.assertEqual((wait["sample_count"], wait["min_ns"], wait["max_ns"]),
                                             (6, low.payload.wait_ns, high.payload.wait_ns))
                            self.assertGreaterEqual(wait["min_ns"], _DELAY_NS)
                            self._assert_reference(bundle, wait["min_reference"], low)
                            self._assert_reference(bundle, wait["max_reference"], high)
                        else:
                            self.assertEqual(counts, (8, 0, 1) if machine == "sender" else (1, 0, 0))
                            self.assertEqual(profile, (0, 0, None))
                            self.assertIsNone(row["simulated_loss_reference"])
                            self.assertIsNone(row["wait"])

    def _assert_reference(self, bundle, reference, event):
        self.assertEqual(reference, {
            "experiment_id": event.experiment_id, "event_id": event.event_id,
            "observed_at": event.observed_at.to_dict(), "raw_ref": event.raw_ref.to_dict(),
        })
        self.assertTrue(bundle.inspect(event.raw_ref).startswith(b"CHE1"))

    def _capture_bundle(self, root, *, run_id, shaped, alpha_rate=None, padding=0):
        groups, world = _groups(shaped=shaped, alpha_rate=alpha_rate)
        outcomes = _OUTCOMES if shaped else ("written",) * len(_OUTCOMES)
        ports = tuple(pair for _, pair in groups)
        self.assertEqual(tuple(port.guest_mac for port in ports[0]), tuple(port.guest_mac for port in ports[1]))
        controls = {sender: _udp(receiver, sender, CONTROL_PORT, "control") for sender, receiver in ports}
        denied = {sender: _udp(sender, receiver, RECEIVER_PORT + 2, "outside grant") for sender, receiver in ports}
        forwards = {
            sender: tuple(_udp(sender, receiver, RECEIVER_PORT, f"attempt {attempt}" + "." * (padding * attempt))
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

                for index, outcome in enumerate(outcomes):
                    sent_ns = {}
                    for sender, _ in ports:
                        sent_ns[sender] = monotonic_ns()
                        peers[sender][0].write_frame(forwards[sender][index], deadline=budget.deadline)
                    if outcome == "written":
                        for sender, receiver in ports:
                            frame = peers[receiver][0].read_frame(deadline=budget.deadline)
                            elapsed_ns = monotonic_ns() - sent_ns[sender]
                            self.assertEqual(frame, _routed(forwards[sender][index], receiver))
                            if shaped:
                                self.assertGreaterEqual(elapsed_ns, _DELAY_NS - 20_000_000)
                            if alpha_rate is not None and sender.instance_id == "alpha":
                                self.assertGreaterEqual(elapsed_ns * alpha_rate, len(frame) * 8_000_000_000)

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
            rejected, *attempts = send_capture.exchanges
            self.assertEqual((rejected.ingress_frame, rejected.delivery, rejected.impairment), (denied[sender], None, None))
            for attempt, (exchange, outcome, raw) in enumerate(zip(attempts, outcomes, forwards[sender], strict=True), 1):
                observation = exchange.impairment
                self.assertEqual(exchange.ingress_frame, raw)
                expected = (receiver, _routed(raw, receiver))
                if shaped:
                    self.assertIsNotNone(observation)
                    self.assertEqual((observation.profile, observation.attempt, observation.outcome), (_PROFILE, attempt, outcome))
                    self.assertEqual((observation.egress, observation.frame), expected)
                    if outcome == "written":
                        self.assertGreaterEqual(observation.wait_ns, _DELAY_NS)
                    else:
                        self.assertEqual(observation.wait_ns, 0)
                elif alpha_rate is not None and sender.instance_id == "alpha":
                    self.assertIsNotNone(observation)
                    self.assertEqual(observation.profile, NetworkImpairment(0, 0, None, rate_bps=alpha_rate))
                    self.assertEqual((observation.attempt, observation.outcome), (attempt, "written"))
                    self.assertEqual((observation.egress, observation.frame), expected)
                    self.assertGreaterEqual(observation.wait_ns * alpha_rate, len(expected[1]) * 8_000_000_000)
                    # The first capture is the denied probe, so each write has a previous completion.
                    times = send_capture.completed_ns
                    self.assertGreaterEqual(times[attempt] - times[attempt - 1], observation.wait_ns)
                else:
                    self.assertIsNone(observation)
                if outcome == "loss":
                    self.assertIsNone(exchange.delivery)
                else:
                    self.assertIsNotNone(exchange.delivery)
                    self.assertEqual((exchange.delivery.egress, exchange.delivery.frame), expected)
            reverse, = receive_capture.exchanges
            self.assertEqual((reverse.ingress_frame, reverse.impairment), (controls[sender], None))
            self.assertIsNotNone(reverse.delivery)
            self.assertEqual((reverse.delivery.egress, reverse.delivery.frame), (sender, _routed(controls[sender], sender)))

        environments = tuple(environment for environment, _ in groups)
        if alpha_rate is None:
            self.assertEqual(environments[0].plan, environments[1].plan)
        expected = {"written": 7, "simulated-loss": 2, "no-output": 1} if shaped else {"written": 9, "no-output": 1}
        bundle = self._seal_capture(root, run_id, environments, results, world, expected=expected)
        return bundle, environments[0].plan.sha256

    def _seal_capture(self, root, run_id, environments, results, world, *, expected):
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
        plan = prepare_bundle_replay(bundle, manifest_sha256=bundle.manifest.sha256).to_dict()
        plans = {environment.plan.sha256: environment.plan for environment in environments}
        self.assertEqual(plan["schema_version"], 2)
        self.assertEqual(plan["network_plans"], [
            {"plan_sha256": digest, "plan": enrolled.settings()} for digest, enrolled in sorted(plans.items())
        ])
        self.assertEqual(plan["network_environments"], [
            {"instance_id": environment.instance_id, "plan_sha256": environment.plan.sha256}
            for environment in environments
        ])
        payloads = tuple(event.to_dict()["payload"] for event in events if event.event_type is EventType.ETHERNET_EXCHANGE)
        for environment in environments:
            self.assertEqual(
                Counter(row["disposition"] for row in payloads if row["environment_id"] == environment.instance_id),
                expected,
            )
        return bundle
