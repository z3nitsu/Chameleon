# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal and compare private Ethernet observations without VM or socket activity."""

import json
import tempfile
import unittest
from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
from struct import Struct
from threading import Event as CancelEvent
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.__main__ import main
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.ethernet_broker_evidence import ingest_ethernet_broker_capture
from chameleon.ethernet_broker_format import ETHERNET_BROKER_COLLECTOR, INVENTORY_ID
from chameleon.ethernet_broker_inventory import verify_ethernet_broker_inventory
from chameleon.events import Collector, EventType, RawReference
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, EvidenceError, canonical_json
from chameleon.network_dns_port import respond_to_dns_frame
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet_shaping import EthernetEgressShaper, ImpairmentObservation, SimulatedPacketLoss
from chameleon.network_frames import (
    ArpRequest, UdpFrame, decode_network_frame, decode_tcp_frame, encode_arp_reply, encode_tcp_reply, encode_udp_reply,
    route_udp_frame,
)
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.network_policy import NetworkPolicy
from chameleon.network_service_wire import dns_reply, http_response_bytes
from chameleon.network_tcp_service import TcpServicePort
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.simulation import DNS_PORT, HTTP_PORT, HTTP_PROXY_PORT
from chameleon.simulator_http import build_http_readiness_request, verify_http_readiness_reply
from chameleon.worlds import load_world, validate_world
from test_network_dns_port import QUESTION, arp_request, checksum, udp_query
from test_network_environment import grant
from test_network_peer_port import PAYLOAD, UDP_PORT, ports_for
from test_network_policy import BROKEN, DNS_FRONTEND, FINANCE, GHOST, HTTP_FRONTEND, SLOW, machine_settings, policy_fixture
from test_network_tcp_peer import ACK, CLIENT_ISN, CLIENT_PORT, PSH, SYN, tcp_peer_frame


_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_LIFECYCLE = Collector("fixture-lifecycle", "1.0.0")
_START = "2026-12-08T00:00:00Z"
_END = "2026-12-08T00:00:01Z"
_WINDOW_START = 1_000_000
_WINDOW_END = 2_000_000
_ROW_HEADER = Struct("!4sHHH")


def _utc(value):
    return {"basis": "utc", "clock_domain": "controller", "timestamp": value}


def _read_row(raw):
    magic, metadata_bytes, ingress_bytes, egress_bytes = _ROW_HEADER.unpack_from(raw)
    metadata_end = _ROW_HEADER.size + metadata_bytes
    ingress_end = metadata_end + ingress_bytes
    if magic != b"CHE1" or ingress_end + egress_bytes != len(raw):
        raise AssertionError("The observed row locator does not cover one complete broker record")
    return json.loads(raw[_ROW_HEADER.size:metadata_end]), raw[metadata_end:ingress_end], raw[ingress_end:]


class EthernetBrokerEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        _, self.primary, self.foreign = policy_fixture()

    def _capture(self, *, shaped, starting_environment=None):
        name = "slow-internet" if shaped else "ghost-internet"
        world = load_world(_EXAMPLES / f"{name}.v1.json")
        if shaped:
            settings = world.settings()
            settings["network"]["packet_loss_percent"] = 100
            world = validate_world(settings)

        starting_environment = self.primary if starting_environment is None else starting_environment
        settings = starting_environment.plan.settings()
        source = next(machine for machine in settings["machines"] if machine["id"] == GHOST)
        source["world"] = world.settings()
        settings["allow"] = [grant(GHOST, FINANCE, "udp", UDP_PORT), grant(FINANCE, GHOST, "udp", UDP_PORT)]
        environment = replace(starting_environment, plan=validate_network_environment(settings))
        ports = ports_for(environment)
        router = EthernetPeerRouter(environment, tuple(ports.values()), apply_shaping=True)

        def packet(origin, destination, port=UDP_PORT):
            ingress = ports[origin]
            return udp_query(source=machine_settings(environment, origin)["address"],
                             target=machine_settings(environment, destination)["address"], source_mac=ingress.guest_mac,
                             dest_mac=ingress.frontend_mac, port=port, question=PAYLOAD)

        ingress = ports[GHOST]
        denied = packet(GHOST, FINANCE, UDP_PORT + 1)
        self.assertIsNone(router.route(ingress, denied))
        captured = {GHOST: (EthernetExchange(ingress, denied, None),)}

        if shaped:
            original = packet(GHOST, FINANCE)
            delivery = router.route(ingress, original)
            self.assertIsNotNone(delivery)
            self.assertEqual(delivery.egress, ports[FINANCE])
            writer = Mock()
            shaper = EthernetEgressShaper(GHOST, delivery.decision.shaping)
            with self.assertRaises(SimulatedPacketLoss) as dropped:
                shaper.transmit(delivery.egress, delivery.frame, deadline=monotonic() + 5, revoked=CancelEvent(), write=writer)
            writer.assert_not_called()
            captured[GHOST] += (EthernetExchange(ingress, original, None, dropped.exception.observation),)

        reverse = packet(FINANCE, GHOST)
        routed = router.route(ports[FINANCE], reverse)
        self.assertIsNotNone(routed)
        self.assertEqual(routed.egress, ingress)
        written = EthernetDelivery(ports[FINANCE], routed.egress, routed.decision, routed.kind, routed.frame)
        captured[FINANCE] = (EthernetExchange(ports[FINANCE], reverse, written),)

        # Deliberately provide captures in a different order from event completions.
        captures = []
        for machine, port in sorted(ports.items(), reverse=True):
            exchanges = captured.get(machine, ())
            first_offset = 10 if machine == GHOST else 30
            timestamps = tuple(_WINDOW_START + first_offset + 10 * index for index in range(len(exchanges)))
            captures.append(EthernetPortCapture(port, exchanges, False, timestamps))
        result = EthernetServiceResult(environment.instance_id, "deadline", None, tuple(captures), False,
                                       _WINDOW_START, _WINDOW_END, environment.plan.sha256)
        return world, environment, result

    def _delayed_capture(self, waits):
        world, enrollment, result = self._capture(shaped=False)
        topology = enrollment.plan.settings()
        sender = next(machine for machine in topology["machines"] if machine["id"] == FINANCE)
        settings = validate_world(sender["world"]).settings()
        settings["name"] = "custom"
        settings["network"]["latency_ms"] = 1
        sender["world"] = validate_world(settings).settings()
        enrollment = replace(enrollment, plan=validate_network_environment(topology))
        source = next(capture for capture in result.captures if capture.port.attachment.machine_id == FINANCE)
        original, = source.exchanges
        router = EthernetPeerRouter(enrollment, tuple(cap.port for cap in result.captures), apply_shaping=True)
        routed = router.route(source.port, original.ingress_frame)
        self.assertIsNotNone(routed)
        delivery = EthernetDelivery(source.port, routed.egress, routed.decision, routed.kind, routed.frame)
        completed = _WINDOW_START
        timestamps, exchanges = [], []
        for attempt, wait in enumerate(waits, 1):
            completed += wait + 100_000
            timestamps.append(completed)
            observation = ImpairmentObservation(routed.decision.shaping, attempt, routed.egress, routed.frame, "written", wait)
            exchanges.append(EthernetExchange(source.port, original.ingress_frame, delivery, observation))
        shaped = replace(source, exchanges=tuple(exchanges), completed_ns=tuple(timestamps))
        result = replace(result, environment_sha256=enrollment.plan.sha256, window_end_ns=completed + 100_000,
                         captures=tuple(shaped if cap is source else cap for cap in result.captures))
        return world, enrollment, result

    def _frontend_capture(self):
        environment = self.primary
        world = validate_world(machine_settings(environment, GHOST)["world"])
        ports = ports_for(environment)
        policy = NetworkPolicy((environment,))
        router = EthernetPeerRouter(environment, tuple(ports.values()), tcp_peers=True)

        def request(machine, build, **fields):
            return build(source=machine_settings(environment, machine)["address"], **fields)

        ghost, broken, finance = (ports[machine] for machine in (GHOST, BROKEN, FINANCE))
        ghost_query = request(GHOST, udp_query, source_mac=ghost.guest_mac, dest_mac=ghost.frontend_mac)
        broken_query = request(BROKEN, udp_query, source_mac=broken.guest_mac, dest_mac=broken.frontend_mac)
        dns_arp = request(GHOST, arp_request, source_mac=ghost.guest_mac, sender_mac=ghost.guest_mac, target=DNS_FRONTEND)
        http_arp = request(GHOST, arp_request, source_mac=ghost.guest_mac, sender_mac=ghost.guest_mac, target=HTTP_FRONTEND)
        peer_arp = request(FINANCE, arp_request, source_mac=finance.guest_mac, sender_mac=finance.guest_mac,
                           target=machine_settings(environment, SLOW)["address"])
        http_neighbor = decode_network_frame(http_arp)
        self.assertIsInstance(http_neighbor, ArpRequest)
        observations = (
            (ghost, dns_arp, respond_to_dns_frame(policy, ghost, dns_arp)),
            (ghost, ghost_query, respond_to_dns_frame(policy, ghost, ghost_query)),
            (ghost, http_arp, TcpServicePort(policy, ghost).arp_reply(http_neighbor)),
            (broken, broken_query, respond_to_dns_frame(policy, broken, broken_query)),
            (finance, peer_arp, router.route(finance, peer_arp)),
        )
        captures = {port: [] for port in ports.values()}
        for index, (port, ingress, reply) in enumerate(observations, 1):
            self.assertIsNotNone(reply)
            delivery = EthernetDelivery(port, port, reply.decision, reply.kind, reply.frame)
            captures[port].append((EthernetExchange(port, ingress, delivery), _WINDOW_START + index))
        result = EthernetServiceResult(environment.instance_id, "deadline", None, tuple(
            EthernetPortCapture(port, tuple(exchange for exchange, _ in observed), False,
                                tuple(stamp for _, stamp in observed)) for port, observed in captures.items()
        ), False, _WINDOW_START, _WINDOW_END, environment.plan.sha256)
        return world, environment, result

    def _writer(self, run_id, world, *, broker_version=ETHERNET_BROKER_COLLECTOR.version):
        writer = EvidenceWriter(self.root, {
            "experiment_id": run_id,
            "fixture": {"id": "ethernet-fixture", "sha256": "a" * 64},
            "lab": {
                "binding_sha256": "b" * 64, "baseline_sha256": "c" * 64,
                "snapshot_name": "approved-snapshot", "vm_uuid": "12345678-1234-4234-8234-123456789abc",
            },
            "world": world.settings(), "world_sha256": world.sha256, "started_at": _START,
            "collectors": [_LIFECYCLE.to_dict(), {"id": ETHERNET_BROKER_COLLECTOR.id, "version": broker_version}],
            "required_coverage": [{"collector_id": _LIFECYCLE.id, "event_type": "lifecycle"}], "replay_of": None,
        })
        raw = b"fixture completed\n"
        writer.add_artifact("fixture-log", _LIFECYCLE.id, BytesIO(raw))
        writer.add_event({
            "schema_version": 1, "experiment_id": run_id, "event_id": "fixture-completed", "event_type": "lifecycle",
            "collector": _LIFECYCLE.to_dict(), "source_sequence": 1, "observed_at": _utc("2026-12-08T00:00:00.5Z"),
            "raw_ref": {"artifact_id": "fixture-log", "offset": 0, "length": len(raw)}, "payload": {"phase": "completed"},
        })
        return writer

    def _seal(self, run_id, world, environment, result):
        writer = self._writer(run_id, world)
        coverage = ingest_ethernet_broker_capture(writer, (environment,), (result,))
        self.assertIs(coverage.status, CoverageStatus.PARTIAL)
        self.assertEqual(coverage.event_type, EventType.ETHERNET_EXCHANGE)
        self.assertEqual(coverage.artifact_id, INVENTORY_ID)
        self.assertEqual((coverage.window_start.timestamp, coverage.window_end.timestamp),
                         (result.window_start_ns, result.window_end_ns))
        return self._publish(writer, coverage.to_dict())

    def _publish(self, writer, broker_scope):
        writer.seal(ended_at=_END, outcome="completed", exit_code=0, cleanup="verified", coverage=[{
            "collector_id": _LIFECYCLE.id, "event_type": "lifecycle", "status": "complete",
            "window_start": _utc(_START), "window_end": _utc(_END), "artifact_id": "fixture-log",
        }, broker_scope], limitations=["Synthetic broker-only observations in a private fixture environment."])
        return EvidenceBundle.open(self.root, writer.run_metadata.experiment_id)

    def _reseal_exchange(self, source, world, run_id, event, metadata, ingress, egress, *, coverage_end=None):
        writer = self._writer(run_id, world)
        encoded = canonical_json(metadata)
        raw = _ROW_HEADER.pack(b"CHE1", len(encoded), len(ingress), len(egress)) + encoded + ingress + egress
        reference = event.raw_ref
        for artifact in source.manifest.artifacts:
            if artifact.collector_id != ETHERNET_BROKER_COLLECTOR.id:
                continue
            with source.open_artifact(artifact.artifact_id) as stream:
                data = stream.read()
            if artifact.artifact_id == reference.artifact_id:
                end = reference.offset + reference.length
                data = data[:reference.offset] + raw + data[end:]
            writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(data))

        for original in source.events():
            if original.event_type is not EventType.ETHERNET_EXCHANGE:
                continue
            row = {**original.to_dict(), "experiment_id": run_id}
            if original.event_id == event.event_id:
                row["payload"] = metadata["payload"]
                row["raw_ref"]["length"] = len(raw)
                row["observed_at"]["timestamp"] = metadata["completed_ns"]
            elif original.raw_ref.artifact_id == reference.artifact_id and original.raw_ref.offset > reference.offset:
                row["raw_ref"]["offset"] += len(raw) - reference.length
            writer.add_event(row)

        coverage, = [scope for scope in source.manifest.coverage if scope.event_type is EventType.ETHERNET_EXCHANGE]
        scope = coverage.to_dict()
        if coverage_end is not None:
            scope["window_end"]["timestamp"] = coverage_end
        result = self._publish(writer, scope)
        altered = next(item for item in result.verify() if item.event_id == event.event_id)
        self.assertEqual(_read_row(result.inspect(altered.raw_ref)), (metadata, ingress, egress))
        self.assertEqual(altered.to_dict()["payload"], metadata["payload"])
        return result

    def _cli_read(self, bundle, *, event_id=None, replay=False):
        run_id = bundle.manifest.run.experiment_id
        command = ["replay", "prepare"] if replay else ["evidence", "verify" if event_id is None else "inspect"]
        args = [*command, str(self.root), run_id]
        if event_id is not None:
            args.append(event_id)
        if event_id is not None or replay:
            args.extend(["--manifest-sha256", bundle.manifest.sha256])
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(args)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_seals_original_frames_and_compares_broker_findings_without_claiming_absence(self):
        baseline = self._seal("1" * 32, *self._capture(shaped=False))
        world, environment, result = self._capture(shaped=True)
        candidate = self._seal("2" * 32, world, environment, result)
        events = [event for event in candidate.verify() if event.event_type is EventType.ETHERNET_EXCHANGE]
        originals = {capture.port.attachment.machine_id: capture.exchanges for capture in result.captures}
        expected = (
            ("no-output", originals[GHOST][0], b"", 1),
            ("simulated-loss", originals[GHOST][1], originals[GHOST][1].impairment.frame, 2),
            ("written", originals[FINANCE][0], originals[FINANCE][0].delivery.frame, 1),
        )
        offset = 0
        for event, (state, original, outgoing, port_sequence) in zip(events, expected, strict=True):
            self.assertEqual(event.collector, Collector("ethernet-broker", "1.0.0"))
            self.assertEqual((event.payload.environment_id, event.payload.disposition), (environment.instance_id, state))
            self.assertEqual(event.raw_ref.offset, offset)
            metadata, incoming, selected = _read_row(candidate.inspect(event.raw_ref))
            offset += event.raw_ref.length
            self.assertEqual(metadata, {"completed_ns": event.observed_at.timestamp, "port_sequence": port_sequence,
                                        "payload": event.to_dict()["payload"]})
            self.assertEqual((incoming, selected), (original.ingress_frame, outgoing))

        loss = events[1]
        self.assertEqual((loss.payload.ingress_machine, loss.payload.egress_machine, loss.payload.egress_network),
                         (GHOST, FINANCE, "finance"))
        self.assertEqual((loss.payload.impairment_attempt, loss.payload.wait_ns, loss.payload.delivery_kind), (1, 0, None))
        with candidate.open_artifact(INVENTORY_ID) as inventory_stream:
            inventory = json.load(inventory_stream)
        recorded, = inventory["environments"]
        self.assertEqual((recorded["plan_sha256"], recorded["plan"]), (environment.plan.sha256, environment.plan.settings()))

        report = compare_bundles([baseline], [candidate]).to_dict()
        broker_scope, = [row for row in report["scopes"] if row["event_type"] == "ethernet-exchange"]
        self.assertIsNone(broker_scope["matched_controller_window_us"])
        self.assertEqual([run["absence_blocked_by"] for run in broker_scope["runs"]], ["coverage-partial"] * 2)
        findings = {item["normalized"]["disposition"]: item for item in report["findings"]
                    if item["event_type"] == "ethernet-exchange"}
        self.assertEqual(set(findings), {"no-output", "simulated-loss", "written"})
        self.assertEqual([findings[state]["classification"] for state in ("no-output", "written")], ["observed-in-both"] * 2)
        loss_finding = findings["simulated-loss"]
        self.assertEqual(loss_finding["classification"], "indeterminate")
        self.assertEqual(loss_finding["baseline"]["runs"][0]["comparison_limited_by"], "coverage-partial")
        self.assertEqual(loss_finding["baseline"]["observed_absence_runs"], 0)
        self.assertEqual(loss_finding["candidate"]["runs"][0]["status"], "observed")
        self.assertNotIn("impairment_attempt", loss_finding["normalized"])
        self.assertNotIn("wait_ns", loss_finding["normalized"])
        ref, = loss_finding["candidate"]["runs"][0]["references"]
        self.assertEqual(ref["event_id"], loss.event_id)
        self.assertEqual(candidate.inspect(RawReference.from_mapping(ref["raw_ref"])), candidate.inspect(loss.raw_ref))

    def test_broker_measurements_preserve_run_profiles_and_exact_loss_and_wait_references(self):
        baseline_id, candidate_id = "1" * 32, "2" * 32
        baseline = self._seal(baseline_id, *self._delayed_capture((1_400_000, 1_000_000, 1_800_000)))
        candidate = self._seal(candidate_id, *self._capture(shaped=True))
        report = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual((report["schema_version"], report["omitted_broker_measurements"]), (2, 0))
        rows = report["broker_measurements"]
        self.assertEqual([(row["environment_id"], row["ingress_machine"], row["experiment_id"]) for row in rows], [
            ("primary", GHOST, baseline_id), ("primary", GHOST, candidate_id),
            ("primary", FINANCE, baseline_id), ("primary", FINANCE, candidate_id),
        ])
        baseline_denied, candidate_loss, baseline_delay, candidate_write = rows

        def reference(event):
            record = event.to_dict()
            return {key: record[key] for key in ("experiment_id", "event_id", "observed_at", "raw_ref")}

        minimum, maximum = [event for event in baseline.verify()
                            if getattr(event.payload, "wait_ns", None) in (1_000_000, 1_800_000)]
        loss, = [event for event in candidate.verify() if getattr(event.payload, "disposition", None) == "simulated-loss"]
        expected = [
            (baseline, baseline_denied, "engineering", (0, 0, None), (0, 0, 1), None, None),
            (candidate, candidate_loss, "engineering", (150, 100, 1), (0, 1, 1), reference(loss), None),
            (baseline, baseline_delay, "finance", (1, 0, None), (3, 0, 0), None, {
                "sample_count": 3, "min_ns": 1_000_000, "max_ns": 1_800_000,
                "min_reference": reference(minimum), "max_reference": reference(maximum),
            }),
            (candidate, candidate_write, "finance", (0, 0, None), (1, 0, 0), None, None),
        ]
        for bundle, row, network, profile, counts, loss_ref, waits in expected:
            with self.subTest(run_id=row["experiment_id"], machine=row["ingress_machine"]):
                with bundle.open_artifact(INVENTORY_ID) as stream:
                    inventory = json.load(stream)
                self.assertEqual((row["ingress_network"], row["plan_sha256"]),
                                 (network, inventory["environments"][0]["plan_sha256"]))
                self.assertEqual((row["configured_delay_ms"], row["configured_loss_percent"], row["configured_loss_seed"]), profile)
                self.assertEqual((row["observed_writes"], row["observed_simulated_losses"], row["observed_no_outputs"]), counts)
                self.assertEqual((row["simulated_loss_reference"], row["wait"]), (loss_ref, waits))

        saved = self.root / "report.json"

        def verify_saved(body):
            data = canonical_json(body) + b"\n"
            saved.write_bytes(data)
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(["verify-report", str(saved), str(self.root)])
            self.assertEqual(saved.read_bytes(), data)
            return code, stdout.getvalue(), stderr.getvalue(), sha256(data).hexdigest()

        legacy = compare_bundles([baseline], [candidate], report_schema_version=1).to_dict()
        self.assertEqual(legacy["schema_version"], 1)
        self.assertNotIn("broker_measurements", legacy)
        self.assertNotIn("omitted_broker_measurements", legacy)
        for body in (legacy, report):
            with self.subTest(schema=body["schema_version"]):
                code, output, error, digest = verify_saved(body)
                self.assertEqual((code, error), (0, ""))
                result = json.loads(output)
                self.assertEqual((result["kind"], result["report_sha256"]), ("strict", digest))
                self.assertEqual(result["baseline"], [{"experiment_id": baseline_id, "manifest_sha256": baseline.manifest.sha256}])
                self.assertEqual(result["candidate"], [{"experiment_id": candidate_id, "manifest_sha256": candidate.manifest.sha256}])

        forged = deepcopy(report)
        forged["broker_measurements"][2]["wait"]["min_reference"] = reference(loss)
        code, output, error, _ = verify_saved(forged)
        self.assertEqual((code, output), (1, ""))
        self.assertIn("differs from the recomputed comparison", json.loads(error)["error"])

        with patch("chameleon.comparison.MAX_BROKER_REPORTS", 2):
            limited = compare_bundles([baseline], [candidate]).to_dict()
        self.assertEqual(limited["broker_measurements"], rows[:2])
        self.assertEqual(limited["omitted_broker_measurements"], 2)

    def test_invalid_results_and_collector_version_leave_pending_bundle_unchanged(self):
        world, environment, result = self._capture(shaped=True)
        source = next(capture for capture in result.captures if capture.port.attachment.machine_id == GHOST)
        no_output, shaped = source.exchanges
        foreign = ports_for(self.foreign)[FINANCE]
        altered_loss = replace(shaped, impairment=replace(shaped.impairment, egress=foreign))
        invented_loss = replace(shaped, impairment=replace(shaped.impairment, frame=shaped.ingress_frame))
        egress = shaped.impairment.egress
        denied_rewrite = route_udp_frame(no_output.ingress_frame, router_mac=egress.frontend_mac, guest_mac=egress.guest_mac)
        self.assertIsNotNone(denied_rewrite)
        unauthorized_loss = replace(shaped, ingress_frame=no_output.ingress_frame,
                                    impairment=replace(shaped.impairment, frame=denied_rewrite))
        bad_wait = replace(shaped, impairment=replace(shaped.impairment, wait_ns=1))
        writer_capture = next(capture for capture in result.captures if capture.port.attachment.machine_id == FINANCE)
        written, = writer_capture.exchanges
        bad_write = replace(written, delivery=replace(written.delivery, frame=written.ingress_frame))

        def altered_capture(**changes):
            return replace(result, captures=tuple(replace(source, **changes) if cap is source else cap for cap in result.captures))

        cases = (
            ("wrong-plan", replace(result, environment_sha256="0" * 64), "1.0.0", "environment result"),
            ("foreign-egress", altered_capture(exchanges=(no_output, altered_loss)), "1.0.0", "impairment observation"),
            ("invented-loss-bytes", altered_capture(exchanges=(no_output, invented_loss)), "1.0.0", "exact routed frame"),
            ("missing-loss-grant", altered_capture(exchanges=(no_output, unauthorized_loss)), "1.0.0", "directed grant"),
            ("out-of-window", altered_capture(completed_ns=(source.completed_ns[0], _WINDOW_END)), "1.0.0", "broker exchange"),
            ("invalid-wait", altered_capture(exchanges=(no_output, bad_wait)), "1.0.0", "loss contradicts"),
            ("wrong-version", result, "2.0.0", "does not enroll"),
            ("changed-egress-bytes", replace(result, captures=tuple(
                replace(cap, exchanges=(bad_write,)) if cap is writer_capture else cap for cap in result.captures
            )), "1.0.0", "exact routed frame"),
        )
        for index, (case, invalid, version, expected_error) in enumerate(cases, 3):
            run_id = f"{index:032x}"
            writer = self._writer(run_id, world, broker_version=version)
            directory = self.root / run_id
            original = {path.name: path.read_bytes() for path in directory.iterdir()}
            with self.subTest(case=case):
                with self.assertRaisesRegex(EvidenceError, expected_error):
                    ingest_ethernet_broker_capture(writer, (environment,), (invalid,))
                self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, original)

    def test_comparison_keeps_overlapping_machine_ids_in_separate_environments(self):
        world, first, first_result = self._capture(shaped=False)
        _, second, second_result = self._capture(shaped=False, starting_environment=self.foreign)
        observed = self._writer("8" * 32, world)
        observed_scope = ingest_ethernet_broker_capture(observed, (first, second), (second_result, first_result))
        retained = self._publish(observed, observed_scope.to_dict())

        quiet = self._writer("9" * 32, world)
        empty = tuple(replace(result, captures=tuple(
            replace(capture, exchanges=(), completed_ns=()) for capture in result.captures
        )) for result in (first_result, second_result))
        unavailable = ingest_ethernet_broker_capture(quiet, (first, second), empty)
        self.assertIs(unavailable.status, CoverageStatus.UNAVAILABLE)
        quiet_run = self._publish(quiet, unavailable.to_dict())

        report = compare_bundles([quiet_run], [retained]).to_dict()
        findings = [item for item in report["findings"] if item["event_type"] == "ethernet-exchange"]
        self.assertEqual(len(findings), 4)
        self.assertEqual({item["normalized"]["environment_id"] for item in findings}, {first.instance_id, second.instance_id})
        self.assertTrue(all(item["classification"] == "indeterminate" for item in findings))
        self.assertEqual([(row["environment_id"], row["ingress_machine"], row["experiment_id"])
                          for row in report["broker_measurements"]], [
            (environment.instance_id, machine, retained.manifest.run.experiment_id)
            for environment in (first, second) for machine in (GHOST, FINANCE)
        ])

    def test_comparison_rejects_resealed_inventory_count_mismatch(self):
        world, environment, result = self._capture(shaped=False)
        baseline = self._seal("a" * 32, world, environment, result)
        altered = self._writer("b" * 32, world)
        for artifact in baseline.manifest.artifacts:
            if artifact.collector_id != ETHERNET_BROKER_COLLECTOR.id:
                continue
            with baseline.open_artifact(artifact.artifact_id) as stream:
                raw = stream.read()
            if artifact.artifact_id == INVENTORY_ID:
                inventory = json.loads(raw)
                inventory["environments"][0]["ports"][0]["exchanges"] += 1
                raw = canonical_json(inventory) + b"\n"
            altered.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(raw))
        for event in baseline.events():
            if event.event_type is EventType.ETHERNET_EXCHANGE:
                altered.add_event({**event.to_dict(), "experiment_id": altered.run_metadata.experiment_id})
        broker_scope, = [scope for scope in baseline.manifest.coverage if scope.event_type is EventType.ETHERNET_EXCHANGE]
        conflicting = self._publish(altered, broker_scope.to_dict())
        with self.assertRaises(ComparisonError) as rejected:
            compare_bundles([baseline], [conflicting])
        self.assertIn("per-port row counts differ", str(rejected.exception.__cause__))

    def test_public_readers_refuse_coherently_resealed_invalid_broker_observations(self):
        world, environment, capture = self._capture(shaped=False)
        original = self._seal("c" * 32, world, environment, capture)
        run_id = original.manifest.run.experiment_id
        written = next(event for event in original.verify() if getattr(event.payload, "disposition", None) == "written")
        row = original.inspect(written.raw_ref)
        metadata, ingress, egress = _read_row(row)

        api = ResearchAPI(self.root)
        self.assertIn(written, api.events(run_id, manifest_sha256=original.manifest.sha256).events)
        self.assertEqual(b64decode(api.inspect(run_id, written.event_id, manifest_sha256=original.manifest.sha256).data), row)
        reads = ({}, {"event_id": written.event_id}, {"replay": True})
        for read in reads:
            status, stdout, stderr = self._cli_read(original, **read)
            self.assertEqual((status, stderr), (0, ""))
            output = json.loads(stdout)
            self.assertTrue(output["ok"])
            if read.get("event_id") is not None:
                self.assertEqual(b64decode(output["raw_base64"]), row)
            if read.get("replay"):
                self.assertEqual(output["source_manifest_sha256"], original.manifest.sha256)

        # Give a correctly checksummed routed packet the wrong TTL without changing its normalized UDP identity.
        header = bytearray(egress[14:34])
        header[8] += 1
        header[10:12] = b"\x00\x00"
        header[10:12] = checksum(bytes(header)).to_bytes(2, "big")
        changed_egress = egress[:14] + bytes(header) + egress[34:]
        self.assertIsNotNone(decode_network_frame(changed_egress))
        self.assertEqual(decode_network_frame(changed_egress), decode_network_frame(egress))

        fake_loss = {**metadata["payload"], "disposition": "simulated-loss", "impairment_attempt": 1, "wait_ns": 0}
        del fake_loss["delivery_kind"]

        shaped_world, shaped_environment, shaped_capture = self._capture(shaped=True)
        shaped = self._seal("f" * 32, shaped_world, shaped_environment, shaped_capture)
        loss = next(event for event in shaped.verify() if getattr(event.payload, "disposition", None) == "simulated-loss")
        shaped_metadata, shaped_ingress, shaped_egress = _read_row(shaped.inspect(loss.raw_ref))
        shaped_source = next(port for port in shaped_capture.captures if port.port.attachment.machine_id == GHOST)
        dropped = shaped_source.exchanges[-1].impairment
        denied_ingress = shaped_source.exchanges[0].ingress_frame
        denied_output = route_udp_frame(denied_ingress, router_mac=dropped.egress.frontend_mac, guest_mac=dropped.egress.guest_mac)
        self.assertIsNotNone(denied_output)
        too_early = {**shaped_metadata["payload"], "disposition": "written", "delivery_kind": "udp"}
        contradicted_draw = {**too_early, "wait_ns": shaped_world.settings()["network"]["latency_ms"] * 1_000_000}

        cases = (
            ("changed egress TTL", "exact routed frame",
             (original, world, "d" * 32, written, metadata, ingress, changed_egress)),
            ("simulated loss on an unshaped source", "loss contradicts its configured impairment",
             (original, world, "e" * 32, written, {**metadata, "payload": fake_loss}, ingress, egress)),
            ("insufficient recorded delay on a shaped source", "written impairment differs from the configured profile",
             (shaped, shaped_world, "0" * 32, loss, {**shaped_metadata, "payload": too_early}, shaped_ingress, shaped_egress)),
            ("reported write contradicts the seeded drop", "differs from the enrolled seeded loss draw",
             (shaped, shaped_world, "9" * 32, loss, {**shaped_metadata, "payload": contradicted_draw},
              shaped_ingress, shaped_egress)),
            ("invented intended bytes under a real loss decision", "exact routed frame",
             (shaped, shaped_world, "a" * 32, loss, shaped_metadata, shaped_ingress, shaped_ingress)),
            ("exact rewrite of an unauthorized original packet", "directed grant",
             (shaped, shaped_world, "b" * 32, loss, shaped_metadata, denied_ingress, denied_output)),
        )
        for case, expected_error, inputs in cases:
            with self.subTest(case=case):
                altered = self._reseal_exchange(*inputs)
                altered_id, event_id = altered.manifest.run.experiment_id, inputs[3].event_id
                for read in ({}, {"event_id": event_id}, {"replay": True}):
                    status, stdout, stderr = self._cli_read(altered, **read)
                    self.assertEqual((status, stdout), (1, ""))
                    error = json.loads(stderr)
                    self.assertFalse(error["ok"])
                    self.assertIn(expected_error, error["error"])
                with self.assertRaises(ResearchAPIError) as listing:
                    api.events(altered_id, manifest_sha256=altered.manifest.sha256)
                self.assertIs(listing.exception.problem, ResearchProblem.UNAVAILABLE)
                with self.assertRaises(ResearchAPIError) as inspection:
                    api.inspect(altered_id, event_id, manifest_sha256=altered.manifest.sha256)
                self.assertIs(inspection.exception.problem, ResearchProblem.UNAVAILABLE)
                with self.assertRaises(ComparisonError):
                    compare_bundles([original], [altered])

    def test_capture_writer_refuses_delivery_on_a_seeded_drop_attempt(self):
        world, enrollment, result = self._capture(shaped=True)
        port_captures = {capture.port.attachment.machine_id: capture for capture in result.captures}
        source = port_captures[GHOST]
        loss = source.exchanges[-1]
        router = EthernetPeerRouter(enrollment, tuple(capture.port for capture in result.captures), apply_shaping=True)
        intended = router.route(source.port, loss.ingress_frame)
        delivery = EthernetDelivery(source.port, intended.egress, intended.decision, intended.kind, intended.frame)
        declared_write = replace(loss.impairment, outcome="written", wait_ns=intended.decision.shaping.delay_ms * 1_000_000)
        exchanged = replace(loss, delivery=delivery, impairment=declared_write)
        port_captures[GHOST] = replace(source, exchanges=(*source.exchanges[:-1], exchanged))
        capture = replace(result, captures=tuple(port_captures.values()))
        writer = self._writer("7" * 32, world)
        with self.assertRaisesRegex(EvidenceError, "differs from the enrolled seeded loss draw"):
            ingest_ethernet_broker_capture(writer, (enrollment,), (capture,))

    def test_authorized_dns_reply_is_retained_as_intended_output_on_seeded_loss(self):
        world, enrollment, result = self._capture(shaped=True)
        source = next(capture for capture in result.captures if capture.port.attachment.machine_id == GHOST)
        port = source.port
        query = udp_query(source=machine_settings(enrollment, GHOST)["address"],
                          source_mac=port.guest_mac, dest_mac=port.frontend_mac)
        reply = respond_to_dns_frame(NetworkPolicy((enrollment,)), port, query, apply_shaping=True)
        self.assertIsNotNone(reply)
        self.assertEqual(reply.kind, "dns")
        write = Mock()
        with self.assertRaises(SimulatedPacketLoss) as loss:
            EthernetEgressShaper(GHOST, reply.decision.shaping).transmit(
                port, reply.frame, deadline=monotonic() + 5, revoked=CancelEvent(), write=write,
            )
        write.assert_not_called()
        lost_query = EthernetExchange(port, query, None, loss.exception.observation)
        capture = replace(result, captures=tuple(
            replace(source, exchanges=(source.exchanges[0], lost_query)) if cap is source else cap for cap in result.captures
        ))
        retained = self._seal("a1" * 16, world, enrollment, capture)
        event = next(item for item in retained.verify() if getattr(item.payload, "disposition", None) == "simulated-loss")
        code, output, error = self._cli_read(retained, event_id=event.event_id)
        self.assertEqual((code, error), (0, ""))
        metadata, ingress, egress = _read_row(b64decode(json.loads(output)["raw_base64"]))
        self.assertEqual((ingress, egress), (query, reply.frame))
        self.assertEqual((metadata["payload"]["ingress_machine"], metadata["payload"]["egress_machine"]), (GHOST, GHOST))
        self.assertNotIn("delivery_kind", metadata["payload"])

    def test_inventory_refuses_completion_at_exclusive_window_end(self):
        world, enrollment, result = self._capture(shaped=False)
        original = self._seal("a2" * 16, world, enrollment, result)
        event = next(item for item in original.verify() if getattr(item.payload, "disposition", None) == "written")
        metadata, ingress, egress = _read_row(original.inspect(event.raw_ref))
        run_id = "a3" * 16
        candidate = self._reseal_exchange(
            original, world, run_id, event, {**metadata, "completed_ns": _WINDOW_END}, ingress, egress,
            coverage_end=_WINDOW_END + 1,
        )
        # Retain the original coverage after verifying coherent event and raw hashes.
        # The generic bundle reader also refuses this out-of-window event.
        events = candidate.verify()
        manifest = candidate.manifest.to_dict()
        scope = next(row for row in manifest["coverage"] if row["event_type"] == "ethernet-exchange")
        scope["window_end"]["timestamp"] = _WINDOW_END
        (self.root / run_id / "manifest.json").write_bytes(canonical_json(manifest) + b"\n")
        resealed = EvidenceBundle.open(self.root, run_id)
        with self.assertRaisesRegex(EvidenceError, "window"):
            verify_ethernet_broker_inventory(resealed, events)
        code, output, error = self._cli_read(resealed)
        self.assertEqual((code, output), (1, ""))
        self.assertIn("window", json.loads(error)["error"])

    def test_shaped_write_wait_cannot_exceed_elapsed_broker_time(self):
        world, enrollment, capture = self._delayed_capture((1_000_000,))
        original = self._seal("a4" * 16, world, enrollment, capture)
        status, _, error = self._cli_read(original)
        self.assertEqual((status, error), (0, ""))
        event = next(item for item in original.verify() if getattr(item.payload, "disposition", None) == "written")
        metadata, ingress, egress = _read_row(original.inspect(event.raw_ref))
        excessive = {**metadata["payload"], "wait_ns": event.observed_at.timestamp - capture.window_start_ns + 1}
        altered = self._reseal_exchange(original, world, "a5" * 16, event, {**metadata, "payload": excessive}, ingress, egress)
        code, output, error = self._cli_read(altered)
        self.assertEqual((code, output), (1, ""))
        self.assertIn("wait", json.loads(error)["error"])

    def test_rate_wait_covers_the_egress_frame_without_overlapping_the_same_ingress(self):
        topology = self.primary.plan.settings()
        topology["version"] = 2
        rate = 1_000_003  # Exercise rounding up to the next nanosecond.
        for machine in topology["machines"]:
            machine["rate_bps"] = rate if machine["id"] in (GHOST, BROKEN) else None
        environment = replace(self.primary, plan=validate_network_environment(topology))
        world = validate_world(machine_settings(environment, GHOST)["world"])
        policy = NetworkPolicy((environment,))
        captures = []
        for name, port in ports_for(environment).items():
            if name not in (GHOST, BROKEN):
                captures.append(EthernetPortCapture(port, (), False))
                continue
            request = udp_query(source=machine_settings(environment, name)["address"],
                                source_mac=port.guest_mac, dest_mac=port.frontend_mac)
            reply = respond_to_dns_frame(policy, port, request, apply_shaping=True)
            self.assertIsNotNone(reply)
            profile = reply.decision.shaping
            self.assertEqual(profile.rate_bps, rate)
            wait = profile.minimum_wait_ns(len(reply.frame))
            self.assertLess((wait - 1) * rate, len(reply.frame) * 8_000_000_000)
            self.assertGreaterEqual(wait * rate, len(reply.frame) * 8_000_000_000)
            delivery = EthernetDelivery(port, port, reply.decision, reply.kind, reply.frame)
            # Both ports start together. Consecutive writes on one port touch exactly.
            exchanges = tuple(
                EthernetExchange(port, request, delivery, ImpairmentObservation(
                    profile, attempt, port, reply.frame, "written", wait,
                )) for attempt in (1, 2)
            )
            completed = (_WINDOW_START + wait, _WINDOW_START + 2 * wait)
            captures.append(EthernetPortCapture(port, exchanges, False, completed))
        end = max(stamp for cap in captures for stamp in cap.completed_ns) + 1
        capture = EthernetServiceResult(environment.instance_id, "deadline", None, tuple(captures), False,
                                        _WINDOW_START, end, environment.plan.sha256)
        original = self._seal("a6" * 16, world, environment, capture)
        status, _, error = self._cli_read(original)
        self.assertEqual((status, error), (0, ""))
        event, = [item for item in original.verify() if item.event_type is EventType.ETHERNET_EXCHANGE
                  and item.payload.ingress_machine == GHOST and item.payload.impairment_attempt == 2]
        metadata, ingress, egress = _read_row(original.inspect(event.raw_ref))
        self.assertGreater(len(egress), len(ingress))
        owner = next(cap for cap in captures if cap.port.attachment.machine_id == GHOST)
        first, second = owner.exchanges
        for index, (reason, delta) in enumerate((("short", -1), ("overlap", 1))):
            changed = event.payload.wait_ns + delta
            with self.subTest(reason=reason, operation="ingest"):
                forged = replace(second, impairment=replace(second.impairment, wait_ns=changed))
                new_owner = replace(owner, exchanges=(first, forged))
                invalid = replace(capture, captures=tuple(new_owner if cap is owner else cap for cap in captures))
                writer = self._writer(f"{index + 1:032x}", world)
                with self.assertRaisesRegex(EvidenceError, "impairment"):
                    ingest_ethernet_broker_capture(writer, (environment,), (invalid,))
            with self.subTest(reason=reason, operation="readback"):
                altered = {**metadata, "payload": {**metadata["payload"], "wait_ns": changed}}
                run_id = f"{index + 7:02x}" * 16
                resealed = self._reseal_exchange(original, world, run_id, event, altered, ingress, egress)
                status, output, error = self._cli_read(resealed)
                self.assertEqual((status, output), (1, ""))
                self.assertIn("link rate" if delta < 0 else "wait", json.loads(error)["error"])

    def test_frontend_replies_are_verified_against_original_requests_and_policy(self):
        world, enrolled, capture = self._frontend_capture()
        original = self._seal("01" * 16, world, enrolled, capture)
        api = ResearchAPI(self.root)
        run_id = original.manifest.run.experiment_id
        pin = original.manifest.sha256
        rows = api.events(run_id, event_type="ethernet-exchange", manifest_sha256=pin).events
        self.assertEqual([(event.payload.ingress_machine, event.payload.delivery_kind) for event in rows], [
            (GHOST, "arp"), (GHOST, "dns"), (GHOST, "arp"), (BROKEN, "dns"), (FINANCE, "arp"),
        ])
        self.assertEqual([event.payload.egress_machine for event in rows], [event.payload.ingress_machine for event in rows])
        wire = [_read_row(b64decode(api.inspect(run_id, event.event_id, manifest_sha256=pin).data)) for event in rows]
        captured = {exchange.ingress_frame: exchange.delivery for port in capture.captures for exchange in port.exchanges}
        self.assertEqual([egress for _, ingress, egress in wire], [captured[ingress].frame for _, ingress, _ in wire])
        dns_arp, ghost_dns, http_arp, broken_dns, _ = wire
        request = decode_network_frame(ghost_dns[1])
        ghost_answer = decode_network_frame(ghost_dns[2])
        broken_answer = decode_network_frame(broken_dns[2])
        self.assertIsInstance(request, UdpFrame)
        self.assertIsInstance(ghost_answer, UdpFrame)
        self.assertIsInstance(broken_answer, UdpFrame)
        self.assertEqual((ghost_answer.source_address, broken_answer.source_address), (DNS_FRONTEND, DNS_FRONTEND))
        self.assertEqual((ghost_answer.payload[3] & 0x0f, broken_answer.payload[3] & 0x0f), (0, 3))

        nxdomain = dns_reply(request.payload, response="nxdomain", answer_address=None)
        self.assertIsNotNone(nxdomain)
        wrong_world = encode_udp_reply(request, nxdomain, frontend_mac=request.destination_mac)
        self.assertEqual(decode_network_frame(wrong_world), replace(ghost_answer, payload=nxdomain))
        ghost_port = captured[dns_arp[1]].ingress
        ungranted_query = arp_request(source=machine_settings(enrolled, GHOST)["address"],
                                      target=machine_settings(enrolled, BROKEN)["address"],
                                      source_mac=ghost_port.guest_mac, sender_mac=ghost_port.guest_mac)
        ungranted_target = decode_network_frame(ungranted_query)
        self.assertIsInstance(ungranted_target, ArpRequest)
        ungranted_reply = encode_arp_reply(ungranted_target, frontend_mac=ghost_port.frontend_mac)
        cases = (
            ("valid DNS from the wrong world", 1, ghost_dns[1], wrong_world, "exact enrolled response"),
            ("valid ARP for a different frontend", 0, dns_arp[1], http_arp[2], "exact proxy reply"),
            ("malformed Ethernet egress", 1, ghost_dns[1], bytes(len(ghost_dns[2])), "exact enrolled response"),
            ("exact ARP reply for an ungranted machine", 0, ungranted_query, ungranted_reply, "lacks an enrolled peer or service target"),
        )
        for index, (case, selected, request_bytes, wrong_bytes, reason) in enumerate(cases, 2):
            metadata, ingress, egress = wire[selected]
            self.assertNotEqual(wrong_bytes, egress)
            event = rows[selected]
            with self.subTest(case=case, operation="ingest"):
                owner = next(port for port in capture.captures if port.port.attachment.machine_id == event.payload.ingress_machine)
                exchanges = tuple(
                    replace(exchange, ingress_frame=request_bytes, delivery=replace(exchange.delivery, frame=wrong_bytes))
                    if exchange.ingress_frame == ingress else exchange for exchange in owner.exchanges
                )
                forged = replace(capture, captures=tuple(
                    replace(port, exchanges=exchanges) if port is owner else port for port in capture.captures
                ))
                pending_id = f"{index:032x}"
                writer = self._writer(pending_id, world)
                directory = self.root / pending_id
                before = {path.name: path.read_bytes() for path in directory.iterdir()}
                with self.assertRaisesRegex(EvidenceError, reason):
                    ingest_ethernet_broker_capture(writer, (enrolled,), (forged,))
                self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, before)

            with self.subTest(case=case, operation="readback"):
                invalid_id = f"{index:02x}" * 16
                invalid = self._reseal_exchange(original, world, invalid_id, event, metadata, request_bytes, wrong_bytes)
                status, stdout, stderr = self._cli_read(invalid, event_id=event.event_id)
                self.assertEqual((status, stdout), (1, ""))
                error = json.loads(stderr)
                self.assertFalse(error["ok"])
                self.assertIn(reason, error["error"])
                with self.assertRaises(ResearchAPIError) as inspection:
                    api.inspect(invalid_id, event.event_id, manifest_sha256=invalid.manifest.sha256)
                self.assertIs(inspection.exception.problem, ResearchProblem.UNAVAILABLE)
                with self.assertRaises(ComparisonError):
                    compare_bundles([original], [invalid])

    def test_tcp_proxy_write_requires_exact_enrolled_response_after_resealing(self):
        expected = {GHOST: 200, BROKEN: 503}
        topology = self.primary.plan.settings()
        topology["version"] = 3
        for machine in topology["machines"]:
            machine.update(rate_bps=None, http_proxy=machine["id"] in expected)
        environment = replace(self.primary, plan=validate_network_environment(topology))
        world = validate_world(machine_settings(environment, GHOST)["world"])
        policy = NetworkPolicy((environment,))
        request = b"GET http://fixture.test/fixture HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n"
        via = b"Via: 1.1 chameleon\r\n"

        def proxy_response(status):
            return http_response_bytes(status).replace(b"\r\n", b"\r\n" + via, 1)

        captures = []
        for name, port in ports_for(environment).items():
            if name not in expected:
                captures.append(EthernetPortCapture(port, (), False))
                continue
            service = TcpServicePort(policy, port)
            fields = dict(source=machine_settings(environment, name)["address"], target=HTTP_FRONTEND,
                          source_mac=port.guest_mac, destination_mac=port.frontend_mac,
                          source_port=CLIENT_PORT, destination_port=HTTP_PROXY_PORT)
            exchanges = []
            acknowledgment = 0
            for sequence, flags, payload in ((CLIENT_ISN, SYN, b""), (CLIENT_ISN + 1, ACK | PSH, request)):
                frame = tcp_peer_frame(**fields, sequence=sequence, acknowledgment=acknowledgment,
                                       flags=flags, payload=payload)
                write = Mock()
                reply = service.forward(frame, deadline=monotonic() + 8, write=write)
                self.assertIsNotNone(reply)
                write.assert_called_once()
                self.assertEqual(write.call_args.args[:2], (port, reply.frame))
                delivery = EthernetDelivery(port, port, reply.decision, reply.kind, reply.frame)
                exchanges.append(EthernetExchange(port, frame, delivery))
                response = decode_tcp_frame(reply.frame)
                self.assertIsNotNone(response)
                acknowledgment = (response.sequence + 1) & 0xFFFFFFFF
            self.assertEqual(response.payload, proxy_response(expected[name]))
            captures.append(EthernetPortCapture(port, tuple(exchanges), False, (_WINDOW_START + 1, _WINDOW_START + 2)))
        capture = EthernetServiceResult(environment.instance_id, "deadline", None, tuple(captures), False,
                                        _WINDOW_START, _WINDOW_END, environment.plan.sha256)
        original = self._seal("b0" * 16, world, environment, capture)
        code, _, error = self._cli_read(original)
        self.assertEqual((code, error), (0, ""))
        events = [event for event in original.verify() if event.event_type is EventType.ETHERNET_EXCHANGE]
        self.assertEqual([event.payload.delivery_kind for event in events], ["tcp-service"] * 4)
        for index, (name, status) in enumerate(expected.items()):
            event = [item for item in events if item.payload.ingress_machine == name][-1]
            metadata, ingress, egress = _read_row(original.inspect(event.raw_ref))
            query, reply = decode_tcp_frame(ingress), decode_tcp_frame(egress)
            self.assertEqual((query.destination_port, query.payload), (3128, request))
            self.assertEqual(reply.payload, proxy_response(status))
            for case, altered in enumerate((reply.payload.replace(via, b"Via: 1.1 different\r\n"),
                                            proxy_response(503 if status == 200 else 200))):
                with self.subTest(machine=name, change=("via", "other machine response")[case]):
                    forged = encode_tcp_reply(query, frontend_mac=query.destination_mac, sequence=reply.sequence,
                                              acknowledgment=reply.acknowledgment, flags=reply.flags, payload=altered)
                    self.assertEqual(decode_tcp_frame(forged), replace(reply, payload=altered))
                    run_id = f"{index * 2 + case + 1:032x}"
                    invalid = self._reseal_exchange(original, world, run_id, event, metadata, ingress, forged)
                    code, output, error = self._cli_read(invalid, event_id=event.event_id)
                    self.assertEqual((code, output), (1, ""))
                    self.assertIn("proxy", json.loads(error)["error"])

    def _tcp_recorder(self, environment, port):
        service = TcpServicePort(NetworkPolicy((environment,)), port)
        observed = []

        def exchange(frame):
            write = Mock()
            reply = service.forward(frame, deadline=monotonic() + 8, write=write)
            if reply is None:
                write.assert_not_called()
                observed.append(EthernetExchange(port, frame, None))
                return None
            write.assert_called_once()
            self.assertEqual(write.call_args.args[:2], (port, reply.frame))
            delivery = EthernetDelivery(port, port, reply.decision, reply.kind, reply.frame)
            observed.append(EthernetExchange(port, frame, delivery))
            response = decode_tcp_frame(reply.frame)
            self.assertIsNotNone(response)
            return response

        return observed, exchange

    def _tcp_capture(self, environment, ports, port, observed):
        completions = tuple(_WINDOW_START + n for n in range(1, len(observed) + 1))
        owner = EthernetPortCapture(port, tuple(observed), False, completions)
        return EthernetServiceResult(environment.instance_id, "deadline", None, (owner, *(
            EthernetPortCapture(other, (), False) for other in ports.values() if other != port
        )), False, _WINDOW_START, _WINDOW_END, environment.plan.sha256)

    def test_tcp_http_outage_counts_new_requests_and_preserves_cached_retries(self):
        topology = self.primary.plan.settings()
        topology["version"] = 4
        for machine in topology["machines"]:
            outage = {"first": 2, "count": 1} if machine["id"] == GHOST else None
            machine.update(rate_bps=None, http_proxy=False, http_outage=outage)
        environment = replace(self.primary, plan=validate_network_environment(topology))
        settings = machine_settings(environment, GHOST)
        world = validate_world(settings["world"])
        ports = ports_for(environment)
        port = ports[GHOST]
        observed, exchange = self._tcp_recorder(environment, port)
        request = build_http_readiness_request()
        for index, status in enumerate((200, 503, 200)):
            fields = dict(source=settings["address"], target=HTTP_FRONTEND, source_mac=port.guest_mac,
                          destination_mac=port.frontend_mac, source_port=CLIENT_PORT + index, destination_port=HTTP_PORT)
            syn_ack = exchange(tcp_peer_frame(**fields, sequence=CLIENT_ISN, acknowledgment=0, flags=SYN))
            query = tcp_peer_frame(**fields, sequence=CLIENT_ISN + 1, acknowledgment=(syn_ack.sequence + 1) & 0xFFFFFFFF,
                                   flags=ACK | PSH, payload=request)
            response = exchange(query)
            self.assertEqual(response.payload, http_response_bytes(status))
            if index < 2:
                self.assertEqual(exchange(query), response)

        capture = self._tcp_capture(environment, ports, port, observed)
        original = self._seal("b4" * 16, world, environment, capture)
        code, _, error = self._cli_read(original)
        self.assertEqual((code, error), (0, ""))
        events = [event for event in original.verify() if event.event_type is EventType.ETHERNET_EXCHANGE]
        self.assertEqual([event.payload.ingress_machine for event in events], [GHOST] * len(observed))
        rows = [_read_row(original.inspect(event.raw_ref)) for event in events]
        answers = [(event, row) for event, row in zip(events, rows, strict=True) if decode_tcp_frame(row[1]).payload]
        self.assertEqual([decode_tcp_frame(row[2]).payload for _, row in answers],
                         [http_response_bytes(status) for status in (200, 200, 503, 503, 200)])

        cases = (
            (2, 200, "healthy during outage"),
            (1, 503, "early outage on retry"),
            (3, 200, "early recovery on retry"),
        )
        for index, status, case in cases:
            with self.subTest(case=case):
                event, (metadata, ingress, egress) = answers[index]
                reply = decode_tcp_frame(egress)
                altered = http_response_bytes(status)
                forged = encode_tcp_reply(decode_tcp_frame(ingress), frontend_mac=port.frontend_mac,
                                          sequence=reply.sequence, acknowledgment=reply.acknowledgment,
                                          flags=reply.flags, payload=altered)
                self.assertEqual(decode_tcp_frame(forged), replace(reply, payload=altered))
                invalid = self._reseal_exchange(original, world, f"{index:032x}", event, metadata, ingress, forged)
                code, output, error = self._cli_read(invalid, event_id=event.event_id)
                self.assertEqual((code, output), (1, ""))
                self.assertIn("HTTP", json.loads(error)["error"])

    def test_tcp_proxy_retry_uses_partial_ack_across_sequence_rollover(self):
        topology = self.primary.plan.settings()
        topology["version"] = 3
        for machine in topology["machines"]:
            machine.update(rate_bps=None, http_proxy=machine["id"] == GHOST)
        environment = replace(self.primary, plan=validate_network_environment(topology))
        settings = machine_settings(environment, GHOST)
        world = validate_world(settings["world"])
        ports = ports_for(environment)
        port = ports[GHOST]
        observed, exchange = self._tcp_recorder(environment, port)
        fields = dict(source=settings["address"], target=HTTP_FRONTEND, source_mac=port.guest_mac,
                      destination_mac=port.frontend_mac, source_port=CLIENT_PORT, destination_port=HTTP_PROXY_PORT)

        with patch("chameleon.network_tcp_service.randbits", return_value=0xFFFFFFF8):
            syn_ack = exchange(tcp_peer_frame(**fields, sequence=CLIENT_ISN, acknowledgment=0, flags=SYN))
        request = b"GET http://fixture.test/fixture HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n"
        query = tcp_peer_frame(**fields, sequence=CLIENT_ISN + 1, acknowledgment=syn_ack.sequence + 1,
                               flags=ACK | PSH, payload=request)
        full = exchange(query)
        expected = http_response_bytes(200).replace(b"\r\n", b"\r\nVia: 1.1 chameleon\r\n", 1)
        self.assertEqual(full.payload, expected)
        progress = 17
        acknowledged = (full.sequence + progress) & 0xFFFFFFFF
        self.assertLess(acknowledged, full.sequence)
        self.assertIsNone(exchange(tcp_peer_frame(**fields, sequence=CLIENT_ISN + 1 + len(request),
                                                 acknowledgment=acknowledged, flags=ACK)))
        retry = exchange(query)  # The original request still acknowledges only the SYN.
        self.assertEqual(retry, replace(full, sequence=acknowledged, payload=expected[progress:]))

        capture = self._tcp_capture(environment, ports, port, observed)
        original = self._seal("b2" * 16, world, environment, capture)
        code, _, error = self._cli_read(original)
        self.assertEqual((code, error), (0, ""))
        events = [event for event in original.verify() if event.event_type is EventType.ETHERNET_EXCHANGE]
        self.assertEqual([event.payload.disposition for event in events], ["written", "written", "no-output", "written"])
        event = events[-1]
        metadata, ingress, egress = _read_row(original.inspect(event.raw_ref))
        self.assertEqual((ingress, decode_tcp_frame(egress)), (query, retry))

        # Retain a real suffix and the same FIN position, but skip one unacknowledged byte.
        forged = encode_tcp_reply(decode_tcp_frame(ingress), frontend_mac=port.frontend_mac,
                                  sequence=retry.sequence + 1, acknowledgment=retry.acknowledgment,
                                  flags=retry.flags, payload=retry.payload[1:])
        self.assertEqual(decode_tcp_frame(forged), replace(retry, sequence=retry.sequence + 1, payload=retry.payload[1:]))
        invalid = self._reseal_exchange(original, world, "b3" * 16, event, metadata, ingress, forged)
        code, output, error = self._cli_read(invalid, event_id=event.event_id)
        self.assertEqual((code, output), (1, ""))
        self.assertIn("proxy", json.loads(error)["error"])

    def test_tcp_service_write_requires_exact_enrolled_frontend_return(self):
        environment = self.primary
        world = validate_world(machine_settings(environment, GHOST)["world"])
        ports = ports_for(environment)
        port = ports[GHOST]
        address = machine_settings(environment, GHOST)["address"]
        policy = NetworkPolicy((environment,))
        service = TcpServicePort(policy, port)
        deadline = monotonic() + 8
        observed = []

        def outgoing(frame):
            write = Mock()
            reply = service.forward(frame, deadline=deadline, write=write)
            self.assertIsNotNone(reply)
            write.assert_called_once()
            self.assertEqual(write.call_args.args[:2], (port, reply.frame))
            observed.append(EthernetExchange(port, frame, EthernetDelivery(port, port, reply.decision, reply.kind, reply.frame)))
            decoded = decode_tcp_frame(reply.frame)
            self.assertIsNotNone(decoded)
            return decoded

        def syn_options(target, number, source=address):
            return dict(source=source, target=target, source_mac=port.guest_mac, destination_mac=port.frontend_mac,
                        source_port=CLIENT_PORT, destination_port=number, sequence=CLIENT_ISN, acknowledgment=0, flags=SYN)

        applications = (
            (DNS_FRONTEND, DNS_PORT, len(QUESTION).to_bytes(2, "big") + QUESTION),
            (HTTP_FRONTEND, HTTP_PORT, build_http_readiness_request()),
        )
        for target, number, request in applications:
            options = syn_options(target, number)
            handshake = outgoing(tcp_peer_frame(**options))
            answer = outgoing(tcp_peer_frame(**(options | {
                "sequence": CLIENT_ISN + 1, "acknowledgment": (handshake.sequence + 1) & 0xFFFFFFFF,
                "flags": ACK | PSH, "payload": request,
            })))
            if number == DNS_PORT:
                resolved = dns_reply(QUESTION, response="address", answer_address=HTTP_FRONTEND)
                self.assertIsNotNone(resolved)
                self.assertEqual(answer.payload, len(resolved).to_bytes(2, "big") + resolved)
            else:
                verify_http_readiness_reply(answer.payload, expected_status=200)

        owner = EthernetPortCapture(port, tuple(observed), False, tuple(_WINDOW_START + n for n in range(1, 5)))
        capture = EthernetServiceResult(environment.instance_id, "deadline", None, (owner, *(
            EthernetPortCapture(other, (), False) for other in ports.values() if other != port
        )), False, _WINDOW_START, _WINDOW_END, environment.plan.sha256)
        original = self._seal("1a" * 16, world, environment, capture)
        code, stdout, stderr = self._cli_read(original)
        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(json.loads(stdout)["ok"])
        events = [event for event in original.verify() if event.event_type is EventType.ETHERNET_EXCHANGE]
        self.assertEqual([event.payload.delivery_kind for event in events], ["tcp-service"] * len(observed))
        self.assertEqual([_read_row(original.inspect(event.raw_ref))[2] for event in events],
                         [exchange.delivery.frame for exchange in observed])

        selected = events[0]
        metadata, original_request, original_reply = _read_row(original.inspect(selected.raw_ref))
        request, response = decode_tcp_frame(original_request), decode_tcp_frame(original_reply)
        self.assertIsNotNone(request)
        self.assertIsNotNone(response)

        def handshake_reply(request, *, window=1024):
            return encode_tcp_reply(request, frontend_mac=port.frontend_mac, sequence=response.sequence,
                                    acknowledgment=response.acknowledgment, flags=response.flags, window=window)

        wrong_source = tcp_peer_frame(**syn_options(DNS_FRONTEND, DNS_PORT, machine_settings(environment, BROKEN)["address"]))
        spoof = decode_tcp_frame(wrong_source)
        self.assertIsNotNone(spoof)
        udp = udp_query(source=address, source_mac=port.guest_mac, dest_mac=port.frontend_mac)
        udp_reply = respond_to_dns_frame(policy, port, udp)
        self.assertIsNotNone(udp_reply)
        cases = (
            (udp, udp_reply.frame, "requires valid TCP ingress and egress"),
            (wrong_source, handshake_reply(spoof), "lacks an enrolled source and frontend"),
            (original_request, handshake_reply(replace(request, source_port=CLIENT_PORT + 1)), "return tuple or encoding"),
            (original_request, handshake_reply(request, window=2048), "return tuple or encoding"),
        )
        for index, (ingress, egress, reason) in enumerate(cases, 1):
            with self.subTest(case=index):
                exchange = replace(observed[0], ingress_frame=ingress, delivery=replace(observed[0].delivery, frame=egress))
                invalid_capture = replace(capture, captures=(replace(owner, exchanges=(exchange, *observed[1:])),
                                                             *capture.captures[1:]))
                pending_id = f"{index:032x}"
                writer = self._writer(pending_id, world)
                directory = self.root / pending_id
                before = {path.name: path.read_bytes() for path in directory.iterdir()}
                with self.assertRaisesRegex(EvidenceError, reason):
                    ingest_ethernet_broker_capture(writer, (environment,), (invalid_capture,))
                self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, before)

                invalid = self._reseal_exchange(original, world, f"{index + 2:02x}" * 16, selected, metadata, ingress, egress)
                code, stdout, stderr = self._cli_read(invalid, event_id=selected.event_id)
                self.assertEqual((code, stdout), (1, ""))
                self.assertIn(reason, json.loads(stderr)["error"])
                with self.assertRaises(ComparisonError):
                    compare_bundles([original], [invalid])


if __name__ == "__main__":
    unittest.main()
