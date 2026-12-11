# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal and compare private Ethernet observations without VM or socket activity."""

import json
import tempfile
import unittest
from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO
from pathlib import Path
from struct import Struct
from threading import Event as CancelEvent
from time import monotonic
from unittest.mock import Mock

from chameleon.__main__ import main
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.ethernet_broker_evidence import ingest_ethernet_broker_capture
from chameleon.ethernet_broker_format import ETHERNET_BROKER_COLLECTOR, INVENTORY_ID
from chameleon.events import Collector, EventType, RawReference
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import CoverageStatus, EvidenceError, canonical_json
from chameleon.network_dns_port import respond_to_dns_frame
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet_shaping import EthernetEgressShaper, SimulatedPacketLoss
from chameleon.network_frames import ArpRequest, UdpFrame, decode_network_frame, encode_arp_reply, encode_udp_reply
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.network_policy import NetworkPolicy
from chameleon.network_service_wire import dns_reply
from chameleon.network_tcp_service import TcpServicePort
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.worlds import load_world, validate_world
from test_network_dns_port import arp_request, checksum, udp_query
from test_network_environment import grant
from test_network_peer_port import PAYLOAD, UDP_PORT, ports_for
from test_network_policy import BROKEN, DNS_FRONTEND, FINANCE, GHOST, HTTP_FRONTEND, SLOW, machine_settings, policy_fixture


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
        self.assertEqual((coverage.window_start.timestamp, coverage.window_end.timestamp), (_WINDOW_START, _WINDOW_END))
        return self._publish(writer, coverage.to_dict())

    def _publish(self, writer, broker_scope):
        writer.seal(ended_at=_END, outcome="completed", exit_code=0, cleanup="verified", coverage=[{
            "collector_id": _LIFECYCLE.id, "event_type": "lifecycle", "status": "complete",
            "window_start": _utc(_START), "window_end": _utc(_END), "artifact_id": "fixture-log",
        }, broker_scope], limitations=["Synthetic broker-only observations in a private fixture environment."])
        return EvidenceBundle.open(self.root, writer.run_metadata.experiment_id)

    def _reseal_exchange(self, source, world, run_id, event, metadata, ingress, egress):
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
            elif original.raw_ref.artifact_id == reference.artifact_id and original.raw_ref.offset > reference.offset:
                row["raw_ref"]["offset"] += len(raw) - reference.length
            writer.add_event(row)

        coverage, = [scope for scope in source.manifest.coverage if scope.event_type is EventType.ETHERNET_EXCHANGE]
        result = self._publish(writer, coverage.to_dict())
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

    def test_invalid_results_and_collector_version_leave_pending_bundle_unchanged(self):
        world, environment, result = self._capture(shaped=True)
        source = next(capture for capture in result.captures if capture.port.attachment.machine_id == GHOST)
        no_output, shaped = source.exchanges
        foreign = ports_for(self.foreign)[FINANCE]
        altered_loss = replace(shaped, impairment=replace(shaped.impairment, egress=foreign))
        bad_wait = replace(shaped, impairment=replace(shaped.impairment, wait_ns=1))
        writer_capture = next(capture for capture in result.captures if capture.port.attachment.machine_id == FINANCE)
        written, = writer_capture.exchanges
        bad_write = replace(written, delivery=replace(written.delivery, frame=written.ingress_frame))

        def altered_capture(**changes):
            return replace(result, captures=tuple(replace(source, **changes) if cap is source else cap for cap in result.captures))

        cases = (
            ("wrong-plan", replace(result, environment_sha256="0" * 64), "1.0.0", "environment result"),
            ("foreign-egress", altered_capture(exchanges=(no_output, altered_loss)), "1.0.0", "impairment observation"),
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

        findings = [item for item in compare_bundles([quiet_run], [retained]).to_dict()["findings"]
                    if item["event_type"] == "ethernet-exchange"]
        self.assertEqual(len(findings), 4)
        self.assertEqual({item["normalized"]["environment_id"] for item in findings}, {first.instance_id, second.instance_id})
        self.assertTrue(all(item["classification"] == "indeterminate" for item in findings))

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
        too_early = {**shaped_metadata["payload"], "disposition": "written", "delivery_kind": "udp"}

        cases = (
            ("changed egress TTL", "exact routed frame",
             (original, world, "d" * 32, written, metadata, ingress, changed_egress)),
            ("simulated loss on an unshaped source", "loss contradicts its configured impairment",
             (original, world, "e" * 32, written, {**metadata, "payload": fake_loss}, ingress, egress)),
            ("insufficient recorded delay on a shaped source", "written impairment differs from the configured profile",
             (shaped, shaped_world, "0" * 32, loss, {**shaped_metadata, "payload": too_early}, shaped_ingress, shaped_egress)),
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


if __name__ == "__main__":
    unittest.main()
