# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain observations from one completed private Ethernet broker stage."""

from dataclasses import asdict, dataclass
from io import BytesIO
from typing import cast

from .ethernet_broker_format import (
    CLOCK_DOMAIN, ETHERNET_BROKER_COLLECTOR, EXCHANGE_ID_PREFIX, FRAMES_PREFIX, INVENTORY_ID, MAX_INVENTORY_BYTES,
    ROW_HEADER, ROW_MAGIC,
)
from .ethernet_broker_verify import _HttpReplay, _verify_broker_loss, _verify_broker_write
from .events import MAX_COUNTER, SCHEMA_VERSION, ClockBasis, Event, EventType, ObservationTime, RawReference
from .evidence import EvidenceWriter
from .evidence_manifest import (
    MAX_ARTIFACT_BYTES, MAX_EVENT_BYTES, MAX_EVENTS, CoverageRecord, CoverageStatus, EvidenceError, canonical_json,
)
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings
from .network_environment import MAX_MACHINES
from .network_ethernet import MAX_FRAMES_PER_PORT, EthernetPort
from .network_ethernet_shaping import ImpairmentObservation, _seeded_ethernet_drop
from .network_frames import ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES
from .network_policy import NetworkDecision, NetworkPolicy
from .ethernet_broker_runtime import EthernetDelivery, EthernetExchange
from .ethernet_broker_service import EthernetPortCapture, EthernetServiceResult
from .worlds import validate_world


@dataclass(frozen=True, slots=True)
class _Row:
    completed_ns: int
    port_sequence: int
    payload: dict[str, object]
    ingress: bytes
    selected_egress: bytes

    def encode(self) -> bytes:
        metadata = canonical_json({
            "completed_ns": self.completed_ns, "port_sequence": self.port_sequence, "payload": self.payload,
        })
        return (
            ROW_HEADER.pack(ROW_MAGIC, len(metadata), len(self.ingress), len(self.selected_egress))
            + metadata + self.ingress + self.selected_egress
        )


def _is_frame(frame: object) -> bool:
    return type(frame) is bytes and ETHERNET_HEADER_BYTES <= len(frame) <= MAX_ETHERNET_FRAME_BYTES


def _exchange_rows(
    result: EthernetServiceResult,
    capture: EthernetPortCapture,
    ports: set[EthernetPort],
    attributor: NetworkAttributor,
    policy: NetworkPolicy,
    world_sha256: str,
) -> list[_Row]:
    port = capture.port
    attachment = port.attachment
    source = attributor.attribute(
        port.instance_id, attachment.adapter_id, attachment.segment_id, attachment.port_id, attachment.generation,
    )
    profile = policy.impairment_at_attachment(port.instance_id, attachment)
    assert profile is not None
    shaped = profile.active
    if (
        type(capture.exchanges) is not tuple or len(capture.exchanges) > MAX_FRAMES_PER_PORT
        or type(capture.completed_ns) is not tuple or len(capture.completed_ns) != len(capture.exchanges)
        or type(capture.eof) is not bool
    ):
        raise EvidenceError("Invalid Ethernet broker port capture")

    rows = []
    http_replay = _HttpReplay()
    last_time = result.window_start_ns
    last_attempt = 0
    for sequence, (exchange, completed) in enumerate(zip(capture.exchanges, capture.completed_ns, strict=True), 1):
        if (
            type(completed) is not int or not last_time <= completed < result.window_end_ns
            or type(exchange) is not EthernetExchange or exchange.ingress != port
            or not _is_frame(exchange.ingress_frame)
        ):
            raise EvidenceError("Invalid attributed Ethernet broker exchange")
        wait_start = result.window_start_ns if profile.rate_bps is None else last_time
        last_time = completed
        delivery, observation = exchange.delivery, exchange.impairment
        payload: dict[str, object] = {
            "environment_id": result.instance_id,
            "ingress_machine": attachment.machine_id,
            "ingress_network": attachment.network_id,
            "disposition": "no-output",
        }
        target = None
        frame = b""
        if delivery is not None:
            if (
                type(delivery) is not EthernetDelivery or delivery.ingress != port
                or type(delivery.egress) is not EthernetPort or delivery.egress not in ports
                or not _is_frame(delivery.frame) or type(delivery.decision) is not NetworkDecision
                or delivery.decision.source != source or delivery.decision.world_sha256 != world_sha256
                or delivery.decision.environment_sha256 != result.environment_sha256
                or delivery.decision.shaping != profile or shaped != (observation is not None)
            ):
                raise EvidenceError("Ethernet delivery is outside its recorded enrollment")
            if delivery.kind in ("udp", "tcp") and delivery.decision.destination != delivery.egress.attachment:
                raise EvidenceError("Ethernet peer delivery has a different authorized destination")
            _verify_broker_write(port, delivery.egress, delivery.kind, exchange.ingress_frame, delivery.frame, policy, http_replay)
            target, frame = delivery.egress, delivery.frame
            payload.update(disposition="written", delivery_kind=delivery.kind)
        if observation is not None:
            if (
                type(observation) is not ImpairmentObservation or not shaped or observation.profile != profile
                or type(observation.egress) is not EthernetPort or observation.egress not in ports
                or not _is_frame(observation.frame)
                or type(observation.attempt) is not int or not last_attempt < observation.attempt <= MAX_COUNTER
                or type(observation.wait_ns) is not int or not 0 <= observation.wait_ns <= MAX_COUNTER
            ):
                raise EvidenceError("Invalid Ethernet impairment observation")
            if delivery is None:
                if observation.outcome != "loss" or not profile.packet_loss_percent or observation.wait_ns:
                    raise EvidenceError("Simulated Ethernet loss contradicts its configured impairment")
                target, frame = observation.egress, observation.frame
                _verify_broker_loss(port, target, exchange.ingress_frame, frame, policy, http_replay)
                payload["disposition"] = "simulated-loss"
            elif (
                observation.outcome != "written" or (observation.egress, observation.frame) != (target, frame)
                or observation.wait_ns < profile.minimum_wait_ns(len(frame))
            ):
                raise EvidenceError("Ethernet impairment does not match the completed broker write")
            if (observation.outcome == "loss") != _seeded_ethernet_drop(attachment.machine_id, profile, observation.attempt):
                raise EvidenceError("Ethernet broker impairment outcome differs from the enrolled seeded loss draw")
            if observation.wait_ns > completed - wait_start:
                raise EvidenceError("Ethernet broker impairment wait exceeds the elapsed collection window")
            last_attempt = observation.attempt
            payload.update(impairment_attempt=observation.attempt, wait_ns=observation.wait_ns)
        if target is not None:
            payload.update(egress_machine=target.attachment.machine_id, egress_network=target.attachment.network_id)
        else:
            http_replay.silent(port, exchange.ingress_frame)
        rows.append(_Row(completed, sequence, payload, exchange.ingress_frame, frame))
    return rows


def _port_document(capture: EthernetPortCapture) -> dict[str, object]:
    port = capture.port
    return {
        "attachment": asdict(port.attachment),
        "guest_mac": port.guest_mac.hex(),
        "frontend_mac": port.frontend_mac.hex(),
        "exchanges": len(capture.exchanges),
        "eof": capture.eof,
    }


def _collect_rows(
    environments: tuple[NetworkEnvironmentBindings, ...], results: tuple[EthernetServiceResult, ...],
) -> tuple[tuple[int, int], list[_Row], list[dict[str, object]]]:
    try:
        attributor = NetworkAttributor(environments)
        policy = NetworkPolicy(environments)
    except ValueError as exc:
        raise EvidenceError("Invalid Ethernet broker evidence enrollment") from exc
    if (
        type(results) is not tuple or len(results) != len(environments)
        or sum(len(environment.attachments) for environment in environments) > MAX_MACHINES
        or any(type(result) is not EthernetServiceResult or type(result.instance_id) is not str for result in results)
        or {result.instance_id for result in results} != {environment.instance_id for environment in environments}
    ):
        raise EvidenceError("Ethernet broker results do not match the enrolled batch")
    window = results[0].window_start_ns, results[0].window_end_ns
    if any(type(bound) is not int for bound in window) or not 0 <= window[0] < window[1] <= MAX_COUNTER:
        raise EvidenceError("Invalid Ethernet broker collection window")
    enrolled = {environment.instance_id: environment for environment in environments}
    rows: list[_Row] = []
    inventory = []
    for result in sorted(results, key=lambda item: item.instance_id):
        environment = enrolled[result.instance_id]
        if (
            result.environment_sha256 != environment.plan.sha256
            or any(type(bound) is not int for bound in (result.window_start_ns, result.window_end_ns))
            or (result.window_start_ns, result.window_end_ns) != window
            or type(result.cleanup_failed) is not bool
            or result.reason not in ("ports-closed", "deadline", "cancelled", "capture-limit", "io-failure")
            or type(result.captures) is not tuple or not result.captures
            or len(result.captures) != len(environment.attachments)
            or any(
                type(capture) is not EthernetPortCapture or type(capture.port) is not EthernetPort
                or capture.port.instance_id != result.instance_id for capture in result.captures
            )
            or {capture.port.attachment for capture in result.captures} != set(environment.attachments)
        ):
            raise EvidenceError("Invalid Ethernet broker environment result")
        ports = {capture.port for capture in result.captures}
        trigger = result.trigger_port
        if (
            (result.reason == "ports-closed" and any(capture.eof is not True for capture in result.captures))
            or (result.reason in ("capture-limit", "io-failure")
                and (type(trigger) is not EthernetPort or trigger not in ports))
            or (result.reason in ("ports-closed", "deadline", "cancelled") and trigger is not None)
        ):
            raise EvidenceError("Ethernet broker stop details contradict its port captures")
        plan = environment.plan.settings()
        worlds = {
            machine["id"]: validate_world(machine["world"]).sha256
            for machine in cast(list[dict[str, object]], plan["machines"])
        }
        captures = sorted(result.captures, key=lambda item: item.port.attachment.machine_id)
        for capture in captures:
            rows.extend(_exchange_rows(result, capture, ports, attributor, policy, worlds[capture.port.attachment.machine_id]))
            if len(rows) > MAX_EVENTS:
                raise EvidenceError("Ethernet broker capture exceeds the bundle event limit")
        inventory.append({
            "instance_id": result.instance_id, "plan_sha256": result.environment_sha256, "plan": plan,
            "reason": result.reason, "streams_cleanup_failed": result.cleanup_failed,
            "trigger_machine": trigger.attachment.machine_id if trigger is not None else None,
            "ports": [_port_document(capture) for capture in captures],
        })
    rows.sort(key=lambda row: (
        row.completed_ns, cast(str, row.payload["environment_id"]), cast(str, row.payload["ingress_machine"]),
        row.port_sequence,
    ))
    return window, rows, inventory


def ingest_ethernet_broker_capture(
    writer: EvidenceWriter,
    environments: tuple[NetworkEnvironmentBindings, ...],
    results: tuple[EthernetServiceResult, ...],
) -> CoverageRecord:
    """Retain a trusted supervisor result in an already enrolled pending run.

    The caller supplies the admission batch and owns VM shutdown, experiment
    outcome, and sealing. This function does not import guest-provided reports.
    """
    collector = ETHERNET_BROKER_COLLECTOR
    if (collector.id, collector.version) not in writer.run_metadata.collectors:
        raise EvidenceError("Run metadata does not enroll the Ethernet broker collector")
    try:
        window, rows, inventory = _collect_rows(environments, results)
        frames = [BytesIO()] if rows else []
        events = []
        for sequence, row in enumerate(rows, 1):
            raw = row.encode()
            if frames[-1].tell() + len(raw) > MAX_ARTIFACT_BYTES:
                frames.append(BytesIO())
            index = len(frames)
            raw_ref = RawReference(f"{FRAMES_PREFIX}{index}", frames[-1].tell(), len(raw))
            if raw_ref.length > MAX_EVENT_BYTES:
                raise EvidenceError("Ethernet exchange exceeds the inspection limit")
            frames[-1].write(raw)
            events.append(Event({
                "schema_version": SCHEMA_VERSION,
                "experiment_id": writer.run_metadata.experiment_id,
                "event_id": f"{EXCHANGE_ID_PREFIX}{sequence}",
                "event_type": EventType.ETHERNET_EXCHANGE.value,
                "collector": collector.to_dict(),
                "source_sequence": sequence,
                "observed_at": ObservationTime(CLOCK_DOMAIN, ClockBasis.MONOTONIC, row.completed_ns).to_dict(),
                "raw_ref": raw_ref.to_dict(),
                "payload": row.payload,
            }))
    except ValueError as exc:
        if isinstance(exc, EvidenceError):
            raise
        raise EvidenceError("Invalid Ethernet broker capture") from exc

    index = canonical_json({
        "version": 1, "clock_domain": CLOCK_DOMAIN, "window_start_ns": window[0], "window_end_ns": window[1],
        "environments": inventory,
    }) + b"\n"
    if len(index) > MAX_INVENTORY_BYTES:
        raise EvidenceError("Ethernet broker inventory exceeds its evidence limit")
    streams = [(INVENTORY_ID, BytesIO(index), len(index))]
    streams.extend((f"{FRAMES_PREFIX}{number}", stream, stream.tell()) for number, stream in enumerate(frames, 1))
    writer.check_append_budget({name: (collector.id, size) for name, _, size in streams}, tuple(events))
    for name, stream, _ in streams:
        stream.seek(0)
        writer.add_artifact(name, collector.id, stream)
    for event in events:
        writer.add_event(event.to_dict())
    if events:
        start, end = (ObservationTime(CLOCK_DOMAIN, ClockBasis.MONOTONIC, bound) for bound in window)
        return CoverageRecord(collector.id, EventType.ETHERNET_EXCHANGE, CoverageStatus.PARTIAL, start, end, INVENTORY_ID)
    return CoverageRecord(collector.id, EventType.ETHERNET_EXCHANGE, CoverageStatus.UNAVAILABLE, None, None, None)
