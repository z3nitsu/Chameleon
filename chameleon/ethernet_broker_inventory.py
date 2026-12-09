# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the enrollment and coverage attached to sealed broker rows."""

from collections import Counter
from hashlib import sha256

from .config import decode_json_object
from .ethernet_broker_format import CLOCK_DOMAIN, ETHERNET_BROKER_COLLECTOR, INVENTORY_ID, MAX_INVENTORY_BYTES
from .events import MAX_COUNTER, ClockBasis, EthernetBrokerExchange, Event, EventType, ObservationTime
from .evidence import EvidenceBundle
from .evidence_manifest import CoverageRecord, CoverageStatus, EvidenceError, canonical_json
from .network_attribution import NetworkAttachment, NetworkAttributor, NetworkEnvironmentBindings
from .network_environment import MAX_MACHINES, validate_network_environment
from .network_ethernet import MAX_FRAMES_PER_PORT, EthernetPort


def _fields(value: object, fields: set[str]) -> dict[str, object]:
    if type(value) is not dict or value.keys() != fields:
        raise EvidenceError("Invalid Ethernet broker inventory fields")
    return value


def _mac(value: object) -> bytes:
    if type(value) is not str or len(value) != 12:
        raise EvidenceError("Invalid Ethernet broker inventory MAC")
    address = bytes.fromhex(value)
    if address.hex() != value:
        raise EvidenceError("Invalid Ethernet broker inventory MAC")
    return address


def _read_inventory(
    raw: bytes,
) -> tuple[tuple[int, int], dict[tuple[str, str], tuple[str, int]]]:
    document = _fields(decode_json_object(raw), {"version", "clock_domain", "window_start_ns", "window_end_ns", "environments"})
    start, end = document["window_start_ns"], document["window_end_ns"]
    if (
        type(document["version"]) is not int or document["version"] != 1 or document["clock_domain"] != CLOCK_DOMAIN
        or type(start) is not int or type(end) is not int or not 0 <= start < end <= MAX_COUNTER
        or canonical_json(document) + b"\n" != raw
    ):
        raise EvidenceError("Invalid Ethernet broker inventory window or encoding")
    environments = document["environments"]
    if type(environments) is not list or not 1 <= len(environments) <= MAX_MACHINES:
        raise EvidenceError("Invalid Ethernet broker inventory environments")
    bindings = []
    ports: dict[tuple[str, str], tuple[str, int]] = {}
    for item in environments:
        environment = _fields(item, {"instance_id", "plan_sha256", "plan", "reason", "streams_cleanup_failed",
                                     "trigger_machine", "ports"})
        plan = validate_network_environment(environment["plan"])
        if plan.sha256 != environment["plan_sha256"] or plan.settings() != environment["plan"]:
            raise EvidenceError("Ethernet broker inventory plan digest or settings differ")
        instance = environment["instance_id"]
        reason = environment["reason"]
        raw_ports = environment["ports"]
        if (
            type(instance) is not str or type(raw_ports) is not list or not 1 <= len(raw_ports) <= MAX_MACHINES
            or len(ports) + len(raw_ports) > MAX_MACHINES or type(environment["streams_cleanup_failed"]) is not bool
            or reason not in ("ports-closed", "deadline", "cancelled", "capture-limit", "io-failure")
        ):
            raise EvidenceError("Invalid Ethernet broker inventory environment")
        attachments = []
        for row in raw_ports:
            entry = _fields(row, {"attachment", "guest_mac", "frontend_mac", "exchanges", "eof"})
            identity = _fields(entry["attachment"], {"machine_id", "network_id", "adapter_id", "segment_id", "port_id",
                                                       "generation"})
            attachment = NetworkAttachment(**identity)
            port = EthernetPort(instance, attachment, _mac(entry["guest_mac"]), _mac(entry["frontend_mac"]))
            count = entry["exchanges"]
            key = (port.instance_id, attachment.machine_id)
            if (
                key in ports or type(count) is not int or not 0 <= count <= MAX_FRAMES_PER_PORT
                or type(entry["eof"]) is not bool
                or (reason == "ports-closed" and not entry["eof"])
            ):
                raise EvidenceError("Invalid Ethernet broker inventory port or extent")
            ports[key] = attachment.network_id, count
            attachments.append(attachment)
        trigger = environment["trigger_machine"]
        if reason in ("capture-limit", "io-failure"):
            if type(trigger) is not str or (instance, trigger) not in ports:
                raise EvidenceError("Ethernet broker inventory does not enroll its trigger port")
        elif trigger is not None:
            raise EvidenceError("Ethernet broker inventory has an unexpected trigger port")
        bindings.append(NetworkEnvironmentBindings(instance, plan, tuple(attachments)))
    NetworkAttributor(tuple(bindings))
    return (start, end), ports


def verify_ethernet_broker_inventory(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Check inventory/projection consistency without attesting live enrollment."""
    collector = ETHERNET_BROKER_COLLECTOR.id
    rows = [event for event in events if isinstance(event.payload, EthernetBrokerExchange)]
    record = next((item for item in bundle.manifest.artifacts if item.artifact_id == INVENTORY_ID), None)
    scope = next((item for item in bundle.manifest.coverage if
                  (item.collector_id, item.event_type) == (collector, EventType.ETHERNET_EXCHANGE)), None)
    unavailable = CoverageRecord(collector, EventType.ETHERNET_EXCHANGE, CoverageStatus.UNAVAILABLE, None, None, None)
    if record is None:
        if rows or scope not in (None, unavailable):
            raise EvidenceError("Ethernet broker observations require their retained inventory")
        return
    if record.collector_id != collector or record.size_bytes > MAX_INVENTORY_BYTES:
        raise EvidenceError("Invalid Ethernet broker inventory artifact")
    with bundle.open_artifact(INVENTORY_ID) as stream:
        raw = stream.read(record.size_bytes + 1)
    if len(raw) != record.size_bytes or sha256(raw).hexdigest() != record.sha256:
        raise EvidenceError("Ethernet broker inventory changed during verification")
    try:
        window, ports = _read_inventory(raw)
    except EvidenceError:
        raise
    except (ValueError, RecursionError) as exc:
        raise EvidenceError("Invalid Ethernet broker inventory") from exc
    start, end = (ObservationTime(CLOCK_DOMAIN, ClockBasis.MONOTONIC, bound) for bound in window)
    expected = (
        CoverageRecord(collector, EventType.ETHERNET_EXCHANGE, CoverageStatus.PARTIAL, start, end, INVENTORY_ID)
        if rows else unavailable
    )
    if scope != expected:
        raise EvidenceError("Ethernet broker coverage differs from the inventory and observed rows")
    counts: Counter[tuple[str, str]] = Counter()
    for event in rows:
        payload = event.payload
        assert isinstance(payload, EthernetBrokerExchange)
        key = (payload.environment_id, payload.ingress_machine)
        if key not in ports or ports[key][0] != payload.ingress_network:
            raise EvidenceError("Ethernet broker ingress row differs from the retained port inventory")
        if payload.egress_machine is not None:
            egress = (payload.environment_id, payload.egress_machine)
            if egress not in ports or ports[egress][0] != payload.egress_network:
                raise EvidenceError("Ethernet broker egress row differs from the retained port inventory")
        counts[key] += 1
    if any(counts[key] != entry[1] for key, entry in ports.items()):
        raise EvidenceError("Ethernet broker per-port row counts differ from the inventory")
