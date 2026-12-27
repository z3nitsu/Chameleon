# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the enrollment and coverage attached to sealed broker rows."""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from typing import cast

from .config import decode_json_object
from .ethernet_broker_format import CLOCK_DOMAIN, ETHERNET_BROKER_COLLECTOR, INVENTORY_ID, MAX_INVENTORY_BYTES
from .ethernet_broker_verify import verify_ethernet_broker_events
from .events import MAX_COUNTER, ClockBasis, EthernetBrokerExchange, Event, EventType, ObservationTime
from .evidence import EvidenceBundle, _check_coverage
from .evidence_manifest import CoverageRecord, CoverageStatus, EvidenceError, canonical_json
from .network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from .network_environment import MAX_MACHINES, NetworkEnvironmentPlan, validate_network_environment
from .network_ethernet import MAX_FRAMES_PER_PORT, EthernetPort
from .network_ethernet_shaping import _seeded_ethernet_drop
from .network_policy import NetworkPolicy


type _PortKey = tuple[str, str]


@dataclass(frozen=True, slots=True)
class _Inventory:
    window: tuple[int, int]
    ports: dict[_PortKey, EthernetPort]
    counts: dict[_PortKey, int]
    policy: NetworkPolicy
    plan_sha256: dict[str, str]
    plans: dict[str, NetworkEnvironmentPlan]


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


def _read_inventory(raw: bytes) -> _Inventory:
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
    ports: dict[_PortKey, EthernetPort] = {}
    counts: dict[_PortKey, int] = {}
    plan_sha256: dict[str, str] = {}
    plans: dict[str, NetworkEnvironmentPlan] = {}
    for item in environments:
        environment = _fields(item, {"instance_id", "plan_sha256", "plan", "reason", "streams_cleanup_failed",
                                     "trigger_machine", "ports"})
        plan = validate_network_environment(environment["plan"])
        digest = plan.sha256
        if digest != environment["plan_sha256"] or plan.settings() != environment["plan"]:
            raise EvidenceError("Ethernet broker inventory plan digest or settings differ")
        instance = environment["instance_id"]
        reason = environment["reason"]
        raw_ports = environment["ports"]
        if (
            type(instance) is not str or instance in plans
            or type(raw_ports) is not list or not 1 <= len(raw_ports) <= MAX_MACHINES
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
            ports[key] = port
            counts[key] = count
            attachments.append(attachment)
        trigger = environment["trigger_machine"]
        if reason in ("capture-limit", "io-failure"):
            if type(trigger) is not str or (instance, trigger) not in ports:
                raise EvidenceError("Ethernet broker inventory does not enroll its trigger port")
        elif trigger is not None:
            raise EvidenceError("Ethernet broker inventory has an unexpected trigger port")
        bindings.append(NetworkEnvironmentBindings(instance, plan, tuple(attachments)))
        plan_sha256[instance] = digest
        plans[instance] = plan
    return _Inventory((start, end), ports, counts, NetworkPolicy(tuple(bindings)), plan_sha256, plans)


def verify_ethernet_broker_inventory(bundle: EvidenceBundle, events: tuple[Event, ...]) -> _Inventory | None:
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
        return None
    if record.collector_id != collector or record.size_bytes > MAX_INVENTORY_BYTES:
        raise EvidenceError("Invalid Ethernet broker inventory artifact")
    with bundle.open_artifact(INVENTORY_ID) as stream:
        raw = stream.read(record.size_bytes + 1)
    if len(raw) != record.size_bytes or sha256(raw).hexdigest() != record.sha256:
        raise EvidenceError("Ethernet broker inventory changed during verification")
    try:
        inventory = _read_inventory(raw)
    except EvidenceError:
        raise
    except (ValueError, RecursionError) as exc:
        raise EvidenceError("Invalid Ethernet broker inventory") from exc
    start, end = (ObservationTime(CLOCK_DOMAIN, ClockBasis.MONOTONIC, bound) for bound in inventory.window)
    expected = (
        CoverageRecord(collector, EventType.ETHERNET_EXCHANGE, CoverageStatus.PARTIAL, start, end, INVENTORY_ID)
        if rows else unavailable
    )
    if scope != expected:
        raise EvidenceError("Ethernet broker coverage differs from the inventory and observed rows")
    coverage = {(collector, EventType.ETHERNET_EXCHANGE.value): expected}
    counts: Counter[_PortKey] = Counter()
    last_attempt: dict[_PortKey, int] = {}
    last_completion: dict[_PortKey, int] = {}
    for event in rows:
        payload = event.payload
        assert isinstance(payload, EthernetBrokerExchange)
        if event.collector != ETHERNET_BROKER_COLLECTOR:
            raise EvidenceError("Ethernet broker row has a different collector from the retained inventory")
        _check_coverage(event, coverage)
        completed = cast(int, event.observed_at.timestamp)
        key = (payload.environment_id, payload.ingress_machine)
        port = inventory.ports.get(key)
        if port is None or port.attachment.network_id != payload.ingress_network:
            raise EvidenceError("Ethernet broker ingress row differs from the retained port inventory")
        if payload.egress_machine is not None:
            egress = inventory.ports.get((payload.environment_id, payload.egress_machine))
            if egress is None or egress.attachment.network_id != payload.egress_network:
                raise EvidenceError("Ethernet broker egress row differs from the retained port inventory")
            if payload.delivery_kind in ("arp", "dns", "tcp-service") and egress != port:
                raise EvidenceError("Ethernet broker frontend delivery has a different return port")
        profile = inventory.policy.impairment_at_attachment(port.instance_id, port.attachment)
        if profile is None:
            raise EvidenceError("Ethernet broker ingress lacks a retained impairment profile")
        shaped = profile.active
        attempt, wait_ns = payload.impairment_attempt, payload.wait_ns
        if payload.disposition == "written" and (
            shaped != (attempt is not None) or shaped != (wait_ns is not None)
            or (wait_ns is not None and wait_ns < profile.delay_ms * 1_000_000)
        ):
            raise EvidenceError("Ethernet broker written impairment differs from the configured profile")
        if payload.disposition == "simulated-loss" and (not profile.packet_loss_percent or attempt is None or wait_ns != 0):
            raise EvidenceError("Simulated Ethernet loss contradicts its configured impairment")
        if attempt is not None:
            if attempt <= last_attempt.get(key, 0):
                raise EvidenceError("Ethernet broker impairment attempts must increase per ingress port")
            if (payload.disposition == "simulated-loss") != _seeded_ethernet_drop(payload.ingress_machine, profile, attempt):
                raise EvidenceError("Ethernet broker impairment outcome differs from the enrolled seeded loss draw")
            last_attempt[key] = attempt
        earliest = inventory.window[0]
        if profile.rate_bps is not None:
            earliest = last_completion.get(key, earliest)
            last_completion[key] = completed
        if wait_ns is not None and wait_ns > completed - earliest:
            raise EvidenceError("Ethernet broker impairment wait exceeds elapsed time in its retained collection window")
        counts[key] += 1
    if any(counts[key] != expected for key, expected in inventory.counts.items()):
        raise EvidenceError("Ethernet broker per-port row counts differ from the inventory")
    return inventory


def verify_ethernet_broker_observations(bundle: EvidenceBundle, events: tuple[Event, ...]) -> _Inventory | None:
    """Verify enrollment and correlate normalized observations with their raw rows."""
    inventory = verify_ethernet_broker_inventory(bundle, events)
    if inventory is None:
        verify_ethernet_broker_events(bundle, events)
    else:
        verify_ethernet_broker_events(bundle, events, enrolled_ports=inventory.ports, policy=inventory.policy)
    return inventory
