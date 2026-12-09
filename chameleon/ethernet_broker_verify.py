# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the Ethernet broker's normalized observations against sealed raw rows."""

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO

from .config import ConfigurationError, decode_json_object
from .ethernet_broker_format import (
    CLOCK_DOMAIN, ETHERNET_BROKER_COLLECTOR, EXCHANGE_ID_PREFIX, FRAMES_PREFIX, INVENTORY_ID, ROW_HEADER, ROW_MAGIC,
)
from .events import ClockBasis, EthernetBrokerExchange, Event, EventType
from .evidence import EvidenceBundle
from .evidence_manifest import MAX_EVENT_BYTES, ArtifactRecord, EvidenceError, canonical_json
from .network_frames import ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES


_COLLECTOR_ID = ETHERNET_BROKER_COLLECTOR.id


@dataclass(frozen=True, slots=True)
class _PortRow:
    sequence: int
    completed_ns: int
    network: str


def _frame_artifacts(bundle: EvidenceBundle) -> dict[str, ArtifactRecord]:
    records = {}
    for artifact in bundle.manifest.artifacts:
        name = artifact.artifact_id
        if artifact.collector_id == _COLLECTOR_ID:
            if name == INVENTORY_ID:
                continue
            if not name.startswith(FRAMES_PREFIX):
                raise EvidenceError("Unexpected Ethernet broker artifact")
            records[name] = artifact
        elif name == INVENTORY_ID or name.startswith(FRAMES_PREFIX):
            raise EvidenceError("Ethernet broker artifact has a different collector")
    expected = {f"{FRAMES_PREFIX}{number}" for number in range(1, len(records) + 1)}
    if records.keys() != expected:
        raise EvidenceError("Ethernet broker frame artifact numbering is not contiguous")
    return records


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    raw = stream.read(size)
    if len(raw) != size:
        raise EvidenceError("Truncated Ethernet broker row")
    return raw


def _read_row(stream: BinaryIO, event: Event, *, offset: int, port_sequence: int) -> bytes:
    ref = event.raw_ref
    if ref.offset != offset or not ROW_HEADER.size < ref.length <= MAX_EVENT_BYTES:
        raise EvidenceError("Ethernet broker locator does not identify the next complete row")
    header = _read_exact(stream, ROW_HEADER.size)
    magic, metadata_size, ingress_size, egress_size = ROW_HEADER.unpack(header)
    if (
        magic != ROW_MAGIC or not metadata_size
        or not ETHERNET_HEADER_BYTES <= ingress_size <= MAX_ETHERNET_FRAME_BYTES
        or (egress_size != 0 and not ETHERNET_HEADER_BYTES <= egress_size <= MAX_ETHERNET_FRAME_BYTES)
        or ROW_HEADER.size + metadata_size + ingress_size + egress_size != ref.length
    ):
        raise EvidenceError("Invalid Ethernet broker row framing")
    assert isinstance(event.payload, EthernetBrokerExchange)
    if (egress_size != 0) != (event.payload.disposition != "no-output"):
        raise EvidenceError("Ethernet broker frame extents contradict the event disposition")
    raw_metadata = _read_exact(stream, metadata_size)
    try:
        decode_json_object(raw_metadata)
    except ConfigurationError as exc:
        raise EvidenceError("Invalid Ethernet broker row metadata JSON") from exc
    metadata = canonical_json({
        "completed_ns": event.observed_at.timestamp, "payload": event.to_dict()["payload"],
        "port_sequence": port_sequence,
    })
    if raw_metadata != metadata:
        raise EvidenceError("Ethernet broker row metadata does not match its sealed event and port sequence")
    return header + raw_metadata + _read_exact(stream, ingress_size + egress_size)


def verify_ethernet_broker_events(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Check the broker projection of the bundle's verified event tuple.

    This checks raw row provenance, separate from enrollment, policy or delivery verification.
    """
    version = dict(bundle.manifest.run.collectors).get(_COLLECTOR_ID)
    artifacts = _frame_artifacts(bundle)
    if version is not None and version != ETHERNET_BROKER_COLLECTOR.version:
        raise EvidenceError("Unsupported Ethernet broker collector version")

    rows: dict[str, list[tuple[Event, int]]] = {}
    ports: dict[tuple[str, str], _PortRow] = {}
    ordinal = 0
    for event in events:
        if event.collector.id != _COLLECTOR_ID and event.event_type is not EventType.ETHERNET_EXCHANGE:
            continue
        ordinal += 1
        observed = event.observed_at
        payload = event.payload
        if (
            version is None or event.collector != ETHERNET_BROKER_COLLECTOR
            or event.event_type is not EventType.ETHERNET_EXCHANGE or not isinstance(payload, EthernetBrokerExchange)
            or event.experiment_id != bundle.manifest.run.experiment_id
            or event.source_sequence != ordinal or event.event_id != f"{EXCHANGE_ID_PREFIX}{ordinal}"
            or observed.basis is not ClockBasis.MONOTONIC or observed.clock_domain != CLOCK_DOMAIN
            or type(observed.timestamp) is not int
        ):
            raise EvidenceError("Ethernet broker event identity or completion clock does not match its source")
        key = (payload.environment_id, payload.ingress_machine)
        previous = ports.get(key)
        if previous is not None and (
            observed.timestamp < previous.completed_ns or payload.ingress_network != previous.network
        ):
            raise EvidenceError("Ethernet broker port changed identity or moved backward in time")
        sequence = previous.sequence + 1 if previous is not None else 1
        ports[key] = _PortRow(sequence, observed.timestamp, payload.ingress_network)
        rows.setdefault(event.raw_ref.artifact_id, []).append((event, sequence))
    if rows.keys() != artifacts.keys():
        raise EvidenceError("Ethernet broker events do not account for exactly the retained frame artifacts")

    for name, recorded in rows.items():
        offset = 0
        digest = sha256()
        with bundle.open_artifact(name) as stream:
            for event, port_sequence in recorded:
                raw = _read_row(stream, event, offset=offset, port_sequence=port_sequence)
                digest.update(raw)
                offset += len(raw)
            if stream.read(1) or offset != artifacts[name].size_bytes:
                raise EvidenceError("Ethernet broker frame artifact contains unreferenced bytes")
        if digest.hexdigest() != artifacts[name].sha256:
            raise EvidenceError("Ethernet broker frame bytes changed during row verification")
