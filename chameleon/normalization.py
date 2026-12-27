# SPDX-License-Identifier: GPL-3.0-or-later
"""Comparison keys for attributable observations from a verified event stream."""

from dataclasses import dataclass, field
import json
import re
from typing import cast

from .blackout_profile import BLACKOUT_FIXTURE_DIGESTS, BLACKOUT_QUIET_FIXTURE_ID
from .collection import QUIET_TRACE_COLLECTOR, SMOKE_TRACE_COLLECTOR
from .events import (
    ConnectionAttempt,
    ConnectionOutcome,
    DnsQuery,
    DnsResponse,
    EthernetBrokerExchange,
    Event,
    EventType,
    FileActivity,
    FixtureExit,
    HttpRequest,
    HttpResponse,
    InboundConnection,
    ProcessExit,
    ProcessStart,
    RegistryActivity,
    ResourceSample,
)
from .evidence_manifest import SYSMON_COLLECTOR, WINDOWS_FIXTURE
from .network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from .network_smoke_trace import COLLECTOR_ID as NETWORK_TRACE_ID, FILES_COLLECTOR_VERSION

NORMALIZATION_VERSION = 1
BLACKOUT_NORMALIZATION_VERSION = 2
MAX_KEY_BYTES = 32 * 1024
MAX_LINEAGE_DEPTH = 16
MAX_LINEAGE_BYTES = 4096

_BLACKOUT_TEMP = re.compile(r"/tmp/chameleon-blackout-[a-z0-9_]{8}(?P<file>/activity\.txt)?")
_NETWORK_TEMP_FILE = re.compile(r"/tmp/chameleon-network-[a-z0-9_]{8}/activity\.txt")
_DNS_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")


class NormalizationError(ValueError):
    """The input does not establish an unambiguous event order or identity."""


@dataclass(frozen=True, slots=True)
class NormalizedObservation:
    event: Event
    key: str
    comparable: bool
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Process:
    lineage: tuple[str, ...] = ()
    limitation: str = ""
    anchor: str = "observed-parent-pid-zero"


_NO_PROCESS = _Process(limitation="No active process start was observed for this PID in its collector stream")


@dataclass(frozen=True, slots=True)
class _Link:
    kind: EventType
    key_payload: dict[str, object]
    process: _Process | None


@dataclass(slots=True)
class _Source:
    sequence: int = 0
    active: dict[int, _Process] = field(default_factory=dict)
    links: dict[str, _Link] = field(default_factory=dict)


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _start_identity(payload: ProcessStart, active: dict[int, _Process], *, inherit_anchor: bool) -> _Process:
    if payload.pid in active:
        return _Process(limitation="Overlapping starts reuse one PID without an observed exit")
    if payload.executable is None:
        return _Process(limitation="The process executable was not observed")
    if payload.parent_pid is None:
        return _Process(limitation="The process parent was not observed")
    if payload.parent_pid == payload.pid:
        return _Process(limitation="The start observation names the process itself as its parent")
    if payload.parent_pid == 0:
        return _bounded_lineage((payload.executable,))

    parent = active.get(payload.parent_pid, _NO_PROCESS)
    if not parent.lineage:
        return _Process(limitation="The process parent has no attributable active lineage in its collector stream")
    return _bounded_lineage((*parent.lineage, payload.executable), anchor=parent.anchor if inherit_anchor else None)


def _bounded_lineage(lineage: tuple[str, ...], *, anchor: str | None = None) -> _Process:
    if len(lineage) > MAX_LINEAGE_DEPTH or len(_canonical(lineage)) > MAX_LINEAGE_BYTES:
        return _Process(limitation="The process lineage exceeds the normalization limit")
    return _Process(lineage) if anchor is None else _Process(lineage, anchor=anchor)


def _process_key(process: _Process, key: dict[str, object], limitations: list[str]) -> None:
    if process.lineage:
        key["process"] = {"anchor": process.anchor, "lineage": process.lineage}
    else:
        limitations.append(process.limitation)


def _dns_name(value: str) -> str:
    """Normalize ordinary ASCII DNS labels and a dotted name's final root dot."""
    name = value.removesuffix(".")
    labels = name.split(".")
    if len(name) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in labels):
        return value
    return name.lower() if len(labels) > 1 else value.lower()


def _link_prior(
    source: _Source, event_id: str | None, kind: EventType, label: str, limitations: list[str]
) -> _Link | None:
    link = source.links.get(event_id) if event_id is not None else None
    if link is None or link.kind is not kind:
        limitations.append(f"No attributable prior {label} was observed in this collector stream")
        return None
    return link


def _normalize_event(
    event: Event, fixture_id: str, source: _Source, fixture_sha256: str | None, blackout_root: Event | None,
) -> NormalizedObservation:
    payload = event.payload
    key_payload = cast(dict[str, object], event.to_dict()["payload"])
    limitations: list[str] = []
    process = None
    reviewed_network_source = (
        fixture_id == "network-smoke" and fixture_sha256 == NETWORK_SMOKE_FILES_FIXTURE_SHA256
        and (event.collector.id, event.collector.version) == (NETWORK_TRACE_ID, FILES_COLLECTOR_VERSION)
    )

    if isinstance(payload, ProcessStart):
        if fixture_id == WINDOWS_FIXTURE and event.collector == SYSMON_COLLECTOR and payload.executable is not None:
            process = _bounded_lineage((payload.executable,), anchor="selected-sysmon-process")
        elif event is blackout_root and payload.executable is not None:
            process = _bounded_lineage((payload.executable,), anchor="reviewed-blackout-fixture-root")
        elif (
            fixture_id == "application-guest" and event.collector.id == "application-trace"
            and event.collector.version in ("2", "3", "4", "5", "6", "7")
            and event.source_sequence == 1 and payload.parent_pid == 1 and payload.executable == "/application"
        ):
            process = _Process((payload.executable,), anchor="supervised-application-root")
        elif (
            reviewed_network_source and event.source_sequence == 1
            and payload.parent_pid is None and payload.executable == "/usr/bin/python3.14"
        ):
            process = _Process((payload.executable,), anchor="reviewed-network-fixture-root")
        else:
            guest_fork = (fixture_id == "application-guest" and event.collector.id == "application-trace"
                          and event.collector.version == "7")
            process = _start_identity(payload, source.active, inherit_anchor=blackout_root is not None or guest_fork)
        source.active[payload.pid] = process
        if process.lineage:
            key_payload.pop("executable", None)
        key_payload.pop("parent_pid", None)
    elif isinstance(payload, ProcessExit):
        process = source.active.pop(payload.pid, _NO_PROCESS)
    elif isinstance(payload, (
        FileActivity, RegistryActivity, ConnectionAttempt, InboundConnection, ConnectionOutcome, ResourceSample,
    )):
        if payload.pid is not None:
            process = source.active.get(payload.pid, _NO_PROCESS)
    if process is not None:
        key_payload.pop("pid", None)
        _process_key(process, key_payload, limitations)

    if isinstance(payload, FileActivity) and fixture_id == "blackout-smoke":
        match = _BLACKOUT_TEMP.fullmatch(payload.path)
        if match is not None:
            key_payload["path"] = {"fixture_temp": "activity.txt" if match.group("file") else ""}
    elif isinstance(payload, FileActivity) and reviewed_network_source and _NETWORK_TEMP_FILE.fullmatch(payload.path):
        key_payload["path"] = {"fixture_temp": "activity.txt"}
    elif isinstance(payload, (DnsQuery, DnsResponse)):
        key_payload["name"] = _dns_name(payload.name)
    elif isinstance(payload, HttpResponse):
        key_payload.pop("request_event_id", None)
        request = _link_prior(source, payload.request_event_id, EventType.HTTP_REQUEST, "HTTP request", limitations)
        if request is not None:
            key_payload["request"] = request.key_payload
    elif isinstance(payload, ConnectionOutcome):
        key_payload.pop("attempt_event_id", None)
        attempt = _link_prior(
            source, payload.attempt_event_id, EventType.CONNECTION_ATTEMPT, "connection attempt", limitations
        )
        if attempt is not None:
            if attempt.process is not None and process is not None and attempt.process is not process:
                limitations.append("The connection outcome's process does not match the attempt's observed lifetime")
            else:
                key_payload["attempt"] = attempt.key_payload
    elif isinstance(payload, EthernetBrokerExchange):
        key_payload.pop("impairment_attempt", None)
        key_payload.pop("wait_ns", None)
    elif isinstance(payload, FixtureExit) and payload.fixture_id != fixture_id:
        limitations.append("The exit observation identifies a different fixture")
    elif isinstance(payload, ResourceSample):
        limitations.append("Resource samples require a separate measurement comparison")

    key = _canonical(key_payload)
    if len(key) > MAX_KEY_BYTES:
        limitations.append("The normalized key exceeds the byte limit")
        key = "{}"
    if not limitations and isinstance(payload, (HttpRequest, ConnectionAttempt)):
        source.links[event.event_id] = _Link(event.event_type, key_payload, process)
    return NormalizedObservation(event, key, not limitations, tuple(limitations))


def normalize_events(
    events: tuple[Event, ...], fixture_id: str, *, fixture_sha256: str | None = None,
    verified_blackout_root: Event | None = None,
) -> tuple[NormalizedObservation, ...]:
    """Build canonical payload keys in verified stream order and retain every original event.

    Compare keys only within one event kind and compatible collector scope. Process
    signatures group equivalent observed lineages and do not identify distinct
    instances across runs. Process relationships use one PID namespace per source.
    A sequence gap invalidates PID-only attribution. Verified Sysmon selections
    bind each record to the same process GUID, PID and image independently.
    Observation times and raw locators stay on the original event.
    Only pass a Blackout root from verify_blackout_comparison_root on this exact stream.
    """
    if verified_blackout_root is not None:
        root = verified_blackout_root
        expected = QUIET_TRACE_COLLECTOR if fixture_id == BLACKOUT_QUIET_FIXTURE_ID else SMOKE_TRACE_COLLECTOR
        if (
            not events or root is not events[0] or fixture_id not in BLACKOUT_FIXTURE_DIGESTS
            or fixture_sha256 != BLACKOUT_FIXTURE_DIGESTS[fixture_id] or root.collector != expected
            or root.source_sequence != 1 or not isinstance(root.payload, ProcessStart)
            or root.payload.parent_pid is not None or root.payload.executable is None
        ):
            raise NormalizationError("The verified Blackout launch must belong to the original fixture and trace")
    sources: dict[tuple[str, str, str], _Source] = {}
    identities: set[tuple[str, str]] = set()
    normalized: list[NormalizedObservation] = []
    for event in events:
        identity = (event.experiment_id, event.event_id)
        if identity in identities:
            raise NormalizationError("Duplicate event identity in normalization input")
        identities.add(identity)

        source_key = (event.experiment_id, event.collector.id, event.collector.version)
        source = sources.get(source_key)
        if source is None:
            source = sources[source_key] = _Source()
        if event.source_sequence <= source.sequence:
            raise NormalizationError("Normalization requires increasing event sequences per source")
        selected_process = fixture_id == WINDOWS_FIXTURE and event.collector == SYSMON_COLLECTOR
        if source.sequence and event.source_sequence > source.sequence + 1 and not selected_process:
            source.active.clear()
        source.sequence = event.source_sequence
        normalized.append(_normalize_event(event, fixture_id, source, fixture_sha256, verified_blackout_root))
    return tuple(normalized)
