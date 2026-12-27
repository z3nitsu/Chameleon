# SPDX-License-Identifier: GPL-3.0-or-later
"""Version 1 normalized observations and their raw evidence provenance.

This module validates information supplied by a collector. It preserves missing
optional observations and leaves artifact integrity and coverage to the store.
Paths, addresses, and protocol data are descriptive evidence, never I/O inputs.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from ipaddress import ip_address
from typing import TypeVar


SCHEMA_VERSION = 1
MAX_COUNTER = 2**63 - 1
MAX_PID = 2**31 - 1
MAX_PATH_BYTES = 4096
MAX_DNS_ANSWERS = 16

_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_EXPERIMENT_ID = re.compile(r"[0-9a-f]{32}")
_COLLECTOR_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}")
_UTC_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)"
)
_HTTP_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}")


class EventValidationError(ValueError):
    """An observation does not satisfy the normalized event schema."""


def _object(
    value: object, label: str, required: tuple[str, ...], optional: tuple[str, ...] = ()
) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise EventValidationError(f"{label} must be an object")
    allowed = required + optional
    if len(value) > len(allowed) or any(key not in allowed for key in value):
        raise EventValidationError(f"{label} contains unknown fields")
    missing = [key for key in required if key not in value]
    if missing:
        raise EventValidationError(f"{label} is missing {', '.join(missing)}")
    return value


def _pattern(value: object, label: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise EventValidationError(f"{label} has an invalid format")
    return value


def _identifier(value: object, label: str) -> str:
    return _pattern(value, label, _ID)


def _integer(value: object, label: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise EventValidationError(f"{label} must be an integer from {minimum} to {maximum}")
    return value


def _text(value: object, label: str, maximum: int) -> str:
    message = f"{label} must be nonempty UTF-8 text of at most {maximum} bytes without NUL"
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or "\x00" in value:
        raise EventValidationError(message)
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise EventValidationError(message) from exc
    if len(encoded) > maximum:
        raise EventValidationError(message)
    return value


T = TypeVar("T")


def _optional(data: Mapping[str, object], key: str, parse: Callable[[object, str], T]) -> T | None:
    return parse(data[key], f"payload.{key}") if key in data else None


class EventType(StrEnum):
    PROCESS_START = "process-start"
    PROCESS_EXIT = "process-exit"
    FILE_CREATE = "file-create"
    FILE_CREATE_OR_OVERWRITE = "file-create-or-overwrite"
    FILE_MODIFY = "file-modify"
    FILE_DELETE = "file-delete"
    REGISTRY_KEY_CREATE = "registry-key-create"
    REGISTRY_KEY_DELETE = "registry-key-delete"
    REGISTRY_VALUE_SET = "registry-value-set"
    REGISTRY_VALUE_DELETE = "registry-value-delete"
    DNS_QUERY = "dns-query"
    DNS_RESPONSE = "dns-response"
    HTTP_REQUEST = "http-request"
    HTTP_RESPONSE = "http-response"
    CONNECTION_ATTEMPT = "connection-attempt"
    CONNECTION_INBOUND = "connection-inbound"
    CONNECTION_OUTCOME = "connection-outcome"
    ETHERNET_EXCHANGE = "ethernet-exchange"
    FIXTURE_EXIT = "fixture-exit"
    RESOURCE_SAMPLE = "resource-sample"
    LIFECYCLE = "lifecycle"


class ClockBasis(StrEnum):
    UTC = "utc"
    MONOTONIC = "monotonic"


@dataclass(frozen=True, slots=True)
class ObservationTime:
    """Collector-supplied UTC text or integer monotonic nanoseconds.

    UTC text preserves its reported spelling, including a Z or +00:00 offset.
    Compare parsed instants within the same clock domain when ordering records.
    """

    clock_domain: str
    basis: ClockBasis
    timestamp: str | int

    @classmethod
    def from_mapping(cls, value: object) -> ObservationTime:
        data = _object(value, "observed_at", ("clock_domain", "basis", "timestamp"))
        domain = _identifier(data["clock_domain"], "observed_at.clock_domain")
        try:
            basis = ClockBasis(data["basis"])
        except ValueError as exc:
            raise EventValidationError("observed_at.basis must be utc or monotonic") from exc
        timestamp: str | int
        if basis is ClockBasis.UTC:
            timestamp = _pattern(data["timestamp"], "observed_at.timestamp", _UTC_TIMESTAMP)
            try:
                datetime.fromisoformat(timestamp)
            except ValueError as exc:
                raise EventValidationError("observed_at.timestamp is not a valid UTC time") from exc
        else:
            timestamp = _integer(data["timestamp"], "observed_at.timestamp", 0, MAX_COUNTER)
        return cls(domain, basis, timestamp)

    def to_dict(self) -> dict[str, object]:
        return {"clock_domain": self.clock_domain, "basis": self.basis.value, "timestamp": self.timestamp}


@dataclass(frozen=True, slots=True)
class Collector:
    id: str
    version: str

    @classmethod
    def from_mapping(cls, value: object) -> Collector:
        data = _object(value, "collector", ("id", "version"))
        return cls(
            _identifier(data["id"], "collector.id"),
            _pattern(data["version"], "collector.version", _COLLECTOR_VERSION),
        )

    def to_dict(self) -> dict[str, object]:
        return {"id": self.id, "version": self.version}


@dataclass(frozen=True, slots=True)
class RawReference:
    """A nonempty half-open byte range in an artifact owned by this run."""

    artifact_id: str
    offset: int
    length: int

    @classmethod
    def from_mapping(cls, value: object) -> RawReference:
        data = _object(value, "raw_ref", ("artifact_id", "offset", "length"))
        artifact = _identifier(data["artifact_id"], "raw_ref.artifact_id")
        offset = _integer(data["offset"], "raw_ref.offset", 0, MAX_COUNTER)
        length = _integer(data["length"], "raw_ref.length", 1, MAX_COUNTER)
        if offset + length > MAX_COUNTER:
            raise EventValidationError("raw_ref byte range exceeds the supported bound")
        return cls(artifact, offset, length)

    def to_dict(self) -> dict[str, object]:
        return {"artifact_id": self.artifact_id, "offset": self.offset, "length": self.length}


@dataclass(frozen=True, slots=True)
class ProcessStart:
    pid: int
    executable: str | None
    parent_pid: int | None


@dataclass(frozen=True, slots=True)
class ProcessExit:
    pid: int
    exit_code: int | None
    signal: int | None


@dataclass(frozen=True, slots=True)
class FileActivity:
    path: str
    pid: int | None


@dataclass(frozen=True, slots=True)
class RegistryActivity:
    key_path: str
    view: str
    value_name: str | None
    pid: int | None


@dataclass(frozen=True, slots=True)
class DnsQuery:
    name: str
    query_type: int


@dataclass(frozen=True, slots=True)
class DnsResponse:
    name: str
    query_type: int
    response_code: int
    answers: tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class HttpRequest:
    method: str
    target: str
    host: str | None


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status_code: int
    request_event_id: str | None


@dataclass(frozen=True, slots=True)
class ConnectionAttempt:
    protocol: str
    destination_ip: str
    destination_port: int
    pid: int | None


@dataclass(frozen=True, slots=True)
class InboundConnection:
    """The collector attributed a non-initiating network observation to this process."""

    protocol: str
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    pid: int


@dataclass(frozen=True, slots=True)
class ConnectionOutcome:
    outcome: str
    attempt_event_id: str | None
    error: str | None
    pid: int | None


@dataclass(frozen=True, slots=True)
class EthernetBrokerExchange:
    """A consumed broker frame and its observed broker-level output disposition."""

    environment_id: str
    ingress_machine: str
    ingress_network: str
    disposition: str
    egress_machine: str | None
    egress_network: str | None
    delivery_kind: str | None
    impairment_attempt: int | None
    wait_ns: int | None


@dataclass(frozen=True, slots=True)
class FixtureExit:
    fixture_id: str
    exit_code: int


@dataclass(frozen=True, slots=True)
class ResourceSample:
    scope: str
    pid: int | None
    cpu_time_ns: int | None
    memory_bytes: int | None
    read_bytes: int | None
    written_bytes: int | None


@dataclass(frozen=True, slots=True)
class Lifecycle:
    phase: str
    error: str | None


Payload = (
    ProcessStart | ProcessExit | FileActivity | RegistryActivity | DnsQuery | DnsResponse | HttpRequest
    | HttpResponse | ConnectionAttempt | InboundConnection | ConnectionOutcome | EthernetBrokerExchange
    | FixtureExit | ResourceSample | Lifecycle
)


def _pid(value: object, label: str) -> int:
    return _integer(value, label, 1, MAX_PID)


def _counter(value: object, label: str) -> int:
    return _integer(value, label, 0, MAX_COUNTER)


def _path(value: object, label: str) -> str:
    return _text(value, label, MAX_PATH_BYTES)


def _error(value: object, label: str) -> str:
    return _text(value, label, 512)


def _choice(value: object, label: str, choices: tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise EventValidationError(f"{label} must be one of {', '.join(choices)}")
    return value


def _process_start(value: object) -> ProcessStart:
    data = _object(value, "payload", ("pid",), ("executable", "parent_pid"))
    return ProcessStart(
        _pid(data["pid"], "payload.pid"),
        _optional(data, "executable", _path),
        _optional(data, "parent_pid", lambda value, label: _integer(value, label, 0, MAX_PID)),
    )


def _process_exit(value: object) -> ProcessExit:
    data = _object(value, "payload", ("pid",), ("exit_code", "signal"))
    if "exit_code" in data and "signal" in data:
        raise EventValidationError("payload cannot contain both exit_code and signal")
    return ProcessExit(
        _pid(data["pid"], "payload.pid"),
        _optional(data, "exit_code", lambda value, label: _integer(value, label, 0, MAX_PID)),
        _optional(data, "signal", lambda value, label: _integer(value, label, 1, 255)),
    )


def _file_activity(value: object) -> FileActivity:
    data = _object(value, "payload", ("path",), ("pid",))
    return FileActivity(_path(data["path"], "payload.path"), _optional(data, "pid", _pid))


def _registry_activity(value: object, *, named: bool = False) -> RegistryActivity:
    required = ("key_path", "view", "value_name") if named else ("key_path", "view")
    data = _object(value, "payload", required, ("pid",))
    path = _path(data["key_path"], "payload.key_path")
    hive, *parts = path.split("\\")
    if hive not in ("HKEY_LOCAL_MACHINE", "HKEY_USERS") or not parts or not all(parts):
        raise EventValidationError("payload.key_path requires a supported registry hive and nonempty subkeys")
    view = _choice(data["view"], "payload.view", ("32-bit", "64-bit", "shared"))
    # The unnamed value has an empty name. A key operation has no name field.
    name = None
    if named:
        name = "" if data["value_name"] == "" else _text(data["value_name"], "payload.value_name", MAX_PATH_BYTES)
    return RegistryActivity(path, view, name, _optional(data, "pid", _pid))


def _dns_query(value: object) -> DnsQuery:
    data = _object(value, "payload", ("name", "query_type"))
    return DnsQuery(
        _text(data["name"], "payload.name", 1024),
        _integer(data["query_type"], "payload.query_type", 0, 65535),
    )


def _dns_answers(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_DNS_ANSWERS:
        raise EventValidationError(f"{label} must be an array with at most {MAX_DNS_ANSWERS} entries")
    return tuple(_text(answer, f"{label} entry", 512) for answer in value)


def _dns_response(value: object) -> DnsResponse:
    data = _object(value, "payload", ("name", "query_type", "response_code"), ("answers",))
    return DnsResponse(
        _text(data["name"], "payload.name", 1024),
        _integer(data["query_type"], "payload.query_type", 0, 65535),
        _integer(data["response_code"], "payload.response_code", 0, 4095),
        _optional(data, "answers", _dns_answers),
    )


def _http_request(value: object) -> HttpRequest:
    data = _object(value, "payload", ("method", "target"), ("host",))
    return HttpRequest(
        _pattern(data["method"], "payload.method", _HTTP_METHOD),
        _text(data["target"], "payload.target", 4096),
        _optional(data, "host", lambda value, label: _text(value, label, 255)),
    )


def _http_response(value: object) -> HttpResponse:
    data = _object(value, "payload", ("status_code",), ("request_event_id",))
    return HttpResponse(
        _integer(data["status_code"], "payload.status_code", 100, 599),
        _optional(data, "request_event_id", _identifier),
    )


def _connection_attempt(value: object) -> ConnectionAttempt:
    data = _object(value, "payload", ("protocol", "destination_ip", "destination_port"), ("pid",))
    destination = _text(data["destination_ip"], "payload.destination_ip", 128)
    try:
        ip_address(destination)
    except ValueError as exc:
        raise EventValidationError("payload.destination_ip must be an IPv4 or IPv6 address") from exc
    return ConnectionAttempt(
        _choice(data["protocol"], "payload.protocol", ("tcp", "udp")),
        destination,
        _integer(data["destination_port"], "payload.destination_port", 0, 65535),
        _optional(data, "pid", _pid),
    )


def _connection_inbound(value: object) -> InboundConnection:
    data = _object(value, "payload", ("protocol", "source_ip", "source_port", "destination_ip", "destination_port", "pid"))
    source = _text(data["source_ip"], "payload.source_ip", 128)
    destination = _text(data["destination_ip"], "payload.destination_ip", 128)
    try:
        if "%" in source or "%" in destination or ip_address(source).version != ip_address(destination).version:
            raise ValueError
    except ValueError:
        raise EventValidationError("Inbound endpoints require unscoped addresses of the same IP family") from None
    return InboundConnection(
        _choice(data["protocol"], "payload.protocol", ("tcp", "udp")),
        source, _integer(data["source_port"], "payload.source_port", 0, 65535),
        destination, _integer(data["destination_port"], "payload.destination_port", 0, 65535),
        _pid(data["pid"], "payload.pid"),
    )


def _connection_outcome(value: object) -> ConnectionOutcome:
    data = _object(value, "payload", ("outcome",), ("attempt_event_id", "error", "pid"))
    outcome = _choice(data["outcome"], "payload.outcome", ("connected", "failed", "timed-out"))
    if outcome == "connected" and "error" in data:
        raise EventValidationError("a connected outcome cannot contain an error")
    return ConnectionOutcome(
        outcome, _optional(data, "attempt_event_id", _identifier), _optional(data, "error", _error),
        _optional(data, "pid", _pid),
    )


def _ethernet_exchange(value: object) -> EthernetBrokerExchange:
    data = _object(
        value, "payload", ("environment_id", "ingress_machine", "ingress_network", "disposition"),
        ("egress_machine", "egress_network", "delivery_kind", "impairment_attempt", "wait_ns"),
    )
    disposition = _choice(data["disposition"], "payload.disposition", ("no-output", "written", "simulated-loss"))
    egress_machine = _optional(data, "egress_machine", _identifier)
    egress_network = _optional(data, "egress_network", _identifier)
    expects_egress = disposition != "no-output"
    if (egress_machine is not None) != expects_egress or (egress_network is not None) != expects_egress:
        raise EventValidationError("payload requires both egress identities for written or simulated-loss only")

    delivery_kind = _optional(data, "delivery_kind", lambda kind, label: _choice(
        kind, label, ("arp", "dns", "udp", "tcp", "tcp-service"),
    ))
    if (delivery_kind is not None) != (disposition == "written"):
        raise EventValidationError("payload.delivery_kind is required only for written exchanges")

    attempt = _optional(data, "impairment_attempt", lambda value, label: _integer(value, label, 1, MAX_COUNTER))
    wait_ns = _optional(data, "wait_ns", _counter)
    if (attempt is None) != (wait_ns is None) or (disposition == "no-output" and attempt is not None):
        raise EventValidationError("payload impairment_attempt and wait_ns must appear together only for shaped outputs")
    if disposition == "simulated-loss" and wait_ns != 0:
        raise EventValidationError("payload simulated-loss requires an impairment attempt with wait_ns zero")

    return EthernetBrokerExchange(
        _identifier(data["environment_id"], "payload.environment_id"),
        _identifier(data["ingress_machine"], "payload.ingress_machine"),
        _identifier(data["ingress_network"], "payload.ingress_network"),
        disposition, egress_machine, egress_network, delivery_kind, attempt, wait_ns,
    )


def _fixture_exit(value: object) -> FixtureExit:
    data = _object(value, "payload", ("fixture_id", "exit_code"))
    return FixtureExit(
        _identifier(data["fixture_id"], "payload.fixture_id"),
        _integer(data["exit_code"], "payload.exit_code", -(2**31), 2**31 - 1),
    )


def _resource_sample(value: object) -> ResourceSample:
    metrics = ("cpu_time_ns", "memory_bytes", "read_bytes", "written_bytes")
    data = _object(value, "payload", ("scope",), ("pid", *metrics))
    scope = _choice(data["scope"], "payload.scope", ("process", "guest", "host"))
    pid = _optional(data, "pid", _pid)
    if (scope == "process") != (pid is not None):
        raise EventValidationError("payload.pid is required for process scope and absent for other scopes")
    if not any(metric in data for metric in metrics):
        raise EventValidationError("resource sample requires at least one observed metric")
    return ResourceSample(scope, pid, *(_optional(data, metric, _counter) for metric in metrics))


def _lifecycle(value: object) -> Lifecycle:
    data = _object(value, "payload", ("phase",), ("error",))
    return Lifecycle(_identifier(data["phase"], "payload.phase"), _optional(data, "error", _error))


_PAYLOAD_PARSERS: dict[EventType, Callable[[object], Payload]] = {
    EventType.PROCESS_START: _process_start,
    EventType.PROCESS_EXIT: _process_exit,
    EventType.FILE_CREATE: _file_activity,
    EventType.FILE_CREATE_OR_OVERWRITE: _file_activity,
    EventType.FILE_MODIFY: _file_activity,
    EventType.FILE_DELETE: _file_activity,
    EventType.REGISTRY_KEY_CREATE: _registry_activity,
    EventType.REGISTRY_KEY_DELETE: _registry_activity,
    EventType.REGISTRY_VALUE_SET: lambda value: _registry_activity(value, named=True),
    EventType.REGISTRY_VALUE_DELETE: lambda value: _registry_activity(value, named=True),
    EventType.DNS_QUERY: _dns_query,
    EventType.DNS_RESPONSE: _dns_response,
    EventType.HTTP_REQUEST: _http_request,
    EventType.HTTP_RESPONSE: _http_response,
    EventType.CONNECTION_ATTEMPT: _connection_attempt,
    EventType.CONNECTION_INBOUND: _connection_inbound,
    EventType.CONNECTION_OUTCOME: _connection_outcome,
    EventType.ETHERNET_EXCHANGE: _ethernet_exchange,
    EventType.FIXTURE_EXIT: _fixture_exit,
    EventType.RESOURCE_SAMPLE: _resource_sample,
    EventType.LIFECYCLE: _lifecycle,
}


@dataclass(frozen=True, slots=True, init=False)
class Event:
    """A validated observation with a single collector and raw byte locator."""

    schema_version: int
    experiment_id: str
    event_id: str
    event_type: EventType
    collector: Collector
    source_sequence: int
    observed_at: ObservationTime
    raw_ref: RawReference
    payload: Payload

    def __init__(self, value: object) -> None:
        data = _object(
            value, "event", (
                "schema_version", "experiment_id", "event_id", "event_type", "collector", "source_sequence",
                "observed_at", "raw_ref", "payload",
            ),
        )
        version = _integer(data["schema_version"], "schema_version", SCHEMA_VERSION, SCHEMA_VERSION)
        try:
            event_type = EventType(data["event_type"])
        except ValueError as exc:
            raise EventValidationError("event_type is unsupported") from exc
        fields = {
            "schema_version": version,
            "experiment_id": _pattern(data["experiment_id"], "experiment_id", _EXPERIMENT_ID),
            "event_id": _identifier(data["event_id"], "event_id"),
            "event_type": event_type,
            "collector": Collector.from_mapping(data["collector"]),
            "source_sequence": _integer(data["source_sequence"], "source_sequence", 1, MAX_COUNTER),
            "observed_at": ObservationTime.from_mapping(data["observed_at"]),
            "raw_ref": RawReference.from_mapping(data["raw_ref"]),
            "payload": _PAYLOAD_PARSERS[event_type](data["payload"]),
        }
        for name, field in fields.items():
            object.__setattr__(self, name, field)

    @classmethod
    def from_mapping(cls, value: object) -> Event:
        return cls(value)

    def to_dict(self) -> dict[str, object]:
        payload = {
            key: list(value) if isinstance(value, tuple) else value
            for key, value in asdict(self.payload).items() if value is not None
        }
        return {
            "schema_version": self.schema_version,
            "experiment_id": self.experiment_id,
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "collector": self.collector.to_dict(),
            "source_sequence": self.source_sequence,
            "observed_at": self.observed_at.to_dict(),
            "raw_ref": self.raw_ref.to_dict(),
            "payload": payload,
        }

    def canonical_json(self) -> bytes:
        """Return sorted compact UTF-8 JSON, without a JSON Lines delimiter."""
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
