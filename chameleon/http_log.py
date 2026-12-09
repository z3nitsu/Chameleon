# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded offline normalization of the reviewed simulator HTTP access log."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Literal

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, artifact_id as check_artifact_id
from .evidence_manifest import experiment_id as check_experiment_id
from .events import MAX_COUNTER, Collector, Event
from .simulation import FIXTURE_ZONE, HTTP_LOG_SCHEMA_VERSION, HTTP_PORT, HTTP_TARGET, SIMULATOR_ADDRESS

MAX_HTTP_LOG_BYTES = 4 * 1024 * 1024
MAX_HTTP_LOG_LINE_BYTES = 8192
MAX_HTTP_LOG_RECORDS = 4096
HTTP_LOG_COLLECTOR = Collector("simulator-nginx", "1")
HTTP_LOG_CLOCK_DOMAIN = "simulator-nginx"

_FIELDS = frozenset({"schema_version", "msec", "host", "method", "target", "server_addr", "server_port", "status"})
_MSEC = re.compile(r"(0|[1-9][0-9]{0,11})\.([0-9]{3})")
_STATUS = re.compile(r"[0-9]{3}")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class HttpLogError(ValueError):
    """Invalid offline log input or evidence identity supplied by the caller."""


class HttpLogStatus(StrEnum):
    PARSED = "parsed"
    PARTIAL = "partial"
    INVALID = "invalid"


class HttpLogIssue(StrEnum):
    CAPTURE_LIMIT = "capture-limit"
    RECORD_LIMIT = "record-limit"
    SEQUENCE_LIMIT = "sequence-limit"
    LINE_LIMIT = "line-limit"
    TRUNCATED_LINE = "truncated-line"
    MALFORMED_LINE = "malformed-line"
    UNSUPPORTED_SCHEMA = "unsupported-schema"
    OUTSIDE_SCOPE = "outside-scope"
    UNSUPPORTED_STATUS = "unsupported-status"


@dataclass(frozen=True, slots=True)
class HttpLogHealth:
    status: HttpLogStatus
    line_records: int
    skipped_records: int
    issues: tuple[tuple[HttpLogIssue, int], ...]
    capture_completeness: Literal["unknown"] = "unknown"


@dataclass(frozen=True, slots=True)
class HttpLogResult:
    events: tuple[Event, ...]
    health: HttpLogHealth


class _LineIssue(Exception):
    def __init__(self, issue: HttpLogIssue) -> None:
        self.issue = issue


def _utc_msec(value: str) -> str:
    match = _MSEC.fullmatch(value)
    if match is None:
        raise _LineIssue(HttpLogIssue.MALFORMED_LINE)
    seconds, milliseconds = map(int, match.groups())
    try:
        instant = _EPOCH + timedelta(seconds=seconds, milliseconds=milliseconds)
    except OverflowError as exc:
        raise _LineIssue(HttpLogIssue.MALFORMED_LINE) from exc
    return instant.isoformat(timespec="milliseconds")


def _decode_line(line: bytes) -> tuple[str, str, int]:
    if not line.startswith(b"{") or not line.endswith(b"}"):
        raise _LineIssue(HttpLogIssue.MALFORMED_LINE)
    try:
        record = decode_json_object(line)
    except ConfigurationError as exc:
        raise _LineIssue(HttpLogIssue.MALFORMED_LINE) from exc
    version = record.get("schema_version")
    if type(version) is not int:
        raise _LineIssue(HttpLogIssue.MALFORMED_LINE)
    if version != HTTP_LOG_SCHEMA_VERSION:
        raise _LineIssue(HttpLogIssue.UNSUPPORTED_SCHEMA)
    if record.keys() != _FIELDS or any(not isinstance(record[key], str) for key in _FIELDS - {"schema_version"}):
        raise _LineIssue(HttpLogIssue.MALFORMED_LINE)

    timestamp = _utc_msec(record["msec"])
    captured_status = record["status"]
    if not _STATUS.fullmatch(captured_status):
        raise _LineIssue(HttpLogIssue.MALFORMED_LINE)
    if (
        record["host"] not in (FIXTURE_ZONE, SIMULATOR_ADDRESS)
        or record["method"] != "GET"
        or record["target"] != HTTP_TARGET
        or record["server_addr"] != SIMULATOR_ADDRESS
        or record["server_port"] != str(HTTP_PORT)
    ):
        raise _LineIssue(HttpLogIssue.OUTSIDE_SCOPE)
    if captured_status not in ("200", "503"):
        raise _LineIssue(HttpLogIssue.UNSUPPORTED_STATUS)
    return timestamp, record["host"], int(captured_status)


def normalize_http_log(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1,
) -> HttpLogResult:
    """Decode eligible server-side observations while preserving each original line.

    A logged request and response share a server log timestamp and raw range.
    Pairing conveys the simulator's reported status for the request. Receipt of
    that response by the client and capture coverage require separate evidence.
    """
    if not isinstance(raw, bytes):
        raise HttpLogError("HTTP log input must be supplied as bytes")
    try:
        check_experiment_id(experiment_id)
        check_artifact_id(artifact_id)
    except EvidenceError as exc:
        raise HttpLogError("Invalid experiment or artifact identity") from exc
    if type(source_sequence_start) is not int or not 1 <= source_sequence_start < MAX_COUNTER:
        raise HttpLogError("Invalid starting HTTP log source sequence")
    if len(raw) > MAX_HTTP_LOG_BYTES:
        return HttpLogResult((), HttpLogHealth(HttpLogStatus.INVALID, 0, 0, ((HttpLogIssue.CAPTURE_LIMIT, 1),)))

    issues: Counter[HttpLogIssue] = Counter()
    events: list[Event] = []
    records = 0
    offset = 0
    while offset < len(raw):
        if records >= MAX_HTTP_LOG_RECORDS:
            issues[HttpLogIssue.RECORD_LIMIT] += 1
            break
        sequence = source_sequence_start + 2 * records
        if sequence >= MAX_COUNTER:
            issues[HttpLogIssue.SEQUENCE_LIMIT] += 1
            break
        newline = raw.find(b"\n", offset)
        if newline < 0:
            issues[HttpLogIssue.TRUNCATED_LINE] += 1
            break
        start, offset = offset, newline + 1
        records += 1
        if offset - start > MAX_HTTP_LOG_LINE_BYTES:
            issues[HttpLogIssue.LINE_LIMIT] += 1
            continue
        try:
            timestamp, host, status = _decode_line(raw[start:newline])
        except _LineIssue as exc:
            issues[exc.issue] += 1
            continue

        request_id = f"sim-http-request-{sequence}"
        fields = {
            "schema_version": 1,
            "experiment_id": experiment_id,
            "collector": HTTP_LOG_COLLECTOR.to_dict(),
            "observed_at": {"clock_domain": HTTP_LOG_CLOCK_DOMAIN, "basis": "utc", "timestamp": timestamp},
            "raw_ref": {"artifact_id": artifact_id, "offset": start, "length": offset - start},
        }
        events.append(Event.from_mapping(fields | {
            "event_id": request_id,
            "event_type": "http-request",
            "source_sequence": sequence,
            "payload": {"method": "GET", "target": HTTP_TARGET, "host": host},
        }))
        events.append(Event.from_mapping(fields | {
            "event_id": f"sim-http-response-{sequence + 1}",
            "event_type": "http-response",
            "source_sequence": sequence + 1,
            "payload": {"request_event_id": request_id, "status_code": status},
        }))

    status = HttpLogStatus.PARTIAL if issues.keys() - {HttpLogIssue.OUTSIDE_SCOPE} else HttpLogStatus.PARSED
    health = HttpLogHealth(status, records, records - len(events) // 2, tuple(sorted(issues.items())))
    return HttpLogResult(tuple(events), health)
