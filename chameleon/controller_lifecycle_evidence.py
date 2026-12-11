# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain exact terminal controller journal rows and their event locators."""

import json

from .config import decode_json_object
from .controller import MAX_TERMINAL_LIFECYCLE_ROWS, STORAGE_CAPACITY_EXHAUSTED, Phase, TerminalLifecycleRow, _is_journal_utc
from .evidence_manifest import EvidenceError, experiment_id
from .events import MAX_COUNTER, Collector, Event, EventType, Lifecycle


CONTROLLER_LIFECYCLE_COLLECTOR = Collector("controller-lifecycle", "1")
MAX_CONTROLLER_LIFECYCLE_BYTES = 128 * 1024
_MAX_ROW_BYTES = MAX_CONTROLLER_LIFECYCLE_BYTES // MAX_TERMINAL_LIFECYCLE_ROWS
_MAX_ERROR_BYTES = 256
_FIELDS = {"schema_version", "run_id", "sequence", "phase", "timestamp_utc", "error"}


class ControllerLifecycleEvidenceError(EvidenceError):
    """A retained controller journal export differs from its bounded source format."""


def _run_id(value: str) -> str:
    try:
        return experiment_id(value)
    except EvidenceError as exc:
        raise ControllerLifecycleEvidenceError(str(exc)) from exc


def _validate_boundary(first: TerminalLifecycleRow, last: TerminalLifecycleRow) -> None:
    if first.phase is not Phase.VALIDATE or last.phase is not Phase.FINISH or first.error is not None or last.error is not None:
        raise ControllerLifecycleEvidenceError("Lifecycle rows require the initial validation and terminal finish")


def _canonical_row(row: TerminalLifecycleRow, run_id: str, previous: int) -> bytes:
    if (
        type(row) is not TerminalLifecycleRow or type(row.sequence) is not int or not previous < row.sequence <= MAX_COUNTER
        or type(row.phase) is not Phase or row.phase is Phase.PUBLISH
        or (row.phase is Phase.FINISH and row.error is not None)
    ):
        raise ControllerLifecycleEvidenceError("Lifecycle rows require increasing journal sequences and pre-publication phases")
    stamp = row.timestamp_utc
    if not _is_journal_utc(stamp):
        raise ControllerLifecycleEvidenceError("A lifecycle row lacks its original UTC timestamp format")
    error = row.error
    if error is not None and (
        type(error) is not str or len(error) > _MAX_ERROR_BYTES
        or (error != STORAGE_CAPACITY_EXHAUSTED and not error.isidentifier()) or len(error.encode("utf-8")) > _MAX_ERROR_BYTES
    ):
        raise ControllerLifecycleEvidenceError("A lifecycle row has an invalid error identifier")
    line = json.dumps({
        "schema_version": 1, "run_id": run_id, "sequence": row.sequence,
        "phase": row.phase.value, "timestamp_utc": stamp, "error": error,
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
    if len(line) > _MAX_ROW_BYTES:
        raise ControllerLifecycleEvidenceError("A lifecycle row exceeds its byte limit")
    return line


def encode_controller_lifecycle(rows: tuple[TerminalLifecycleRow, ...], *, run_id: str) -> bytes:
    """Export a terminal prefix in journal sequence order."""
    run_id = _run_id(run_id)
    if type(rows) is not tuple or not 2 <= len(rows) <= MAX_TERMINAL_LIFECYCLE_ROWS:
        raise ControllerLifecycleEvidenceError("Lifecycle export has an invalid row count")
    lines = []
    previous = 0
    for row in rows:
        lines.append(_canonical_row(row, run_id, previous))
        previous = row.sequence
    _validate_boundary(rows[0], rows[-1])
    return b"".join(lines)


def normalize_controller_lifecycle(data: bytes, *, run_id: str) -> tuple[Event, ...]:
    """Read retained rows as discrete UTC observations with exact raw byte locators."""
    run_id = _run_id(run_id)
    if type(data) is not bytes or not 0 < len(data) <= MAX_CONTROLLER_LIFECYCLE_BYTES or not data.endswith(b"\n"):
        raise ControllerLifecycleEvidenceError("Lifecycle evidence requires bounded JSON Lines ending in LF")
    lines = data.split(b"\n")[:-1]
    if not 2 <= len(lines) <= MAX_TERMINAL_LIFECYCLE_ROWS:
        raise ControllerLifecycleEvidenceError("Lifecycle evidence has an invalid row count")
    rows = []
    events = []
    previous = 0
    offset = 0
    for line in lines:
        if not 0 < len(line) < _MAX_ROW_BYTES:
            raise ControllerLifecycleEvidenceError("A lifecycle row is empty or exceeds its byte limit")
        try:
            fields = decode_json_object(line)
            if (
                fields.keys() != _FIELDS or type(fields["schema_version"]) is not int or fields["schema_version"] != 1
                or fields["run_id"] != run_id
            ):
                raise ValueError
            row = TerminalLifecycleRow(fields["sequence"], Phase(fields["phase"]), fields["timestamp_utc"], fields["error"])
        except ValueError as exc:
            raise ControllerLifecycleEvidenceError("A lifecycle row has invalid fields or run scope") from exc
        canonical = _canonical_row(row, run_id, previous)
        if canonical != line + b"\n":
            raise ControllerLifecycleEvidenceError("Lifecycle evidence requires exact canonical row bytes")
        payload = {"phase": row.phase.value}
        if row.error is not None:
            payload["error"] = row.error
        events.append(Event.from_mapping({
            "schema_version": 1, "experiment_id": run_id, "event_id": f"controller-lifecycle-{row.sequence}",
            "event_type": EventType.LIFECYCLE.value,
            "collector": CONTROLLER_LIFECYCLE_COLLECTOR.to_dict(), "source_sequence": row.sequence,
            "observed_at": {"clock_domain": "controller", "basis": "utc", "timestamp": row.timestamp_utc},
            "raw_ref": {"artifact_id": CONTROLLER_LIFECYCLE_COLLECTOR.id, "offset": offset, "length": len(canonical)},
            "payload": payload,
        }))
        rows.append(row)
        previous = row.sequence
        offset += len(canonical)
    _validate_boundary(rows[0], rows[-1])
    return tuple(events)


def check_controller_lifecycle_finish(events: tuple[Event, ...], *, ended_at: str | None) -> None:
    """Relate normalized rows to the run's first finish and verified final cleanup."""
    finish = Lifecycle(Phase.FINISH.value, None)
    first_finish = next((event for event in events if event.payload == finish), None)
    if (
        len(events) < 3 or events[-2].payload != Lifecycle(Phase.VERIFY_IDLE.value, None)
        or events[-1].payload != finish or first_finish is None or first_finish.observed_at.timestamp != ended_at
    ):
        raise ControllerLifecycleEvidenceError("Controller lifecycle rows differ from the recorded terminal cleanup boundary")
