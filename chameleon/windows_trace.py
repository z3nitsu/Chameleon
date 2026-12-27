# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect pinned offline Windows observations without claiming guest execution."""

from base64 import b64encode
from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from .config import decode_json_object
from .events import ConnectionAttempt, ConnectionOutcome, Event, EventType, ProcessExit, ProcessStart
from .evidence_manifest import MAX_EVENT_BYTES, WINDOWS_TRACE, EvidenceError, experiment_id as validate_experiment_id
from .local_input import read_local_input


MAX_TRACE_BYTES = 4 * 1024 * 1024
MAX_TRACE_EVENTS = 4096
_FIELDS = {"schema_version", "experiment_id", "source_sequence", "timestamp", "event_type", "payload"}
WINDOWS_KINDS = (
    EventType.PROCESS_START, EventType.PROCESS_EXIT,
    EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE,
    EventType.REGISTRY_KEY_CREATE, EventType.REGISTRY_KEY_DELETE,
    EventType.REGISTRY_VALUE_SET, EventType.REGISTRY_VALUE_DELETE,
    EventType.CONNECTION_ATTEMPT, EventType.CONNECTION_OUTCOME,
)


def _observation(line: bytes, offset: int, experiment_id: str) -> Event:
    data = decode_json_object(line)
    if data.keys() != _FIELDS or data["experiment_id"] != experiment_id or type(data["source_sequence"]) is not int:
        raise ValueError
    event = Event.from_mapping({
        "schema_version": data["schema_version"], "experiment_id": experiment_id,
        "event_id": f"windows-{data['source_sequence']}", "source_sequence": data["source_sequence"],
        "event_type": data["event_type"], "payload": data["payload"],
        "collector": {"id": WINDOWS_TRACE, "version": "1"},
        "observed_at": {"clock_domain": "windows-guest", "basis": "utc", "timestamp": data["timestamp"]},
        "raw_ref": {"artifact_id": WINDOWS_TRACE, "offset": offset, "length": len(line)},
    })
    if event.event_type not in WINDOWS_KINDS or isinstance(event.payload, ProcessExit) and event.payload.signal is not None:
        raise ValueError
    return event


def parse_windows_trace(raw: bytes, *, sha256_pin: str, experiment_id: str) -> tuple[Event, ...]:
    """Rebuild events in collector order from one independently pinned JSON Lines capture."""
    validate_experiment_id(experiment_id)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_TRACE_BYTES:
        raise EvidenceError("Windows trace is empty or exceeds the byte limit")
    if type(sha256_pin) is not str or sha256(raw).hexdigest() != sha256_pin:
        raise EvidenceError("Windows trace does not match the expected SHA-256")

    events: list[Event] = []
    attempts: dict[str, tuple[int, int | None]] = {}
    boundaries: dict[int, int] = {}
    stream = BytesIO(raw)
    previous = 0
    while line := stream.readline(MAX_EVENT_BYTES + 1):
        if len(events) >= MAX_TRACE_EVENTS or len(line) > MAX_EVENT_BYTES:
            raise EvidenceError("Windows trace exceeds the record count or line size limit")
        if not line.endswith(b"\n") or b"\r" in line.removesuffix(b"\r\n"):
            raise EvidenceError("Invalid Windows trace line framing")
        try:
            event = _observation(line, stream.tell() - len(line), experiment_id)
        except (ValueError, RecursionError) as exc:
            raise EvidenceError(f"Invalid Windows trace record at line {len(events) + 1}") from exc
        sequence = event.source_sequence
        if sequence <= previous:
            raise EvidenceError("Windows trace sequences must increase")
        if sequence != previous + 1:
            # A missing exit or PID reuse can invalidate every pending link.
            attempts.clear()
        previous = sequence
        payload = event.payload
        if isinstance(payload, (ProcessStart, ProcessExit)):
            boundaries[payload.pid] = sequence
        elif isinstance(payload, ConnectionAttempt):
            attempts[event.event_id] = (sequence, payload.pid)
        elif isinstance(payload, ConnectionOutcome) and payload.attempt_event_id is not None:
            attempt = attempts.pop(payload.attempt_event_id, None)
            if attempt is None:
                raise EvidenceError("Windows connection outcome lacks an unused prior attempt")
            start, pid = attempt
            actor = pid if pid is not None else payload.pid
            if actor is not None and (payload.pid not in (None, actor) or boundaries.get(actor, 0) > start):
                raise EvidenceError("Windows connection outcome crosses a process identity")
        events.append(event)
    return tuple(events)


def inspect_windows_trace(
    path: Path, *, sha256_pin: str, experiment_id: str, sequence: int | None = None,
) -> dict[str, object]:
    """Verify all records before optionally returning a single event and its original bytes."""
    raw = read_local_input(path, limit=MAX_TRACE_BYTES, label="Windows trace")
    events = parse_windows_trace(raw, sha256_pin=sha256_pin, experiment_id=experiment_id)
    counts = Counter(event.event_type for event in events)
    result: dict[str, object] = {
        "schema_version": 1, "mode": "offline-windows-trace", "experiment_id": experiment_id,
        "trace_sha256": sha256_pin, "event_count": len(events),
        "missing_sequences": events[-1].source_sequence - len(events),
        "coverage": {
            kind.value: {"count": counts[kind], "status": "partial" if counts[kind] else "unavailable"}
            for kind in WINDOWS_KINDS
        },
        "limitations": [
            "Offline observations cannot establish guest identity, containment, completion or cleanup.",
            "Missing observations cannot establish absence. Guest UTC is independent of controller time.",
        ],
    }
    if sequence is not None:
        selected = next((event for event in events if event.source_sequence == sequence), None)
        if type(sequence) is not int or selected is None:
            raise EvidenceError("Requested Windows trace sequence is absent or invalid")
        ref = selected.raw_ref
        result["event"] = selected.to_dict()
        result["raw_base64"] = b64encode(raw[ref.offset:ref.offset + ref.length]).decode("ascii")
    return result
