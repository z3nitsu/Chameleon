# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect pinned offline Windows observations without claiming guest execution."""

from base64 import b64encode
from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .events import ConnectionAttempt, ConnectionOutcome, Event, ProcessExit, ProcessStart
from .evidence_manifest import (
    MAX_EVENT_BYTES, MAX_WINDOWS_TRACE_BYTES as MAX_TRACE_BYTES, MAX_WINDOWS_TRACE_EVENTS as MAX_TRACE_EVENTS,
    WINDOWS_KINDS, WINDOWS_TRACE, EvidenceError, experiment_id as validate_experiment_id,
)
from .local_input import read_local_input


EVTX_VALUE_POLICY = "sysmon-saved-evtx-values"
EVTX_POLICY = "sysmon-saved-evtx"
_FIELDS = {"schema_version", "experiment_id", "source_sequence", "timestamp", "event_type", "payload"}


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
    result.update(selected_record(raw, events, sequence))
    return result


def selected_record(raw: bytes, events: tuple[Event, ...], sequence: int | None) -> dict[str, object]:
    """Include source bytes only on explicit selection from a fully verified input."""
    if sequence is None:
        return {}
    if type(sequence) is int:
        for event in events:
            if event.source_sequence == sequence:
                ref = event.raw_ref
                return {
                    "event": event.to_dict(),
                    "raw_base64": b64encode(raw[ref.offset:ref.offset + ref.length]).decode("ascii"),
                }
    raise EvidenceError("Requested Windows trace sequence is absent or invalid")


def read_windows_invocation(application_sha256: str, path: Path, expected_sha256: str) -> dict[str, str]:
    """Load the private launch fields for this application without retaining them in a receipt."""
    raw = read_local_input(path, limit=MAX_CONFIG_BYTES, label="Windows invocation")
    if sha256(raw).hexdigest() != expected_sha256:
        raise EvidenceError("Windows invocation differs from the expected SHA-256")
    try:
        record = decode_json_object(raw)
    except ConfigurationError:
        # A duplicate key can itself contain private input.
        raise EvidenceError("Invalid Windows invocation JSON") from None
    fields = {"Image": "image", "CommandLine": "command_line", "CurrentDirectory": "current_directory"}
    if (
        record.keys() != {"schema_version", "application_sha256", *fields.values()}
        or type(record["schema_version"]) is not int or record["schema_version"] != 1
        or record["application_sha256"] != application_sha256
        or any(not isinstance(record[k], str) or record[k].strip() in ("", "-") for k in fields.values())
    ):
        raise EvidenceError("Invalid Windows invocation or mismatched application digest")
    return {name: record[key] for name, key in fields.items()}


def find_windows_processes(
    trace: Path, trace_sha256: str, computer: str, application: Path, application_sha256: str, *, archive: bool,
    invocation: tuple[Path, str] | None = None, include_registry_values: bool = False,
    check_collector_window: bool = False, collector_config_sha256: str | None = None,
    accept_initial_pair: bool = False, report_final_profile: bool = False,
    report_collector_errors: bool = False,
) -> dict[str, object]:
    """Inspect a pinned acquisition before preparing the context for a specific process."""
    from .windows_application import inspect_application
    from .windows_sysmon import (
        COLLECTOR_POLICY, INITIAL_PAIR_POLICY, PROFILE_POLICY, find_processes, validate_computer, validate_profile_options,
    )

    if type(include_registry_values) is not bool or (include_registry_values and not archive):
        raise EvidenceError("Registry value query selection requires a saved EVTX archive")
    if type(check_collector_window) is not bool or (check_collector_window and not archive):
        raise EvidenceError("Collector window checks require a saved EVTX archive")
    validate_profile_options(collector_config_sha256, check_collector_window, accept_initial_pair,
                             report_final_profile, report_collector_errors)
    validate_computer(computer)
    check = inspect_application(application, sha256_pin=application_sha256)
    result = {
        "schema_version": 1, "mode": "offline-windows-process-lookup", "application_check": check,
        "source_trace_sha256": trace_sha256, "source_format": "sysmon-evtx" if archive else "sysmon-xml",
        "limitations": [
            "Only process starts with a matching SHA-256 are listed. Missing records cannot establish absence.",
            "Manually review the process, registry views and run context before import.",
        ],
    }
    launch = None
    if invocation is not None:
        launch = read_windows_invocation(application_sha256, *invocation)
        result.update(schema_version=2, invocation_sha256=invocation[1])
    if archive:
        from .windows_evtx import render_archive

        raw = render_archive(
            trace, sha256_pin=trace_sha256, include_registry_values=include_registry_values,
            include_collector_events=check_collector_window,
        )
        if check_collector_window:
            result.update(schema_version=4, collector_window=COLLECTOR_POLICY,
                          archive_policy=EVTX_VALUE_POLICY if include_registry_values else EVTX_POLICY)
            result["limitations"].append("Zero collector interruptions cannot establish continuous observation.")
            if collector_config_sha256 is not None:
                result.update(schema_version=6 if accept_initial_pair else 5,
                              collector_window=INITIAL_PAIR_POLICY if accept_initial_pair else PROFILE_POLICY,
                              collector_config_sha256=collector_config_sha256)
                result["limitations"].append("Recorded profile matches cannot establish active policy or delivery.")
                if report_final_profile:
                    result["schema_version"] = 7
                    result["limitations"].append("The final profile describes only the end of this saved query.")
            if report_collector_errors:
                result["schema_version"] = 8
                result["limitations"].append("Error counts cover only the returned records, including earlier service sessions.")
        elif include_registry_values:
            result.update(schema_version=3, archive_policy=EVTX_VALUE_POLICY)
        trace_sha256 = sha256(raw).hexdigest()
        result["rendered_xml_sha256"] = trace_sha256
    else:
        raw = read_local_input(trace, limit=MAX_TRACE_BYTES, label="Sysmon XML")
    return result | find_processes(
        raw, computer=computer, trace_sha256=trace_sha256, application_sha256=application_sha256,
        invocation=launch, rendered=archive, check_collector_window=check_collector_window,
        collector_config_sha256=collector_config_sha256,
        accept_initial_pair=accept_initial_pair, report_final_profile=report_final_profile,
        report_collector_errors=report_collector_errors,
    )
