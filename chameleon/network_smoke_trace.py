# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain attributable process observations for the fixed network smoke fixture."""

import re

from .events import MAX_COUNTER, Event, EventType
from .evidence_manifest import artifact_id as check_artifact, experiment_id as check_experiment
from .smoke_trace import (
    SmokeTraceReport,
    TraceIssue,
    TraceStatus,
    _Call,
    _EXECUTABLE,
    _Exit,
    _FORK_NAMES,
    _Line,
    _calls_and_exits,
    _read_lines,
)


COLLECTOR_ID = "network-smoke-strace"
COLLECTOR_VERSION = "1"
_NETWORK_EXEC = re.compile(
    rb'"/usr/bin/python3\.14", \["/usr/bin/python3\.14", "-I", "-S", "-B", "/fixture/network_smoke\.py"\], '
    rb'(?:0x[0-9a-f]+(?: /\* [0-9]+ vars? \*/)?|\[\]|NULL)'
)


def _reviewed_root(execs: list[_Call], artifact: str, issues: list[TraceIssue]) -> _Call | None:
    launches = [call for call in execs if call.result == b"0" and _NETWORK_EXEC.fullmatch(call.arguments)]
    if len(launches) == 1:
        return launches[0]
    if execs and not launches:
        issues.append(TraceIssue("unsupported-fixture-exec", execs[0].line.reference(artifact)))
    issues.append(TraceIssue("missing-or-ambiguous-fixture-root", launches[0].line.reference(artifact) if launches else None))
    return None


def _terminal(
    lines: list[_Line], exits: list[_Exit], root: _Call, other_execs: list[_Call], artifact: str, issues: list[TraceIssue],
) -> _Exit | None:
    pid = root.line.pid
    terminal = [exit_ for exit_ in exits if exit_.line.pid == pid]
    if not terminal:
        issues.append(TraceIssue("missing-process-exit", root.line.reference(artifact)))
        return None
    ending = terminal[0]
    reference = ending.line.reference(artifact)
    if (
        len(terminal) != 1 or ending.line.offset < root.line.end
        or any(line.pid == pid and line.offset >= ending.line.end for line in lines)
        or any(call.line.pid == pid and call.line.offset >= root.line.end for call in other_execs)
    ):
        issues.append(TraceIssue("ambiguous-pid-lifetime", reference))
        return None
    if (
        (ending.code is None and ending.signal is None)
        or (ending.code is not None and ending.line.body != f"+++ exited with {ending.code} +++".encode("ascii"))
    ):
        issues.append(TraceIssue("invalid-process-exit", reference))
        return None
    return ending


def _event(
    run: str, artifact: str, sequence: int, line: _Line, kind: EventType, payload: dict[str, object],
) -> Event:
    return Event.from_mapping({
        "schema_version": 1,
        "experiment_id": run,
        "event_id": f"network-strace-{sequence}",
        "event_type": kind.value,
        "collector": {"id": COLLECTOR_ID, "version": COLLECTOR_VERSION},
        "source_sequence": sequence,
        "observed_at": {"clock_domain": "guest-strace", "basis": "utc", "timestamp": line.utc},
        "raw_ref": line.reference(artifact).to_dict(),
        "payload": payload,
    })


def normalize_network_smoke_trace(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1,
) -> SmokeTraceReport:
    """Normalize the reviewed launch and its observed terminal status when attributable.

    Parser health describes the supplied trace. The caller establishes the
    collection window, trace origin, and relationship to the launcher status.
    """
    if not isinstance(raw, bytes):
        raise TypeError("Trace must be retained as bytes")
    run = check_experiment(experiment_id)
    artifact = check_artifact(artifact_id)
    if type(source_sequence_start) is not int or not 1 <= source_sequence_start <= MAX_COUNTER:
        raise ValueError("Trace source sequence must be a positive bounded integer")
    if not raw:
        return SmokeTraceReport(TraceStatus.UNAVAILABLE, (), (TraceIssue("missing-trace"),), None, None, None)

    issues: list[TraceIssue] = []
    lines = _read_lines(raw, artifact, issues)
    calls, exits = _calls_and_exits(lines, artifact, issues)
    execs = [call for call in calls if call.name == b"execve"]
    root = _reviewed_root(execs, artifact, issues)
    if root is None:
        return SmokeTraceReport(TraceStatus.UNAVAILABLE, (), tuple(issues), None, None, None)

    pid = root.line.pid
    other_execs = [call for call in execs if call is not root]
    foreign_task = next((line for line in lines if line.pid != pid), None)
    fork_call = next((call for call in calls if call.name in _FORK_NAMES), None)
    if foreign_task is not None:
        issues.append(TraceIssue("unexpected-task", foreign_task.reference(artifact)))
    if other_execs:
        issues.append(TraceIssue("unexpected-fixture-exec", other_execs[0].line.reference(artifact)))
    if fork_call is not None:
        issues.append(TraceIssue("unexpected-fork", fork_call.line.reference(artifact)))

    ending = _terminal(lines, exits, root, other_execs, artifact, issues)
    events = [_event(run, artifact, source_sequence_start, root.line, EventType.PROCESS_START,
                     {"pid": pid, "executable": _EXECUTABLE})]
    if ending is not None:
        if source_sequence_start == MAX_COUNTER:
            issues.append(TraceIssue("trace-sequence-limit", ending.line.reference(artifact)))
        else:
            outcome = {"exit_code": ending.code} if ending.code is not None else {"signal": ending.signal}
            events.append(_event(run, artifact, source_sequence_start + 1, ending.line, EventType.PROCESS_EXIT,
                                 {"pid": pid, **outcome}))
    return SmokeTraceReport(
        TraceStatus.LIMITED if issues else TraceStatus.OBSERVED, tuple(events), tuple(issues), pid,
        ending.code if ending is not None else None, ending.signal if ending is not None else None,
    )
