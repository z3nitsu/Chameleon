# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode the reviewed single-process quiet Blackout strace profile."""

import json
import re

from .blackout_profile import QUIET_RECEIPT, QUIET_TRACE_SYSCALLS
from .events import MAX_COUNTER, Event, EventType
from .evidence_manifest import artifact_id as check_artifact, experiment_id as check_experiment
from .smoke_trace import (
    SmokeTraceReport, TraceIssue, TraceStatus, _Call, _Exit, _Line, _calls_and_exits, _read_lines,
)


COLLECTOR_ID = "blackout-quiet-strace"
COLLECTOR_VERSION = "1"
_SYSCALLS = frozenset(name.encode("ascii") for name in QUIET_TRACE_SYSCALLS)
_EXECUTABLE = "/usr/bin/python3.14"
_EXEC = re.compile(
    rb'"/usr/bin/python3\.14", \["/usr/bin/python3\.14", "-I", "-S", "-B", '
    rb'"/fixture/blackout_quiet\.py"\], (?:0x[0-9a-f]+(?: /\* [0-9]+ vars? \*/)?|\[\]|NULL)'
)
_PATH = rb"[A-Za-z0-9_./+@-]{1,128}"
_FD_PATH = rb"(?:</[A-Za-z0-9_./+@-]{0,1023}>)?"
_FD = rb"(?:0|[1-9][0-9]{0,9})"
_OPEN_ARGS = rb'"' + _PATH + rb'", (?P<flags>O_RDONLY(?:\|O_[A-Z0-9_]+)*)'
_OPEN = re.compile(_OPEN_ARGS)
_OPENAT = re.compile(rb"(?:AT_FDCWD|(?P<dirfd>" + _FD + rb"))" + _FD_PATH + rb", " + _OPEN_ARGS)
_OPEN_RESULT = re.compile(rb"(" + _FD + rb")" + _FD_PATH)
_MAX_FD = 2**31 - 1
_READ_FLAGS = frozenset({b"O_RDONLY", b"O_CLOEXEC", b"O_DIRECTORY", b"O_NONBLOCK", b"O_LARGEFILE", b"O_NOFOLLOW", b"O_NOCTTY"})
_MISSING_OPEN = b"-1 ENOENT (No such file or directory)"
_RECEIPT_BYTES = str(len(QUIET_RECEIPT)).encode("ascii")
_PIPE_WRITE = re.compile(
    rb"1<pipe:\[([1-9][0-9]{0,19})\]>, " + re.escape(json.dumps(QUIET_RECEIPT.decode("ascii")).encode("ascii"))
    + rb", " + _RECEIPT_BYTES
)
_EXEC_NAMES = frozenset({b"execve", b"execveat"})


def _read_only_open(call: _Call) -> bool:
    pattern = _OPENAT if call.name == b"openat" else _OPEN
    args = pattern.fullmatch(call.arguments)
    if args is None:
        return False
    dirfd = args.groupdict().get("dirfd")
    result = _OPEN_RESULT.fullmatch(call.result)
    if (dirfd is not None and int(dirfd) > _MAX_FD) or (
        call.result != _MISSING_OPEN and (result is None or int(result[1]) > _MAX_FD)
    ):
        return False
    flags = args["flags"].split(b"|")
    return len(flags) == len(set(flags)) and _READ_FLAGS.issuperset(flags)


def _root_terminal(
    start: _Line, calls: list[_Call], exits: list[_Exit], artifact: str, issues: list[TraceIssue],
) -> _Exit | None:
    candidates = [ending for ending in exits if ending.line.pid == start.pid]
    if len(candidates) != 1 or (candidates[0].code is None and candidates[0].signal is None):
        issues.append(TraceIssue("unverified-quiet-root-exit"))
        return None
    ending = candidates[0]
    if any(
        call.line.pid == start.pid and call.line.offset < ending.line.offset
        and call.name in _EXEC_NAMES and call.result == b"0"
        for call in calls[1:]
    ):
        issues.append(TraceIssue("ambiguous-quiet-root-exit", ending.line.reference(artifact)))
        return None
    return ending


def _check_quiet_rows(
    lines: list[_Line], calls: list[_Call], exits: list[_Exit], root_exit: _Exit | None,
    artifact: str, issues: list[TraceIssue],
) -> None:
    if len(calls) + len(exits) != len(lines):
        # The shared decoder may skip signals or join unfinished calls. A
        # complete quiet claim requires a single supported record on every row.
        issues.append(TraceIssue("unexpected-quiet-trace-record"))
    foreign = next((line for line in lines if line.pid != lines[0].pid), None)
    if foreign is not None:
        issues.append(TraceIssue("unexpected-quiet-process", foreign.reference(artifact)))
    if root_exit is not None and (
        root_exit.line != lines[-1] or root_exit.code != 0 or lines[0].utc >= root_exit.line.utc
        or any(earlier.utc > later.utc for earlier, later in zip(lines, lines[1:]))
    ):
        issues.append(TraceIssue("invalid-quiet-observation-window", root_exit.line.reference(artifact)))

    final = calls[-1]
    has_final_exit_call = (
        len(lines) >= 2 and final.line == lines[-2] and final.name == b"exit_group"
        and final.arguments == b"0" and final.result == b"?"
    )
    if not has_final_exit_call:
        issues.append(TraceIssue("missing-quiet-exit-group"))

    receipt = False
    for call in calls[1:-1] if has_final_exit_call else calls[1:]:
        if call.name in (b"open", b"openat") and _read_only_open(call):
            continue
        write = _PIPE_WRITE.fullmatch(call.arguments) if call.name == b"write" else None
        if not receipt and write is not None and int(write[1]) <= 2**64 - 1 and call.result == _RECEIPT_BYTES:
            receipt = True
            continue
        issues.append(TraceIssue("unexpected-quiet-operation", call.line.reference(artifact)))
    if not receipt:
        issues.append(TraceIssue("missing-quiet-stdout-write"))


def normalize_quiet_trace(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1,
) -> SmokeTraceReport:
    """Reconstruct process positives and qualify only this bounded guest trace grammar."""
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
    calls, exits = _calls_and_exits(lines, artifact, issues, syscalls=_SYSCALLS)
    if (
        not calls or calls[0].line != lines[0] or calls[0].name != b"execve" or calls[0].result != b"0"
        or not _EXEC.fullmatch(calls[0].arguments)
    ):
        issues.append(TraceIssue("missing-quiet-root-exec", lines[0].reference(artifact) if lines else None))
        return SmokeTraceReport(TraceStatus.UNAVAILABLE, (), tuple(issues), None, None, None)

    start = lines[0]
    ending = _root_terminal(start, calls, exits, artifact, issues)
    _check_quiet_rows(lines, calls, exits, ending, artifact, issues)
    observations = [(start, EventType.PROCESS_START, {"pid": start.pid, "executable": _EXECUTABLE})]
    if ending is not None:
        if source_sequence_start == MAX_COUNTER:
            issues.append(TraceIssue("trace-sequence-limit", ending.line.reference(artifact)))
        else:
            result = {"exit_code": ending.code} if ending.code is not None else {"signal": ending.signal}
            observations.append((ending.line, EventType.PROCESS_EXIT, {"pid": start.pid, **result}))

    events = tuple(
        Event.from_mapping({
            "schema_version": 1, "experiment_id": run, "event_id": f"strace-{sequence}",
            "event_type": kind.value, "collector": {"id": COLLECTOR_ID, "version": COLLECTOR_VERSION},
            "source_sequence": sequence,
            "observed_at": {"clock_domain": "guest-strace", "basis": "utc", "timestamp": line.utc},
            "raw_ref": line.reference(artifact).to_dict(), "payload": payload,
        })
        for sequence, (line, kind, payload) in enumerate(observations, source_sequence_start)
    )
    return SmokeTraceReport(
        TraceStatus.LIMITED if issues else TraceStatus.OBSERVED, events, tuple(issues), start.pid,
        ending.code if ending is not None else None, ending.signal if ending is not None else None,
    )
