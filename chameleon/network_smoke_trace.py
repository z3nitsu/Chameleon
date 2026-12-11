# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain attributable process and optional fixture filesystem observations."""

import re

from .events import MAX_COUNTER, MAX_PID, Event, EventType
from .evidence_manifest import artifact_id as check_artifact, experiment_id as check_experiment
from .smoke_trace import (
    SmokeTraceReport,
    TraceIssue,
    TraceStatus,
    _Call,
    _DIRFD,
    _EXECUTABLE,
    _Exit,
    _FD_RESULT,
    _FORK_NAMES,
    _Line,
    _SYSCALLS,
    _calls_and_exits,
    _read_lines,
)


COLLECTOR_ID = "network-smoke-strace"
COLLECTOR_VERSION = "1"
FILES_COLLECTOR_VERSION = "2"
MEASUREMENT_COLLECTOR_VERSION = "3"
DNS_QDISC_COLLECTOR_VERSION = "4"
_NETWORK_EXEC = re.compile(
    rb'"/usr/bin/python3\.14", \["/usr/bin/python3\.14", "-I", "-S", "-B", "/fixture/network_smoke\.py"\], '
    rb'(?:0x[0-9a-f]+(?: /\* [0-9]+ vars? \*/)?|\[\]|NULL)'
)
_FILES_EXEC = re.compile(_NETWORK_EXEC.pattern.replace(rb"network_smoke\.py", rb"network_smoke_files\.py"))
_MEASUREMENT_EXEC = re.compile(_NETWORK_EXEC.pattern.replace(rb"network_smoke\.py", rb"paired_dns_measurement\.py"))
_DNS_QDISC_EXEC = re.compile(_NETWORK_EXEC.pattern.replace(rb"network_smoke\.py", rb"paired_dns_qdisc_measurement\.py"))
_FILES_SYSCALLS = _SYSCALLS | {b"close"}
_SCRATCH_PREFIX = b"/tmp/chameleon-network-"
_PATH = _SCRATCH_PREFIX + rb"[a-z0-9_]{8}/activity\.txt"
_OPEN_FILE = re.compile(_DIRFD + rb', "(' + _PATH + rb')", ([A-Z0-9_|]+), 0600')
_UNLINK_FILE = re.compile(rb'"(' + _PATH + rb')"')
_UNLINK_AT_FILE = re.compile(_DIRFD + rb', "(' + _PATH + rb')", 0')
_CREATE_FLAGS = {b"O_WRONLY", b"O_CREAT", b"O_EXCL", b"O_NOFOLLOW"}
_ALLOWED_CREATE_FLAGS = _CREATE_FLAGS | {b"O_CLOEXEC", b"O_LARGEFILE"}
_COUNT = re.compile(rb"[1-9][0-9]{0,9}")
_ACTIVITY = b"chameleon network fixture\n"
_FILE_CALLS = {b"openat", b"write", b"close", b"unlink", b"unlinkat"}


def _reviewed_root(execs: list[_Call], artifact: str, issues: list[TraceIssue], reviewed: re.Pattern[bytes]) -> _Call | None:
    launches = [call for call in execs if call.result == b"0" and reviewed.fullmatch(call.arguments)]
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
    run: str, artifact: str, sequence: int, line: _Line, kind: EventType, payload: dict[str, object], *, version: str,
) -> Event:
    return Event.from_mapping({
        "schema_version": 1,
        "experiment_id": run,
        "event_id": f"network-strace-{sequence}",
        "event_type": kind.value,
        "collector": {"id": COLLECTOR_ID, "version": version},
        "source_sequence": sequence,
        "observed_at": {"clock_domain": "guest-strace", "basis": "utc", "timestamp": line.utc},
        "raw_ref": line.reference(artifact).to_dict(),
        "payload": payload,
    })


def _targets_activity(call: _Call) -> bool:
    return _SCRATCH_PREFIX in call.arguments and b"activity.txt" in call.arguments


def _activity_file(call: _Call) -> tuple[bytes, bytes] | None:
    opened = _OPEN_FILE.fullmatch(call.arguments)
    descriptor = _FD_RESULT.fullmatch(call.result)
    if opened is None or descriptor is None or descriptor[2] != opened[1]:
        return None
    flags = opened[2].split(b"|")
    if (
        _COUNT.fullmatch(descriptor[1]) is None or not 3 <= int(descriptor[1]) <= MAX_PID
        or len(flags) != len(set(flags)) or not _CREATE_FLAGS <= set(flags) <= _ALLOWED_CREATE_FLAGS
    ):
        return None
    return opened[1], descriptor[1]


def _touches_descriptor(call: _Call, fd: bytes) -> bool:
    if call.name == b"openat":
        result = _FD_RESULT.fullmatch(call.result)
        return result is not None and result[1] == fd
    return call.name in (b"write", b"close") and (
        call.arguments == fd or call.arguments.startswith((fd + b"<", fd + b","))
    )


def _file_observations(
    calls: list[_Call], root: _Call, ending: _Exit | None, artifact: str, issues: list[TraceIssue],
) -> list[tuple[_Line, EventType, dict[str, object]]]:
    candidates = [call for call in calls if (
        call.line.pid == root.line.pid and call.name in _FILE_CALLS and call.line.offset >= root.line.end
        and (ending is None or call.line.end <= ending.line.offset)
    )]
    activity = [call for call in candidates if _targets_activity(call)]
    if not activity:
        issues.append(TraceIssue("missing-expected-file-evidence", root.line.reference(artifact)))
        return []
    create = activity[0]
    if any(call.name == b"openat" and not call.result.startswith(b"-1 ") for call in activity[1:]):
        issues.append(TraceIssue("ambiguous-activity-file", create.line.reference(artifact)))
        return []
    pin = _activity_file(create) if create.name == b"openat" else None
    if pin is None or create.line.utc < root.line.utc or (ending is not None and create.line.utc > ending.line.utc):
        issues.append(TraceIssue("unattributed-activity-create", create.line.reference(artifact)))
        return []
    path, fd = pin
    descriptor = fd + b"<" + path + b">"
    payload = {"pid": root.line.pid, "path": path.decode("ascii")}
    observations: list[tuple[_Line, EventType, dict[str, object]]] = [(create.line, EventType.FILE_CREATE, payload)]
    previous = create.line
    written = 0
    closed = False
    deleted = False
    for call in candidates:
        if call.line.offset < create.line.end:
            continue
        if not (_targets_activity(call) or (not closed and _touches_descriptor(call, fd))):
            continue
        reference = call.line.reference(artifact)
        if call.line.utc < previous.utc or (ending is not None and call.line.utc > ending.line.utc):
            issues.append(TraceIssue("activity-clock-order", reference))
            break
        previous = call.line
        if call.name == b"write" and not closed and written < len(_ACTIVITY):
            remaining = _ACTIVITY[written:]
            argument = descriptor + b', "' + remaining.replace(b"\n", rb"\n") + b'", ' + str(len(remaining)).encode("ascii")
            count = int(call.result) if _COUNT.fullmatch(call.result) else 0
            if call.arguments == argument and 0 < count <= len(remaining):
                written += count
                observations.append((call.line, EventType.FILE_MODIFY, payload))
                continue
        if call.name == b"close" and not closed and written == len(_ACTIVITY):
            if call.arguments == descriptor and call.result == b"0":
                closed = True
                continue
        if call.name in (b"unlink", b"unlinkat") and closed and not deleted and call.result == b"0":
            grammar = _UNLINK_FILE if call.name == b"unlink" else _UNLINK_AT_FILE
            unlinked = grammar.fullmatch(call.arguments)
            if unlinked is not None and unlinked[1] == path:
                deleted = True
                observations.append((call.line, EventType.FILE_DELETE, payload))
                continue
        issues.append(TraceIssue("unattributed-activity-operation", reference))
        break
    if not deleted:
        issues.append(TraceIssue("missing-expected-file-evidence", previous.reference(artifact)))
    return observations


def normalize_network_smoke_trace(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1, filesystem: bool = False,
) -> SmokeTraceReport:
    """Normalize the reviewed launch and its observed terminal status when attributable.

    Opt-in filesystem observations require the distinct reviewed launch and
    directly observed operations on its single activity file. Parser health
    describes the trace. The caller establishes collection scope and origin.
    """
    return _normalize_network_trace(
        raw, experiment_id=experiment_id, artifact_id=artifact_id, source_sequence_start=source_sequence_start,
        filesystem=filesystem, reviewed=_FILES_EXEC if filesystem is True else _NETWORK_EXEC,
        version=FILES_COLLECTOR_VERSION if filesystem is True else COLLECTOR_VERSION,
    )


def normalize_paired_dns_measurement_trace(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1,
) -> SmokeTraceReport:
    """Normalize process observations for the exact reviewed paired DNS worker."""
    return _normalize_network_trace(
        raw, experiment_id=experiment_id, artifact_id=artifact_id, source_sequence_start=source_sequence_start,
        filesystem=False, reviewed=_MEASUREMENT_EXEC, version=MEASUREMENT_COLLECTOR_VERSION,
    )


def normalize_paired_dns_qdisc_measurement_trace(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1,
) -> SmokeTraceReport:
    """Normalize process observations for the reviewed paired DNS terminal wrapper."""
    return _normalize_network_trace(
        raw, experiment_id=experiment_id, artifact_id=artifact_id, source_sequence_start=source_sequence_start,
        filesystem=False, reviewed=_DNS_QDISC_EXEC, version=DNS_QDISC_COLLECTOR_VERSION,
    )


def _normalize_network_trace(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int,
    filesystem: bool, reviewed: re.Pattern[bytes], version: str,
) -> SmokeTraceReport:
    if not isinstance(raw, bytes):
        raise TypeError("Trace must be retained as bytes")
    run = check_experiment(experiment_id)
    artifact = check_artifact(artifact_id)
    if type(source_sequence_start) is not int or not 1 <= source_sequence_start <= MAX_COUNTER:
        raise ValueError("Trace source sequence must be a positive bounded integer")
    if type(filesystem) is not bool:
        raise ValueError("Network trace filesystem selection must be Boolean")
    if not raw:
        return SmokeTraceReport(TraceStatus.UNAVAILABLE, (), (TraceIssue("missing-trace"),), None, None, None)

    issues: list[TraceIssue] = []
    lines = _read_lines(raw, artifact, issues)
    calls, exits = _calls_and_exits(lines, artifact, issues, syscalls=_FILES_SYSCALLS if filesystem else _SYSCALLS)
    execs = [call for call in calls if call.name == b"execve"]
    root = _reviewed_root(execs, artifact, issues, reviewed)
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
                     {"pid": pid, "executable": _EXECUTABLE}, version=version)]
    if filesystem and not (foreign_task or other_execs or fork_call) and (
        ending is not None or not any(item.line.pid == pid for item in exits)
    ):
        files = _file_observations(calls, root, ending, artifact, issues)
        capacity = max(0, MAX_COUNTER - source_sequence_start - (ending is not None))
        if len(files) > capacity:
            issues.append(TraceIssue("trace-sequence-limit", files[capacity][0].reference(artifact)))
        for sequence, (line, kind, payload) in enumerate(files[:capacity], source_sequence_start + 1):
            events.append(_event(run, artifact, sequence, line, kind, payload, version=version))
    if ending is not None:
        if source_sequence_start == MAX_COUNTER:
            issues.append(TraceIssue("trace-sequence-limit", ending.line.reference(artifact)))
        else:
            outcome = {"exit_code": ending.code} if ending.code is not None else {"signal": ending.signal}
            events.append(_event(run, artifact, source_sequence_start + len(events), ending.line, EventType.PROCESS_EXIT,
                                 {"pid": pid, **outcome}, version=version))
    return SmokeTraceReport(
        TraceStatus.LIMITED if issues else TraceStatus.OBSERVED, tuple(events), tuple(issues), pid,
        ending.code if ending is not None else None, ending.signal if ending is not None else None,
    )
