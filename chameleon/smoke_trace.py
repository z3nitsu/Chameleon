# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode the pinned merged strace format for the reviewed Blackout fixture.

Only direct positives in the supported grammar become observations. Parser
health describes this input, independently of an observer's coverage claim.
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from .events import MAX_COUNTER, MAX_PID, Event, EventType, RawReference
from .evidence_manifest import MAX_EVENT_BYTES, artifact_id as check_artifact, experiment_id as check_experiment
from .smoke_capture import MAX_TRACE_BYTES


COLLECTOR_ID = "blackout-smoke-strace"
COLLECTOR_VERSION = "1"
_MAX_LINE_BYTES = 4096
_MAX_LINES = 2048
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

_PREFIX = re.compile(rb"([1-9][0-9]{0,9})[ \t]+([0-9]{1,12})\.([0-9]{6})[ \t]+(.+)")
_CALL_NAME = re.compile(rb"([a-z0-9_]{1,32})\(")
_CALL = re.compile(rb"([a-z0-9_]{1,32})\((.*)\)[ \t]+=[ \t]+(.*)")
_RESUMED = re.compile(rb"<\.\.\. ([a-z0-9_]{1,32}) resumed>[ \t]?(.*)")
_UNFINISHED = b" <unfinished ...>"
_EXITED = re.compile(rb"\+\+\+ exited with ([0-9]{1,3}) \+\+\+")
_KILLED = re.compile(rb"\+\+\+ killed by (SIG[A-Z0-9_]+)(?: \(core dumped\))? \+\+\+")
_SIGNAL_LINE = re.compile(rb"--- (?:SIG[A-Z0-9_]+(?: \{.*\})?|stopped by SIG[A-Z0-9_]+) ---")
_FORK_NAMES = (b"clone", b"clone3", b"fork", b"vfork")
_SYSCALLS = frozenset((*_FORK_NAMES, b"execve", b"openat", b"write", b"unlink", b"unlinkat", b"exit", b"exit_group"))
_SIGNALS = {
    name.encode("ascii"): number for number, name in enumerate(
        "SIGHUP SIGINT SIGQUIT SIGILL SIGTRAP SIGABRT SIGBUS SIGFPE SIGKILL SIGUSR1 SIGSEGV SIGUSR2 SIGPIPE "
        "SIGALRM SIGTERM SIGSTKFLT SIGCHLD SIGCONT SIGSTOP SIGTSTP SIGTTIN SIGTTOU SIGURG SIGXCPU SIGXFSZ "
        "SIGVTALRM SIGPROF SIGWINCH SIGIO SIGPWR SIGSYS".split(), 1
    )
}

_EXECUTABLE = "/usr/bin/python3.14"
_EXEC = re.compile(
    rb'"/usr/bin/python3\.14", \["/usr/bin/python3\.14", "-I", "-S", "-B", '
    rb'"/fixture/blackout_smoke\.py"(?P<child>, "--child")?\], (?:0x[0-9a-f]+(?: /\* [0-9]+ vars? \*/)?|\[\]|NULL)'
)
_SCRATCH = rb"/tmp/chameleon-blackout-[a-z0-9_]{8}"
_PATH = _SCRATCH + rb"/activity\.txt"
_DIRFD = rb"(?:AT_FDCWD|[0-9]+)(?:<[^<>]*>)?"
_OPEN = re.compile(_DIRFD + rb', "(' + _PATH + rb')", ([A-Z0-9_|]+)(?:, ([0-7]+))?')
_CREATE_FLAGS = {b"O_WRONLY", b"O_CREAT", b"O_EXCL"}
_ALLOWED_CREATE_FLAGS = _CREATE_FLAGS | {b"O_CLOEXEC", b"O_LARGEFILE"}
_FD_RESULT = re.compile(rb"([0-9]{1,10})(?:<([^<>]*)>)?")
_WRITE = re.compile(rb'[0-9]+<(' + _PATH + rb')>, "(?:[^"\\]|\\.)*"(?:\.\.\.)?, ([0-9]{1,10})')
_UNLINK = re.compile(rb'"(' + _PATH + rb')"')
_UNLINK_AT = re.compile(_DIRFD + rb', "(' + _PATH + rb')", 0')
_UNLINK_RELATIVE = re.compile(rb'(?:AT_FDCWD|[0-9]+)<(' + _SCRATCH + rb')>, "activity\.txt", 0')
_CLONE_FLAGS = re.compile(rb"(?:^|[,{] *)flags=([A-Z0-9_|]+)(?:[,}]|$)")
_FLAG_TOKEN = re.compile(rb"(?:CLONE_[A-Z0-9_]+|SIGCHLD|0)")


class TraceStatus(StrEnum):
    OBSERVED = "observed"
    LIMITED = "limited"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class TraceIssue:
    code: str
    raw_ref: RawReference | None = None

    def to_dict(self) -> dict[str, object]:
        return {"code": self.code, "raw_ref": self.raw_ref.to_dict() if self.raw_ref else None}


@dataclass(frozen=True, slots=True)
class SmokeTraceReport:
    status: TraceStatus
    events: tuple[Event, ...]
    issues: tuple[TraceIssue, ...]
    root_pid: int | None
    root_exit_code: int | None
    root_signal: int | None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "events": [event.to_dict() for event in self.events],
            "issues": [issue.to_dict() for issue in self.issues],
            "root_pid": self.root_pid,
            "root_exit_code": self.root_exit_code,
            "root_signal": self.root_signal,
        }


@dataclass(frozen=True, slots=True)
class _Line:
    pid: int
    utc: str
    offset: int
    end: int
    body: bytes

    def reference(self, artifact: str) -> RawReference:
        return RawReference(artifact, self.offset, self.end - self.offset)


@dataclass(frozen=True, slots=True)
class _Call:
    line: _Line
    name: bytes
    arguments: bytes
    result: bytes


@dataclass(frozen=True, slots=True)
class _Exit:
    line: _Line
    code: int | None = None
    signal: int | None = None


@dataclass(frozen=True, slots=True)
class _Hit:
    line: _Line
    event_type: EventType
    payload: dict[str, object]
    raw_ref: RawReference


def _read_lines(raw: bytes, artifact: str, issues: list[TraceIssue]) -> list[_Line]:
    limit = min(len(raw), MAX_TRACE_BYTES)
    if len(raw) > limit:
        issues.append(TraceIssue("trace-byte-limit"))
    lines: list[_Line] = []
    offset = 0
    for _ in range(_MAX_LINES):
        if offset >= limit:
            return lines
        end = raw.find(b"\n", offset, min(limit, offset + _MAX_LINE_BYTES)) + 1
        if not end:
            code = "trace-line-limit" if limit - offset >= _MAX_LINE_BYTES else "truncated-trace-line"
            issues.append(TraceIssue(code, RawReference(artifact, offset, min(limit - offset, _MAX_LINE_BYTES))))
            return lines
        match = _PREFIX.fullmatch(raw[offset:end - 1])
        reference = RawReference(artifact, offset, end - offset)
        if match is None or int(match[1]) > MAX_PID:
            issues.append(TraceIssue("invalid-trace-prefix", reference))
            return lines
        try:
            instant = _EPOCH + timedelta(seconds=int(match[2]), microseconds=int(match[3]))
        except OverflowError:
            issues.append(TraceIssue("invalid-trace-clock", reference))
            return lines
        lines.append(_Line(int(match[1]), instant.isoformat(timespec="microseconds"), offset, end, match[4]))
        offset = end
    if offset < limit:
        issues.append(TraceIssue("trace-record-limit"))
    return lines


def _calls_and_exits(
    lines: list[_Line], artifact: str, issues: list[TraceIssue], *, syscalls: frozenset[bytes] = _SYSCALLS,
) -> tuple[list[_Call], list[_Exit]]:
    pending: dict[int, tuple[_Line, bytes]] = {}
    calls: list[_Call] = []
    exits: list[_Exit] = []
    for line in lines:
        body = line.body
        exited = _EXITED.fullmatch(body)
        killed = _KILLED.fullmatch(body)
        if exited and int(exited[1]) <= 255:
            exits.append(_Exit(line, code=int(exited[1])))
        elif killed:
            signal = _SIGNALS.get(killed[1])
            if signal is None:
                issues.append(TraceIssue("unsupported-exit-signal", line.reference(artifact)))
            exits.append(_Exit(line, signal=signal))
        elif _SIGNAL_LINE.fullmatch(body):
            continue
        else:
            if body.endswith(_UNFINISHED):
                name = _CALL_NAME.match(body)
                if name is None or name[1] not in syscalls or line.pid in pending:
                    issues.append(TraceIssue("ambiguous-unfinished-call", line.reference(artifact)))
                    return calls, exits
                pending[line.pid] = (line, name[1])
                continue
            resumed = _RESUMED.fullmatch(body)
            if resumed:
                entry = pending.pop(line.pid, None)
                if entry is None or entry[1] != resumed[1] or line.end - entry[0].offset > MAX_EVENT_BYTES:
                    issues.append(TraceIssue("unmatched-resumed-call", line.reference(artifact)))
                    return calls, exits
                start = entry[0]
                body = start.body.removesuffix(_UNFINISHED) + resumed[2]
                line = _Line(start.pid, start.utc, start.offset, line.end, body)
            elif line.pid in pending:
                issues.append(TraceIssue("unfinished-call", pending[line.pid][0].reference(artifact)))
                return calls, exits
            match = _CALL.fullmatch(body)
            if match is None or match[1] not in syscalls:
                issues.append(TraceIssue("unsupported-trace-record", line.reference(artifact)))
                return calls, exits
            calls.append(_Call(line, match[1], match[2], match[3]))
    for line, _ in pending.values():
        issues.append(TraceIssue("unfinished-call", line.reference(artifact)))
    return calls, exits


def _fork_pid(call: _Call) -> int | None:
    if call.name not in _FORK_NAMES or not re.fullmatch(rb"[1-9][0-9]{0,9}", call.result):
        return None
    child = int(call.result)
    if child > MAX_PID or child == call.line.pid:
        return None
    if call.name in (b"fork", b"vfork"):
        return child if not call.arguments else None
    match = _CLONE_FLAGS.search(call.arguments)
    if match is None:
        return None
    flags = set(match[1].split(b"|"))
    if any(_FLAG_TOKEN.fullmatch(flag) is None for flag in flags):
        return None
    if flags.intersection({b"CLONE_THREAD", b"CLONE_PARENT", b"CLONE_UNTRACED", b"CLONE_NEWPID"}):
        return None
    if call.name == b"clone" and b"SIGCHLD" not in flags:
        return None
    if call.name == b"clone3" and re.search(rb"(?:^|[,{] *)exit_signal=SIGCHLD(?:[,}]|$)", call.arguments) is None:
        return None
    return child


def _file_hit(call: _Call, artifact: str, issues: list[TraceIssue]) -> _Hit | None:
    path: bytes | None = None
    targeted = b"/tmp/chameleon-blackout-" in call.arguments and b"activity.txt" in call.arguments
    failed = call.result.startswith(b"-1 ")
    kind: EventType
    if call.name == b"openat":
        kind = EventType.FILE_CREATE
        opened = _OPEN.fullmatch(call.arguments)
        fd = _FD_RESULT.fullmatch(call.result)
        if opened and fd:
            flags = set(opened[2].split(b"|"))
            if b"O_CREAT" not in flags:
                return None
            if fd[2] is not None and fd[2] != opened[1]:
                issues.append(TraceIssue("conflicting-file-path", call.line.reference(artifact)))
            elif opened[3] is None or not _CREATE_FLAGS <= flags <= _ALLOWED_CREATE_FLAGS:
                issues.append(TraceIssue("unsupported-create-flags", call.line.reference(artifact)))
            else:
                path = opened[1]
        elif targeted and not failed:
            issues.append(TraceIssue("unsupported-file-operation", call.line.reference(artifact)))
    elif call.name == b"write":
        kind = EventType.FILE_MODIFY
        write = _WRITE.fullmatch(call.arguments)
        if write and call.result == b"0":
            return None
        if write and re.fullmatch(rb"[1-9][0-9]{0,9}", call.result) and int(call.result) <= int(write[2]):
            path = write[1]
        elif re.fullmatch(rb"[1-9][0-9]{0,9}", call.result) and re.match(rb"[0-9]+<[^<>]*>, ", call.arguments) is None:
            issues.append(TraceIssue("unattributed-write", call.line.reference(artifact)))
    elif call.name in (b"unlink", b"unlinkat"):
        kind = EventType.FILE_DELETE
        if call.result == b"0":
            if call.name == b"unlink":
                absolute = _UNLINK.fullmatch(call.arguments)
            else:
                absolute = _UNLINK_AT.fullmatch(call.arguments)
                relative = _UNLINK_RELATIVE.fullmatch(call.arguments)
                if relative:
                    path = relative[1] + b"/activity.txt"
            if absolute:
                path = absolute[1]
    if path is None:
        if targeted and call.name in (b"write", b"unlink", b"unlinkat") and not failed:
            issues.append(TraceIssue("unsupported-file-operation", call.line.reference(artifact)))
        return None
    return _Hit(call.line, kind, {"pid": call.line.pid, "path": path.decode("ascii")}, call.line.reference(artifact))


def _process_hits(
    calls: list[_Call], exits: list[_Exit], artifact: str, issues: list[TraceIssue]
) -> tuple[list[_Hit], int | None, _Exit | None]:
    execs: dict[int, list[_Call]] = {}
    terminal: dict[int, list[_Exit]] = {}
    forks: dict[int, list[_Call]] = {}
    for call in calls:
        if call.name == b"execve" and call.result == b"0":
            execs.setdefault(call.line.pid, []).append(call)
        child = _fork_pid(call)
        if child is not None:
            forks.setdefault(child, []).append(call)
        elif call.name in _FORK_NAMES and re.fullmatch(rb"[1-9][0-9]{0,9}", call.result):
            issues.append(TraceIssue("unsupported-fork-relationship", call.line.reference(artifact)))
    for item in exits:
        terminal.setdefault(item.line.pid, []).append(item)

    candidates: dict[int, tuple[_Call, bool]] = {}
    for pid, records in execs.items():
        if len(records) != 1 or len(terminal.get(pid, [])) > 1:
            issues.append(TraceIssue("ambiguous-pid-lifetime", records[0].line.reference(artifact)))
            continue
        call = records[0]
        role = _EXEC.fullmatch(call.arguments)
        if role is None:
            issues.append(TraceIssue("unsupported-fixture-exec", call.line.reference(artifact)))
            continue
        if pid in terminal and terminal[pid][0].line.offset < call.line.end:
            issues.append(TraceIssue("ambiguous-pid-lifetime", call.line.reference(artifact)))
            continue
        candidates[pid] = (call, role["child"] is not None)

    roots = [pid for pid, (_, child) in candidates.items() if not child]
    root = roots[0] if len(roots) == 1 else None
    if root is None:
        issues.append(TraceIssue("missing-or-ambiguous-fixture-root"))
    root_exit = terminal[root][0] if root in terminal else None
    hits: list[_Hit] = []
    active: dict[int, tuple[int, int]] = {}
    for pid, (call, child) in candidates.items():
        if not child and pid != root:
            continue
        payload: dict[str, object] = {"pid": pid, "executable": _EXECUTABLE}
        reference = call.line.reference(artifact)
        if child:
            parent_calls = forks.get(pid, [])
            if root is not None and len(parent_calls) == 1:
                fork = parent_calls[0].line
                end = max(fork.end, call.line.end)
                if (
                    fork.pid == root and candidates[root][0].line.end <= fork.offset <= call.line.offset
                    and end - fork.offset <= MAX_EVENT_BYTES
                    and (root_exit is None or end <= root_exit.line.offset)
                ):
                    payload["parent_pid"] = root
                    reference = RawReference(artifact, fork.offset, end - fork.offset)
            if "parent_pid" not in payload:
                issues.append(TraceIssue("unverified-parent-relationship", reference))
        hits.append(_Hit(call.line, EventType.PROCESS_START, payload, reference))
        ending = terminal[pid][0] if pid in terminal else None
        active[pid] = (call.line.end, ending.line.offset if ending else MAX_TRACE_BYTES)
        if ending is None:
            issues.append(TraceIssue("missing-process-exit", reference))
        else:
            outcome: dict[str, object] = {"pid": pid}
            if ending.code is not None:
                outcome["exit_code"] = ending.code
            elif ending.signal is not None:
                outcome["signal"] = ending.signal
            hits.append(_Hit(ending.line, EventType.PROCESS_EXIT, outcome, ending.line.reference(artifact)))

    for call in calls:
        bounds = active.get(call.line.pid)
        if bounds and bounds[0] <= call.line.offset and call.line.end <= bounds[1]:
            hit = _file_hit(call, artifact, issues)
            if hit is not None:
                hits.append(hit)
    if root_exit is not None and root_exit.code == 0:
        if not any(hit.event_type is EventType.PROCESS_START and hit.payload.get("parent_pid") == root for hit in hits):
            issues.append(TraceIssue("missing-expected-child-evidence"))
        root_kinds = {hit.event_type for hit in hits if hit.line.pid == root}
        if not {EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE} <= root_kinds:
            issues.append(TraceIssue("missing-expected-file-evidence"))
    hits.sort(key=lambda hit: hit.line.offset)
    return hits, root, root_exit


def normalize_smoke_trace(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1
) -> SmokeTraceReport:
    """Keep verified-format positive records and flag parser limits separately."""
    if not isinstance(raw, bytes):
        raise TypeError("Trace must be retained as bytes")
    run = check_experiment(experiment_id)
    artifact = check_artifact(artifact_id)
    if type(source_sequence_start) is not int or not 1 <= source_sequence_start <= MAX_COUNTER:
        raise ValueError("Trace source sequence must be a positive bounded integer")
    issues: list[TraceIssue] = []
    if not raw:
        return SmokeTraceReport(TraceStatus.UNAVAILABLE, (), (TraceIssue("missing-trace"),), None, None, None)
    lines = _read_lines(raw, artifact, issues)
    calls, exits = _calls_and_exits(lines, artifact, issues)
    hits, root, root_exit = _process_hits(calls, exits, artifact, issues)
    events: list[Event] = []
    for sequence, hit in enumerate(hits, source_sequence_start):
        if sequence > MAX_COUNTER:
            issues.append(TraceIssue("trace-sequence-limit", hit.raw_ref))
            break
        events.append(Event.from_mapping({
            "schema_version": 1,
            "experiment_id": run,
            "event_id": f"strace-{sequence}",
            "event_type": hit.event_type.value,
            "collector": {"id": COLLECTOR_ID, "version": COLLECTOR_VERSION},
            "source_sequence": sequence,
            "observed_at": {"clock_domain": "guest-strace", "basis": "utc", "timestamp": hit.line.utc},
            "raw_ref": hit.raw_ref.to_dict(),
            "payload": hit.payload,
        }))
    status = TraceStatus.UNAVAILABLE
    if events:
        status = TraceStatus.LIMITED if issues else TraceStatus.OBSERVED
    return SmokeTraceReport(
        status, tuple(events), tuple(issues), root,
        root_exit.code if root_exit else None, root_exit.signal if root_exit else None,
    )
