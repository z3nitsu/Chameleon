# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded guest framing. Application output is opaque, even when it looks like a record."""

from dataclasses import dataclass, replace
import re

from .application_inputs import verify_readback
from .application_worlds import application_world
from .application_services import ServicePolicy
from .config import ConfigurationError

SERIAL_LIMIT = 16384
_LIMITS = {"exit": (0, 255), "signal": (1, 64), "timeout": (0, 0), "error": (1, 4095)}
_RESULT = re.compile(rb"CHAMELEON RESULT (exit|signal|timeout|error) (0|[1-9][0-9]{0,3}) (-|(?:[0-9a-f]{2}){1,4096})")
_READY = b"CHAMELEON READY 2\n"


@dataclass(frozen=True, slots=True)
class Exchange:
    time_ns: int
    host: str
    target: str | None
    status: int


@dataclass(frozen=True, slots=True)
class Fork:
    pid: int
    start_ns: int
    finish_ns: int
    kind: str
    code: int


@dataclass(frozen=True, slots=True)
class ApplicationTrace:
    pid: int
    start_ns: int
    files: tuple[tuple[str, int, str], ...]
    finish_ns: int
    cpu_ns: int
    peak_bytes: int
    coverage: str
    result: dict[str, object]
    exchanges: tuple[Exchange, ...] = ()
    network: str | None = None
    queue: tuple[int, int, int] | None = None
    forks: tuple[Fork, ...] | None = None


def _number(value: bytes) -> int:
    if not re.fullmatch(rb"0|[1-9][0-9]{0,18}", value) or int(value) >= 2**63 - 1:
        raise ConfigurationError("Invalid application trace counter")
    return int(value)


def _result(line: bytes) -> dict[str, object]:
    match = _RESULT.fullmatch(line)
    if not match:
        raise ConfigurationError("Incomplete or ambiguous application console")
    kind, code, output = match[1].decode(), int(match[2]), match[3].decode()
    low, high = _LIMITS[kind]
    if not low <= code <= high:
        raise ConfigurationError("Invalid application status")
    return {"kind": kind, "code": code, "output_hex": "" if output == "-" else output}


def parse_trace(raw: bytes) -> ApplicationTrace:
    if type(raw) is not bytes or not 0 < len(raw) < SERIAL_LIMIT or not raw.startswith(_READY):
        raise ConfigurationError("Expected a version two application trace")
    lines = raw.split(b"\n")
    if not 6 <= len(lines) <= 22 or lines[-2:] != [b"CHAMELEON END 2", b""]:
        raise ConfigurationError("Invalid application trace framing")
    return _records(lines, lines[2:-4])


def _records(lines: list[bytes], file_lines: list[bytes], exchanges: tuple[Exchange, ...] = (),
             network: str | None = None) -> ApplicationTrace:
    start = re.fullmatch(rb"CHAMELEON START (\d+) (\d+)", lines[1])
    end = re.fullmatch(rb"CHAMELEON EXIT (\d+) (\d+) (\d+) (complete|partial)", lines[-4])
    if start is None or end is None:
        raise ConfigurationError("Missing application process records")
    pid, start_ns = map(_number, start.groups())
    finish, cpu, peak = map(_number, end.groups()[:3])
    coverage = end[4].decode()
    result = _result(lines[-3])
    if (not 1 < pid <= 4194304 or finish < start_ns
            or (result["kind"] in ("timeout", "error") and coverage != "partial")):
        raise ConfigurationError("Inconsistent application trace")
    files = []
    previous = start_ns
    for line in file_lines:
        file = re.fullmatch(rb"CHAMELEON FILE (create|modify|delete) (\d+) ((?:[0-9a-f]{2}){1,64})", line)
        if file is None:
            raise ConfigurationError("Invalid application file observation")
        when = _number(file[2])
        name = bytes.fromhex(file[3].decode())
        if (not previous <= when <= finish or name in (b".", b"..")
                or not re.fullmatch(rb"[a-zA-Z0-9_.-]+", name)):
            raise ConfigurationError("Unsafe application file observation")
        files.append((file[1].decode(), when, "/tmp/" + name.decode()))
        previous = when
    previous = start_ns
    for exchange in exchanges:
        if not previous <= exchange.time_ns <= finish:
            raise ConfigurationError("Invalid application exchange time")
        previous = exchange.time_ns
    return ApplicationTrace(pid, start_ns, tuple(files), finish, cpu, peak, coverage, result, exchanges, network)


def _exchange(line: bytes, broken: bool) -> Exchange:
    dns = re.fullmatch(rb"DNS (\d+) ([a-zA-Z0-9.-]{1,63}) (0|3)", line)
    http = re.fullmatch(rb"HTTP (\d+) ([a-zA-Z0-9.-]{1,63}) (/[a-zA-Z0-9._/-]{0,63}) (200|503)", line)
    record = dns or http
    if not record or any(not part or part.startswith(b"-") or part.endswith(b"-") for part in record[2].split(b".")):
        raise ConfigurationError("Invalid application service exchange")
    if dns:
        status, target, expected = int(dns[3]), None, 3 if broken else 0
    else:
        status, target, expected = int(record[4]), record[3].decode(), 503 if broken else 200
    if status != expected:
        raise ConfigurationError("Service response differs from the selected application world")
    return Exchange(_number(record[1]), record[2].decode(), target, status)


def parse_world_trace(raw: bytes, world: str) -> ApplicationTrace:
    """Require an explicit supervisor acknowledgement even for an idle or disabled service."""
    application_world(world)
    if type(raw) is not bytes or not 0 < len(raw) < SERIAL_LIMIT:
        raise ConfigurationError("Invalid application console extent")
    lines = raw.split(b"\n")
    if (not 7 <= len(lines) <= 32 or lines[0] != b"CHAMELEON READY 3 " + world.encode()
            or lines[-2:] != [b"CHAMELEON END 3", b""]):
        raise ConfigurationError("Invalid application world framing")
    disabled = world == "blackout"
    marker = b"CHAMELEON NETWORK disabled" if disabled else b"CHAMELEON NETWORK enabled"
    try:
        boundary = lines.index(marker, 2, len(lines) - 4)
    except ValueError as exc:
        raise ConfigurationError("Missing application service disposition") from exc
    rows = lines[boundary + 1:-4]
    if boundary > 18 or (disabled and rows):
        raise ConfigurationError("Invalid application world inventory")
    partial = rows[-1:] == [b"PARTIAL"]
    if partial:
        rows.pop()
    if len(rows) > 8:
        raise ConfigurationError("Too many application exchanges")
    exchanges = tuple(_exchange(line, world == "broken-internet") for line in rows)
    network = "disabled" if disabled else ("partial" if partial else "enabled")
    return _records(lines, lines[2:boundary], exchanges, network)


def _fork_trace(lines: list[bytes]) -> ApplicationTrace:
    boundary = len(lines) - 6
    if lines[boundary] == b"CHAMELEON FORKS 0" and 2 <= boundary <= 18:
        return replace(_records(lines, lines[2:boundary], network="disabled"), forks=())
    if lines[boundary] != b"CHAMELEON FORKS 1" or not 4 <= boundary <= 20:
        raise ConfigurationError("Invalid guest fork count")
    start = re.fullmatch(rb"CHAMELEON FORK (\d+) (\d+) (\d+)", lines[boundary - 2])
    end = re.fullmatch(rb"CHAMELEON REAP (\d+) (\d+) (exit|signal) (\d+)", lines[boundary - 1])
    if start is None or end is None:
        raise ConfigurationError("Missing or malformed child lifecycle")
    trace = _records(lines, lines[2:boundary - 2], network="disabled")
    parent, pid, started = map(_number, start.groups())
    fork = Fork(pid, started, _number(end[2]), end[3].decode(), _number(end[4]))
    low, high = _LIMITS[fork.kind]
    if (
        parent != trace.pid or not 1 < pid <= 4194304 or pid == parent or pid != _number(end[1])
        or not trace.start_ns <= started <= fork.finish_ns <= trace.finish_ns or not low <= fork.code <= high
    ):
        raise ConfigurationError("Inconsistent child lifecycle")
    return replace(trace, forks=(fork,))


def parse_input_trace(raw: bytes, run_id: str, inputs_sha256: str, *, version: int = 1,
                      timeout_seconds: int = 3) -> ApplicationTrace:
    """Bind the supervisor's input readback to one Blackout launch."""
    if (
        type(raw) is not bytes or not 0 < len(raw) < SERIAL_LIMIT
        or type(run_id) is not str or not re.fullmatch("[0-9a-f]{32}", run_id)
    ):
        raise ConfigurationError("Invalid guest input trace identity or size")
    lines = raw.split(b"\n")
    protocol = b"7" if version == 4 else b"6"
    prefix = b"CHAMELEON READY " + protocol + b" blackout " + run_id.encode("ascii") + b" "
    if (
        not 7 <= len(lines) <= (26 if version == 4 else 23) or not lines[0].startswith(prefix)
        or lines[-5] != b"CHAMELEON NETWORK disabled" or lines[-2:] != [b"CHAMELEON END " + protocol, b""]
    ):
        raise ConfigurationError("Invalid guest input trace framing")
    verify_readback(lines[0][len(prefix):], inputs_sha256, version, timeout_seconds)
    trace = _fork_trace(lines) if version == 4 else _records(lines, lines[2:-5], network="disabled")
    if trace.result["kind"] == "timeout" and trace.finish_ns - trace.start_ns < timeout_seconds * 10**9:
        raise ConfigurationError("Guest reported timeout before its configured deadline")
    return trace


def parse_packet_trace(raw: bytes, policy: ServicePolicy) -> ApplicationTrace:
    """Require packet-mode readback even for a control with no delay or loss."""
    if type(raw) is not bytes or not 0 < len(raw) < SERIAL_LIMIT:
        raise ConfigurationError("Invalid application console extent")
    lines = raw.split(b"\n")
    if (not 8 <= len(lines) <= 24 or lines[0] != b"CHAMELEON READY 5 packets"
            or lines[-6] != b"CHAMELEON NETWORK shared" or lines[-2:] != [b"CHAMELEON END 5", b""]):
        raise ConfigurationError("Invalid packet trace")
    prefix = b"CHAMELEON NETEM lo 1: 128 "
    fields = lines[-5].removeprefix(prefix).split(b" ")
    if not lines[-5].startswith(prefix) or len(fields) != 6:
        raise ConfigurationError("Missing guest packet scheduler readback")
    delay, loss, seed, sent, dropped, queued = map(_number, fields)
    if ((delay, loss, seed) != (policy.delay_ms, policy.loss_percent, policy.seed)
            or max(sent, dropped) >= 2**32 or queued > 128 or (loss == 100 and (sent or queued))):
        raise ConfigurationError("Unexpected guest packet scheduler settings or counters")
    return replace(_records(lines, lines[2:-6], network="shared"), queue=(sent, dropped, queued))


def parse_shared_trace(raw: bytes) -> ApplicationTrace:
    """Exchange observations come from the host-side service port only."""
    if type(raw) is not bytes or not 0 < len(raw) < SERIAL_LIMIT:
        raise ConfigurationError("Invalid application console extent")
    lines = raw.split(b"\n")
    if (not 7 <= len(lines) <= 23 or lines[0] != b"CHAMELEON READY 4 shared"
            or lines[-5] != b"CHAMELEON NETWORK shared" or lines[-2:] != [b"CHAMELEON END 4", b""]):
        raise ConfigurationError("Invalid shared application trace")
    return _records(lines, lines[2:-5], network="shared")


def parse_console(raw: bytes, *, require_trace: bool = False) -> dict[str, object]:
    """Retain verification of legacy result-only receipts without admitting them as traces."""
    if type(raw) is not bytes or not 0 < len(raw) < SERIAL_LIMIT:
        raise ConfigurationError("Invalid application console extent")
    if require_trace or raw.startswith(_READY):
        return parse_trace(raw).result
    match = re.fullmatch(rb"CHAMELEON READY 1(\r?\n)([^\r\n]+)\1CHAMELEON END 1\1", raw)
    if not match:
        raise ConfigurationError("Incomplete or ambiguous application console")
    return _result(match[2])
