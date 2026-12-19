# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded guest framing. Application output is opaque, even when it looks like a record."""

from dataclasses import dataclass
import re

from .config import ConfigurationError

SERIAL_LIMIT = 16384
_LIMITS = {"exit": (0, 255), "signal": (1, 64), "timeout": (0, 0), "error": (1, 4095)}
_RESULT = re.compile(rb"CHAMELEON RESULT (exit|signal|timeout|error) (0|[1-9][0-9]{0,3}) (-|(?:[0-9a-f]{2}){1,4096})")
_READY = b"CHAMELEON READY 2\n"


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
    for line in lines[2:-4]:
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
    return ApplicationTrace(pid, start_ns, tuple(files), finish, cpu, peak, coverage, result)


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
