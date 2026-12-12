# SPDX-License-Identifier: GPL-3.0-or-later
"""Parse bounded bytes from the reviewed Linux cgroup v2 interfaces."""

from dataclasses import dataclass
import re


MAX_CGROUP_MEMBERSHIP_BYTES = 4100
MAX_CGROUP_PROCESSES_BYTES = 32 * 1024
MAX_CGROUP_COUNTER_BYTES = 21
MAX_CGROUP_STATS_BYTES = 8 * 1024
MEMORY_CONTROL_FIELDS = frozenset({"memory.max.before", "memory.max.after", "memory.events.local"})
_MEMORY_EVENTS = ("low", "high", "max", "oom", "oom_kill")

_MAX_PID = 2**31 - 1
_MAX_COUNTER = 2**64 - 1
_COMPONENT = re.compile(rb"[ -~]{1,255}")
_PID = re.compile(rb"[1-9][0-9]{0,9}")
_UNSIGNED = re.compile(rb"(?:0|[1-9][0-9]{0,19})")
_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,63}", re.ASCII)


class CgroupResourceError(ValueError):
    """A cgroup resource observation is malformed or outside its bounds."""


def _lines(raw: bytes, maximum: int) -> list[bytes]:
    if type(raw) is not bytes or len(raw) > maximum or (raw and not raw.endswith(b"\n")):
        raise CgroupResourceError("Cgroup resource data exceeds its bounds or has invalid framing")
    return raw.split(b"\n")[:-1]


def parse_cgroup_membership(raw: bytes) -> tuple[str, ...]:
    """Return literal path components from one unified non-root proc record."""
    lines = _lines(raw, MAX_CGROUP_MEMBERSHIP_BYTES)
    if len(lines) != 1 or not lines[0].startswith(b"0::/") or lines[0].endswith(b" (deleted)"):
        raise CgroupResourceError("Expected one live, unified cgroup membership record")
    parts = lines[0][4:].split(b"/")
    if any(part in (b".", b"..") or _COMPONENT.fullmatch(part) is None for part in parts):
        raise CgroupResourceError("Cgroup membership requires a canonical non-root path")
    return tuple(part.decode("ascii") for part in parts)


def parse_cgroup_processes(raw: bytes) -> frozenset[int]:
    """Return the full set of distinct process IDs in a bounded cgroup list."""
    processes: set[int] = set()
    for line in _lines(raw, MAX_CGROUP_PROCESSES_BYTES):
        if _PID.fullmatch(line) is None:
            raise CgroupResourceError("Invalid cgroup process identifier")
        pid = int(line)
        if pid > _MAX_PID or pid in processes:
            raise CgroupResourceError("Cgroup process identifier is out of bounds or repeated")
        processes.add(pid)
    return frozenset(processes)


def _counter(token: bytes) -> int:
    if _UNSIGNED.fullmatch(token) is None:
        raise CgroupResourceError("Invalid cgroup unsigned counter")
    value = int(token)
    if value > _MAX_COUNTER:
        raise CgroupResourceError("Cgroup counter exceeds the unsigned 64-bit range")
    return value


def parse_cgroup_counter(raw: bytes) -> int:
    """Read one LF-terminated unsigned 64-bit decimal value."""
    lines = _lines(raw, MAX_CGROUP_COUNTER_BYTES)
    if len(lines) != 1:
        raise CgroupResourceError("Expected one cgroup counter")
    return _counter(lines[0])


def parse_cgroup_stats(raw: bytes, required: tuple[str, ...]) -> dict[str, int]:
    """Read flat named counters and require the caller's exact minimum field set."""
    if (
        type(required) is not tuple or len(required) > MAX_CGROUP_STATS_BYTES // 4
        or any(type(key) is not str or _KEY.fullmatch(key) is None for key in required)
        or len(set(required)) != len(required)
    ):
        raise CgroupResourceError("Invalid required cgroup counter fields")
    stats: dict[str, int] = {}
    for line in _lines(raw, MAX_CGROUP_STATS_BYTES):
        if not line.isascii():
            raise CgroupResourceError("Cgroup stats must be ASCII")
        key, separator, token = line.partition(b" ")
        name = key.decode("ascii")
        if not separator or _KEY.fullmatch(name) is None or name in stats:
            raise CgroupResourceError("Invalid or duplicate cgroup counter field")
        stats[name] = _counter(token)
    if not stats or not all(key in stats for key in required):
        raise CgroupResourceError("Required cgroup counters are missing")
    return stats


@dataclass(frozen=True, slots=True)
class MemoryControl:
    """Observed leaf memory.max and the full local counter set at one sample."""

    limit_bytes: int | None
    events: dict[str, int]

    def require_successor(self, later: "MemoryControl") -> None:
        if self.limit_bytes != later.limit_bytes:
            raise CgroupResourceError("The cgroup memory.max limit changed between observations")
        if self.events.keys() != later.events.keys() or any(
            later.events[key] < value for key, value in self.events.items()
        ):
            raise CgroupResourceError("The cgroup local memory event fields changed or counters decreased")

    def summary_through(self, later: "MemoryControl") -> dict[str, object]:
        self.require_successor(later)
        return {
            "limit_bytes": self.limit_bytes,
            "events_delta": {key: later.events[key] - self.events[key] for key in _MEMORY_EVENTS},
        }


def parse_memory_control(raw: object) -> MemoryControl:
    """Verify a bracketed leaf limit. Only the literal kernel 'max' denotes no leaf limit."""
    if type(raw) is not dict or not MEMORY_CONTROL_FIELDS.issubset(raw):
        raise CgroupResourceError("The cgroup memory control records are incomplete")
    for name in MEMORY_CONTROL_FIELDS:
        limit = MAX_CGROUP_STATS_BYTES if name == "memory.events.local" else MAX_CGROUP_COUNTER_BYTES
        if type(raw[name]) is not str or len(raw[name]) > limit or not raw[name].isascii():
            raise CgroupResourceError("Invalid cgroup memory control text")
    before = raw["memory.max.before"]
    if before != raw["memory.max.after"]:
        raise CgroupResourceError("The cgroup memory.max limit changed during the observation")
    maximum = None if before == "max\n" else parse_cgroup_counter(before.encode("ascii"))
    events = parse_cgroup_stats(raw["memory.events.local"].encode("ascii"), _MEMORY_EVENTS)
    return MemoryControl(maximum, events)
