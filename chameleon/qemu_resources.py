# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe resource counters for an already enrolled Linux QEMU generation."""

from __future__ import annotations

import os
import re
import sys
from contextlib import ExitStack
from dataclasses import dataclass, field

from .host_link_identity import _open_directory, _read_entry, _require_procfs
from .qemu_runtime import _MAX_NUMBER, _MAX_STAT, _MAX_STATUS, _directory, _start_ticks
from .virtualization import PreflightError


_MAX_U64 = 2**64 - 1
_MIN_I64 = -(2**63)
_STAT_TAIL = re.compile(rb"[A-Za-z](?: (?:0|-?[1-9][0-9]{0,19})){49}\n")
_FIELD = re.compile(rb"[^ \n]+")
_TGID = re.compile(rb"^Tgid:([^\n]*)$", re.MULTILINE)


class QemuResourceError(PreflightError):
    """Resource data could not be attributed to the enrolled generation."""


@dataclass(frozen=True, slots=True)
class StatByteRange:
    """A byte offset and length in the unchanged kernel stat record."""

    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class QemuResourceObservation:
    """One raw thread-group stat observation with host units and field locations."""

    pid: int
    start_ticks: int
    user_ticks: int
    system_ticks: int
    rss_pages: int
    clock_ticks_per_second: int
    page_size_bytes: int
    pid_range: StatByteRange
    start_ticks_range: StatByteRange
    user_ticks_range: StatByteRange
    system_ticks_range: StatByteRange
    rss_pages_range: StatByteRange
    raw_stat: bytes = field(repr=False)

    @property
    def rss_bytes(self) -> int:
        return self.rss_pages * self.page_size_bytes

    @property
    def source_path(self) -> str:
        return f"/proc/{self.pid}/stat"


def _counter(token: re.Match[bytes], maximum: int) -> int:
    value = int(token.group())
    if not 0 <= value <= maximum:
        raise QemuResourceError("QEMU resource stat contains a counter outside the supported range.")
    return value


def _byte_range(token: re.Match[bytes]) -> StatByteRange:
    return StatByteRange(token.start(), token.end() - token.start())


def _parse_stat(
    raw: bytes, *, pid: int, start_ticks: int, clock_ticks_per_second: int, page_size_bytes: int,
) -> QemuResourceObservation:
    if _start_ticks(raw, pid) != start_ticks:
        raise QemuResourceError("QEMU resource stat differs from the enrolled process generation.")
    # Linux emits comm without escaping it. Search from the end so a closing
    # parenthesis or newline inside comm cannot shift a numeric field.
    header, delimiter, tail = raw.rpartition(b") ")
    if b"\0" in header or _STAT_TAIL.fullmatch(tail) is None:
        raise QemuResourceError("QEMU resource stat has unsupported Linux field framing.")
    fields = tuple(_FIELD.finditer(raw, len(header) + len(delimiter)))
    if any(not _MIN_I64 <= int(token.group()) <= _MAX_U64 for token in fields[1:]):
        raise QemuResourceError("QEMU resource stat contains a field outside the supported integer range.")
    if _counter(fields[20 - 3], _MAX_NUMBER) == 0:
        raise QemuResourceError("QEMU resource stat does not describe a live thread group.")
    # Field 3 is state. Linux proc stat places utime, stime, starttime and RSS
    # at fields 14, 15, 22 and 24, respectively.
    user, system, start, rss = (fields[number - 3] for number in (14, 15, 22, 24))
    return QemuResourceObservation(
        pid=pid, start_ticks=start_ticks,
        user_ticks=_counter(user, _MAX_U64), system_ticks=_counter(system, _MAX_U64),
        rss_pages=_counter(rss, _MAX_U64 // page_size_bytes),
        clock_ticks_per_second=clock_ticks_per_second, page_size_bytes=page_size_bytes,
        pid_range=StatByteRange(0, len(str(pid))), start_ticks_range=_byte_range(start),
        user_ticks_range=_byte_range(user), system_ticks_range=_byte_range(system),
        rss_pages_range=_byte_range(rss), raw_stat=raw,
    )


def _valid_host_units(ticks: int, page: int) -> bool:
    return (
        type(ticks) is int and 0 < ticks <= 1_000_000_000
        and type(page) is int and 4096 <= page <= 65536 and page & (page - 1) == 0
    )


def _host_units() -> tuple[int, int]:
    ticks = os.sysconf("SC_CLK_TCK")
    page = os.sysconf("SC_PAGE_SIZE")
    if not _valid_host_units(ticks, page):
        raise QemuResourceError("Linux did not report supported clock ticks or base page size.")
    return ticks, page


def inspect_qemu_resources(*, pid: int, start_ticks: int) -> QemuResourceObservation:
    """Read bounded stat records through one pinned process directory.

    The caller supplies the PID and start ticks from provider enrollment
    under its lab lease, in the same host boot and PID/time namespace. The
    anchor keeps both reads on one task. PID plus quantized start ticks only
    identifies the earlier sample to the resolution of the reported clock.

    Retain the second validated stat record as private raw evidence. Linux
    reports cumulative thread-group CPU, including vCPU guest time in user
    ticks, and an approximate current RSS that can include shared pages.
    These observations cover the QEMU host process. Guest memory usage,
    per-fixture attribution, and containment require separate evidence.
    """
    if sys.platform != "linux":
        raise QemuResourceError("QEMU resource inspection requires the supported Linux host.")
    if type(pid) is not int or not 1 < pid <= _MAX_NUMBER:
        raise QemuResourceError("QEMU resource inspection requires an enrolled process PID.")
    if type(start_ticks) is not int or not 0 < start_ticks <= _MAX_U64:
        raise QemuResourceError("QEMU resource inspection requires enrolled process start ticks.")
    try:
        clock_ticks, page_size = _host_units()
        with ExitStack() as stack:
            root = _directory(stack, "/", trusted_owners=(0,))
            proc = _directory(stack, "proc", root, trusted_owners=(0,))
            _require_procfs(proc)
            process = _open_directory(stack, str(pid), parent=proc)
            first = _parse_stat(
                _read_entry(process, "stat", _MAX_STAT), pid=pid, start_ticks=start_ticks,
                clock_ticks_per_second=clock_ticks, page_size_bytes=page_size,
            )
            if _TGID.findall(_read_entry(process, "status", _MAX_STATUS)) != [f"\t{pid}".encode("ascii")]:
                raise QemuResourceError("The enrolled resource PID is not the Linux thread-group leader.")
            observation = _parse_stat(
                _read_entry(process, "stat", _MAX_STAT), pid=pid, start_ticks=start_ticks,
                clock_ticks_per_second=clock_ticks, page_size_bytes=page_size,
            )
            if observation.user_ticks + observation.system_ticks < first.user_ticks + first.system_ticks:
                raise QemuResourceError("The enrolled QEMU cumulative CPU observation regressed.")
            return observation
    except QemuResourceError:
        raise
    except PreflightError as exc:
        raise QemuResourceError(str(exc)) from exc
    except (OSError, ValueError):
        raise QemuResourceError("The enrolled QEMU resource data could not be read safely.") from None
