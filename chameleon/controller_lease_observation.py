# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe a default SQLite writer lock in the calling Linux proc view.

The result is a point-in-time hint scoped to the PID namespace visible through
the pinned proc mount. A missing observation cannot establish idle state. The
lease file is only inspected with metadata calls. Opening and closing it could
release POSIX locks held by a controller in the same process.
"""

from __future__ import annotations

import os
import re
import stat
import sys
from contextlib import ExitStack
from pathlib import Path
from threading import get_native_id
from typing import Literal

from .host_link_identity import _identity, _open_directory, _read_entry, _require_procfs


_LEASE_NAME = "controller.sqlite3.lease"
_MAX_LOCK_BYTES = 256 * 1024
# SQLite's ordinary Unix rollback-journal VFS reserves PENDING_BYTE + 1.
# https://raw.githubusercontent.com/sqlite/sqlite/master/src/os.h
_RESERVED_BYTE = 0x40000001
_MAX_OFFSET = 2**63 - 1
_MAX_INODE = 2**64 - 1
_POSIX_MODES = frozenset({b"ADVISORY", b"MANDATORY", b"*NOINODE*"})
_LEASE_MODES = frozenset({b"ACTIVE", b"BREAKING", b"BREAKER"})
_MODES = {
    b"POSIX": _POSIX_MODES, b"OFDLCK": _POSIX_MODES, b"ACCESS": _POSIX_MODES,
    b"FLOCK": frozenset({b"ADVISORY", b"MANDATORY"}), b"LEASE": _LEASE_MODES, b"DELEG": _LEASE_MODES,
}
# Linux prints hex device numbers, decimal inodes and inclusive byte ranges.
# A blocked descendant starts with an indented arrow after the ordinal.
# https://raw.githubusercontent.com/torvalds/linux/v7.0/fs/locks.c#L2673
_LOCK_ROW = re.compile(
    rb"[1-9][0-9]{0,18}: +(-> +)?([A-Z]+) +([A-Z*]+) +(READ|WRITE|UNLCK) +(-1|[0-9]{1,10}) +"
    rb"(?:([0-9a-f]{2,8}):([0-9a-f]{2,8}):([0-9]{1,20})|<none>:0) +"
    rb"([0-9]{1,19}) +(EOF|[0-9]{1,19})"
)


def _lease_metadata(path: Path) -> tuple[int, ...]:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_ino <= _MAX_INODE
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or path.resolve(strict=True) != path
    ):
        raise ValueError("Controller lease metadata is unavailable")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _lock_table_identity(proc: int, proc_device: int, lease_key: tuple[int, int]) -> tuple[int, int]:
    info = os.stat("locks", dir_fd=proc, follow_symlinks=False)
    identity = _identity(info)
    if not stat.S_ISREG(info.st_mode) or info.st_dev != proc_device or identity == lease_key:
        raise ValueError("Controller lease needs the fixed proc lock table")
    return identity


def _matching_pid(contents: bytes, key: tuple[int, int, int]) -> int | None:
    if len(contents) > _MAX_LOCK_BYTES or (contents and not contents.endswith(b"\n")):
        raise ValueError("Invalid proc locks framing")
    matched: int | None = None
    for row in contents.split(b"\n")[:-1]:
        parsed = _LOCK_ROW.fullmatch(row)
        if parsed is None:
            raise ValueError("Unsupported proc locks record")
        blocked, kind, mode, direction, owner, major, minor, inode, start, end = parsed.groups()
        first = int(start)
        last = _MAX_OFFSET if end == b"EOF" else int(end)
        pid = int(owner)
        if mode not in _MODES.get(kind, ()) or not first <= last <= _MAX_OFFSET or pid > 2**31 - 1:
            raise ValueError("Invalid proc locks record")
        if inode is None:
            if mode != b"*NOINODE*" and kind not in (b"LEASE", b"DELEG"):
                raise ValueError("Unattributable proc locks record")
            continue
        inode_number = int(inode)
        if not 0 < inode_number <= _MAX_INODE or mode == b"*NOINODE*":
            raise ValueError("Invalid proc locks inode")
        if (
            blocked is None and (kind, mode, direction) == (b"POSIX", b"ADVISORY", b"WRITE")
            and first <= _RESERVED_BYTE <= last and (int(major, 16), int(minor, 16), inode_number) == key
        ):
            if pid <= 0 or matched is not None:
                raise ValueError("Ambiguous controller lease observation")
            matched = pid
    return matched


def observe_controller_lease(
    path: Path,
) -> tuple[Literal["observed", "not-observed", "unavailable"], tuple[int, ...] | None]:
    """Return a visible writer observation and an internal comparison token."""
    if sys.platform != "linux" or not isinstance(path, Path) or path.name != _LEASE_NAME:
        return "unavailable", None
    try:
        path = path.absolute()
        before = _lease_metadata(path)
        device, inode = before[:2]
        key = os.major(device), os.minor(device), inode
        thread = f"{os.getpid()}/task/{get_native_id()}"
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            proc_identity = _identity(os.fstat(proc))
            if os.readlink("thread-self", dir_fd=proc) != thread:
                return "unavailable", None
            lease_identity = device, inode
            table_identity = _lock_table_identity(proc, proc_identity[0], lease_identity)
            pid = _matching_pid(_read_entry(proc, "locks", _MAX_LOCK_BYTES), key)
            if (
                os.readlink("thread-self", dir_fd=proc) != thread
                or _identity(os.stat("/proc", follow_symlinks=False)) != proc_identity
                or _lock_table_identity(proc, proc_identity[0], lease_identity) != table_identity
                or _lease_metadata(path) != before
            ):
                return "unavailable", None
    except (OSError, ValueError, RuntimeError):
        return "unavailable", None
    if pid is None:
        return "not-observed", None
    return "observed", (*proc_identity, device, inode, pid)
