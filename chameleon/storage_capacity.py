# SPDX-License-Identifier: GPL-3.0-or-later
"""Classify explicit filesystem and SQLite storage exhaustion errors."""

import errno
import sqlite3


_CAPACITY_ERRNOS = frozenset(code for code in (errno.ENOSPC, getattr(errno, "EDQUOT", None)) if code is not None)
_WINDOWS_DISK_CAPACITY = frozenset({
    39,    # ERROR_HANDLE_DISK_FULL
    112,   # ERROR_DISK_FULL
    1295,  # ERROR_DISK_QUOTA_EXCEEDED
})
_SQLITE_PRIMARY_CODE_MASK = 0xff
_MAX_SQLITE_CODE = 2**31 - 1
_MAX_CAUSE_DEPTH = 16


def _capacity_code(error: BaseException) -> bool:
    if isinstance(error, OSError):
        native = error.errno
        windows = getattr(error, "winerror", None)
        return (
            (type(native) is int and native in _CAPACITY_ERRNOS)
            or (type(windows) is int and windows in _WINDOWS_DISK_CAPACITY)
        )
    if isinstance(error, sqlite3.Error):
        code = getattr(error, "sqlite_errorcode", None)
        return type(code) is int and 0 <= code <= _MAX_SQLITE_CODE and code & _SQLITE_PRIMARY_CODE_MASK == sqlite3.SQLITE_FULL
    return False


def is_storage_capacity_error(error: BaseException) -> bool:
    """Recognize a storage-full code on the error or a bounded explicit cause chain."""
    seen: set[int] = set()
    current: BaseException | None = error
    for _ in range(_MAX_CAUSE_DEPTH):
        if current is None or id(current) in seen:
            break
        if _capacity_code(current):
            return True
        seen.add(id(current))
        current = current.__cause__
    return False
