# SPDX-License-Identifier: GPL-3.0-or-later
"""Read an operator-selected local Windows archive under a deny-write handle."""

from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import sys

from .boot_artifacts import _state
from .config import ConfigurationError
from .evidence_manifest import EvidenceError
from .local_input import _unlinked_path


MAX_ARCHIVE_BYTES = 64 * 1024**2
_ERROR = "Cannot verify a stable, single-link local Windows EVTX archive"


def _open_readonly(path: Path) -> int:
    """Deny new writers and deletes while the event service opens the same path."""
    import ctypes
    from ctypes import wintypes as w
    import msvcrt

    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    create = kernel.CreateFileW
    create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    create.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT.
    handle = create(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle in (None, w.HANDLE(-1).value):
        raise EvidenceError(_ERROR)
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        kernel.CloseHandle(handle)
        raise


def _file_identity(info: os.stat_result) -> tuple[int, ...]:
    # Windows lstat and fstat may report different meanings for st_ctime_ns.
    # Compare common identity fields here and track each change time separately.
    return (*_state(info, exact=False), info.st_nlink, info.st_size, info.st_mtime_ns, info.st_birthtime_ns)


def _check_contents(fd: int, path: Path, original: os.stat_result, opened: os.stat_result, pin: str) -> None:
    if _state(os.fstat(fd), exact=True) != _state(opened, exact=True) or os.get_inheritable(fd):
        raise EvidenceError(_ERROR)
    os.lseek(fd, 0, os.SEEK_SET)
    remaining = original.st_size
    digest = sha256()
    while remaining:
        part = os.read(fd, min(1024 * 1024, remaining))
        if not part:
            raise EvidenceError(_ERROR)
        remaining -= len(part)
        digest.update(part)
    if os.read(fd, 1) or digest.hexdigest() != pin:
        raise EvidenceError("Windows event archive does not match the expected SHA-256")
    _, current = _unlinked_path(path, "Windows event archive")
    if (
        _state(current, exact=True) != _state(original, exact=True)
        or _state(os.fstat(fd), exact=True) != _state(opened, exact=True)
    ):
        raise EvidenceError(_ERROR)


def render_archive(
    path: Path, *, sha256_pin: str, include_registry_values: bool = False, include_collector_events: bool = False,
) -> bytes:
    """Only a saved file is eligible. Never accept a channel, query or remote session."""
    if sys.platform != "win32":
        raise EvidenceError("Saved EVTX rendering requires Windows. Use a pinned XML export on other systems")
    if (
        type(include_registry_values) is not bool or type(include_collector_events) is not bool
        or not isinstance(path, Path) or path.suffix.lower() != ".evtx" or ".." in path.parts
        or type(sha256_pin) is not str or not re.fullmatch("[0-9a-f]{64}", sha256_pin)
    ):
        raise EvidenceError(_ERROR)
    from .windows_event_reader import read_sysmon_xml

    try:
        absolute, original = _unlinked_path(path, "Windows event archive")
        if not stat.S_ISREG(original.st_mode) or original.st_nlink != 1 or not 0 < original.st_size <= MAX_ARCHIVE_BYTES:
            raise EvidenceError(_ERROR)
        fd = _open_readonly(absolute)
        try:
            opened = os.fstat(fd)
            if _file_identity(original) != _file_identity(opened):
                raise EvidenceError(_ERROR)
            _check_contents(fd, absolute, original, opened, sha256_pin)
            xml = read_sysmon_xml(
                absolute, include_registry_values=include_registry_values, include_collector_events=include_collector_events,
            )
            _check_contents(fd, absolute, original, opened, sha256_pin)
            return xml
        finally:
            os.close(fd)
    except EvidenceError:
        raise
    except (ConfigurationError, OSError, ValueError, OverflowError):
        raise EvidenceError(_ERROR) from None
