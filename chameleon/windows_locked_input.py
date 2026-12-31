# SPDX-License-Identifier: GPL-3.0-or-later
"""Hold one operator-selected Windows file across native API observations."""

from collections.abc import Iterator
from contextlib import contextmanager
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


_ERROR = "Cannot verify the pinned local Windows file"


def _open_readonly(path: Path) -> int:
    """Deny sharing for write and delete operations throughout observation."""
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
        try:
            if not kernel.CloseHandle(handle):
                raise OSError
        except (OSError, ctypes.ArgumentError):
            raise EvidenceError("Cannot confirm closure of the Windows input handle") from None
        raise


def _file_identity(info: os.stat_result, *, installed_image: bool) -> tuple[int, ...]:
    # Windows lstat and fstat may report different meanings for st_ctime_ns.
    # Compare common identity fields here and track each change time separately.
    # Windows lstat derives execute bits from an .exe suffix that a handle lacks.
    # The full modes are still checked separately on both views throughout the lock.
    mode = info.st_mode & ~0o111 if installed_image else info.st_mode
    return (
        info.st_dev, info.st_ino, info.st_uid, info.st_gid, mode,
        info.st_nlink, info.st_size, info.st_mtime_ns, info.st_birthtime_ns,
    )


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
        raise EvidenceError("Windows input does not match the expected SHA-256")
    _, current = _unlinked_path(path, "Windows input")
    if (
        _state(current, exact=True) != _state(original, exact=True)
        or _state(os.fstat(fd), exact=True) != _state(opened, exact=True)
    ):
        raise EvidenceError(_ERROR)


@contextmanager
def locked_windows_input(
    path: Path, pin: str, *, limit: int, installed_image: bool = False,
    expected_file_id: tuple[int, int] | None = None,
) -> Iterator[Path]:
    """Recheck the file and its independent digest before and after observation.

    An installed system component can have a second name in the component store.
    Its name, file identity and link count must stay fixed under the same share lock.
    An independently opened fixture handle requires the same volume and file ID and one link.
    """
    if (
        sys.platform != "win32" or not isinstance(path, Path) or ".." in path.parts
        or type(pin) is not str or not re.fullmatch("[0-9a-f]{64}", pin)
        or type(limit) is not int or not 0 < limit <= 64 * 1024**2 or type(installed_image) is not bool
        or (installed_image and (not path.is_absolute() or path.suffix.lower() != ".exe"))
    ):
        raise EvidenceError(_ERROR)
    try:
        absolute, original = _unlinked_path(path, "Windows input")
        if (
            not stat.S_ISREG(original.st_mode) or not 0 < original.st_size <= limit
            or original.st_nlink < 1 or (not installed_image and original.st_nlink != 1)
            or (expected_file_id is not None and (
                original.st_nlink != 1 or (original.st_dev, original.st_ino) != expected_file_id
            ))
        ):
            raise EvidenceError(_ERROR)
        fd = _open_readonly(absolute)
        try:
            opened = os.fstat(fd)
            if _file_identity(original, installed_image=installed_image) != _file_identity(
                opened, installed_image=installed_image,
            ):
                raise EvidenceError(_ERROR)
            _check_contents(fd, absolute, original, opened, pin)
            yield absolute
            _check_contents(fd, absolute, original, opened, pin)
        finally:
            os.close(fd)
    except EvidenceError:
        raise
    except (ConfigurationError, OSError, ValueError, OverflowError):
        raise EvidenceError(_ERROR) from None
