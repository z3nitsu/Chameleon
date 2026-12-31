# SPDX-License-Identifier: GPL-3.0-or-later
"""Hold the approved guest fixture and verify access without writing or executing a file."""

from collections.abc import Iterator
from contextlib import contextmanager
import ctypes
from ctypes import wintypes as win
import os
from pathlib import Path
import re
import stat
import sys

from .boot_artifacts import _state
from .config import ConfigurationError
from .evidence_manifest import EvidenceError
from .local_input import _unlinked_path
from .windows_application import MAX_APPLICATION_BYTES
from .windows_fixture_acl import DIRECTORY_ACCESS, IMAGE_ACCESS, check_fixture_acl
from .windows_locked_input import locked_windows_input


_ERROR = "Cannot confirm the Windows observation directory and fixture access"
_OPEN_REPARSE_POINT = 0x00200000
_BACKUP_SEMANTICS = 0x02000000


def _require(value: bool) -> None:
    if not value:
        raise EvidenceError(_ERROR)


def _api():
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    security = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    kernel.GetDriveTypeW.argtypes, kernel.GetDriveTypeW.restype = (win.LPCWSTR,), win.UINT
    kernel.CreateFileW.argtypes = (
        win.LPCWSTR, win.DWORD, win.DWORD, win.LPVOID, win.DWORD, win.DWORD, win.HANDLE,
    )
    kernel.CreateFileW.restype = win.HANDLE
    kernel.CloseHandle.argtypes, kernel.CloseHandle.restype = (win.HANDLE,), win.BOOL
    kernel.GetFinalPathNameByHandleW.argtypes = win.HANDLE, win.LPWSTR, win.DWORD, win.DWORD
    kernel.GetFinalPathNameByHandleW.restype = win.DWORD
    kernel.GetFileInformationByHandleEx.argtypes = win.HANDLE, win.DWORD, win.LPVOID, win.DWORD
    kernel.GetFileInformationByHandleEx.restype = win.BOOL
    security.GetKernelObjectSecurity.argtypes = win.HANDLE, win.DWORD, win.LPVOID, win.DWORD, ctypes.POINTER(win.DWORD)
    security.GetKernelObjectSecurity.restype = win.BOOL
    return kernel, security


@contextmanager
def _hold(kernel, path: Path, *, directory: bool, read_only: bool = False) -> Iterator[int]:
    # OPEN_EXISTING, no delete sharing. The image also denies write sharing.
    flags = _OPEN_REPARSE_POINT | (_BACKUP_SEMANTICS if directory else 0)
    rights = DIRECTORY_ACCESS if directory else IMAGE_ACCESS
    if read_only:
        # Include data access so share restrictions apply even to ancestor handles.
        rights = 0x81 if directory else 0x80000000  # FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, or GENERIC_READ
    handle = kernel.CreateFileW(str(path), rights, 3 if directory else 1, None, 3, flags, None)
    _require(handle not in (None, 0, win.HANDLE(-1).value))
    try:
        yield handle
    finally:
        _require(bool(kernel.CloseHandle(handle)))


def _file_id(kernel, handle: int) -> tuple[int, int]:
    info = ctypes.create_string_buffer(24)
    _require(bool(kernel.GetFileInformationByHandleEx(handle, 18, info, len(info))))  # FileIdInfo
    return int.from_bytes(info.raw[:8], "little"), int.from_bytes(info.raw[8:], "little")


def _descriptor(kernel, security, handle: int, path: Path) -> bytes:
    final = ctypes.create_unicode_buffer(512)
    length = kernel.GetFinalPathNameByHandleW(handle, final, len(final), 0)
    _require(0 < length < len(final) and final.value == "\\\\?\\" + str(path) and len(final.value) == length)
    raw = ctypes.create_string_buffer(65536)
    size = win.DWORD()
    # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    _require(bool(security.GetKernelObjectSecurity(handle, 5, raw, len(raw), ctypes.byref(size))))
    _require(0 < size.value <= len(raw))
    return raw.raw[:size.value]


def _inventory(image: Path) -> tuple:
    _, folder = _unlinked_path(image.parent, "fixture directory")
    _, binary = _unlinked_path(image, "fixture image")
    _require(stat.S_ISDIR(folder.st_mode) and stat.S_ISREG(binary.st_mode))
    _require(binary.st_nlink == 1 and binary.st_dev == folder.st_dev)
    with os.scandir(image.parent) as entries:
        first = next(entries, None)
        _require(first is not None and first.name == image.name and next(entries, None) is None)
    return _state(folder, exact=True), _state(binary, exact=True)


@contextmanager
def fixture_access(image: Path, planned: str, image_sha256: str, user_sid_sha256: str) -> Iterator[None]:
    """Require the operator's exact path and access under the current process token."""
    _require(sys.platform == "win32" and isinstance(image, Path) and str(image) == planned)
    _require(image.is_absolute() and re.fullmatch("[A-Za-z]:", image.drive) is not None
             and image.parent.parent == Path(image.anchor)
             and image.parent.name == "ChameleonFixture" and image.name == "windows_observation.exe")
    try:
        kernel, security = _api()
        _require(kernel.GetDriveTypeW(image.anchor) == 3)
        original = _inventory(image)
        with _hold(kernel, image.parent, directory=True) as parent, _hold(kernel, image, directory=False) as file:
            # Compare both handle identities to the inventory before opening the hashing handle.
            parent_id, image_id = _file_id(kernel, parent), _file_id(kernel, file)
            _require(parent_id == original[0][:2] and image_id == original[1][:2])

            def sample() -> tuple[bytes, bytes]:
                _require(kernel.GetDriveTypeW(image.anchor) == 3 and _inventory(image) == original)
                folder = _descriptor(kernel, security, parent, image.parent)
                binary = _descriptor(kernel, security, file, image)
                check_fixture_acl(folder, user_sid_sha256, directory=True)
                check_fixture_acl(binary, user_sid_sha256, directory=False)
                return folder, binary

            with locked_windows_input(
                image, image_sha256, limit=MAX_APPLICATION_BYTES, installed_image=True, expected_file_id=image_id,
            ):
                before = sample()
                yield
                _require(sample() == before)
    except (ConfigurationError, OSError, ValueError, AttributeError, ctypes.ArgumentError):
        raise EvidenceError(_ERROR) from None
