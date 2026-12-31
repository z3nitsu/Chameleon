# SPDX-License-Identifier: GPL-3.0-or-later
"""Hold a local Sysmon service, its process and the enrolled on-disk image across a guest query."""

from collections.abc import Iterator
from contextlib import contextmanager
import ctypes
from ctypes import wintypes as win
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import sys

from .evidence_manifest import EvidenceError, canonical_json
from .windows_application import MAX_APPLICATION_BYTES
from .windows_locked_input import locked_windows_input
from .windows_service_status import open_sysmon_service


_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYNCHRONIZE = 0x100000
_WAIT_TIMEOUT = 258
_ERROR = "Cannot verify the running Windows collector process"


def _kernel():
    api = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    api.OpenProcess.argtypes = (win.DWORD, win.BOOL, win.DWORD)
    api.OpenProcess.restype = win.HANDLE
    api.QueryFullProcessImageNameW.argtypes = (win.HANDLE, win.DWORD, win.LPWSTR, win.LPDWORD)
    api.QueryFullProcessImageNameW.restype = win.BOOL
    api.GetProcessTimes.argtypes = (win.HANDLE, *(ctypes.POINTER(win.FILETIME),) * 4)
    api.GetProcessTimes.restype = win.BOOL
    api.WaitForSingleObject.argtypes = (win.HANDLE, win.DWORD)
    api.WaitForSingleObject.restype = win.DWORD
    api.CloseHandle.argtypes = (win.HANDLE,)
    api.CloseHandle.restype = win.BOOL
    return api


def _sample(api, handle: int, image: Path) -> int:
    if api.WaitForSingleObject(handle, 0) != _WAIT_TIMEOUT:
        raise EvidenceError(_ERROR)
    name = ctypes.create_unicode_buffer(32768)
    size = win.DWORD(len(name))
    if (
        not api.QueryFullProcessImageNameW(handle, 0, name, ctypes.byref(size))
        or not 0 < size.value < len(name) or len(name.value.encode("utf-16-le")) != 2 * size.value
        or name.value != str(image)
    ):
        raise EvidenceError(_ERROR)
    times = [win.FILETIME() for _ in range(4)]
    if not api.GetProcessTimes(handle, *(ctypes.byref(value) for value in times)):
        raise EvidenceError(_ERROR)
    created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
    if not created or api.WaitForSingleObject(handle, 0) != _WAIT_TIMEOUT:
        raise EvidenceError(_ERROR)
    return created


@contextmanager
def _process(pid: int, image: Path) -> Iterator[int]:
    """Never open a file path reported by the process. Hold its generation through the final sample."""
    if sys.platform != "win32" or type(pid) is not int or not 4 < pid < 0xffffffff:
        raise EvidenceError(_ERROR)
    try:
        api = _kernel()
        handle = api.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            raise EvidenceError(_ERROR)
        try:
            created = _sample(api, handle, image)
            yield created
            if _sample(api, handle, image) != created:
                raise EvidenceError(_ERROR)
        finally:
            if not api.CloseHandle(handle):
                raise EvidenceError(_ERROR)
    except EvidenceError:
        raise
    except (OSError, ValueError, TypeError, OverflowError, AttributeError, ctypes.ArgumentError):
        raise EvidenceError(_ERROR) from None


@dataclass(frozen=True, slots=True)
class CollectorInstance:
    name: str
    pid: int
    created: int
    image_sha256: str

    def summary(self) -> dict[str, str]:
        identity = {
            "kind": "windows-collector-instance", "schema_version": 1, "service": self.name,
            "pid": self.pid, "created_filetime": str(self.created), "image_sha256": self.image_sha256,
        }
        return {
            "service": self.name, "image_sha256": self.image_sha256,
            "instance_sha256": sha256(canonical_json(identity)).hexdigest(),
        }


@contextmanager
def observe_collector(
    name: str, image: Path, pin: str, *, operator_authorized: bool,
) -> Iterator[CollectorInstance]:
    """Recheck the reported PID while both the process and image handles remain open."""
    with open_sysmon_service(name, operator_authorized=operator_authorized) as running_pid:
        with locked_windows_input(image, pin, limit=MAX_APPLICATION_BYTES, installed_image=True) as path:
            pid = running_pid()
            with _process(pid, path) as created:
                if running_pid() != pid:
                    raise EvidenceError(_ERROR)
                yield CollectorInstance(name, pid, created, pin)
                if running_pid() != pid:
                    raise EvidenceError(_ERROR)
