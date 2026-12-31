# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the local Sysmon service's reported process ID without changing its state."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
import ctypes
from ctypes import wintypes as win
import sys

from .evidence_manifest import EvidenceError


SYSMON_SERVICES = ("Sysmon", "Sysmon64")
_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_SC_STATUS_PROCESS_INFO = 0
_SERVICE_WIN32_OWN_PROCESS = 0x0010
_SERVICE_RUNNING = 4
_ERROR = "Cannot verify the local Sysmon service status"


class _ServiceStatusProcess(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in (
        "dwServiceType", "dwCurrentState", "dwControlsAccepted", "dwWin32ExitCode",
        "dwServiceSpecificExitCode", "dwCheckPoint", "dwWaitHint", "dwProcessId", "dwServiceFlags",
    )]


def _advapi32():
    api = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    api.OpenSCManagerW.argtypes = (win.LPCWSTR, win.LPCWSTR, win.DWORD)
    api.OpenSCManagerW.restype = win.HANDLE
    api.OpenServiceW.argtypes = (win.HANDLE, win.LPCWSTR, win.DWORD)
    api.OpenServiceW.restype = win.HANDLE
    api.QueryServiceStatusEx.argtypes = (win.HANDLE, ctypes.c_int, win.LPBYTE, win.DWORD, win.LPDWORD)
    api.QueryServiceStatusEx.restype = win.BOOL
    api.CloseServiceHandle.argtypes = (win.HANDLE,)
    api.CloseServiceHandle.restype = win.BOOL
    return api


def _checked(call, *args):
    try:
        result = call(*args)
    except (OSError, AttributeError, ValueError, TypeError, OverflowError, ctypes.ArgumentError):
        raise EvidenceError(_ERROR) from None
    if not result:
        raise EvidenceError(_ERROR)
    return result


@contextmanager
def open_sysmon_service(name: str, *, operator_authorized: bool) -> Iterator[Callable[[], int]]:
    """Yield a fresh local status query. A reported PID alone cannot identify the executable or detect PID reuse."""
    if (sys.platform != "win32" or operator_authorized is not True
            or type(name) is not str or name not in SYSMON_SERVICES):
        raise EvidenceError(_ERROR)
    api = _checked(_advapi32)
    with ExitStack() as handles:
        manager = _checked(api.OpenSCManagerW, None, None, _SC_MANAGER_CONNECT)
        handles.callback(_checked, api.CloseServiceHandle, manager)
        service = _checked(api.OpenServiceW, manager, name, _SERVICE_QUERY_STATUS)
        handles.callback(_checked, api.CloseServiceHandle, service)

        def running_pid() -> int:
            if service is None:
                raise EvidenceError(_ERROR)
            status = _ServiceStatusProcess()
            needed = win.DWORD()
            _checked(api.QueryServiceStatusEx, service, _SC_STATUS_PROCESS_INFO,
                     ctypes.cast(ctypes.byref(status), win.LPBYTE), ctypes.sizeof(status), ctypes.byref(needed))
            # pcbBytesNeeded is an insufficient-buffer output, not a success byte count.
            if (status.dwServiceType != _SERVICE_WIN32_OWN_PROCESS or status.dwCurrentState != _SERVICE_RUNNING
                    or status.dwWin32ExitCode or status.dwServiceSpecificExitCode or status.dwCheckPoint
                    or status.dwWaitHint or status.dwServiceFlags or not 4 < status.dwProcessId < 0xffffffff):
                raise EvidenceError(_ERROR)
            return status.dwProcessId

        try:
            yield running_pid
        finally:
            service = None
