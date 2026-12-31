# SPDX-License-Identifier: GPL-3.0-or-later
"""Exclusive Windows guest output for the reviewed COM1 device."""

from collections.abc import Iterator
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as win
from math import isfinite
import sys
from threading import current_thread
from time import monotonic

from .evidence_manifest import EvidenceError


_DEVICE = r"\Device\Serial0"
_BAUD = 115200
_TIMEOUT_MS = 1000
_ERROR = "Cannot confirm the Windows export port. Preserve any incomplete transfer"


class _DCB(c.Structure):
    _fields_ = [
        ("DCBlength", c.c_uint32), ("BaudRate", c.c_uint32), ("flags", c.c_uint32),
        ("wReserved", c.c_uint16), ("XonLim", c.c_uint16), ("XoffLim", c.c_uint16),
        ("ByteSize", c.c_uint8), ("Parity", c.c_uint8), ("StopBits", c.c_uint8),
        ("XonChar", c.c_char), ("XoffChar", c.c_char), ("ErrorChar", c.c_char),
        ("EofChar", c.c_char), ("EvtChar", c.c_char), ("wReserved1", c.c_uint16),
    ]


class _Timeouts(c.Structure):
    _fields_ = [
        ("ReadIntervalTimeout", c.c_uint32), ("ReadTotalTimeoutMultiplier", c.c_uint32),
        ("ReadTotalTimeoutConstant", c.c_uint32), ("WriteTotalTimeoutMultiplier", c.c_uint32),
        ("WriteTotalTimeoutConstant", c.c_uint32),
    ]


class _Status(c.Structure):
    _fields_ = [("flags", c.c_uint32), ("cbInQue", c.c_uint32), ("cbOutQue", c.c_uint32)]


def _require(value: object) -> None:
    if not value:
        raise EvidenceError(_ERROR)


def _kernel32():
    _require(sys.platform == "win32" and c.sizeof(win.HANDLE) == 8)
    kernel = c.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    signatures = {
        "QueryDosDeviceW": (win.DWORD, win.LPCWSTR, win.LPWSTR, win.DWORD),
        "CreateFileW": (win.HANDLE, win.LPCWSTR, win.DWORD, win.DWORD, win.LPVOID, win.DWORD, win.DWORD, win.HANDLE),
        "GetFileType": (win.DWORD, win.HANDLE),
        "GetHandleInformation": (win.BOOL, win.HANDLE, win.LPDWORD),
        "GetCommState": (win.BOOL, win.HANDLE, c.POINTER(_DCB)),
        "SetCommState": (win.BOOL, win.HANDLE, c.POINTER(_DCB)),
        "GetCommTimeouts": (win.BOOL, win.HANDLE, c.POINTER(_Timeouts)),
        "SetCommTimeouts": (win.BOOL, win.HANDLE, c.POINTER(_Timeouts)),
        "ClearCommError": (win.BOOL, win.HANDLE, win.LPDWORD, c.POINTER(_Status)),
        "WriteFile": (win.BOOL, win.HANDLE, win.LPCVOID, win.DWORD, win.LPDWORD, win.LPVOID),
        "CloseHandle": (win.BOOL, win.HANDLE),
    }
    for name, (restype, *args) in signatures.items():
        function = getattr(kernel, name)
        function.restype = restype
        function.argtypes = args
    return kernel


def _mapping(kernel) -> None:
    target = c.create_unicode_buffer(256)
    count = kernel.QueryDosDeviceW("COM1", target, len(target))
    _require(count in (len(_DEVICE) + 1, len(_DEVICE) + 2)
             and target[:count] in (_DEVICE + "\0", _DEVICE + "\0\0"))


_NATIVE_ERRORS = (AttributeError, OSError, ValueError, TypeError, OverflowError, c.ArgumentError)


class _Port:
    def __init__(self, kernel, handle: int):
        self._kernel = kernel
        self._handle = handle
        self._owner = current_thread()
        self._active = True

    def _state(self) -> _DCB:
        _require(self._active and current_thread() is self._owner)
        kernel, handle = self._kernel, self._handle
        _mapping(kernel)
        flags = c.c_uint32()
        _require(kernel.GetFileType(handle) == 2)  # FILE_TYPE_CHAR
        _require(kernel.GetHandleInformation(handle, c.byref(flags)) and flags.value == 0)
        errors, status = c.c_uint32(), _Status()
        _require(kernel.ClearCommError(handle, c.byref(errors), c.byref(status)))
        _require(not (errors.value or status.flags or status.cbInQue or status.cbOutQue))
        state = _DCB(DCBlength=c.sizeof(_DCB))
        _require(kernel.GetCommState(handle, c.byref(state)) and state.DCBlength == c.sizeof(_DCB))
        return state

    def _configure(self) -> None:
        state = self._state()
        state.BaudRate, state.ByteSize, state.Parity, state.StopBits = _BAUD, 8, 0, 0
        state.flags = 1  # fBinary only. Disable software and hardware flow control.
        state.XonChar, state.XoffChar = b"\x11", b"\x13"
        _require(self._kernel.SetCommState(self._handle, c.byref(state)))
        timeouts = _Timeouts(WriteTotalTimeoutConstant=_TIMEOUT_MS)
        _require(self._kernel.SetCommTimeouts(self._handle, c.byref(timeouts)))
        self.check()

    def check(self) -> None:
        try:
            state = self._state()
            _require((state.BaudRate, state.ByteSize, state.Parity, state.StopBits, state.flags)
                     == (_BAUD, 8, 0, 0, 1))
            actual = _Timeouts()
            _require(self._kernel.GetCommTimeouts(self._handle, c.byref(actual)))
            _require(bytes(actual) == bytes(_Timeouts(WriteTotalTimeoutConstant=_TIMEOUT_MS)))
        except _NATIVE_ERRORS:
            self._active = False
            raise EvidenceError(_ERROR) from None

    def write(self, data: bytes, deadline: float) -> int:
        """Reserve the entire driver timeout. The deployment must also supervise blocking I/O."""
        try:
            _require(type(data) is bytes and data and type(deadline) in (int, float) and isfinite(deadline))
            self.check()
            chunk = data[:4096]
            written = c.c_uint32()
            _require(monotonic() + _TIMEOUT_MS / 1000 < deadline)
            _require(self._kernel.WriteFile(self._handle, chunk, len(chunk), c.byref(written), None))
            _require(0 < written.value <= len(chunk))
            self.check()
            _require(monotonic() < deadline)
            return written.value
        except _NATIVE_ERRORS:
            self._active = False
            raise EvidenceError(_ERROR) from None


@contextmanager
def _open_port() -> Iterator[_Port]:
    """Use the fixed device path so a per-user COM alias cannot redirect an open."""
    try:
        kernel = _kernel32()
        _mapping(kernel)
        # GENERIC_WRITE, no sharing, no inheritance, OPEN_EXISTING, synchronous.
        handle = kernel.CreateFileW(r"\\?\GLOBALROOT" + _DEVICE, 0x40000000, 0, None, 3, 0, None)
        _require(handle not in (None, 0, -1, win.HANDLE(-1).value))
    except _NATIVE_ERRORS:
        raise EvidenceError(_ERROR) from None
    try:
        port = _Port(kernel, handle)
        try:
            port._configure()
        except _NATIVE_ERRORS:
            raise EvidenceError(_ERROR) from None
        try:
            yield port
            port.check()
        finally:
            port._active = False
    finally:
        try:
            _require(kernel.CloseHandle(handle))
        except _NATIVE_ERRORS:
            raise EvidenceError("Cannot confirm closure of the Windows export port") from None
