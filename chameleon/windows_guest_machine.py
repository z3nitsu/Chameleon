# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-check the guest's firmware UUID and read an optional, untrusted assignment."""

import ctypes as c
from ctypes import wintypes as win
import re
import sys
from uuid import UUID

from .evidence_manifest import EvidenceError


_ERROR = "Cannot confirm the enrolled Windows guest machine"
_RSMB = int.from_bytes(b"RSMB", "big")
_MAX_BYTES = 1024 * 1024
_MAX_RECORDS = 4096
_MAX_UUID = (1 << 128) - 1
_ASSIGNMENT = re.compile(rb"Chameleon-v1:[A-Za-z0-9_-]{1,8192}")


def _require(condition: bool) -> None:
    if not condition:
        raise EvidenceError(_ERROR)


def _kernel32():
    kernel = c.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    kernel.GetCurrentProcess.argtypes = ()
    kernel.GetCurrentProcess.restype = win.HANDLE
    kernel.IsWow64Process2.argtypes = (win.HANDLE, c.POINTER(win.WORD), c.POINTER(win.WORD))
    kernel.IsWow64Process2.restype = win.BOOL
    kernel.GetSystemFirmwareTable.argtypes = (win.DWORD, win.DWORD, win.LPVOID, win.DWORD)
    kernel.GetSystemFirmwareTable.restype = win.UINT
    return kernel


def _firmware() -> bytes:
    _require(sys.platform == "win32" and c.sizeof(c.c_void_p) == 8)
    kernel = _kernel32()
    process, native = win.WORD(), win.WORD()
    _require(kernel.IsWow64Process2(kernel.GetCurrentProcess(), c.byref(process), c.byref(native))
             and process.value == 0 and native.value == 0x8664)
    read = kernel.GetSystemFirmwareTable
    size = read(_RSMB, 0, None, 0)
    _require(8 < size <= _MAX_BYTES)
    buffer = c.create_string_buffer(size)
    _require(read(_RSMB, 0, buffer, size) == size)
    return buffer.raw


def _parse_firmware(raw: bytes, *, read_assignment: bool = False) -> tuple[UUID, bytes | None]:
    # Windows RawSMBIOSData has four version/method bytes and a little-endian table length.
    _require(type(raw) is bytes and 8 < len(raw) <= _MAX_BYTES)
    major, minor = raw[1:3]
    _require((major == 2 and 6 <= minor <= 8) or (major == 3 and minor <= 9))
    _require(int.from_bytes(raw[4:8], "little") == len(raw) - 8)
    offset = 8
    found = None
    assignment = None
    handles = set()
    for _ in range(_MAX_RECORDS):
        _require(offset + 4 <= len(raw))
        kind, length = raw[offset:offset + 2]
        handle = raw[offset + 2:offset + 4]
        _require(handle not in handles and length >= 4)
        handles.add(handle)
        strings = offset + length
        end = raw.find(b"\0\0", strings)
        _require(end >= 0 and (strings == end or raw[strings] != 0))
        if kind == 1:
            # DSP0134 sections 7.2 and 7.2.1. The UUID occupies offsets 08h through 17h.
            _require(found is None and length == 0x1B)
            count = 0 if strings == end else 1 + raw.count(b"\0", strings, end)
            _require(all(raw[offset + i] <= count for i in (4, 5, 6, 7, 25, 26)))
            found = UUID(bytes_le=raw[offset + 8:offset + 24])
            _require(0 < found.int < _MAX_UUID)
        elif kind == 11 and read_assignment:
            # The assignment occupies the entire OEM string set, without other vendors or strings.
            _require((major, minor) >= (2, 7) and assignment is None and length == 5 and raw[offset + 4] == 1)
            _require(_ASSIGNMENT.fullmatch(raw, strings, end) is not None)
            assignment = raw[strings:end]
        elif kind == 127:
            _require(length == 4 and strings == end and end + 2 == len(raw) and found is not None)
            return found, assignment
        offset = end + 2
    raise EvidenceError(_ERROR)


def _checked_machine(vm_uuid: str, *, read_assignment: bool) -> bytes | None:
    try:
        _require(type(vm_uuid) is str and len(vm_uuid) == 36)
        expected = UUID(vm_uuid)
        _require(str(expected) == vm_uuid and 0 < expected.int < _MAX_UUID)
        observed, assignment = _parse_firmware(_firmware(), read_assignment=read_assignment)
        _require(observed == expected)
        return assignment
    except (AttributeError, OSError, ValueError, TypeError, OverflowError, c.ArgumentError):
        raise EvidenceError(_ERROR) from None


def require_guest_machine(vm_uuid: str) -> None:
    """Require the canonical deployment UUID and exactly one matching system record."""
    _checked_machine(vm_uuid, read_assignment=False)


def read_guest_assignment(vm_uuid: str) -> bytes:
    """Read the sole assignment from the same firmware sample as the enrolled UUID."""
    assignment = _checked_machine(vm_uuid, read_assignment=True)
    if assignment is None:
        raise EvidenceError(_ERROR)
    return assignment
