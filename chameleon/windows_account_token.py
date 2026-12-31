# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the calling Windows process's primary token without requesting adjustment rights."""

from collections.abc import Iterator
from contextlib import contextmanager
import ctypes
from ctypes import wintypes as win
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct
import sys

from .evidence_manifest import EvidenceError, _SHA256
from .windows_fixture_registry import require_registry_access
from .windows_sid import account_sid, read_sid


_ERROR = "Cannot verify the Windows trial account"
_TOKEN_QUERY = 0x0008
_ERROR_NO_TOKEN = 1008
_TOKEN_USER = 1
_TOKEN_GROUPS = 2
_TOKEN_PRIVILEGES = 3
_TOKEN_STATISTICS = 10
_TOKEN_SESSION_ID = 12
_TOKEN_ELEVATION_TYPE = 18
_TOKEN_ELEVATION = 20
_TOKEN_INTEGRITY_LEVEL = 25
_TOKEN_UI_ACCESS = 26
_TOKEN_IS_APP_CONTAINER = 29
_DWORD = Struct("<I")
_SID_ENTRY = Struct("<QI4x")  # SID_AND_ATTRIBUTES on 64-bit Windows
_STATS = Struct("<QQqIIIIIIQ")
_PRIVILEGE = Struct("<QI")  # LUID_AND_ATTRIBUTES is aligned to four bytes.
_DESKTOP_PRIVILEGES = (
    "SeChangeNotifyPrivilege", "SeShutdownPrivilege", "SeUndockPrivilege",
    "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege",
)


def _require(value: bool) -> None:
    if not value:
        raise EvidenceError(_ERROR)


def _api():
    _require(sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8)
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    security = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    for query in (kernel.GetCurrentProcess, kernel.GetCurrentThread):
        query.argtypes, query.restype = (), win.HANDLE
    kernel.CloseHandle.argtypes, kernel.CloseHandle.restype = (win.HANDLE,), win.BOOL
    security.OpenThreadToken.argtypes = win.HANDLE, win.DWORD, win.BOOL, ctypes.POINTER(win.HANDLE)
    security.OpenThreadToken.restype = win.BOOL
    security.OpenProcessToken.argtypes = win.HANDLE, win.DWORD, ctypes.POINTER(win.HANDLE)
    security.OpenProcessToken.restype = win.BOOL
    security.GetTokenInformation.argtypes = win.HANDLE, win.DWORD, win.LPVOID, win.DWORD, ctypes.POINTER(win.DWORD)
    security.GetTokenInformation.restype = win.BOOL
    security.LookupPrivilegeValueW.argtypes = win.LPCWSTR, win.LPCWSTR, ctypes.POINTER(ctypes.c_uint64)
    security.LookupPrivilegeValueW.restype = win.BOOL
    return kernel, security


def _no_impersonation(kernel, security) -> None:
    token = win.HANDLE()
    if security.OpenThreadToken(kernel.GetCurrentThread(), _TOKEN_QUERY, True, ctypes.byref(token)):
        _require(bool(kernel.CloseHandle(token)))
        raise EvidenceError(_ERROR)
    _require(ctypes.get_last_error() == _ERROR_NO_TOKEN)


def _read(security, token, kind: int, limit: int) -> tuple[bytes, int]:
    buffer = ctypes.create_string_buffer(limit)
    size = win.DWORD()
    _require(bool(security.GetTokenInformation(token, kind, buffer, limit, ctypes.byref(size))))
    _require(0 < size.value <= limit)
    # Decode embedded pointers only as bounded offsets into this copy.
    return buffer.raw[:size.value], ctypes.addressof(buffer)


def _sid(raw: bytes, base: int, entry: int, minimum: int) -> str:
    _require(0 <= entry <= len(raw) - _SID_ENTRY.size)
    pointer, _ = _SID_ENTRY.unpack_from(raw, entry)
    start = pointer - base
    _require(start >= minimum)
    return read_sid(raw, start)[0]


def _groups(raw: bytes, base: int) -> tuple[str, ...]:
    _require(len(raw) >= 8)
    count, = _DWORD.unpack_from(raw)
    end = 8 + count * _SID_ENTRY.size
    _require(0 < count <= 1024 and end <= len(raw))
    # Include disabled and deny-only entries. A membership access check can omit these.
    return tuple(_sid(raw, base, pos, end) for pos in range(8, end, _SID_ENTRY.size))


def _desktop_privileges(security, token, expected: int) -> bool:
    raw, _ = _read(security, token, _TOKEN_PRIVILEGES, 65536)
    _require(len(raw) == 4 + expected * _PRIVILEGE.size and _DWORD.unpack_from(raw)[0] == expected)
    allowed = {}
    for name in _DESKTOP_PRIVILEGES:
        luid = ctypes.c_uint64()
        _require(bool(security.LookupPrivilegeValueW(None, name, ctypes.byref(luid))))
        _require(luid.value != 0 and luid.value not in allowed)
        allowed[luid.value] = name
    seen = set()
    for value, flags in _PRIVILEGE.iter_unpack(raw[4:]):
        _require(value not in seen)
        seen.add(value)
        if value not in allowed or (flags and allowed[value] != "SeChangeNotifyPrivilege"):
            return False
        if flags & ~0x80000003:  # Enabled, enabled by default or used for access.
            return False
    return True


@dataclass(frozen=True, slots=True, repr=False)
class _Account:
    generation: tuple[int, int]
    user_sha256: str
    account_sid: bool
    administrators: bool
    desktop_privileges: bool
    integrity: str
    session: int
    elevation_type: int
    elevated: int
    ui_access: int
    app_container: int

    def require(self, pin: str) -> None:
        _require(self.account_sid and self.user_sha256 == pin and not self.administrators and self.desktop_privileges)
        _require(self.integrity == "S-1-16-8192" and 0 < self.session < 0xffffffff)
        _require(self.elevation_type == 1 and self.elevated == self.ui_access == self.app_container == 0)


def _sample(security, token, registry_pin: str | None) -> _Account:
    def scalar(kind: int) -> int:
        raw, _ = _read(security, token, kind, _DWORD.size)
        _require(len(raw) == _DWORD.size)
        return _DWORD.unpack(raw)[0]

    stats, _ = _read(security, token, _TOKEN_STATISTICS, _STATS.size)
    _require(len(stats) == _STATS.size)
    token_id, _, _, kind, _, _, _, count, privileges, modified = _STATS.unpack(stats)
    _require(kind == 1 and token_id != 0 and modified != 0)
    user = _sid(*_read(security, token, _TOKEN_USER, 256), 0, _SID_ENTRY.size)
    groups = _groups(*_read(security, token, _TOKEN_GROUPS, 128 * 1024))
    _require(len(groups) == count)
    account = _Account(
        generation=(token_id, modified), user_sha256=sha256(user.encode("ascii")).hexdigest(),
        account_sid=account_sid(user),
        administrators="S-1-5-32-544" in groups,
        desktop_privileges=_desktop_privileges(security, token, privileges),
        integrity=_sid(*_read(security, token, _TOKEN_INTEGRITY_LEVEL, 256), 0, _SID_ENTRY.size),
        session=scalar(_TOKEN_SESSION_ID), elevation_type=scalar(_TOKEN_ELEVATION_TYPE),
        elevated=scalar(_TOKEN_ELEVATION), ui_access=scalar(_TOKEN_UI_ACCESS),
        app_container=scalar(_TOKEN_IS_APP_CONTAINER),
    )
    if registry_pin is not None:
        account.require(registry_pin)
        require_registry_access(user, registry_pin)
    _require(_read(security, token, _TOKEN_STATISTICS, _STATS.size)[0] == stats)
    return account


def _current(*, registry_pin: str | None = None) -> _Account:
    try:
        kernel, security = _api()
        _no_impersonation(kernel, security)
        token = win.HANDLE()
        _require(bool(security.OpenProcessToken(kernel.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token))))
        try:
            account = _sample(security, token, registry_pin)
        finally:
            _require(bool(kernel.CloseHandle(token)))
        _no_impersonation(kernel, security)
        return account
    except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
        raise EvidenceError(_ERROR) from None


@contextmanager
def current_account(user_sid_sha256: str, *, check_registry_access: bool = False) -> Iterator[None]:
    """Require matching samples of a non-elevated, unsplit medium-integrity process token."""
    _require(type(user_sid_sha256) is str and _SHA256.fullmatch(user_sid_sha256) is not None)
    _require(type(check_registry_access) is bool)
    registry_pin = user_sid_sha256 if check_registry_access else None
    account = _current(registry_pin=registry_pin)
    account.require(user_sid_sha256)
    yield
    _require(_current(registry_pin=registry_pin) == account)
