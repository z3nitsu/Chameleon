# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the fixture's 64-bit per-user registry destination without creating a key."""

from contextlib import ExitStack
import ctypes
from ctypes import wintypes as win
from hashlib import sha256
import sys

from .evidence_manifest import EvidenceError
from .windows_sid import account_sid


_ERROR = "Cannot verify the Windows trial registry destination"
_HKEY_USERS = win.HKEY(-2147483645).value
_KEY_QUERY_VALUE = 0x1
_KEY_CREATE_SUB_KEY = 0x4
_KEY_WOW64_64KEY = 0x100
_REG_OPTION_OPEN_LINK = 0x8
_ERROR_FILE_NOT_FOUND = 2


def _api():
    api = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    api.RegOpenKeyExW.argtypes = win.HKEY, win.LPCWSTR, win.DWORD, win.DWORD, ctypes.POINTER(win.HKEY)
    api.RegOpenKeyExW.restype = win.LONG
    api.RegQueryValueExW.argtypes = (
        win.HKEY, win.LPCWSTR, win.LPVOID, ctypes.POINTER(win.DWORD), win.LPVOID, ctypes.POINTER(win.DWORD),
    )
    api.RegQueryValueExW.restype = win.LONG
    api.RegCloseKey.argtypes, api.RegCloseKey.restype = (win.HKEY,), win.LONG
    return api


def _close(api, handle: int) -> None:
    if api.RegCloseKey(handle) != 0:
        raise EvidenceError(_ERROR)


def _exclude_link(api, handle: int) -> None:
    # The fixture follows normal registry lookup rules. Do not accept absence
    # below a link object or read the target. Request metadata only.
    kind, length = win.DWORD(), win.DWORD()
    if api.RegQueryValueExW(
        handle, "SymbolicLinkValue", None, ctypes.byref(kind), None, ctypes.byref(length),
    ) != _ERROR_FILE_NOT_FOUND:
        raise EvidenceError(_ERROR)


def require_registry_access(user_sid: str, user_sid_sha256: str) -> None:
    """Require the loaded account hive and distinguish a free leaf from access denied."""
    if (sys.platform != "win32" or not account_sid(user_sid) or type(user_sid_sha256) is not str
            or sha256(user_sid.encode("ascii")).hexdigest() != user_sid_sha256):
        raise EvidenceError(_ERROR)
    try:
        api = _api()
        with ExitStack() as stack:
            # Open each component separately. Do not use a cached HKCU mapping or
            # fall back to the default profile if the enrolled user hive is missing.
            parent = _HKEY_USERS
            ancestors = []
            for component, rights in (
                (user_sid, _KEY_QUERY_VALUE), ("Software", _KEY_CREATE_SUB_KEY | _KEY_QUERY_VALUE),
                ("ChameleonFixtureProbe", _KEY_QUERY_VALUE),
            ):
                handle = win.HKEY()
                status = api.RegOpenKeyExW(
                    parent, component, _REG_OPTION_OPEN_LINK, rights | _KEY_WOW64_64KEY, ctypes.byref(handle),
                )
                leaf = component == "ChameleonFixtureProbe"
                if status == _ERROR_FILE_NOT_FOUND and leaf and handle.value is None:
                    for ancestor in reversed(ancestors):
                        _exclude_link(api, ancestor)
                    return
                if status != 0 or not handle.value:
                    raise EvidenceError(_ERROR)
                parent = handle.value
                stack.callback(_close, api, parent)
                if leaf:
                    raise EvidenceError("The Windows fixture registry key already exists")
                _exclude_link(api, parent)
                ancestors.append(parent)
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        raise EvidenceError(_ERROR) from None
