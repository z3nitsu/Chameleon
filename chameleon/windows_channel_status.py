# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the enabled setting of the local Sysmon operational channel."""

import ctypes
from ctypes import wintypes as win
import sys

from .evidence_manifest import EvidenceError
from .windows_event_reader import _SYSMON_CHANNEL, _wevtapi


_CHANNEL_CONFIG_ENABLED = 0  # EvtChannelConfigEnabled
_VARIANT_BOOLEAN = 13  # EvtVarTypeBoolean
_ERROR = "Cannot confirm that the local Sysmon channel is enabled"


class _Value(ctypes.Union):
    _fields_ = [("BooleanVal", ctypes.c_int32), ("UInt64Val", ctypes.c_uint64)]


class _EventVariant(ctypes.Structure):
    _fields_ = [("value", _Value), ("Count", ctypes.c_uint32), ("Type", ctypes.c_uint32)]


def _channel_api():
    api = _wevtapi()
    api.EvtOpenChannelConfig.argtypes = (win.HANDLE, win.LPCWSTR, win.DWORD)
    api.EvtOpenChannelConfig.restype = win.HANDLE
    api.EvtGetChannelConfigProperty.argtypes = (
        win.HANDLE, ctypes.c_int, win.DWORD, win.DWORD, ctypes.POINTER(_EventVariant), win.LPDWORD,
    )
    api.EvtGetChannelConfigProperty.restype = win.BOOL
    return api


def require_sysmon_channel(*, operator_authorized: bool) -> None:
    """Require a fresh local setting. An enabled channel alone cannot establish event delivery."""
    if sys.platform != "win32" or operator_authorized is not True:
        raise EvidenceError(_ERROR)
    try:
        api = _channel_api()
        handle = api.EvtOpenChannelConfig(None, _SYSMON_CHANNEL, 0)
        if not handle:
            raise EvidenceError(_ERROR)
        try:
            variant, used = _EventVariant(), win.DWORD()
            size = ctypes.sizeof(variant)
            ok = api.EvtGetChannelConfigProperty(
                handle, _CHANNEL_CONFIG_ENABLED, 0, size, ctypes.byref(variant), ctypes.byref(used),
            )
            # Count applies only to arrays. Match the entire scalar type, including the absence of flags.
            if not ok or used.value != size or variant.Type != _VARIANT_BOOLEAN or variant.value.BooleanVal != 1:
                raise EvidenceError(_ERROR)
        finally:
            if not api.EvtClose(handle):
                raise EvidenceError(_ERROR)
    except (OSError, ValueError, TypeError, AttributeError, OverflowError, ctypes.ArgumentError):
        raise EvidenceError(_ERROR) from None
