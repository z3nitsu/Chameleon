# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic channel configuration reads. The native test binds symbols only."""

import ctypes
from ctypes import wintypes as win
import struct
import sys
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_channel_status as channel
from chameleon.evidence_manifest import EvidenceError


class SysmonChannelTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock(spec=("EvtOpenChannelConfig", "EvtGetChannelConfigProperty", "EvtClose"))
        self.api.EvtOpenChannelConfig.return_value = 100
        self.api.EvtGetChannelConfigProperty.side_effect = self.property
        self.api.EvtClose.return_value = True
        self.enabled, self.count, self.kind, self.used = 1, 0, 13, 16
        self.load = self.enterContext(patch.object(channel, "_channel_api", return_value=self.api))
        self.enterContext(patch.object(channel.sys, "platform", "win32"))

    def property(self, handle, key, flags, size, buffer, used):
        self.assertEqual((handle, key, flags, size), (100, 0, 0, 16))
        ctypes.memmove(buffer, struct.pack("<iIII", self.enabled, 0, self.count, self.kind), 16)
        used._obj.value = self.used
        return True

    def test_only_the_local_enabled_property_is_read_and_each_handle_is_closed(self):
        for count in (0, 1):
            self.count = count
            self.api.reset_mock()
            self.assertIsNone(channel.require_sysmon_channel(operator_authorized=True))
            self.api.EvtOpenChannelConfig.assert_called_once_with(None, "Microsoft-Windows-Sysmon/Operational", 0)
            self.api.EvtGetChannelConfigProperty.assert_called_once()
            self.api.EvtClose.assert_called_once_with(100)

    def test_refusals_precede_loading_the_native_library(self):
        for value in (None, False, 1, "true"):
            with self.subTest(value=value), self.assertRaises(EvidenceError):
                channel.require_sysmon_channel(operator_authorized=value)
        with patch.object(channel.sys, "platform", "linux"), self.assertRaises(EvidenceError):
            channel.require_sysmon_channel(operator_authorized=True)
        for option in ({"session": 12}, {"channel": "System"}):
            with self.assertRaises(TypeError):
                channel.require_sysmon_channel(operator_authorized=True, **option)
        self.load.assert_not_called()

    def test_disabled_invalid_and_non_scalar_properties_are_rejected(self):
        for field, value in (
            ("enabled", 0), ("enabled", 2), ("enabled", -1), ("kind", 0), ("kind", 8),
            ("kind", 13 | 0x80), ("kind", 13 | 0x100), ("used", 0), ("used", 15), ("used", 17),
        ):
            with self.subTest(field=field, value=value):
                self.api.reset_mock()
                with patch.object(self, field, value), self.assertRaises(EvidenceError):
                    channel.require_sysmon_channel(operator_authorized=True)
                self.api.EvtClose.assert_called_once_with(100)

    def test_native_failures_are_redacted_and_release_each_acquired_handle(self):
        for method, closed in (
            (self.load, []), (self.api.EvtOpenChannelConfig, []),
            (self.api.EvtGetChannelConfigProperty, [call(100)]), (self.api.EvtClose, [call(100)]),
        ):
            original = method.side_effect
            for failure in (OSError("private detail"), lambda *args: 0):
                self.api.reset_mock()
                method.side_effect = failure
                with self.assertRaises(EvidenceError) as caught:
                    channel.require_sysmon_channel(operator_authorized=True)
                self.assertNotIn("private detail", str(caught.exception))
                self.assertEqual(self.api.EvtClose.call_args_list, closed)
            method.side_effect = original


@unittest.skipUnless(sys.platform == "win32", "Windows DLL binding only")
class NativeChannelBindingsTests(unittest.TestCase):
    def test_load_signatures_without_opening_the_channel(self):
        with patch.object(ctypes, "WinDLL", wraps=ctypes.WinDLL) as load:
            api = channel._channel_api()
        load.assert_called_once_with("wevtapi.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(ctypes.sizeof(channel._EventVariant), 16)
        self.assertEqual(api.EvtOpenChannelConfig.argtypes, (win.HANDLE, win.LPCWSTR, win.DWORD))
        self.assertIs(api.EvtOpenChannelConfig.restype, win.HANDLE)
        self.assertEqual(api.EvtGetChannelConfigProperty.argtypes, (
            win.HANDLE, ctypes.c_int, win.DWORD, win.DWORD, ctypes.POINTER(channel._EventVariant), win.LPDWORD,
        ))
        self.assertIs(api.EvtGetChannelConfigProperty.restype, win.BOOL)
        self.assertEqual(api.EvtClose.argtypes, (win.HANDLE,))
        self.assertIs(api.EvtClose.restype, win.BOOL)
