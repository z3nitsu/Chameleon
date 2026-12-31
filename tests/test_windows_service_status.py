# SPDX-License-Identifier: GPL-3.0-or-later
"""Simulate local service status calls. Only the binding test loads a native DLL."""

import ctypes
from ctypes import wintypes as win
import struct
import sys
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_service_status as service
from chameleon.evidence_manifest import EvidenceError


class SysmonServiceTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.api.OpenSCManagerW.return_value = 100
        self.api.OpenServiceW.return_value = 200
        self.api.CloseServiceHandle.return_value = True
        self.api.QueryServiceStatusEx.side_effect = self.query
        self.fields = [0x10, 4, 1, 0, 0, 0, 0, 1234, 0]
        self.load = self.enterContext(patch.object(service, "_advapi32", return_value=self.api))
        self.enterContext(patch.object(service.sys, "platform", "win32"))

    def query(self, handle, level, buffer, size, needed):
        self.assertEqual((handle, level, size), (200, 0, 36))
        ctypes.memmove(buffer, struct.pack("<9I", *self.fields), size)
        return True

    def test_fixed_local_read_only_access_and_fresh_status_on_one_handle(self):
        for name in ("Sysmon", "Sysmon64"):
            self.api.reset_mock()
            self.fields[7] = 1234
            with service.open_sysmon_service(name, operator_authorized=True) as pid:
                self.assertEqual(pid(), 1234)
                self.fields[7] = 5678
                self.assertEqual(pid(), 5678)
                self.api.CloseServiceHandle.assert_not_called()
            with self.assertRaises(EvidenceError):
                pid()
            self.api.OpenSCManagerW.assert_called_once_with(None, None, 1)
            self.api.OpenServiceW.assert_called_once_with(100, name, 4)
            self.assertEqual(self.api.QueryServiceStatusEx.call_count, 2)
            self.assertEqual(self.api.CloseServiceHandle.call_args_list, [call(200), call(100)])

    def test_reject_before_loading(self):
        for name, authorized in (("Sysmon", 1), ("Sysmon64", False), ("sysmon", True), ("Sysmon64\0", True),
                                 ("SysmonDrv", True), (b"Sysmon", True), ("\\\\remote\\Sysmon", True)):
            with self.subTest(name=name), self.assertRaises(EvidenceError), service.open_sysmon_service(
                name, operator_authorized=authorized,
            ):
                self.fail("invalid service opened")
        with patch.object(service.sys, "platform", "linux"), self.assertRaises(EvidenceError), service.open_sysmon_service(
            "Sysmon", operator_authorized=True,
        ):
            self.fail("non-Windows service opened")
        self.load.assert_not_called()

    def test_reject_shared_transitional_failed_and_ambiguous_status(self):
        with service.open_sysmon_service("Sysmon", operator_authorized=True) as pid:
            for index, value in (
                (0, 0x20), (0, 0x110), (1, 1), (1, 2), (1, 3), (1, 7), (3, 5), (4, 1),
                (5, 1), (6, 1), (7, 0), (7, 4), (7, 0xffffffff), (8, 1),
            ):
                original, self.fields[index] = self.fields[index], value
                with self.subTest(index=index, value=value), self.assertRaises(EvidenceError):
                    pid()
                self.fields[index] = original

    def test_native_failures_are_private_and_release_all_acquired_handles(self):
        for method, closed in (
            (self.load, []), (self.api.OpenSCManagerW, []), (self.api.OpenServiceW, [100]),
            (self.api.QueryServiceStatusEx, [200, 100]), (self.api.CloseServiceHandle, [200, 100]),
        ):
            original = method.side_effect
            for fault in (OSError("private detail"), lambda *args: 0):
                self.api.reset_mock()
                method.side_effect = fault
                with self.assertRaises(EvidenceError) as caught:
                    with service.open_sysmon_service("Sysmon", operator_authorized=True) as pid:
                        pid()
                self.assertNotIn("private detail", str(caught.exception))
                self.assertEqual(self.api.CloseServiceHandle.call_args_list, [call(h) for h in closed])
            method.side_effect = original

    def test_caller_failure_closes_service_then_manager(self):
        with self.assertRaisesRegex(RuntimeError, "caller"):
            with service.open_sysmon_service("Sysmon64", operator_authorized=True):
                raise RuntimeError("caller")
        self.assertEqual(self.api.CloseServiceHandle.call_args_list, [call(200), call(100)])


@unittest.skipUnless(sys.platform == "win32", "Windows DLL binding only")
class NativeServiceBindingsTests(unittest.TestCase):
    def test_load_signatures_without_opening_the_manager(self):
        with patch.object(ctypes, "WinDLL", wraps=ctypes.WinDLL) as load:
            api = service._advapi32()
        load.assert_called_once_with("advapi32.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(ctypes.sizeof(service._ServiceStatusProcess), 36)
        self.assertEqual(api.OpenSCManagerW.argtypes, (win.LPCWSTR, win.LPCWSTR, win.DWORD))
        self.assertEqual(api.OpenServiceW.argtypes, (win.HANDLE, win.LPCWSTR, win.DWORD))
        self.assertIs(api.OpenSCManagerW.restype, win.HANDLE)
        self.assertIs(api.OpenServiceW.restype, win.HANDLE)
        self.assertEqual(api.QueryServiceStatusEx.argtypes, (win.HANDLE, ctypes.c_int, win.LPBYTE, win.DWORD, win.LPDWORD))
        self.assertIs(api.QueryServiceStatusEx.restype, win.BOOL)
        self.assertEqual(api.CloseServiceHandle.argtypes, (win.HANDLE,))
        self.assertIs(api.CloseServiceHandle.restype, win.BOOL)
