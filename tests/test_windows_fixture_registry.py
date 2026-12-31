# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the planned user's registry permissions using only synthetic handles."""

import ctypes
from ctypes import wintypes as win
from hashlib import sha256
import sys
import unittest
from unittest.mock import Mock, patch

from chameleon import windows_fixture_registry as registry
from chameleon.evidence_manifest import EvidenceError


_USER = "S-1-5-21-4294967295-2-3-1001"
_PIN = sha256(_USER.encode("ascii")).hexdigest()
_OPENS = [
    ("open", win.HKEY(-2147483645).value, _USER, 8, 257),
    ("open", 101, "Software", 8, 261),
    ("open", 102, "ChameleonFixtureProbe", 8, 257),
]


class WindowsFixtureRegistryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(sys, "platform", "win32"))
        api = Mock(spec_set=["RegOpenKeyExW", "RegCloseKey", "RegQueryValueExW"])
        self.metadata = api.RegQueryValueExW
        self.metadata.return_value = 2
        self.load = self.enterContext(patch.object(registry, "_api", return_value=api))
        api.RegOpenKeyExW.side_effect = self.open_key
        api.RegCloseKey.side_effect = self.close_key
        self.calls = []
        self.status = [0, 0, 2]
        self.handles = [101, 102, None]
        self.close_failure = None

    def open_key(self, key, subkey, options, rights, result):
        index = len(self.calls)
        self.calls.append(("open", getattr(key, "value", key), subkey, options, rights))
        result._obj.value = self.handles[index]
        return self.status[index]

    def close_key(self, key):
        handle = getattr(key, "value", key)
        self.calls.append(("close", handle))
        return 5 if handle == self.close_failure else 0

    def reject(self, user=_USER, pin=_PIN):
        with self.assertRaises(EvidenceError) as caught:
            registry.require_registry_access(user, pin)
        self.assertNotIn(_USER, str(caught.exception))

    def test_only_missing_leaf_in_the_pinned_user_hive_is_ready(self):
        self.assertIsNone(registry.require_registry_access(_USER, _PIN))
        self.load.assert_called_once()
        self.assertEqual(self.calls, _OPENS + [("close", 102), ("close", 101)])
        self.assertEqual([args[0] for args, _ in self.metadata.call_args_list], [101, 102, 102, 101])
        for args, _ in self.metadata.call_args_list:
            self.assertEqual(args[1:3], ("SymbolicLinkValue", None))
            self.assertIsNone(args[4])

    def test_linked_unreadable_or_changed_ancestors_refuse_an_apparently_missing_leaf(self):
        for index in range(4):
            for status in (0, 5):
                with self.subTest(index=index, status=status):
                    self.calls.clear()
                    self.metadata.side_effect = [2] * index + [status]
                    self.reject()
                    opened = min(index + 1, 3)
                    self.assertEqual(self.calls[:opened], _OPENS[:opened])
                    self.assertEqual(self.calls[opened:], [("close", 101 + n) for n in reversed(range(min(opened, 2)))])

    def test_existing_probe_is_rejected_and_all_three_handles_are_released(self):
        self.status[2] = 0
        self.handles[2] = 103
        self.reject()
        self.assertEqual(self.calls, _OPENS + [("close", 103), ("close", 102), ("close", 101)])

    def test_missing_parent_access_denied_and_other_errors_do_not_mean_missing_probe(self):
        for index, code in ((0, 2), (0, 5), (1, 2), (1, 5), (2, 3), (2, 5), (2, 87)):
            with self.subTest(index=index, code=code):
                self.calls.clear()
                self.status = [0, 0, 2]
                self.status[index] = code
                self.handles = [101, 102, None]
                self.handles[index] = None
                self.reject()
                closed = [("close", 101 + i) for i in reversed(range(index))]
                self.assertEqual(self.calls, _OPENS[:index + 1] + closed)

    def test_open_status_must_agree_with_the_returned_handle(self):
        self.handles[1] = None
        self.reject()
        self.assertEqual(self.calls, _OPENS[:2] + [("close", 101)])
        self.calls.clear()
        self.handles = [101, 102, 103]
        self.reject()
        self.assertEqual(self.calls, _OPENS + [("close", 102), ("close", 101)])

    def test_close_failure_withholds_readiness_and_releases_remaining_handles(self):
        for handle in (102, 101):
            with self.subTest(handle=handle):
                self.calls.clear()
                self.close_failure = handle
                self.reject()
                self.assertEqual(self.calls, _OPENS + [("close", 102), ("close", 101)])

    def test_invalid_sid_or_digest_is_rejected_before_loading_the_api(self):
        for user in ("S-1-5-18", "S-1-5-21-1-2-3", "S-1-5-21-1-2-3-01001", "S-1-5-21-4294967296-2-3-1001",
                     _USER + "\\Software", _USER + "\0", _USER.lower()):
            with self.subTest(user=user):
                self.reject(user, sha256(user.encode("ascii")).hexdigest())
        self.reject(user="S-1-5-21-1-2-3-1001")
        self.reject(pin=_PIN.upper())
        self.reject(pin=_PIN[:-1])
        with patch.object(sys, "platform", "linux"):
            self.reject()
        self.load.assert_not_called()


class RegistryBindingTests(unittest.TestCase):
    def test_bind_the_registry_signatures_without_calling_them(self):
        with patch.object(ctypes, "WinDLL", create=True) as load:
            api = registry._api()
        load.assert_called_once_with("advapi32.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(api.RegOpenKeyExW.argtypes, (
            win.HKEY, win.LPCWSTR, win.DWORD, win.DWORD, ctypes.POINTER(win.HKEY),
        ))
        self.assertEqual(api.RegCloseKey.argtypes, (win.HKEY,))
        self.assertEqual(api.RegQueryValueExW.argtypes, (
            win.HKEY, win.LPCWSTR, win.LPVOID, ctypes.POINTER(win.DWORD), win.LPVOID, ctypes.POINTER(win.DWORD),
        ))
        for function in (api.RegOpenKeyExW, api.RegQueryValueExW, api.RegCloseKey):
            self.assertIs(function.restype, win.LONG)
            function.assert_not_called()
