# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise Windows token layouts and rejection paths without changing any account."""

import ctypes
from hashlib import sha256
from struct import pack
import sys
import unittest
from unittest.mock import Mock, patch

from chameleon import windows_account_token as account
from chameleon.evidence_manifest import EvidenceError


_USER = "S-1-5-21-4294967295-2-3-1001"
_PIN = sha256(_USER.encode("ascii")).hexdigest()


def sid(text):
    _, version, authority, *parts = text.split("-")
    return bytes([int(version), len(parts)]) + int(authority).to_bytes(6, "big") + b"".join(
        pack("<I", int(part)) for part in parts
    )


class AccountTokenTests(unittest.TestCase):
    def setUp(self):
        self.kernel, self.security = Mock(), Mock()
        self.api = self.enterContext(patch.object(account, "_api", return_value=(self.kernel, self.security)))
        self.error = self.enterContext(patch.object(ctypes, "get_last_error", create=True, return_value=1008))
        self.kernel.GetCurrentThread.return_value = 14
        self.kernel.GetCurrentProcess.return_value = 15
        self.security.OpenThreadToken.return_value = False
        self.security.OpenProcessToken.side_effect = self.open_primary
        self.security.GetTokenInformation.side_effect = self.read
        self.security.LookupPrivilegeValueW.side_effect = self.lookup
        self.privileges = [(10, 3), (11, 0)]
        self.user, self.integrity = _USER, "S-1-16-8192"
        self.groups = [("S-1-5-32-545", 7), ("S-1-5-11", 7)]
        self.fields = {12: 1, 18: 1, 20: 0, 26: 0, 29: 0}
        self.generation = 527
        self.modify = False

    def lookup(self, system, name, value):
        self.assertIsNone(system)
        value._obj.value = 10 + account._DESKTOP_PRIVILEGES.index(name)
        return True

    def open_primary(self, process, access, token):
        self.assertEqual((process, access), (15, 8))
        token._obj.value = 16
        return True

    def read(self, token, kind, buffer, limit, returned):
        self.assertEqual(token.value, 16)
        base = ctypes.addressof(buffer)
        if kind in self.fields:
            data = pack("<I", self.fields[kind])
        elif kind == 10:
            data = pack("<QQqIIIIIIQ", 323, 897, 0, 1, 0, 8, 0, len(self.groups), len(self.privileges), self.generation)
            if self.modify:
                self.generation += 1
        elif kind == 3:
            data = pack("<I", len(self.privileges)) + b"".join(pack("<QI", *pair) for pair in self.privileges)
        elif kind == 2:
            table = pack("<I4x", len(self.groups))
            tail = b""
            for name, flags in self.groups:
                table += pack("<QI4x", base + 8 + len(self.groups) * 16 + len(tail), flags)
                tail += sid(name)
            data = table + tail
        else:
            self.assertIn(kind, (1, 25))
            data = pack("<QI4x", base + 16, 0 if kind == 1 else 0x60) + sid(self.user if kind == 1 else self.integrity)
        self.assertLessEqual(len(data), limit)
        ctypes.memmove(buffer, data, len(data))
        returned._obj.value = len(data)
        return True

    def refused(self, pin=_PIN):
        with self.assertRaises(EvidenceError) as raised, account.current_account(pin):
            self.fail("Unverified process token accepted")
        for private in (_USER, _PIN, "private-"):
            self.assertNotIn(private, str(raised.exception))

    def test_reads_current_primary_twice_and_closes_every_handle(self):
        with account.current_account(_PIN) as result:
            self.assertIsNone(result)
            self.assertEqual(self.kernel.CloseHandle.call_count, 1)
        self.assertEqual(self.kernel.CloseHandle.call_count, 2)
        self.assertEqual(self.security.OpenThreadToken.call_count, 4)
        for args, _ in self.security.OpenThreadToken.call_args_list:
            self.assertEqual(args[:3], (14, 8, True))

    def test_admin_membership_even_if_disabled_or_deny_only(self):
        for flags in (7, 0, 16):
            self.groups[-1] = ("S-1-5-32-544", flags)
            with self.subTest(flags=flags):
                self.refused()

    def test_unknown_even_if_disabled_duplicate_or_unexpected_enabled_privileges(self):
        for rows in ([(123, 0)], [(11, 2)], [(10, 4)], [(10, 0), (10, 0)]):
            self.privileges = rows
            with self.subTest(privileges=rows):
                self.refused()
        self.security.LookupPrivilegeValueW.side_effect = lambda *_: False
        self.refused()

    def test_wrong_sid_or_special_identity_cannot_qualify(self):
        self.refused("bad")
        self.api.assert_not_called()
        self.refused("00" * 32)
        self.user = "S-1-5-18"
        self.refused(sha256(self.user.encode("ascii")).hexdigest())

    def test_split_elevated_service_session_container_and_ui_access_are_refused(self):
        for kind, value in ((12, 0), (12, 0xffffffff), (18, 2), (18, 3), (18, 0), (20, 1), (26, 1), (29, 1)):
            previous, self.fields[kind] = self.fields[kind], value
            with self.subTest(kind=kind, value=value):
                self.refused()
            self.fields[kind] = previous
        for rid in (4096, 8448, 12288, 16384):
            self.integrity = f"S-1-16-{rid}"
            self.refused()

    def test_refuses_impersonation_and_inconclusive_queries(self):
        self.security.OpenThreadToken.return_value = True
        self.refused()
        self.kernel.CloseHandle.assert_called_once()
        self.security.OpenThreadToken.return_value = False
        self.error.return_value = 5
        self.refused()
        self.security.OpenProcessToken.assert_not_called()

    def test_generation_drift_within_or_between_samples(self):
        self.modify = True
        self.refused()
        self.modify = False
        with self.assertRaises(EvidenceError), account.current_account(_PIN):
            self.generation += 1

    def test_registry_check_requires_a_verified_identity_in_both_samples(self):
        with patch.object(account, "require_registry_access") as verify:
            with account.current_account(_PIN):
                pass
            with self.assertRaises(EvidenceError), account.current_account("ab" * 32, check_registry_access=True):
                self.fail("Registry checked for an unplanned user")
            self.fields[20] = 1
            with self.assertRaises(EvidenceError), account.current_account(_PIN, check_registry_access=True):
                self.fail("Registry checked while elevated")
            self.fields[20] = 0
            verify.assert_not_called()
            verify.side_effect = [None, EvidenceError("Registry changed")]
            with self.assertRaises(EvidenceError), account.current_account(_PIN, check_registry_access=True):
                verify.assert_called_once_with(_USER, _PIN)
            self.assertEqual(verify.call_count, 2)

    def test_failed_reads_invalid_lengths_and_close_failure_are_fatal(self):
        def invalid(token, kind, buffer, limit, returned):
            returned._obj.value = limit + 1
            return True

        for failure in (OSError("private-detail"), invalid, lambda *_: False):
            self.security.GetTokenInformation.side_effect = failure
            self.refused()
        self.assertEqual(self.kernel.CloseHandle.call_count, 3)
        self.security.GetTokenInformation.side_effect = self.read
        self.kernel.CloseHandle.return_value = False
        self.refused()

    def test_embedded_pointers_cannot_escape_the_returned_buffer(self):
        for offset in (-4, 0, 8, 17, 20, 99999):
            with self.subTest(offset=offset), self.assertRaises(EvidenceError):
                account._sid(pack("<QI4x", 400 + offset, 0) + sid("S-1-5-18"), 400, 0, 16)
        for raw in (b"", pack("<I4x", 1025), pack("<I4xQI4x", 1, 401, 0)):
            with self.assertRaises(EvidenceError):
                account._groups(raw, 400)


class NativeAccountTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32" and sys.maxsize > 2**32, "Windows x64 token queries")
    def test_current_process_can_be_sampled_without_exposing_identity(self):
        first = account._current()
        self.assertTrue(first == account._current())
        self.assertTrue(first.user_sha256 not in repr(first))
        with self.assertRaises(EvidenceError), account.current_account("0" * 64):
            self.fail("Unexpected account pin match")

    @unittest.skipIf(sys.platform == "win32", "Non-Windows refusal")
    def test_unsupported_host_refuses_native_sampling(self):
        with self.assertRaises(EvidenceError), account.current_account(_PIN):
            self.fail("Unsupported platform accepted")
