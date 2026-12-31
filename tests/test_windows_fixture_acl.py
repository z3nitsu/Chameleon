# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate synthetic self-relative Windows fixture security descriptors."""

from hashlib import sha256
from itertools import permutations, product
from struct import pack
import unittest

from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_fixture_acl import check_assignment_acl, check_fixture_acl
from test_windows_account_token import sid


SYSTEM = "S-1-5-18"
ADMINS = "S-1-5-32-544"
USER = "S-1-5-21-1-2-3-1001"
USER_PIN = sha256(USER.encode("ascii")).hexdigest()
FULL = 0x1F01FF
PROTECTED = 0x8000 | 0x1000 | 0x0004


def ace(principal, mask, flags=0, kind=0):
    identity = sid(principal)
    return pack("<BBHI", kind, flags, 8 + len(identity), mask) + identity


TRUSTED = (ace(SYSTEM, FULL), ace(ADMINS, FULL))
FILE = (*TRUSTED, ace(USER, 0x1200A9))
FOLDER = (*TRUSTED, ace(USER, 0x1200AB), ace(USER, 0x13019F, 9))
PLAN_FILE = (*TRUSTED, ace(USER, 0x120089))
PLAN_FOLDER = (ace(SYSTEM, FULL, 3), ace(ADMINS, FULL, 3), ace(USER, 0x1200A9), ace(USER, 0x120089, 9))


def descriptor(entries, *, owner=ADMINS, control=PROTECTED):
    identity = sid(owner)
    payload = b"".join(entries)
    header = pack("<BBHIIII", 1, 0, control, 20, 0, 0, 20 + len(identity))
    return header + identity + pack("<BBHHH", 2, 0, 8 + len(payload), len(entries), 0) + payload


def changed(raw, offset, patch):
    return raw[:offset] + patch + raw[offset + len(patch):]


class WindowsAssignmentACLTests(unittest.TestCase):
    def reject(self, raw, *, directory=False, pin=USER_PIN):
        with self.assertRaises(EvidenceError):
            check_assignment_acl(raw, pin, directory=directory)

    def test_protected_directory_and_explicit_or_inherited_file_grants(self):
        for owner in (SYSTEM, ADMINS):
            for entries in permutations(PLAN_FOLDER):
                check_assignment_acl(descriptor(entries, owner=owner), USER_PIN, directory=True)
            for system, admins, user in product((0, 16), repeat=3):
                entries = (ace(USER, 0x120089, user), ace(ADMINS, FULL, admins), ace(SYSTEM, FULL, system))
                for control in (PROTECTED, PROTECTED ^ 0x1000):
                    check_assignment_acl(descriptor(entries, owner=owner, control=control), USER_PIN, directory=False)

    def test_malformed_or_untrusted_permissions(self):
        for directory, entries in ((True, PLAN_FOLDER), (False, PLAN_FILE)):
            raw = descriptor(entries)
            self.reject(raw[:-1], directory=directory)
            self.reject(changed(raw, 16, bytes(4)), directory=directory)
            self.reject(descriptor(entries, owner=USER), directory=directory)
            self.reject(descriptor((*entries, ace("S-1-1-0", 1))), directory=directory)
            self.reject(descriptor((entries[0], entries[0], *entries[2:])), directory=directory)
            self.reject(raw, directory=directory, pin="0" * 64)
        self.reject(descriptor(PLAN_FOLDER, control=PROTECTED ^ 0x1000), directory=True)
        self.reject(descriptor(PLAN_FILE), directory=0)

    def test_no_writes_execution_or_changed_inheritance(self):
        for mask in (0x12008B, 0x1200A9, FULL):
            self.reject(descriptor((*TRUSTED, ace(USER, mask))))
            self.reject(descriptor((*PLAN_FOLDER[:3], ace(USER, mask, 9))), directory=True)
        for flags in (1, 3, 9, 17):
            self.reject(descriptor((*TRUSTED, ace(USER, 0x120089, flags))))
            self.reject(descriptor((ace(SYSTEM, FULL, flags), *PLAN_FILE[1:])))
        for flags in (0, 1, 3, 8, 11, 25):
            self.reject(descriptor((*PLAN_FOLDER[:3], ace(USER, 0x120089, flags))), directory=True)
        for flags in (0, 1, 2, 19):
            self.reject(descriptor((ace(SYSTEM, FULL, flags), *PLAN_FOLDER[1:])), directory=True)
        self.reject(descriptor((*PLAN_FOLDER[:2], FOLDER[2], PLAN_FOLDER[-1])), directory=True)
        self.reject(descriptor((*PLAN_FOLDER[:2], PLAN_FOLDER[-1], PLAN_FOLDER[-1])), directory=True)


class WindowsFixtureACLTests(unittest.TestCase):
    def reject(self, raw, *, directory=False, pin=USER_PIN):
        with self.assertRaises(EvidenceError):
            check_fixture_acl(raw, pin, directory=directory)

    def test_explicit_grants_allow_either_trusted_owner_in_any_ace_order(self):
        for owner in (SYSTEM, ADMINS):
            for entries in permutations(FILE):
                self.assertIsNone(check_fixture_acl(descriptor(entries, owner=owner), USER_PIN, directory=False))
            for system, admins in product((0, 3), repeat=2):
                grants = (ace(SYSTEM, FULL, system), ace(ADMINS, FULL, admins), *FOLDER[2:])
                for entries in permutations(grants):
                    self.assertIsNone(check_fixture_acl(descriptor(entries, owner=owner), USER_PIN, directory=True))

    def test_required_owner_protection_and_user_pin(self):
        self.reject(descriptor(FILE, owner=USER))
        self.reject(descriptor(FILE, owner="S-1-5-32-545"))
        for bit in (0x8000, 0x1000, 0x0004):
            self.reject(descriptor(FILE, control=PROTECTED ^ bit))
        self.reject(pack("<BBHIIII", 1, 0, PROTECTED, 20, 0, 0, 0) + sid(ADMINS))
        for pin in ("ab" * 32, USER_PIN[:-1], USER_PIN.upper()):
            self.reject(descriptor(FILE), pin=pin)
        self.reject(descriptor((*TRUSTED, ace("S-1-5-21-1-2-3-1002", 0x1200A9))))

    def test_missing_duplicate_and_extra_principals(self):
        # Preserve the ACE count so these exercise per-principal checks.
        self.reject(descriptor((FILE[0], FILE[0], FILE[2])))
        self.reject(descriptor((*TRUSTED, FOLDER[2], FOLDER[2])), directory=True)
        for entries, directory in ((FILE, False), (FOLDER, True)):
            self.reject(descriptor(entries), directory=not directory)
            self.reject(descriptor((*entries, ace("S-1-1-0", 1))), directory=directory)
            for index, entry in enumerate(entries):
                with self.subTest(directory=directory, index=index):
                    self.reject(descriptor(entries[:index] + entries[index + 1:]), directory=directory)
                    self.reject(descriptor((*entries, entry)), directory=directory)

    def test_exact_access_masks_ace_types_and_inheritance_scope(self):
        for replacement in (
            ace(USER, 0x1200AB), ace(USER, FULL), ace(USER, 0x1200A9, 0x10),
            ace(USER, 0x1200A9, kind=1), ace(USER, 0x1200A9, kind=5),
        ):
            self.reject(descriptor((*TRUSTED, replacement)))
        self.reject(descriptor((ace(SYSTEM, FULL, 3), *FILE[1:])))
        self.reject(descriptor((ace(SYSTEM, FULL ^ 1), *FILE[1:])))
        for flags in (0, 1, 3, 8, 11, 25):
            self.reject(descriptor((*FOLDER[:3], ace(USER, 0x13019F, flags))), directory=True)
        self.reject(descriptor((*TRUSTED, FILE[-1], FOLDER[-1])), directory=True)
        self.reject(descriptor((*FOLDER[:3], ace(USER, FULL, 9))), directory=True)

    def test_invalid_lengths_offsets_and_sid_encodings(self):
        raw = descriptor(FILE)
        acl = 20 + len(sid(ADMINS))
        first = acl + 8
        user = len(raw) - len(sid(USER))
        for length in range(len(raw)):
            with self.subTest(length=length):
                self.reject(raw[:length])
        for offset in (4, 16):
            for value in (0, 4, 21, len(raw), 0xFFFFFFFF):
                self.reject(changed(raw, offset, pack("<I", value)))
        self.reject(changed(raw, 16, pack("<I", 20)))
        self.reject(changed(raw, 4, pack("<I", first + 8)))  # A valid owner SID inside the DACL.
        for offset in (acl + 2, acl + 4, first + 2):
            for value in (0, 1, 0xFFFF):
                self.reject(changed(raw, offset, pack("<H", value)))
        for offset in (20, first + 8, user):
            for patch in (b"\x02", b"\x01\x00", b"\x01\xff"):
                self.reject(changed(raw, offset, patch))
