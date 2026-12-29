# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic Linux status records for individual inspection-provider threads."""

import unittest

from chameleon.controller import ContainmentRejected
from chameleon.windows_inspection_threads import _check_thread_status


EXPECTED = dict(tid=105, leader=101, count=3, uid=1001, gid=1002, groups=(35, 120, 1002))
CAPS = ("CapEff", "CapPrm", "CapInh", "CapAmb")
FIELDS = {
    "Tgid": "101", "Pid": "105", "Threads": "3", "TracerPid": "0",
    "Uid": "1001\t1001\t1001\t1001", "Gid": "1002\t1002\t1002\t1002",
    "Groups": "35 120 1002 ", "NoNewPrivs": "1", "Seccomp": "2",
    **dict.fromkeys(CAPS, "0" * 16),
}


def status(**changes):
    rows = FIELDS | changes
    return b"Name:\tworker\nState:\tS (sleeping)\n" + b"".join(
        f"{key}:\t{value}\n".encode("ascii") for key, value in rows.items() if value is not None
    ) + b"Seccomp_filters:\t1\n"


class WindowsThreadStatusTests(unittest.TestCase):
    def reject(self, raw, **expected):
        with self.assertRaises((ContainmentRejected, ValueError)):
            _check_thread_status(raw, **(EXPECTED | expected))

    def test_worker_and_leader_with_or_without_supplementary_groups(self):
        self.assertIsNone(_check_thread_status(status(), **EXPECTED))
        self.assertIsNone(_check_thread_status(status(), **dict(EXPECTED, groups=(120, 1002, 35))))
        leader = dict(EXPECTED, tid=101, groups=())
        self.assertIsNone(_check_thread_status(status(Pid="101", Groups=""), **leader))

    def test_every_required_field_must_appear_exactly_once(self):
        for key, value in FIELDS.items():
            with self.subTest(field=key):
                self.reject(status(**{key: None}))
                self.reject(status() + f"{key}:\t{value}\n".encode("ascii"))
        self.reject(status() + b"Seccomp:\t0\n")
        self.reject(status(Pid="105 101"))
        self.reject(status(Threads="3\x00"))

    def test_each_worker_must_match_identity_and_security_state(self):
        for key, value in (("Tgid", "105"), ("Pid", "101"), ("Threads", "2"), ("TracerPid", "33"),
                           ("NoNewPrivs", "0"), ("Seccomp", "0"), ("Seccomp", "1")):
            with self.subTest(field=key, value=value):
                self.reject(status(**{key: value}))
        for key in CAPS:
            for value in ("0" * 15 + "1", "0" * 15, "0" * 17):
                with self.subTest(field=key, value=value):
                    self.reject(status(**{key: value}))

    def test_all_four_credential_slots_must_match_nonroot_pins(self):
        for key in ("Uid", "Gid"):
            with self.subTest(field=key):
                self.reject(status(**{key: "0\t0\t0\t0"}), **{key.lower(): 0})
                self.reject(status(**{key: FIELDS[key].split("\t", 1)[1]}))
            for index in range(4):
                values = FIELDS[key].split("\t")
                values[index] = "1003"
                with self.subTest(field=key, slot=index):
                    self.reject(status(**{key: "\t".join(values)}))

    def test_supplementary_group_membership_is_exact_even_when_empty(self):
        for value in ("", "35 120 ", "35 120 1003 ", "35 120 1002 1003 ", "35 35 120 1002 "):
            with self.subTest(groups=value):
                self.reject(status(Groups=value))
        self.reject(status(), groups=())
        self.reject(status(Groups="0 35 "), groups=(0, 35))
