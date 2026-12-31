# SPDX-License-Identifier: GPL-3.0-or-later
"""Controller credentials observed by the independent inspection supervisor."""

import unittest

from chameleon.controller import ContainmentRejected
from chameleon.windows_inspection_threads import _check_controller_status, _check_thread_status
from test_windows_thread_status import CAPS, FIELDS as PROVIDER_FIELDS


PINS = dict(pid=101, uid=1001, gid=1002, groups=(35, 120, 1002))
FIELDS = PROVIDER_FIELDS | {"Pid": "101", "Threads": "1", "Seccomp": "0", "Seccomp_filters": "0"}


def status(**changes):
    rows = FIELDS | changes
    return b"Name:\tcontroller\nState:\tS (sleeping)\n" + b"".join(
        f"{key}:\t{value}\n".encode("ascii") for key, value in rows.items() if value is not None
    )


class WindowsSupervisorCredentialTests(unittest.TestCase):
    def reject(self, raw, **pins):
        with self.assertRaises(ContainmentRejected):
            _check_controller_status(raw, **(PINS | pins))

    def test_single_controller_with_or_without_supplementary_groups(self):
        self.assertIsNone(_check_controller_status(status(), **PINS))
        self.assertIsNone(_check_controller_status(status(), **dict(PINS, groups=(120, 1002, 35))))
        self.assertIsNone(_check_controller_status(status(Groups=""), **dict(PINS, groups=())))

    def test_every_required_field_is_present_exactly_once(self):
        for key, value in FIELDS.items():
            with self.subTest(field=key):
                self.reject(status(**{key: None}))
                self.reject(status() + f"{key}:\t{value}\n".encode("ascii"))

    def test_filtered_provider_and_controller_are_distinct_roles(self):
        provider = status(Seccomp="2", Seccomp_filters="1")
        thread = dict(tid=101, leader=101, count=1, uid=1001, gid=1002, groups=PINS["groups"])
        self.assertIsNone(_check_thread_status(provider, **thread))
        self.reject(provider)
        with self.assertRaises((ContainmentRejected, ValueError)):
            _check_thread_status(status(), **thread)
        for mode, filters in (("1", "0"), ("2", "0"), ("0", "1"), ("0", "0 1")):
            with self.subTest(mode=mode, filters=filters):
                self.reject(status(Seccomp=mode, Seccomp_filters=filters))

    def test_wrong_identity_tracing_and_privilege_changes_are_rejected(self):
        for key, value in (("Pid", "102"), ("Tgid", "102"), ("Threads", "2"), ("TracerPid", "3"),
                           ("NoNewPrivs", "0")):
            with self.subTest(field=key):
                self.reject(status(**{key: value}))
        for name in CAPS:
            for value in ("0" * 15, "0" * 15 + "1", "0" * 17):
                with self.subTest(field=name, value=value):
                    self.reject(status(**{name: value}))

    def test_all_real_effective_saved_and_filesystem_ids_match_nonroot_pins(self):
        for key in ("Uid", "Gid"):
            with self.subTest(field=key):
                self.reject(status(**{key: "0\t0\t0\t0"}), **{key.lower(): 0})
                self.reject(status(**{key: FIELDS[key].split("\t", 1)[1]}))
            for index in range(4):
                values = FIELDS[key].split("\t")
                values[index] = "1003"
                with self.subTest(field=key, slot=index):
                    self.reject(status(**{key: "\t".join(values)}))

    def test_supplementary_groups_are_complete_sorted_and_unprivileged(self):
        for groups in ("", "35 120 ", "120 35 1002 ", "35 120 1002 1003 ", "35 35 120 1002 "):
            with self.subTest(groups=groups):
                self.reject(status(Groups=groups))
        self.reject(status(Groups="0 35 "), groups=(0, 35))
        self.reject(status(), groups=())
