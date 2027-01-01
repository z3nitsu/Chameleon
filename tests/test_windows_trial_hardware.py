# SPDX-License-Identifier: GPL-3.0-or-later
"""Separate the Windows trial UART from all other provider and storage roles."""

from copy import deepcopy
from dataclasses import replace
import unittest
from unittest.mock import patch

from chameleon.config import ConfigurationError
from chameleon.controller import ContainmentRejected
from chameleon.windows_boot_assignment import AssignmentSource
from chameleon.windows_exec_guard import _provider_for
from chameleon.windows_paused_inspection import InspectionChild
from chameleon.windows_supervisor_arguments import (
    TrialProviderLayout, intent_digests, provider_layout, trial_provider_layout,
)
from chameleon.windows_trial_hardware import TrialProfile
from test_windows_exec_guard import plan_for
from test_windows_installer import inventory, profile
from test_windows_restored_monitor import restored
from test_windows_supervisor_arguments import PINS, commands, deployment


SOURCE = AssignmentSource(23, "ab" * 32, (1, 38646, 2987, 1670000000000000000, 1670000000000000000))
FIRMWARE = b"-smbios\0type=11,path=/proc/self/fd/23\0"


def observations():
    replies = inventory()
    replies["query-block"].pop()
    del replies["query-named-block-nodes"][-2:]
    replies["query-chardev"].insert(0, {"label": "charserial0", "filename": "file", "frontend-open": True})
    replies["query-fdsets"] = [{"fdset-id": 0, "fds": [{"fd": 22, "opaque": "serial0-source"}]}]
    replies["qom-get"] = {"type": "isa-serial", "index": 0, "iobase": 1016, "irq": 4, "chardev": "charserial0"}
    return replies


class TrialHardwareTests(unittest.TestCase):
    def setUp(self):
        self.profile = TrialProfile(restored(), 15)
        self.plan = deployment()
        self.base = commands(self.plan, (4, 6, 7, 8, 9, 13, 14))
        self.qemu = self.base["qemu"] + (
            b"-add-fd\0set=0,fd=15,opaque=serial0-source\0"
            b"-chardev\0file,id=charserial0,path=/dev/fdset/0,append=on\0"
            b"-device\0isa-serial,id=serial0,index=0,chardev=charserial0\0"
        )

    def check(self, replies, slots=(21, 22)):
        self.profile.check_inventory(replies, writer_slots=slots)

    def test_assigned_children_match_independent_commands_but_fail_the_disk_only_gate(self):
        disk = plan_for((4, 6, 7, 8, 9, 13, 14, 24, 25))
        provider = _provider_for(disk)
        layout = TrialProviderLayout(replace(self.profile, assignment=SOURCE), 14, 13)
        with patch.object(AssignmentSource, "recheck", side_effect=AssertionError("unexpected descriptor access")):
            qemu, tpm = layout.assigned_children(provider)
        self.assertEqual(qemu, InspectionChild(
            "qemu", layout.profile.qemu_arguments(), (4, 6, 7, 8, 9, 23, 15), provider.qemu,
        ))
        self.assertEqual(tpm, disk.tpm)
        self.assertEqual(tpm.pass_fds, (13, 14))
        self.assertIs(qemu.executable, provider.qemu)
        self.assertIs(tpm.executable, provider.swtpm)
        for child in (qemu, tpm):
            child.executable.recheck.assert_not_called()
        argv = {
            child.role: b"".join(word.encode("ascii") + b"\0" for word in (
                child.executable.facts.path, *child.arguments,
            ))
            for child in (qemu, tpm)
        }
        self.assertEqual(argv, self.base | {"qemu": self.qemu + FIRMWARE})
        self.assertEqual(trial_provider_layout(self.plan, PINS, **argv, assignment=SOURCE), layout)
        pins = intent_digests(**argv)
        layout.require_intents(pins["qemu"], pins["swtpm"])
        with self.assertRaises(ContainmentRejected):
            _provider_for(replace(disk, qemu=qemu, tpm=tpm))

    def test_assigned_children_require_firmware_and_distinct_executable_slots(self):
        provider = _provider_for(plan_for((4, 6, 7, 8, 9, 13, 14, 24, 25)))
        uart = TrialProviderLayout(self.profile, 14, 13)
        with self.assertRaises(ContainmentRejected):
            uart.assigned_children(provider)
        layout = replace(uart, profile=replace(self.profile, assignment=SOURCE))
        for role, other in (("qemu", provider.swtpm), ("swtpm", provider.qemu)):
            for slot in (4, 6, 7, 8, 9, 13, 14, 15, SOURCE.fd, other.fd):
                changed = replace(getattr(provider, role), fd=slot)
                with self.subTest(role=role, slot=slot), self.assertRaises(ContainmentRejected):
                    layout.assigned_children(replace(provider, **{role: changed}))

    def test_assigned_children_reject_wrong_names_swapped_roles_and_aliased_images(self):
        provider = _provider_for(plan_for((4, 6, 7, 8, 9, 13, 14, 24, 25)))
        layout = TrialProviderLayout(replace(self.profile, assignment=SOURCE), 14, 13)
        q, t = provider.qemu, provider.swtpm
        for wrong in (
            replace(provider, qemu=t, swtpm=q),
            replace(provider, qemu=replace(q, facts=replace(q.facts, path="/usr/bin/other"))),
            replace(provider, swtpm=replace(t, facts=replace(t.facts, path="/usr/bin/other"))),
            replace(provider, swtpm=replace(t, facts=replace(t.facts, inode=q.facts.inode))),
        ):
            with self.subTest(provider=wrong), self.assertRaises((ContainmentRejected, ConfigurationError)):
                layout.assigned_children(wrong)

    def test_exact_commands_are_exclusive_to_the_trial(self):
        layout = trial_provider_layout(self.plan, PINS, self.qemu, self.base["swtpm"])
        self.assertEqual((layout.profile, layout.state_fd, layout.control_fd), (self.profile, 14, 13))
        with self.assertRaises(ContainmentRejected):
            provider_layout(self.plan, PINS, self.qemu, self.base["swtpm"])
        with self.assertRaises(ContainmentRejected):
            trial_provider_layout(self.plan, PINS, **self.base)
        with self.assertRaises(ValueError):
            TrialProfile(profile(), 15)
        for slot in (True, 2, 4, 6, 7, 8, 9, 15.0, 2**31):
            with self.subTest(slot=slot), self.assertRaises(ValueError):
                TrialProfile(restored(), slot)

    def test_writer_aliases_and_alternate_backends_fail_reconstruction(self):
        changes = [(b"fd=15,", b"fd=%d," % slot) for slot in (2, 4, 6, 7, 8, 9, 13, 14, 2**31)]
        for old, new in changes + [
            (b"append=on", b"append=on,input-path=/dev/null"), (b"append=on", b"append=off"),
            (b"/dev/fdset/0", b"/dev/ttyS0"), (b"file,id=charserial0", b"socket,id=charserial0"),
            (b"set=0,", b"set=1,"), (b"index=0", b"index=1"), (b"-S\0", b""),
            (b"-nic\0none", b"-nic\0user"), (b"fd=15,", b"fd=015,"),
        ]:
            with self.subTest(new=new), self.assertRaises(ContainmentRejected):
                trial_provider_layout(self.plan, PINS, self.qemu.replace(old, new), self.base["swtpm"])
        for qemu, tpm in (
            (self.qemu + b"-serial\0stdio\0", self.base["swtpm"]),
            (self.qemu[:-1], self.base["swtpm"]), (self.qemu, self.base["swtpm"] + b"--daemon\0"),
        ):
            with self.assertRaises(ContainmentRejected):
                trial_provider_layout(self.plan, PINS, qemu, tpm)

    def test_firmware_requires_the_independently_enrolled_source_and_exact_arguments(self):
        qemu, tpm = self.qemu + FIRMWARE, self.base["swtpm"]
        layout = trial_provider_layout(self.plan, PINS, qemu, tpm, assignment=SOURCE)
        self.assertIs(layout.profile.assignment, SOURCE)
        self.assertEqual(layout.profile.qemu_arguments(), (*self.profile.qemu_arguments(), *SOURCE.qemu_arguments()))
        layout.profile.check_inventory(observations(), writer_slots=(21, 22))
        pins = intent_digests(qemu, tpm)
        layout.require_intents(pins["qemu"], pins["swtpm"])
        with self.assertRaises(ContainmentRejected):
            provider_layout(self.plan, PINS, qemu, tpm)
        with self.assertRaises(ContainmentRejected):
            trial_provider_layout(self.plan, PINS, qemu, tpm)
        with self.assertRaises(ContainmentRejected):
            layout.require_intents(intent_digests(self.qemu, tpm)["qemu"], pins["swtpm"])
        for altered in (
            self.qemu, qemu + FIRMWARE, qemu.replace(b"fd/23", b"fd/24"), qemu.replace(b"fd/23", b"fd/023"),
            qemu.replace(b"type=11", b"type=1"), qemu.replace(b"path=/proc/self/fd/23", b"value=other"),
            self.qemu.replace(b"-add-fd\0", FIRMWARE + b"-add-fd\0"),
        ):
            with self.subTest(altered=altered[-82:]), self.assertRaises(ContainmentRejected):
                trial_provider_layout(self.plan, PINS, altered, tpm, assignment=SOURCE)

    def test_firmware_cannot_alias_a_provider_or_renumbered_writer_slot(self):
        for fd in (4, 6, 7, 8, 9, 15):
            with self.subTest(fd=fd), self.assertRaises(ValueError):
                TrialProfile(restored(), 15, replace(SOURCE, fd=fd))
        with self.assertRaises(ValueError):
            TrialProfile(restored(), 15, SOURCE.fd)
        for fd in (13, 14):
            assignment = replace(SOURCE, fd=fd)
            qemu = self.qemu + FIRMWARE.replace(b"fd/23", b"fd/%d" % fd)
            tpm = self.base["swtpm"]
            pins = intent_digests(qemu, tpm)
            with self.assertRaises(ContainmentRejected):
                trial_provider_layout(self.plan, PINS, qemu, tpm, assignment=assignment)
            layout = TrialProviderLayout(TrialProfile(restored(), 15, assignment), 14, 13)
            with self.assertRaises(ContainmentRejected):
                layout.require_intents(pins["qemu"], pins["swtpm"])
        for fd in (21, 22):
            profile = TrialProfile(restored(), 15, replace(SOURCE, fd=fd))
            with self.assertRaises(ValueError):
                profile.check_inventory(observations(), writer_slots=(21, 22))

    def test_renumbered_output_keeps_the_disk_only_inventory_strict(self):
        replies = observations()
        original = deepcopy(replies)
        self.check(replies)
        self.assertEqual(replies, original)
        del replies["query-fdsets"], replies["qom-get"]
        with self.assertRaises(ValueError):
            self.profile.restored.check_inventory(replies)

    def test_one_named_source_must_match_an_observed_writer_slot(self):
        for slots in ((22,), (22, 22), (22, 21), (2, 22), (7, 22), (21.0, 22), (21, 23), (22, 2**31)):
            with self.subTest(slots=slots), self.assertRaises(ValueError):
                self.check(observations(), slots)
        group = observations()["query-fdsets"][0]
        source = group["fds"][0]
        for sets in (
            None, [], [group, group], [dict(group, **{"fdset-id": False})], [dict(group, extra=True)],
            [dict(group, fds=[])], [dict(group, fds=[source, source])], [dict(group, fds=[{"fd": 22}])],
            [dict(group, fds=[dict(source, fd=22.0)])], [dict(group, fds=[dict(source, opaque="other")])],
        ):
            with self.subTest(sets=sets), self.assertRaises(ValueError):
                self.check(observations() | {"query-fdsets": sets})

    def test_other_devices_and_type_confusion_are_rejected(self):
        for path, value in (
            (("query-rx-filter",), [{}]), (("query-block", 0, "locked"), True),
            (("query-chardev", 0, "frontend-open"), 1), (("query-chardev", 0, "label"), "vtpm"),
            (("query-chardev", 0, "extra"), False), (("query-chardev", 1, "filename"), "file"),
            (("qom-get", "type"), "pci-serial"), (("qom-get", "index"), False),
            (("qom-get", "iobase"), 760), (("qom-get", "irq"), 4.0),
            (("qom-get", "chardev"), "control"), (("qom-get", "extra"), 0), (("extra",), []),
        ):
            replies = observations()
            target = replies
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.check(replies)
