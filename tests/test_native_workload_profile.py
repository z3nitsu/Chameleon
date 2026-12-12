# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify stable native workload launch inputs independently of the packet encoding."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.native_workload_profile import (
    native_workload_profile, validate_workload_profile, verify_workload_profile_roster,
)
from chameleon.network_environment import MAX_MACHINES
from chameleon.probe_profile import ISOLATION_PROBE_KERNEL_COMMAND_LINE, UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_udp_probe_config import _launch_policy
from test_isolation_study_packet import original_observations
from test_qemu_udp_probe_config import _document, _firmware_document
from test_udp_peer_probe_batch_packet import _pair


class NativeWorkloadProfileTests(unittest.TestCase):
    def setUp(self):
        _, lab = _document()
        self.policy = _launch_policy(lab["policy"] | {
            "firmware": _firmware_document(), "max_vcpus": 6, "max_memory_mib": 3072,
        })
        pairs = (_pair("alpha", 1), _pair("beta", 3))
        self.guests = tuple(role.guest for pair in pairs for role in (pair.sender, pair.receiver))
        self.roster = {guest.binding.domain_uuid: None for guest in self.guests}
        self.profile = native_workload_profile(self.policy, self.guests)

    def test_round_trip_keeps_guest_inputs_and_excludes_deployment_specific_paths(self):
        raw = canonical_json(self.profile)
        self.assertNotIn(b"/private", raw)
        profile = validate_workload_profile(json.loads(raw), guest_count=4)
        self.assertEqual(verify_workload_profile_roster(profile, self.roster), profile)
        self.assertEqual(profile["firmware"], _firmware_document()["files"])
        self.assertEqual(profile["qemu_version"], [10, 2, 1])
        self.assertEqual(profile["executable_sha256"], self.policy.executable_sha256)
        self.assertEqual(list(profile["guests"]), sorted(self.roster))
        for guest in self.guests:
            self.assertEqual(profile["guests"][guest.binding.domain_uuid], {
                "vcpus": 1, "memory_mib": 512, "pci_slot": 5, "kernel_sha256": guest.boot_artifacts.kernel.sha256,
                "initrd_sha256": guest.boot_artifacts.initrd.sha256,
                "kernel_cmdline_sha256": sha256(UDP_PEER_PROBE_KERNEL_COMMAND_LINE.encode("ascii")).hexdigest(),
            })
        policy = replace(self.policy, executable_path="/opt/qemu", firmware=replace(
            self.policy.firmware, directory="/srv/firmware", owner_uid=1234,
        ))
        self.assertEqual(native_workload_profile(policy, self.guests[::-1]), profile)

    def test_policy_versions_binary_digests_and_limits_are_part_of_the_profile(self):
        firmware = self.policy.firmware
        (name, _), *roms = firmware.files
        for field, value in (
            ("firmware", replace(firmware, files=((name, "f" * 64), *roms))),
            ("executable_sha256", "9" * 64), ("qemu_version", (11, 0, 0)),
            ("serial_limit_bytes", 65536), ("max_vcpus", 4), ("max_memory_mib", 2048),
        ):
            with self.subTest(field=field):
                changed = replace(self.policy, **{field: value})
                self.assertNotEqual(native_workload_profile(changed, self.guests), self.profile)

    def test_per_domain_resources_and_bytes_distinguish_runs_even_with_equal_totals(self):
        first, second, *rest = self.guests
        for changes in ({"memory_mib": 192}, {"vcpus": 2}, {"pci_slot": 7}):
            with self.subTest(changes=changes):
                a = native_workload_profile(self.policy, (replace(first, **changes), second, *rest))
                b = native_workload_profile(self.policy, (first, replace(second, **changes), *rest))
                self.assertNotEqual(a, b)
        boot = first.boot_artifacts
        for name in ("kernel", "initrd"):
            changed = replace(boot, **{name: replace(getattr(boot, name), sha256="8" * 64)})
            guests = (replace(first, boot_artifacts=changed), second, *rest)
            self.assertNotEqual(native_workload_profile(self.policy, guests), self.profile)

    def test_requires_firmware_and_typed_distinct_guest_inputs(self):
        for policy, guests in (
            (replace(self.policy, firmware=None), self.guests), (None, self.guests),
            (self.policy, ()), (self.policy, self.guests * 2), (self.policy, list(self.guests)),
            (self.policy, (None,)), (self.policy, (self.guests[0],) * (MAX_MACHINES + 1)),
        ):
            with self.assertRaises(EvidenceError):
                native_workload_profile(policy, guests)

    def test_rejects_invalid_policy_versions_firmware_and_aggregate_limits(self):
        firmware = self.profile["firmware"]
        for key, bad in (
            ("qemu_version", (10, 2, 1)), ("qemu_version", [10, 2, True]), ("qemu_version", [11, 0, 1]),
            ("qemu_version", [10, 2]), ("executable_sha256", "A" * 64), ("firmware", None),
            ("firmware", {}), ("firmware", firmware | {"bios-256k.bin": "not-a-digest"}),
            ("firmware", firmware | {"other.bin": "a" * 64}), ("max_vcpus", 3), ("max_memory_mib", 2047),
            ("max_vcpus", 10**10), ("max_memory_mib", 10**10), ("serial_limit_bytes", True),
            ("serial_limit_bytes", 0), ("serial_limit_bytes", 10**10), ("uid", 1000),
        ):
            with self.subTest(key=key, bad=bad), self.assertRaises(EvidenceError):
                validate_workload_profile(self.profile | {key: bad}, guest_count=4)
        for count in (True, 0, 3, 5, MAX_MACHINES + 1):
            with self.subTest(count=count), self.assertRaises(EvidenceError):
                validate_workload_profile(self.profile, guest_count=count)

    def test_rejects_invalid_guest_profiles_and_unreviewed_commands(self):
        domain, other, *_ = self.roster
        for key, bad in (
            ("vcpus", True), ("vcpus", 0), ("vcpus", 3), ("memory_mib", 127), ("memory_mib", 3073),
            ("memory_mib", 512.0), ("pci_slot", 0), ("pci_slot", 31), ("kernel_sha256", "F" * 64),
            ("initrd_sha256", self.profile["guests"][other]["initrd_sha256"]), ("kernel_cmdline_sha256", "a" * 64),
            ("kernel_cmdline_sha256", sha256(ISOLATION_PROBE_KERNEL_COMMAND_LINE.encode("ascii")).hexdigest()),
            ("console", "/private/test"),
        ):
            profile = deepcopy(self.profile)
            profile["guests"][domain][key] = bad
            with self.subTest(key=key, bad=bad), self.assertRaises(EvidenceError):
                validate_workload_profile(profile, guest_count=4)

    def test_requires_canonical_non_nil_guest_ids(self):
        first, *_ = self.roster
        for domain in ("not-a-uuid", "00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000ABC"):
            profile = deepcopy(self.profile)
            profile["guests"][domain] = profile["guests"].pop(first)
            with self.subTest(domain=domain), self.assertRaises(EvidenceError):
                validate_workload_profile(profile, guest_count=4)

    def test_requires_exact_domains_and_udp_command(self):
        first, *_ = self.roster
        roster = self.roster.copy()
        roster["00000000-0000-0000-0000-000000000123"] = roster.pop(first)
        with self.assertRaises(EvidenceError):
            verify_workload_profile_roster(self.profile, roster)
        for row in self.profile["guests"].values():
            row["kernel_cmdline_sha256"] = sha256(ISOLATION_PROBE_KERNEL_COMMAND_LINE.encode("ascii")).hexdigest()
        with self.assertRaises(EvidenceError):
            verify_workload_profile_roster(self.profile, self.roster)

    def test_isolation_requires_image_receipt_for_each_original_domain(self):
        groups, _ = original_observations()
        roles = tuple(guest for group in groups for guest in group.guests)
        profile = native_workload_profile(self.policy, tuple(role.guest for role in roles))
        roster = {role.member.domain_uuid: role.image.archive_sha256 for role in roles}
        self.assertEqual(verify_workload_profile_roster(profile, roster), profile)
        left, right, *_ = roster
        for overrides in ({left: None}, {left: roster[right], right: roster[left]}):
            with self.assertRaises(EvidenceError):
                verify_workload_profile_roster(profile, roster | overrides)
