# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the independent argv reconstruction against the paused guard contract."""

from hashlib import sha256
from pathlib import Path
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

from chameleon.controller import Budget, ContainmentRejected
from chameleon.qemu_executable import PinnedQemuExecutable, QemuExecutableFacts
from chameleon.windows_deployment import _Machine
from chameleon.windows_installer import RestoredProfile
from chameleon.windows_paused_inspection import _inspection_children
from chameleon.windows_provider import PinnedWindowsProvider, WindowsProviderPins
from chameleon.windows_supervision import _Process, _check_commands
from chameleon.windows_supervisor_arguments import SupervisorCommands, intent_digests, provider_arguments
from test_windows_installer import profile
from test_windows_provider import PROVIDER_SHA256, QEMU, TPM


PINS = WindowsProviderPins(QEMU, TPM)


def deployment():
    p = profile()
    return _Machine(p.vm_uuid, p.machine, p.vcpus, p.memory_mib, p.disk_bytes).receipt({
        "media": {"bytes": p.media_bytes, "sha256": "a" * 64},
        "uefi_code": {"bytes": p.code_bytes, "sha256": "b" * 64},
        "uefi_vars": {"bytes": p.vars_bytes, "sha256": "c" * 64},
    })["deployment"]


def commands(plan, slots):
    monitor, link, code, variables, disk, control, state = slots
    machine = RestoredProfile._from_plan(
        plan, monitor_fd=monitor, tpm_fd=link, code_fd=code, vars_fd=variables, disk_fd=disk,
    )
    children = _inspection_children(machine, state, control, None)
    return {
        child.role: b"".join(word.encode("ascii") + b"\0" for word in (pin[0], *child.arguments))
        for child, pin in zip(children, (PINS.qemu, PINS.swtpm), strict=True)
    }


class WindowsSupervisorArgumentTests(unittest.TestCase):
    def setUp(self):
        self.plan = deployment()
        self.argv = commands(self.plan, range(41, 48))

    def reject(self, role, value):
        with self.assertRaises(ContainmentRejected):
            provider_arguments(self.plan, PINS, **(self.argv | {role: value}))

    def change(self, role, old, new):
        self.assertEqual(self.argv[role].count(old), 1)
        self.reject(role, self.argv[role].replace(old, new))

    def test_only_guard_arguments_contribute_to_the_two_digests(self):
        for argv in (self.argv, commands(self.plan, (94, 175, 3, 4, 310, 9, 8))):
            with self.subTest(descriptors=argv["swtpm"]):
                expected = {name: sha256(raw.partition(b"\0")[2]).hexdigest() for name, raw in argv.items()}
                self.assertEqual(provider_arguments(self.plan, PINS, **argv), expected)

    def test_full_executable_paths_and_exact_nul_framing(self):
        for role, raw in self.argv.items():
            path, _, args = raw.partition(b"\0")
            for changed in (
                b"", raw[:-1], raw + b"\0", raw + b"extra\0", args, path + b"\0\0" + args,
                b"/opt/" + path.rsplit(b"/", 1)[1] + b"\0" + args, path + b".old\0" + args,
                path + b"\0\xff" + args, raw.replace(b"\0", b" "),
            ):
                with self.subTest(role=role, prefix=changed[:45], length=len(changed)):
                    self.reject(role, changed)

    def test_hardware_order_and_provider_modes_must_match_the_deployment(self):
        for old, new in (
            (b"-S\0-nodefaults", b"-nodefaults\0-S"), (b"-S\0", b""),
            (self.plan["machine"].encode(), b"pc-q35-11.0"),
            (self.plan["vm_uuid"].encode(), b"22345678-1234-4234-8234-123456789abc"),
            (b"-m\0" + str(self.plan["memory_mib"]).encode(), b"-m\0" + b"8192"),
            (b"usb=off", b"usb=on"), (b"readonly=on", b"readonly=off"),
            (b"-nic\0none", b"-nic\0user"), (b"spawn=deny", b"spawn=allow"),
        ):
            with self.subTest(qemu=old):
                self.change("qemu", old, new)
        self.reject("qemu", self.argv["qemu"] + b"-device\0virtio-net-pci\0")
        for old, new in (
            (b"socket\0--tpm2", b"--tpm2\0socket"), (b"mode=0600,lock", b"mode=0600"),
            (b",terminate", b""), (b"not-need-init", b"startup-clear"),
        ):
            with self.subTest(swtpm=old):
                self.change("swtpm", old, new)

    def test_every_descriptor_is_canonical_bounded_and_distinct_across_roles(self):
        for slot, prefix in enumerate((b"fd=", b"fd=", b"fd/", b"fd/", b"fd/", b"clientfd=", b"fd/"), 41):
            role = "qemu" if slot <= 45 else "swtpm"
            old = prefix + str(slot).encode()
            alias = b"47" if slot == 41 else b"41"
            for value in (b"", b"0", b"1", b"2", b"-3", b"+51", b"051", b" 51", b"2147483648", b"9" * 64, alias):
                with self.subTest(slot=slot, replacement=value):
                    self.change(role, old, prefix + value)
        self.change("swtpm", b"clientfd=46", b"clientfd=47")


class SupervisedCommandTests(unittest.TestCase):
    def setUp(self):
        def pin(fd, entry, size):
            facts = QemuExecutableFacts(*entry, 5, fd, size, 0, 0, 0o755, 1, 2)
            return PinnedQemuExecutable(fd, facts, Mock())

        self.pair = PinnedWindowsProvider(pin(10, QEMU, 101), pin(11, TPM, 73))
        self.policy = SupervisorCommands(Path("deployment.json"), "a" * 64, self.pair,
                                         pin(12, ("/usr/bin/python3.14", "e" * 64), 107))
        self.providers = (_Process(17, 20, 21, 40), _Process(18, 30, 31, 39))
        self.budget = Budget("provider-arguments", monotonic() + 5)
        self.plan = deployment()

    def test_claim_must_match_the_independent_machine_and_pinned_images(self):
        with patch("chameleon.windows_supervisor_arguments.read_deployment",
                   return_value={"deployment": self.plan}) as read:
            machine = self.plan["vm_uuid"]
            for digest, vm, provider in (("b" * 64, machine, PROVIDER_SHA256),
                                         ("a" * 64, machine, "e" * 64), ("a" * 64, "other", PROVIDER_SHA256)):
                with self.subTest(vm=vm, provider=provider), self.assertRaises(ContainmentRejected):
                    self.policy.load(digest, vm, provider)
            self.assertEqual(self.policy.load("a" * 64, machine, PROVIDER_SHA256), self.plan)
            read.assert_called_with(self.policy.deployment, self.policy.deployment_sha256)

    def test_both_images_and_intents_are_required_even_when_the_guard_digests_are_consistent(self):
        argv = commands(self.plan, range(41, 48))
        with (
            patch("chameleon.windows_supervision._read_generation_argv") as read,
            patch("chameleon.windows_supervision._recheck_qemu_executable") as image,
        ):
            def check(raw, expected):
                read.side_effect = [raw["qemu"], raw["swtpm"]]
                _check_commands(self.providers, expected, self.policy, self.plan, self.budget)

            pins = intent_digests(**argv)
            check(argv, pins)
            self.assertEqual(read.call_args_list, [call(21, 17, 40), call(31, 18, 39)])
            self.assertEqual(image.call_args_list, [
                call(21, self.pair.qemu.facts, self.budget), call(31, self.pair.swtpm.facts, self.budget),
            ])
            with self.assertRaises(ContainmentRejected):
                check(argv, pins | {"swtpm": "b" * 64})
            changed = argv | {"qemu": argv["qemu"].replace(b"-nic\0none", b"-nic\0user")}
            with self.assertRaises(ContainmentRejected):
                check(changed, intent_digests(**changed))
            image.side_effect = PermissionError
            with self.assertRaises(PermissionError):
                check(argv, pins)

    def test_validated_layout_keeps_every_slot_in_its_assigned_role(self):
        slots = (34, 20, 41, 16, 58, 9, 7)
        argv = commands(self.plan, slots)
        with (
            patch("chameleon.windows_supervision._read_generation_argv", side_effect=list(argv.values())),
            patch("chameleon.windows_supervision._recheck_qemu_executable"),
        ):
            layout = _check_commands(self.providers, intent_digests(**argv), self.policy, self.plan, self.budget)
        profile = layout.profile
        self.assertEqual((profile.monitor_fd, profile.tpm_fd, profile.code_fd, profile.vars_fd,
                          profile.disk_fd, layout.control_fd, layout.state_fd), slots)
