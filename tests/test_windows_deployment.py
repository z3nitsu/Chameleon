# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline Windows deployment receipts from three synthetic, independently pinned files."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence_manifest import canonical_json


VARS = b"private-vars"
INPUTS = {"media": b"private-media", "uefi_code": b"private-code", "uefi_vars": VARS}
VM_UUID = "12345678-1234-4234-8234-123456789abc"
MACHINE = "pc-q35-10.2"
MAX_DISK = 256 * 1024**3


def invoke(*args, expected=0):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(["windows", *map(str, args)])
        except SystemExit as exc:
            code = exc.code
    check = unittest.TestCase()
    check.assertEqual(code, expected)
    check.assertNotIn("private-", out.getvalue() + err.getvalue())
    if expected:
        check.assertEqual(out.getvalue(), "")
        check.assertTrue(err.getvalue())
        for arg in args:
            if len(str(arg)) == 64:
                check.assertNotIn(str(arg), err.getvalue())
        if expected == 1:
            check.assertIs(json.loads(err.getvalue())["ok"], False)
        return None
    check.assertEqual(err.getvalue(), "")
    result = json.loads(out.getvalue())
    check.assertIs(result["ok"], True)
    check.assertIs(result["execution_allowed"], False)
    check.assertIs(result["guest_started"], False)
    return result


def plan_args(root, disk_bytes=1048576):
    args = ["plan-deployment", "--vm-uuid", VM_UUID, "--machine", MACHINE, "--vcpus", "2",
            "--memory-mib", "4096", "--disk-bytes", str(disk_bytes)]
    for name, data in INPUTS.items():
        path = root / name
        path.write_bytes(data)
        path.chmod(0o400)
        args.extend(("--" + name.replace("_", "-"), str(path), sha256(data).hexdigest()))
    return args


def verify_args(root, receipt, pin):
    return ["verify-deployment", "--deployment", str(receipt), "--deployment-sha256", pin,
            "--media", str(root / "media"), "--uefi-code", str(root / "uefi_code"),
            "--uefi-vars", str(root / "uefi_vars")]


def replace(args, flag, value):
    changed = args.copy()
    changed[args.index(flag) + 1] = str(value)
    return changed


class DeploymentSyntaxTests(unittest.TestCase):
    def test_misplaced_identity_flags_never_echo_their_values(self):
        for flag in ("--deployment", "--deployment-sha256", "--snapshot-sha256", "--vm-uuid", "--run-id",
                     "--trial-files", "--trial-sha256", "--experiment-id"):
            value = "private-identity"
            for args in ([flag, value], [f"{flag}={value}"]):
                err = StringIO()
                with self.subTest(args=args), redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                    main(args)
                self.assertEqual(raised.exception.code, 2)
                self.assertNotIn(value, err.getvalue())

    def test_required_unique_unabbreviated_flags_and_private_failures(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="private-plan-"))).resolve()
        plan = plan_args(root)
        # Permit cleanup of synthetic read-only files on Windows.
        for name in INPUTS:
            (root / name).chmod(0o600)
        for args in (plan, verify_args(root, root / "receipt.json", "a" * 64)):
            indices = [i for i, arg in enumerate(args) if arg.startswith("--")]
            for start, end in zip(indices, indices[1:] + [len(args)]):
                with self.subTest(command=args[0], option=args[start]):
                    invoke(*args[:start], *args[end:], expected=2)
                    invoke(*args, *args[start:end], expected=2)
                    invoke(*args[:start], args[start][:-1], *args[start + 1:], expected=2)
            invoke(*args, "private-extra", expected=2)
            invoke(*args[:-1], expected=2)
            with patch.object(sys, "platform", "win32"):
                invoke(*args, expected=1)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-plan-"))).resolve()
        self.plan = plan_args(self.root)
        self.receipt = self.root / "private-receipt.json"

    def save(self, result):
        self.receipt.write_bytes(canonical_json(result) + b"\n")
        self.receipt.chmod(0o600)
        return verify_args(self.root, self.receipt, result["deployment_sha256"])

    def test_receipt_binds_the_machine_and_file_contents_across_relocation(self):
        result = invoke(*self.plan)
        deployment = result["deployment"]
        self.assertEqual(result["deployment_sha256"], sha256(canonical_json(deployment)).hexdigest())
        expected = {
            "vm_uuid": VM_UUID, "machine": MACHINE, "vcpus": 2, "memory_mib": 4096, "disk_bytes": 1048576,
            "network_interfaces": [], "shared_devices": [], "installation_media_attached": False,
            "architecture": "x86_64", "cpu": "host", "accelerator": "kvm", "firmware": "uefi-pflash",
            "disk": {"format": "raw", "bus": "sata"},
            "tpm": {"backend": "swtpm", "version": "2.0", "device": "tpm-crb"},
            "inputs": {name: {"bytes": len(data), "sha256": sha256(data).hexdigest()} for name, data in INPUTS.items()},
        }
        self.assertEqual({key: deployment[key] for key in expected}, expected)
        self.assertEqual(invoke(*self.save(result)), result)
        other = self.root / "relocated"
        other.mkdir(mode=0o700)
        self.assertEqual(invoke(*plan_args(other)), result)
        self.assertEqual(invoke(*verify_args(other, self.receipt, result["deployment_sha256"])), result)

    def test_machine_identity_and_resource_bounds_affect_the_pin(self):
        original = invoke(*self.plan)["deployment_sha256"]
        for option, accepted, refused in (
            ("--vm-uuid", (VM_UUID.replace("1234", "9876"),), (VM_UUID.upper(), "00000000-0000-0000-0000-000000000000")),
            ("--machine", ("pc-q35-9.0",), ("q35", "pc-q35-0.2", "pc-q35-10", "pc-q35-10.2-extra")),
            ("--vcpus", (1, 64), (0, 65)),
            ("--memory-mib", (256, 262144), (255, 262145)),
            ("--disk-bytes", (512, MAX_DISK), (0, 513, MAX_DISK + 512)),
        ):
            for value in accepted:
                with self.subTest(option=option, accepted=value):
                    changed = invoke(*replace(self.plan, option, value))
                    self.assertEqual(changed["deployment"][option[2:].replace("-", "_")], value)
                    self.assertNotEqual(changed["deployment_sha256"], original)
            for value in refused:
                with self.subTest(option=option, refused=value):
                    invoke(*replace(self.plan, option, value), expected=1)

    def test_verification_requires_an_independent_pin_and_rehashes_each_role(self):
        result = invoke(*self.plan)
        args = self.save(result)
        invoke(*replace(args, "--deployment-sha256", "0" * 64), expected=1)
        swapped = replace(args, "--uefi-vars", self.root / "uefi_code")
        invoke(*replace(swapped, "--uefi-code", self.root / "uefi_vars"), expected=1)
        for name, original in INPUTS.items():
            with self.subTest(name=name):
                path = self.root / name
                path.chmod(0o600)
                changed = b"x" * len(original)
                path.write_bytes(changed)
                path.chmod(0o400)
                invoke(*args, expected=1)
                invoke(*self.plan, expected=1)
                repinned = self.plan.copy()
                repinned[repinned.index(str(path)) + 1] = sha256(changed).hexdigest()
                self.assertNotEqual(invoke(*repinned)["deployment_sha256"], result["deployment_sha256"])
                path.chmod(0o600)
                path.write_bytes(original)
                path.chmod(0o400)

    def test_private_receipt_and_verified_input_sizes(self):
        result = invoke(*self.plan)
        args = self.save(result)
        self.receipt.chmod(0o644)
        invoke(*args, expected=1)
        self.receipt.chmod(0o600)
        link = self.root / "private-link"
        link.symlink_to(self.receipt)
        invoke(*replace(args, "--deployment", link), expected=1)
        result["deployment"]["inputs"]["uefi_vars"]["bytes"] += 1
        result["deployment_sha256"] = sha256(canonical_json(result["deployment"])).hexdigest()
        invoke(*self.save(result), expected=1)

    def test_malformed_or_rehashed_out_of_scope_receipts_are_refused(self):
        result = invoke(*self.plan)
        args = self.save(result)
        for invalid in (b"{", b'{"ok":true,' + canonical_json(result)[1:], canonical_json(result["deployment"])):
            self.receipt.write_bytes(invalid)
            invoke(*args, expected=1)
        for key in ("execution_allowed", "guest_started"):
            invoke(*self.save(result | {key: True}), expected=1)
        for key, value in (("network_interfaces", ["nic"]), ("shared_devices", ["disk"]),
                           ("vcpus", True), ("disk_bytes", 513), ("extra", "private-field"),
                           ("schema_version", 1.0), ("tpm", {"device": "passthrough"}),
                           ("disk", {"format": "qcow2", "bus": "sata"}), ("installation_media_attached", 0)):
            with self.subTest(key=key):
                plan = result["deployment"] | {key: value}
                pin = sha256(canonical_json(plan)).hexdigest()
                invoke(*self.save(result | {"deployment": plan, "deployment_sha256": pin}), expected=1)
