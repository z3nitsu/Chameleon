# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline installation state from a pinned synthetic deployment."""

from hashlib import sha256
import os
from pathlib import Path
from stat import S_IMODE
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import windows_snapshot as cold
from chameleon.evidence_manifest import canonical_json
from test_windows_deployment import INPUTS, VARS, invoke, plan_args, replace, verify_args


DISK_BYTES = 3 * 512


def prepare_args(root, destination, pin):
    return ["prepare-install", str(destination), *verify_args(root, root / "private-receipt.json", pin)[1:]]


class PrepareSyntaxTests(unittest.TestCase):
    def test_private_errors_and_unsupported_platform(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="private-prepare-"))).resolve()
        args = prepare_args(root, root / "state", "a" * 64)
        invoke(args[0], *args[2:], expected=2)
        invoke(*args, "private-extra", expected=2)
        for i in range(2, len(args), 2):
            with self.subTest(option=args[i]):
                invoke(*args[:i], *args[i + 2:], expected=2)
                invoke(*args, *args[i:i + 2], expected=2)
                invoke(*args[:i], args[i][:-1], *args[i + 1:], expected=2)
        with patch.object(sys, "platform", "win32"):
            invoke(*args, expected=1)
        self.assertEqual(list(root.iterdir()), [])


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class PrepareInstallTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-prepare-"))).resolve()
        self.plan = invoke(*plan_args(self.root, disk_bytes=DISK_BYTES))
        self.receipt = self.root / "private-receipt.json"
        self.receipt.write_bytes(canonical_json(self.plan) + b"\n")
        self.receipt.chmod(0o600)
        self.parent = self.root / "output"
        self.parent.mkdir(mode=0o700)
        self.dest = self.parent / "state"
        self.args = prepare_args(self.root, self.dest, self.plan["deployment_sha256"])

    def refuse_before_creation(self, args):
        before = self.parent.stat().st_mtime_ns
        invoke(*args, expected=1)
        self.assertEqual(list(self.parent.iterdir()), [])
        self.assertEqual(self.parent.stat().st_mtime_ns, before)

    def test_exact_blank_disk_and_independent_writable_variable_copies_without_tpm(self):
        files = {"disk.raw": bytes(DISK_BYTES), "uefi-vars.fd": VARS}
        expected = {name: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()} for name, raw in files.items()}
        for dest in (self.dest, self.parent / "second"):
            result = invoke(*prepare_args(self.root, dest, self.plan["deployment_sha256"]))
            self.assertEqual(result["deployment_sha256"], self.plan["deployment_sha256"])
            self.assertIs(result["tpm_initialized"], False)
            self.assertEqual(result["files"], expected)
            self.assertFalse(dest.is_symlink())
            self.assertEqual(S_IMODE(dest.stat().st_mode), 0o700)
            self.assertEqual({p.name for p in dest.iterdir()}, files.keys())
            for name, raw in files.items():
                path = dest / name
                self.assertFalse(path.is_symlink())
                self.assertEqual((S_IMODE(path.stat().st_mode), path.stat().st_nlink), (0o600, 1))
                self.assertEqual(path.read_bytes(), raw)
            (dest / "uefi-vars.fd").write_bytes(dest.name.encode())
            (dest / "disk.raw").write_bytes(dest.name.encode())
        self.assertEqual((self.dest / "uefi-vars.fd").read_bytes(), b"state")
        self.assertEqual((self.dest / "disk.raw").read_bytes(), b"state")
        for name, raw in INPUTS.items():
            path = self.root / name
            self.assertEqual((path.read_bytes(), S_IMODE(path.stat().st_mode)), (raw, 0o400))

    def test_rechecks_each_input_even_for_same_length_changes(self):
        for name, raw in INPUTS.items():
            with self.subTest(name=name):
                path = self.root / name
                path.chmod(0o600)
                path.write_bytes(b"x" * len(raw))
                path.chmod(0o400)
                self.refuse_before_creation(self.args)
                path.chmod(0o600)
                path.write_bytes(raw)
                path.chmod(0o400)
        self.refuse_before_creation(replace(self.args, "--uefi-vars", self.root / "uefi_code"))

    def test_wrong_external_pin_and_invalid_receipts_fail_before_allocation(self):
        self.refuse_before_creation(replace(self.args, "--deployment-sha256", "0" * 64))
        for raw in (b"{", canonical_json(self.plan | {"execution_allowed": True})):
            self.receipt.write_bytes(raw)
            self.refuse_before_creation(self.args)

    def test_no_allocation_with_insufficient_space_or_inodes(self):
        for capacity in ((0, 100, 4096), (1024**3, 2, 4096)):
            with self.subTest(capacity=capacity), patch.object(cold, "_available", return_value=capacity):
                self.refuse_before_creation(self.args)

    def test_refuses_template_substitution_while_reading_pinned_descriptor(self):
        with patch.object(os, "pread", return_value=b"x" * len(VARS)):
            self.refuse_before_creation(self.args)

    def test_never_publishes_a_dirty_disk_or_corrupt_template(self):
        truncate = os.ftruncate
        write = os.write

        def dirty(fd, length):
            truncate(fd, length)
            os.pwrite(fd, b"x", length - 1)

        def corrupt(fd, data):
            return write(fd, b"x" * len(data))

        for function, replacement in (("ftruncate", dirty), ("write", corrupt)):
            with self.subTest(fault=function), patch.object(os, function, replacement):
                invoke(*self.args, expected=1)
                self.assertFalse(self.dest.exists())
        self.assertEqual(len(list(self.parent.glob(".chameleon-cold-*"))), 2)
        invoke(*self.args)
        self.assertEqual((self.dest / "disk.raw").read_bytes(), bytes(DISK_BYTES))

    def test_winner_is_preserved_if_another_writer_claims_the_destination(self):
        original = cold.rename_noreplace

        def compete(parent, staging, name):
            os.mkdir(name, mode=0o700, dir_fd=parent)
            (self.dest / "existing").write_bytes(b"keep")
            original(parent, staging, name)

        with patch.object(cold, "rename_noreplace", compete):
            invoke(*self.args, expected=1)
        self.assertEqual(list(self.dest.iterdir()), [self.dest / "existing"])
        self.assertEqual((self.dest / "existing").read_bytes(), b"keep")

    def test_existing_directory_file_and_symlinks_are_never_replaced(self):
        self.dest.mkdir(mode=0o700)
        original = self.dest.stat().st_ino
        invoke(*self.args, expected=1)
        self.assertEqual(self.dest.stat().st_ino, original)
        self.assertEqual(list(self.dest.iterdir()), [])
        existing = self.parent / "existing"
        existing.write_bytes(b"keep")
        link = self.parent / "link"
        link.symlink_to(self.dest, target_is_directory=True)
        dangling = self.parent / "dangling"
        dangling.symlink_to(self.root / "absent")
        for target in (existing, link, dangling):
            invoke(*prepare_args(self.root, target, self.plan["deployment_sha256"]), expected=1)
        self.assertEqual(existing.read_bytes(), b"keep")
        self.assertEqual(link.readlink(), self.dest)
        self.assertEqual(dangling.readlink(), self.root / "absent")
        self.assertFalse(dangling.exists())
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_unsafe_or_symlinked_parent_is_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.parent, target_is_directory=True)
        self.refuse_before_creation(prepare_args(self.root, alias / "state", self.plan["deployment_sha256"]))
        self.parent.chmod(0o770)
        self.refuse_before_creation(self.args)
