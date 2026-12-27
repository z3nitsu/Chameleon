# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI checks for offline copies of synthetic Windows disk, firmware and TPM state."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
from stat import S_IMODE
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence_manifest import canonical_json
from test_windows_deployment import VARS, invoke, plan_args
from test_windows_gpt import disk as gpt_disk


DEPLOY = ("--deployment-sha256", "a" * 64)
SNAP = "--snapshot-sha256"
FILES = {"disk.raw": bytes(range(256)) * 2, "uefi-vars.fd": b"private-vars", "tpm2-00.permall": b"private-tpm"}


class SnapshotCLI(unittest.TestCase):
    def invoke(self, *args, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["windows", *map(str, args)])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected)
        self.assertNotIn("private-", out.getvalue() + err.getvalue())
        if expected:
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue())
            for arg in args:
                if isinstance(arg, str) and len(arg) == 64:
                    self.assertNotIn(arg, err.getvalue())
            if expected == 1:
                self.assertIs(json.loads(err.getvalue())["ok"], False)
            return
        self.assertEqual(err.getvalue(), "")
        result = json.loads(out.getvalue())
        self.assertIs(result["ok"], True)
        self.assertIs(result["execution_allowed"], False)
        self.assertIs(result["guest_started"], False)
        self.assertEqual(result["files"], {
            name: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()} for name, raw in FILES.items()
        })
        self.assertRegex(result["snapshot_sha256"], r"^[0-9a-f]{64}\Z")
        return result["snapshot_sha256"]

    def reject(self, *args):
        self.invoke(*args, expected=1)


class SnapshotParserTests(SnapshotCLI):
    def test_state_options_are_private_unique_and_action_specific(self):
        inspect = ["inspect-state", "/private-source"]
        plan = ["--deployment", "/private-plan"]
        required = ["--require-state-sha256", "private-pin"]
        self.invoke(*inspect, *DEPLOY, expected=2)
        self.invoke(*inspect, *plan, expected=2)
        for extra in (plan, DEPLOY, required, ["--inspect-gpt"] * 2, ["--restored"], [SNAP, "private-pin"]):
            self.invoke(*inspect, *plan, *DEPLOY, *extra, expected=2)
        capture = ["capture-snapshot", "/private-source", "/private-cold", *plan, *DEPLOY]
        self.invoke(*capture, *required, *required, expected=2)
        self.invoke(*capture, "--require-state", "private-pin", expected=2)
        self.invoke(*capture, "--require-state-sha256", expected=2)
        for command in (["verify-snapshot", "/private-cold"], ["restore-snapshot", "/private-cold", "/private-copy"]):
            self.invoke(*command, *plan, *DEPLOY, SNAP, "a" * 64, *required, expected=2)
        for args in (required, ["--require-state-sha256=private-pin"]):
            err = StringIO()
            with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                main(args)
            self.assertEqual(raised.exception.code, 2)
            self.assertNotIn("private-", err.getvalue())
        self.reject(*capture, *required)
        with patch.object(sys, "platform", "win32"):
            self.reject(*inspect, *plan, *DEPLOY, "--inspect-gpt")

    def test_required_unique_unabbreviated_options_and_private_failures(self):
        for action in ("capture-snapshot", "restore-snapshot", "verify-snapshot"):
            base = [action, "/private-source"]
            if action != "verify-snapshot":
                base.append("/private-destination")
            options = [*DEPLOY]
            if action != "capture-snapshot":
                options.extend((SNAP, "b" * 64))
            with self.subTest(action=action):
                for i in range(0, len(options), 2):
                    self.invoke(*base, *options[:i], *options[i + 2:], expected=2)
                    self.invoke(*base, *options, *options[i:i + 2], expected=2)
                    self.invoke(*base, *options[:i], options[i][:-1], *options[i + 1:], expected=2)
                self.invoke(*base, *options, "private-extra", expected=2)
                self.invoke(*base, *options, "--deployment", "/private-plan", "--deployment", "/private-other", expected=2)
                self.invoke(*base, *options, "--deploy", "/private-plan", expected=2)
                for flag in ("--restored", "--inspect-gpt"):
                    flags = [flag] * (2 if action == "verify-snapshot" else 1)
                    self.invoke(*base, *options, *flags, expected=2)
                with patch.object(sys, "platform", "win32"):
                    self.reject(*base, *options)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class DeploymentSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-bound-"))).resolve()
        self.state, self.cold, self.copy = (self.root / name for name in ("state", "cold", "copy"))
        self.state.mkdir(mode=0o700)
        self.size = len(gpt_disk())
        self.plan = self.root / "private-plan.json"
        self.receipt = invoke(*plan_args(self.root, self.size))
        self.plan.write_bytes(canonical_json(self.receipt))
        self.plan.chmod(0o600)
        self.pin = self.receipt["deployment_sha256"]
        self.binding = ["--deployment", self.plan, "--deployment-sha256", self.pin]
        for name, raw in FILES.items():
            path = self.state / name
            path.write_bytes(b"z" * len(VARS) if name == "uefi-vars.fd" else raw)
            path.chmod(0o600)
        os.truncate(self.state / "disk.raw", self.size)
        self.capture = ["capture-snapshot", self.state, self.cold, *self.binding]
        self.inspect = ["inspect-state", self.state, *self.binding]

    def test_inspect_state_without_copy_then_capture_the_reviewed_bytes(self):
        (self.state / "disk.raw").write_bytes(gpt_disk())
        (self.state / ".lock").touch(mode=0o600)
        before = set(self.root.iterdir())
        with patch("chameleon.windows_snapshot._publish") as publish, patch("chameleon.windows_snapshot._copy") as copy:
            result = invoke(*self.inspect)
            checked = invoke(*self.inspect, "--inspect-gpt")
            publish.assert_not_called()
            copy.assert_not_called()
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertEqual(result["action"], "inspect-state")
        self.assertEqual(result["deployment_sha256"], self.pin)
        self.assertIs(result["snapshot_created"], False)
        self.assertNotIn("snapshot_sha256", result)
        self.assertNotIn("gpt", result)
        self.assertEqual(set(result["files"]), set(FILES))
        self.assertEqual(checked["state_sha256"], result["state_sha256"])
        self.assertEqual(checked["gpt"]["disk_sha256"], result["files"]["disk.raw"]["sha256"])
        sealed = invoke(*self.capture, "--require-state-sha256", result["state_sha256"])
        self.assertEqual(sealed["schema_version"], 2)
        self.assertEqual(sealed["required_state_sha256"], result["state_sha256"])
        self.assertEqual(sealed["snapshot_sha256"], result["state_sha256"])
        self.assertEqual(sealed["files"], result["files"])
        self.assertEqual({path.name for path in self.cold.iterdir()}, set(FILES))

    def test_changed_state_or_missing_plan_refused_before_publication(self):
        pin = invoke(*self.inspect)["state_sha256"]
        required = ["--require-state-sha256", pin]
        with patch("chameleon.windows_snapshot._publish") as publish:
            invoke("capture-snapshot", self.state, self.cold, *self.binding[2:], *required, expected=1)
            invoke(*self.capture, "--require-state-sha256", "private-pin", expected=1)
            for name in FILES:
                with self.subTest(file=name):
                    path = self.state / name
                    raw = path.read_bytes()
                    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
                    invoke(*self.capture, *required, expected=1)
                    path.write_bytes(raw)
            publish.assert_not_called()
        self.assertFalse(self.cold.exists())

    def test_state_digest_covers_the_deployment_even_with_identical_files(self):
        pin = invoke(*self.inspect)["state_sha256"]
        inputs = self.root / "other"
        inputs.mkdir(mode=0o700)
        args = plan_args(inputs, self.size)
        args[args.index("--vm-uuid") + 1] = "12345678-1234-4234-8234-987654321abc"
        other = invoke(*args)
        alternate = self.root / "private-alternate.json"
        alternate.write_bytes(canonical_json(other))
        alternate.chmod(0o600)
        binding = ["--deployment", alternate, "--deployment-sha256", other["deployment_sha256"]]
        self.assertNotEqual(invoke("inspect-state", self.state, *binding)["state_sha256"], pin)
        invoke("capture-snapshot", self.state, self.cold, *binding, "--require-state-sha256", pin, expected=1)
        self.assertFalse(self.cold.exists())

    def test_inspection_requires_unclaimed_private_writable_state(self):
        invoke(*self.inspect[:-1], "0" * 64, expected=1)
        invoke(*self.inspect, "--inspect-gpt", expected=1)
        tpm = self.state / "tpm2-00.permall"
        tpm.chmod(0o400)
        invoke(*self.inspect, expected=1)
        tpm.chmod(0o600)
        lock = self.state / ".lock"
        lock.write_bytes(b"private-lock")
        lock.chmod(0o600)
        invoke(*self.inspect, expected=1)
        lock.write_bytes(b"")
        (self.state / ".chameleon-restore.json").touch(mode=0o400)
        invoke(*self.inspect, expected=1)

    def test_gpt_is_optional_and_bound_to_verified_disk_and_plan(self):
        (self.state / "disk.raw").write_bytes(gpt_disk())
        sealed = invoke(*self.capture)
        args = [*self.binding, SNAP, sealed["snapshot_sha256"]]
        verify = ["verify-snapshot", self.cold, *args]
        self.assertNotIn("gpt", invoke(*verify))
        checked = invoke(*verify, "--inspect-gpt")
        self.assertEqual(checked["snapshot_sha256"], sealed["snapshot_sha256"])
        self.assertEqual(checked["gpt"]["sector_bytes"], 512)
        self.assertEqual(checked["gpt"]["disk_sha256"], sealed["files"]["disk.raw"]["sha256"])
        self.assertEqual([part["index"] for part in checked["gpt"]["partitions"]], [1, 128])
        invoke("restore-snapshot", self.cold, self.copy, *args)
        restored = invoke("verify-snapshot", self.copy, *args, "--restored", "--inspect-gpt")
        self.assertEqual(restored["gpt"], checked["gpt"])
        with patch("chameleon.windows_gpt.inspect_gpt") as inspect:
            invoke(*verify[:-1], "0" * 64, "--inspect-gpt", expected=1)
            inspect.assert_not_called()

    def test_gpt_rejects_a_freshly_pinned_blank_or_corrupt_disk(self):
        corrupt = gpt_disk()
        corrupt[-512 + 16] ^= 1
        for name, data in (("blank", bytes(self.size)), ("damaged", corrupt)):
            with self.subTest(disk=name):
                (self.state / "disk.raw").write_bytes(data)
                cold = self.root / name
                pin = invoke("capture-snapshot", self.state, cold, *self.binding)["snapshot_sha256"]
                args = ["verify-snapshot", cold, *self.binding, SNAP, pin]
                invoke(*args)
                invoke(*args, "--inspect-gpt", expected=1)

    def test_gpt_rechecks_identity_after_reading_the_held_descriptor(self):
        (self.state / "disk.raw").write_bytes(gpt_disk())
        pin = invoke(*self.capture)["snapshot_sha256"]
        path = self.cold / "disk.raw"

        def replace(fd, size):
            self.assertTrue(os.path.samestat(os.fstat(fd), path.stat()))
            path.rename(self.root / "original")
            path.write_bytes(gpt_disk())
            path.chmod(0o400)
            return []

        with patch("chameleon.windows_gpt.inspect_gpt", side_effect=replace) as inspect:
            invoke("verify-snapshot", self.cold, *self.binding, SNAP, pin, "--inspect-gpt", expected=1)
            inspect.assert_called_once()

    def test_plan_checked_capture_restore_and_independent_manifest_digest(self):
        sealed = invoke(*self.capture)
        self.assertEqual(sealed["schema_version"], 2)
        expected = {"schema_version": 2, "kind": "windows-cold-snapshot", "deployment_sha256": self.pin,
                    "files": {name: {"bytes": (self.state / name).stat().st_size,
                                     "sha256": sha256((self.state / name).read_bytes()).hexdigest()} for name in FILES}}
        digest = sha256(canonical_json(expected)).hexdigest()
        self.assertEqual(sealed["snapshot_sha256"], digest)
        args = [*self.binding, SNAP, digest]
        invoke("verify-snapshot", self.cold, *args)
        invoke("restore-snapshot", self.cold, self.copy, *args)
        invoke("verify-snapshot", self.copy, "--restored", *args)
        for name in FILES:
            self.assertEqual((self.copy / name).read_bytes(), (self.state / name).read_bytes())
        self.assertNotEqual((self.copy / "uefi-vars.fd").read_bytes(), VARS)
        (self.copy / "uefi-vars.fd").write_bytes(VARS)
        invoke("verify-snapshot", self.copy, "--restored", *args, expected=1)
        invoke("verify-snapshot", self.cold, *args)

    def test_legacy_and_plan_checked_snapshots_are_not_interchangeable(self):
        pin = invoke(*self.capture)["snapshot_sha256"]
        legacy = self.root / "legacy"
        opaque = self.binding[2:]
        old = invoke("capture-snapshot", self.state, legacy, *opaque)
        self.assertEqual(old["schema_version"], 1)
        self.assertNotEqual(old["snapshot_sha256"], pin)
        for directory, binding, wrong_mode in ((self.cold, opaque, pin), (legacy, self.binding, old["snapshot_sha256"])):
            with self.subTest(directory=directory.name):
                invoke("verify-snapshot", directory, *binding, SNAP, wrong_mode, expected=1)
                invoke("restore-snapshot", directory, self.copy, *binding, SNAP, wrong_mode, expected=1)
                self.assertFalse(self.copy.exists())
        invoke("verify-snapshot", legacy, *opaque, SNAP, old["snapshot_sha256"])
        invoke("verify-snapshot", legacy, *opaque, SNAP, old["snapshot_sha256"], "--inspect-gpt", expected=1)

    def test_wrong_geometry_refused_before_disk_read_or_staging(self):
        for name, length in (("disk.raw", self.size - 512), ("disk.raw", self.size + 512),
                             ("uefi-vars.fd", len(VARS) + 1)):
            path = self.state / name
            old_size = path.stat().st_size
            with self.subTest(name=name, length=length), patch("chameleon.windows_snapshot._File.digest") as read:
                os.truncate(path, length)
                invoke(*self.capture, expected=1)
                read.assert_not_called()
                self.assertFalse(self.cold.exists())
                self.assertEqual(list(self.root.glob(".chameleon-cold-*")), [])
            os.truncate(path, old_size)

    def test_rejects_changed_identity_and_invalid_restored_dimensions(self):
        digest = invoke(*self.capture)["snapshot_sha256"]
        args = [*self.binding, SNAP, digest]
        invoke("restore-snapshot", self.cold, self.copy, *args)
        os.truncate(self.copy / "disk.raw", self.size + 512)
        with patch("chameleon.windows_snapshot._File.digest") as read:
            invoke("verify-snapshot", self.copy, "--restored", *args, expected=1)
            read.assert_not_called()
        changed = self.receipt["deployment"] | {"vm_uuid": "12345678-1234-4234-8234-123456789ade"}
        other = sha256(canonical_json(changed)).hexdigest()
        self.plan.write_bytes(canonical_json(self.receipt | {"deployment": changed, "deployment_sha256": other}))
        for pin in (self.pin, other):
            target = self.root / "another"
            invoke("restore-snapshot", self.cold, target, "--deployment", self.plan,
                   "--deployment-sha256", pin, SNAP, digest, expected=1)
            self.assertFalse(target.exists())


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class SnapshotFileTests(SnapshotCLI):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-snapshot-"))).resolve()
        self.source = self.root / "source"
        self.snapshot = self.root / "snapshot"
        self.restore = self.root / "restore"
        self.source.mkdir(mode=0o700)
        for name, raw in FILES.items():
            path = self.source / name
            path.write_bytes(raw)
            path.chmod(0o600)
        self.capture = ("capture-snapshot", self.source, self.snapshot, *DEPLOY)

    def check_files(self, directory, mode):
        self.assertEqual(S_IMODE(directory.stat().st_mode), 0o700)
        self.assertEqual({p.name for p in directory.iterdir()}, FILES.keys())
        for name, raw in FILES.items():
            path = directory / name
            self.assertFalse(path.is_symlink())
            self.assertEqual((S_IMODE(path.stat().st_mode), path.stat().st_nlink, path.read_bytes()), (mode, 1, raw))

    def test_round_trip_independent_copies_and_mode_specific_verification(self):
        lock = self.source / ".lock"
        lock.touch(mode=0o600)
        digest = self.invoke(*self.capture)
        pins = (*DEPLOY, SNAP, digest)
        self.assertEqual(lock.read_bytes(), b"")
        self.check_files(self.snapshot, 0o400)
        self.assertEqual(self.invoke("verify-snapshot", self.snapshot, *pins), digest)
        self.reject("verify-snapshot", self.snapshot, *pins, "--restored")
        (self.source / "disk.raw").write_bytes(bytes(512))
        for dest in (self.restore, self.root / "second"):
            self.assertEqual(self.invoke("restore-snapshot", self.snapshot, dest, *pins), digest)
            self.check_files(dest, 0o600)
            self.assertEqual(self.invoke("verify-snapshot", dest, *pins, "--restored"), digest)
            self.reject("verify-snapshot", dest, *pins)
            (dest / "uefi-vars.fd").write_bytes(b"changed-vars")
            self.reject("verify-snapshot", dest, *pins, "--restored")
        self.check_files(self.snapshot, 0o400)

    def test_capture_refuses_root_or_unsupported_platform_with_valid_source(self):
        with patch.object(os, "geteuid", return_value=0):
            self.reject(*self.capture)
        with patch.object(sys, "platform", "win32"):
            self.reject(*self.capture)
        self.assertFalse(self.snapshot.exists())

    def test_restore_and_verify_require_both_pins_and_intact_files(self):
        digest = self.invoke(*self.capture)
        restore = ("restore-snapshot", self.snapshot, self.restore)
        verify = ("verify-snapshot", self.snapshot)
        for deployment, pin in (("b" * 64, digest), (DEPLOY[1], "c" * 64), (DEPLOY[1], digest.upper())):
            for command in (restore, verify):
                self.reject(*command, DEPLOY[0], deployment, SNAP, pin)
                self.assertFalse(self.restore.exists())
        pins = (*DEPLOY, SNAP, digest)
        lock = self.snapshot / ".lock"
        lock.touch(mode=0o600)
        self.reject(*verify, *pins)
        lock.unlink()
        tpm = self.snapshot / "tpm2-00.permall"
        tpm.chmod(0o600)
        tpm.write_bytes(b"changed-tpm")
        tpm.chmod(0o400)
        self.reject(*verify, *pins)
        self.reject(*restore, *pins)
        self.assertFalse(self.restore.exists())

    def test_existing_destinations_are_never_replaced(self):
        digest = self.invoke(*self.capture)
        self.reject(*self.capture)
        self.check_files(self.snapshot, 0o400)
        self.restore.mkdir(mode=0o700)
        self.reject("restore-snapshot", self.snapshot, self.restore, *DEPLOY, SNAP, digest)
        self.assertEqual(list(self.restore.iterdir()), [])

    def test_capture_requires_exact_names_sizes_modes_and_private_regular_files(self):
        def refused():
            self.reject(*self.capture)
            self.assertFalse(self.snapshot.exists())

        self.reject(*self.capture[:-1], "private-bad-pin")
        self.reject("capture-snapshot", f"{self.source}/.", self.snapshot, *DEPLOY)
        self.source.chmod(0o750)
        refused()
        self.source.chmod(0o700)
        for name, raw in FILES.items():
            with self.subTest(name=name):
                path = self.source / name
                path.write_bytes(b"x" if name == "disk.raw" else b"")
                refused()
                path.write_bytes(raw)
                path.chmod(0o640)
                refused()
                path.chmod(0o600)
        for name in ("private-extra", ".lock"):
            path = self.source / name
            path.write_bytes(b"private-content")
            path.chmod(0o600)
            refused()
            if name == ".lock":
                path.write_bytes(b"")
                path.chmod(0o640)
                refused()
            path.unlink()
        disk = self.source / "disk.raw"
        outside = disk.rename(self.root / "original")
        refused()
        disk.symlink_to(outside)
        refused()
        disk.unlink()
        disk.hardlink_to(outside)
        refused()
