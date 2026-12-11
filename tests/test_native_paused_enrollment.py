# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.controller import RecoveryRequired
from chameleon.native_paused_enrollment import native_paused_enrollment_sha256, verify_native_paused_enrollment
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES
from chameleon.qemu_udp_probe_batch_config import _batch_configuration, load_native_udp_probe_batch_config
from chameleon.qemu_udp_peer_batch import udp_paused_enrollment_sha256
from test_qemu_udp_probe_batch_config import _TOPOLOGY, batch_document


class NativePausedEnrollmentTests(unittest.TestCase):
    def setUp(self) -> None:
        topology, self.raw = batch_document()
        self.plans = {Path(_TOPOLOGY): validate_network_environment(topology)}
        self.raw["policy"]["firmware"] = {
            "directory": "/private/udp/firmware",
            "owner_uid": self.raw["policy"]["uid"],
            "files": dict.fromkeys(NATIVE_QEMU_FIRMWARE_FILES, "d" * 64),
        }

    def _digest(self, raw, *, profile="udp-peer-batch", reverse=False):
        config = _batch_configuration(raw, self.plans)
        groups = tuple(
            (pair.environment, tuple(
                (role, enrolled.guest, enrolled.image, enrolled.console)
                for role, enrolled in (("sender", pair.sender), ("receiver", pair.receiver))
            ))
            for pair in config.pairs
        )
        if reverse:
            groups = tuple((environment, roles[::-1]) for environment, roles in reversed(groups))
        return native_paused_enrollment_sha256(
            profile, config.state, policy=config.policy, namespace=config.namespace, groups=groups,
        )

    def test_role_and_instance_order_is_canonical_and_profile_is_distinct(self):
        original = self._digest(self.raw)
        self.assertRegex(original, r"^[0-9a-f]{64}$")
        self.assertEqual(self._digest(self.raw, reverse=True), original)
        self.assertNotEqual(self._digest(self.raw, profile="dns-frontend-study"), original)

    def test_executable_path_preserves_legacy_digest_and_binds_an_alternate(self):
        legacy = "ebda7b95553a9ecfd2de7447e5cc88b6d6829f7c7ee595ef7f277657a5429230"
        self.assertEqual(self._digest(self.raw), legacy)
        self.raw["policy"]["executable_path"] = "/usr/bin/qemu-system-x86_64"
        self.assertEqual(self._digest(self.raw), legacy)
        self.raw["policy"]["executable_path"] = "/usr/libexec/qemu-kvm"
        alternate = self._digest(self.raw)
        self.assertNotEqual(alternate, legacy)
        self.assertEqual(self._digest(self.raw, reverse=True), alternate)
        report = {"version": 2, "enrollment_sha256": alternate}
        self.assertEqual(verify_native_paused_enrollment(report, alternate), "exact-enrollment")
        with self.assertRaises(RecoveryRequired):
            verify_native_paused_enrollment(report, legacy)

    def test_changes_under_the_same_topology_and_roster_change_the_enrollment_digest(self):
        original = self._digest(self.raw)
        for fields, value in (
            (("state", "journal_inode"), 9999),
            (("namespace", "inode"), 9999),
            (("policy", "qemu_version"), [11, 0, 0]),
            (("policy", "firmware", "files", "bios-256k.bin"), "e" * 64),
            (("pairs", 0, "sender", "boot_artifacts", "kernel", "path"),
             self.raw["pairs"][0]["sender"]["boot_artifacts"]["kernel"]["path"] + "-revised"),
            (("pairs", 0, "sender", "image", "runtime_manifest_sha256"), "e" * 64),
            (("pairs", 0, "sender", "console", "identity", "inode"), 9999),
            (("pairs", 0, "sender", "pci_slot"), 9),
        ):
            with self.subTest(fields=fields):
                changed = deepcopy(self.raw)
                row = changed
                for field in fields[:-1]:
                    row = row[field]
                row[fields[-1]] = value
                self.assertNotEqual(self._digest(changed), original)

    def test_retained_legacy_and_exact_verification_levels(self):
        self.assertEqual(verify_native_paused_enrollment({"version": 1}, None), "legacy-plan-only")
        current = {"version": 2, "enrollment_sha256": self._digest(self.raw)}
        self.assertEqual(verify_native_paused_enrollment(current, self._digest(self.raw)), "exact-enrollment")
        for digest in (None, "0" * 64):
            with self.assertRaisesRegex(RecoveryRequired, "exact enrolled native configuration"):
                verify_native_paused_enrollment(current, digest)

    @unittest.skipUnless(sys.platform == "linux", "requires protected Linux file reads")
    def test_cli_refuses_the_previous_digest_after_a_protected_lab_file_changes(self):
        topology, lab = batch_document()
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            config_path = root / "lab.json"
            topology_path = root / "topology.json"
            topology_path.write_text(json.dumps(topology), encoding="utf-8")
            for pair in lab["pairs"]:
                pair["topology"] = str(topology_path)
            config_path.write_text(json.dumps(lab), encoding="utf-8")
            original = load_native_udp_probe_batch_config(config_path)
            digest = udp_paused_enrollment_sha256(
                original.state, original.pairs, policy=original.policy, namespace=original.namespace,
            )
            lab["namespace"]["inode"] += 1
            config_path.write_text(json.dumps(lab), encoding="utf-8")

            for command, extra in (
                ("qualify-udp-probe-batch", ["--output", str(root / "evidence")]),
                ("qualify-udp-probe-batch-paused", []),
            ):
                with (
                    self.subTest(command=command),
                    patch("chameleon.qemu_udp_probe_batch_cli.pin_network_namespace") as pin,
                    redirect_stdout(io.StringIO()) as out,
                    redirect_stderr(io.StringIO()) as err,
                ):
                    code = main([
                        "network", command, "--lab", str(config_path), "--operator-authorized",
                        "--enrollment-sha256", digest, *extra,
                    ])
                    self.assertEqual((code, out.getvalue()), (1, ""))
                    self.assertEqual(json.loads(err.getvalue()), {
                        "ok": False, "error": "The native enrollment differs from the supplied SHA-256 pin",
                    })
                    pin.assert_not_called()
            self.assertFalse((root / "evidence").exists())


if __name__ == "__main__":
    unittest.main()
