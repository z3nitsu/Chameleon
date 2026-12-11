# SPDX-License-Identifier: GPL-3.0-or-later

from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch, sentinel
from xml.etree import ElementTree as ET

from chameleon.boot_artifacts import BootArtifactPin, BootArtifactsPolicy
from chameleon.console_capture import CaptureEnd, LogIdentity
from chameleon.probe_profile import PROBE_KERNEL_COMMAND_LINE
from chameleon.smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from chameleon.smoke_definition import (
    SmokeDefinitionError, _recover_probe_console, build_smoke_definition, inspect_smoke_console_directory,
    prepare_smoke_definition, recover_smoke_console,
    smoke_console_path, verify_defined_smoke_xml,
)
from chameleon.virtualization import LabBinding
from test_virtualization import DOMAIN_XML, SNAPSHOT_XML, binding_data


RUN_ID = "0123456789abcdef0123456789abcdef"
OTHER_RUN = "0123456789abcdef0123456789abcdee"
KERNEL_BYTES = b"reviewed kernel fixture"
INITRD_BYTES = b"reviewed initrd fixture"
BINDING = LabBinding.from_mapping(binding_data(DOMAIN_XML, SNAPSHOT_XML))


def policy(directory: str, owner: int = 1000) -> BootArtifactsPolicy:
    return BootArtifactsPolicy(
        directory, owner, BootArtifactPin(f"{directory}/kernel", owner, sha256(KERNEL_BYTES).hexdigest()),
        BootArtifactPin(f"{directory}/initrd", owner, sha256(INITRD_BYTES).hexdigest()),
    )


class SmokeDefinitionTests(unittest.TestCase):
    def setUp(self):
        self.fields = dict(
            baseline_xml=DOMAIN_XML, snapshot_xml=SNAPSHOT_XML,
            boot_policy=policy("/var/lib/chameleon/boot"), run_id=RUN_ID,
        )

    def test_builds_deterministic_xml_with_only_the_reviewed_additions(self):
        submitted = build_smoke_definition(BINDING, **self.fields)
        self.assertEqual(submitted, build_smoke_definition(BINDING, **self.fields))
        domain = ET.fromstring(submitted)
        self.assertEqual(domain.findtext("os/kernel"), self.fields["boot_policy"].kernel.path)
        self.assertEqual(domain.findtext("os/initrd"), self.fields["boot_policy"].initrd.path)
        self.assertEqual(domain.findtext("os/cmdline"), PROBE_KERNEL_COMMAND_LINE)
        os_node = domain.find("os")
        for kind in ("kernel", "initrd", "cmdline"):
            os_node.remove(os_node.find(kind))
        devices = domain.find("devices")
        serial = devices.find("serial")
        self.assertEqual(serial.attrib, {"type": "file"})
        self.assertEqual(serial.find("source").attrib, {
            "path": f"/var/lib/chameleon/boot/smoke-{RUN_ID}.log", "append": "on",
        })
        self.assertEqual(serial.find("target").attrib, {"type": "isa-serial", "port": "0"})
        devices.remove(serial)
        self.assertEqual(ET.tostring(domain), ET.tostring(ET.fromstring(DOMAIN_XML)))

    def test_checks_provider_model_console_and_reordered_boot_extensions_before_pinning_raw_bytes(self):
        submitted = build_smoke_definition(BINDING, **self.fields)
        domain = ET.fromstring(submitted)
        os_node = domain.find("os")
        for index, tag in enumerate(("kernel", "initrd", "cmdline"), start=1):
            node = os_node.find(tag)
            os_node.remove(node)
            os_node.insert(index, node)
        devices = domain.find("devices")
        serial = devices.find("serial")
        devices.remove(serial)
        devices.insert(2, serial)
        ET.SubElement(serial.find("target"), "model", name="isa-serial")
        console = ET.Element("console", type="file")
        ET.SubElement(console, "source", append="on", path=serial.find("source").get("path"))
        ET.SubElement(console, "target", port="0", type="serial")
        devices.insert(3, console)
        ET.indent(domain)
        observed = ET.tostring(domain, encoding="utf-8") + b"\n"
        self.assertNotEqual(observed, submitted)
        digest = verify_defined_smoke_xml(BINDING, **self.fields, observed_xml=observed)
        self.assertEqual(digest, sha256(observed).hexdigest())
        self.assertNotEqual(digest, sha256(submitted).hexdigest())

    def test_rejects_unreviewed_provider_drift_or_other_run(self):
        submitted = build_smoke_definition(BINDING, **self.fields)
        for observed in (
            submitted.replace(b"</devices>", b"<interface type='user'/></devices>"),
            submitted.replace(b"append=\"on\"", b"append=\"off\""),
            submitted.replace(b"<boot dev=\"hd\" />", b"<boot dev=\"network\" />"),
            submitted.replace(b"3145728", b"3140000"),
            submitted.replace(RUN_ID.encode(), OTHER_RUN.encode()),
            b" " * 262145,
        ):
            with self.subTest(observed=observed[:50]), self.assertRaises(SmokeDefinitionError):
                verify_defined_smoke_xml(BINDING, **self.fields, observed_xml=observed)

    def test_no_file_inspection_or_reservation_occurs_before_pinned_xml_validation(self):
        for key in ("baseline_xml", "snapshot_xml"):
            with self.subTest(key=key), patch("chameleon.smoke_definition.inspect_boot_artifacts") as inspect:
                fields = self.fields | {key: self.fields[key] + b"\n"}
                with self.assertRaisesRegex(SmokeDefinitionError, "digest"):
                    prepare_smoke_definition(BINDING, **fields)
                inspect.assert_not_called()

    def test_console_path_uses_only_canonical_run_id_and_enrolled_directory(self):
        enrolled = self.fields["boot_policy"]
        for invalid in (None, 123, RUN_ID.upper(), RUN_ID + "\n", "../" + RUN_ID, RUN_ID + "/log"):
            with self.subTest(invalid=invalid), self.assertRaises(SmokeDefinitionError):
                smoke_console_path(enrolled, invalid)
        collision = BootArtifactsPolicy(
            enrolled.directory, enrolled.directory_owner_uid,
            BootArtifactPin(smoke_console_path(enrolled, RUN_ID), enrolled.kernel.owner_uid, enrolled.kernel.sha256),
            enrolled.initrd,
        )
        with self.assertRaises(SmokeDefinitionError):
            smoke_console_path(collision, RUN_ID)

    def test_blackout_recovery_retains_the_run_path_identities_and_default_limit(self):
        boot = self.fields["boot_policy"]
        output, directory = LogIdentity(4, 20), LogIdentity(4, 21)
        with patch("chameleon.smoke_definition._recover_probe_console", return_value=sentinel.capture) as recover:
            result = recover_smoke_console(boot, RUN_ID, expected_identity=output, directory_identity=directory)
        self.assertIs(result, sentinel.capture)
        recover.assert_called_once_with(
            boot, PurePosixPath(f"{boot.directory}/smoke-{RUN_ID}.log"),
            expected_identity=output, directory_identity=directory, max_bytes=MAX_SMOKE_CONSOLE_BYTES,
        )

    def test_shared_recovery_rejects_paths_outside_enrolled_console_scope_before_io(self):
        boot = self.fields["boot_policy"]
        for path in (boot.kernel.path, boot.initrd.path, f"{boot.directory}/../console.log", "/other/console.log",
                     f"{boot.directory}/child/console.log"):
            with (
                self.subTest(path=path), patch("chameleon.smoke_definition.boot_artifacts._linux_flags") as filesystem,
                self.assertRaisesRegex(SmokeDefinitionError, "distinct file"),
            ):
                _recover_probe_console(
                    boot, PurePosixPath(path), expected_identity=LogIdentity(4, 20), directory_identity=LogIdentity(4, 21),
                    max_bytes=MAX_SMOKE_CONSOLE_BYTES,
                )
            filesystem.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "native Linux anchor, mode and fsync checks")
class SmokeConsoleNativeTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directory = self.root / "boot"
        self.directory.mkdir(mode=0o711)
        self.boot = policy(self.directory.as_posix(), os.geteuid())
        for pin, contents in ((self.boot.kernel, KERNEL_BYTES), (self.boot.initrd, INITRD_BYTES)):
            path = Path(pin.path)
            path.write_bytes(contents)
            path.chmod(0o444)
        self.path = Path(smoke_console_path(self.boot, RUN_ID))

    def prepare(self):
        return prepare_smoke_definition(
            BINDING, baseline_xml=DOMAIN_XML, snapshot_xml=SNAPSHOT_XML, boot_policy=self.boot, run_id=RUN_ID,
        )

    def recover(self, enrolled, **options):
        directory = LogIdentity(enrolled.boot.directory_filesystem_device, enrolled.boot.directory_inode)
        return recover_smoke_console(
            self.boot, RUN_ID, **(dict(expected_identity=enrolled.output_identity, directory_identity=directory) | options),
        )

    def test_reserves_once_and_recovers_existing_bytes_with_limits(self):
        enrolled = self.prepare()
        self.assertEqual(enrolled.output_path, self.path.as_posix())
        self.assertEqual(enrolled.submitted_sha256, sha256(enrolled.submitted_xml).hexdigest())
        info = self.path.lstat()
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(enrolled.output_identity, LogIdentity(info.st_dev, info.st_ino))
        self.assertEqual(self.recover(enrolled).data, b"")
        self.path.write_bytes(b"keeper data")
        with self.assertRaisesRegex(SmokeDefinitionError, "already exists"):
            self.prepare()
        result = self.recover(enrolled, max_bytes=5)
        self.assertEqual((result.data, result.end, result.size_bytes), (b"keepe", CaptureEnd.OVERFLOW, 11))
        self.assertEqual(self.recover(enrolled).data, b"keeper data")

    def test_refuses_an_uncommitted_console_after_reservation_sync_failure(self):
        with patch("chameleon.smoke_definition.os.fsync", side_effect=OSError("interrupted sync")):
            with self.assertRaises(SmokeDefinitionError):
                self.prepare()
        self.assertTrue(self.path.is_file())
        self.path.write_bytes(b"stranded")
        with self.assertRaisesRegex(SmokeDefinitionError, "original durable enrollment"):
            self.prepare()
        self.assertEqual(self.path.read_bytes(), b"stranded")

    def test_read_only_directory_probe_requires_effective_write_and_search_access(self):
        self.addCleanup(self.directory.chmod, 0o711)
        self.directory.chmod(0o511)
        if os.access(self.directory, os.W_OK | os.X_OK, effective_ids=True):
            self.skipTest("the test account can write a directory without owner write permission")
        info = self.directory.stat()
        with self.assertRaisesRegex(SmokeDefinitionError, "cannot write and search"):
            inspect_smoke_console_directory(self.boot, LogIdentity(info.st_dev, info.st_ino))
        self.assertFalse(self.path.exists())

    def test_refuses_symlink_listable_directory_rollovers_and_replaced_file(self):
        info = self.directory.stat()
        identity = LogIdentity(info.st_dev, info.st_ino)
        inspect_smoke_console_directory(self.boot, identity)
        self.assertFalse(self.path.exists())
        with self.assertRaisesRegex(SmokeDefinitionError, "directory could not be verified"):
            inspect_smoke_console_directory(self.boot, LogIdentity(info.st_dev, info.st_ino + 1))
        self.path.symlink_to(self.boot.kernel.path)
        with self.assertRaises(SmokeDefinitionError):
            self.prepare()
        self.assertEqual(Path(self.boot.kernel.path).read_bytes(), KERNEL_BYTES)
        self.path.unlink()
        self.directory.chmod(0o755)
        with self.assertRaisesRegex(SmokeDefinitionError, "listable"):
            inspect_smoke_console_directory(self.boot, identity)
        with self.assertRaisesRegex(SmokeDefinitionError, "listable"):
            self.prepare()
        self.assertFalse(self.path.exists())
        self.directory.chmod(0o711)
        rollover = Path(f"{self.path}.0")
        rollover.write_bytes(b"retained rollover")
        with self.assertRaises(SmokeDefinitionError):
            self.prepare()
        self.assertEqual(rollover.read_bytes(), b"retained rollover")
        rollover.unlink()
        enrolled = self.prepare()
        self.path.rename(self.directory / "old-console")
        self.path.write_bytes(b"substitute")
        self.path.chmod(0o600)
        with self.assertRaisesRegex(SmokeDefinitionError, "durable enrollment"):
            self.recover(enrolled)
        self.assertEqual(self.path.read_bytes(), b"substitute")


if __name__ == "__main__":
    unittest.main()
