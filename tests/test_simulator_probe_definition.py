# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import sys
import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch
from xml.etree import ElementTree as ET

from chameleon import simulator_probe_definition as definition
from chameleon.boot_artifacts import BootArtifactError, BootArtifactReceipt, BootArtifactsReceipt
from chameleon.console_capture import LogIdentity
from chameleon.probe_profile import PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE
from chameleon.simulator_boot import SimulatorImageReceipt, enroll_simulator_boot
from chameleon.virtualization import LabBinding
from test_simulator_boot import BOTH, GHOST
from test_smoke_definition import INITRD_BYTES, KERNEL_BYTES, OTHER_RUN, RUN_ID, policy
from test_virtualization import DOMAIN_XML, SNAPSHOT_XML, binding_data


BINDING = LabBinding.from_mapping(binding_data(DOMAIN_XML, SNAPSHOT_XML))
BOOT_POLICY = policy("/var/lib/chameleon/boot")
OUTPUT = f"{BOOT_POLICY.directory}/simulator-{RUN_ID}.log"
SIMULATOR_BOOT = enroll_simulator_boot(GHOST, BOTH)


def enrollment(**overrides):
    return dict(baseline_xml=DOMAIN_XML, snapshot_xml=SNAPSHOT_XML, boot_policy=BOOT_POLICY, run_id=RUN_ID) | overrides


def preparation(**overrides):
    fields = enrollment(**overrides)
    fields["simulator_boot"] = SIMULATOR_BOOT
    fields["image"] = SimulatorImageReceipt(
        busybox_sha256="3" * 64, runtime_manifest_sha256="4" * 64, enrollment_sha256=SIMULATOR_BOOT.sha256,
        init_sha256="5" * 64, runtime_files=4, runtime_bytes=100,
        archive_sha256=fields["boot_policy"].initrd.sha256, archive_bytes=len(INITRD_BYTES),
    )
    return fields


def boot_receipt():
    def identify(pin, inode, data):
        return BootArtifactReceipt(pin.path, 7, inode, pin.owner_uid, 1000, 0o444, len(data), pin.sha256, 1, 2)

    return BootArtifactsReceipt(
        BOOT_POLICY.directory, 7, 31, BOOT_POLICY.directory_owner_uid, 1000, 0o711,
        identify(BOOT_POLICY.kernel, 32, KERNEL_BYTES), identify(BOOT_POLICY.initrd, 33, INITRD_BYTES),
    )


class SimulatorProbeDefinitionTests(unittest.TestCase):
    def test_builds_deterministic_simulator_boot_and_only_the_expected_serial_device(self):
        submitted = definition.build_simulator_probe_definition(BINDING, **enrollment())
        self.assertEqual(submitted, definition.build_simulator_probe_definition(BINDING, **enrollment()))
        self.assertEqual(definition.verify_defined_simulator_probe_xml(BINDING, **enrollment(), observed_xml=submitted),
                         sha256(submitted).hexdigest())
        root = ET.fromstring(submitted)
        operating_system = root.find("os")
        self.assertEqual(operating_system.findtext("kernel"), BOOT_POLICY.kernel.path)
        self.assertEqual(operating_system.findtext("initrd"), BOOT_POLICY.initrd.path)
        self.assertEqual(operating_system.findtext("cmdline"), SIMULATOR_PROBE_KERNEL_COMMAND_LINE)
        self.assertNotEqual(operating_system.findtext("cmdline"), PROBE_KERNEL_COMMAND_LINE)
        devices = root.find("devices")
        self.assertEqual(len(devices.findall("serial")), 1)
        serial = devices.find("serial")
        self.assertEqual(serial.attrib, {"type": "file"})
        self.assertEqual([(child.tag, child.attrib) for child in serial], [
            ("source", {"path": OUTPUT, "append": "on"}), ("target", {"type": "isa-serial", "port": "0"}),
        ])
        for node in ("kernel", "initrd", "cmdline"):
            operating_system.remove(operating_system.find(node))
        devices.remove(serial)
        self.assertEqual(ET.tostring(root), ET.tostring(ET.fromstring(DOMAIN_XML)))

    def test_provider_round_trip_accepts_only_reviewed_additive_normalization(self):
        submitted = definition.build_simulator_probe_definition(BINDING, **enrollment())
        provider = ET.fromstring(submitted)
        operating_system = provider.find("os")
        for index, tag in enumerate(("kernel", "initrd", "cmdline"), 1):
            node = operating_system.find(tag)
            operating_system.remove(node)
            operating_system.insert(index, node)
        devices = provider.find("devices")
        serial = devices.find("serial")
        devices.remove(serial)
        devices.insert(1, serial)
        ET.SubElement(serial.find("target"), "model", name="isa-serial")
        alias = ET.SubElement(devices, "console", type="file")
        ET.SubElement(alias, "source", path=OUTPUT, append="on")
        ET.SubElement(alias, "target", type="serial", port="0")
        ET.indent(provider)
        observed = ET.tostring(provider) + b"\n"
        self.assertNotEqual(observed, submitted)
        digest = definition.verify_defined_simulator_probe_xml(BINDING, **enrollment(), observed_xml=observed)
        self.assertEqual(digest, sha256(observed).hexdigest())
        self.assertNotEqual(digest, sha256(submitted).hexdigest())

        for before, after in (
            (b"3145728", b"3140000"), (b'<boot dev="hd"', b'<boot dev="network"'),
            (b'append="on"', b'append="on" in="/dev/null"'), (b'port="0"', b'port="1"'),
            (BOOT_POLICY.initrd.path.encode(), b"/other/initrd"),
            (SIMULATOR_PROBE_KERNEL_COMMAND_LINE.encode(), PROBE_KERNEL_COMMAND_LINE.encode()),
        ):
            self.assertIn(before, observed)
            with self.subTest(after=after), self.assertRaises(definition.SimulatorProbeDefinitionError):
                definition.verify_defined_simulator_probe_xml(
                    BINDING, **enrollment(), observed_xml=observed.replace(before, after, 1),
                )

    def test_different_runs_have_distinct_console_paths_and_provider_xml(self):
        self.assertEqual(definition.simulator_probe_console_path(BOOT_POLICY, RUN_ID), OUTPUT)
        other_path = definition.simulator_probe_console_path(BOOT_POLICY, OTHER_RUN)
        self.assertEqual(other_path, f"{BOOT_POLICY.directory}/simulator-{OTHER_RUN}.log")
        other = definition.build_simulator_probe_definition(BINDING, **enrollment(run_id=OTHER_RUN))
        self.assertEqual(ET.fromstring(other).find("devices/serial/source").get("path"), other_path)
        with self.assertRaisesRegex(definition.SimulatorProbeDefinitionError, "reviewed output file"):
            definition.verify_defined_simulator_probe_xml(BINDING, **enrollment(), observed_xml=other)
        for invalid in (None, True, RUN_ID.upper(), RUN_ID + "\n", "../" + RUN_ID, RUN_ID + "/log"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(definition.SimulatorProbeDefinitionError, "run ID"):
                definition.simulator_probe_console_path(BOOT_POLICY, invalid)

    def test_refuses_console_collision_with_either_boot_file(self):
        with (
            patch.object(definition, "inspect_boot_artifacts") as inspect,
            patch.object(definition, "_reserve_smoke_console") as reserve,
        ):
            for name in ("kernel", "initrd"):
                collision = replace(BOOT_POLICY, **{name: replace(getattr(BOOT_POLICY, name), path=OUTPUT)})
                with self.subTest(name=name), self.assertRaisesRegex(definition.SimulatorProbeDefinitionError, "conflicts"):
                    definition.prepare_simulator_probe_definition(BINDING, **preparation(boot_policy=collision))
            inspect.assert_not_called()
            reserve.assert_not_called()

    def test_rejects_pinned_mixed_networks_in_baseline_snapshot_or_provider(self):
        networks = b'<interface type="network"><source network="fixture"/></interface><interface type="user"/>'
        baseline = DOMAIN_XML.replace(b"</devices>", networks + b"</devices>")
        snapshot = SNAPSHOT_XML.replace(DOMAIN_XML, baseline)
        self.assertNotEqual(baseline, DOMAIN_XML)
        self.assertNotEqual(snapshot, SNAPSHOT_XML)
        with (
            patch.object(definition, "inspect_boot_artifacts") as inspect,
            patch.object(definition, "_reserve_smoke_console") as reserve,
        ):
            for candidate, saved in ((baseline, SNAPSHOT_XML), (DOMAIN_XML, snapshot)):
                binding = LabBinding.from_mapping(binding_data(candidate, saved))
                with self.subTest(baseline_unchanged=candidate == DOMAIN_XML), self.assertRaises(definition.SimulatorProbeDefinitionError):
                    definition.prepare_simulator_probe_definition(binding, **preparation(baseline_xml=candidate, snapshot_xml=saved))
            inspect.assert_not_called()
            reserve.assert_not_called()
        submitted = definition.build_simulator_probe_definition(BINDING, **enrollment())
        observed = submitted.replace(b"</devices>", networks + b"</devices>")
        with self.assertRaises(definition.SimulatorProbeDefinitionError):
            definition.verify_defined_simulator_probe_xml(BINDING, **enrollment(), observed_xml=observed)

    def test_digest_pinning_fails_before_inspecting_boot_files_or_reserving(self):
        with (
            patch.object(definition, "inspect_boot_artifacts") as inspect,
            patch.object(definition, "_reserve_smoke_console") as reserve,
        ):
            fields = preparation()
            for key in ("baseline_xml", "snapshot_xml"):
                with self.subTest(key=key), self.assertRaisesRegex(definition.SimulatorProbeDefinitionError, "digest"):
                    definition.prepare_simulator_probe_definition(BINDING, **(fields | {key: fields[key] + b"\n"}))
            inspect.assert_not_called()
            reserve.assert_not_called()

    def test_build_and_boot_inspection_precede_reservation_and_receipt_keeps_identifiers(self):
        boot = boot_receipt()
        fields = preparation()
        output = LogIdentity(7, 34)
        calls = Mock()
        calls.build.side_effect = definition.build_simulator_probe_definition
        calls.inspect.return_value = boot
        calls.reserve.return_value = output
        with (
            patch.object(definition, "build_simulator_probe_definition", calls.build),
            patch.object(definition, "inspect_boot_artifacts", calls.inspect),
            patch.object(definition, "_reserve_smoke_console", calls.reserve),
        ):
            result = definition.prepare_simulator_probe_definition(BINDING, **fields)
        self.assertEqual(calls.mock_calls, [
            call.build(BINDING, **enrollment()), call.inspect(BOOT_POLICY),
            call.reserve(BOOT_POLICY, PurePosixPath(OUTPUT), LogIdentity(7, 31)),
        ])
        self.assertIs(result.boot, boot)
        self.assertIs(result.image, fields["image"])
        self.assertEqual((result.run_id, result.output_path, result.output_identity), (RUN_ID, OUTPUT, output))
        self.assertEqual(result.submitted_sha256, sha256(result.submitted_xml).hexdigest())

    def test_boot_failure_is_typed_and_prevents_reservation(self):
        failure = BootArtifactError("artifact digest changed")
        with (
            patch.object(definition, "inspect_boot_artifacts", side_effect=failure),
            patch.object(definition, "_reserve_smoke_console") as reserve,
            self.assertRaises(definition.SimulatorProbeDefinitionError) as caught,
        ):
            definition.prepare_simulator_probe_definition(BINDING, **preparation())
        self.assertIs(caught.exception.__cause__, failure)
        reserve.assert_not_called()

    def test_mismatched_image_enrollment_or_archive_pin_prevents_boot_inspection_and_reservation(self):
        fields = preparation()
        image = fields["image"]
        with (
            patch.object(definition, "inspect_boot_artifacts") as inspect,
            patch.object(definition, "_reserve_smoke_console") as reserve,
        ):
            for wrong in (replace(image, enrollment_sha256="e" * 64), replace(image, archive_sha256="f" * 64)):
                with self.subTest(wrong=wrong), self.assertRaisesRegex(definition.SimulatorProbeDefinitionError, "image receipt"):
                    definition.prepare_simulator_probe_definition(BINDING, **(fields | {"image": wrong}))
            inspect.assert_not_called()
            reserve.assert_not_called()

    def test_inspected_image_size_or_hash_mismatch_prevents_reservation(self):
        boot = boot_receipt()
        for overrides in ({"file_bytes": boot.initrd.file_bytes + 1}, {"sha256": "f" * 64}):
            observed = replace(boot, initrd=replace(boot.initrd, **overrides))
            with (
                self.subTest(overrides=overrides),
                patch.object(definition, "inspect_boot_artifacts", return_value=observed) as inspect,
                patch.object(definition, "_reserve_smoke_console") as reserve,
                self.assertRaisesRegex(definition.SimulatorProbeDefinitionError, "inspected initrd"),
            ):
                definition.prepare_simulator_probe_definition(BINDING, **preparation())
            inspect.assert_called_once_with(BOOT_POLICY)
            reserve.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "native Linux console reservation")
    def test_native_reservation_creates_one_private_console_for_the_owned_run(self):
        with TemporaryDirectory() as scratch:
            directory = Path(scratch) / "boot"
            directory.mkdir(mode=0o711)
            boot = policy(directory.as_posix(), os.geteuid())
            for pin, content in ((boot.kernel, KERNEL_BYTES), (boot.initrd, INITRD_BYTES)):
                path = Path(pin.path)
                path.write_bytes(content)
                path.chmod(0o444)

            fields = preparation(boot_policy=boot)
            result = definition.prepare_simulator_probe_definition(BINDING, **fields)
            output = directory / f"simulator-{RUN_ID}.log"
            info = output.lstat()
            self.assertEqual(result.output_path, output.as_posix())
            self.assertEqual(result.output_identity, LogIdentity(info.st_dev, info.st_ino))
            self.assertEqual((stat.S_IMODE(info.st_mode), info.st_size, info.st_uid), (0o600, 0, os.geteuid()))
            self.assertEqual((result.boot.kernel.sha256, result.boot.initrd.sha256), (boot.kernel.sha256, boot.initrd.sha256))
            output.write_bytes(b"retained startup bytes")
            with self.assertRaises(definition.SimulatorProbeDefinitionError):
                definition.prepare_simulator_probe_definition(BINDING, **fields)
            self.assertEqual(output.read_bytes(), b"retained startup bytes")
