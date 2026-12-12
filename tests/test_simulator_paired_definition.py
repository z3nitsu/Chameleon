# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import PurePosixPath
from unittest.mock import Mock, call, patch
from xml.etree import ElementTree as ET

from chameleon import simulator_paired_definition as definition
from chameleon.boot_artifacts import BootArtifactError, BootArtifactReceipt, BootArtifactsReceipt
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.probe_profile import SIMULATOR_PAIRED_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE
from chameleon.simulator_boot import SimulatorImageReceipt, enroll_simulator_boot
from chameleon.simulator_link import LinkRole, render_interface_xml
from chameleon.simulator_paired_definition import (
    PairedSimulatorDefinitionError, build_paired_simulator_definition, validate_paired_simulator_definition,
)
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.simulator_probe_definition import SimulatorProbeDefinitionError, verify_defined_simulator_probe_xml
from chameleon.virtualization import LabBinding
from test_simulator_boot import BOTH, GHOST
from test_simulator_link import POLICY, SIMULATOR_BLANK
from test_smoke_definition import RUN_ID, policy
from test_virtualization import DISK_PATH, DOMAIN_UUID, DOMAIN_XML, SNAPSHOT_XML, active_domain, binding_data


SIMULATOR_DISK = "/var/lib/chameleon/lab/simulator.qcow2"
BASELINE = SIMULATOR_BLANK.replace(DISK_PATH.encode(), SIMULATOR_DISK.encode())
SNAPSHOT = SNAPSHOT_XML.replace(DOMAIN_XML, BASELINE)
BOOT_POLICY = policy("/var/lib/chameleon/simulator-boot")
BOOT = enroll_simulator_boot(GHOST, BOTH)
PEER = enroll_simulator_peer(BOOT, POLICY)
IMAGE = SimulatorImageReceipt(
    busybox_sha256="3" * 64, runtime_manifest_sha256="4" * 64, enrollment_sha256=BOOT.sha256,
    init_sha256="5" * 64, runtime_files=4, runtime_bytes=100, archive_sha256=BOOT_POLICY.initrd.sha256,
    archive_bytes=30, peer_enrollment_sha256=PEER.sha256,
)
CONSOLE = f"{BOOT_POLICY.directory}/simulator-{RUN_ID}.log"


def bind(baseline=BASELINE, snapshot=SNAPSHOT):
    return LabBinding.from_mapping(binding_data(baseline, snapshot) | {
        "domain_uuid": POLICY.simulator.domain_uuid, "disk_path": SIMULATOR_DISK,
    })


def enrollment(**overrides):
    return dict(baseline_xml=BASELINE, snapshot_xml=SNAPSHOT, boot_policy=BOOT_POLICY, run_id=RUN_ID,
                link_policy=POLICY, simulator_boot=BOOT, peer_enrollment=PEER, image=IMAGE) | overrides


def active_view(inactive):
    raw = active_domain(inactive, domain_id="8").replace(DOMAIN_UUID.encode(), POLICY.simulator.domain_uuid.encode())
    root = ET.fromstring(raw)
    devices = root.find("devices")
    ET.SubElement(devices.find("serial"), "alias", name="serial0")
    ET.SubElement(devices.find("interface"), "alias", name="net0")
    ET.SubElement(devices.find("controller[@type='pci'][@index='2']"), "alias", name="pci.2")
    if devices.find("console") is not None:
        ET.SubElement(devices.find("console"), "alias", name="serial0")
    return ET.tostring(root)


def inspected_boot():
    kernel = BOOT_POLICY.kernel
    initrd = BOOT_POLICY.initrd
    owner = BOOT_POLICY.directory_owner_uid
    return BootArtifactsReceipt(
        BOOT_POLICY.directory, 7, 31, owner, 1000, 0o711,
        BootArtifactReceipt(kernel.path, 7, 32, kernel.owner_uid, 1000, 0o444, 20, kernel.sha256, 1, 2),
        BootArtifactReceipt(initrd.path, 7, 33, initrd.owner_uid, 1000, 0o444, IMAGE.archive_bytes, initrd.sha256, 1, 2),
    )


class PairedSimulatorDefinitionTests(unittest.TestCase):
    def setUp(self):
        self.binding = bind()
        self.inactive = build_paired_simulator_definition(self.binding, **enrollment())

    def validate(self, raw=None, **overrides):
        inactive = self.inactive if raw is None else raw
        args = enrollment(inactive_xml=inactive, inactive_sha256=sha256(inactive).hexdigest()) | overrides
        return validate_paired_simulator_definition(self.binding, **args)

    def test_build_adds_only_paired_boot_console_and_enrolled_simulator_interface(self):
        self.assertEqual(self.inactive, build_paired_simulator_definition(self.binding, **enrollment()))
        root = ET.fromstring(self.inactive)
        self.assertEqual(root.findtext("os/cmdline"), SIMULATOR_PAIRED_KERNEL_COMMAND_LINE)
        self.assertTrue(SIMULATOR_PAIRED_KERNEL_COMMAND_LINE.endswith(" net.ifnames=0 chameleon.simulator=paired-v1"))
        self.assertEqual(root.findtext("os/kernel"), BOOT_POLICY.kernel.path)
        self.assertEqual(root.findtext("os/initrd"), BOOT_POLICY.initrd.path)
        devices = root.find("devices")
        interface = devices.findall("interface")
        self.assertEqual(len(interface), 1)
        self.assertEqual(ET.tostring(interface[0]), render_interface_xml(POLICY, LinkRole.SIMULATOR))
        self.assertEqual(devices.find("serial/source").attrib, {"path": CONSOLE, "append": "on"})
        result = self.validate()
        self.assertEqual(result.output_path, CONSOLE)
        self.assertIsNone(result.active)
        self.assertEqual(result.inactive.domain_xml_sha256, sha256(self.inactive).hexdigest())
        self.assertEqual(result.inactive.domain_uuid, POLICY.simulator.domain_uuid)
        self.assertEqual(result.inactive.tap_name, POLICY.simulator.tap_name)
        self.assertEqual(result.inactive.pci_address, (0, 2, 0, 0))
        self.assertNotIn(b"<interface", result.inactive.domain_without_interface)
        for tag in ("kernel", "initrd", "cmdline"):
            root.find("os").remove(root.find(f"os/{tag}"))
        devices.remove(interface[0])
        devices.remove(devices.find("serial"))
        self.assertEqual(ET.tostring(root), ET.tostring(ET.fromstring(BASELINE)))

    def test_provider_roundtrip_requires_full_raw_pin_and_matching_active_view(self):
        domain = ET.fromstring(self.inactive)
        devices = domain.find("devices")
        ET.SubElement(devices.find("serial/target"), "model", name="isa-serial")
        console = ET.SubElement(devices, "console", type="file")
        ET.SubElement(console, "source", path=CONSOLE, append="on")
        ET.SubElement(console, "target", type="serial", port="0")
        ET.indent(domain)
        provider_xml = ET.tostring(domain) + b"\n"
        running = active_view(provider_xml)
        facts = self.validate(provider_xml, active_xml=running, active_id=8)
        self.assertEqual(facts.inactive.domain_xml_sha256, sha256(provider_xml).hexdigest())
        self.assertEqual(facts.active.domain_xml_sha256, sha256(running).hexdigest())
        self.assertEqual((facts.active.active_id, facts.active.alias, facts.active.pci_address), (8, "net0", (0, 2, 0, 0)))
        self.assertNotIn(b"<interface", facts.active.domain_without_interface)

        for wrong_pin in (sha256(self.inactive).hexdigest(), sha256(facts.inactive.domain_without_interface).hexdigest()):
            with self.subTest(wrong_pin=wrong_pin), self.assertRaisesRegex(PairedSimulatorDefinitionError, "reviewed digest"):
                self.validate(provider_xml, inactive_sha256=wrong_pin)

    def test_refuses_incompatible_active_identity_and_nic(self):
        running = active_view(self.inactive)
        cases = (
            {"active_xml": running}, {"active_id": 8}, {"active_xml": running, "active_id": True},
            {"active_xml": running, "active_id": 9}, {"active_xml": self.inactive, "active_id": 8},
            {"active_xml": running.replace(b'name="net0"', b'name="net1"'), "active_id": 8},
            {"active_xml": running.replace(POLICY.simulator.tap_name.encode(), POLICY.analysis.tap_name.encode()), "active_id": 8},
            {"active_xml": running.replace(b"3145728", b"3140000"), "active_id": 8},
        )
        for args in cases:
            with self.subTest(active_id=args.get("active_id")), self.assertRaises(PairedSimulatorDefinitionError):
                self.validate(**args)

    def test_refuses_unsupported_nic_or_non_nic_inactive_drift_even_when_repinned(self):
        for before, after in (
            (b'managed="no"', b'managed="yes"'), (b'<driver name="qemu" />', b'<driver name="vhost" />'),
            (b'</interface>', b'<source network="default" /></interface>'),
            (b'</interface>', b'</interface><interface type="user" />'),
            (b'bus="0x02"', b'bus="0x01"'), (b'append="on"', b'append="off"'),
            (b'append="on"', b'append="on" input="/dev/null"'),
            (b"3145728", b"3140000"), (SIMULATOR_DISK.encode(), b"/other/simulator.qcow2"),
            (SIMULATOR_PAIRED_KERNEL_COMMAND_LINE.encode(), SIMULATOR_PROBE_KERNEL_COMMAND_LINE.encode()),
        ):
            self.assertIn(before, self.inactive)
            with self.subTest(after=after), self.assertRaises(PairedSimulatorDefinitionError):
                self.validate(self.inactive.replace(before, after, 1))

    def test_requires_enrolled_disabled_hotplug_on_the_dedicated_blank_pci_port(self):
        blank = BASELINE.replace(b" hotplug='off'", b"")
        snapshot = SNAPSHOT.replace(BASELINE, blank)
        self.assertNotEqual(blank, BASELINE)
        with self.assertRaisesRegex(PairedSimulatorDefinitionError, "disable hotplug"):
            build_paired_simulator_definition(bind(blank, snapshot), **enrollment(baseline_xml=blank, snapshot_xml=snapshot))

    def test_rejects_repinned_snapshot_with_hotplug_on_the_simulator_port(self):
        snapshot = SNAPSHOT.replace(b"hotplug='off'", b"hotplug='on'")
        self.assertNotEqual(snapshot, SNAPSHOT)
        with self.assertRaises(PairedSimulatorDefinitionError):
            build_paired_simulator_definition(bind(snapshot=snapshot), **enrollment(snapshot_xml=snapshot))

    def test_rejects_baseline_snapshot_and_run_binding_drift(self):
        for args in ({"baseline_xml": BASELINE + b"\n"}, {"snapshot_xml": SNAPSHOT + b"\n"}, {"run_id": "a" * 32}):
            with self.subTest(args=tuple(args)), self.assertRaises(PairedSimulatorDefinitionError):
                self.validate(**args)
        collision = replace(BOOT_POLICY, kernel=replace(BOOT_POLICY.kernel, path=CONSOLE))
        with self.assertRaisesRegex(PairedSimulatorDefinitionError, "conflicts"):
            build_paired_simulator_definition(self.binding, **enrollment(boot_policy=collision))
        with self.assertRaisesRegex(PairedSimulatorDefinitionError, "simulator role"):
            build_paired_simulator_definition(LabBinding.from_mapping(binding_data()), **enrollment())

    def test_both_paths_require_exact_peer_and_image_bindings(self):
        other_peer = replace(PEER, simulator_mac="02:00:00:00:00:03")
        other_policy = replace(POLICY, bridge=replace(POLICY.bridge, ifindex=41))
        cases = (
            {"peer_enrollment": other_peer, "image": replace(IMAGE, peer_enrollment_sha256=other_peer.sha256)},
            {"link_policy": other_policy}, {"peer_enrollment": replace(PEER, boot_enrollment_sha256="a" * 64)},
            {"image": replace(IMAGE, peer_enrollment_sha256=None)}, {"image": replace(IMAGE, peer_enrollment_sha256="b" * 64)},
            {"image": replace(IMAGE, enrollment_sha256="c" * 64)}, {"image": replace(IMAGE, archive_sha256="d" * 64)},
        )
        for args in cases:
            with self.subTest(args=tuple(args)):
                with self.assertRaises(PairedSimulatorDefinitionError):
                    build_paired_simulator_definition(self.binding, **enrollment(**args))
                with self.assertRaises(PairedSimulatorDefinitionError):
                    self.validate(**args)

    def test_paired_xml_does_not_pass_the_zero_nic_probe_profile(self):
        with self.assertRaises(SimulatorProbeDefinitionError):
            verify_defined_simulator_probe_xml(
                self.binding, baseline_xml=BASELINE, snapshot_xml=SNAPSHOT, boot_policy=BOOT_POLICY,
                run_id=RUN_ID, observed_xml=self.inactive,
            )

    def test_prepares_validated_paired_xml_and_boot_before_reserving_the_same_console(self):
        boot = inspected_boot()
        output = LogIdentity(7, 34)
        calls = Mock()
        calls.build.side_effect = build_paired_simulator_definition
        calls.inspect.return_value = boot
        calls.reserve.return_value = output
        with (
            patch.object(definition, "build_paired_simulator_definition", calls.build),
            patch.object(definition, "inspect_boot_artifacts", calls.inspect),
            patch.object(definition, "_reserve_smoke_console", calls.reserve),
        ):
            prepared = definition.prepare_paired_simulator_definition(self.binding, **enrollment())
        self.assertEqual(calls.mock_calls, [
            call.build(self.binding, **enrollment()), call.inspect(BOOT_POLICY),
            call.reserve(BOOT_POLICY, PurePosixPath(CONSOLE), LogIdentity(7, 31)),
        ])
        self.assertIsInstance(prepared, definition.PreparedPairedSimulatorDefinition)
        self.assertEqual((prepared.run_id, prepared.output_path, prepared.output_identity), (RUN_ID, CONSOLE, output))
        self.assertEqual(prepared.submitted_xml, self.inactive)
        self.assertEqual(prepared.submitted_sha256, sha256(self.inactive).hexdigest())
        self.assertIs(prepared.boot, boot)
        self.assertIs(prepared.image, IMAGE)

    def test_bad_xml_or_unbound_image_prevents_boot_inspection_and_reservation(self):
        with (
            patch.object(definition, "inspect_boot_artifacts") as inspect,
            patch.object(definition, "_reserve_smoke_console") as reserve,
        ):
            for fields, error in (({"snapshot_xml": SNAPSHOT + b"\n"}, "reviewed digest"),
                                  ({"image": replace(IMAGE, peer_enrollment_sha256=None)}, "image receipt")):
                with self.subTest(fields=tuple(fields)), self.assertRaisesRegex(PairedSimulatorDefinitionError, error):
                    definition.prepare_paired_simulator_definition(self.binding, **enrollment(**fields))
            inspect.assert_not_called()
            reserve.assert_not_called()

    def test_enrolled_initrd_extent_and_digest_are_checked_before_reserving(self):
        boot = inspected_boot()
        for changes in ({"file_bytes": IMAGE.archive_bytes + 1}, {"sha256": "f" * 64}):
            measured = replace(boot, initrd=replace(boot.initrd, **changes))
            with (
                self.subTest(changes=changes),
                patch.object(definition, "inspect_boot_artifacts", return_value=measured) as inspect,
                patch.object(definition, "_reserve_smoke_console") as reserve,
                self.assertRaisesRegex(PairedSimulatorDefinitionError, "inspected initrd"),
            ):
                definition.prepare_paired_simulator_definition(self.binding, **enrollment())
            inspect.assert_called_once_with(BOOT_POLICY)
            reserve.assert_not_called()

    def test_boot_inspection_and_console_reservation_failures_remain_typed(self):
        boot_error = BootArtifactError("pinned boot file changed")
        with (
            patch.object(definition, "inspect_boot_artifacts", side_effect=boot_error),
            patch.object(definition, "_reserve_smoke_console") as reserve,
            self.assertRaisesRegex(PairedSimulatorDefinitionError, "boot files") as caught,
        ):
            definition.prepare_paired_simulator_definition(self.binding, **enrollment())
        self.assertIs(caught.exception.__cause__, boot_error)
        reserve.assert_not_called()

        console_error = ConsoleCaptureError("reserved console already exists")
        with (
            patch.object(definition, "inspect_boot_artifacts", return_value=inspected_boot()),
            patch.object(definition, "_reserve_smoke_console", side_effect=console_error) as reserve,
            self.assertRaisesRegex(PairedSimulatorDefinitionError, "console") as caught,
        ):
            definition.prepare_paired_simulator_definition(self.binding, **enrollment())
        self.assertIs(caught.exception.__cause__, console_error)
        reserve.assert_called_once_with(BOOT_POLICY, PurePosixPath(CONSOLE), LogIdentity(7, 31))
