# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import PurePosixPath
from unittest.mock import Mock, call, patch
from xml.etree import ElementTree as ET

from chameleon import network_smoke_definition as definition
from chameleon.boot_artifacts import BootArtifactReceipt, BootArtifactsReceipt
from chameleon.console_capture import LogIdentity
from chameleon.network_smoke_enrollment import (
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FIXTURE_DIGESTS, NETWORK_SMOKE_FIXTURE_SHA256,
    NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS, PREVIOUS_MEASUREMENT_FIXTURE_SHA256,
    NetworkSmokeBuildReceipt,
    enroll_analysis_peer,
)
from chameleon.probe_profile import (
    NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE,
)
from chameleon.simulator_link import LinkRole, render_interface_xml
from chameleon.virtualization import LabBinding
from test_simulator_link import ANALYSIS_BLANK, POLICY
from test_smoke_definition import RUN_ID, policy
from test_virtualization import DOMAIN_XML, SNAPSHOT_XML, active_domain, binding_data


BOOT = policy("/var/lib/chameleon/network-boot")
PEER = enroll_analysis_peer(POLICY)
OUTPUT = f"{BOOT.directory}/network-{RUN_ID}.log"
ZERO_NIC_IMAGE = NetworkSmokeBuildReceipt(
    mode="zero-nic", kernel_command_line=NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE,
    busybox_sha256="3" * 64, fixture_sha256=NETWORK_SMOKE_FIXTURE_SHA256, init_sha256="4" * 64,
    supervisor_sha256="5" * 64, runtime_manifest_sha256="6" * 64, runtime_files=6, runtime_bytes=100,
    archive_sha256=BOOT.initrd.sha256, archive_bytes=30, peer_enrollment_sha256=None,
)
PAIRED_IMAGE = replace(
    ZERO_NIC_IMAGE, mode="paired", kernel_command_line=NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE,
    peer_enrollment_sha256=PEER.sha256,
)


def inputs(*, paired=False):
    baseline = ANALYSIS_BLANK if paired else DOMAIN_XML
    snapshot = SNAPSHOT_XML.replace(DOMAIN_XML, baseline)
    binding = LabBinding.from_mapping(binding_data(baseline, snapshot))
    arguments = dict(baseline_xml=baseline, snapshot_xml=snapshot, boot_policy=BOOT, run_id=RUN_ID,
                     image=PAIRED_IMAGE if paired else ZERO_NIC_IMAGE)
    if paired:
        arguments.update(link_policy=POLICY, peer_enrollment=PEER)
    return binding, arguments


def provider_views(submitted, *, paired):
    inactive = ET.fromstring(submitted)
    devices = inactive.find("devices")
    ET.SubElement(devices.find("serial/target"), "model", name="isa-serial")
    console = ET.SubElement(devices, "console", type="file")
    ET.SubElement(console, "source", path=OUTPUT, append="on")
    ET.SubElement(console, "target", type="serial", port="0")
    ET.indent(inactive)
    raw_inactive = ET.tostring(inactive) + b"\n"

    active = ET.fromstring(active_domain(raw_inactive))
    devices = active.find("devices")
    for name in ("serial", "console"):
        ET.SubElement(devices.find(name), "alias", name="serial0")
    if paired:
        ET.SubElement(devices.find("interface"), "alias", name="net0")
        ET.SubElement(devices.find("controller[@type='pci'][@index='2']"), "alias", name="pci.2")
    return raw_inactive, ET.tostring(active) + b"\n"


def inspected_boot():
    return BootArtifactsReceipt(
        BOOT.directory, 7, 31, BOOT.directory_owner_uid, 1000, 0o711,
        BootArtifactReceipt(BOOT.kernel.path, 7, 32, BOOT.kernel.owner_uid, 1000, 0o444, 20, BOOT.kernel.sha256, 1, 2),
        BootArtifactReceipt(BOOT.initrd.path, 7, 33, BOOT.initrd.owner_uid, 1000, 0o444,
                            ZERO_NIC_IMAGE.archive_bytes, BOOT.initrd.sha256, 1, 2),
    )


class NetworkSmokeDefinitionTests(unittest.TestCase):
    def test_measurement_image_uses_the_original_paired_boot_definition(self):
        measurements = {
            NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, PREVIOUS_MEASUREMENT_FIXTURE_SHA256, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256,
        }
        self.assertEqual(len(measurements), 3)
        self.assertTrue(measurements.isdisjoint(NETWORK_SMOKE_FIXTURE_DIGESTS))
        self.assertEqual(PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS, NETWORK_SMOKE_FIXTURE_DIGESTS | measurements)
        for measurement in measurements:
            with self.subTest(fixture=measurement):
                with self.assertRaisesRegex(ValueError, "reviewed fixture and artifact digests"):
                    replace(ZERO_NIC_IMAGE, fixture_sha256=measurement)

                binding, args = inputs(paired=True)
                args["image"] = replace(PAIRED_IMAGE, fixture_sha256=measurement)
                submitted = definition.build_network_smoke_definition(binding, **args)
                inactive, active = provider_views(submitted, paired=True)
                pin = definition.verify_defined_network_smoke_xml(binding, **args, observed_xml=inactive)
                facts = definition.validate_network_smoke_definition(
                    binding, **args, inactive_xml=inactive, inactive_sha256=pin, active_xml=active, active_id=7,
                )
                self.assertEqual((facts.output_path, facts.active.tap_name), (OUTPUT, POLICY.analysis.tap_name))

    def test_both_modes_preserve_the_blank_definition_and_verify_raw_provider_views(self):
        for paired in (False, True):
            with self.subTest(paired=paired):
                binding, args = inputs(paired=paired)
                submitted = definition.build_network_smoke_definition(binding, **args)
                self.assertEqual(submitted, definition.build_network_smoke_definition(binding, **args))
                root = ET.fromstring(submitted)
                self.assertEqual(root.findtext("os/cmdline"), args["image"].kernel_command_line)
                self.assertEqual(root.findtext("os/kernel"), BOOT.kernel.path)
                self.assertEqual(root.findtext("os/initrd"), BOOT.initrd.path)
                devices = root.find("devices")
                self.assertEqual(devices.find("serial/source").attrib, {"path": OUTPUT, "append": "on"})
                nic = devices.findall("interface")
                self.assertEqual(len(nic), int(paired))
                if paired:
                    self.assertEqual(ET.tostring(nic[0]), render_interface_xml(POLICY, LinkRole.ANALYSIS))
                    devices.remove(nic[0])
                devices.remove(devices.find("serial"))
                for tag in ("kernel", "initrd", "cmdline"):
                    root.find("os").remove(root.find(f"os/{tag}"))
                self.assertEqual(ET.tostring(root), ET.tostring(ET.fromstring(args["baseline_xml"])))

                inactive, active = provider_views(submitted, paired=paired)
                pin = definition.verify_defined_network_smoke_xml(binding, **args, observed_xml=inactive)
                self.assertEqual(pin, sha256(inactive).hexdigest())
                facts = definition.validate_network_smoke_definition(
                    binding, **args, inactive_xml=inactive, inactive_sha256=pin, active_xml=active, active_id=7,
                )
                self.assertEqual((facts.output_path, facts.inactive_sha256, facts.active_sha256, facts.active_id),
                                 (OUTPUT, pin, sha256(active).hexdigest(), 7))
                if paired:
                    self.assertEqual((facts.inactive.tap_name, facts.active.alias), (POLICY.analysis.tap_name, "net0"))
                    self.assertEqual(facts.active.domain_xml_sha256, facts.active_sha256)
                else:
                    self.assertIsNone(facts.inactive)
                    self.assertIsNone(facts.active)

    def test_refuses_crossed_image_peer_and_role_enrollments(self):
        zero_binding, zero = inputs()
        paired_binding, paired = inputs(paired=True)
        cases = (
            (zero_binding, zero | {"link_policy": POLICY}), (zero_binding, zero | {"peer_enrollment": PEER}),
            (zero_binding, zero | {"image": replace(ZERO_NIC_IMAGE, archive_sha256="0" * 64)}),
            (zero_binding, zero | {"image": replace(ZERO_NIC_IMAGE, kernel_command_line=NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE)}),
            (paired_binding, paired | {"peer_enrollment": None}), (paired_binding, paired | {"link_policy": None}),
            (paired_binding, paired | {"peer_enrollment": replace(PEER, analysis_mac=POLICY.simulator.mac_address)}),
            (paired_binding, paired | {"peer_enrollment": replace(PEER, link_policy_sha256="0" * 64)}),
            (paired_binding, paired | {"image": replace(PAIRED_IMAGE, peer_enrollment_sha256="0" * 64)}),
            (replace(paired_binding, domain_uuid=POLICY.simulator.domain_uuid), paired),
        )
        for index, (binding, args) in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(definition.NetworkSmokeDefinitionError):
                definition.build_network_smoke_definition(binding, **args)

    def test_repinned_snapshot_cannot_change_the_reviewed_analysis_machine(self):
        for paired in (False, True):
            binding, args = inputs(paired=paired)
            snapshot = args["snapshot_xml"].replace(b"pc-q35-8.2", b"pc-q35-8.1")
            self.assertNotEqual(snapshot, args["snapshot_xml"])
            args["snapshot_xml"] = snapshot
            repinned = replace(binding, snapshot_xml_sha256=sha256(snapshot).hexdigest())
            with self.subTest(paired=paired), self.assertRaises(definition.NetworkSmokeDefinitionError):
                definition.build_network_smoke_definition(repinned, **args)

    def test_refuses_raw_pin_original_snapshot_and_active_identity_drift(self):
        for paired in (False, True):
            binding, args = inputs(paired=paired)
            submitted = definition.build_network_smoke_definition(binding, **args)
            inactive, active = provider_views(submitted, paired=paired)
            fields = args | dict(inactive_xml=inactive, inactive_sha256=sha256(inactive).hexdigest(),
                                 active_xml=active, active_id=7)
            for change in (
                {"inactive_sha256": sha256(submitted).hexdigest()}, {"baseline_xml": args["baseline_xml"] + b"\n"},
                {"snapshot_xml": args["snapshot_xml"] + b"\n"}, {"active_id": 8}, {"active_id": None},
                {"active_xml": active.replace(OUTPUT.encode(), b"/var/lib/chameleon/another.log")},
                {"active_xml": active.replace(b"3145728", b"3140000")},
            ):
                with self.subTest(paired=paired, keys=tuple(change)), self.assertRaises(definition.NetworkSmokeDefinitionError):
                    definition.validate_network_smoke_definition(binding, **(fields | change))

    def test_refuses_zero_nic_interface_and_paired_device_changes_even_when_repinned(self):
        binding, args = inputs()
        zero = definition.build_network_smoke_definition(binding, **args)
        with self.assertRaises(definition.NetworkSmokeDefinitionError):
            definition.verify_defined_network_smoke_xml(
                binding, **args, observed_xml=zero.replace(b"</devices>", b'<interface type="user" /></devices>'),
            )
        binding, args = inputs(paired=True)
        submitted = definition.build_network_smoke_definition(binding, **args)
        for before, after in (
            (POLICY.analysis.tap_name.encode(), POLICY.simulator.tap_name.encode()),
            (b'hotplug="off"', b'hotplug="on"'), (b'append="on"', b'append="on" input="/dev/null"'),
            (b"</interface>", b'</interface><interface type="user" />'),
        ):
            with self.subTest(before=before), self.assertRaises(definition.NetworkSmokeDefinitionError):
                definition.verify_defined_network_smoke_xml(
                    binding, **args, observed_xml=submitted.replace(before, after, 1),
                )

    def test_prepare_checks_the_image_extent_and_digest_before_reserving_a_console(self):
        boot = inspected_boot()
        effects = Mock()
        effects.inspect.return_value = boot
        effects.reserve.return_value = LogIdentity(7, 34)
        with patch.object(definition, "inspect_boot_artifacts", effects.inspect), patch.object(
            definition, "_reserve_smoke_console", effects.reserve,
        ):
            for paired in (False, True):
                with self.subTest(paired=paired):
                    binding, args = inputs(paired=paired)
                    effects.reset_mock()
                    prepared = definition.prepare_network_smoke_definition(binding, **args)
                    self.assertEqual(effects.mock_calls, [call.inspect(BOOT), call.reserve(BOOT, PurePosixPath(OUTPUT), LogIdentity(7, 31))])
                    self.assertEqual((prepared.run_id, prepared.output_path, prepared.output_identity, prepared.image),
                                     (RUN_ID, OUTPUT, LogIdentity(7, 34), args["image"]))
                    self.assertEqual(prepared.submitted_sha256, sha256(prepared.submitted_xml).hexdigest())
            for change in ({"sha256": "0" * 64}, {"file_bytes": boot.initrd.file_bytes + 1}):
                effects.reset_mock()
                effects.inspect.return_value = replace(boot, initrd=replace(boot.initrd, **change))
                with self.subTest(change=change), self.assertRaisesRegex(definition.NetworkSmokeDefinitionError, "inspected initrd"):
                    definition.prepare_network_smoke_definition(binding, **args)
                effects.reserve.assert_not_called()

    def test_console_path_rejects_invalid_run_id_and_boot_file_collision(self):
        self.assertEqual(definition.network_smoke_console_path(BOOT, RUN_ID), OUTPUT)
        for enrolled, run_id in ((BOOT, RUN_ID.upper()), (BOOT, "../" + RUN_ID),
                                 (replace(BOOT, initrd=replace(BOOT.initrd, path=OUTPUT)), RUN_ID)):
            with self.subTest(run_id=run_id), self.assertRaises(definition.NetworkSmokeDefinitionError):
                definition.network_smoke_console_path(enrolled, run_id)


if __name__ == "__main__":
    unittest.main()
