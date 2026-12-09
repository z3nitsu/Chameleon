# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from hashlib import sha256
from unittest.mock import Mock
from xml.etree import ElementTree as ET

from chameleon.probe_profile import PROBE_KERNEL_COMMAND_LINE, validate_probe_from_baseline, validate_probe_profile
from chameleon.virtualization import LabBinding, PreflightError, StaticPreflight
from test_virtualization import ACTIVE_XML, DOMAIN_INFO, DOMAIN_XML, SNAPSHOT_XML, binding_data


KERNEL = "/var/lib/chameleon/probe/vmlinuz"
INITRD = "/var/lib/chameleon/probe/initrd"
OUTPUT = "/var/lib/chameleon/probe/output.log"


def add_extensions(raw, *, console=True, aliases=False, model=True):
    domain = ET.fromstring(raw)
    boot = domain.find("os")
    for tag, text in (("kernel", KERNEL), ("initrd", INITRD), ("cmdline", PROBE_KERNEL_COMMAND_LINE)):
        ET.SubElement(boot, tag).text = text
    devices = domain.find("devices")
    serial = ET.SubElement(devices, "serial", type="file")
    ET.SubElement(serial, "source", path=OUTPUT, append="on")
    target = ET.SubElement(serial, "target", type="isa-serial", port="0")
    if model:
        ET.SubElement(target, "model", name="isa-serial")
    if aliases:
        ET.SubElement(serial, "alias", name="serial0")
    if console:
        alias = ET.SubElement(devices, "console", type="file")
        ET.SubElement(alias, "source", path=OUTPUT, append="on")
        ET.SubElement(alias, "target", type="serial", port="0")
        if aliases:
            ET.SubElement(alias, "alias", name="serial0")
    return ET.tostring(domain, encoding="utf-8")


INACTIVE = add_extensions(DOMAIN_XML)
SNAPSHOT = SNAPSHOT_XML.replace(DOMAIN_XML, INACTIVE)
PAUSED = add_extensions(ACTIVE_XML, aliases=True)


def change(raw, path, edit):
    domain = ET.fromstring(raw)
    edit(domain.find(path))
    return ET.tostring(domain, encoding="utf-8")


def verify(*, inactive=INACTIVE, snapshot=SNAPSHOT, active=None, active_id=None, pin=None, **paths):
    binding = LabBinding.from_mapping(binding_data(inactive, snapshot)) if pin is None else pin
    supplied = {"kernel_path": KERNEL, "initrd_path": INITRD, "output_path": OUTPUT} | paths
    return validate_probe_profile(
        binding,
        inactive_xml=inactive,
        snapshot_xml=snapshot,
        active_xml=active,
        active_id=active_id,
        **supplied,
    )


class ProbeProfileTests(unittest.TestCase):
    def test_reviewed_probe_passes_with_and_without_active_domain(self):
        self.assertIsNone(verify())
        self.assertIsNone(verify(active=PAUSED, active_id=7))

    def test_probe_reuses_the_pinned_original_blank_snapshot(self):
        binding = LabBinding.from_mapping(binding_data(DOMAIN_XML, SNAPSHOT_XML))
        fields = dict(
            baseline_xml=DOMAIN_XML, snapshot_xml=SNAPSHOT_XML, inactive_xml=INACTIVE,
            inactive_sha256=sha256(INACTIVE).hexdigest(), kernel_path=KERNEL, initrd_path=INITRD, output_path=OUTPUT,
        )
        self.assertIsNone(validate_probe_from_baseline(binding, **fields))
        self.assertIsNone(validate_probe_from_baseline(binding, **fields, active_xml=PAUSED, active_id=7))
        for key in ("baseline_xml", "snapshot_xml", "inactive_xml"):
            with self.subTest(key=key), self.assertRaisesRegex(PreflightError, "differs from the reviewed digest"):
                validate_probe_from_baseline(binding, **(fields | {key: fields[key] + b"\n"}))

    def test_probe_refuses_core_drift_or_a_snapshot_with_added_devices(self):
        binding = LabBinding.from_mapping(binding_data(DOMAIN_XML, SNAPSHOT_XML))
        changed = INACTIVE.replace(b"3145728", b"3130000")
        fields = dict(
            baseline_xml=DOMAIN_XML, snapshot_xml=SNAPSHOT_XML, inactive_xml=changed,
            inactive_sha256=sha256(changed).hexdigest(), kernel_path=KERNEL, initrd_path=INITRD, output_path=OUTPUT,
        )
        with self.assertRaisesRegex(PreflightError, "outside its boot settings"):
            validate_probe_from_baseline(binding, **fields)
        wrong = LabBinding.from_mapping(binding_data(DOMAIN_XML, SNAPSHOT))
        with self.assertRaisesRegex(PreflightError, "outside the Blackout profile"):
            validate_probe_from_baseline(wrong, **(fields | {
                "snapshot_xml": SNAPSHOT, "inactive_xml": INACTIVE, "inactive_sha256": sha256(INACTIVE).hexdigest(),
            }))

    def test_omitted_auto_generated_model_and_console_are_supported(self):
        inactive = add_extensions(DOMAIN_XML, console=False, model=False)
        snapshot = SNAPSHOT_XML.replace(DOMAIN_XML, inactive)
        active = add_extensions(ACTIVE_XML, console=False, aliases=True, model=False)
        self.assertIsNone(verify(inactive=inactive, snapshot=snapshot, active=active, active_id=7))

    def test_unmodified_blackout_preflight_rejects_extensions_even_when_pinned(self):
        runner = Mock(side_effect=[DOMAIN_INFO, INACTIVE])
        binding = LabBinding.from_mapping(binding_data(INACTIVE, SNAPSHOT))
        with self.assertRaisesRegex(PreflightError, "outside the Blackout profile"):
            StaticPreflight(runner).check(binding)

    def test_raw_pinning_precedes_projection_for_definition_and_snapshot(self):
        binding = LabBinding.from_mapping(binding_data(INACTIVE, SNAPSHOT))
        for args in ({"inactive": INACTIVE + b"\n"}, {"snapshot": SNAPSHOT + b"\n"}):
            with self.subTest(args=tuple(args)), self.assertRaisesRegex(PreflightError, "differs from the reviewed digest"):
                verify(pin=binding, **args)

    def test_boot_entries_must_be_unique_exact_leaf_values_in_each_definition(self):
        variants = (
            INACTIVE.replace(KERNEL.encode(), b"/other/kernel"),
            INACTIVE.replace(INITRD.encode(), b"/other/initrd"),
            INACTIVE.replace(b"rdinit=/init", b"rdinit=/bin/sh"),
            INACTIVE.replace(b" quiet", b"  quiet"),
            INACTIVE.replace(b"<kernel>", b"<kernel unknown='yes'>"),
            INACTIVE.replace(b"</cmdline>", b"<append/>\n</cmdline>"),
            INACTIVE.replace(b"</kernel>", b"</kernel><kernel>/another</kernel>"),
            INACTIVE.replace(b"</initrd>", b"</initrd>unexpected"),
            INACTIVE.replace(b"<boot dev=\"hd\" />", b""),
        )
        for variant in variants:
            with self.subTest(variant=variant[:250]), self.assertRaises(PreflightError):
                verify(inactive=variant)
        with self.assertRaisesRegex(PreflightError, "initrd differs"):
            verify(snapshot=SNAPSHOT.replace(INITRD.encode(), b"/other/initrd"))
        with self.assertRaisesRegex(PreflightError, "kernel differs"):
            verify(active=PAUSED.replace(KERNEL.encode(), b"/other/kernel"), active_id=7)

    def test_rejects_incorrect_serial_device_source_target_and_children(self):
        for old, new in (
            (b'<serial type="file">', b'<serial type="pipe">'),
            (b'<serial type="file">', b'<serial type="file" input="yes">'),
            (OUTPUT.encode(), b"/var/lib/chameleon/probe/wrong.log"),
            (b'append="on"', b'append="off"'),
            (b' append="on"', b''),
            (b'append="on"', b'append="on" in="/var/lib/chameleon/input"'),
            (b'port="0"', b'port="1"'),
            (b'type="isa-serial"', b'type="pci-serial"'),
            (b'<model name="isa-serial" />', b'<model name="usb-serial" />'),
            (b'</serial>', b'<log file="/var/lib/chameleon/probe/output.log"/></serial>'),
            (b'</serial>', b'<alias name="serial0"/></serial>'),
            (b'</serial>', b'</serial><serial type="file"/>'),
        ):
            with self.subTest(new=new), self.assertRaises(PreflightError):
                verify(inactive=INACTIVE.replace(old, new, 1))

    def test_console_is_only_a_matching_alias_of_serial_port_zero(self):
        for variant in (
            change(INACTIVE, "devices/console/source", lambda node: node.set("path", "/other/log")),
            change(INACTIVE, "devices/console/source", lambda node: node.set("append", "off")),
            change(INACTIVE, "devices/console/target", lambda node: node.set("type", "virtio")),
            change(INACTIVE, "devices/console/target", lambda node: node.set("port", "1")),
            change(INACTIVE, "devices", lambda node: ET.SubElement(node, "console", type="file")),
            change(INACTIVE, "devices", lambda node: node.remove(node.find("serial"))),
        ):
            with self.subTest(variant=variant[-400:]), self.assertRaises(PreflightError):
                verify(inactive=variant)

        active = change(PAUSED, "devices/console/alias", lambda node: node.set("name", "console0"))
        with self.assertRaisesRegex(PreflightError, "alias differs"):
            verify(active=active, active_id=7)
        active = change(PAUSED, "devices/serial", lambda node: node.remove(node.find("alias")))
        with self.assertRaisesRegex(PreflightError, "lacks the expected serial0"):
            verify(active=active, active_id=7)

    def test_projection_does_not_remove_other_devices_or_bypass_original_profile(self):
        for path, device in (
            ("devices", "interface"), ("devices", "filesystem"), ("devices", "channel"),
            ("devices", "vsock"), ("os", "loader"),
        ):
            xml = change(INACTIVE, path, lambda node: ET.SubElement(node, device))
            with self.subTest(device=device), self.assertRaisesRegex(PreflightError, "outside the Blackout profile"):
                verify(inactive=xml)
        bad_snapshot = change(SNAPSHOT, "domain/devices", lambda node: ET.SubElement(node, "interface", type="user"))
        with self.assertRaisesRegex(PreflightError, "outside the Blackout profile"):
            verify(snapshot=bad_snapshot)
        with self.assertRaisesRegex(PreflightError, "settings differ"):
            verify(active=PAUSED.replace(b"3145728", b"3130000"), active_id=7)
        with self.assertRaisesRegex(PreflightError, "powered-off internal"):
            verify(snapshot=SNAPSHOT.replace(b"<state>shutoff", b"<state>running"))

    def test_rejects_unbound_badly_formed_or_oversized_inputs(self):
        for args in (
            {"active": PAUSED}, {"active_id": 7}, {"active": PAUSED, "active_id": True},
            {"active": PAUSED, "active_id": 8}, {"active": PAUSED, "active_id": 0},
            {"kernel_path": "../vmlinuz"}, {"kernel_path": INITRD},
            {"output_path": "/var/lib/chameleon/lab/analysis.qcow2"},
            {"output_path": "/var/lib/chameleon/../outside.log"},
            {"inactive": b""}, {"snapshot": b" " * (256 * 1024 + 1)},
            {"active": b"<?processing instruction?>" + PAUSED, "active_id": 7},
        ):
            with self.subTest(args=tuple(args)), self.assertRaises(PreflightError):
                verify(**args)
