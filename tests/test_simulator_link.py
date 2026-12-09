# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from hashlib import sha256
import unittest
from xml.etree import ElementTree as ET

from chameleon.simulator_link import (
    LinkBridge, LinkEndpoint, LinkRole, LinkView, SimulatorLinkError, SimulatorLinkPolicy,
    inspect_simulator_link, render_interface_xml,
)
from chameleon.virtualization import PreflightError, _check_domain
from test_virtualization import DOMAIN_UUID, DOMAIN_XML, LabBinding, binding_data


ANALYSIS = LinkEndpoint(DOMAIN_UUID, "chana0", "02:00:00:00:00:01", pci_bus=2)
SIMULATOR = LinkEndpoint("0c8c062b-8b69-47ec-9131-30777eed07a0", "chans0", "02:00:00:00:00:02", pci_bus=2)
POLICY = SimulatorLinkPolicy(ANALYSIS, SIMULATOR, LinkBridge("chanbr0", 12))
DEDICATED_PORT = b"""    <controller type='pci' index='2' model='pcie-root-port'>
      <model name='pcie-root-port'/>
      <target chassis='2' port='0x18' hotplug='off'/>
      <address type='pci' domain='0x0000' bus='0x00' slot='0x03' function='0x0'/>
    </controller>
"""
SECOND_FREE_PORT = (
    DEDICATED_PORT.replace(b"index='2'", b"index='3'").replace(b"slot='0x03'", b"slot='0x04'")
    .replace(b"chassis='2' port='0x18'", b"chassis='3' port='0x20'")
)
ANALYSIS_BLANK = DOMAIN_XML.replace(b"    <controller type='sata'", DEDICATED_PORT + b"    <controller type='sata'")
SIMULATOR_BLANK = ANALYSIS_BLANK.replace(DOMAIN_UUID.encode(), SIMULATOR.domain_uuid.encode()).replace(
    b"chameleon-analysis", b"chameleon-simulator",
)


def domain_xml(role: LinkRole, *, view: LinkView = LinkView.DECLARED) -> bytes:
    base = ANALYSIS_BLANK if role is LinkRole.ANALYSIS else SIMULATOR_BLANK
    domain = ET.fromstring(base)
    interface = ET.fromstring(render_interface_xml(POLICY, role))
    if view is LinkView.ACTIVE:
        domain.set("id", "7" if role is LinkRole.ANALYSIS else "8")
        ET.SubElement(interface, "alias", name="net0")
    domain.find("devices").append(interface)
    return ET.tostring(domain, encoding="utf-8")


def review(*, view=LinkView.DECLARED, analysis_xml=None, simulator_xml=None, **ids):
    return inspect_simulator_link(
        POLICY, analysis_xml=domain_xml(LinkRole.ANALYSIS, view=view) if analysis_xml is None else analysis_xml,
        simulator_xml=domain_xml(LinkRole.SIMULATOR, view=view) if simulator_xml is None else simulator_xml,
        view=view, **ids,
    )


def edit(raw, xpath, operation):
    domain = ET.fromstring(raw)
    operation(domain.find(xpath))
    return ET.tostring(domain, encoding="utf-8")


class SimulatorLinkTests(unittest.TestCase):
    def test_native_interface_rendering_is_deterministic_and_role_bound(self):
        expected = (
            b'<interface type="ethernet"><mac address="02:00:00:00:00:01" /><target dev="chana0" managed="no" />'
            b'<model type="virtio" /><driver name="qemu" />'
            b'<address type="pci" domain="0x0000" bus="0x02" slot="0x00" function="0x0" /></interface>'
        )
        self.assertEqual(render_interface_xml(POLICY, LinkRole.ANALYSIS), expected)
        self.assertEqual(render_interface_xml(POLICY, "analysis"), expected)
        self.assertEqual(
            render_interface_xml(POLICY, LinkRole.SIMULATOR),
            expected.replace(b"chana0", b"chans0").replace(b"00:01", b"00:02"),
        )
        with self.assertRaises(SimulatorLinkError):
            render_interface_xml(POLICY, "foreign")

    def test_validates_both_roles_and_preserves_the_non_nic_domain_xml(self):
        analysis = domain_xml(LinkRole.ANALYSIS)
        result = review(analysis_xml=analysis)
        self.assertEqual(result.analysis.domain_without_interface, ET.tostring(ET.fromstring(ANALYSIS_BLANK)))
        self.assertEqual(result.simulator.domain_without_interface, ET.tostring(ET.fromstring(SIMULATOR_BLANK)))
        self.assertEqual(result.analysis.domain_xml_sha256, sha256(analysis).hexdigest())
        self.assertEqual(result.simulator.domain_uuid, SIMULATOR.domain_uuid)
        self.assertEqual(result.enrolled_bridge, POLICY.bridge)
        self.assertEqual(result.link_policy_sha256, POLICY.sha256)
        self.assertFalse(result.live_containment_verified)
        self.assertEqual(result.analysis.pci_address, (0, 2, 0, 0))

        independent = LabBinding.from_mapping(binding_data(ANALYSIS_BLANK))
        with self.assertRaises(PreflightError):
            _check_domain(ET.fromstring(analysis), independent, "chameleon-analysis")
        _check_domain(ET.fromstring(result.analysis.domain_without_interface), independent, "chameleon-analysis")

        wrong_emulator = edit(analysis, "devices/emulator", lambda emulator: setattr(emulator, "text", "/other/emulator"))
        projected = ET.fromstring(review(analysis_xml=wrong_emulator).analysis.domain_without_interface)
        with self.assertRaisesRegex(PreflightError, "packaged QEMU emulator path"):
            _check_domain(projected, independent, "chameleon-analysis")

    def test_declared_inactive_and_active_views_agree_on_the_enrolled_address(self):
        declared = review(view=LinkView.DECLARED)
        inactive = review(view=LinkView.INACTIVE)
        self.assertEqual(declared.analysis.pci_address, inactive.analysis.pci_address)
        self.assertIsNone(inactive.analysis.alias)
        active = review(view=LinkView.ACTIVE, analysis_active_id=7, simulator_active_id=8)
        self.assertEqual(inactive.analysis.pci_address, active.analysis.pci_address)
        self.assertEqual((active.analysis.active_id, active.simulator.active_id), (7, 8))
        self.assertEqual(active.simulator.alias, "net0")
        for fields in (
            {"view": LinkView.ACTIVE},
            {"view": LinkView.ACTIVE, "analysis_active_id": 7, "simulator_active_id": 7},
            {"view": LinkView.ACTIVE, "analysis_active_id": 9, "simulator_active_id": 8},
            {"view": LinkView.ACTIVE, "analysis_active_id": True, "simulator_active_id": 8},
            {"view": LinkView.INACTIVE, "analysis_active_id": 7},
            {"analysis_xml": domain_xml(LinkRole.ANALYSIS, view=LinkView.ACTIVE)},
        ):
            with self.subTest(fields=tuple(fields)), self.assertRaises(SimulatorLinkError):
                review(**fields)

    def test_refuses_unenrolled_roles_or_shared_identities(self):
        for endpoint in (
            dict(tap_name="../tap"), dict(tap_name="vnet12"), dict(tap_name="lo"), dict(tap_name="x" * 16),
            dict(mac_address="03:00:00:00:00:01"), dict(mac_address="00:00:00:00:00:01"),
            dict(mac_address="02:AA:00:00:00:01"), dict(domain_uuid="0" * 36),
            dict(domain_uuid="00000000-0000-0000-0000-000000000000"),
            dict(pci_bus=True), dict(pci_bus=0), dict(pci_bus=256), dict(pci_bus="2"),
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises(SimulatorLinkError):
                replace(ANALYSIS, **endpoint)
        for simulator in (
            replace(SIMULATOR, domain_uuid=ANALYSIS.domain_uuid), replace(SIMULATOR, tap_name=ANALYSIS.tap_name),
            replace(SIMULATOR, mac_address=ANALYSIS.mac_address), replace(SIMULATOR, tap_name=POLICY.bridge.name),
        ):
            with self.subTest(simulator=simulator), self.assertRaises(SimulatorLinkError):
                replace(POLICY, simulator=simulator)
        for ifindex in (False, 0, -1, 2**31, "12"):
            with self.assertRaises(SimulatorLinkError):
                LinkBridge("chanbr0", ifindex)
        self.assertNotEqual(POLICY.sha256, replace(POLICY, bridge=LinkBridge("chanbr0", 13)).sha256)
        shifted = replace(POLICY, analysis=replace(ANALYSIS, pci_bus=255))
        self.assertIn(b'bus="0xff"', render_interface_xml(shifted, LinkRole.ANALYSIS))
        self.assertNotEqual(POLICY.sha256, shifted.sha256)

    def test_each_view_requires_one_matching_explicit_root_port(self):
        selector = "controller[@type='pci'][@index='2']"
        for view in LinkView:
            good = domain_xml(LinkRole.ANALYSIS, view=view)
            ids = {"analysis_active_id": 7, "simulator_active_id": 8} if view is LinkView.ACTIVE else {}
            bad_cases = (
                edit(good, "devices", lambda node: node.remove(node.find(selector))),
                edit(good, f"devices/{selector}", lambda node: node.set("model", "pcie-switch-downstream-port")),
                edit(good, f"devices/{selector}", lambda node: node.set("index", "3")),
                edit(good, "devices", lambda node: node.append(ET.Element("controller", type="pci", index="2", model="pcie-root-port"))),
                edit(good, f"devices/{selector}", lambda node: node.set("index", "02")),
            )
            for bad in bad_cases:
                with self.subTest(view=view), self.assertRaisesRegex(SimulatorLinkError, "root port|indexes"):
                    review(view=view, analysis_xml=bad, **ids)

    def test_a_different_free_port_cannot_replace_the_enrolled_placement_in_any_view(self):
        for view in LinkView:
            good = domain_xml(LinkRole.ANALYSIS, view=view)
            shifted = edit(good, "devices/interface/address", lambda node: node.set("bus", "0x03"))
            shifted = shifted.replace(b"</devices>", SECOND_FREE_PORT + b"</devices>")
            ids = {"analysis_active_id": 7, "simulator_active_id": 8} if view is LinkView.ACTIVE else {}
            with self.subTest(view=view), self.assertRaisesRegex(SimulatorLinkError, "PCI address"):
                review(view=view, analysis_xml=shifted, **ids)

    def test_each_role_can_pin_its_own_bus_number(self):
        policy = replace(POLICY, simulator=replace(SIMULATOR, pci_bus=3))
        simulator_xml = SIMULATOR_BLANK.replace(
            b"</devices>", SECOND_FREE_PORT + render_interface_xml(policy, LinkRole.SIMULATOR) + b"</devices>",
        )
        result = inspect_simulator_link(policy, analysis_xml=domain_xml(LinkRole.ANALYSIS), simulator_xml=simulator_xml)
        self.assertEqual(result.analysis.pci_address, (0, 2, 0, 0))
        self.assertEqual(result.simulator.pci_address, (0, 3, 0, 0))

    def test_refuses_duplicate_nics_swapped_roles_and_unknown_fields(self):
        good = domain_xml(LinkRole.ANALYSIS)
        duplicates = good.replace(b"</interface>", b"</interface>" + render_interface_xml(POLICY, LinkRole.ANALYSIS))
        nested = good.replace(b"</devices>", b"<wrapper><interface/></wrapper></devices>")
        for bad in (
            ANALYSIS_BLANK, duplicates, nested, domain_xml(LinkRole.SIMULATOR),
            good.replace(b"chana0", b"chans0"), good.replace(b"00:01\"", b"00:02\""),
            good.replace(b'managed="no"', b'managed="yes"'), good.replace(b' managed="no"', b""),
            good.replace(b'type="ethernet"', b'type="bridge"'),
            good.replace(b'<driver name="qemu" />', b'<driver name="vhost" />'),
            good.replace(b'<driver name="qemu" />', b'<driver name="qemu" queues="2" />'),
            good.replace(b'<driver name="qemu" />', b'<driver name="qemu"><host csum="off"/></driver>'),
            good.replace(b'<model type="virtio" />', b'<model type="virtio"/><model type="virtio"/>'),
            good.replace(b"</interface>", b"</interface>unexpected"),
        ):
            with self.subTest(bad=bad[-250:]), self.assertRaises(SimulatorLinkError):
                review(analysis_xml=bad)

    def test_refuses_native_options_that_create_alternate_paths(self):
        good = domain_xml(LinkRole.ANALYSIS)
        for alternate in (
            b"<source bridge='other'/>", b"<backend tap='/dev/custom'/>", b"<script path='/fixture/setup'/>",
            b"<downscript path='/fixture/teardown'/>", b"<ip address='192.0.2.9'/>", b"<guest dev='eth1'/>",
            b"<portForward proto='tcp'/>", b"<rom file='/fixture/rom'/>", b"<filterref filter='foreign'/>",
            b"<link state='down'/>", b"<vlan/>", b"<alias name='ua-other'/>",
        ):
            with self.subTest(alternate=alternate), self.assertRaises(SimulatorLinkError):
                review(analysis_xml=good.replace(b"</interface>", alternate + b"</interface>"))
        for alternate in (
            b"<hostdev/>", b"<filesystem/>", b"<vsock/>", b"<serial type='unix'/>", b"<disk type='network'/>",
            b"<rng model='virtio'><backend model='egd' type='tcp'/></rng>",
        ):
            with self.subTest(alternate=alternate), self.assertRaises(SimulatorLinkError):
                review(analysis_xml=good.replace(b"</devices>", alternate + b"</devices>"))
        raw = good.replace(b"</domain>", b"<q:commandline xmlns:q='http://libvirt.org/schemas/domain/qemu/1.0'/></domain>")
        with self.assertRaises(SimulatorLinkError):
            review(analysis_xml=raw)

    def test_refuses_changed_alias_and_noncanonical_or_occupied_pci_address(self):
        active = domain_xml(LinkRole.ANALYSIS, view=LinkView.ACTIVE)
        for raw in (
            active.replace(b'<alias name="net0" />', b""), active.replace(b"net0", b"net1"),
            edit(active, "devices/disk", lambda disk: ET.SubElement(disk, "alias", name="net0")),
            active.replace(b'bus="0x02"', b'bus="0x2"'),
            active.replace(b'bus="0x02" slot="0x00"', b'bus="0x01" slot="0x00"'),
            active.replace(b'bus="0x02" slot="0x00"', b'bus="0x02" slot="0x20"'),
            active.replace(b'bus="0x02" slot="0x00" function="0x0"', b'bus="0x02" slot="0x00" function="0x1"'),
            edit(active, "devices/interface/address", lambda element: element.set("multifunction", "on")),
            edit(active, "devices/interface", lambda element: element.remove(element.find("address"))),
            edit(active, "devices/disk/address", lambda address: address.set("bus", "0x02")),
            edit(active, "devices/disk/address", lambda address: address.attrib.update(bus="2", function="0x1")),
        ):
            with self.subTest(raw=raw[-170:]), self.assertRaises(SimulatorLinkError):
                review(view=LinkView.ACTIVE, analysis_xml=raw, analysis_active_id=7, simulator_active_id=8)

    def test_refuses_oversized_deep_malformed_or_nonbytes_inputs(self):
        good = domain_xml(LinkRole.ANALYSIS)
        deep = good.replace(b"</domain>", b"<nested>" * 70 + b"</nested>" * 70 + b"</domain>")
        for bad in ("invalid", b"", b" " * 262145, b"<!DOCTYPE domain>" + good, good[:-1], deep):
            with self.subTest(format=type(bad).__name__), self.assertRaises(SimulatorLinkError):
                review(analysis_xml=bad)


if __name__ == "__main__":
    unittest.main()
