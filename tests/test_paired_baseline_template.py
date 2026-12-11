# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
import unittest
from xml.etree import ElementTree as ET

from chameleon.network_smoke_definition import build_network_smoke_definition
from chameleon.network_smoke_enrollment import enroll_analysis_peer
from chameleon.paired_baseline_template import PairedBaselineTemplateError, render_paired_baseline
from chameleon.simulator_link import inspect_simulator_link
from chameleon.simulator_paired_definition import build_paired_simulator_definition
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.virtualization import LabBinding
from test_network_smoke_definition import BOOT as ANALYSIS_BOOT, PAIRED_IMAGE as ANALYSIS_IMAGE
from test_simulator_link import POLICY
from test_simulator_paired_definition import BOOT as SIMULATOR_BOOT, BOOT_POLICY as SIMULATOR_BOOT_POLICY
from test_simulator_paired_definition import IMAGE as SIMULATOR_IMAGE, SIMULATOR_DISK
from test_smoke_definition import RUN_ID
from test_virtualization import DISK_PATH, DOMAIN_XML, SNAPSHOT_XML, binding_data


MACHINE = "pc-q35-8.2"


class PairedBaselineTemplateTests(unittest.TestCase):
    def test_both_roles_feed_the_reviewed_builders_and_reserve_either_bus(self) -> None:
        for analysis_bus, simulator_bus in ((1, 2), (2, 1)):
            with self.subTest(analysis_bus=analysis_bus, simulator_bus=simulator_bus):
                policy = replace(POLICY, analysis=replace(POLICY.analysis, pci_bus=analysis_bus),
                                 simulator=replace(POLICY.simulator, pci_bus=simulator_bus))
                baselines = []
                for endpoint, name, disk, memory, vcpus in (
                    (policy.analysis, "paired-analysis", DISK_PATH, 3072, 2),
                    (policy.simulator, "paired-simulator", SIMULATOR_DISK, 512, 1),
                ):
                    inputs = dict(name=name, disk_path=disk, machine=MACHINE, memory_mib=memory, vcpus=vcpus)
                    baseline = render_paired_baseline(endpoint, **inputs)
                    self.assertEqual(baseline, render_paired_baseline(endpoint, **inputs))
                    domain = ET.fromstring(baseline)
                    self.assertEqual(domain.findtext("uuid"), endpoint.domain_uuid)
                    self.assertEqual(domain.findtext("memory"), str(memory * 1024))
                    self.assertEqual(domain.findtext("vcpu"), str(vcpus))
                    self.assertEqual(domain.find("os/type").attrib, {"arch": "x86_64", "machine": MACHINE})
                    devices = domain.find("devices")
                    for element in ("interface", "serial", "console", "graphics", "channel", "hostdev", "filesystem"):
                        self.assertIsNone(devices.find(element))
                    self.assertIsNone(domain.find("os/kernel"))
                    self.assertEqual(devices.find("video/model").attrib, {"type": "none"})
                    self.assertEqual(devices.find("watchdog").attrib, {"model": "itco", "action": "poweroff"})
                    self.assertEqual(devices.find("disk/source").attrib, {"file": disk})
                    self.assertEqual(int(devices.find("disk/address").get("bus"), 16), 3 - endpoint.pci_bus)
                    reserved = devices.find(f"controller[@type='pci'][@index='{endpoint.pci_bus}']")
                    self.assertIsNotNone(reserved)
                    self.assertEqual(reserved.get("model"), "pcie-root-port")
                    self.assertEqual(reserved.find("target").get("hotplug"), "off")

                    # Tests supply a synthetic offline snapshot to exercise the original definition validators.
                    snapshot = SNAPSHOT_XML.replace(DOMAIN_XML, baseline)
                    binding = LabBinding.from_mapping(binding_data(baseline, snapshot) | {
                        "domain_uuid": endpoint.domain_uuid, "disk_path": disk,
                    })
                    baselines.append((binding, dict(baseline_xml=baseline, snapshot_xml=snapshot,
                                                    run_id=RUN_ID, link_policy=policy)))

                (analysis_binding, analysis), (simulator_binding, simulator) = baselines
                analysis_peer = enroll_analysis_peer(policy)
                simulator_peer = enroll_simulator_peer(SIMULATOR_BOOT, policy)
                analysis_xml = build_network_smoke_definition(
                    analysis_binding, **analysis, boot_policy=ANALYSIS_BOOT, peer_enrollment=analysis_peer,
                    image=replace(ANALYSIS_IMAGE, peer_enrollment_sha256=analysis_peer.sha256),
                )
                simulator_xml = build_paired_simulator_definition(
                    simulator_binding, **simulator, boot_policy=SIMULATOR_BOOT_POLICY, simulator_boot=SIMULATOR_BOOT,
                    peer_enrollment=simulator_peer, image=replace(SIMULATOR_IMAGE, peer_enrollment_sha256=simulator_peer.sha256),
                )
                observed = inspect_simulator_link(policy, analysis_xml=analysis_xml, simulator_xml=simulator_xml)
                self.assertEqual(observed.analysis.pci_address, (0, analysis_bus, 0, 0))
                self.assertEqual(observed.simulator.pci_address, (0, simulator_bus, 0, 0))

    def test_refuses_invalid_or_unbounded_template_inputs(self) -> None:
        defaults = dict(endpoint=POLICY.analysis, name="paired-analysis", disk_path=DISK_PATH,
                        machine=MACHINE, memory_mib=3072, vcpus=2)
        cases = (
            ("endpoint", None, "paired endpoint"),
            ("endpoint", replace(POLICY.analysis, pci_bus=3), "PCI bus 1 or 2"),
            ("name", "domain<name>", "domain name"),
            ("disk_path", "relative.qcow2", "canonical absolute"),
            ("disk_path", "/safe/../alias.qcow2", "canonical absolute"),
            ("disk_path", "/safe/disk.raw", "canonical absolute"),
            ("machine", "q35", "versioned x86-64 Q35"),
            ("machine", "pc-i440fx-8.2", "versioned x86-64 Q35"),
            ("memory_mib", 127, "bounded memory"),
            ("memory_mib", 3073, "bounded memory"),
            ("vcpus", True, "bounded memory"),
            ("vcpus", 3, "bounded memory"),
        )
        for field, value, message in cases:
            with self.subTest(field=field, value=value), self.assertRaisesRegex(PairedBaselineTemplateError, message):
                render_paired_baseline(**(defaults | {field: value}))


if __name__ == "__main__":
    unittest.main()
