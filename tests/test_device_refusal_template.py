# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise offline device definitions using only in-memory enrollment data."""

from dataclasses import replace
from hashlib import sha256
from pathlib import PurePosixPath
from unittest import TestCase
from xml.etree import ElementTree as ET

from chameleon.device_refusal import DEVICE_SOCKET, DeviceControl, render_device_definition
from chameleon.virtualization import PreflightError
from test_device_refusal_controls import _BINDING, _NIC, _PATH, _POLICY, _SHARE
from test_simulator_link import ANALYSIS, ANALYSIS_BLANK, DEDICATED_PORT, SECOND_FREE_PORT
from test_virtualization import DOMAIN_XML, SNAPSHOT_XML


def _clean(bus=2):
    xml = ANALYSIS_BLANK.replace(DEDICATED_PORT, DEDICATED_PORT + SECOND_FREE_PORT)
    binding = replace(
        _BINDING, domain_xml_sha256=sha256(xml).hexdigest(),
        snapshot_xml_sha256=sha256(SNAPSHOT_XML.replace(DOMAIN_XML, xml)).hexdigest(),
    )
    return DeviceControl(
        endpoint=replace(ANALYSIS, pci_bus=bus, mac_address="02:00:00:00:ab:cd"),
        binding=binding, policy=replace(_POLICY, lab_binding_sha256=binding.sha256),
        baseline_xml=xml, case="clean", domain_sha256=binding.domain_xml_sha256, share_path=None,
    )


class DeviceDefinitionTests(TestCase):
    def test_clean_preserves_exact_enrolled_bytes(self):
        baseline = _clean()
        self.assertEqual(render_device_definition(baseline, case="clean"), baseline.baseline_xml)

    def test_single_device_matches_the_enrolled_endpoint_and_leaves_other_fields_intact(self):
        share = _PATH + "-second"
        for bus in (2, 3):
            baseline = _clean(bus)
            nic = _NIC.replace(ANALYSIS.mac_address.encode(), baseline.endpoint.mac_address.encode())
            for case, path, device in (
                ("disabled-nic", None, nic),
                ("read-only-share", share, _SHARE.replace(_PATH.encode(), share.encode())),
            ):
                with self.subTest(bus=bus, case=case):
                    rendered = render_device_definition(baseline, case=case, share_path=path)
                    self.assertIs(type(rendered), bytes)
                    self.assertEqual(rendered, render_device_definition(baseline, case=case, share_path=path))
                    expected = ET.fromstring(device.replace(b"0x02", f"0x{bus:02x}".encode()))
                    actual = ET.fromstring(rendered)
                    added = actual.findall(f"devices/{expected.tag}")
                    self.assertEqual(len(added), 1)
                    self.assertEqual(
                        ET.canonicalize(ET.tostring(added[0]), strip_text=True),
                        ET.canonicalize(ET.tostring(expected), strip_text=True),
                    )
                    control = replace(baseline, case=case, share_path=path, domain_sha256=sha256(rendered).hexdigest())
                    control._check_change(ET.fromstring(baseline.baseline_xml), actual)
                    self.assertEqual(baseline, _clean(bus))

    def test_only_clean_controls_can_be_used_as_input(self):
        baseline = _clean()
        for case, path in (("disabled-nic", None), ("read-only-share", _PATH)):
            rendered = render_device_definition(baseline, case=case, share_path=path)
            changed = replace(baseline, case=case, share_path=path, domain_sha256=sha256(rendered).hexdigest())
            for target in ("clean", "disabled-nic", "read-only-share"):
                target_path = _PATH if target == "read-only-share" else None
                with self.subTest(case=case, target=target), self.assertRaises(PreflightError):
                    render_device_definition(changed, case=target, share_path=target_path)
        for invalid in (None, baseline.baseline_xml, baseline.binding):
            with self.subTest(kind=type(invalid)), self.assertRaises(PreflightError):
                render_device_definition(invalid, case="clean")

    def test_invalid_selections_and_paths_are_rejected(self):
        baseline = _clean()
        for case in (None, [], b"clean", "", "disabled-nic ", "enabled-nic"):
            with self.subTest(case=case), self.assertRaises(PreflightError):
                render_device_definition(baseline, case=case)
        for case in ("clean", "disabled-nic"):
            with self.subTest(case=case), self.assertRaises(PreflightError):
                render_device_definition(baseline, case=case, share_path=_PATH)
        for path in (
            None, 1, _PATH.encode(), PurePosixPath(_PATH), "", "/", "relative", "//lab", "/lab//share",
            "/lab/.", "/lab/../share", "/lab/share/", "/lab/'/><source", "/lab/empty\n", "/" + "x" * 256,
        ):
            with self.subTest(path=path), self.assertRaises(PreflightError):
                render_device_definition(baseline, case="read-only-share", share_path=path)

    def test_share_cannot_overlap_the_disk_or_provider_socket(self):
        baseline = _clean()
        for reserved in (PurePosixPath(baseline.binding.disk_path), DEVICE_SOCKET):
            for path in (reserved.parent, reserved, reserved / "empty"):
                with self.subTest(path=path), self.assertRaises(PreflightError):
                    render_device_definition(baseline, case="read-only-share", share_path=str(path))
