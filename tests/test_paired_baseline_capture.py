# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from hashlib import sha256
import unittest

from chameleon.paired_baseline_capture import bind_paired_baseline, require_paired_baseline_domain
from chameleon.virtualization import LabBinding, PreflightError, _MAX_XML_BYTES
from test_simulator_link import ANALYSIS, ANALYSIS_BLANK, DEDICATED_PORT, SECOND_FREE_PORT, SIMULATOR, SIMULATOR_BLANK
from test_virtualization import DISK_PATH, DOMAIN_XML, SNAPSHOT_NAME, SNAPSHOT_XML


def _bind(*, endpoint=ANALYSIS, baseline=ANALYSIS_BLANK, snapshot=None):
    if snapshot is None:
        snapshot = SNAPSHOT_XML.replace(DOMAIN_XML, baseline)
    return bind_paired_baseline(
        endpoint, disk_path=DISK_PATH, snapshot_name=SNAPSHOT_NAME, baseline_xml=baseline, snapshot_xml=snapshot,
    )


class PairedBaselineCaptureTests(unittest.TestCase):
    def test_standalone_baseline_check_requires_exact_binding_and_safe_port(self):
        binding = _bind()
        self.assertEqual(require_paired_baseline_domain(ANALYSIS, binding, ANALYSIS_BLANK), "chameleon-analysis")
        with self.assertRaisesRegex(PreflightError, "differs from the reviewed digest"):
            require_paired_baseline_domain(ANALYSIS, binding, ANALYSIS_BLANK + b"\n")
        unsafe = ANALYSIS_BLANK.replace(b"hotplug='off'", b"hotplug='on'")
        repinned = replace(binding, domain_xml_sha256=sha256(unsafe).hexdigest())
        with self.assertRaisesRegex(PreflightError, "explicitly disable hotplug"):
            require_paired_baseline_domain(ANALYSIS, repinned, unsafe)

    def test_pins_exact_original_xml_bytes(self):
        baseline = ANALYSIS_BLANK.replace(b"\n", b"\r\n")
        snapshot = SNAPSHOT_XML.replace(DOMAIN_XML, baseline)
        self.assertEqual(_bind(baseline=baseline, snapshot=snapshot), LabBinding(
            domain_uuid=ANALYSIS.domain_uuid,
            snapshot_name=SNAPSHOT_NAME,
            disk_path=DISK_PATH,
            domain_xml_sha256=sha256(baseline).hexdigest(),
            snapshot_xml_sha256=sha256(snapshot).hexdigest(),
        ))
        self.assertNotEqual(_bind().domain_xml_sha256, sha256(baseline).hexdigest())

    def test_other_available_enrolled_root_port_is_supported(self):
        baseline = ANALYSIS_BLANK.replace(DEDICATED_PORT, DEDICATED_PORT + SECOND_FREE_PORT)
        self.assertEqual(_bind(baseline=baseline, endpoint=replace(ANALYSIS, pci_bus=3)), _bind(baseline=baseline))

    def test_snapshot_requires_the_enrolled_port_even_when_inactive_xml_is_valid(self):
        for endpoint, baseline in ((ANALYSIS, ANALYSIS_BLANK), (SIMULATOR, SIMULATOR_BLANK)):
            original = SNAPSHOT_XML.replace(DOMAIN_XML, baseline)
            self.assertEqual(original.count(DEDICATED_PORT), 1)
            self.assertEqual(_bind(endpoint=endpoint, baseline=baseline).snapshot_xml_sha256, sha256(original).hexdigest())
            for fault, port in (("absent", b""), ("hotplug", DEDICATED_PORT.replace(b"hotplug='off'", b"hotplug='on'"))):
                with self.subTest(endpoint=endpoint.tap_name, fault=fault):
                    with self.assertRaises(PreflightError):
                        _bind(endpoint=endpoint, baseline=baseline, snapshot=original.replace(DEDICATED_PORT, port))

    def test_rejects_missing_repeated_occupied_or_hotplug_root_port(self):
        cases = (
            (ANALYSIS, DOMAIN_XML, "exactly one PCIe root port"),
            (ANALYSIS, ANALYSIS_BLANK.replace(DEDICATED_PORT, DEDICATED_PORT * 2), "exactly one PCIe root port"),
            (replace(ANALYSIS, pci_bus=1), ANALYSIS_BLANK, "occupies the dedicated interface PCI bus"),
            (ANALYSIS, ANALYSIS_BLANK.replace(b" hotplug='off'", b""), "explicitly disable hotplug"),
            (ANALYSIS, ANALYSIS_BLANK.replace(b"hotplug='off'", b"hotplug='on'"), "explicitly disable hotplug"),
        )
        for endpoint, baseline, reason in cases:
            with self.subTest(reason=reason, bus=endpoint.pci_bus), self.assertRaisesRegex(PreflightError, reason):
                _bind(endpoint=endpoint, baseline=baseline)

    def test_rejects_foreign_or_unusable_snapshot_definitions(self):
        snapshot = SNAPSHOT_XML.replace(DOMAIN_XML, ANALYSIS_BLANK)
        for before, after, reason in (
            (b"chameleon-analysis", b"foreign-analysis", "domain identity"),
            (ANALYSIS.domain_uuid.encode(), b"22222222-2222-4222-8222-222222222222", "domain identity"),
            (DISK_PATH.encode(), b"/foreign.qcow2", "bound local QCOW2"),
            (b"<state>shutoff</state>", b"<state>running</state>", "powered-off internal disk snapshot"),
            (SNAPSHOT_NAME.encode(), b"old-snapshot", "powered-off internal disk snapshot"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PreflightError, reason):
                _bind(snapshot=snapshot.replace(before, after))

    def test_rejects_unsupported_inactive_domain(self):
        for baseline, reason in (
            (ANALYSIS_BLANK.replace(b"chameleon-analysis", b"invalid name"), "unsupported name"),
            (ANALYSIS_BLANK.replace(b"</devices>", b"<interface type='user'/></devices>"), "outside the Blackout profile"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PreflightError, reason):
                _bind(baseline=baseline)

    def test_refuses_empty_oversized_and_nonbyte_captures(self):
        for raw in (b"", b" " * (_MAX_XML_BYTES + 1), "<domain/>", bytearray(ANALYSIS_BLANK)):
            with self.subTest(raw_type=type(raw)), self.assertRaisesRegex(PreflightError, "bounded nonempty XML bytes"):
                _bind(baseline=raw, snapshot=SNAPSHOT_XML)
            with self.subTest(raw_type=type(raw)), self.assertRaisesRegex(PreflightError, "bounded nonempty XML bytes"):
                _bind(snapshot=raw)


if __name__ == "__main__":
    unittest.main()
