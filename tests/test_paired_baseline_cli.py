# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

from chameleon import paired_cli, paired_lab_config
from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError
from chameleon.paired_baseline_template import render_paired_baseline
from chameleon.storage import StoragePolicy, inspect_storage
from chameleon.virtualization import LabBinding
from test_paired_link_enrollment import TOPOLOGY, VIEW, invoke
from test_storage import VIRTUAL, image, snapshot
from test_virtualization import DISK_PATH, DOMAIN_XML, SNAPSHOT_NAME, SNAPSHOT_XML


class BaselineSelectionTests(unittest.TestCase):
    def test_refusal_endpoint_requires_exact_fields_and_valid_device_identity(self):
        path = Path("endpoint.json")
        endpoint = TOPOLOGY.link.simulator
        data = asdict(endpoint)
        raw = json.dumps(data).encode()
        with (
            patch.object(paired_lab_config, "_require_linux") as require_linux,
            patch.object(paired_lab_config, "_read_operator_file", return_value=raw) as read,
        ):
            self.assertEqual(paired_lab_config.load_refusal_endpoint(path), endpoint)
            require_linux.assert_called_once()
            read.assert_called_once_with(path, limit=MAX_CONFIG_BYTES, label="device refusal endpoint")
            invalid = [
                data | {"schema_version": 1}, data | {"pci_bus": True}, data | {"pci_bus": 0},
                data | {"mac_address": "ff:ff:ff:ff:ff:ff"}, data | {"tap_name": "lo"}, data | {"domain_uuid": None},
                {k: v for k, v in data.items() if k != "pci_bus"}, asdict(TOPOLOGY),
            ]
            for content in [*(json.dumps(item).encode() for item in invalid), b'{"pci_bus":1,' + raw[1:]]:
                with self.subTest(content=content), self.assertRaises(ConfigurationError):
                    read.return_value = content
                    paired_lab_config.load_refusal_endpoint(path)

    def test_render_uses_only_the_selected_endpoint(self):
        path = Path("endpoint.json")
        args = dict(name="device-control", disk_path=DISK_PATH, machine="pc-q35-8.2", memory_mib=256, vcpus=1)
        with (
            patch.object(paired_cli, "load_paired_link", return_value=(TOPOLOGY, VIEW)) as link,
            patch.object(paired_cli, "load_refusal_endpoint", return_value=TOPOLOGY.link.analysis) as endpoint,
        ):
            template = paired_cli.render_paired_role_baseline(refusal_endpoint=path, **args)
            self.assertEqual(template, render_paired_baseline(TOPOLOGY.link.analysis, **args))
            endpoint.assert_called_once_with(path)
            link.assert_not_called()
            paired = paired_cli.render_paired_role_baseline(Path("link.json"), "simulator", **args)
            self.assertEqual(paired, render_paired_baseline(TOPOLOGY.link.simulator, **args))
            link.assert_called_once_with(Path("link.json"))
            endpoint.assert_called_once()

    def test_invalid_api_selection_precedes_endpoint_and_storage_reads(self):
        path = Path("endpoint.json")
        render = dict(name="device-control", disk_path=DISK_PATH, machine="pc-q35-8.2", memory_mib=256, vcpus=1)
        prepare = dict(baseline_path=Path("baseline.xml"), snapshot_path=Path("snapshot.xml"), disk_path=DISK_PATH,
                       snapshot_name=SNAPSHOT_NAME, owner_uid=1, max_file_bytes=VIRTUAL, max_virtual_bytes=VIRTUAL)
        for target in ("load_paired_link", "load_refusal_endpoint", "_read_operator_file", "observe_storage_policy"):
            self.enterContext(patch.object(paired_cli, target, side_effect=AssertionError(target)))
        for selection in (
            {}, {"role": "analysis"}, {"enrollment_path": path}, {"enrollment_path": path, "role": "both"},
            {"refusal_endpoint": path, "role": "analysis"}, {"refusal_endpoint": path, "enrollment_path": path},
            {"refusal_endpoint": path, "role": "simulator", "enrollment_path": path},
        ):
            with self.subTest(selection=selection):
                with self.assertRaises(ConfigurationError):
                    paired_cli.render_paired_role_baseline(**selection, **render)
                with self.assertRaises(ConfigurationError):
                    paired_cli.prepare_paired_role_baseline(**selection, **prepare)

    def test_cli_rejects_mixed_or_missing_sources_and_never_offers_endpoint_for_live_checks(self):
        endpoint = ("--refusal-endpoint", "endpoint.json")
        enrollment = ("--enrollment", "link.json")
        role = ("--role", "analysis")
        for args in (
            ("render-baseline", "--name", "device-control", "--machine", "pc-q35-8.2", "--memory-mib", "256"),
            ("prepare-baseline", "--baseline-xml", "base.xml", "--snapshot-xml", "snap.xml", "--snapshot-name", SNAPSHOT_NAME,
             "--owner-uid", "1", "--max-file-bytes", "100000", "--max-virtual-bytes", "100000"),
        ):
            for selection in ((), role, enrollment, (*endpoint, *enrollment, *role), (*endpoint, *role)):
                with self.subTest(action=args[0], selection=selection), self.assertRaises(SystemExit) as error:
                    invoke(*args, "--disk", DISK_PATH, *selection)
                self.assertEqual(error.exception.code, 2)
        with self.assertRaises(SystemExit) as error:
            invoke("check-link", *enrollment, *endpoint)
        self.assertEqual(error.exception.code, 2)


@unittest.skipUnless(sys.platform == "linux", "requires protected Linux XML and disk reads")
class PairedBaselineCliTests(unittest.TestCase):
    def test_role_fields_use_original_xml_and_the_guarded_offline_disk(self):
        self._check_baseline(single=False)

    def test_refusal_endpoint_uses_the_same_xml_and_disk_guards_without_a_network(self):
        for target in ("load_paired_link", "observe_paired_link", "inspect_connected_link_before_capture"):
            self.enterContext(patch.object(paired_cli, target, side_effect=AssertionError(target)))
        self._check_baseline(single=True)

    def test_refusal_endpoint_needs_a_protected_single_link_file_and_cannot_enroll_a_host_link(self):
        root = Path(self.enterContext(TemporaryDirectory(dir="/tmp"))).resolve()
        endpoint = root / "endpoint.json"
        endpoint.write_text(json.dumps(asdict(TOPOLOGY.link.analysis)), encoding="utf-8")
        endpoint.chmod(0o622)
        with self.assertRaisesRegex(ConfigurationError, "protected regular file"):
            paired_lab_config.load_refusal_endpoint(endpoint)
        endpoint.chmod(0o600)
        with self.assertRaises(ConfigurationError):
            paired_lab_config.load_paired_link(endpoint)
        (root / "alias.json").hardlink_to(endpoint)
        with self.assertRaisesRegex(ConfigurationError, "protected regular file"):
            paired_lab_config.load_refusal_endpoint(endpoint)

    def _check_baseline(self, *, single):
        root = Path(self.enterContext(TemporaryDirectory(dir="/tmp"))).resolve()
        enrollment = root / "link.json"
        if single:
            content = asdict(TOPOLOGY.link.simulator)
            selection = ("--refusal-endpoint", str(enrollment))
        else:
            view = asdict(VIEW)
            del view["namespace"]
            content = {"schema_version": 1, "topology": asdict(TOPOLOGY), "sysfs_view": view}
            selection = ("--enrollment", str(enrollment), "--role", "simulator")
        enrollment.write_text(json.dumps(content))
        enrollment.chmod(0o600)
        baseline = root / "simulator.xml"
        snap = root / "snapshot.xml"
        disk = root / "simulator.qcow2"
        data = image(snapshot(SNAPSHOT_NAME))
        disk.write_bytes(data)
        disk.chmod(0o600)
        common = (*selection, "--disk", str(disk))
        for target in ("subprocess.Popen", "sqlite3.connect"):
            self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected baseline operation {target}")))

        status, template, error = invoke(
            "render-baseline", *common, "--name", "paired-simulator", "--machine", "pc-q35-8.2", "--memory-mib", "512",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(ET.fromstring(template).findtext("uuid"), TOPOLOGY.link.simulator.domain_uuid)
        captured = template.replace(b"  <memory", b"\t<memory")
        self.assertNotEqual(template, captured)
        snapshot_xml = SNAPSHOT_XML.replace(DOMAIN_XML, captured)
        for path, raw in ((baseline, captured), (snap, snapshot_xml)):
            path.write_bytes(raw)
            path.chmod(0o600)

        prepare = (
            "prepare-baseline", *common, "--baseline-xml", str(baseline), "--snapshot-xml", str(snap),
            "--snapshot-name", SNAPSHOT_NAME, "--owner-uid", str(os.geteuid()), "--max-file-bytes", str(len(data)),
        )
        status, output, error = invoke(*prepare, "--max-virtual-bytes", str(VIRTUAL))
        self.assertEqual((status, error), (0, ""))
        role = json.loads(output)
        self.assertEqual(role.keys(), {"binding", "storage", "baseline_xml"})
        self.assertEqual(role["baseline_xml"], str(baseline))
        binding = LabBinding.from_mapping(role["binding"])
        self.assertEqual(binding.domain_xml_sha256, sha256(captured).hexdigest())
        self.assertEqual(binding.snapshot_xml_sha256, sha256(snapshot_xml).hexdigest())
        receipt = inspect_storage(binding, StoragePolicy.from_mapping(role["storage"]))
        stat = disk.stat()
        self.assertEqual((receipt.filesystem_device, receipt.inode, receipt.qcow2.virtual_bytes), (stat.st_dev, stat.st_ino, VIRTUAL))
        self.assertEqual(disk.read_bytes(), data)

        status, output, error = invoke(*prepare, "--max-virtual-bytes", str(VIRTUAL // 2))
        self.assertEqual((status, output), (1, b""))
        self.assertIn("virtual", json.loads(error)["error"])

        if single:
            enrollment.write_text(json.dumps(content | {"pci_bus": 3 - content["pci_bus"]}))
            status, output, error = invoke(*prepare, "--max-virtual-bytes", str(VIRTUAL))
            self.assertEqual((status, output), (1, b""))
            self.assertIn("occupies the dedicated interface PCI bus", json.loads(error)["error"])


if __name__ == "__main__":
    unittest.main()
