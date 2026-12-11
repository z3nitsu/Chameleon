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

from chameleon.storage import StoragePolicy, inspect_storage
from chameleon.virtualization import LabBinding
from test_paired_link_enrollment import TOPOLOGY, VIEW, invoke
from test_storage import VIRTUAL, image, snapshot
from test_virtualization import DOMAIN_XML, SNAPSHOT_NAME, SNAPSHOT_XML


@unittest.skipUnless(sys.platform == "linux", "requires protected Linux XML and disk reads")
class PairedBaselineCliTests(unittest.TestCase):
    def test_role_fields_use_original_xml_and_the_guarded_offline_disk(self):
        root = Path(self.enterContext(TemporaryDirectory(dir="/tmp"))).resolve()
        enrollment = root / "link.json"
        view = asdict(VIEW)
        del view["namespace"]
        enrollment.write_text(json.dumps({"schema_version": 1, "topology": asdict(TOPOLOGY), "sysfs_view": view}))
        enrollment.chmod(0o600)
        baseline = root / "simulator.xml"
        snap = root / "snapshot.xml"
        disk = root / "simulator.qcow2"
        data = image(snapshot(SNAPSHOT_NAME))
        disk.write_bytes(data)
        disk.chmod(0o600)
        common = ("--enrollment", str(enrollment), "--role", "simulator", "--disk", str(disk))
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


if __name__ == "__main__":
    unittest.main()
