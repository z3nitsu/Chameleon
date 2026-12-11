# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.link_firewall import render_link_firewall
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.paired_link_qualification_console import (
    MAX_PAIRED_LINK_QUALIFICATION_CONSOLE_BYTES, verify_paired_link_qualification_console,
)
from chameleon.simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy


PREFIX = b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V1 "
LINK = SimulatorLinkPolicy(
    LinkEndpoint("11111111-1111-4111-8111-111111111111", "chana0", "02:00:00:00:77:01", 1),
    LinkEndpoint("22222222-2222-4222-8222-222222222222", "chsim0", "02:00:00:00:77:02", 1),
    LinkBridge("chpaired0", 10),
)
TOPOLOGY = LinkTopologyPolicy(
    link=LINK,
    namespace=NetworkNamespaceIdentity(boot_id="318b076f-d762-4d33-b9d9-8345cf0ec685", device=4, inode=32),
    analysis_ifindex=11,
    simulator_ifindex=12,
)


def receipt(topology: LinkTopologyPolicy = TOPOLOGY) -> dict:
    return {
        "schema_version": 1,
        "scope": "guest-paired-link-qualification",
        "kernel_release": "7.0.12-generic",
        "enrollment": {
            "schema_version": 1,
            "topology": asdict(topology),
            "sysfs_view": {"mount_device": 16, "mount_inode": 1, "mount_id": 49},
        },
        "rendered_firewall_sha256": sha256(render_link_firewall(topology.link)).hexdigest(),
        "link_check": {
            "ok": True,
            "scope": "paired-host-link",
            "link_policy_sha256": topology.link.sha256,
            "link_observation_sha256": "b" * 64,
            "live_containment_verified": False,
        },
    }


class PairedLinkQualificationConsoleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = Path(self.enterContext(TemporaryDirectory())) / "serial.raw"

    def verify(self, raw: bytes) -> dict[str, object]:
        self.path.write_bytes(raw)
        return verify_paired_link_qualification_console(self.path, sha256=sha256(raw).hexdigest())

    def invoke(self, digest: str) -> tuple[int, str, str]:
        output, error = StringIO(), StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            code = main(["evidence", "verify-paired-link-qualification", str(self.path), "--sha256", digest])
        return code, output.getvalue(), error.getvalue()

    def test_exact_original_record_range_with_lf_and_crlf(self) -> None:
        document = receipt()
        boot = b"[    0.000000] Linux boot\r\n"
        for ending in (b"\n", b"\r\n"):
            with self.subTest(ending=ending):
                record = PREFIX + canonical_json(document) + ending
                raw = boot + record + b"[    2.000000] reboot: Power down\n"
                observed = self.verify(raw)
                self.assertEqual(observed, {
                    **document, "console_sha256": sha256(raw).hexdigest(),
                    "record": {"offset": len(boot), "length": len(record)},
                })
                code, output, error = self.invoke(sha256(raw).hexdigest())
                self.assertEqual((code, error), (0, ""))
                self.assertEqual(json.loads(output), {"ok": True, **observed})

    def test_requires_original_digest_and_enforces_console_extent(self) -> None:
        raw = PREFIX + canonical_json(receipt()) + b"\n"
        self.path.write_bytes(raw + b"additional bytes\n")
        code, output, error = self.invoke(sha256(raw).hexdigest())
        self.assertEqual((code, output), (1, ""))
        self.assertIs(json.loads(error)["ok"], False)
        self.assertIn("recorded digest", json.loads(error)["error"])
        with self.assertRaisesRegex(ConfigurationError, "lowercase SHA-256"):
            verify_paired_link_qualification_console(self.path, sha256="A" * 64)
        oversized = raw.ljust(MAX_PAIRED_LINK_QUALIFICATION_CONSOLE_BYTES + 1, b" ")
        with self.assertRaises(ConfigurationError):
            self.verify(oversized)

    def test_rejects_duplicate_truncated_failed_or_noncanonical_marker_records(self) -> None:
        encoded = canonical_json(receipt())
        record = PREFIX + encoded + b"\n"
        for raw in (
            b"kernel without guest output\n",
            record * 2,
            record[:-1],
            record + b"CHAMELEON_PAIRED_LI",
            PREFIX + b"FAIL topology\n" + record,
            record + b"kernel: " + PREFIX + b"FAIL poweroff\n",
            record + b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V2 PASS\n",
            PREFIX + b"  " + encoded + b"\n",
            PREFIX + b'{"scope":"extra",' + encoded[1:] + b"\n",
        ):
            with self.subTest(raw=raw[-44:]), self.assertRaises(ConfigurationError):
                self.verify(raw)

    def test_rejects_resealed_check_and_firewall_mismatches(self) -> None:
        for field, value, message in (
            ("ok", False, "check"),
            ("live_containment_verified", True, "check"),
            ("link_observation_sha256", "B" * 64, "check"),
            ("link_policy_sha256", "c" * 64, "check"),
            ("rendered_firewall_sha256", "c" * 64, "firewall digest"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ConfigurationError, message):
                document = receipt()
                fields = document if field == "rendered_firewall_sha256" else document["link_check"]
                fields[field] = value
                self.verify(PREFIX + canonical_json(document) + b"\n")

    def test_refuses_invalid_enrollment_or_different_roles_with_valid_opening_digests(self) -> None:
        switched = replace(TOPOLOGY, link=replace(LINK, analysis=LINK.simulator, simulator=LINK.analysis))
        with self.assertRaisesRegex(ConfigurationError, "reviewed guest fixture"):
            self.verify(PREFIX + canonical_json(receipt(switched)) + b"\n")
        document = receipt()
        document["enrollment"]["topology"]["analysis_ifindex"] = TOPOLOGY.simulator_ifindex
        with self.assertRaisesRegex(ConfigurationError, "indices must be distinct"):
            self.verify(PREFIX + canonical_json(document) + b"\n")


if __name__ == "__main__":
    unittest.main()
