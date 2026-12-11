# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate pinned batch image manifests without opening any image files."""

from dataclasses import FrozenInstanceError
from hashlib import sha256
import unittest
from unittest.mock import patch

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.probe_profile import SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.scoped_route_probe_receipt import ScopedRouteProbeReceipt
from chameleon.udp_probe_batch_images import MAX_UDP_BATCH_IMAGES_BYTES, decode_udp_probe_batch_images


_TOPOLOGY_DIGEST = "d" * 64
_ROLES = ("sender", "receiver")
_MACS = ("0a0000000001", "0a0000000002")


def _manifest(count: int = 2):
    pairs = []
    for index in range(count):
        instance = f"instance-{index + 1:02d}"
        pair = {"instance_id": instance, "traffic_tag_sha256": f"{index + 100:064x}"}
        for offset, (role, mac) in enumerate(zip(_ROLES, _MACS, strict=True), 1):
            number = 2 * index + offset
            image = ScopedRouteProbeReceipt(
                UDP_PEER_PROBE_KERNEL_COMMAND_LINE, role, _TOPOLOGY_DIGEST, f"{offset:064x}", "a" * 64,
                "b" * 64, "c" * 64, f"{number:064x}", 4096 + number, f"{number + 1000:064x}",
            )
            pair[role] = {"initrd": f"udp-{instance}-{role}.cpio.gz", "guest_mac": mac, "image": image.to_dict()}
        pairs.append(pair)
    return {"version": 1, "scope": "udp-peer-batch-images", "topology": "topology.json",
            "topology_sha256": _TOPOLOGY_DIGEST, "pairs": pairs}


def _pinned(raw: bytes):
    return decode_udp_probe_batch_images(raw, expected_sha256=sha256(raw).hexdigest())


def _decode(document):
    return _pinned(canonical_json(document) + b"\n")


class UdpProbeBatchImagesTests(unittest.TestCase):
    def test_reads_exact_role_receipts_and_keeps_the_pinned_roster_immutable(self):
        document = _manifest()
        images = _decode(document)
        self.assertEqual(images.topology_sha256, _TOPOLOGY_DIGEST)
        self.assertEqual(tuple(images.pairs), ("instance-01", "instance-02"))
        for row in document["pairs"]:
            pair = images.pairs[row["instance_id"]]
            self.assertEqual(pair.traffic_tag_sha256, row["traffic_tag_sha256"])
            for role in _ROLES:
                receipt = getattr(pair, role)
                self.assertEqual(receipt.guest_mac, bytes.fromhex(row[role]["guest_mac"]))
                self.assertEqual(receipt.image.to_dict(), row[role]["image"])
        exported = images.pairs
        exported.clear()
        self.assertEqual(tuple(images.pairs), ("instance-01", "instance-02"))
        with self.assertRaises(FrozenInstanceError):
            images.topology_sha256 = "f" * 64

    def test_wrong_or_malformed_pin_fails_before_json_even_for_valid_bytes(self):
        raw = canonical_json(_manifest()) + b"\n"
        with patch("chameleon.udp_probe_batch_images.decode_json_object") as decode:
            for pin in ("0" * 64, "A" * 64, "0" * 63, None, True):
                with self.subTest(pin=pin), self.assertRaises(ConfigurationError):
                    decode_udp_probe_batch_images(raw, expected_sha256=pin)
            decode.assert_not_called()

    def test_exact_bytes_require_a_bounded_canonical_utf8_document_with_one_lf(self):
        raw = canonical_json(_manifest()) + b"\n"
        for changed in (
            b"", raw[:-1], raw[:-1] + b"\r\n", raw + b"\n", b" " + raw, b"\xef\xbb\xbf" + raw,
            raw.replace(b'"version":1', b'"version":1,"version":1'), b"\xff\n",
            b" " * (MAX_UDP_BATCH_IMAGES_BYTES + 1),
        ):
            with self.subTest(prefix=changed[:35], size=len(changed)), self.assertRaises(ConfigurationError):
                _pinned(changed)
        with self.assertRaises(ConfigurationError):
            decode_udp_probe_batch_images(bytearray(raw), expected_sha256=sha256(raw).hexdigest())

    def test_closed_header_and_bounded_sorted_unique_roster(self):
        self.assertEqual(len(_decode(_manifest(32)).pairs), 32)
        for count in (0, 1, 33):
            with self.subTest(count=count), self.assertRaises(ConfigurationError):
                _decode(_manifest(count))
        for header in ({"version": True}, {"version": 2}, {"scope": "other"}, {"topology": "../topology.json"},
                       {"topology_sha256": "F" * 64}, {"host_path": "unknown"}, {"pairs": {}}):
            with self.subTest(header=header), self.assertRaises(ConfigurationError):
                _decode(_manifest() | header)
        document = _manifest()
        document["pairs"].reverse()
        with self.assertRaises(ConfigurationError):
            _decode(document)
        document = _manifest()
        document["pairs"][1] = document["pairs"][0]
        with self.assertRaises(ConfigurationError):
            _decode(document)

    def test_roles_reject_wrong_archive_paths_nonlocal_mac_and_invalid_receipts(self):
        for changes in ({"initrd": "../udp-instance-01-sender.cpio.gz"}, {"initrd": "udp-instance-01-receiver.cpio.gz"},
                        {"guest_mac": "000000000001"}, {"guest_mac": "030000000001"}, {"guest_mac": "0A0000000001"},
                        {"guest_mac": "0a:00:00:00:00:01"}, {"guest_mac": "0a0000000001 "}, {"unexpected": True}):
            with self.subTest(role=changes), self.assertRaises(ConfigurationError):
                document = _manifest()
                document["pairs"][0]["sender"].update(changes)
                _decode(document)
        for changes in ({"environment_sha256": "1" * 64}, {"archive_bytes": True}, {"archive_bytes": MAX_BOOT_ARTIFACT_BYTES},
                        {"kernel_command_line": SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE}, {"extra": "unreviewed"},
                        {"kernel_command_line": SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, "udp_probe_sha256": None}):
            with self.subTest(receipt=changes), self.assertRaises(ConfigurationError):
                document = _manifest()
                document["pairs"][0]["sender"]["image"].update(changes)
                _decode(document)
        document = _manifest()
        del document["pairs"][0]["sender"]["image"]["udp_probe_sha256"]
        with self.assertRaises(ConfigurationError):
            _decode(document)

    def test_rejects_reused_traffic_tag_or_archive_digest(self):
        document = _manifest()
        document["pairs"][1]["traffic_tag_sha256"] = document["pairs"][0]["traffic_tag_sha256"]
        with self.assertRaises(ConfigurationError):
            _decode(document)
        for index in (0, 1):
            document = _manifest()
            reused = document["pairs"][0]["sender"]["image"]["archive_sha256"]
            document["pairs"][index]["receiver"]["image"]["archive_sha256"] = reused
            with self.subTest(pair=index), self.assertRaises(ConfigurationError):
                _decode(document)


if __name__ == "__main__":
    unittest.main()
