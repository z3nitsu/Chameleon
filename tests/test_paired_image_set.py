# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the exact portable paired image handoff and protected file readback."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import canonical_json
from chameleon.network_smoke_enrollment import (
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256,
    NetworkSmokeBuildReceipt, SimulatorNeighborEnrollment, enroll_analysis_peer,
)
from chameleon.paired_image_set import PairedImageSet, PairedImageSetError, decode_paired_image_link, decode_paired_image_set
from chameleon.probe_profile import NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
from chameleon.simulator_boot import SimulatorImageReceipt
from tools import verify_paired_images as verifier
from test_simulator_link import POLICY
from test_simulator_paired_console import BOOT, PEER


ANALYSIS_ARCHIVE = b"independently approved analysis image"
SIMULATOR_ARCHIVE = b"reviewed simulator archive material"
ANALYSIS_PEER = enroll_analysis_peer(POLICY)


def digest(raw):
    return sha256(raw).hexdigest()


def image_set(*, qdisc=False):
    analysis = NetworkSmokeBuildReceipt(
        mode="paired", kernel_command_line=NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE,
        busybox_sha256="a" * 64, fixture_sha256=NETWORK_SMOKE_FILES_FIXTURE_SHA256,
        init_sha256="b" * 64, supervisor_sha256="c" * 64, runtime_manifest_sha256="d" * 64,
        runtime_bytes=1000, runtime_files=3, archive_sha256=digest(ANALYSIS_ARCHIVE), archive_bytes=len(ANALYSIS_ARCHIVE),
        peer_enrollment_sha256=ANALYSIS_PEER.sha256,
    )
    simulator = SimulatorImageReceipt(
        busybox_sha256="a" * 64, runtime_manifest_sha256="e" * 64, enrollment_sha256=BOOT.sha256,
        init_sha256="f" * 64, runtime_files=5, runtime_bytes=2000,
        archive_sha256=digest(SIMULATOR_ARCHIVE), archive_bytes=len(SIMULATOR_ARCHIVE), peer_enrollment_sha256=PEER.sha256,
    )
    if qdisc:
        neighbor = SimulatorNeighborEnrollment(PEER.simulator_mac, PEER.link_policy_sha256)
        analysis = replace(analysis, fixture_sha256=NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256,
                           dns_qdisc_simulator_neighbor_sha256=neighbor.sha256)
        simulator = replace(simulator, dns_qdisc_analysis_peer_sha256=ANALYSIS_PEER.sha256, dns_qdisc_permanent_neighbors=True)
    return PairedImageSet(POLICY, BOOT, analysis, simulator)


class PairedImageManifestTests(unittest.TestCase):
    def test_v2_neighbor_pins_cannot_be_mixed_with_dynamic_or_other_link_receipts(self):
        dynamic = image_set()
        peer = SimulatorNeighborEnrollment(PEER.simulator_mac, PEER.link_policy_sha256)
        analysis = replace(dynamic.analysis_image, simulator_neighbor_sha256=peer.sha256)
        simulator = replace(dynamic.simulator_image, analysis_neighbor_sha256=ANALYSIS_PEER.sha256)
        static = replace(dynamic, analysis_image=analysis, simulator_image=simulator)
        self.assertNotEqual(static.sha256, dynamic.sha256)
        self.assertEqual(decode_paired_image_set(static.encoded(), expected_sha256=static.sha256), static)
        for left, right in (
            (dynamic.analysis_image, simulator), (analysis, dynamic.simulator_image),
            (replace(analysis, simulator_neighbor_sha256="c" * 64), simulator),
            (analysis, replace(simulator, analysis_neighbor_sha256="c" * 64)),
        ):
            with self.subTest(left=left, right=right), self.assertRaisesRegex(PairedImageSetError, "reciprocal"):
                replace(dynamic, analysis_image=left, simulator_image=right)

    def test_link_is_closed_and_validated_before_any_build(self):
        document = asdict(POLICY)
        self.assertEqual(decode_paired_image_link(json.dumps(document).encode()), POLICY)
        for raw in (
            canonical_json(document | {"unused": False}),
            canonical_json(document | {"simulator": document["analysis"]}),
            canonical_json(document | {"simulator": document["simulator"] | {"pci_bus": True}}),
            canonical_json(document | {"bridge": document["bridge"] | {"name": "lo"}}),
            b'{"analysis":{},"analysis":{},"simulator":{},"bridge":{}}', b"x" * 8193,
        ):
            with self.subTest(raw=raw[:64]), self.assertRaises(PairedImageSetError):
                decode_paired_image_link(raw)

    def test_canonical_pinned_manifest_preserves_legacy_and_queue_modes(self):
        for qdisc in (False, True):
            with self.subTest(qdisc=qdisc):
                original = image_set(qdisc=qdisc)
                raw = original.encoded()
                self.assertEqual(digest(raw), original.sha256)
                self.assertEqual(decode_paired_image_set(raw, expected_sha256=original.sha256), original)
                data = json.loads(raw)
                self.assertEqual(set(data), {"version", "scope", "link", "link_sha256", "simulator_boot", "analysis_image", "simulator_image"})
                self.assertEqual(data["scope"], "paired-network-smoke-images")
                self.assertEqual(data["link"], asdict(POLICY))
                self.assertEqual(data["link_sha256"], POLICY.sha256)
                self.assertEqual(original.analysis_peer, ANALYSIS_PEER)
                self.assertEqual(original.simulator_peer, PEER)

    def test_digest_and_canonical_schema_reject_pin_or_metadata_changes(self):
        original = image_set()
        raw = original.encoded()
        with self.assertRaisesRegex(PairedImageSetError, "recorded SHA-256"):
            decode_paired_image_set(raw, expected_sha256="e" * 64)
        data = json.loads(raw)
        for changed in (
            raw[:-1], b" " + raw, raw.replace(b'"version":1', b'"version":1,"version":1', 1),
            canonical_json(data | {"version": True}) + b"\n",
            canonical_json(data | {"link_sha256": "c" * 64}) + b"\n",
            canonical_json(data | {"simulator_image": data["simulator_image"] | {"dns_qdisc_permanent_neighbors": None}}) + b"\n",
        ):
            with self.subTest(changed=changed[:48]), self.assertRaises(PairedImageSetError):
                decode_paired_image_set(changed, expected_sha256=digest(changed))

    def test_wrong_role_link_or_one_sided_qdisc_pin_is_refused(self):
        queue = image_set(qdisc=True)
        ordinary = image_set()
        for changes in (
            {"simulator_image": ordinary.simulator_image}, {"analysis_image": ordinary.analysis_image},
            {"analysis_image": replace(queue.analysis_image, peer_enrollment_sha256=PEER.sha256)},
            {"simulator_image": replace(queue.simulator_image, enrollment_sha256="a" * 64)},
            {"simulator_image": replace(queue.simulator_image, archive_sha256=queue.analysis_image.archive_sha256)},
            {"analysis_image": replace(queue.analysis_image, dns_qdisc_simulator_neighbor_sha256="a" * 64)},
            {"simulator_image": replace(queue.simulator_image, dns_qdisc_permanent_neighbors=None)},
        ):
            with self.subTest(changes=tuple(changes)), self.assertRaises(PairedImageSetError):
                replace(queue, **changes)


class PairedImageDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.parent / "paired"
        self.path.mkdir(mode=0o700)
        self.manifest = image_set(qdisc=True)
        self.original = {
            "complete.json": self.manifest.encoded(),
            "analysis.cpio.gz": ANALYSIS_ARCHIVE,
            "simulator.cpio.gz": SIMULATOR_ARCHIVE,
            "analysis-image.json": canonical_json(self.manifest.analysis_image.to_dict()) + b"\n",
            "simulator-image.json": canonical_json(self.manifest.simulator_image.to_dict()) + b"\n",
            "analysis-peer.v1.json": ANALYSIS_PEER.canonical_json,
            "simulator-peer.v1.json": PEER.canonical_json,
            "simulator-boot.v1.json": BOOT.canonical_json,
        }
        for name, raw in self.original.items():
            (self.path / name).write_bytes(raw)

    def verify(self):
        return verifier.verify_paired_images(self.path, manifest_sha256=self.manifest.sha256)

    def test_readonly_cli_returns_original_manifest_without_extracting(self):
        result = subprocess.run(
            (sys.executable, "-B", "-m", "tools.verify_paired_images", "--images", str(self.path),
             "--manifest-sha256", self.manifest.sha256),
            capture_output=True, check=False, timeout=15,
        )
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, self.manifest.encoded(), b""))
        self.assertEqual(self.verify(), self.manifest)
        self.assertEqual({item.name: item.read_bytes() for item in self.path.iterdir()}, self.original)

    def test_incomplete_inventory_wrong_bytes_and_swapped_images_refuse(self):
        extra = self.path / "unexpected.txt"
        extra.write_bytes(b"extra")
        with self.assertRaisesRegex(PairedImageSetError, "exact completed inventory"):
            self.verify()
        extra.unlink()
        for name, raw in (
            ("simulator-peer.v1.json", ANALYSIS_PEER.canonical_json), ("simulator-boot.v1.json", BOOT.canonical_json + b"\n"),
            ("analysis-image.json", self.original["analysis-image.json"].lower().replace(b'"mode":"paired"', b'"mode":"zero-nic"')),
            ("analysis.cpio.gz", b"x" + ANALYSIS_ARCHIVE[1:]), ("simulator.cpio.gz", ANALYSIS_ARCHIVE),
        ):
            member = self.path / name
            member.write_bytes(raw)
            with self.subTest(name=name), self.assertRaises(PairedImageSetError):
                self.verify()
            member.write_bytes(self.original[name])
        (self.path / "analysis-peer.v1.json").unlink()
        with self.assertRaisesRegex(PairedImageSetError, "exact completed inventory"):
            self.verify()

    def test_hardlinks_are_refused_before_archive_open(self):
        member = self.path / "analysis.cpio.gz"
        try:
            os.link(member, self.parent / "same-image")
        except PermissionError:
            if os.name != "nt":
                raise
            # The Windows managed sandbox can reject hardlink creation.
            member_stat = verifier._member_stat

            def linked(directory, directory_fd, name):
                observed = member_stat(directory, directory_fd, name)
                if name == member.name:
                    return SimpleNamespace(st_mode=observed.st_mode, st_nlink=2)
                return observed

            self.enterContext(patch.object(verifier, "_member_stat", side_effect=linked))
        with patch.object(verifier, "_hash_file", side_effect=AssertionError("archive opened")), self.assertRaisesRegex(PairedImageSetError, "single-link"):
            self.verify()

    def test_member_and_directory_links_are_refused(self):
        member = self.path / "analysis.cpio.gz"
        original = self.parent / "original-archive"
        original.write_bytes(ANALYSIS_ARCHIVE)
        linked_dir = self.parent / "linked"
        try:
            linked_dir.symlink_to(self.path, target_is_directory=True)
            member.unlink()
            member.symlink_to(original)
        except OSError as exc:
            self.skipTest(f"local symlink creation unavailable: {exc.strerror}")
        with self.assertRaises(PairedImageSetError):
            self.verify()
        with self.assertRaises(PairedImageSetError):
            verifier.verify_paired_images(linked_dir, manifest_sha256=self.manifest.sha256)

    def test_manifest_rechecked_after_archive_hashing(self):
        real_hash = verifier._hash_file

        def replace_marker_temporarily(fd, size):
            (self.path / "complete.json").write_bytes(b"x" + self.manifest.encoded()[1:])
            return real_hash(fd, size)

        with patch.object(verifier, "_hash_file", side_effect=replace_marker_temporarily):
            with self.assertRaisesRegex(PairedImageSetError, "complete.json changed"):
                self.verify()

    def test_equal_timestamps_cannot_hide_same_length_changes_during_archive_hashing(self):
        original_state = verifier._state
        original_hash = verifier._hash_file

        def coarse_timestamps(info, *, exact):
            state = original_state(info, exact=exact)
            if exact and stat.S_ISREG(info.st_mode):
                return (*state[:-2], 0, 0)
            return state

        for name, raw in self.original.items():
            changed = False

            def change_after_read(fd, size):
                nonlocal changed
                digest = original_hash(fd, size)
                if not changed and digest == self.manifest.simulator_image.archive_sha256:
                    changed = True
                    (self.path / name).write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                return digest

            with self.subTest(name=name), patch.object(verifier, "_state", side_effect=coarse_timestamps), patch.object(
                verifier, "_hash_file", side_effect=change_after_read,
            ):
                try:
                    with self.assertRaises(PairedImageSetError) as error:
                        self.verify()
                    self.assertIn(name, str(error.exception))
                    self.assertTrue(changed)
                finally:
                    (self.path / name).write_bytes(raw)
