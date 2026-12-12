# SPDX-License-Identifier: GPL-3.0-or-later

import gzip
import json
import os
import stat
import subprocess
import sys
import unittest
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from chameleon.evidence_manifest import canonical_json
from chameleon.network_smoke_enrollment import (
    DNS_QDISC_SIMULATOR_NEIGHBOR_FILE, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256,
    NETWORK_SMOKE_FIXTURE_SHA256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE,
    SimulatorNeighborEnrollment,
)
from chameleon.paired_image_set import decode_paired_image_set
from chameleon.simulator_boot import (
    ANALYSIS_NEIGHBOR_FILE, DNS_QDISC_ANALYSIS_PEER_FILE, DNS_QDISC_PERMANENT_NEIGHBORS_FILE, DNS_QDISC_PERMANENT_NEIGHBORS_MARKER,
    enroll_simulator_boot,
)
from chameleon.simulator_supervisor import SimulatorProviderPins
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LIBC, LOADER, PYTHON, STRACE, runtime_elf, sha256
from test_netem_module import module, signed
from test_simulator_link import POLICY
from test_simulator_paired_image_build import GHOST, SLOW
from tools import build_paired_images as paired
from tools import build_blackout_probe as probe
from tools.build_network_smoke import _NETWORK_STDLIB


REPO = Path(__file__).resolve().parents[1]
IP = "usr/sbin/ip"
TC = "usr/sbin/tc"
COREDNS = "usr/bin/coredns"
NGINX = "usr/sbin/nginx"
IPADDRESS = "usr/lib/python3.14/ipaddress.py"
RECORD_NAMES = (
    "analysis-image.json", "simulator-image.json", "analysis-peer.v1.json", "simulator-peer.v1.json", "simulator-boot.v1.json",
)
ARCHIVE_NAMES = ("analysis.cpio.gz", "simulator.cpio.gz")


class PairedImagesBuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.link_path = self.root / "link.json"
        self.link_path.write_bytes(canonical_json(asdict(POLICY)) + b"\n")
        self.boot_path = self.root / "boot.json"
        self.busybox = self.root / "busybox"
        busybox = synthetic_elf()
        self.busybox.write_bytes(busybox)
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        interpreted = runtime_elf(interpreter)
        common = {
            PYTHON: interpreted, LOADER: runtime_elf(), ENCODINGS: b"# synthetic encodings\n",
            IPADDRESS: b"# synthetic IPv4 library\n", IP: interpreted,
        }
        analysis = common | {STRACE: interpreted, LIBC: runtime_elf()} | {
            name: b"# synthetic network library\n" for name in _NETWORK_STDLIB
        }
        simulator = common | {COREDNS: runtime_elf(), NGINX: interpreted, TC: interpreted}
        self.pins = SimulatorProviderPins(sha256(simulator[COREDNS]), sha256(simulator[NGINX]))
        self.write_boot(GHOST)
        self.inputs = {
            "link": POLICY, "boot_enrollment": self.boot_path, "busybox": self.busybox, "busybox_sha256": sha256(busybox),
            "output": self.root / "set",
        }
        self.stage("analysis", analysis, "schema_version")
        self.stage("simulator", simulator, "version")

    def write_boot(self, world):
        self.boot = enroll_simulator_boot(world, self.pins)
        self.boot_path.write_bytes(self.boot.canonical_json)

    def stage(self, role, files, version_key):
        runtime = self.root / f"{role}-runtime"
        for name, raw in files.items():
            path = runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        manifest = self.root / f"{role}-runtime.json"
        raw = canonical_json({version_key: 1, "files": {name: sha256(content) for name, content in files.items()}})
        manifest.write_bytes(raw)
        self.inputs[f"{role}_runtime_root"] = runtime
        self.inputs[f"{role}_runtime_manifest"] = manifest
        self.inputs[f"{role}_runtime_manifest_sha256"] = sha256(raw)

    def build(self, **changes):
        return paired.build_paired_images(**(self.inputs | changes))

    def check_members(self, result, output):
        self.assertEqual({file.name for file in output.iterdir()}, {*RECORD_NAMES, *ARCHIVE_NAMES, "complete.json"})
        marker = (output / "complete.json").read_bytes()
        self.assertEqual(marker, result.encoded())
        self.assertEqual(decode_paired_image_set(marker, expected_sha256=sha256(marker)), result)
        for filename, expected in (
            ("analysis-image.json", canonical_json(result.analysis_image.to_dict()) + b"\n"),
            ("simulator-image.json", canonical_json(result.simulator_image.to_dict()) + b"\n"),
            ("analysis-peer.v1.json", result.analysis_peer.canonical_json),
            ("simulator-peer.v1.json", result.simulator_peer.canonical_json),
            ("simulator-boot.v1.json", self.boot.canonical_json),
        ):
            self.assertEqual((output / filename).read_bytes(), expected)
        for role, receipt, peer in (
            ("analysis", result.analysis_image, result.analysis_peer),
            ("simulator", result.simulator_image, result.simulator_peer),
        ):
            archive = (output / f"{role}.cpio.gz").read_bytes()
            self.assertEqual((receipt.archive_sha256, receipt.archive_bytes), (sha256(archive), len(archive)))
            entries = archive_entries(gzip.decompress(archive))
            self.assertEqual(entries[f"etc/chameleon/{role}-peer.v1.json"][1], peer.canonical_json)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            self.assertTrue(all(stat.S_IMODE((output / name).stat().st_mode) == 0o444 for name in (*RECORD_NAMES, *ARCHIVE_NAMES)))

    def build_cli(self, *options):
        args = self.inputs | {"link": self.link_path}
        command = [sys.executable, "-B", "-m", "tools.build_paired_images", *options]
        for name, value in args.items():
            command.extend(("--" + name.replace("_", "-"), str(value)))
        completed = subprocess.run(command, cwd=REPO, capture_output=True, check=True, timeout=15)
        output = self.inputs["output"]
        self.assertEqual(completed.stderr, b"")
        self.assertEqual(completed.stdout, (output / "complete.json").read_bytes())
        return decode_paired_image_set(completed.stdout, expected_sha256=sha256(completed.stdout))

    def test_default_cli_emits_reproducible_complete_set_for_v2(self):
        first = self.build_cli()
        output = self.inputs["output"]
        self.assertEqual(first.analysis_image.fixture_sha256, NETWORK_SMOKE_FILES_FIXTURE_SHA256)
        self.assertEqual(first.link, POLICY)
        self.assertEqual(first.simulator_boot, self.boot)
        self.assertNotIn("dns_qdisc_simulator_neighbor_sha256", json.loads((output / "analysis-image.json").read_bytes()))
        self.assertIsNone(first.simulator_image.dns_qdisc_analysis_peer_sha256)
        self.assertNotIn("simulator_neighbor_sha256", first.analysis_image.to_dict())
        self.assertNotIn("analysis_neighbor_sha256", first.simulator_image.to_dict())
        self.check_members(first, output)
        duplicate = self.root / "duplicate"
        self.assertEqual(self.build(output=duplicate), first)
        self.assertEqual({file.name: file.read_bytes() for file in output.iterdir()},
                         {file.name: file.read_bytes() for file in duplicate.iterdir()})

    def test_permanent_neighbors_bind_both_v2_images_without_changing_the_fixture_or_world(self):
        self.write_boot(SLOW)
        selected = self.build_cli("--permanent-neighbors")
        output = self.inputs["output"]
        self.check_members(selected, output)
        self.assertEqual(selected, self.build(output=self.root / "duplicate", permanent_neighbors=True))
        dynamic = self.build(output=self.root / "dynamic")
        self.assertEqual(selected.simulator_boot, dynamic.simulator_boot)
        self.assertEqual(selected.analysis_image.fixture_sha256, NETWORK_SMOKE_FILES_FIXTURE_SHA256)
        expected = SimulatorNeighborEnrollment(selected.simulator_peer.simulator_mac, POLICY.sha256)
        self.assertEqual(selected.analysis_image.simulator_neighbor_sha256, expected.sha256)
        self.assertEqual(selected.simulator_image.analysis_neighbor_sha256, selected.analysis_peer.sha256)
        for name, sidecar, raw in (
            ("analysis.cpio.gz", NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE, expected.canonical_json),
            ("simulator.cpio.gz", ANALYSIS_NEIGHBOR_FILE, selected.analysis_peer.canonical_json),
        ):
            with self.subTest(name=name):
                entries = archive_entries(gzip.decompress((output / name).read_bytes()))
                original = archive_entries(gzip.decompress((self.root / "dynamic" / name).read_bytes()))
                self.assertEqual(entries[f"etc/chameleon/{sidecar}"][1], raw)
                self.assertNotIn(f"etc/chameleon/{sidecar}", original)
                self.assertFalse(any("dns-qdisc" in path for path in entries))
                for path in original:
                    self.assertEqual(entries[path][1], original[path][1], path)

    def test_invalid_neighbor_selection_fails_before_output_creation(self):
        for version, flag in (("v1", True), ("dns-measurement", True), ("dns-qdisc", True), ("v2", 1), ("v2", None)):
            with self.subTest(version=version, flag=flag), self.assertRaisesRegex(paired.PairedImagesBuildError, "v2 fixture"):
                self.build(fixture_version=version, permanent_neighbors=flag)
            self.assertFalse(self.inputs["output"].exists())

    def test_shared_project_members_use_one_snapshot_across_the_two_archives(self):
        source = REPO / "chameleon" / "simulation.py"
        original = source.read_bytes()
        after_analysis = False
        sampled = []
        read_source = paired._read_source
        build_analysis = paired.build_network_smoke

        def read_project(path, maximum, label):
            raw = read_source(path, maximum, label)
            if path == source:
                sampled.append(after_analysis)
                if after_analysis:
                    return raw + b"\n# A later source revision.\n"
            return raw

        def build_then_change_source(*args, **kwargs):
            nonlocal after_analysis
            receipt = build_analysis(*args, **kwargs)
            after_analysis = True
            return receipt

        with (
            patch.object(paired, "_read_source", side_effect=read_project),
            patch.object(probe, "_read_source", side_effect=read_project),
            patch.object(paired, "build_network_smoke", side_effect=build_then_change_source),
        ):
            result = self.build()

        self.assertTrue(after_analysis)
        self.assertEqual(sampled, [False])
        output = self.inputs["output"]
        self.check_members(result, output)
        for archive in ARCHIVE_NAMES:
            with self.subTest(archive=archive):
                entries = archive_entries(gzip.decompress((output / archive).read_bytes()))
                self.assertEqual(entries["usr/lib/python3.14/chameleon/simulation.py"][1], original)

    def test_other_reviewed_profiles_select_exact_fixture_without_qdisc_sidecars(self):
        for version, digest in (("v1", NETWORK_SMOKE_FIXTURE_SHA256), ("dns-measurement", NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256)):
            with self.subTest(version=version):
                output = self.root / version
                selected = self.build(output=output, fixture_version=version)
                self.check_members(selected, output)
                self.assertEqual(selected.analysis_image.fixture_sha256, digest)
                self.assertIsNone(selected.analysis_image.dns_qdisc_simulator_neighbor_sha256)
                self.assertIsNone(selected.simulator_image.dns_qdisc_analysis_peer_sha256)

    def test_dns_qdisc_set_binds_reciprocal_sidecars_and_pinned_module(self):
        self.write_boot(SLOW)
        module_path = self.root / "sch_netem.ko"
        module_bytes = signed(module())
        module_path.write_bytes(module_bytes)
        output = self.inputs["output"]
        selected = self.build(fixture_version="dns-qdisc", netem_module=module_path, netem_module_sha256=sha256(module_bytes))
        self.check_members(selected, output)
        self.assertEqual(selected.analysis_image.fixture_sha256, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256)
        neighbor = SimulatorNeighborEnrollment(selected.simulator_peer.simulator_mac, POLICY.sha256)
        self.assertEqual(selected.analysis_image.dns_qdisc_simulator_neighbor_sha256, neighbor.sha256)
        self.assertEqual(selected.simulator_image.dns_qdisc_analysis_peer_sha256, selected.analysis_peer.sha256)
        self.assertIs(selected.simulator_image.dns_qdisc_permanent_neighbors, True)
        self.assertEqual(selected.simulator_image.netem_module_sha256, sha256(module_bytes))
        analysis = archive_entries(gzip.decompress((output / "analysis.cpio.gz").read_bytes()))
        simulator = archive_entries(gzip.decompress((output / "simulator.cpio.gz").read_bytes()))
        self.assertEqual(analysis[f"etc/chameleon/{DNS_QDISC_SIMULATOR_NEIGHBOR_FILE}"][1], neighbor.canonical_json)
        self.assertEqual(simulator[f"etc/chameleon/{DNS_QDISC_ANALYSIS_PEER_FILE}"][1], selected.analysis_peer.canonical_json)
        self.assertEqual(simulator[f"etc/chameleon/{DNS_QDISC_PERMANENT_NEIGHBORS_FILE}"][1], DNS_QDISC_PERMANENT_NEIGHBORS_MARKER)
        self.assertEqual(simulator["etc/chameleon/sch_netem.ko"][1], module_bytes)

    def test_rejects_existing_or_input_directory_outputs_before_build(self):
        existing = self.root / "existing"
        existing.mkdir()
        sentinel = existing / "original"
        sentinel.write_bytes(b"existing")
        for output, reason in (
            (existing, "new directory"),
            (self.inputs["analysis_runtime_root"] / "out", "outside both reviewed runtime"),
            (self.inputs["simulator_runtime_root"] / "out", "outside both reviewed runtime"),
        ):
            with self.subTest(output=output), self.assertRaisesRegex(paired.PairedImagesBuildError, reason):
                self.build(output=output)
            self.assertFalse((output / "complete.json").exists())
        self.assertEqual(list(existing.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_bytes(), b"existing")

    def test_invalid_boot_or_module_selection_creates_no_output(self):
        output = self.inputs["output"]
        with self.assertRaisesRegex(paired.PairedImagesBuildError, "exact SHA-256 pin"):
            self.build(netem_module=self.root / "module.ko")
        self.boot_path.write_bytes(self.boot.canonical_json + b"\n")
        with self.assertRaisesRegex(paired.PairedImagesBuildError, "exact canonical bytes"):
            self.build()
        self.assertFalse(output.exists())

    def test_second_role_failure_or_archive_drift_cannot_publish(self):
        partial = self.inputs["output"]
        with self.assertRaisesRegex(paired.PairedImagesBuildError, "Simulator runtime manifest SHA-256 does not match"):
            self.build(simulator_runtime_manifest_sha256="f" * 64)
        self.assertTrue((partial / "analysis.cpio.gz").is_file())
        self.assertFalse((partial / "complete.json").exists())
        self.assertFalse((partial / "simulator.cpio.gz").exists())

        original = paired.build_simulator_image

        def build_and_change(*args, **kwargs):
            receipt = original(*args, **kwargs)
            archive = args[6]
            raw = archive.read_bytes()
            archive.write_bytes(raw[:-1] + bytes((raw[-1] ^ 1,)))
            return receipt

        changed = self.root / "changed"
        with patch.object(paired, "build_simulator_image", side_effect=build_and_change), self.assertRaisesRegex(
            paired.PairedImagesBuildError, "built initramfs differs",
        ):
            self.build(output=changed)
        self.assertFalse((changed / "complete.json").exists())
