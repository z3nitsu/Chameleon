# SPDX-License-Identifier: GPL-3.0-or-later

import gzip
import stat
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from chameleon.evidence_manifest import canonical_json
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_peer_enrollment import MAX_SIMULATOR_PEER_BYTES, enroll_simulator_peer
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LOADER, PYTHON, runtime_elf, sha256
from test_netem_module import module, signed
from test_simulator_boot import GHOST
from test_simulator_link import POLICY
from tools import build_simulator_image as image


MAIN_RECORD = "etc/chameleon/simulator-boot.v1.json"
PEER_RECORD = "etc/chameleon/simulator-peer.v1.json"
PEER_MODULE = "usr/lib/python3.14/chameleon/simulator_peer_enrollment.py"
NETEM_MODULE = "etc/chameleon/sch_netem.ko"
COREDNS = "usr/bin/coredns"
NGINX = "usr/sbin/nginx"
IP = "usr/sbin/ip"
TC = "usr/sbin/tc"
INTERPRETER = b"/" + LOADER.encode("ascii") + b"\0"
SLOW = load_world(Path(__file__).resolve().parents[1] / "examples" / "slow-internet.v1.json")


class SimulatorPairedImageBuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.runtime = self.root / "runtime"
        self.manifest = self.root / "manifest.json"
        self.boot_path = self.root / "boot.json"
        self.peer_path = self.root / "peer.json"
        self.netem_path = self.root / "reviewed-module.ko"
        self.busybox = self.root / "busybox"
        self.output = self.root / "archive.cpio.gz"
        self.busybox.write_bytes(synthetic_elf())
        self.files = {}
        for name, content in {
            PYTHON: runtime_elf(INTERPRETER), LOADER: runtime_elf(), ENCODINGS: b"# inert encodings\n",
            COREDNS: runtime_elf(), NGINX: runtime_elf(INTERPRETER),
        }.items():
            self.stage(name, content)
        self.pins = SimulatorProviderPins(sha256(self.files[COREDNS]), sha256(self.files[NGINX]))
        self.write_enrollment(GHOST)

    def write_enrollment(self, world):
        self.boot = enroll_simulator_boot(world, self.pins)
        self.peer = enroll_simulator_peer(self.boot, POLICY)
        self.boot_path.write_bytes(self.boot.canonical_json)
        self.peer_path.write_bytes(self.peer.canonical_json)

    def stage(self, name, payload):
        path = self.runtime / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        self.files[name] = payload

    def stage_tools(self):
        self.stage(IP, runtime_elf(INTERPRETER) + b"inert ip")
        self.stage(TC, runtime_elf(INTERPRETER) + b"inert tc")

    def write_manifest(self):
        raw = canonical_json({"version": 1, "files": {name: sha256(payload) for name, payload in self.files.items()}})
        self.manifest.write_bytes(raw)
        return sha256(raw)

    def build(self, *, paired=True, peer_path=None, manifest_sha=None, output=None,
              netem_module=None, netem_module_sha256=None):
        return image.build_simulator_image(
            self.busybox, sha256(self.busybox.read_bytes()), self.runtime, self.manifest,
            self.write_manifest() if manifest_sha is None else manifest_sha,
            self.boot_path, self.output if output is None else output,
            peer_enrollment=(self.peer_path if peer_path is None else peer_path) if paired else None,
            netem_module=netem_module, netem_module_sha256=netem_module_sha256,
        )

    def test_paired_archive_contains_exact_immutable_sidecar_and_pinned_executables(self):
        self.stage_tools()
        receipt = self.build()
        archive = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(archive))
        expected = {
            MAIN_RECORD: (self.boot.canonical_json, 0o444), PEER_RECORD: (self.peer.canonical_json, 0o444),
            IP: (self.files[IP], 0o755), TC: (self.files[TC], 0o755),
        }
        for name, (data, mode) in expected.items():
            with self.subTest(name=name):
                fields, payload = entries[name]
                self.assertEqual((fields[1], fields[2:6], payload), (stat.S_IFREG | mode, (0, 0, 1, 0), data))
        self.assertIn(PEER_MODULE, entries)
        self.assertEqual(receipt.peer_enrollment_sha256, self.peer.sha256)
        self.assertEqual(receipt.enrollment_sha256, self.boot.sha256)
        self.assertEqual((receipt.archive_sha256, receipt.archive_bytes), (sha256(archive), len(archive)))
        self.assertEqual(receipt.runtime_files, len(self.files))
        self.assertEqual(receipt.runtime_manifest_sha256, sha256(self.manifest.read_bytes()))

    def test_paired_archive_is_deterministic_and_bound_to_the_sidecar_bytes(self):
        self.stage_tools()
        first = self.build()
        duplicate = self.root / "duplicate.cpio.gz"
        alternate_path = self.root / "renamed-peer.json"
        alternate_path.write_bytes(self.peer.canonical_json)
        self.assertEqual(self.build(peer_path=alternate_path, output=duplicate), first)
        self.assertEqual(duplicate.read_bytes(), self.output.read_bytes())

        other_policy = replace(POLICY, bridge=replace(POLICY.bridge, ifindex=POLICY.bridge.ifindex + 1))
        other_peer = enroll_simulator_peer(self.boot, other_policy)
        alternate_path.write_bytes(other_peer.canonical_json)
        changed = self.build(peer_path=alternate_path, output=self.root / "changed.cpio.gz")
        self.assertEqual(changed.peer_enrollment_sha256, other_peer.sha256)
        self.assertEqual(changed.enrollment_sha256, first.enrollment_sha256)
        self.assertNotEqual(changed.archive_sha256, first.archive_sha256)

    def test_rejects_a_peer_record_for_different_boot_pins_of_the_same_world(self):
        self.stage_tools()
        other_boot = enroll_simulator_boot(GHOST, replace(self.pins, dns_sha256="f" * 64))
        self.assertEqual(other_boot.world.sha256, self.boot.world.sha256)
        self.peer_path.write_bytes(enroll_simulator_peer(other_boot, POLICY).canonical_json)
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "differs from the main boot record"):
            self.build()
        self.assertFalse(self.output.exists())

    def test_rejects_invalid_sidecar_without_writing_an_image(self):
        self.stage_tools()
        for payload in (b"{}", self.peer.canonical_json + b"\n", b"\x20" * (MAX_SIMULATOR_PEER_BYTES + 1)):
            self.peer_path.write_bytes(payload)
            with self.subTest(size=len(payload)), self.assertRaisesRegex(image.SimulatorImageBuildError, "peer enrollment"):
                self.build()
            self.assertFalse(self.output.exists())

    def test_requires_both_tools_in_the_manifest(self):
        self.stage_tools()
        for name in (IP, TC):
            payload = self.files.pop(name)
            with self.subTest(name=name), self.assertRaisesRegex(image.SimulatorImageBuildError, "omits a required program"):
                self.build()
            self.assertFalse(self.output.exists())
            self.files[name] = payload

    def test_rejects_runtime_tool_bytes_that_differ_from_the_manifest(self):
        self.stage_tools()
        digest = self.write_manifest()
        (self.runtime / TC).write_bytes(self.files[TC][:-1] + b"!")
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "SHA-256 mismatch in staged runtime file"):
            self.build(manifest_sha=digest)
        self.assertFalse(self.output.exists())

    def test_rejects_pinned_tools_with_wrong_elf_architecture_or_interpreter(self):
        self.stage_tools()
        for payload in (runtime_elf(INTERPRETER, machine=183), runtime_elf(b"/unreviewed/loader\0"), runtime_elf()):
            self.stage(IP, payload)
            with self.subTest(size=len(payload)), self.assertRaisesRegex(image.SimulatorImageBuildError, "ELF"):
                self.build()
            self.assertFalse(self.output.exists())

    def test_rejects_unreviewed_runtime_tool_or_another_sidecar_source(self):
        self.stage_tools()
        for name, payload in (("usr/bin/ip", self.files[IP]), ("usr/sbin/ss", self.files[TC]),
                              (PEER_RECORD, self.peer.canonical_json)):
            self.stage(name, payload)
            with self.subTest(name=name), self.assertRaisesRegex(image.SimulatorImageBuildError, "outside the reviewed"):
                self.build()
            self.assertFalse(self.output.exists())
            (self.runtime / name).unlink()
            del self.files[name]

    def test_probe_excludes_the_sidecar_and_refuses_either_paired_tool(self):
        for name in (IP, TC):
            self.stage(name, runtime_elf(INTERPRETER))
            with self.subTest(name=name), self.assertRaisesRegex(image.SimulatorImageBuildError, "outside the reviewed"):
                self.build(paired=False)
            self.assertFalse(self.output.exists())
            (self.runtime / name).unlink()
            del self.files[name]
        receipt = self.build(paired=False)
        archive = archive_entries(gzip.decompress(self.output.read_bytes()))
        self.assertIsNone(receipt.peer_enrollment_sha256)
        self.assertTrue({PEER_RECORD, IP, TC}.isdisjoint(archive))
        self.assertEqual(archive[MAIN_RECORD][1], self.boot.canonical_json)

    def test_shaped_paired_image_archives_the_pinned_netem_module_read_only(self):
        self.write_enrollment(SLOW)
        self.stage_tools()
        raw = signed(module())
        self.netem_path.write_bytes(raw)
        receipt = self.build(netem_module=self.netem_path, netem_module_sha256=sha256(raw))
        archive = self.output.read_bytes()
        fields, payload = archive_entries(gzip.decompress(archive))[NETEM_MODULE]
        self.assertEqual((fields[1], fields[2:6], payload), (stat.S_IFREG | 0o444, (0, 0, 1, 0), raw))
        self.assertEqual(receipt.netem_module_sha256, sha256(raw))
        self.assertEqual(receipt.peer_enrollment_sha256, self.peer.sha256)
        self.assertEqual(receipt.archive_sha256, sha256(archive))

        builtin_output = self.root / "netem-in-kernel.cpio.gz"
        builtin = self.build(output=builtin_output)
        self.assertIsNone(builtin.netem_module_sha256)
        self.assertNotIn(NETEM_MODULE, archive_entries(gzip.decompress(builtin_output.read_bytes())))

    def test_rejects_a_module_for_either_an_unshaped_or_zero_nic_image(self):
        raw = module()
        self.netem_path.write_bytes(raw)
        for world, paired in ((GHOST, True), (SLOW, False)):
            self.write_enrollment(world)
            with self.subTest(world=world.sha256, paired=paired), self.assertRaisesRegex(
                image.SimulatorImageBuildError, "requires a shaped paired simulator world",
            ):
                self.build(paired=paired, netem_module=self.netem_path, netem_module_sha256=sha256(raw))
            self.assertFalse(self.output.exists())

    def test_rejects_a_missing_module_or_pin_and_digest_mismatch_before_output(self):
        self.write_enrollment(SLOW)
        self.stage_tools()
        raw = module()
        self.netem_path.write_bytes(raw)
        for arguments in ({"netem_module": self.netem_path}, {"netem_module_sha256": sha256(raw)}):
            with self.subTest(field=tuple(arguments)), self.assertRaisesRegex(image.SimulatorImageBuildError, "exact SHA-256 pin"):
                self.build(**arguments)
            self.assertFalse(self.output.exists())
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "Netem module SHA-256 does not match"):
            self.build(netem_module=self.netem_path, netem_module_sha256="f" * 64)
        self.assertFalse(self.output.exists())

    def test_a_matching_pin_does_not_allow_an_invalid_module_elf(self):
        self.write_enrollment(SLOW)
        self.stage_tools()
        payload = runtime_elf(INTERPRETER)
        self.netem_path.write_bytes(payload)
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "ELF64.*relocatable"):
            self.build(netem_module=self.netem_path, netem_module_sha256=sha256(payload))
        self.assertFalse(self.output.exists())
