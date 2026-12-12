# SPDX-License-Identifier: GPL-3.0-or-later

import ast
import gzip
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from chameleon.network_smoke_enrollment import (
    DNS_QDISC_SIMULATOR_NEIGHBOR_FILE, MAX_SIMULATOR_NEIGHBOR_BYTES, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256,
    NETWORK_SMOKE_FILES_FIXTURE_SHA256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE,
    AnalysisPeerEnrollment, SimulatorNeighborEnrollment, decode_network_smoke_image_receipt, decode_simulator_neighbor,
)
from chameleon.probe_profile import NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
from chameleon.simulator_peer_enrollment import SimulatorPeerEnrollment
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LIBC, LOADER, PYTHON, STRACE, runtime_elf, sha256
from tools import build_network_smoke as smoke


REPOSITORY = Path(__file__).resolve().parents[1]
GUEST_PACKAGE = "usr/lib/python3.14/chameleon"
FIXTURE = "fixture/network_smoke.py"
FILES_FIXTURE = "fixture/network_smoke_files.py"
MEASUREMENT_FIXTURE = "fixture/paired_dns_measurement.py"
DNS_QDISC_FIXTURE = "fixture/paired_dns_qdisc_measurement.py"
DNS_GUEST_WORKLOAD = f"{GUEST_PACKAGE}/paired_dns_guest_workload.py"
MEASUREMENT_MODULES = ("network_service_wire.py", "paired_dns_measurement_protocol.py")
PROTOCOL = f"{GUEST_PACKAGE}/network_smoke_protocol.py"
SUPERVISOR = f"{GUEST_PACKAGE}/network_smoke_supervisor.py"
PEER = "etc/chameleon/analysis-peer.v1.json"
DNS_NEIGHBOR = f"etc/chameleon/{DNS_QDISC_SIMULATOR_NEIGHBOR_FILE}"
SMOKE_NEIGHBOR = f"etc/chameleon/{NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE}"
IP = "usr/sbin/ip"
INTERPRETER = b"/" + LOADER.encode("ascii") + b"\0"


class NetworkSmokeBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stage = self.root / "runtime"
        self.busybox = self.root / "busybox"
        self.busybox_bytes = synthetic_elf()
        self.busybox.write_bytes(self.busybox_bytes)
        self.manifest = self.root / "runtime.json"
        self.output = self.root / "network-smoke.cpio.gz"
        self.peer_path = self.root / "peer.json"
        self.peer = AnalysisPeerEnrollment("02:00:00:00:00:02", "a" * 64)
        self.peer_path.write_bytes(self.peer.canonical_json)
        self.simulator_peer = SimulatorPeerEnrollment("02:00:00:00:00:03", self.peer.link_policy_sha256, "b" * 64)
        self.simulator_peer_path = self.root / "simulator-peer.json"
        self.simulator_peer_path.write_bytes(self.simulator_peer.canonical_json)
        self.contents: dict[str, bytes] = {}
        for name, data in {
            PYTHON: runtime_elf(INTERPRETER), STRACE: runtime_elf(INTERPRETER), LOADER: runtime_elf(),
            LIBC: runtime_elf(), ENCODINGS: b"# Inert stdlib fixture.\n",
        }.items():
            self.stage_file(name, data)
        for name in smoke._NETWORK_STDLIB:
            self.stage_file(name, b"# Inert network stdlib fixture.\n")

    def stage_file(self, name: str, data: bytes) -> None:
        path = self.stage / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.contents[name] = data

    def write_manifest(self) -> str:
        raw = json.dumps({"schema_version": 1, "files": {name: sha256(data) for name, data in self.contents.items()}})
        data = raw.encode("utf-8")
        self.manifest.write_bytes(data)
        return sha256(data)

    def build(self, *, paired: bool = False, output: Path | None = None, digest: str | None = None, fixture_version: str = "v1",
              dns_qdisc_simulator_peer: Path | None = None, simulator_neighbor: Path | None = None):
        manifest_digest = self.write_manifest() if digest is None else digest
        return smoke.build_network_smoke(
            self.busybox, sha256(self.busybox_bytes), self.stage, self.manifest, manifest_digest,
            self.output if output is None else output, peer_enrollment=self.peer_path if paired else None,
            fixture_version=fixture_version, dns_qdisc_simulator_peer=dns_qdisc_simulator_peer,
            simulator_neighbor=simulator_neighbor,
        )

    def test_zero_nic_archive_has_fixed_inputs_and_complete_project_import_closure(self) -> None:
        receipt = self.build()
        raw = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(raw))
        self.assertEqual(receipt.mode, "zero-nic")
        self.assertTrue(receipt.kernel_command_line.endswith(" rdinit=/init chameleon.analysis=zero-nic-v1"))
        self.assertIsNone(receipt.peer_enrollment_sha256)
        self.assertNotIn("dns_qdisc_simulator_neighbor_sha256", receipt.to_dict())
        self.assertNotIn("simulator_neighbor_sha256", receipt.to_dict())
        self.assertNotIn(SMOKE_NEIGHBOR, entries)
        self.assertNotIn(PEER, entries)
        self.assertNotIn(IP, entries)
        self.assertNotIn(FILES_FIXTURE, entries)
        self.assertNotIn(MEASUREMENT_FIXTURE, entries)
        for module in MEASUREMENT_MODULES:
            self.assertNotIn(f"{GUEST_PACKAGE}/{module}", entries)
        self.assertNotIn(PROTOCOL, entries)
        self.assertEqual(entries[FIXTURE][1], (REPOSITORY / "fixtures" / "network_smoke.py").read_bytes())
        self.assertEqual(entries[SUPERVISOR][1], (REPOSITORY / "fixtures" / "blackout_smoke_supervisor.py").read_bytes())
        self.assertEqual(entries["init"][1], (REPOSITORY / "fixtures" / "network_smoke_init.sh").read_bytes())
        self.assertEqual(entries["init"][0][1], stat.S_IFREG | 0o755)
        self.assertEqual(entries["tmp"][0][1], stat.S_IFDIR | 0o1777)
        self.assertEqual(receipt.fixture_sha256, smoke.FIXTURE_SHA256)
        self.assertEqual(receipt.fixture_sha256, sha256(entries[FIXTURE][1]))
        self.assertEqual(receipt.supervisor_sha256, sha256(entries[SUPERVISOR][1]))
        self.assertEqual(receipt.init_sha256, sha256(entries["init"][1]))
        self.assertEqual(receipt.busybox_sha256, sha256(self.busybox_bytes))
        self.assertEqual(receipt.runtime_manifest_sha256, sha256(self.manifest.read_bytes()))
        self.assertEqual(
            (receipt.runtime_files, receipt.runtime_bytes), (len(self.contents), sum(map(len, self.contents.values()))),
        )
        self.assertEqual((receipt.archive_sha256, receipt.archive_bytes), (sha256(raw), len(raw)))

        modules = {
            name.removeprefix(f"{GUEST_PACKAGE}/").removesuffix(".py"): data
            for name, (_, data) in entries.items() if name.startswith(f"{GUEST_PACKAGE}/") and name.endswith(".py")
        }
        reached = {"__init__", "network_smoke_init", "network_smoke_supervisor"}
        pending = list(reached)
        while pending:
            module = pending.pop()
            self.assertIn(module, modules)
            for node in ast.walk(ast.parse(modules[module])):
                if isinstance(node, ast.ImportFrom) and node.level == 1:
                    names = [node.module.split(".")[0]] if node.module else [alias.name for alias in node.names]
                    pending.extend(name for name in names if name not in reached)
                    reached.update(names)
        self.assertEqual(set(modules), reached)

    def test_paired_archive_keeps_fixture_bytes_and_pins_program_and_sidecar(self) -> None:
        baseline = self.build()
        self.stage_file(IP, runtime_elf(INTERPRETER))
        output = self.root / "paired.cpio.gz"
        receipt = self.build(paired=True, output=output)
        entries = archive_entries(gzip.decompress(output.read_bytes()))
        self.assertEqual(receipt.mode, "paired")
        self.assertTrue(receipt.kernel_command_line.endswith(" rdinit=/init net.ifnames=0 chameleon.analysis=paired-v1"))
        self.assertEqual(receipt.peer_enrollment_sha256, self.peer.sha256)
        self.assertEqual(receipt.peer_enrollment_sha256, sha256(entries[PEER][1]))
        self.assertEqual(entries[PEER][1], self.peer.canonical_json)
        self.assertEqual(entries[PEER][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertEqual(entries[IP][0][1:4], (stat.S_IFREG | 0o755, 0, 0))
        self.assertEqual(entries[IP][1], self.contents[IP])
        self.assertEqual(receipt.fixture_sha256, baseline.fixture_sha256)
        self.assertEqual(entries[FIXTURE][1], archive_entries(gzip.decompress(self.output.read_bytes()))[FIXTURE][1])

        repeated = self.root / "paired-repeat.cpio.gz"
        self.assertEqual(self.build(paired=True, output=repeated), receipt)
        self.assertEqual(repeated.read_bytes(), output.read_bytes())

    def test_paired_requires_exact_reviewed_ip_program_and_manifest_pin(self) -> None:
        with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "omits a required executable"):
            self.build(paired=True)
        self.stage_file(IP, runtime_elf())
        with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "approved ELF interpreter"):
            self.build(paired=True)
        self.stage_file(IP, runtime_elf(b"/other/ld.so\0"))
        with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "approved ELF interpreter"):
            self.build(paired=True)
        self.stage_file(IP, runtime_elf(INTERPRETER))
        digest = self.write_manifest()
        (self.stage / IP).write_bytes(runtime_elf(machine=183))
        with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "SHA-256 mismatch"):
            self.build(paired=True, digest=digest)
        self.assertFalse(self.output.exists())

    def test_zero_nic_runtime_rejects_paired_program_and_alternate_program_paths(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "approved runtime layout"):
            self.build()
        self.stage_file("usr/sbin/tc", runtime_elf(INTERPRETER))
        with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "approved runtime layout"):
            self.build(paired=True)
        self.assertFalse(self.output.exists())

    def test_runtime_requires_socket_and_http_imports(self) -> None:
        for name in ("socket.py", "http/client.py", "email/feedparser.py"):
            with self.subTest(name=name), patch.dict(self.contents):
                del self.contents[f"usr/lib/python3.14/{name}"]
                with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "required socket or HTTP"):
                    self.build()
        self.assertFalse(self.output.exists())

    def test_sidecar_must_be_canonical_and_bounded(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        for peer_bytes in (b"{}", self.peer.canonical_json + b" ", b"X" * 4096):
            with self.subTest(peer_bytes=len(peer_bytes)):
                self.peer_path.write_bytes(peer_bytes)
                with self.assertRaises(smoke.NetworkSmokeBuildError):
                    self.build(paired=True)
        self.assertFalse(self.output.exists())

    def test_stage_cannot_override_or_shadow_the_chameleon_package(self) -> None:
        for name in (
            SUPERVISOR, f"{GUEST_PACKAGE}/extra.py", f"{GUEST_PACKAGE}.py", "usr/lib/python3.14/Chameleon/extra.py",
        ):
            with self.subTest(name=name), patch.dict(self.contents):
                self.contents[name] = b"untrusted"
                with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "collides with the reviewed Chameleon package"):
                    self.build()
        self.assertFalse(self.output.exists())

    def test_exclusive_output_and_boot_artifact_bound(self) -> None:
        with patch.object(smoke, "MAX_BOOT_ARTIFACT_BYTES", 1024), self.assertRaisesRegex(
            smoke.NetworkSmokeBuildError, "boot artifact byte limit",
        ):
            self.build()
        self.assertFalse(self.output.exists())
        self.output.write_bytes(b"existing archive")
        with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "new path"):
            self.build()
        self.assertEqual(self.output.read_bytes(), b"existing archive")

    def test_build_refuses_a_changed_fixture(self) -> None:
        read_source = smoke.probe._read_source

        def substituted(path: Path, maximum: int, label: str) -> bytes:
            if path == REPOSITORY / "fixtures" / "network_smoke.py":
                return b"# different bytes\n"
            return read_source(path, maximum, label)

        with patch.object(smoke.probe, "_read_source", side_effect=substituted), self.assertRaisesRegex(
            smoke.NetworkSmokeBuildError, "fixture SHA-256 differs",
        ):
            self.build()
        self.assertFalse(self.output.exists())

    def test_v2_refuses_a_changed_wrapper_or_protocol_source(self) -> None:
        read_source = smoke.probe._read_source
        for name in ("network_smoke.py", "network_smoke_files.py"):
            def substituted(path: Path, maximum: int, label: str) -> bytes:
                if path == REPOSITORY / "fixtures" / name:
                    return b"# different bytes\n"
                return read_source(path, maximum, label)

            with (
                self.subTest(name=name), patch.object(smoke.probe, "_read_source", side_effect=substituted),
                self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "fixture SHA-256 differs"),
            ):
                self.build(fixture_version="v2")
            self.assertFalse(self.output.exists())

    def test_measurement_requires_paired_enrollment_and_its_runtime_dependency(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        for version in ("dns-measurement", "dns-qdisc"):
            with self.subTest(version=version):
                with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "requires a paired analysis peer"):
                    self.build(fixture_version=version)
                simulator_peer = self.simulator_peer_path if version == "dns-qdisc" else None
                with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "required ipaddress standard-library file"):
                    self.build(paired=True, fixture_version=version, dns_qdisc_simulator_peer=simulator_peer)
        self.assertFalse(self.output.exists())

    def test_measurement_build_pins_one_read_only_fixture_and_its_imports(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        self.stage_file("usr/lib/python3.14/ipaddress.py", b"# Inert stdlib fixture.\n")
        receipt = self.build(paired=True, fixture_version="dns-measurement")
        original = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(original))
        self.assertEqual({name for name in entries if name.startswith("fixture/")}, {MEASUREMENT_FIXTURE})
        self.assertNotIn(PROTOCOL, entries)
        self.assertNotIn(DNS_GUEST_WORKLOAD, entries)
        self.assertNotIn(DNS_NEIGHBOR, entries)
        self.assertEqual(receipt.mode, "paired")
        self.assertEqual(receipt.kernel_command_line, NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE)
        self.assertEqual(receipt.peer_enrollment_sha256, self.peer.sha256)
        self.assertEqual(entries[PEER][1], self.peer.canonical_json)
        self.assertEqual(receipt.fixture_sha256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256)
        header, fixture = entries[MEASUREMENT_FIXTURE]
        self.assertEqual(header[1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertEqual(fixture, (REPOSITORY / "fixtures" / "paired_dns_measurement.py").read_bytes())
        self.assertEqual(sha256(fixture), receipt.fixture_sha256)
        for module in MEASUREMENT_MODULES:
            header, source = entries[f"{GUEST_PACKAGE}/{module}"]
            self.assertEqual(header[1:4], (stat.S_IFREG | 0o444, 0, 0))
            self.assertEqual(source, (REPOSITORY / "chameleon" / module).read_bytes())
        repeat = self.root / "measurement-repeat.cpio.gz"
        result = subprocess.run([
            sys.executable, "-B", "-m", "tools.build_network_smoke", "--busybox", str(self.busybox),
            "--busybox-sha256", sha256(self.busybox_bytes), "--runtime-root", str(self.stage),
            "--runtime-manifest", str(self.manifest), "--runtime-manifest-sha256", sha256(self.manifest.read_bytes()),
            "--output", str(repeat), "--peer-enrollment", str(self.peer_path), "--fixture-version", "dns-measurement",
        ], cwd=REPOSITORY, capture_output=True, timeout=10, check=True)
        self.assertEqual(decode_network_smoke_image_receipt(result.stdout), receipt)
        self.assertEqual(repeat.read_bytes(), original)

    def test_qdisc_wrapper_archives_the_original_workload_as_a_read_only_import(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        self.stage_file("usr/lib/python3.14/ipaddress.py", b"# Inert stdlib fixture.\n")
        receipt = self.build(paired=True, fixture_version="dns-qdisc", dns_qdisc_simulator_peer=self.simulator_peer_path)
        original = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(original))
        self.assertEqual({name for name in entries if name.startswith("fixture/")}, {DNS_QDISC_FIXTURE})
        self.assertEqual((receipt.mode, receipt.kernel_command_line), ("paired", NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE))
        self.assertEqual(receipt.fixture_sha256, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256)
        for name, source, digest in (
            (DNS_QDISC_FIXTURE, "paired_dns_qdisc_measurement.py", NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256),
            (DNS_GUEST_WORKLOAD, "paired_dns_measurement.py", NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256),
        ):
            header, archived = entries[name]
            self.assertEqual(header[1:4], (stat.S_IFREG | 0o444, 0, 0))
            self.assertEqual(archived, (REPOSITORY / "fixtures" / source).read_bytes())
            self.assertEqual(sha256(archived), digest)
        for module in MEASUREMENT_MODULES:
            self.assertEqual(entries[f"{GUEST_PACKAGE}/{module}"][1], (REPOSITORY / "chameleon" / module).read_bytes())
        neighbor_header, neighbor_raw = entries[DNS_NEIGHBOR]
        self.assertEqual(neighbor_header[1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertEqual(neighbor_raw, ('{"link_policy_sha256":"' + "a" * 64 +
                                        '","simulator_mac":"02:00:00:00:00:03","version":1}').encode("ascii"))
        self.assertEqual(receipt.dns_qdisc_simulator_neighbor_sha256, sha256(neighbor_raw))
        self.assertNotIn("simulator_neighbor_sha256", receipt.to_dict())
        self.assertNotIn(SMOKE_NEIGHBOR, entries)
        self.assertEqual(receipt.archive_sha256, sha256(original))
        other_peer = replace(self.simulator_peer, boot_enrollment_sha256="c" * 64)
        other_peer_path = self.root / "other-simulator-peer.json"
        other_peer_path.write_bytes(other_peer.canonical_json)
        self.assertNotEqual(self.simulator_peer.canonical_json, other_peer.canonical_json)
        repeat = self.root / "qdisc-repeat.cpio.gz"
        result = subprocess.run([
            sys.executable, "-B", "-m", "tools.build_network_smoke", "--busybox", str(self.busybox),
            "--busybox-sha256", sha256(self.busybox_bytes), "--runtime-root", str(self.stage),
            "--runtime-manifest", str(self.manifest), "--runtime-manifest-sha256", sha256(self.manifest.read_bytes()),
            "--output", str(repeat), "--peer-enrollment", str(self.peer_path), "--fixture-version", "dns-qdisc",
            "--dns-qdisc-simulator-peer", str(other_peer_path),
        ], cwd=REPOSITORY, capture_output=True, timeout=10, check=True)
        self.assertEqual(decode_network_smoke_image_receipt(result.stdout), receipt)
        self.assertEqual(repeat.read_bytes(), original)

        self.simulator_peer_path.write_bytes(replace(self.simulator_peer, simulator_mac="02:00:00:00:00:04").canonical_json)
        changed = self.build(paired=True, fixture_version="dns-qdisc", dns_qdisc_simulator_peer=self.simulator_peer_path,
                             output=self.root / "changed-neighbor.cpio.gz")
        self.assertNotEqual(changed.archive_sha256, receipt.archive_sha256)
        self.assertNotEqual(changed.dns_qdisc_simulator_neighbor_sha256, receipt.dns_qdisc_simulator_neighbor_sha256)

        old = replace(receipt, dns_qdisc_simulator_neighbor_sha256=None)
        legacy = old.to_dict()
        self.assertNotIn("dns_qdisc_simulator_neighbor_sha256", legacy)
        self.assertEqual(decode_network_smoke_image_receipt(json.dumps(legacy).encode("ascii")), old)
        for bad in (None, "A" * 64, True, "short"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                decode_network_smoke_image_receipt(json.dumps(legacy | {"dns_qdisc_simulator_neighbor_sha256": bad}).encode("ascii"))

    def test_qdisc_neighbor_is_required_only_for_its_paired_image_and_matches_the_selected_link(self) -> None:
        with self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "requires --dns-qdisc-simulator-peer"):
            self.build(paired=True, fixture_version="dns-qdisc")
        for version in ("v1", "v2", "dns-measurement"):
            with self.subTest(version=version), self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "other fixtures forbid"):
                self.build(paired=True, fixture_version=version, dns_qdisc_simulator_peer=self.simulator_peer_path)

        for wrong in (replace(self.simulator_peer, link_policy_sha256="c" * 64),
                      replace(self.simulator_peer, simulator_mac=self.peer.analysis_mac)):
            self.simulator_peer_path.write_bytes(wrong.canonical_json)
            with self.subTest(wrong=wrong), self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "same reviewed link and distinct guest MAC"):
                self.build(paired=True, fixture_version="dns-qdisc", dns_qdisc_simulator_peer=self.simulator_peer_path)
        self.assertFalse(self.output.exists())

    def test_v2_neighbor_pins_only_the_opposite_mac_and_link_without_changing_the_workload(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        default = self.build(paired=True, fixture_version="v2")
        self.assertNotIn("simulator_neighbor_sha256", default.to_dict())
        original = archive_entries(gzip.decompress(self.output.read_bytes()))
        self.assertNotIn(SMOKE_NEIGHBOR, original)
        output = self.root / "enrolled.cpio.gz"
        receipt = self.build(paired=True, fixture_version="v2", simulator_neighbor=self.simulator_peer_path, output=output)
        neighbor = SimulatorNeighborEnrollment(self.simulator_peer.simulator_mac, self.peer.link_policy_sha256)
        self.assertEqual(receipt, replace(default, simulator_neighbor_sha256=neighbor.sha256,
                                          archive_sha256=sha256(output.read_bytes()), archive_bytes=output.stat().st_size))
        self.assertNotIn("dns_qdisc_simulator_neighbor_sha256", receipt.to_dict())
        entries = archive_entries(gzip.decompress(output.read_bytes()))
        self.assertEqual(set(entries) - set(original), {SMOKE_NEIGHBOR})
        self.assertEqual(entries[SMOKE_NEIGHBOR][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertEqual(entries[SMOKE_NEIGHBOR][1], neighbor.canonical_json)
        for name in original:
            self.assertEqual((entries[name][0][1:4], entries[name][1]), (original[name][0][1:4], original[name][1]), name)
        self.simulator_peer_path.write_bytes(replace(self.simulator_peer, boot_enrollment_sha256="e" * 64).canonical_json)
        repeat = self.root / "repeat.cpio.gz"
        cli = subprocess.run([
            sys.executable, "-B", "-m", "tools.build_network_smoke", "--busybox", str(self.busybox),
            "--busybox-sha256", sha256(self.busybox_bytes), "--runtime-root", str(self.stage), "--runtime-manifest",
            str(self.manifest), "--runtime-manifest-sha256", self.write_manifest(), "--output", str(repeat),
            "--fixture-version", "v2", "--peer-enrollment", str(self.peer_path),
            "--simulator-neighbor", str(self.simulator_peer_path),
        ], cwd=REPOSITORY, capture_output=True, timeout=10, check=True)
        self.assertEqual(decode_network_smoke_image_receipt(cli.stdout), receipt)
        self.assertEqual(repeat.read_bytes(), output.read_bytes())

    def test_v2_neighbor_receipt_rejects_null_malformed_conflicting_and_other_profile_pins(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        receipt = self.build(paired=True, fixture_version="v2", simulator_neighbor=self.simulator_peer_path)
        for changed in (
            {"simulator_neighbor_sha256": None}, {"simulator_neighbor_sha256": "A" * 64},
            {"simulator_neighbor_sha256": False}, {"simulator_neighbor_sha256": "a" * 63},
            {"dns_qdisc_simulator_neighbor_sha256": "a" * 64}, {"dns_qdisc_simulator_neighbor_sha256": None},
            {"mode": "zero-nic", "peer_enrollment_sha256": None},
            {"fixture_sha256": smoke.FIXTURE_SHA256}, {"fixture_sha256": NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256},
            {"fixture_sha256": NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                decode_network_smoke_image_receipt(json.dumps(receipt.to_dict() | changed).encode())

    def test_v2_neighbor_requires_a_paired_v2_build_and_canonical_distinct_same_link_peer(self) -> None:
        for paired, version in ((False, "v2"), (True, "v1"), (True, "dns-measurement"), (True, "dns-qdisc")):
            with self.subTest(version=version), self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "--simulator-neighbor"):
                self.build(paired=paired, fixture_version=version, simulator_neighbor=self.simulator_peer_path,
                           dns_qdisc_simulator_peer=self.simulator_peer_path if version == "dns-qdisc" else None)
        self.stage_file(IP, runtime_elf(INTERPRETER))
        for raw in (
            self.simulator_peer.canonical_json + b"\n", self.peer.canonical_json,
            replace(self.simulator_peer, link_policy_sha256="c" * 64).canonical_json,
            replace(self.simulator_peer, simulator_mac=self.peer.analysis_mac).canonical_json,
        ):
            self.simulator_peer_path.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(smoke.NetworkSmokeBuildError):
                self.build(paired=True, fixture_version="v2", simulator_neighbor=self.simulator_peer_path)
        self.assertFalse(self.output.exists())

    def test_measurement_refuses_changed_script_before_publishing(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        self.stage_file("usr/lib/python3.14/ipaddress.py", b"# Inert stdlib fixture.\n")
        read_source = smoke.probe._read_source

        for version, source in (("dns-measurement", "paired_dns_measurement.py"), ("dns-qdisc", "paired_dns_measurement.py"),
                                ("dns-qdisc", "paired_dns_qdisc_measurement.py")):
            def substituted(path: Path, maximum: int, label: str) -> bytes:
                if path == REPOSITORY / "fixtures" / source:
                    return b"# different bytes\n"
                return read_source(path, maximum, label)

            with (
                self.subTest(version=version, source=source), patch.object(smoke.probe, "_read_source", side_effect=substituted),
                self.assertRaisesRegex(smoke.NetworkSmokeBuildError, "SHA-256 differs"),
            ):
                simulator_peer = self.simulator_peer_path if version == "dns-qdisc" else None
                self.build(paired=True, fixture_version=version, dns_qdisc_simulator_peer=simulator_peer)
            self.assertFalse(self.output.exists())

    def test_paired_cli_emits_exact_archive_receipt(self) -> None:
        self.stage_file(IP, runtime_elf(INTERPRETER))
        command = [
            sys.executable, "-B", "-m", "tools.build_network_smoke", "--busybox", str(self.busybox),
            "--busybox-sha256", sha256(self.busybox_bytes), "--runtime-root", str(self.stage), "--runtime-manifest",
            str(self.manifest), "--runtime-manifest-sha256", self.write_manifest(), "--peer-enrollment",
            str(self.peer_path), "--output", str(self.output),
        ]
        result = subprocess.run(command, cwd=REPOSITORY, capture_output=True, timeout=10, check=True)
        receipt = json.loads(result.stdout)
        loaded = decode_network_smoke_image_receipt(result.stdout)
        self.assertEqual(receipt["mode"], "paired")
        self.assertEqual(loaded.fixture_sha256, smoke.FIXTURE_SHA256)
        self.assertEqual(loaded.kernel_command_line, receipt["kernel_command_line"])
        self.assertEqual(loaded.archive_sha256, receipt["archive_sha256"])
        self.assertEqual(receipt["peer_enrollment_sha256"], self.peer.sha256)
        self.assertEqual(receipt["archive_sha256"], sha256(self.output.read_bytes()))
        self.assertNotIn("dns_qdisc_simulator_neighbor_sha256", receipt)
        with self.assertRaisesRegex(ValueError, "requires a paired DNS qdisc image"):
            replace(loaded, dns_qdisc_simulator_neighbor_sha256="a" * 64)
        for changed in (
            receipt | {"archive_bytes": True},
            receipt | {"peer_enrollment_sha256": None},
            receipt | {"unexpected": "value"},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                decode_network_smoke_image_receipt(json.dumps(changed).encode("utf-8"))

        output = self.root / "paired-v2.cpio.gz"
        v2_result = subprocess.run(
            [*command[:-1], str(output), "--fixture-version", "v2"],
            cwd=REPOSITORY, capture_output=True, timeout=10, check=True,
        )
        v2 = decode_network_smoke_image_receipt(v2_result.stdout)
        self.assertEqual(v2.mode, "paired")
        self.assertEqual(v2.peer_enrollment_sha256, self.peer.sha256)
        self.assertEqual(v2.fixture_sha256, NETWORK_SMOKE_FILES_FIXTURE_SHA256)
        entries = archive_entries(gzip.decompress(output.read_bytes()))
        self.assertNotIn(FIXTURE, entries)
        for name, source in ((FILES_FIXTURE, "network_smoke_files.py"), (PROTOCOL, "network_smoke.py")):
            self.assertEqual(entries[name][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
            self.assertEqual(entries[name][1], (REPOSITORY / "fixtures" / source).read_bytes())
        self.assertEqual(sha256(entries[FILES_FIXTURE][1]), v2.fixture_sha256)
        self.assertEqual(sha256(entries[PROTOCOL][1]), smoke.FIXTURE_SHA256)
        repeated = self.root / "paired-v2-repeat.cpio.gz"
        self.assertEqual(self.build(paired=True, output=repeated, fixture_version="v2"), v2)
        self.assertEqual(repeated.read_bytes(), output.read_bytes())


class SimulatorNeighborEnrollmentTests(unittest.TestCase):
    def test_sidecar_requires_exact_fields_and_canonical_bytes(self) -> None:
        neighbor = SimulatorNeighborEnrollment("02:00:00:00:00:0a", "a" * 64)
        raw = neighbor.canonical_json
        self.assertEqual(decode_simulator_neighbor(raw), neighbor)
        self.assertEqual(neighbor.sha256, sha256(raw))
        for changed in (
            raw + b"\n", raw.replace(b'"version":1', b'"version": 1'),
            raw.replace(b'"version":1', b'"version":true'), raw.replace(b'"version":1', b'"version":1,"version":1'),
            raw.replace(b'"version":1', b'"version":1,"boot_enrollment_sha256":"' + b"b" * 64 + b'"'),
            raw.replace(b"02:00:00:00:00:0a", b"02:00:00:00:00:0A"),
            raw.replace(b"02:00:00:00:00:0a", b"03:00:00:00:00:0a"),
            raw.replace(b"02:00:00:00:00:0a", b"00:00:00:00:00:0a"), raw.replace(b"a" * 64, b"A" * 64),
            b" " * (MAX_SIMULATOR_NEIGHBOR_BYTES + 1), bytearray(raw),
        ):
            with self.subTest(changed=changed[:120]), self.assertRaises(ValueError):
                decode_simulator_neighbor(changed)


if __name__ == "__main__":
    unittest.main()
