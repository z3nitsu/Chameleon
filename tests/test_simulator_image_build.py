# SPDX-License-Identifier: GPL-3.0-or-later

import ast
from contextlib import redirect_stdout
from dataclasses import replace
import gzip
from io import StringIO
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from chameleon.network_smoke_enrollment import enroll_analysis_peer
from chameleon.simulator_boot import SimulatorBootError, SimulatorImageReceipt, enroll_simulator_boot
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import CTYPES, ENCODINGS, LIBC, LOADER, PYTHON, runtime_elf, sha256
from test_netem_module import module, signed
from test_simulator_link import POLICY
from tools import build_simulator_image as image


REPOSITORY = Path(__file__).resolve().parents[1]
EXAMPLES = REPOSITORY / "examples"
INIT = REPOSITORY / "fixtures" / "simulator_guest_init.sh"
ENROLLMENT = "etc/chameleon/simulator-boot.v1.json"
PEER = "etc/chameleon/simulator-peer.v1.json"
NETEM = "etc/chameleon/sch_netem.ko"
ANALYSIS_NEIGHBOR = "etc/chameleon/analysis-neighbor.v1.json"
DNS_QDISC_ANALYSIS_PEER = "etc/chameleon/dns-qdisc-analysis-peer.v1.json"
DNS_QDISC_PERMANENT_NEIGHBORS = "etc/chameleon/dns-qdisc-permanent-neighbors.v1"
IPADDRESS = "usr/lib/python3.14/ipaddress.py"
PROJECT = "usr/lib/python3.14/chameleon/"
COREDNS = "usr/bin/coredns"
NGINX = "usr/sbin/nginx"
INTERPRETER = b"/" + LOADER.encode("ascii") + b"\0"


def common_archive_digest(entries: dict[str, tuple[tuple[int, ...], bytes]]) -> str:
    """Derive the canonical inventory from the independently decoded archive."""
    members = [
        {"name": name, "mode": fields[1], "size_bytes": len(data), "sha256": sha256(data)}
        for name, (fields, data) in entries.items()
        if name != "TRAILER!!!" and not (stat.S_ISREG(fields[1]) and name in (ENROLLMENT, PEER, NETEM))
    ]
    return sha256(json.dumps({"version": 1, "members": members}, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def guest_modules(*, dns_qdisc=False, permanent_neighbors=False) -> set[str]:
    """Resolve explicit relative imports without executing packaged code."""
    required = {"__init__"}
    pending = ["simulator_init", "simulator_entry"]
    if dns_qdisc:
        pending.append("simulator_qdisc_window")
    while pending:
        module = pending.pop()
        if module in required:
            continue
        required.add(module)
        source = (REPOSITORY / "chameleon" / f"{module}.py").read_bytes()
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                if module == "simulator_init" and (
                    (node.module == "simulator_qdisc_window" and not dns_qdisc)
                    or (node.module == "network_smoke_enrollment" and not permanent_neighbors)
                ):
                    if node in tree.body:
                        raise AssertionError("Optional peer modules must not be imported by legacy boot")
                    continue
                pending.extend([node.module] if node.module else [alias.name for alias in node.names])
    return {f"{name}.py" for name in required}


class SimulatorImageBuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        self.manifest_path = self.root / "runtime-manifest.json"
        self.enrollment_path = self.root / "enrollment.json"
        self.output = self.root / "simulator.cpio.gz"
        self.busybox = self.root / "busybox"
        self.busybox_bytes = synthetic_elf()
        self.busybox.write_bytes(self.busybox_bytes)
        self.runtime_files = {
            PYTHON: runtime_elf(INTERPRETER),
            LOADER: runtime_elf(),
            LIBC: runtime_elf(INTERPRETER),
            CTYPES: runtime_elf(),
            ENCODINGS: b"# Inert stdlib stand-in.\n",
            COREDNS: runtime_elf(),
            NGINX: runtime_elf(INTERPRETER),
        }
        for path, payload in self.runtime_files.items():
            self.stage(path, payload)
        self.enrollment = self.write_enrollment()

    def stage(self, name, payload):
        path = self.runtime / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)

    def write_enrollment(self, world_name="ghost-internet", pins=None):
        world = load_world(EXAMPLES / f"{world_name}.v1.json")
        if pins is None:
            pins = SimulatorProviderPins(sha256(self.runtime_files[COREDNS]), sha256(self.runtime_files[NGINX]))
        result = enroll_simulator_boot(world, pins)
        self.enrollment_path.write_bytes(result.canonical_json)
        return result

    def manifest(self):
        return {"version": 1, "files": {path: sha256(data) for path, data in self.runtime_files.items()}}

    def write_manifest(self, raw=None):
        if raw is None:
            raw = json.dumps(self.manifest()).encode("ascii")
        self.manifest_path.write_bytes(raw)
        return sha256(raw)

    def build(self, *, busybox_digest=None, manifest_digest=None, output=None, peer_enrollment=None,
              netem_module=None, netem_module_sha256=None, dns_qdisc_analysis_peer=None, analysis_neighbor=None):
        return image.build_simulator_image(
            self.busybox, sha256(self.busybox_bytes) if busybox_digest is None else busybox_digest,
            self.runtime, self.manifest_path, self.write_manifest() if manifest_digest is None else manifest_digest,
            self.enrollment_path, self.output if output is None else output,
            peer_enrollment=peer_enrollment, netem_module=netem_module, netem_module_sha256=netem_module_sha256,
            dns_qdisc_analysis_peer=dns_qdisc_analysis_peer, analysis_neighbor=analysis_neighbor,
        )

    def test_exact_sorted_archive_members_root_ownership_and_receipt(self):
        receipt = self.build()
        archive = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(archive))
        modules = {name.removeprefix(PROJECT) for name in entries if name.startswith(PROJECT)}
        self.assertEqual(modules, guest_modules())
        project_files = {PROJECT + name: (REPOSITORY / "chameleon" / name).read_bytes() for name in modules}
        expected = self.runtime_files | project_files | {
            "bin/busybox": self.busybox_bytes, "init": INIT.read_bytes(), ENROLLMENT: self.enrollment.canonical_json,
        }
        directories = {"bin", "dev", "proc", "sys", "run", "run/chameleon", "etc", "etc/chameleon"}
        directories.update(parent.as_posix() for name in expected for parent in PurePosixPath(name).parents
                           if parent != PurePosixPath("."))
        self.assertEqual(list(entries), sorted(directories) + sorted(expected) + ["TRAILER!!!"])
        executable = {PYTHON, LOADER, COREDNS, NGINX, "bin/busybox", "init"}
        for name, payload in expected.items():
            with self.subTest(name=name):
                fields, data = entries[name]
                self.assertTrue(stat.S_ISREG(fields[1]))
                self.assertEqual(fields[2:4], (0, 0))
                self.assertEqual(fields[5], 0)
                self.assertEqual(data, payload)
                if name in executable:
                    self.assertEqual(stat.S_IMODE(fields[1]), 0o755)
                else:
                    self.assertEqual(stat.S_IMODE(fields[1]) & 0o7133, 0)
        for directory in directories:
            with self.subTest(directory=directory):
                fields, data = entries[directory]
                self.assertTrue(stat.S_ISDIR(fields[1]))
                self.assertEqual(fields[2:4], (0, 0))
                self.assertEqual((fields[5], data), (0, b""))
        self.assertEqual(entries[ENROLLMENT][0][1], stat.S_IFREG | 0o444)
        self.assertEqual(receipt.archive_sha256, sha256(archive))
        self.assertEqual(receipt.archive_bytes, len(archive))
        self.assertEqual(receipt.enrollment_sha256, self.enrollment.sha256)
        self.assertEqual(receipt.runtime_manifest_sha256, sha256(self.manifest_path.read_bytes()))
        self.assertEqual(receipt.common_archive_members_v1_sha256, common_archive_digest(entries))

    def test_paired_world_changes_preserve_the_common_members_including_with_optional_netem(self):
        for name in ("usr/sbin/ip", "usr/sbin/tc"):
            self.runtime_files[name] = runtime_elf(INTERPRETER) + name.encode("ascii")
            self.stage(name, self.runtime_files[name])

        peer_path = self.root / "peer.json"
        module_path = self.root / "reviewed-netem.ko"
        module_bytes = signed(module())
        module_path.write_bytes(module_bytes)
        receipts = {}
        for world in ("ghost-internet", "broken-internet", "slow-internet"):
            with self.subTest(world=world):
                boot = self.write_enrollment(world)
                peer = enroll_simulator_peer(boot, POLICY)
                peer_path.write_bytes(peer.canonical_json)
                output = self.root / f"{world}.cpio.gz"
                shaped = world == "slow-internet"
                receipt = receipts[world] = self.build(
                    output=output, peer_enrollment=peer_path,
                    netem_module=module_path if shaped else None,
                    netem_module_sha256=sha256(module_bytes) if shaped else None,
                )
                entries = archive_entries(gzip.decompress(output.read_bytes()))
                self.assertEqual(entries[ENROLLMENT][1], boot.canonical_json)
                self.assertEqual(entries[PEER][1], peer.canonical_json)
                self.assertEqual(NETEM in entries, shaped)
                if shaped:
                    fields, data = entries[NETEM]
                    self.assertEqual((fields[1], data), (stat.S_IFREG | 0o444, module_bytes))
                self.assertEqual(receipt.common_archive_members_v1_sha256, common_archive_digest(entries))

        self.assertEqual(len({receipt.common_archive_members_v1_sha256 for receipt in receipts.values()}), 1)
        self.assertEqual(len({receipt.archive_sha256 for receipt in receipts.values()}), 3)
        self.assertEqual(len({receipt.enrollment_sha256 for receipt in receipts.values()}), 3)
        self.assertEqual(len({receipt.peer_enrollment_sha256 for receipt in receipts.values()}), 3)

        # The final enrollment is Slow. Its compressed image still identifies the optional module.
        no_module = self.build(peer_enrollment=peer_path)
        with_module = receipts["slow-internet"]
        self.assertIsNone(no_module.netem_module_sha256)
        self.assertEqual(with_module.netem_module_sha256, sha256(module_bytes))
        self.assertEqual(no_module.enrollment_sha256, with_module.enrollment_sha256)
        self.assertEqual(no_module.peer_enrollment_sha256, with_module.peer_enrollment_sha256)
        self.assertNotEqual(no_module.archive_sha256, with_module.archive_sha256)
        self.assertEqual(no_module.common_archive_members_v1_sha256, with_module.common_archive_members_v1_sha256)

    def test_dns_qdisc_opt_in_includes_exact_sidecar_and_distinct_module_closure(self):
        for path, payload in (
            ("usr/sbin/ip", runtime_elf(INTERPRETER)), ("usr/sbin/tc", runtime_elf(INTERPRETER)),
            (IPADDRESS, b"# Inert ipaddress stand-in.\n"),
        ):
            self.runtime_files[path] = payload
            self.stage(path, payload)
        peer_path = self.root / "simulator-link.json"
        peer_path.write_bytes(enroll_simulator_peer(self.enrollment, POLICY).canonical_json)
        analysis_path = self.root / "reviewed-analysis-link.json"
        analysis = enroll_analysis_peer(POLICY)
        analysis_path.write_bytes(analysis.canonical_json)

        normal = self.build(peer_enrollment=peer_path)
        legacy_archive = archive_entries(gzip.decompress(self.output.read_bytes()))
        self.assertNotIn(DNS_QDISC_ANALYSIS_PEER, legacy_archive)
        self.assertNotIn(DNS_QDISC_PERMANENT_NEIGHBORS, legacy_archive)
        self.assertNotIn(ANALYSIS_NEIGHBOR, legacy_archive)
        self.assertNotIn("analysis_neighbor_sha256", normal.to_dict())
        self.assertNotIn("dns_qdisc_analysis_peer_sha256", normal.to_dict())
        self.assertNotIn("dns_qdisc_permanent_neighbors", normal.to_dict())
        self.assertEqual({name.removeprefix(PROJECT) for name in legacy_archive if name.startswith(PROJECT)}, guest_modules())

        output = self.root / "dns-qdisc.cpio.gz"
        manifest_digest = self.write_manifest()
        stdout = StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(image.main([
                "--busybox", str(self.busybox), "--busybox-sha256", sha256(self.busybox_bytes),
                "--runtime-root", str(self.runtime), "--runtime-manifest", str(self.manifest_path),
                "--runtime-manifest-sha256", manifest_digest, "--boot-enrollment", str(self.enrollment_path),
                "--peer-enrollment", str(peer_path), "--dns-qdisc-analysis-peer", str(analysis_path), "--output", str(output),
            ]), 0)
        receipt = SimulatorImageReceipt(**json.loads(stdout.getvalue()))
        archive = output.read_bytes()
        entries = archive_entries(gzip.decompress(archive))
        sidecar_meta, sidecar = entries[DNS_QDISC_ANALYSIS_PEER]
        self.assertEqual((sidecar_meta[1], sidecar_meta[2:6], sidecar), (stat.S_IFREG | 0o444, (0, 0, 1, 0), analysis.canonical_json))
        marker_meta, marker = entries[DNS_QDISC_PERMANENT_NEIGHBORS]
        self.assertEqual((marker_meta[1], marker_meta[2:6], marker), (
            stat.S_IFREG | 0o444, (0, 0, 1, 0), b"CHAMELEON_DNS_QDISC_PERMANENT_NEIGHBORS_V1\n",
        ))
        self.assertEqual(receipt.dns_qdisc_analysis_peer_sha256, analysis.sha256)
        self.assertIs(receipt.dns_qdisc_permanent_neighbors, True)
        self.assertNotIn(ANALYSIS_NEIGHBOR, entries)
        self.assertNotIn("analysis_neighbor_sha256", receipt.to_dict())
        self.assertNotIn("dns_qdisc_permanent_neighbors", replace(receipt, dns_qdisc_permanent_neighbors=None).to_dict())
        self.assertEqual(receipt.archive_sha256, sha256(archive))
        self.assertEqual(receipt.common_archive_members_v1_sha256, common_archive_digest(entries))
        actual = {name.removeprefix(PROJECT) for name in entries if name.startswith(PROJECT)}
        self.assertEqual(actual, guest_modules(dns_qdisc=True))
        self.assertIn("simulator_qdisc_window.py", actual - guest_modules())
        for name in actual:
            self.assertEqual(entries[PROJECT + name][1], (REPOSITORY / "chameleon" / name).read_bytes())
        repeat = self.build(peer_enrollment=peer_path, dns_qdisc_analysis_peer=analysis_path, output=self.root / "repeat.cpio.gz")
        self.assertEqual(repeat, receipt)
        self.assertEqual((self.root / "repeat.cpio.gz").read_bytes(), archive)
        for alterations in (
            {"peer_enrollment_sha256": None}, {"dns_qdisc_analysis_peer_sha256": analysis.sha256.upper()},
            {"dns_qdisc_analysis_peer_sha256": None}, {"dns_qdisc_permanent_neighbors": False}, {"dns_qdisc_permanent_neighbors": 1},
        ):
            with self.subTest(alterations=alterations), self.assertRaises(SimulatorBootError):
                replace(receipt, **alterations)

    def test_permanent_analysis_neighbor_for_ordinary_workers_is_immutable_and_reproducible(self):
        for name in ("usr/sbin/ip", "usr/sbin/tc"):
            self.runtime_files[name] = runtime_elf(INTERPRETER)
            self.stage(name, self.runtime_files[name])
        analysis = enroll_analysis_peer(POLICY)
        peer_path = self.root / "simulator.json"
        peer_path.write_bytes(enroll_simulator_peer(self.write_enrollment("slow-internet"), POLICY).canonical_json)
        analysis_path = self.root / "analysis.json"
        analysis_path.write_bytes(analysis.canonical_json)
        stdout = StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(image.main([
                "--busybox", str(self.busybox), "--busybox-sha256", sha256(self.busybox_bytes),
                "--runtime-root", str(self.runtime), "--runtime-manifest", str(self.manifest_path),
                "--runtime-manifest-sha256", self.write_manifest(), "--boot-enrollment", str(self.enrollment_path),
                "--peer-enrollment", str(peer_path), "--analysis-neighbor", str(analysis_path), "--output", str(self.output),
            ]), 0)
        receipt = SimulatorImageReceipt(**json.loads(stdout.getvalue()))
        raw = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(raw))
        fields, data = entries[ANALYSIS_NEIGHBOR]
        self.assertEqual((fields[1], fields[2:6], data), (stat.S_IFREG | 0o444, (0, 0, 1, 0), analysis.canonical_json))
        self.assertEqual(receipt.analysis_neighbor_sha256, analysis.sha256)
        self.assertEqual(receipt.archive_sha256, sha256(raw))
        self.assertEqual(receipt.common_archive_members_v1_sha256, common_archive_digest(entries))
        self.assertNotIn("dns_qdisc_analysis_peer_sha256", receipt.to_dict())
        self.assertNotIn("dns_qdisc_permanent_neighbors", receipt.to_dict())
        self.assertNotIn(DNS_QDISC_ANALYSIS_PEER, entries)
        self.assertNotIn(DNS_QDISC_PERMANENT_NEIGHBORS, entries)
        modules = {name.removeprefix(PROJECT) for name in entries if name.startswith(PROJECT)}
        self.assertEqual(modules, guest_modules(permanent_neighbors=True))
        self.assertEqual(modules - guest_modules(), {"network_smoke_enrollment.py"})
        repeated = self.root / "repeat.cpio.gz"
        self.assertEqual(self.build(output=repeated, peer_enrollment=peer_path, analysis_neighbor=analysis_path), receipt)
        self.assertEqual(repeated.read_bytes(), raw)
        for changes in (
            {"analysis_neighbor_sha256": "A" * 64}, {"analysis_neighbor_sha256": True}, {"peer_enrollment_sha256": None},
            {"dns_qdisc_analysis_peer_sha256": analysis.sha256}, {"dns_qdisc_permanent_neighbors": True},
        ):
            with self.subTest(changes=changes), self.assertRaises(SimulatorBootError):
                replace(receipt, **changes)

    def test_permanent_analysis_neighbor_requires_an_exact_distinct_peer_and_no_queue_profile(self):
        peer = enroll_simulator_peer(self.enrollment, POLICY)
        analysis = enroll_analysis_peer(POLICY)
        peer_path = self.root / "simulator.json"
        peer_path.write_bytes(peer.canonical_json)
        analysis_path = self.root / "analysis.json"
        analysis_path.write_bytes(analysis.canonical_json)
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "requires a paired simulator"):
            self.build(analysis_neighbor=analysis_path)
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "cannot be combined"):
            self.build(peer_enrollment=peer_path, analysis_neighbor=analysis_path, dns_qdisc_analysis_peer=analysis_path)
        for raw in (
            replace(analysis, analysis_mac=peer.simulator_mac).canonical_json,
            replace(analysis, link_policy_sha256="0" * 64).canonical_json,
            analysis.canonical_json + b"\n",
        ):
            analysis_path.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaisesRegex(image.SimulatorImageBuildError, "analysis peer|canonical bytes"):
                self.build(peer_enrollment=peer_path, analysis_neighbor=analysis_path)
        self.assertFalse(self.output.exists())

    def test_dns_qdisc_request_refuses_foreign_peer_missing_runtime_or_disabled_dns(self):
        peer = enroll_simulator_peer(self.enrollment, POLICY)
        analysis = enroll_analysis_peer(POLICY)
        peer_path = self.root / "simulator-link.json"
        peer_path.write_bytes(peer.canonical_json)
        analysis_path = self.root / "analysis-link.json"
        for name in ("usr/sbin/ip", "usr/sbin/tc"):
            self.runtime_files[name] = runtime_elf(INTERPRETER)
            self.stage(name, self.runtime_files[name])

        analysis_path.write_bytes(analysis.canonical_json)
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "requires a paired world with simulated DNS"):
            self.build(dns_qdisc_analysis_peer=analysis_path)
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "omits ipaddress.py"):
            self.build(peer_enrollment=peer_path, dns_qdisc_analysis_peer=analysis_path)
        for candidate in (
            replace(analysis, analysis_mac=peer.simulator_mac).canonical_json,
            replace(analysis, link_policy_sha256="0" * 64).canonical_json,
            analysis.canonical_json + b"\n",
        ):
            analysis_path.write_bytes(candidate)
            with self.subTest(candidate=candidate), self.assertRaises(image.SimulatorImageBuildError):
                self.build(peer_enrollment=peer_path, dns_qdisc_analysis_peer=analysis_path)
            self.assertFalse(self.output.exists())

        custom = self.write_enrollment("custom", SimulatorProviderPins(http_sha256=sha256(self.runtime_files[NGINX])))
        peer_path.write_bytes(enroll_simulator_peer(custom, POLICY).canonical_json)
        analysis_path.write_bytes(analysis.canonical_json)
        with self.assertRaisesRegex(image.SimulatorImageBuildError, "requires a paired world with simulated DNS"):
            self.build(peer_enrollment=peer_path, dns_qdisc_analysis_peer=analysis_path)
        self.assertFalse(self.output.exists())

    def test_reenrolled_provider_with_same_length_changes_common_member_digest(self):
        receipts = []
        for revision in ("provider A", "provider B"):
            self.runtime_files[NGINX] = runtime_elf(INTERPRETER) + revision.encode("ascii")
            self.stage(NGINX, self.runtime_files[NGINX])
            self.write_enrollment()
            output = self.root / f"provider-{revision[-1]}.cpio.gz"
            receipt = self.build(output=output)
            entries = archive_entries(gzip.decompress(output.read_bytes()))
            self.assertEqual(entries[NGINX][1], self.runtime_files[NGINX])
            self.assertEqual(receipt.common_archive_members_v1_sha256, common_archive_digest(entries))
            receipts.append(receipt)
        first, second = receipts
        self.assertEqual(first.runtime_bytes, second.runtime_bytes)
        self.assertNotEqual(first.common_archive_members_v1_sha256, second.common_archive_members_v1_sha256)

    def test_archive_bytes_ignore_file_mtimes_manifest_order_and_output_name(self):
        first = self.build()
        expected = self.output.read_bytes()
        for name in self.runtime_files:
            os.utime(self.runtime / name, (1_000_000_000, 1_000_000_000))
        ordered = self.manifest()
        ordered["files"] = dict(reversed(list(ordered["files"].items())))
        alternate = self.root / "alternate.cpio.gz"
        second = self.build(manifest_digest=self.write_manifest(json.dumps(ordered).encode("ascii")), output=alternate)
        self.assertEqual(alternate.read_bytes(), expected)
        self.assertEqual(second.archive_sha256, first.archive_sha256)
        self.assertNotEqual(second.runtime_manifest_sha256, first.runtime_manifest_sha256)

    def test_disables_providers_by_omitting_their_files(self):
        self.write_enrollment("custom", SimulatorProviderPins(http_sha256=sha256(self.runtime_files[NGINX])))
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        self.assertFalse(self.output.exists())
        del self.runtime_files[COREDNS]
        (self.runtime / COREDNS).unlink()
        self.build()
        files = archive_entries(gzip.decompress(self.output.read_bytes()))
        self.assertNotIn(COREDNS, files)
        self.assertIn(NGINX, files)

    def test_rejects_missing_or_wrongly_enrolled_provider_even_with_valid_manifest(self):
        new_nginx = runtime_elf(INTERPRETER) + b"changed provider"
        self.stage(NGINX, new_nginx)
        self.runtime_files[NGINX] = new_nginx
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        del self.runtime_files[NGINX]
        (self.runtime / NGINX).unlink()
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        self.assertFalse(self.output.exists())

    def test_rejects_stale_digests_strict_manifest_violations_and_noncanonical_enrollment(self):
        correct_digest = self.write_manifest()
        for arguments in ({"busybox_digest": "f" * 64, "manifest_digest": correct_digest},
                          {"manifest_digest": "f" * 64}, {"manifest_digest": correct_digest.upper()}):
            with self.subTest(arguments=arguments), self.assertRaises(image.SimulatorImageBuildError):
                self.build(**arguments)
        for raw in (
            b'{"version":1,"version":1,"files":{}}',
            b'{"version":1,"files":{"usr/bin/python3.14":"0","usr/bin/python3.14":"1"}}',
            json.dumps(self.manifest() | {"version": True}).encode("ascii"),
            json.dumps(self.manifest() | {"extra": {}}).encode("ascii"),
        ):
            with self.subTest(raw=raw[:75]), self.assertRaises(image.SimulatorImageBuildError):
                self.build(manifest_digest=self.write_manifest(raw))
        self.write_manifest()
        self.enrollment_path.write_bytes(self.enrollment.canonical_json + b"\n")
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        self.assertFalse(self.output.exists())

    def test_rejects_unmanifested_files_reserved_members_bad_paths_and_file_tampering(self):
        for name in (
            "init", "dev/console", "bin/busybox", ENROLLMENT, DNS_QDISC_ANALYSIS_PEER, PROJECT + "simulator_entry.py", "usr/bin/strace",
            "etc/ld.so.preload", "/usr/bin/stray", "usr/lib/python3.14/../shadow.py", "usr/lib/python3.14/site-packages/config.py",
        ):
            data = self.manifest()
            data["files"][name] = "1" * 64
            with self.subTest(name=name), self.assertRaises(image.SimulatorImageBuildError):
                self.build(manifest_digest=self.write_manifest(json.dumps(data).encode("ascii")))
        unexpected = "usr/lib/python3.14/encodings/extra.py"
        self.stage(unexpected, b"# Unmanifested.\n")
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        (self.runtime / unexpected).unlink()
        self.stage(ENCODINGS, b"# Tampered.\n")
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        self.assertFalse(self.output.exists())

    def test_rejects_wrong_elf_machine_or_loader_and_an_unexecutable_provider(self):
        cases = ((PYTHON, runtime_elf(INTERPRETER, machine=183)), (PYTHON, runtime_elf(b"/other/ld.so\0")),
                 (NGINX, runtime_elf()), (COREDNS, synthetic_elf(executable=False)))
        for name, data in cases:
            previous = self.runtime_files[name]
            self.runtime_files[name] = data
            self.stage(name, data)
            self.write_enrollment()
            with self.subTest(name=name, data=data[:18]), self.assertRaises(image.SimulatorImageBuildError):
                self.build()
            self.assertFalse(self.output.exists())
            self.runtime_files[name] = previous
            self.stage(name, previous)

    def test_output_is_exclusive_and_existing_data_are_preserved(self):
        self.output.write_bytes(b"previous output")
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        self.assertEqual(self.output.read_bytes(), b"previous output")
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build(output=self.busybox)
        self.assertEqual(self.busybox.read_bytes(), self.busybox_bytes)

    def test_enrollment_and_runtime_byte_caps_refuse_before_creating_output(self):
        for limit in ("MAX_SIMULATOR_BOOT_BYTES", "MAX_RUNTIME_FILE_BYTES", "MAX_RUNTIME_BYTES"):
            with (
                self.subTest(limit=limit), patch.object(image, limit, 1),
                self.assertRaises(image.SimulatorImageBuildError),
            ):
                self.build()
            self.assertFalse(self.output.exists())

    def test_compressed_initramfs_must_fit_under_the_boot_artifact_ceiling(self):
        reference = self.root / "reference.cpio.gz"
        receipt = self.build(output=reference)
        with patch.object(image, "MAX_BOOT_ARTIFACT_BYTES", receipt.archive_bytes):
            with self.assertRaises(image.SimulatorImageBuildError):
                self.build()
        self.assertFalse(self.output.exists())
        with patch.object(image, "MAX_BOOT_ARTIFACT_BYTES", receipt.archive_bytes + 1):
            accepted = self.build()
        self.assertEqual(accepted, receipt)
        self.assertEqual(self.output.read_bytes(), reference.read_bytes())

    @unittest.skipUnless(os.name == "posix", "requires native staged symlink and hardlink metadata")
    def test_staged_symlink_hardlink_and_symlinked_parent_are_rejected(self):
        original = self.root / "original"
        original.write_bytes(self.runtime_files[PYTHON])
        target = self.runtime / PYTHON
        target.unlink()
        target.symlink_to(original)
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        target.unlink()
        os.link(original, target)
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        target.unlink()
        self.stage(PYTHON, self.runtime_files[PYTHON])
        parent = (self.runtime / ENCODINGS).parent
        moved = self.root / "moved"
        parent.rename(moved)
        parent.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(image.SimulatorImageBuildError):
            self.build()
        self.assertFalse(self.output.exists())
