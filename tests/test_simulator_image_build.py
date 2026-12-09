# SPDX-License-Identifier: GPL-3.0-or-later

import ast
import gzip
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import CTYPES, ENCODINGS, LIBC, LOADER, PYTHON, runtime_elf, sha256
from tools import build_simulator_image as image


REPOSITORY = Path(__file__).resolve().parents[1]
EXAMPLES = REPOSITORY / "examples"
INIT = REPOSITORY / "fixtures" / "simulator_guest_init.sh"
ENROLLMENT = "etc/chameleon/simulator-boot.v1.json"
PROJECT = "usr/lib/python3.14/chameleon/"
COREDNS = "usr/bin/coredns"
NGINX = "usr/sbin/nginx"
INTERPRETER = b"/" + LOADER.encode("ascii") + b"\0"


def guest_modules() -> set[str]:
    """Resolve explicit relative imports without executing packaged code."""
    required = {"__init__"}
    pending = ["simulator_init", "simulator_entry"]
    while pending:
        module = pending.pop()
        if module in required:
            continue
        required.add(module)
        source = (REPOSITORY / "chameleon" / f"{module}.py").read_bytes()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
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

    def build(self, *, busybox_digest=None, manifest_digest=None, output=None):
        return image.build_simulator_image(
            self.busybox, sha256(self.busybox_bytes) if busybox_digest is None else busybox_digest,
            self.runtime, self.manifest_path, self.write_manifest() if manifest_digest is None else manifest_digest,
            self.enrollment_path, self.output if output is None else output,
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
            "init", "dev/console", "bin/busybox", ENROLLMENT, PROJECT + "simulator_entry.py", "usr/bin/strace",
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
