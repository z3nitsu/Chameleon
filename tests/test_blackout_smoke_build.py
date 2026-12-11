# SPDX-License-Identifier: GPL-3.0-or-later

import gzip
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_blackout_probe_build import archive_entries, synthetic_elf
from tools import build_blackout_smoke as smoke

REPOSITORY = Path(__file__).resolve().parents[1]
PYTHON = "usr/bin/python3.14"
STRACE = "usr/bin/strace"
LOADER = "lib64/ld-linux-x86-64.so.2"
LIBC = "usr/lib/x86_64-linux-gnu/libc.so.6"
ENCODINGS = "usr/lib/python3.14/encodings/__init__.py"
CTYPES = "usr/lib/python3.14/lib-dynload/_ctypes.cpython-314-x86_64-linux-gnu.so"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def runtime_elf(interpreter: bytes | None = None, machine: int = 62) -> bytes:
    """Inert stand-in for the program-header shape of reviewed package bytes."""
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    segments = 1 + int(interpreter is not None)
    address = 0x400000
    offset = 64 + 56 * segments
    payload = b"synthetic runtime" + (interpreter or b"")
    total = offset + len(payload)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, machine, 1, address + offset, 64, 0, 0, 64, 56, segments, 0, 0, 0)
    headers = struct.pack("<IIQQQQQQ", 1, 5, 0, address, 0, total, total, 0x1000)
    if interpreter is not None:
        headers += struct.pack("<IIQQQQQQ", 3, 4, total - len(interpreter), 0, 0, len(interpreter), len(interpreter), 1)
    return header + headers + payload


class BlackoutSmokeBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / "runtime"
        self.stage.mkdir()
        self.busybox = self.root / "busybox"
        self.busybox_bytes = synthetic_elf()
        self.busybox.write_bytes(self.busybox_bytes)
        self.manifest_path = self.root / "runtime.json"
        self.output = self.root / "blackout-smoke.cpio.gz"
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        self.content = {
            PYTHON: runtime_elf(interpreter),
            STRACE: runtime_elf(interpreter),
            LOADER: runtime_elf(),
            LIBC: runtime_elf(interpreter),
            CTYPES: runtime_elf(),
            ENCODINGS: b"# Inert stdlib stand-in.\n",
        }
        for name, data in self.content.items():
            self.stage_file(name, data)

    def stage_file(self, path: str, data: bytes) -> None:
        target = self.stage / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def manifest(self) -> dict[str, object]:
        return {"schema_version": 1, "files": {name: sha256(data) for name, data in self.content.items()}}

    def write_manifest(self, data: bytes | None = None) -> str:
        raw = json.dumps(self.manifest()).encode("utf-8") if data is None else data
        self.manifest_path.write_bytes(raw)
        return sha256(raw)

    def build(self, *, manifest_digest: str | None = None, output: Path | None = None, **options):
        if manifest_digest is None:
            manifest_digest = self.write_manifest()
        return smoke.build_blackout_smoke(
            self.busybox, sha256(self.busybox_bytes), self.stage, self.manifest_path, manifest_digest,
            output or self.output, **options,
        )

    def test_exact_archive_members_modes_and_provenance(self) -> None:
        receipt = self.build()
        archive = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(archive))
        directories = {"bin", "dev", "fixture", "proc", "sys", "tmp", "usr", "usr/bin", "usr/lib", "lib64"}
        directories.update({
            "usr/lib/python3.14", "usr/lib/python3.14/encodings", "usr/lib/python3.14/lib-dynload",
            "usr/lib/x86_64-linux-gnu",
        })
        expected = self.content | {
            "bin/busybox": self.busybox_bytes,
            "fixture/blackout_smoke.py": (REPOSITORY / "fixtures" / "blackout_smoke.py").read_bytes(),
            "fixture/blackout_smoke_supervisor.py": (REPOSITORY / "fixtures" / "blackout_smoke_supervisor.py").read_bytes(),
            "init": (REPOSITORY / "fixtures" / "blackout_smoke_init.sh").read_bytes(),
        }
        self.assertEqual(set(entries), directories | expected.keys() | {"TRAILER!!!"})
        for key, data in expected.items():
            fields, payload = entries[key]
            mode = 0o755 if key in {PYTHON, STRACE, LOADER, "bin/busybox", "init"} else 0o644
            self.assertEqual(fields[1], stat.S_IFREG | mode)
            self.assertEqual(fields[2:4], (0, 0))
            self.assertEqual(payload, data)
        for name in directories:
            self.assertEqual(entries[name][0][1], stat.S_IFDIR | (0o1777 if name == "tmp" else 0o755))
            self.assertEqual(entries[name][1], b"")
        self.assertEqual(receipt.runtime_manifest_sha256, sha256(self.manifest_path.read_bytes()))
        self.assertEqual(receipt.runtime_files, len(self.content))
        self.assertEqual(receipt.runtime_bytes, sum(map(len, self.content.values())))
        self.assertEqual(receipt.fixture_sha256, smoke.FIXTURE_SHA256)
        self.assertEqual(receipt.init_sha256, sha256(expected["init"]))
        self.assertEqual(receipt.supervisor_sha256, sha256(expected["fixture/blackout_smoke_supervisor.py"]))
        self.assertEqual(receipt.archive_sha256, sha256(archive))
        self.assertEqual(receipt.archive_bytes, len(archive))

    def test_archive_determinism_ignores_stage_file_time_and_manifest_key_order(self) -> None:
        first = self.build()
        previous = self.output.read_bytes()
        for name in self.content:
            os.utime(self.stage / name, (1_000_000_000, 1_000_000_000))
        alternate = self.root / "same.cpio.gz"
        ordered = self.manifest()
        ordered["files"] = dict(reversed(list(ordered["files"].items())))
        digest = self.write_manifest(json.dumps(ordered).encode("utf-8"))
        second = self.build(manifest_digest=digest, output=alternate)
        self.assertEqual(alternate.read_bytes(), previous)
        self.assertEqual(second.archive_sha256, first.archive_sha256)
        self.assertNotEqual(second.runtime_manifest_sha256, first.runtime_manifest_sha256)

    def test_manifest_digest_duplicate_fields_and_runtime_file_digest_fail_closed(self) -> None:
        self.write_manifest()
        with self.assertRaisesRegex(smoke.SmokeBuildError, "manifest SHA-256"):
            self.build(manifest_digest="0" * 64)
        duplicate = self.write_manifest(b'{"schema_version":1,"files":{"usr/bin/strace":"a","usr/bin/strace":"b"}}')
        with self.assertRaisesRegex(smoke.SmokeBuildError, "duplicate"):
            self.build(manifest_digest=duplicate)
        self.stage_file(ENCODINGS, b"# Modified.\n")
        with self.assertRaisesRegex(smoke.SmokeBuildError, "SHA-256 mismatch"):
            self.build()
        self.assertFalse(self.output.exists())

    def test_stage_rejects_extra_or_missing_entries_and_reserved_paths(self) -> None:
        self.stage_file("usr/lib/python3.14/extra.py", b"unmanifested")
        with self.assertRaisesRegex(smoke.SmokeBuildError, "unmanifested path"):
            self.build()
        (self.stage / "usr/lib/python3.14/extra.py").unlink()
        (self.stage / STRACE).unlink()
        with self.assertRaisesRegex(smoke.SmokeBuildError, "missing manifest"):
            self.build()
        invalid_paths = (
            "init", "bin/busybox", "fixture/blackout_smoke.py", "dev/console", "etc/ld.so.preload",
            "/lib64/ld-linux-x86-64.so.2", "usr/lib/python3.14/../site.py",
            "usr/lib/python3.14/site-packages/config.py", "usr/lib/python3.14/encodings/startup.pth",
        )
        for path in invalid_paths:
            with self.subTest(path=path), self.assertRaisesRegex(smoke.SmokeBuildError, "approved runtime layout"):
                manifest = self.manifest()
                manifest["files"][path] = "0" * 64
                self.build(manifest_digest=self.write_manifest(json.dumps(manifest).encode("utf-8")))
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(os.name == "posix", "Native link creation requires the Linux lab filesystem")
    def test_native_stage_file_and_directory_links_are_refused(self) -> None:
        original = self.root / "original"
        original.write_bytes(self.content[PYTHON])
        executable = self.stage / PYTHON
        executable.unlink()
        executable.symlink_to(original)
        with self.assertRaisesRegex(smoke.SmokeBuildError, "single-link regular"):
            self.build()
        executable.unlink()
        os.link(original, executable)
        with self.assertRaisesRegex(smoke.SmokeBuildError, "single-link regular"):
            self.build()
        executable.unlink()
        self.stage_file(PYTHON, self.content[PYTHON])
        encoding_path = self.stage / ENCODINGS
        directory = encoding_path.parent
        moved = self.root / "moved"
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(smoke.SmokeBuildError, "ordinary directories"):
            self.build()

    def test_bounds_and_elf_interpreter_validation(self) -> None:
        with patch("tools.build_blackout_smoke.MAX_RUNTIME_BYTES", 1), self.assertRaisesRegex(
            smoke.SmokeBuildError, "total byte limit"
        ):
            self.build()
        with patch("tools.build_blackout_smoke.MAX_RUNTIME_FILE_BYTES", 1), self.assertRaisesRegex(
            smoke.SmokeBuildError, "bounded single-link"
        ):
            self.build()
        for binary, reason in (
            (runtime_elf(b"/other/ld.so\0"), "approved ELF interpreter"),
            (runtime_elf(machine=183), "x86-64 ELF"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(smoke.SmokeBuildError, reason):
                self.content[PYTHON] = binary
                self.stage_file(PYTHON, binary)
                self.build()
        self.assertFalse(self.output.exists())

    def test_fixed_fixture_digest_and_exclusive_output_are_required(self) -> None:
        replacement = self.root / "replacement.py"
        replacement.write_bytes(b"# Different fixture bytes.\n")
        with patch("tools.build_blackout_smoke._FIXTURE", replacement), self.assertRaisesRegex(
            smoke.SmokeBuildError, "reviewed baseline"
        ):
            self.build()
        self.assertFalse(self.output.exists())
        self.output.write_bytes(b"old archive")
        with self.assertRaisesRegex(smoke.probe.ProbeBuildError, "new path"):
            self.build()
        self.assertEqual(self.output.read_bytes(), b"old archive")

    def test_quiet_profile_refuses_invalid_selection_and_changed_source(self) -> None:
        with self.assertRaisesRegex(smoke.SmokeBuildError, "profile must be smoke or quiet"):
            self.build(fixture_profile="other")
        replacement = self.root / "replacement.py"
        replacement.write_bytes(b"# Different fixture bytes.\n")
        with patch.object(smoke, "_QUIET_FIXTURE", replacement), self.assertRaisesRegex(
            smoke.SmokeBuildError, "quiet fixture SHA-256 differs from the reviewed baseline",
        ):
            self.build(fixture_profile="quiet")
        self.assertFalse(self.output.exists())

    def test_standalone_command_emits_private_build_receipt(self) -> None:
        digest = self.write_manifest()
        command = [
            sys.executable, "-B", str(REPOSITORY / "tools" / "build_blackout_smoke.py"),
            "--busybox", str(self.busybox), "--busybox-sha256", sha256(self.busybox_bytes),
            "--runtime-root", str(self.stage), "--runtime-manifest", str(self.manifest_path),
            "--runtime-manifest-sha256", digest, "--output", str(self.output),
        ]
        completed = subprocess.run(command, cwd=self.root, capture_output=True, timeout=10, check=True)
        self.assertEqual(json.loads(completed.stdout)["archive_sha256"], sha256(self.output.read_bytes()))

        quiet_output = self.root / "blackout-quiet.cpio.gz"
        quiet_command = [*command[:-1], str(quiet_output), "--fixture-profile", "quiet"]
        quiet = subprocess.run(quiet_command, cwd=self.root, capture_output=True, timeout=10, check=True)
        receipt = json.loads(quiet.stdout)
        data = quiet_output.read_bytes()
        fixture_path = "fixture/blackout_quiet.py"
        quiet_entries = archive_entries(gzip.decompress(data))
        smoke_entries = archive_entries(gzip.decompress(self.output.read_bytes()))
        self.assertEqual(set(quiet_entries), set(smoke_entries) - {"fixture/blackout_smoke.py"} | {fixture_path})
        for path in set(quiet_entries) & set(smoke_entries):
            self.assertEqual(quiet_entries[path][1], smoke_entries[path][1], path)
        metadata, fixture = quiet_entries[fixture_path]
        self.assertEqual(metadata[1:4], (stat.S_IFREG | 0o644, 0, 0))
        self.assertEqual(fixture, (REPOSITORY / "fixtures" / "blackout_quiet.py").read_bytes())
        self.assertEqual(receipt["fixture_sha256"], "b9f506d5e8bf37c81e88fd1afd482df27f989582dc532ab8530f65f0ead0932c")
        self.assertEqual(receipt["fixture_sha256"], sha256(fixture))
        self.assertEqual((receipt["archive_sha256"], receipt["archive_bytes"]), (sha256(data), len(data)))
