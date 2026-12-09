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

from tools.build_blackout_probe import ProbeBuildError, build_blackout_probe

REPOSITORY = Path(__file__).resolve().parents[1]
INIT_SOURCE = REPOSITORY / "fixtures" / "blackout_probe_init.sh"
BUILDER = REPOSITORY / "tools" / "build_blackout_probe.py"


def synthetic_elf(
    *,
    machine: int = 62,
    file_type: int = 2,
    interp: bool = False,
    dynamic_tag: int | None = None,
    executable: bool = True,
    payload_offset: int | None = None,
) -> bytes:
    """Create inert ELF-shaped bytes for the builder's structural checks."""
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    segments = 1 + int(interp or dynamic_tag is not None)
    offset = 64 + 56 * segments
    segment_data = struct.pack("<qQqQ", dynamic_tag, 0, 0, 0) if dynamic_tag is not None else b"/synthetic\0"
    text = b"synthetic ELF test bytes"
    address = 0x400000
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, file_type, machine, 1, address + offset, 64, 0, 0, 64, 56, segments, 0, 0, 0
    )
    programs = struct.pack(
        "<IIQQQQQQ", 1, 5 if executable else 4, 0, address, 0, offset + len(text), offset + len(text), 0x1000
    )
    if segments > 1:
        data_offset = offset + len(text)
        programs += struct.pack(
            "<IIQQQQQQ",
            3 if interp else 2,
            4,
            data_offset if payload_offset is None else payload_offset,
            address + data_offset,
            0,
            len(segment_data),
            len(segment_data),
            1,
        )
    return header + programs + text + (segment_data if segments > 1 else b"")


def archive_entries(data: bytes) -> dict[str, tuple[tuple[int, ...], bytes]]:
    """Decode and assert the entire newc member framing independently."""
    entries = {}
    offset = 0
    while offset < len(data):
        if data[offset:offset + 6] != b"070701":
            raise AssertionError("unexpected archive magic")
        fields = tuple(int(data[start:start + 8], 16) for start in range(offset + 6, offset + 110, 8))
        size, name_size = fields[6], fields[11]
        name_start = offset + 110
        name_end = name_start + name_size
        if data[name_end - 1:name_end] != b"\0":
            raise AssertionError("missing archive name terminator")
        name = data[name_start:name_end - 1].decode("ascii")
        data_start = (name_end + 3) & ~3
        data_end = data_start + size
        offset = (data_end + 3) & ~3
        if data[name_end:data_start].strip(b"\0") or data[data_end:offset].strip(b"\0"):
            raise AssertionError("nonzero padding")
        if name in entries:
            raise AssertionError("duplicate archive entry")
        entries[name] = (fields, data[data_start:data_end])
        if name == "TRAILER!!!":
            if offset != len(data):
                raise AssertionError("unexpected extra archive content")
            return entries
    raise AssertionError("missing archive trailer")


class BlackoutProbeBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.input = self.folder / "busybox-input"
        self.output = self.folder / "blackout-probe.cpio.gz"

    def build(self, binary: bytes):
        self.input.write_bytes(binary)
        return build_blackout_probe(self.input, hashlib.sha256(binary).hexdigest(), self.output)

    def test_gzip_and_newc_contain_only_fixed_probe_files_and_metadata(self) -> None:
        binary = synthetic_elf()
        receipt = self.build(binary)
        result = self.output.read_bytes()
        self.assertEqual(result[:3], b"\x1f\x8b\x08")
        self.assertEqual(result[3:8], bytes(5))
        self.assertEqual(receipt.archive_bytes, len(result))
        self.assertEqual(receipt.archive_sha256, hashlib.sha256(result).hexdigest())
        self.assertEqual(receipt.busybox_sha256, hashlib.sha256(binary).hexdigest())
        init = INIT_SOURCE.read_bytes()
        self.assertEqual(receipt.init_sha256, hashlib.sha256(init).hexdigest())
        entries = archive_entries(gzip.decompress(result))
        expected = ("bin", "dev", "proc", "sys", "tmp", "bin/busybox", "init", "TRAILER!!!")
        self.assertEqual(tuple(entries), expected)
        self.assertEqual(entries["bin/busybox"][1], binary)
        self.assertEqual(entries["init"][1], init)
        self.assertTrue(init.startswith(b"#!/bin/busybox sh\n"))
        self.assertNotIn(b"\r", init)
        for inode, name in enumerate(expected, 1):
            with self.subTest(name=name):
                fields, payload = entries[name]
                mode = {
                    "tmp": stat.S_IFDIR | 0o1777,
                    "init": stat.S_IFREG | 0o755,
                    "bin/busybox": stat.S_IFREG | 0o755,
                    "TRAILER!!!": 0,
                }.get(name, stat.S_IFDIR | 0o755)
                expected_fields = (inode, mode, 0, 0, 1, 0, len(payload), 0, 0, 0, 0, len(name) + 1, 0)
                self.assertEqual(fields, expected_fields)
                if name not in ("init", "bin/busybox"):
                    self.assertEqual(payload, b"")

    def test_archive_is_reproducible_across_input_names_and_mtimes_without_execution(self) -> None:
        binary = synthetic_elf()
        first = self.build(binary)
        second_input = self.folder / "other-name"
        second_input.write_bytes(binary)
        os.utime(second_input, (1_000_000_000, 1_000_000_000))
        second_output = self.folder / "other-archive"
        second = build_blackout_probe(second_input, first.busybox_sha256, second_output)
        self.assertEqual(self.output.read_bytes(), second_output.read_bytes())
        self.assertEqual(first, second)

    def test_output_path_cannot_overwrite_prior_contents_or_the_selected_input(self) -> None:
        binary = synthetic_elf()
        digest = hashlib.sha256(binary).hexdigest()
        self.input.write_bytes(binary)
        self.output.write_bytes(b"existing data")
        for path, original in ((self.output, b"existing data"), (self.input, binary)):
            with self.subTest(path=path), self.assertRaisesRegex(ProbeBuildError, "new path"):
                build_blackout_probe(self.input, digest, path)
            self.assertEqual(path.read_bytes(), original)

    def test_bad_hash_and_unbounded_or_nonregular_input_leave_no_output(self) -> None:
        binary = synthetic_elf()
        digest = hashlib.sha256(binary).hexdigest()
        self.input.write_bytes(binary)
        for value, reason in (("", "expected lowercase"), ("0" * 64, "does not match"), (digest.upper(), "expected lowercase")):
            with self.subTest(value=value), self.assertRaisesRegex(ProbeBuildError, reason):
                build_blackout_probe(self.input, value, self.output)
        with patch("tools.build_blackout_probe.MAX_BUSYBOX_BYTES", 64), self.assertRaisesRegex(
            ProbeBuildError, "bounded regular"
        ):
            build_blackout_probe(self.input, digest, self.output)
        with self.assertRaisesRegex(ProbeBuildError, "bounded regular"):
            build_blackout_probe(self.folder, digest, self.output)
        self.assertFalse(self.output.exists())

    def test_elf_identity_load_bounds_and_dynamic_dependencies_are_rejected(self) -> None:
        elf = synthetic_elf()
        cases = (
            (elf[:20], "x86-64 ELF"),
            (elf[:4] + b"\x01" + elf[5:], "x86-64 ELF"),
            (elf[:5] + b"\x02" + elf[6:], "x86-64 ELF"),
            (synthetic_elf(machine=183), "x86-64 ELF"),
            (synthetic_elf(file_type=1), "x86-64 ELF"),
            (elf[:32] + struct.pack("<Q", 1 << 32) + elf[40:], "program header table"),
            (synthetic_elf(interp=True), "ELF interpreter"),
            (synthetic_elf(file_type=3, dynamic_tag=1), "shared-object dependency"),
            (synthetic_elf(file_type=3, dynamic_tag=7, payload_offset=1 << 32), "segment outside"),
            (synthetic_elf(executable=False), "file-backed executable entry point"),
        )
        for data, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(ProbeBuildError, reason):
                self.build(data)
            self.assertFalse(self.output.exists())

    def test_dependency_free_static_pie_is_supported(self) -> None:
        binary = synthetic_elf(file_type=3, dynamic_tag=7)
        self.build(binary)
        self.assertEqual(archive_entries(gzip.decompress(self.output.read_bytes()))["bin/busybox"][1], binary)

    def test_non_linux_line_endings_in_init_fail_before_creating_output(self) -> None:
        alternate_init = self.folder / "bad-init"
        alternate_init.write_bytes(INIT_SOURCE.read_bytes().replace(b"\n", b"\r\n"))
        with patch("tools.build_blackout_probe._INIT", alternate_init), self.assertRaisesRegex(
            ProbeBuildError, "LF line endings"
        ):
            self.build(synthetic_elf())
        self.assertFalse(self.output.exists())

    def test_standalone_builder_command_reports_output_identity(self) -> None:
        binary = synthetic_elf()
        self.input.write_bytes(binary)
        expected = hashlib.sha256(binary).hexdigest()
        invocation = [
            sys.executable, "-B", str(BUILDER), "--busybox", str(self.input),
            "--busybox-sha256", expected, "--output", str(self.output),
        ]
        result = subprocess.run(invocation, cwd=self.folder, capture_output=True, timeout=10, check=True)
        self.assertEqual(json.loads(result.stdout)["busybox_sha256"], expected)
        self.assertEqual(json.loads(result.stdout)["archive_sha256"], hashlib.sha256(self.output.read_bytes()).hexdigest())
