# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the fixed Blackout probe archive from an operator-pinned BusyBox."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import struct
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_BUSYBOX_BYTES = 16 * 1024 * 1024
MAX_INIT_BYTES = 16 * 1024
_INIT = Path(__file__).resolve().parents[1] / "fixtures" / "blackout_probe_init.sh"
_ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
_DYNAMIC_ENTRY = struct.Struct("<qQ")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_INTERP = 3
_PF_X = 1


class ProbeBuildError(ValueError):
    """The source, identity, archive, or output path failed validation."""


@dataclass(frozen=True, slots=True)
class ProbeBuildReceipt:
    busybox_sha256: str
    init_sha256: str
    archive_sha256: str
    archive_bytes: int


def _read_source(path: Path, maximum: int, label: str) -> bytes:
    try:
        initial = path.lstat()
        if not stat.S_ISREG(initial.st_mode) or not 0 < initial.st_size <= maximum:
            raise ProbeBuildError(f"{label} must be a nonempty, bounded regular file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(initial, opened):
                raise ProbeBuildError(f"{label} changed while opening")
            data = source.read(maximum + 1)
            if not data or len(data) > maximum or len(data) != opened.st_size:
                raise ProbeBuildError(f"{label} changed or exceeded its size limit")
            return data
    except OSError as exc:
        raise ProbeBuildError(f"{label} could not be read") from exc


def _validate_dynamic_entries(data: bytes, offset: int, size: int) -> None:
    if size % _DYNAMIC_ENTRY.size or not 0 < size // _DYNAMIC_ENTRY.size <= 4096:
        raise ProbeBuildError("BusyBox has an invalid ELF dynamic segment")
    for index in range(offset, offset + size, _DYNAMIC_ENTRY.size):
        tag, _ = _DYNAMIC_ENTRY.unpack_from(data, index)
        if tag == 0:
            return
        if tag in (1, 0x7FFFFFFD, 0x7FFFFFFF):  # DT_NEEDED, DT_AUXILIARY, DT_FILTER.
            raise ProbeBuildError("BusyBox declares a shared-object dependency")
    raise ProbeBuildError("BusyBox has an unterminated ELF dynamic segment")


def _validate_elf(data: bytes) -> None:
    if len(data) < _ELF_HEADER.size:
        raise ProbeBuildError("BusyBox must be a little-endian Linux x86-64 ELF executable")
    (
        ident, file_type, machine, version, entry, ph_offset, _, _, header_size, ph_size, ph_count, _, _, _
    ) = _ELF_HEADER.unpack_from(data)
    if (
        ident[:7] != b"\x7fELF\x02\x01\x01" or ident[7] not in (0, 3) or ident[8] != 0
        or file_type not in (2, 3) or machine != 62 or version != 1
    ):
        raise ProbeBuildError("BusyBox must be a little-endian Linux x86-64 ELF executable")
    if (
        header_size != _ELF_HEADER.size or ph_size != _PROGRAM_HEADER.size
        or not 1 <= ph_count <= 128 or ph_offset < header_size
        or ph_offset + ph_size * ph_count > len(data)
    ):
        raise ProbeBuildError("BusyBox has an invalid ELF program header table")

    executable_entry = False
    dynamic_segments = 0
    for index in range(ph_count):
        kind, flags, offset, address, _, file_size, memory_size, alignment = _PROGRAM_HEADER.unpack_from(
            data, ph_offset + index * ph_size
        )
        if kind == _PT_INTERP:
            raise ProbeBuildError("BusyBox declares an ELF interpreter")
        if kind == 0:
            continue
        if offset + file_size > len(data):
            raise ProbeBuildError("BusyBox has an ELF segment outside the input")
        if kind == _PT_DYNAMIC:
            dynamic_segments += 1
            if dynamic_segments != 1:
                raise ProbeBuildError("BusyBox has multiple ELF dynamic segments")
            _validate_dynamic_entries(data, offset, file_size)
        if kind == _PT_LOAD:
            if file_size > memory_size or address + memory_size > 2**64:
                raise ProbeBuildError("BusyBox has an invalid ELF load segment")
            if alignment > 1 and (alignment & (alignment - 1) or (address - offset) % alignment):
                raise ProbeBuildError("BusyBox has a misaligned ELF load segment")
            if flags & _PF_X and address <= entry < address + file_size:
                executable_entry = True
    if not executable_entry:
        raise ProbeBuildError("BusyBox lacks a file-backed executable entry point")


def _append_entry(archive: bytearray, inode: int, name: str, mode: int, data: bytes = b"") -> None:
    filename = name.encode("ascii") + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(filename), 0)
    archive.extend(b"070701")
    archive.extend("".join(f"{field:08x}" for field in fields).encode("ascii"))
    archive.extend(filename)
    archive.extend(b"\0" * (-len(archive) % 4))
    archive.extend(data)
    archive.extend(b"\0" * (-len(archive) % 4))


def _build_archive(busybox: bytes, init: bytes) -> bytes:
    directory = stat.S_IFDIR | 0o755
    executable = stat.S_IFREG | 0o755
    entries = (
        ("bin", directory, b""),
        ("dev", directory, b""),
        ("proc", directory, b""),
        ("sys", directory, b""),
        ("tmp", stat.S_IFDIR | 0o1777, b""),
        ("bin/busybox", executable, busybox),
        ("init", executable, init),
        ("TRAILER!!!", 0, b""),
    )
    archive = bytearray()
    for inode, (name, mode, data) in enumerate(entries, start=1):
        _append_entry(archive, inode, name, mode, data)
    destination = io.BytesIO()
    with gzip.GzipFile(fileobj=destination, filename="", mode="wb", mtime=0, compresslevel=9) as compressed:
        compressed.write(archive)
    return destination.getvalue()


def _write_new(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        with os.fdopen(os.open(path, flags, 0o600), "wb") as output:
            if not stat.S_ISREG(os.fstat(output.fileno()).st_mode):
                raise ProbeBuildError("Output must be a new regular file")
            if output.write(data) != len(data):
                raise ProbeBuildError("The new output could not be written completely")
            output.flush()
            os.fsync(output.fileno())
    except FileExistsError as exc:
        raise ProbeBuildError("Output must be a new path") from exc
    except OSError as exc:
        raise ProbeBuildError("The new output could not be written completely") from exc


def build_blackout_probe(busybox: Path, expected_sha256: str, output: Path) -> ProbeBuildReceipt:
    """Validate selected bytes and write one deterministic gzip-compressed newc file."""
    if not isinstance(expected_sha256, str) or not _SHA256.fullmatch(expected_sha256):
        raise ProbeBuildError("BusyBox requires an expected lowercase SHA-256 digest")
    binary = _read_source(busybox, MAX_BUSYBOX_BYTES, "BusyBox")
    busybox_sha256 = hashlib.sha256(binary).hexdigest()
    if busybox_sha256 != expected_sha256:
        raise ProbeBuildError("BusyBox SHA-256 does not match")
    _validate_elf(binary)
    init = _read_source(_INIT, MAX_INIT_BYTES, "Probe init")
    if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
        raise ProbeBuildError("Probe init requires the checked-in BusyBox shebang and LF line endings")
    archive = _build_archive(binary, init)
    _write_new(output, archive)
    return ProbeBuildReceipt(
        busybox_sha256, hashlib.sha256(init).hexdigest(), hashlib.sha256(archive).hexdigest(), len(archive)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path, help="Operator-reviewed static x86-64 BusyBox file")
    parser.add_argument("--busybox-sha256", required=True, help="Expected lowercase SHA-256 for the reviewed file")
    parser.add_argument("--output", required=True, type=Path, help="New output path for the compressed initramfs")
    args = parser.parse_args(argv)
    try:
        receipt = build_blackout_probe(args.busybox, args.busybox_sha256, args.output)
    except ProbeBuildError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(asdict(receipt), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
