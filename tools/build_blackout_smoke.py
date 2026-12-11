# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a private initramfs for the fixed Blackout smoke fixture."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

if __package__:
    from . import build_blackout_probe as probe
else:
    import build_blackout_probe as probe

MAX_RUNTIME_BYTES = 64 * 1024 * 1024
MAX_RUNTIME_FILE_BYTES = 16 * 1024 * 1024
MAX_RUNTIME_FILES = 4096
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SUPERVISOR_BYTES = 64 * 1024
FIXTURE_SHA256 = "cad5434f660e6a19f28fe762d29e24f6139c1ce52266b45499e9fda2811bd11d"
QUIET_FIXTURE_SHA256 = "b9f506d5e8bf37c81e88fd1afd482df27f989582dc532ab8530f65f0ead0932c"

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
_INIT = _FIXTURES / "blackout_smoke_init.sh"
_FIXTURE = _FIXTURES / "blackout_smoke.py"
_QUIET_FIXTURE = _FIXTURES / "blackout_quiet.py"
_FIXTURE_PROFILES = ("smoke", "quiet")
_SUPERVISOR = _FIXTURES / "blackout_smoke_supervisor.py"
_PYTHON = "usr/bin/python3.14"
_STRACE = "usr/bin/strace"
_LOAD_PATH = "lib64/ld-linux-x86-64.so.2"
_EXECUTABLES = frozenset({_PYTHON, _STRACE, _LOAD_PATH})
_DYNAMIC_PROGRAMS = frozenset({_PYTHON, _STRACE})
_STDLIB = ("usr", "lib", "python3.14")
_REQUIRED = _EXECUTABLES | {"/".join((*_STDLIB, "encodings", "__init__.py"))}
_COMPONENT = re.compile(r"[A-Za-z0-9_+.-]{1,128}")
_SHARED_OBJECT = re.compile(r"(?:lib[A-Za-z0-9_+.-]+\.so(?:\.[0-9]+)*|ld-linux-x86-64\.so\.2)")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY_FD = bool(_NOFOLLOW and os.open in os.supports_dir_fd and os.scandir in os.supports_fd)
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class SmokeBuildError(probe.ProbeBuildError):
    """The staged runtime or smoke image could not be validated."""


@dataclass(frozen=True, slots=True)
class SmokeBuildReceipt:
    busybox_sha256: str
    fixture_sha256: str
    supervisor_sha256: str
    init_sha256: str
    runtime_manifest_sha256: str
    runtime_files: int
    runtime_bytes: int
    archive_sha256: str
    archive_bytes: int


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not probe._SHA256.fullmatch(value):
        raise SmokeBuildError(f"{label} requires a lowercase SHA-256 digest")
    return value


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SmokeBuildError("The runtime manifest contains a duplicate field")
        result[key] = value
    return result


def _is_runtime_path(path: str, *, extra_programs: frozenset[str] = frozenset()) -> bool:
    parts = tuple(path.split("/"))
    if (
        len(path) > 256 or len(parts) > 16
        or any(not _COMPONENT.fullmatch(part) or part in (".", "..") for part in parts)
    ):
        return False
    if path in _EXECUTABLES or path in extra_programs:
        return True
    if len(parts) > 3 and parts[:3] == _STDLIB:
        if any(part in {"__pycache__", "site-packages", "dist-packages"} for part in parts[3:]):
            return False
        return parts[-1].endswith(".py") or (
            len(parts) == 5 and parts[3] == "lib-dynload" and parts[-1].endswith(".so")
        )
    return parts[:-1] in (("usr", "lib", "x86_64-linux-gnu"), ("lib", "x86_64-linux-gnu")) and bool(
        _SHARED_OBJECT.fullmatch(parts[-1])
    )


def _manifest(
    data: bytes, *, extra_programs: frozenset[str] = frozenset(), required: frozenset[str] = _REQUIRED,
) -> dict[str, str]:
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise SmokeBuildError("The runtime manifest must be bounded UTF-8 JSON") from exc
    if (
        not isinstance(value, dict) or value.keys() != {"schema_version", "files"}
        or type(value["schema_version"]) is not int or value["schema_version"] != 1
    ):
        raise SmokeBuildError("Unsupported runtime manifest schema")
    supplied = value["files"]
    if not isinstance(supplied, dict) or not 1 <= len(supplied) <= MAX_RUNTIME_FILES:
        raise SmokeBuildError("The runtime manifest has an invalid file count")
    expected = {}
    for path, digest in supplied.items():
        if not _is_runtime_path(path, extra_programs=extra_programs):
            raise SmokeBuildError("The runtime manifest contains a path outside the approved runtime layout")
        expected[path] = _check_digest(digest, "Runtime file")
    if len({path.casefold() for path in expected}) != len(expected):
        raise SmokeBuildError("The runtime manifest contains a case-folding path collision")
    if not (required | extra_programs) <= expected.keys():
        raise SmokeBuildError("The runtime manifest omits a required executable, loader, or encoding package")
    return expected


def _is_reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def _same_state(initial: os.stat_result, current: os.stat_result) -> bool:
    return (
        os.path.samestat(initial, current)
        and initial.st_mode == current.st_mode
        and initial.st_size == current.st_size
        and initial.st_mtime_ns == current.st_mtime_ns
        # Windows exposes creation time through this field.
        and (os.name == "nt" or initial.st_ctime_ns == current.st_ctime_ns)
    )


@contextmanager
def _directory(path: Path, parent_fd: int | None, initial: os.stat_result) -> Iterator[int | None]:
    if not stat.S_ISDIR(initial.st_mode) or _is_reparse(initial):
        raise SmokeBuildError("Runtime stage directories must be ordinary directories")
    if not _DIRECTORY_FD:
        if not _same_state(initial, path.lstat()):
            raise SmokeBuildError("A runtime stage directory changed before inspection")
        yield None
        if not _same_state(initial, path.lstat()):
            raise SmokeBuildError("A runtime stage directory changed during inspection")
        return
    flags = os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW
    fd = os.open(path.name if parent_fd is not None else path, flags, dir_fd=parent_fd)
    try:
        if not _same_state(initial, os.fstat(fd)):
            raise SmokeBuildError("A runtime stage directory changed before inspection")
        yield fd
        if not _same_state(initial, os.fstat(fd)):
            raise SmokeBuildError("A runtime stage directory changed during inspection")
    finally:
        os.close(fd)


def _read_runtime_file(path: Path, parent_fd: int | None, initial: os.stat_result, maximum: int) -> bytes:
    if (
        not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or _is_reparse(initial)
        or not 0 <= initial.st_size <= maximum
    ):
        raise SmokeBuildError("Runtime files must be bounded single-link regular files")
    flags = os.O_RDONLY | _NOFOLLOW | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path.name if parent_fd is not None else path, flags, dir_fd=parent_fd)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not _same_state(initial, opened) or opened.st_nlink != 1:
            raise SmokeBuildError("A runtime file changed while opening")
        data = stream.read(initial.st_size + 1)
        closed = os.fstat(stream.fileno())
        if len(data) != initial.st_size or not _same_state(initial, closed) or closed.st_nlink != 1:
            raise SmokeBuildError("A runtime file changed during inspection")
        return data


def _validate_native(path: str, data: bytes, *, executables: frozenset[str], dynamic_programs: frozenset[str]) -> None:
    if len(data) < probe._ELF_HEADER.size:
        raise SmokeBuildError("Native runtime files must be Linux x86-64 ELF")
    ident, file_type, machine, version, entry, ph_offset, _, _, header_size, ph_size, ph_count, _, _, _ = (
        probe._ELF_HEADER.unpack_from(data)
    )
    if (
        ident[:7] != b"\x7fELF\x02\x01\x01" or ident[7] not in (0, 3) or ident[8] != 0
        or machine != 62 or version != 1 or file_type not in (2, 3)
    ):
        raise SmokeBuildError("Native runtime files must be Linux x86-64 ELF")
    if (
        header_size != probe._ELF_HEADER.size or ph_size != probe._PROGRAM_HEADER.size
        or not 1 <= ph_count <= 128 or ph_offset < header_size or ph_offset + ph_size * ph_count > len(data)
    ):
        raise SmokeBuildError("A native runtime file has an invalid ELF program header table")
    interpreters = []
    executable_entry = False
    for index in range(ph_count):
        kind, flags, offset, address, _, filesz, memsz, _ = probe._PROGRAM_HEADER.unpack_from(
            data, ph_offset + index * ph_size
        )
        if kind and offset + filesz > len(data):
            raise SmokeBuildError("A native runtime file has an ELF segment outside the input")
        if kind == probe._PT_INTERP:
            if not 1 <= filesz <= 128:
                raise SmokeBuildError("A native runtime file has an invalid interpreter")
            interpreters.append(data[offset:offset + filesz])
        if kind == probe._PT_LOAD:
            if filesz > memsz or address + memsz > 2**64:
                raise SmokeBuildError("A native runtime file has an invalid ELF load segment")
            if flags & probe._PF_X and address <= entry < address + filesz:
                executable_entry = True
    approved_interpreter = [b"/" + _LOAD_PATH.encode("ascii") + b"\0"]
    requires_interpreter = path in dynamic_programs
    if (
        interpreters not in ([], approved_interpreter)
        or (requires_interpreter and not interpreters)
        or (path == _LOAD_PATH and interpreters)
        or (path in executables and not executable_entry)
    ):
        raise SmokeBuildError("A native runtime file differs from the approved ELF interpreter or entry point")


def _collect_runtime(
    root: Path, expected: dict[str, str], *, max_bytes: int, max_file_bytes: int,
    executables: frozenset[str] = _EXECUTABLES, dynamic_programs: frozenset[str] = _DYNAMIC_PROGRAMS,
) -> tuple[dict[str, bytes], set[str], int]:
    directories = {
        parent.as_posix()
        for item in expected
        for parent in PurePosixPath(item).parents
        if parent != PurePosixPath(".")
    }
    if not directories.isdisjoint(expected):
        raise SmokeBuildError("The runtime manifest lists a file as a directory")
    files: dict[str, bytes] = {}
    total = 0

    def visit(path: Path, prefix: str, parent_fd: int | None, initial: os.stat_result) -> None:
        nonlocal total
        with _directory(path, parent_fd, initial) as handle:
            with os.scandir(handle if handle is not None else path) as contents:
                for entry in contents:
                    name = prefix + entry.name
                    child = path / entry.name
                    if name not in expected and name not in directories:
                        raise SmokeBuildError("The runtime stage contains an unmanifested path")
                    # Windows DirEntry.stat omits file identity and link counts.
                    info = child.lstat() if handle is None else entry.stat(follow_symlinks=False)
                    if name in directories:
                        visit(child, name + "/", handle, info)
                        continue
                    total += info.st_size
                    if total > max_bytes:
                        raise SmokeBuildError("The staged runtime exceeds its total byte limit")
                    data = _read_runtime_file(child, handle, info, max_file_bytes)
                    if _sha256(data) != expected[name]:
                        raise SmokeBuildError(f"SHA-256 mismatch in staged runtime file {name}")
                    if name in executables or not name.endswith(".py"):
                        _validate_native(name, data, executables=executables, dynamic_programs=dynamic_programs)
                    files[name] = data

    try:
        visit(root, "", None, root.lstat())
    except OSError as exc:
        raise SmokeBuildError("The private runtime stage could not be read") from exc
    if files.keys() != expected.keys():
        raise SmokeBuildError("The runtime stage is missing manifest files")
    return files, directories, total


type _ArchiveEntry = tuple[str, int, bytes]


def _archive_entries(
    files: dict[str, bytes], directories: set[str], *, runtime_executables: frozenset[str] = _EXECUTABLES,
    read_only: frozenset[str] = frozenset(),
) -> Iterator[_ArchiveEntry]:
    executable_modes = {"bin/busybox", "init"} | runtime_executables
    file_modes = dict.fromkeys(read_only, 0o444) | dict.fromkeys(executable_modes, 0o755)
    for name in sorted(directories):
        yield name, stat.S_IFDIR | (0o1777 if name == "tmp" else 0o755), b""
    for name, data in sorted(files.items()):
        yield name, stat.S_IFREG | file_modes.get(name, 0o644), data
    yield "TRAILER!!!", 0, b""


def _encode_archive(entries: Iterable[_ArchiveEntry]) -> bytes:
    archive = bytearray()
    for inode, (name, mode, data) in enumerate(entries, start=1):
        probe._append_entry(archive, inode, name, mode, data)
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, filename="", mode="wb", mtime=0, compresslevel=9) as compressed:
        compressed.write(archive)
    return output.getvalue()


def _archive(
    files: dict[str, bytes], directories: set[str], *, runtime_executables: frozenset[str] = _EXECUTABLES,
    read_only: frozenset[str] = frozenset(),
) -> bytes:
    entries = _archive_entries(files, directories, runtime_executables=runtime_executables, read_only=read_only)
    return _encode_archive(entries)


def build_blackout_smoke(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    output: Path, *, fixture_profile: Literal["smoke", "quiet"] = "smoke",
) -> SmokeBuildReceipt:
    """Build from reviewed private inputs and create exactly one exclusive output file."""
    if fixture_profile not in _FIXTURE_PROFILES:
        raise SmokeBuildError("Blackout fixture profile must be smoke or quiet")
    if fixture_profile == "quiet":
        source, fixture_sha256, member = _QUIET_FIXTURE, QUIET_FIXTURE_SHA256, "fixture/blackout_quiet.py"
    else:
        source, fixture_sha256, member = _FIXTURE, FIXTURE_SHA256, "fixture/blackout_smoke.py"
    _check_digest(busybox_sha256, "BusyBox")
    _check_digest(runtime_manifest_sha256, "Runtime manifest")
    binary = probe._read_source(busybox, probe.MAX_BUSYBOX_BYTES, "BusyBox")
    if _sha256(binary) != busybox_sha256:
        raise SmokeBuildError("BusyBox SHA-256 does not match")
    probe._validate_elf(binary)
    raw_manifest = probe._read_source(runtime_manifest, MAX_MANIFEST_BYTES, "Runtime manifest")
    if _sha256(raw_manifest) != runtime_manifest_sha256:
        raise SmokeBuildError("Runtime manifest SHA-256 does not match")
    expected = _manifest(raw_manifest)
    init = probe._read_source(_INIT, probe.MAX_INIT_BYTES, "Smoke init")
    if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
        raise SmokeBuildError("Smoke init requires the checked-in BusyBox shebang and LF line endings")
    fixture_label = f"Blackout {fixture_profile} fixture"
    fixture = probe._read_source(source, probe.MAX_INIT_BYTES, fixture_label)
    if _sha256(fixture) != fixture_sha256:
        raise SmokeBuildError(f"{fixture_label} SHA-256 differs from the reviewed baseline")
    supervisor = probe._read_source(_SUPERVISOR, MAX_SUPERVISOR_BYTES, "Blackout smoke supervisor")
    files, directories, runtime_bytes = _collect_runtime(
        runtime_root, expected, max_bytes=MAX_RUNTIME_BYTES, max_file_bytes=MAX_RUNTIME_FILE_BYTES,
    )
    files.update({
        "bin/busybox": binary,
        member: fixture,
        "fixture/blackout_smoke_supervisor.py": supervisor,
        "init": init,
    })
    directories.update({"bin", "dev", "fixture", "proc", "sys", "tmp"})
    archive = _archive(files, directories)
    probe._write_new(output, archive)
    return SmokeBuildReceipt(
        busybox_sha256, fixture_sha256, _sha256(supervisor), _sha256(init), runtime_manifest_sha256,
        len(expected), runtime_bytes, _sha256(archive), len(archive),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path)
    parser.add_argument("--busybox-sha256", required=True)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest-sha256", required=True)
    parser.add_argument("--fixture-profile", choices=_FIXTURE_PROFILES, default="smoke")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        receipt = build_blackout_smoke(
            args.busybox, args.busybox_sha256, args.runtime_root, args.runtime_manifest, args.runtime_manifest_sha256,
            args.output, fixture_profile=args.fixture_profile,
        )
    except probe.ProbeBuildError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(asdict(receipt), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
