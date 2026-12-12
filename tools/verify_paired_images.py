# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify a pinned, completed paired image set without extracting its archives."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat
import sys

from chameleon.boot_artifacts import (
    BootArtifactError, _check_chain, _check_directory, _directory_chain, _entry_stat, _hash_file, _linux_flags, _state,
)
from chameleon.evidence_manifest import canonical_json
from chameleon.paired_image_set import MAX_PAIRED_IMAGE_SET_BYTES, PairedImageSet, PairedImageSetError, decode_paired_image_set


_MARKER = "complete.json"
_ARCHIVES = ("analysis.cpio.gz", "simulator.cpio.gz")
_RECEIPTS = ("analysis-image.json", "simulator-image.json")
_ENROLLMENTS = ("analysis-peer.v1.json", "simulator-peer.v1.json", "simulator-boot.v1.json")
_EXPECTED = frozenset((_MARKER, *_ARCHIVES, *_RECEIPTS, *_ENROLLMENTS))


def _unlinked(info: os.stat_result) -> bool:
    return not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _anchor(directory: Path, owners: ExitStack) -> tuple[int | None, os.stat_result, Callable[[], None]]:
    if ".." in directory.parts:
        raise PairedImageSetError("The paired image directory requires an unreplaced canonical path")
    if sys.platform == "linux":
        flags, _ = _linux_flags()
        chain = _directory_chain(directory.as_posix(), os.geteuid(), flags, owners)
        return chain[-1].fd, chain[-1].initial, lambda: _check_chain(chain)

    ancestors = {}
    for name in (*reversed(directory.parents), directory):
        observed = name.lstat()
        if not stat.S_ISDIR(observed.st_mode) or not _unlinked(observed):
            raise PairedImageSetError("The paired image directory has a linked or non-directory component")
        if os.name == "posix":
            _check_directory(observed, owner_uid=os.geteuid(), private=name == directory)
        ancestors[name] = _state(observed, exact=name == directory)

    def recheck() -> None:
        for name, snapshot in ancestors.items():
            current = name.lstat()
            if _state(current, exact=name == directory) != snapshot or not _unlinked(current):
                raise PairedImageSetError("The paired image directory changed during verification")

    return None, observed, recheck


def _member_stat(directory: Path, directory_fd: int | None, name: str) -> os.stat_result:
    return (directory / name).lstat() if directory_fd is None else _entry_stat(name, directory_fd)


def _same_open_file(before: os.stat_result, opened: os.stat_result) -> bool:
    # Windows pathname and descriptor stat can report different creation times.
    return _state(before, exact=False) == _state(opened, exact=False) and (
        before.st_nlink, before.st_size,
    ) == (opened.st_nlink, opened.st_size) and _unlinked(opened)


@contextmanager
def _member(
    directory: Path, directory_fd: int | None, root: os.stat_result, name: str, maximum: int,
    snapshots: dict[str, tuple[int, ...]],
) -> Iterator[tuple[int, int]]:
    before = _member_stat(directory, directory_fd, name)
    if (
        not stat.S_ISREG(before.st_mode) or not _unlinked(before) or before.st_nlink != 1
        or not 0 < before.st_ino or before.st_dev != root.st_dev or not 0 < before.st_size <= maximum
        or (os.name == "posix" and (before.st_uid != root.st_uid or before.st_mode & (stat.S_IWGRP | stat.S_IWOTH)))
    ):
        raise PairedImageSetError(f"{name} must be a bounded, protected single-link file in the image directory")
    expected = _state(before, exact=True)
    if snapshots.setdefault(name, expected) != expected:
        raise PairedImageSetError(f"{name} changed between verification passes")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    filename = directory / name if directory_fd is None else name
    fd = os.open(filename, flags, dir_fd=directory_fd)
    try:
        opened = os.fstat(fd)
        if not _same_open_file(before, opened):
            raise PairedImageSetError(f"{name} changed while opening")
        yield fd, opened.st_size
        current = _member_stat(directory, directory_fd, name)
        if _state(os.fstat(fd), exact=True) != _state(opened, exact=True) or (
            _state(current, exact=True) != expected or not _unlinked(current)
        ):
            raise PairedImageSetError(f"{name} changed during verification")
    finally:
        os.close(fd)


def _require_names(directory: Path, directory_fd: int | None) -> None:
    remaining = set(_EXPECTED)
    with os.scandir(directory if directory_fd is None else directory_fd) as entries:
        for entry in entries:
            if entry.name not in remaining:
                raise PairedImageSetError("The paired image directory does not contain the exact completed inventory")
            remaining.remove(entry.name)
    if remaining:
        raise PairedImageSetError("The paired image directory does not contain the exact completed inventory")


def verify_paired_images(directory: Path, *, manifest_sha256: str) -> PairedImageSet:
    """Verify the independently pinned marker and each original paired image file."""
    if not isinstance(directory, Path):
        raise PairedImageSetError("The paired image set requires a directory path")
    directory = directory.absolute()
    snapshots = {}
    try:
        with ExitStack() as owners:
            directory_fd, root, recheck = _anchor(directory, owners)

            def read(name: str, maximum: int) -> bytes:
                with _member(directory, directory_fd, root, name, maximum, snapshots) as (fd, size):
                    with os.fdopen(fd, "rb", closefd=False) as stream:
                        raw = stream.read(maximum + 1)
                    if len(raw) != size:
                        raise PairedImageSetError(f"{name} changed size during verification")
                    return raw

            raw = read(_MARKER, MAX_PAIRED_IMAGE_SET_BYTES)
            manifest = decode_paired_image_set(raw, expected_sha256=manifest_sha256)
            _require_names(directory, directory_fd)
            expected = (
                canonical_json(manifest.analysis_image.to_dict()) + b"\n", canonical_json(manifest.simulator_image.to_dict()) + b"\n",
                manifest.analysis_peer.canonical_json, manifest.simulator_peer.canonical_json, manifest.simulator_boot.canonical_json,
            )

            def check_sidecars() -> None:
                for name, body in zip((*_RECEIPTS, *_ENROLLMENTS), expected, strict=True):
                    if read(name, len(body)) != body:
                        raise PairedImageSetError(f"{name} differs from its canonical enrolled bytes")

            def check_archives() -> None:
                for name, receipt in zip(_ARCHIVES, (manifest.analysis_image, manifest.simulator_image), strict=True):
                    with _member(directory, directory_fd, root, name, receipt.archive_bytes, snapshots) as (fd, size):
                        if size != receipt.archive_bytes or _hash_file(fd, size) != receipt.archive_sha256:
                            raise PairedImageSetError(f"{name} differs from its enrolled size or SHA-256")

            check_sidecars()
            check_archives()
            # A same-length write can leave all visible timestamps unchanged.
            # Reopen against the original snapshots and finish with the marker.
            recheck()
            check_archives()
            check_sidecars()
            if read(_MARKER, MAX_PAIRED_IMAGE_SET_BYTES) != raw:
                raise PairedImageSetError(f"{_MARKER} changed during archive verification")
            _require_names(directory, directory_fd)
            for name, snapshot in snapshots.items():
                current = _member_stat(directory, directory_fd, name)
                if _state(current, exact=True) != snapshot or not _unlinked(current):
                    raise PairedImageSetError(f"{name} changed before verification completed")
            recheck()
            return manifest
    except (OSError, BootArtifactError) as exc:
        raise PairedImageSetError("The paired image set is unavailable or its protected paths changed") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True, help="Stored SHA-256 of the original complete.json")
    args = parser.parse_args(argv)
    try:
        verified = verify_paired_images(args.images, manifest_sha256=args.manifest_sha256)
    except PairedImageSetError as exc:
        parser.exit(1, f"{exc}\n")
    sys.stdout.buffer.write(verified.encoded())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
