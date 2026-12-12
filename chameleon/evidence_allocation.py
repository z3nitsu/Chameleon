# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure Linux filesystem-reported allocation of one verified sealed bundle."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from itertools import islice
import os
from pathlib import Path
import stat
import sys
from typing import BinaryIO

from .evidence import (
    EvidenceBundle, _EVENT_FILE, _MANIFEST_FILE, _MAX_ARTIFACT_INDEX_BYTES,
    _decode_metadata, _read_regular, _verify_file_content,
)
from .evidence_manifest import (
    MAX_ARTIFACTS, MAX_MANIFEST_BYTES, EvidenceError, EvidenceManifest, RunMetadata, _SHA256, canonical_json, experiment_id,
)


_RUN_FILE = "run.json"
_STAT_BLOCK_BYTES = 512
_MAX_MEMBERS = 3 + 2 * MAX_ARTIFACTS


class EvidenceAllocationError(ValueError):
    """An evidence allocation measurement could not be verified."""


def _identity(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


@dataclass(frozen=True, slots=True)
class _AllocationTarget:
    """Bind the selected directories before opening the study's manifests."""

    selected_root: Path
    root: Path
    run_id: str
    root_identity: tuple[int, int, int]
    directory_identity: tuple[int, int, int]

    @classmethod
    def select(cls, root: Path, run_id: str) -> "_AllocationTarget":
        try:
            run_id = experiment_id(run_id)
            resolved = root.resolve(strict=True)
            return cls(root, resolved, run_id, _identity(resolved.lstat()), _identity((resolved / run_id).lstat()))
        except (EvidenceError, OSError, RuntimeError) as exc:
            raise EvidenceAllocationError("Could not identify the selected evidence directory") from exc


def _allocation_state(info: os.stat_result) -> tuple[int, ...]:
    blocks = getattr(info, "st_blocks", None)
    if type(blocks) is not int or blocks < 0:
        raise EvidenceAllocationError("The filesystem does not provide a valid allocation counter")
    return (*_identity(info), info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns, blocks)


def _members(directory: int, flags: int) -> set[str]:
    # Open an independent directory stream so a second observation starts at the beginning.
    scan = os.open(".", flags, dir_fd=directory)
    try:
        with os.scandir(scan) as entries:
            names = {entry.name for entry in islice(entries, _MAX_MEMBERS + 1)}
    finally:
        os.close(scan)
    if len(names) > _MAX_MEMBERS:
        raise EvidenceAllocationError("The sealed bundle exceeds its bounded directory inventory")
    return names


@contextmanager
def _observed_file(
    directory_fd: int, name: str, maximum: int, device: int, observed: dict[str, os.stat_result],
) -> Iterator[BinaryIO]:
    with _read_regular(Path(name), maximum, directory_fd=directory_fd) as stream:
        initial = os.fstat(stream.fileno())
        if initial.st_dev != device:
            raise EvidenceAllocationError("An evidence file is on a different filesystem device")
        state = _allocation_state(initial)
        yield stream
        if _allocation_state(os.fstat(stream.fileno())) != state:
            raise EvidenceAllocationError("An evidence file changed during allocation measurement")
        observed[name] = initial


def _component(names: tuple[str, ...], observed: dict[str, os.stat_result]) -> dict[str, int]:
    return {
        "files": len(names),
        "logical_bytes": sum(observed[name].st_size for name in names),
        "allocated_bytes": _STAT_BLOCK_BYTES * sum(observed[name].st_blocks for name in names),
    }


def _measure_bundle(
    target: _AllocationTarget, manifest_sha256: str, root_fd: int, directory: int, flags: int, stack: ExitStack,
) -> dict[str, object]:
    root, run_id = target.root, target.run_id
    root_identity = _identity(os.fstat(root_fd))
    directory_info = os.fstat(directory)
    if root_identity != target.root_identity or _identity(directory_info) != target.directory_identity:
        raise EvidenceAllocationError("The selected evidence root or bundle changed before allocation measurement")
    directory_state = _allocation_state(directory_info)
    device = directory_info.st_dev
    if device != root_identity[0]:
        raise EvidenceAllocationError("The sealed bundle is on a different filesystem device than its evidence root")
    observed: dict[str, os.stat_result] = {}
    with _observed_file(directory, _MANIFEST_FILE, MAX_MANIFEST_BYTES, device, observed) as stream:
        manifest_raw = stream.read(MAX_MANIFEST_BYTES + 1)
        manifest = EvidenceManifest.from_mapping(_decode_metadata(manifest_raw))
    if manifest.sha256 != manifest_sha256:
        raise EvidenceAllocationError("The sealed manifest does not match its recorded digest")

    names = _members(directory, flags)
    raw_names = tuple(f"artifact-{record.artifact_id}.raw" for record in manifest.artifacts)
    index_names = tuple(f"artifact-{record.artifact_id}.json" for record in manifest.artifacts)
    required = {_MANIFEST_FILE, _RUN_FILE, _EVENT_FILE, *raw_names}
    if not required <= names or names - required - set(index_names):
        raise EvidenceAllocationError("The sealed bundle has unrecognized or missing files")

    with _observed_file(directory, _RUN_FILE, MAX_MANIFEST_BYTES, device, observed) as stream:
        run = RunMetadata.from_mapping(_decode_metadata(stream.read(MAX_MANIFEST_BYTES + 1)))
    if run.experiment_id != run_id or run != manifest.run:
        raise EvidenceAllocationError("The sealed manifest differs from the original run metadata or experiment ID")

    bundle = EvidenceBundle(root / run_id, manifest)
    with _observed_file(directory, _EVENT_FILE, manifest.events.size_bytes, device, observed) as stream:
        _verify_file_content(stream, manifest.events)
        bundle._read_verified_events(stream)
    for record, raw_name, index_name in zip(manifest.artifacts, raw_names, index_names, strict=True):
        with _observed_file(directory, raw_name, record.size_bytes, device, observed) as stream:
            _verify_file_content(stream, record)
        if index_name in names:
            with _observed_file(directory, index_name, _MAX_ARTIFACT_INDEX_BYTES, device, observed) as stream:
                if stream.read(_MAX_ARTIFACT_INDEX_BYTES + 1) != canonical_json(record.to_dict()) + b"\n":
                    raise EvidenceAllocationError("A retained artifact index differs from its sealed manifest record")

    def recheck() -> None:
        # Keep only directory descriptors across the study. Re-observe the
        # original names and allocation state before releasing those handles.
        try:
            for name, previous in observed.items():
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if _allocation_state(current) != _allocation_state(previous):
                    raise EvidenceAllocationError("A measured bundle member changed before allocation verification finished")
            if (
                _members(directory, flags) != names or _allocation_state(os.fstat(directory)) != directory_state
                or _allocation_state(os.stat(run_id, dir_fd=root_fd, follow_symlinks=False)) != directory_state
                or _identity(root.lstat()) != root_identity or _identity(target.selected_root.stat()) != root_identity
            ):
                raise EvidenceAllocationError("The evidence root or sealed bundle changed during measurement")
        except OSError as exc:
            raise EvidenceAllocationError("Could not recheck the measured evidence inventory") from exc

    stack.callback(recheck)

    components = {
        "manifest": _component((_MANIFEST_FILE,), observed),
        "run_metadata": _component((_RUN_FILE,), observed),
        "normalized_events": _component((_EVENT_FILE,), observed),
        "raw_artifacts": _component(raw_names, observed),
        "artifact_indexes": _component(tuple(name for name in index_names if name in observed), observed),
    }
    directory_allocated = directory_info.st_blocks * _STAT_BLOCK_BYTES
    return {
        "schema_version": 1, "scope": "sealed-evidence-filesystem-allocation",
        "experiment_id": run_id, "manifest_sha256": manifest_sha256, "manifest_file_sha256": sha256(manifest_raw).hexdigest(),
        "checked_at_utc": datetime.now(UTC).isoformat(), "stat_block_bytes": _STAT_BLOCK_BYTES,
        "components": components, "directory_allocated_bytes": directory_allocated,
        "total_allocated_bytes": directory_allocated + sum(item["allocated_bytes"] for item in components.values()),
    }


def _hold_evidence_allocation(
    stack: ExitStack, target: _AllocationTarget, *, manifest_sha256: str,
) -> dict[str, object]:
    """The measurement is provisional until the caller's stack exits successfully."""
    if sys.platform != "linux":
        raise EvidenceAllocationError("Sealed evidence allocation measurement requires Linux")
    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        root_fd = os.open(target.root, flags)
        stack.callback(os.close, root_fd)
        directory = os.open(target.run_id, flags, dir_fd=root_fd)
        stack.callback(os.close, directory)
        return _measure_bundle(target, manifest_sha256, root_fd, directory, flags, stack)
    except EvidenceError as exc:
        raise EvidenceAllocationError(str(exc)) from exc
    except (OSError, RuntimeError) as exc:
        raise EvidenceAllocationError("Could not safely measure the sealed evidence directory") from exc


def measure_evidence_allocation(root: Path, run_id: str, *, manifest_sha256: str) -> dict[str, object]:
    """Verify one bundle on held descriptors and report its current Linux allocation."""
    if sys.platform != "linux":
        raise EvidenceAllocationError("Sealed evidence allocation measurement requires Linux")
    if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
        raise EvidenceAllocationError("Supply a lowercase SHA-256 pin for the sealed manifest")
    try:
        with ExitStack() as stack:
            return _hold_evidence_allocation(stack, _AllocationTarget.select(root, run_id), manifest_sha256=manifest_sha256)
    except OSError as exc:
        raise EvidenceAllocationError("Could not safely measure the sealed evidence directory") from exc
