# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure one Linux evidence bundle and optionally its retained recovery inputs."""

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

from .controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR, MAX_CONTROLLER_LIFECYCLE_BYTES
from .events import Event
from .evidence import (
    EvidenceBundle, _EVENT_FILE, _MANIFEST_FILE, _MAX_ARTIFACT_INDEX_BYTES,
    _decode_metadata, _read_regular, _verify_file_content,
)
from .evidence_manifest import (
    MAX_ARTIFACTS, MAX_MANIFEST_BYTES, WINDOWS_FIXTURE, EvidenceError, EvidenceManifest, RunMetadata, _SHA256, canonical_json, experiment_id,
)
from .managed_evidence import PUBLICATION_DIRECTORY, _local_owner
from .spool_evidence import spool_profile, verify_spool


_RUN_FILE = "run.json"
_STAT_BLOCK_BYTES = 512
_MAX_MEMBERS = 3 + 2 * MAX_ARTIFACTS


class EvidenceAllocationError(ValueError):
    """An evidence allocation measurement could not be verified."""


def _identity(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


@dataclass(frozen=True, slots=True)
class _SpoolSelection:
    kind: str
    parent_identity: tuple[int, int, int]
    directory_state: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class _AllocationTarget:
    """Bind the selected directories before the study checks observations."""

    selected_root: Path
    root: Path
    run_id: str
    root_identity: tuple[int, int, int]
    directory_identity: tuple[int, int, int]
    spool: _SpoolSelection | None = None

    @classmethod
    def select(cls, root: Path, run_id: str, *, spool_manifest_sha256: str | None = None) -> "_AllocationTarget":
        try:
            run_id = experiment_id(run_id)
            resolved = root.resolve(strict=True)
            root_id = _identity(resolved.lstat())
            bundle_id = _identity((resolved / run_id).lstat())
            spool = None
            if spool_manifest_sha256 is not None:
                if sys.platform != "linux":
                    raise EvidenceAllocationError("Managed spool measurement requires Linux")
                manifest = EvidenceBundle.open(resolved, run_id).manifest
                if manifest.sha256 != spool_manifest_sha256:
                    raise EvidenceAllocationError("The sealed manifest does not match its recorded digest")
                kind, _ = spool_profile(manifest.run)
                with ExitStack() as stack:
                    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                    root_fd = os.open(resolved, flags)
                    stack.callback(os.close, root_fd)
                    if _identity(os.fstat(root_fd)) != root_id:
                        raise EvidenceAllocationError("The selected evidence root changed")
                    family, stages = _open_spool(stack, root_fd, kind, run_id, flags)
                    spool = _SpoolSelection(kind, _identity(os.fstat(family)), _allocation_state(os.fstat(stages)))
            return cls(root, resolved, run_id, root_id, bundle_id, spool)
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


def _open_spool(stack: ExitStack, root_fd: int, kind: str, run_id: str, flags: int) -> tuple[int, int]:
    root = os.fstat(root_fd)
    if not _local_owner(root, directory=True):
        raise EvidenceAllocationError("The managed evidence root requires its operator owner")
    family = os.open(f".{kind}", flags, dir_fd=root_fd)
    stack.callback(os.close, family)
    stages = os.open(run_id, flags, dir_fd=family)
    stack.callback(os.close, stages)
    for descriptor in (family, stages):
        info = os.fstat(descriptor)
        if info.st_dev != root.st_dev or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise EvidenceAllocationError("Controller spool directories must be private and on the evidence device")
    _require_no_candidate(family, run_id, root.st_dev, flags)
    return family, stages


def _require_no_candidate(family: int, run_id: str, device: int, flags: int) -> None:
    try:
        pending = os.open(PUBLICATION_DIRECTORY, flags, dir_fd=family)
    except FileNotFoundError:
        return
    try:
        info = os.fstat(pending)
        if info.st_dev != device or not _local_owner(info, directory=True):
            raise EvidenceAllocationError("Cannot verify the private publication directory")
        try:
            os.stat(run_id, dir_fd=pending, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise EvidenceAllocationError("The run has a second publication candidate")
    finally:
        os.close(pending)


def _measure_spool(
    stack: ExitStack, root_fd: int, selected: _SpoolSelection, flags: int,
    manifest: EvidenceManifest, events: tuple[Event, ...], lifecycle: bytes | None,
) -> tuple[dict[str, int], int, dict[str, object]]:
    kind, limits = spool_profile(manifest.run)
    run_id = manifest.run.experiment_id
    if kind != selected.kind:
        raise EvidenceAllocationError("The fixture spool family changed during measurement")
    family, stages = _open_spool(stack, root_fd, kind, run_id, flags)
    parent_info, stage_info = os.fstat(family), os.fstat(stages)
    if _identity(parent_info) != selected.parent_identity or _allocation_state(stage_info) != selected.directory_state:
        raise EvidenceAllocationError("The selected controller spool changed before measurement")
    names = _members(stages, flags)
    if not names <= limits.keys() or "reservation.json" not in names:
        raise EvidenceAllocationError("The retained spool contains pending, unknown or missing inputs")
    observed: dict[str, os.stat_result] = {}
    files: dict[str, bytes] = {}
    for name in sorted(names):
        with _observed_file(stages, name, limits[name], stage_info.st_dev, observed) as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise EvidenceAllocationError("Controller spool files must be private and operator owned")
            data = stream.read(limits[name] + 1)
            if len(data) > limits[name] or len(data) != info.st_size:
                raise EvidenceAllocationError("A controller spool input changed size while reading")
            files[name] = data
    verify_spool(manifest, events, files, lifecycle=lifecycle)

    def recheck() -> None:
        try:
            _require_no_candidate(family, run_id, stage_info.st_dev, flags)
            for name, previous in observed.items():
                current = os.stat(name, dir_fd=stages, follow_symlinks=False)
                if _allocation_state(current) != _allocation_state(previous):
                    raise EvidenceAllocationError("A measured spool file changed before verification finished")
            if (
                _members(stages, flags) != names or _allocation_state(os.fstat(stages)) != selected.directory_state
                or _allocation_state(os.stat(run_id, dir_fd=family, follow_symlinks=False)) != selected.directory_state
                or _identity(os.stat(f".{kind}", dir_fd=root_fd, follow_symlinks=False)) != selected.parent_identity
                or _allocation_state(os.fstat(family)) != _allocation_state(parent_info)
                or not _local_owner(os.fstat(root_fd), directory=True)
            ):
                raise EvidenceAllocationError("The controller spool changed during measurement")
        except OSError as exc:
            raise EvidenceAllocationError("Could not recheck the controller spool") from exc

    stack.callback(recheck)
    directory_bytes = stage_info.st_blocks * _STAT_BLOCK_BYTES
    report = {
        "kind": kind, "directory_allocated_bytes": directory_bytes,
        "files": {
            name: {"logical_bytes": info.st_size, "allocated_bytes": info.st_blocks * _STAT_BLOCK_BYTES,
                   "sha256": sha256(files[name]).hexdigest()}
            for name, info in observed.items()
        },
    }
    return _component(tuple(observed), observed), directory_bytes, report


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
        events = bundle._read_verified_events(stream)
    lifecycle = None
    windows_records = {}
    for record, raw_name, index_name in zip(manifest.artifacts, raw_names, index_names, strict=True):
        with _observed_file(directory, raw_name, record.size_bytes, device, observed) as stream:
            if manifest.run.fixture_id == WINDOWS_FIXTURE:
                windows_records[record.artifact_id] = _verify_file_content(stream, record, length=record.size_bytes)
            elif target.spool is not None and record.artifact_id == CONTROLLER_LIFECYCLE_COLLECTOR.id:
                limit = min(record.size_bytes, MAX_CONTROLLER_LIFECYCLE_BYTES + 1)
                lifecycle = _verify_file_content(stream, record, length=limit)
            else:
                _verify_file_content(stream, record)
        if index_name in names:
            with _observed_file(directory, index_name, _MAX_ARTIFACT_INDEX_BYTES, device, observed) as stream:
                if stream.read(_MAX_ARTIFACT_INDEX_BYTES + 1) != canonical_json(record.to_dict()) + b"\n":
                    raise EvidenceAllocationError("A retained artifact index differs from its sealed manifest record")

    if manifest.run.fixture_id == WINDOWS_FIXTURE:
        from .windows_bundle import verify_windows_records

        verify_windows_records(manifest, events, windows_records)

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
    spool = None
    if target.spool is not None:
        components["spool"], spool_directory_bytes, spool = _measure_spool(
            stack, root_fd, target.spool, flags, manifest, events, lifecycle,
        )
        directory_allocated += spool_directory_bytes
    return {
        "schema_version": 2 if spool is not None else 1,
        "scope": "managed-evidence-filesystem-allocation" if spool is not None else "sealed-evidence-filesystem-allocation",
        **({"spool": spool} if spool is not None else {}),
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


def measure_evidence_allocation(
    root: Path, run_id: str, *, manifest_sha256: str, include_spool: bool = False,
) -> dict[str, object]:
    """Verify a sealed bundle and any requested recovery spool on held descriptors."""
    if sys.platform != "linux":
        raise EvidenceAllocationError("Sealed evidence allocation measurement requires Linux")
    if type(include_spool) is not bool:
        raise EvidenceAllocationError("Spool measurement requires a boolean selection")
    if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
        raise EvidenceAllocationError("Supply a lowercase SHA-256 pin for the sealed manifest")
    try:
        with ExitStack() as stack:
            target = _AllocationTarget.select(root, run_id, spool_manifest_sha256=manifest_sha256 if include_spool else None)
            return _hold_evidence_allocation(stack, target, manifest_sha256=manifest_sha256)
    except OSError as exc:
        raise EvidenceAllocationError("Could not safely measure the sealed evidence directory") from exc
