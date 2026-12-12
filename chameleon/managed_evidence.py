# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish derived evidence with a single retry workspace per managed run."""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from .evidence import (
    EvidenceBundle, _EVENT_FILE, _MANIFEST_FILE, _MAX_ARTIFACT_INDEX_BYTES, _MAX_PENDING_FILES, _read_regular, _sync_directory,
)
from .evidence_manifest import (
    MAX_ARTIFACT_BYTES, MAX_ARTIFACTS, MAX_EVENT_LOG_BYTES, MAX_MANIFEST_BYTES, MAX_RAW_BYTES, EvidenceError,
    EvidenceManifest, artifact_id, canonical_json, experiment_id,
)


PUBLICATION_DIRECTORY = "publication"
_BUNDLE_FILE_LIMITS = {
    "run.json": MAX_MANIFEST_BYTES,
    _EVENT_FILE: MAX_EVENT_LOG_BYTES,
    _MANIFEST_FILE: MAX_MANIFEST_BYTES,
    "manifest.pending": MAX_MANIFEST_BYTES,
}
_ARTIFACT_FILE_LIMITS = {"raw": MAX_ARTIFACT_BYTES, "json": _MAX_ARTIFACT_INDEX_BYTES, "pending": _MAX_ARTIFACT_INDEX_BYTES}
_PUBLICATIONS: ContextVar[list[EvidenceManifest] | None] = ContextVar("managed_publications", default=None)


@contextmanager
def observe_publications() -> Iterator[list[EvidenceManifest]]:
    """Keep up to two finished publications so a caller can require exactly one."""
    observed: list[EvidenceManifest] = []
    token = _PUBLICATIONS.set(observed)
    try:
        yield observed
    finally:
        _PUBLICATIONS.reset(token)


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _local_owner(info: os.stat_result, *, directory: bool) -> bool:
    if os.name != "posix":
        return True
    required = 0o700 if directory else 0o400
    return info.st_uid == os.geteuid() and not info.st_mode & 0o022 and info.st_mode & required == required


def _unlinked(info: os.stat_result) -> bool:
    return not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _directory(path: Path, *, device: int | None = None, inode: int | None = None) -> os.stat_result:
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or not _unlinked(info) or not _local_owner(info, directory=True)
        or (device is not None and info.st_dev != device) or (inode is not None and info.st_ino != inode)
    ):
        raise EvidenceError("Managed publication requires its private unlinked directories")
    try:
        resolved = path.resolve(strict=True)
    except RuntimeError as exc:
        raise EvidenceError("Could not resolve a managed publication directory") from exc
    if resolved != path:
        raise EvidenceError("Managed publication requires its private unlinked directories")
    return info


def _file_limit(name: str) -> int:
    if name in _BUNDLE_FILE_LIMITS:
        return _BUNDLE_FILE_LIMITS[name]
    prefix, _, suffix = name.rpartition(".")
    if prefix.startswith("artifact-") and suffix in _ARTIFACT_FILE_LIMITS:
        artifact_id(prefix.removeprefix("artifact-"))
        return _ARTIFACT_FILE_LIMITS[suffix]
    raise EvidenceError("Managed publication candidate contains an unexpected file")


def _candidate_members(candidate: Path, device: int) -> dict[str, os.stat_result]:
    members = {}
    artifacts: set[str] = set()
    raw_bytes = 0
    with os.scandir(candidate) as entries:
        for entry in entries:
            if len(members) >= _MAX_PENDING_FILES:
                raise EvidenceError("Managed publication candidate exceeds its file count limit")
            limit = _file_limit(entry.name)
            info = (candidate / entry.name).lstat()
            if (
                not stat.S_ISREG(info.st_mode) or not _unlinked(info) or info.st_nlink != 1
                or not _local_owner(info, directory=False) or info.st_dev != device or info.st_size > limit
            ):
                raise EvidenceError("Managed publication candidate contains an unsafe file")
            if entry.name.startswith("artifact-"):
                name, suffix = entry.name.rsplit(".", 1)
                artifacts.add(name)
                if suffix == "raw":
                    raw_bytes += info.st_size
                if len(artifacts) > MAX_ARTIFACTS or raw_bytes > MAX_RAW_BYTES:
                    raise EvidenceError("Managed publication candidate exceeds its artifact budget")
            members[entry.name] = info
    return members


def _file_state(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _discard_incomplete_candidate(
    candidate: Path, info: os.stat_result, members: dict[str, os.stat_result], check: Callable[[], None],
) -> None:
    # Validate the whole candidate before removing any recognized generated file.
    for name, expected in members.items():
        check()
        _directory(candidate, device=info.st_dev, inode=info.st_ino)
        path = candidate / name
        if _file_state(path.lstat()) != _file_state(expected):
            raise EvidenceError("Managed publication candidate changed during retry cleanup")
        path.unlink()
    check()
    _directory(candidate, device=info.st_dev, inode=info.st_ino)
    candidate.rmdir()
    _sync_directory(candidate.parent)


def _verify_candidate(
    staging: Path, run_id: str, members: dict[str, os.stat_result], verify: Callable[[EvidenceBundle], None],
) -> None:
    bundle = EvidenceBundle.open(staging, run_id)
    names = {"run.json", _EVENT_FILE, _MANIFEST_FILE}
    names.update(f"artifact-{artifact.artifact_id}.{suffix}" for artifact in bundle.manifest.artifacts for suffix in ("json", "raw"))
    if members.keys() != names:
        raise EvidenceError("The sealed managed candidate has unexpected or missing files")
    for artifact in bundle.manifest.artifacts:
        index = staging / run_id / f"artifact-{artifact.artifact_id}.json"
        expected = canonical_json(artifact.to_dict()) + b"\n"
        with _read_regular(index, _MAX_ARTIFACT_INDEX_BYTES) as stream:
            if stream.read(_MAX_ARTIFACT_INDEX_BYTES + 1) != expected:
                raise EvidenceError("The sealed managed candidate has an invalid artifact index")
    verify(bundle)


def _promote(candidate: Path, destination: Path) -> None:
    if _lstat(destination) is not None:
        raise EvidenceError("The managed evidence destination appeared during publication")
    os.rename(candidate, destination)


def publish_managed_bundle(
    *, root: Path, run_directory: Path, run_id: str, check: Callable[[], None],
    build: Callable[[Path], None], verify: Callable[[EvidenceBundle], None],
) -> EvidenceBundle:
    """Publish only verified evidence under the caller's exclusive private lab lease.

    A failed build leaves a single run-owned candidate. Its incomplete derived
    files can be rebuilt from the immutable input spool. A sealed candidate is
    retained on verification failure. The lease excludes all other writers
    to the assigned paths through the destination check and atomic rename.
    """
    run_id = experiment_id(run_id)
    root, run_directory = root.absolute(), run_directory.absolute()
    if run_directory.name != run_id or run_directory.parent.parent != root:
        raise EvidenceError("Managed publication requires the experiment's enrolled spool directory")
    check()
    staging = run_directory.parent / PUBLICATION_DIRECTORY
    candidate, destination = staging / run_id, root / run_id
    root_info = _directory(root)
    device = root_info.st_dev
    ancestors = (
        (root, root_info.st_ino),
        (run_directory.parent, _directory(run_directory.parent, device=device).st_ino),
        (run_directory, _directory(run_directory, device=device).st_ino),
    )
    staging_info = None if _lstat(staging) is None else _directory(staging, device=device)
    if _lstat(destination) is not None:
        destination_info = _directory(destination, device=device)
        bundle = EvidenceBundle.open(root, run_id)
        verify(bundle)
        check()
        _directory(destination, device=device, inode=destination_info.st_ino)
        if staging_info is not None and _lstat(candidate) is not None:
            raise EvidenceError("Published evidence still has a duplicate managed candidate")
    else:
        if staging_info is None:
            staging.mkdir(mode=0o700)
            staging_info = _directory(staging, device=device)
        _sync_directory(staging.parent)
        if _lstat(candidate) is not None:
            info = _directory(candidate, device=device)
            members = _candidate_members(candidate, device)
            if _MANIFEST_FILE not in members:
                _discard_incomplete_candidate(candidate, info, members, check)
        if _lstat(candidate) is None:
            check()
            build(staging)
        info = _directory(candidate, device=device)
        _verify_candidate(staging, run_id, _candidate_members(candidate, device), verify)
        check()
        _directory(candidate, device=device, inode=info.st_ino)
        _directory(staging, device=device, inode=staging_info.st_ino)
        for path, inode in ancestors:
            _directory(path, device=device, inode=inode)
        _sync_directory(candidate)
        _sync_directory(staging)
        check()
        _promote(candidate, destination)
        _directory(destination, device=device, inode=info.st_ino)
        bundle = EvidenceBundle.open(root, run_id)

    for path, inode in ancestors:
        _directory(path, device=device, inode=inode)
    _sync_directory(root)
    if staging_info is not None:
        _directory(staging, device=device, inode=staging_info.st_ino)
        _sync_directory(staging)
        _sync_directory(staging.parent)
    check()
    # Keep the verified manifest under the same lease. The caller still
    # needs the controller's subsequent journal acknowledgement.
    observed = _PUBLICATIONS.get()
    if observed is not None and len(observed) < 2:
        observed.append(bundle.manifest)
    return bundle
