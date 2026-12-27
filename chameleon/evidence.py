# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, checksummed experiment bundles on a private local filesystem."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO, UnsupportedOperation
from pathlib import Path
from typing import BinaryIO

from .config import ConfigurationError, decode_json_object
from .controller import Outcome
from .events import Event, FixtureExit, RawReference
from .evidence_manifest import (
    MAX_ARTIFACT_BYTES,
    MAX_ARTIFACTS,
    MAX_EVENT_BYTES,
    MAX_EVENT_LOG_BYTES,
    MAX_EVENTS,
    MAX_MANIFEST_BYTES,
    MAX_RAW_BYTES,
    WINDOWS_FIXTURE,
    ArtifactRecord,
    CoverageRecord,
    EvidenceError,
    EvidenceManifest,
    RunMetadata,
    artifact_id,
    canonical_json,
    clock_key,
    experiment_id,
)

_CHUNK_BYTES = 64 * 1024
_EVENT_FILE = "events.jsonl"
_MANIFEST_FILE = "manifest.json"
_MAX_PENDING_FILES = MAX_ARTIFACTS * 3 + 8
_MAX_ARTIFACT_INDEX_BYTES = 1024


def _sync_directory(path: Path) -> None:
    if os.name == "posix":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _write_new(path: Path, payload: bytes) -> None:
    with path.open("xb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def _directory(root: Path, run_id: str, *, create: bool) -> Path:
    try:
        root = root.resolve(strict=True)
        if not root.is_dir():
            raise EvidenceError("Evidence root must be a private directory")
        path = root / experiment_id(run_id)
        if create:
            path.mkdir(mode=0o700)
            _sync_directory(root)
        else:
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or path.is_junction() or path.resolve(strict=True) != path:
                raise EvidenceError("Evidence bundle must be a direct, unlinked directory")
        return path
    except FileExistsError as exc:
        raise EvidenceError("An evidence bundle already exists for this experiment") from exc
    except (OSError, RuntimeError) as exc:
        raise EvidenceError("Evidence directory is unavailable") from exc


@contextmanager
def _read_regular(path: Path, maximum: int, *, directory_fd: int | None = None) -> Iterator[BinaryIO]:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if directory_fd is not None and (
        type(directory_fd) is not int
        or directory_fd < 0
        or len(path.parts) != 1
        or path.name in {"", ".."}
        or path.anchor
        or not nofollow
    ):
        raise EvidenceError("Anchored evidence reads require a direct filename and no-follow support")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | nofollow
    try:
        if directory_fd is None:
            declared = path.lstat()
        else:
            declared = os.stat(path, dir_fd=directory_fd, follow_symlinks=False)
        if not stat.S_ISREG(declared.st_mode) or declared.st_nlink != 1 or declared.st_size > maximum:
            raise EvidenceError("Evidence file is linked, irregular, or oversized")
        with os.fdopen(os.open(path, flags, dir_fd=directory_fd), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (
                (opened.st_dev, opened.st_ino) != (declared.st_dev, declared.st_ino)
                or not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or opened.st_size > maximum
            ):
                raise EvidenceError("Evidence file changed during inspection")
            yield stream
    except (OSError, NotImplementedError) as exc:
        raise EvidenceError("Could not read evidence file") from exc


def _verify_file_content(
    stream: BinaryIO, record: ArtifactRecord, *, offset: int = 0, length: int = 0,
) -> bytes:
    """Verify the entire file and optionally retain a range from the same reads."""
    if offset < 0 or length < 0 or offset + length > record.size_bytes:
        raise EvidenceError("Raw evidence locator exceeds the artifact")
    stream.seek(0)
    checksum = sha256()
    size = 0
    selected = BytesIO()
    while chunk := stream.read(min(_CHUNK_BYTES, record.size_bytes + 1 - size)):
        start = size
        size += len(chunk)
        if size > record.size_bytes:
            raise EvidenceError("Evidence file exceeds its recorded size")
        checksum.update(chunk)
        if length:
            left = max(start, offset)
            right = min(size, offset + length)
            if left < right:
                selected.write(chunk[left - start:right - start])
    if size != record.size_bytes or checksum.hexdigest() != record.sha256:
        raise EvidenceError("Evidence file failed integrity verification")
    return selected.getvalue()


def _verify_file(path: Path, record: ArtifactRecord) -> None:
    with _read_regular(path, record.size_bytes) as stream:
        _verify_file_content(stream, record)


class _ArtifactSnapshot(BytesIO):
    """Keep the read-only stream contract without copying a whole artifact on read()."""

    def writable(self) -> bool:
        return False

    def getbuffer(self) -> memoryview:
        return memoryview(self.getvalue())

    def write(self, data, /):
        raise UnsupportedOperation("Artifact snapshots are read-only")

    def writelines(self, lines, /):
        raise UnsupportedOperation("Artifact snapshots are read-only")

    def truncate(self, size=None, /):
        raise UnsupportedOperation("Artifact snapshots are read-only")


def _raw_path(bundle: Path, name: str) -> Path:
    return bundle / f"artifact-{artifact_id(name)}.raw"


class _EventIndex:
    def __init__(self, run: RunMetadata, artifacts: dict[str, ArtifactRecord]) -> None:
        self._run = run
        self._sources = dict(run.collectors)
        self._artifacts = artifacts
        self._ids: set[str] = set()
        self._sequences: dict[str, int] = {}

    def check(self, event: Event) -> None:
        if event.experiment_id != self._run.experiment_id:
            raise EvidenceError("Event belongs to a different experiment")
        if event.collector.version != self._sources.get(event.collector.id):
            raise EvidenceError("Event collector or version does not match run metadata")
        artifact = self._artifacts.get(event.raw_ref.artifact_id)
        if artifact is None or artifact.collector_id != event.collector.id:
            raise EvidenceError("Event does not reference an artifact from its collector")
        if event.raw_ref.offset + event.raw_ref.length > artifact.size_bytes or event.raw_ref.length > MAX_EVENT_BYTES:
            raise EvidenceError("Event locator exceeds its raw artifact or inspection limit")
        if event.event_id in self._ids:
            raise EvidenceError("Duplicate event ID")
        if event.source_sequence <= self._sequences.get(event.collector.id, 0):
            raise EvidenceError("Collector events must have increasing source sequence numbers")
        if isinstance(event.payload, FixtureExit) and event.payload.fixture_id != self._run.fixture_id:
            raise EvidenceError("Fixture exit observation belongs to a different fixture")

    def record(self, event: Event) -> None:
        self._ids.add(event.event_id)
        self._sequences[event.collector.id] = event.source_sequence

    def fork(self, artifacts: dict[str, ArtifactRecord]) -> _EventIndex:
        index = _EventIndex(self._run, artifacts)
        index._ids = self._ids.copy()
        index._sequences = self._sequences.copy()
        return index


def _check_coverage(
    event: Event, coverage: dict[tuple[str, str], CoverageRecord]
) -> None:
    scope = coverage.get((event.collector.id, event.event_type.value))
    if scope is None:
        return
    start = scope.window_start
    end = scope.window_end
    observed = event.observed_at
    if start is None or end is None:
        raise EvidenceError("An observed event contradicts declared unavailable or unsupported coverage")
    if (
        observed.clock_domain != start.clock_domain
        or observed.basis != start.basis
        or not clock_key(start) <= clock_key(observed) < clock_key(end)
    ):
        raise EvidenceError("Observed event falls outside its declared collection window")


class EvidenceWriter:
    """Assemble one bundle. A single controller owns this writer and its private root."""

    def __init__(self, root: Path, run_metadata: object) -> None:
        self._run = RunMetadata.from_mapping(run_metadata)
        self._path = _directory(root, self._run.experiment_id, create=True)
        self._sources = dict(self._run.collectors)
        self._artifacts: dict[str, ArtifactRecord] = {}
        self._index = _EventIndex(self._run, self._artifacts)
        self._raw_size = 0
        self._event_count = 0
        self._event_size = 0
        self._event_digest = sha256()
        self._sealed = False
        self._write_failed = False
        try:
            _write_new(self._path / "run.json", canonical_json(self._run.to_dict()) + b"\n")
            _write_new(self._path / _EVENT_FILE, b"")
            _sync_directory(self._path)
        except OSError as exc:
            raise EvidenceError("Could not initialize the evidence bundle") from exc

    def _require_pending(self) -> None:
        if self._sealed or self._write_failed:
            raise EvidenceError("Evidence bundle is sealed or requires recovery after a write failure")

    @property
    def run_metadata(self) -> RunMetadata:
        """The immutable identity and declared collector versions for this writer."""
        return self._run

    def check_append_budget(self, artifacts: dict[str, tuple[str, int]], events: tuple[Event, ...]) -> None:
        """Preflight new artifact sizes and typed events without changing pending evidence."""
        self._require_pending()
        if type(artifacts) is not dict or type(events) is not tuple:
            raise EvidenceError("Expected an artifact size mapping and a tuple of normalized events")
        if len(self._artifacts) + len(artifacts) > MAX_ARTIFACTS or self._event_count + len(events) > MAX_EVENTS:
            raise EvidenceError("Evidence would exceed its artifact or event count limit")

        catalog = self._artifacts.copy()
        raw_size = self._raw_size
        for name, planned in artifacts.items():
            artifact_id(name)
            if name in catalog or type(planned) is not tuple or len(planned) != 2:
                raise EvidenceError("Duplicate or invalid planned raw artifact")
            collector_id, size = planned
            if type(collector_id) is not str or collector_id not in self._sources:
                raise EvidenceError("Planned artifact has an unknown collector")
            if type(size) is not int or not 0 <= size <= MAX_ARTIFACT_BYTES:
                raise EvidenceError("Planned artifact size exceeds its limit")
            raw_size += size
            if raw_size > MAX_RAW_BYTES:
                raise EvidenceError("Raw evidence would exceed its size limit")
            catalog[name] = ArtifactRecord(name, collector_id, size, "")

        index = self._index.fork(catalog)
        event_size = self._event_size
        for event in events:
            if type(event) is not Event:
                raise EvidenceError("Expected a validated normalized event")
            index.check(event)
            line_size = len(event.canonical_json()) + 1
            event_size += line_size
            if line_size > MAX_EVENT_BYTES or event_size > MAX_EVENT_LOG_BYTES:
                raise EvidenceError("Normalized evidence would exceed its size limit")
            index.record(event)

    def add_artifact(self, name: str, collector_id: str, source: BinaryIO) -> ArtifactRecord:
        """Persist bounded raw bytes before recording events that reference them."""
        self._require_pending()
        path = _raw_path(self._path, name)
        if name in self._artifacts or collector_id not in self._sources or len(self._artifacts) >= MAX_ARTIFACTS:
            raise EvidenceError("Duplicate artifact, unknown collector, or artifact count limit reached")
        limit = min(MAX_ARTIFACT_BYTES, MAX_RAW_BYTES - self._raw_size)
        checksum = sha256()
        size = 0
        created = False
        try:
            with path.open("xb") as destination:
                created = True
                while True:
                    requested = min(_CHUNK_BYTES, limit + 1 - size)
                    chunk = source.read(requested)
                    if not isinstance(chunk, bytes) or len(chunk) > requested:
                        raise EvidenceError("Artifact input must be a bounded binary stream")
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > limit:
                        raise EvidenceError("Raw evidence exceeds its size limit")
                    destination.write(chunk)
                    checksum.update(chunk)
                destination.flush()
                os.fsync(destination.fileno())
        except Exception as exc:
            if created:
                try:
                    path.unlink()
                except OSError as cleanup_error:
                    self._write_failed = True
                    raise EvidenceError("Could not roll back the uncommitted artifact write") from cleanup_error
            if isinstance(exc, OSError):
                raise EvidenceError("Raw artifact could not be written") from exc
            raise
        record = ArtifactRecord(name, collector_id, size, checksum.hexdigest())
        try:
            ledger = self._path / f"artifact-{name}.json"
            staged = ledger.with_suffix(".pending")
            _write_new(staged, canonical_json(record.to_dict()) + b"\n")
            os.replace(staged, ledger)
            _sync_directory(self._path)
        except OSError as exc:
            self._write_failed = True
            raise EvidenceError("Raw artifact was retained but its index could not be durably published") from exc
        self._artifacts[name] = record
        self._raw_size += size
        return record

    def add_event(self, value: object) -> Event:
        """Validate a v1 event mapping and append it to the event log."""
        self._require_pending()
        try:
            event = Event.from_mapping(value)
        except ValueError as exc:
            raise EvidenceError("Invalid normalized event") from exc
        self._index.check(event)
        line = event.canonical_json() + b"\n"
        if (
            len(line) > MAX_EVENT_BYTES
            or self._event_count >= MAX_EVENTS
            or self._event_size + len(line) > MAX_EVENT_LOG_BYTES
        ):
            raise EvidenceError("Normalized evidence exceeds its limit")
        try:
            with (self._path / _EVENT_FILE).open("ab") as stream:
                stream.write(line)
        except OSError as exc:
            self._write_failed = True
            raise EvidenceError("Normalized event could not be written") from exc
        self._index.record(event)
        self._event_count += 1
        self._event_size += len(line)
        self._event_digest.update(line)
        return event

    def seal(
        self,
        *,
        ended_at: str,
        outcome: str,
        exit_code: int | None,
        cleanup: str,
        coverage: list[dict[str, object]],
        limitations: list[str],
    ) -> EvidenceManifest:
        """Publish the manifest after validating events, coverage, and artifact integrity."""
        self._require_pending()
        manifest = EvidenceManifest.from_mapping({
            "schema_version": 1,
            "run": self._run.to_dict(),
            "ended_at": ended_at,
            "outcome": outcome,
            "exit_code": exit_code,
            "cleanup": cleanup,
            "coverage": coverage,
            "limitations": limitations,
            "artifacts": [record.to_dict() for record in self._artifacts.values()],
            "events": {"count": self._event_count, "size_bytes": self._event_size, "sha256": self._event_digest.hexdigest()},
        })
        reader = EvidenceBundle(self._path, manifest)
        reader.verify()
        temporary = self._path / "manifest.pending"
        data = canonical_json(manifest.to_dict()) + b"\n"
        if len(data) > MAX_MANIFEST_BYTES:
            raise EvidenceError("Evidence manifest exceeds its size limit")
        try:
            with (self._path / _EVENT_FILE).open("rb+") as stream:
                os.fsync(stream.fileno())
            _write_new(temporary, data)
            os.replace(temporary, self._path / _MANIFEST_FILE)
            self._sealed = True
            _sync_directory(self._path)
        except OSError as exc:
            self._write_failed = True
            raise EvidenceError("Evidence manifest could not be durably published") from exc
        return manifest


class EvidenceBundle:
    """Read a sealed bundle from an operator-controlled directory."""

    def __init__(self, path: Path, manifest: EvidenceManifest) -> None:
        self._path = path
        self.manifest = manifest
        self._artifacts = {record.artifact_id: record for record in manifest.artifacts}

    @classmethod
    def open(cls, root: Path, run_id: str) -> EvidenceBundle:
        path = _directory(root, run_id, create=False)
        try:
            manifest = EvidenceManifest.from_mapping(_read_metadata(path / _MANIFEST_FILE))
        except EvidenceError as exc:
            if isinstance(exc.__cause__, FileNotFoundError):
                raise EvidenceError("Experiment evidence has no sealed manifest") from exc
            raise
        initial = RunMetadata.from_mapping(_read_metadata(path / "run.json"))
        if manifest.run.experiment_id != run_id or initial.experiment_id != run_id:
            raise EvidenceError("Evidence manifest belongs to a different experiment")
        if initial != manifest.run:
            raise EvidenceError("Sealed experiment metadata differs from its initial record")
        return cls(path, manifest)

    def events(self) -> tuple[Event, ...]:
        with _read_regular(self._path / _EVENT_FILE, self.manifest.events.size_bytes) as stream:
            events = self._read_verified_events(stream)
        if self.manifest.run.fixture_id == WINDOWS_FIXTURE:
            from .windows_bundle import verify_windows_records

            records = {}
            for name, record in self._artifacts.items():
                with self.open_artifact(name) as source:
                    records[name] = source.read(record.size_bytes + 1)
            verify_windows_records(self.manifest, events, records)
        return events

    def _read_verified_events(self, source: BinaryIO) -> tuple[Event, ...]:
        """Parse only the bounded bytes used to verify the complete event log."""
        record = self.manifest.events
        stream = BytesIO(_verify_file_content(source, record, length=record.size_bytes))
        index = _EventIndex(self.manifest.run, self._artifacts)
        coverage = {(record.collector_id, record.event_type.value): record for record in self.manifest.coverage}
        events: list[Event] = []
        while line := stream.readline(MAX_EVENT_BYTES + 1):
            if len(line) > MAX_EVENT_BYTES or not line.endswith(b"\n") or len(events) >= self.manifest.event_count:
                raise EvidenceError("Invalid normalized event framing or count")
            try:
                event = Event.from_mapping(decode_json_object(line))
            except ValueError as exc:
                raise EvidenceError("Invalid normalized event in bundle") from exc
            index.check(event)
            _check_coverage(event, coverage)
            if (
                self.manifest.outcome is Outcome.COMPLETED
                and isinstance(event.payload, FixtureExit)
                and event.payload.exit_code != self.manifest.exit_code
            ):
                raise EvidenceError("Fixture exit evidence contradicts the completed run outcome")
            index.record(event)
            events.append(event)
        if len(events) != self.manifest.event_count:
            raise EvidenceError("Normalized event count does not match the manifest")
        return tuple(events)

    def verify(self) -> tuple[Event, ...]:
        events = self.events()
        if self.manifest.run.fixture_id == WINDOWS_FIXTURE:
            return events
        if (
            self.manifest.run.fixture_id == "application-guest"
            or "application-trace" in dict(self.manifest.run.collectors)
            or {"application-console", "application-receipt", "application-plan"}.intersection(self._artifacts)
        ):
            from .application_trace import verify_application_trace

            verify_application_trace(self, events)
            return events
        for name, record in self._artifacts.items():
            _verify_file(_raw_path(self._path, name), record)
        return events

    @contextmanager
    def open_artifact(self, name: str) -> Iterator[BinaryIO]:
        """Return a read-only snapshot of the bytes that matched the artifact digest."""
        record = self._artifacts.get(artifact_id(name))
        if record is None:
            raise EvidenceError("Raw evidence artifact is absent from the manifest")
        with _read_regular(_raw_path(self._path, name), record.size_bytes) as source:
            data = _verify_file_content(source, record, length=record.size_bytes)
        with _ArtifactSnapshot(data) as stream:
            yield stream

    def inspect(self, reference: RawReference) -> bytes:
        """Read the original bytes at a bounded, verified event locator."""
        try:
            reference = RawReference.from_mapping(reference.to_dict())
        except ValueError as exc:
            raise EvidenceError("Invalid raw evidence locator") from exc
        record = self._artifacts.get(reference.artifact_id)
        if record is None or reference.offset + reference.length > record.size_bytes or reference.length > MAX_EVENT_BYTES:
            raise EvidenceError("Raw evidence locator exceeds the artifact or inspection limit")
        with _read_regular(_raw_path(self._path, reference.artifact_id), record.size_bytes) as stream:
            return _verify_file_content(stream, record, offset=reference.offset, length=reference.length)


@dataclass(frozen=True, slots=True)
class PendingEvidence:
    """Verified staged raw artifacts, before any terminal evidence decision."""

    run: RunMetadata
    artifacts: tuple[ArtifactRecord, ...]
    unindexed_raw_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "sealed": False,
            "run": self.run.to_dict(),
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
            "unindexed_raw_ids": list(self.unindexed_raw_ids),
        }


def inspect_pending(root: Path, run_id: str) -> PendingEvidence:
    """Verify committed raw sidecars while leaving any unresolved files untouched."""
    path = _directory(root, run_id, create=False)
    _require_unsealed(path)
    run = RunMetadata.from_mapping(_read_metadata(path / "run.json"))
    if run.experiment_id != run_id:
        raise EvidenceError("Initial metadata belongs to a different experiment")
    sources = dict(run.collectors)
    artifacts: dict[str, ArtifactRecord] = {}
    raw_ids: set[str] = set()
    try:
        with os.scandir(path) as entries:
            for index, entry in enumerate(entries):
                if index >= _MAX_PENDING_FILES:
                    raise EvidenceError("Pending evidence directory has too many entries")
                if not entry.name.startswith("artifact-"):
                    continue
                if entry.name.endswith(".raw"):
                    raw_ids.add(artifact_id(entry.name.removeprefix("artifact-").removesuffix(".raw")))
                if entry.name.endswith(".json"):
                    name = artifact_id(entry.name.removeprefix("artifact-").removesuffix(".json"))
                    record = ArtifactRecord.from_mapping(_read_metadata(Path(entry.path), _MAX_ARTIFACT_INDEX_BYTES))
                    if record.artifact_id != name or record.collector_id not in sources:
                        raise EvidenceError("Pending artifact index does not match its file or collector")
                    artifacts[name] = record
    except OSError as exc:
        raise EvidenceError("Could not inspect the pending evidence directory") from exc
    if len(artifacts) > MAX_ARTIFACTS or sum(record.size_bytes for record in artifacts.values()) > MAX_RAW_BYTES:
        raise EvidenceError("Pending raw evidence exceeds the bundle limit")
    for name, record in artifacts.items():
        _verify_file(_raw_path(path, name), record)
    _require_unsealed(path)
    return PendingEvidence(
        run, tuple(artifacts[name] for name in sorted(artifacts)), tuple(sorted(raw_ids - artifacts.keys()))
    )


def _require_unsealed(path: Path) -> None:
    try:
        (path / _MANIFEST_FILE).lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise EvidenceError("Could not determine whether evidence is sealed") from exc
    raise EvidenceError("Experiment already has a sealed manifest")


def _read_metadata(path: Path, maximum: int = MAX_MANIFEST_BYTES) -> dict[str, object]:
    with _read_regular(path, maximum) as stream:
        payload = stream.read(maximum + 1)
    if len(payload) > maximum:
        raise EvidenceError("Evidence metadata exceeds its size limit")
    return _decode_metadata(payload)


def _decode_metadata(payload: bytes) -> dict[str, object]:
    try:
        return decode_json_object(payload)
    except ConfigurationError as exc:
        raise EvidenceError("Invalid evidence metadata JSON") from exc
