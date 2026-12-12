# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage and publish terminal evidence for the pinned Blackout smoke fixture."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from .blackout_profile import (
    BLACKOUT_FIXTURE_DIGESTS, BLACKOUT_QUIET_FIXTURE_ID, BLACKOUT_SMOKE_FIXTURE_ID, BLACKOUT_SMOKE_FIXTURE_SHA256,
    QUIET_RECEIPT,
)
from .collection import (
    FIXTURE_STDOUT_COLLECTOR,
    QUIET_TRACE_COLLECTOR,
    SMOKE_CONSOLE_COLLECTOR,
    SMOKE_TRACE_COLLECTOR,
    SMOKE_WAIT_COLLECTOR,
    ingest_blackout_smoke_console,
    ingest_blackout_smoke_trace,
    ingest_blackout_smoke_wait,
    ingest_fixture_stdout,
    ingest_qemu_resource_capture,
)
from .config import decode_json_object
from .console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from .controller import Budget, CleanupStatus, EvidenceStatus, RunRecord, RunSpec, TerminalLifecycleRow
from .controller_lifecycle_evidence import (
    CONTROLLER_LIFECYCLE_COLLECTOR, check_controller_lifecycle_finish, encode_controller_lifecycle,
    normalize_controller_lifecycle,
)
from .events import Collector, Event, EventType, ObservationTime
from .evidence import EvidenceBundle, EvidenceWriter, _read_regular, _sync_directory
from .evidence_manifest import (
    CoverageRecord, CoverageStatus, EvidenceError, RunMetadata, canonical_json, experiment_id, validate_replay_source_manifest,
)
from .fixture_receipts import FixtureReceiptReport, ReceiptStatus, decode_fixture_receipts
from .managed_evidence import PUBLICATION_DIRECTORY, publish_managed_bundle
from .qemu_resource_capture import (
    MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_COLLECTOR, QemuResourceCaptureError,
    normalize_qemu_resource_capture,
)
from .quiet_blackout_trace import normalize_quiet_trace
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES, SmokeCapture, Stream, decode_smoke_capture
from .smoke_trace import SmokeTraceReport, TraceStatus, normalize_smoke_trace
from .smoke_wait import SmokeWait, SmokeWaitError, WaitOutcome, decode_smoke_wait
from .worlds import WorldPlan, validate_world


FIXTURE_SHA256 = BLACKOUT_SMOKE_FIXTURE_SHA256
_DIGEST = re.compile(r"[0-9a-f]{64}")
_SNAPSHOT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_MAX_RESERVATION_BYTES = 8192
_MAX_CAPTURE_HEADER = 1024
_CONSOLE_ID = "smoke-console"
_RESOURCE_ID = QEMU_RESOURCE_COLLECTOR.id
_LIFECYCLE_ID = CONTROLLER_LIFECYCLE_COLLECTOR.id
_CAPTURE_PREFIX_LIMITATION = "The retained console is a bounded prefix or has incomplete supervisor framing."
_EXIT_UNVERIFIED_LIMITATION = "Trace, fixture stdout and supervisor wait did not establish an agreed fixture exit."
_INTERRUPTED_LIMITATION = "Collection was interrupted or finalized during recovery."
_LIFECYCLE_CAPTURE_LIMITATION = "Controller lifecycle rows describe recorded phase entries and controller errors."
_LIFECYCLE_UNAVAILABLE_LIMITATION = "The controller lifecycle export exceeded its capture bounds."
_QUIET_TRACE_LIMITATION = "Quiet file coverage applies to reviewed mutation calls during the traced guest process lifetime."
_STREAM_IDS = {Stream.STDOUT: "fixture-stdout", Stream.TRACE: "smoke-trace", Stream.WAIT: "smoke-wait"}
SMOKE_COLLECTORS = (SMOKE_CONSOLE_COLLECTOR, FIXTURE_STDOUT_COLLECTOR, SMOKE_TRACE_COLLECTOR, SMOKE_WAIT_COLLECTOR)
SMOKE_RESOURCE_COLLECTORS = (*SMOKE_COLLECTORS, QEMU_RESOURCE_COLLECTOR)
_QUIET_COLLECTORS = (SMOKE_CONSOLE_COLLECTOR, FIXTURE_STDOUT_COLLECTOR, QUIET_TRACE_COLLECTOR, SMOKE_WAIT_COLLECTOR)
_REQUIRED_KINDS = (
    EventType.PROCESS_START, EventType.PROCESS_EXIT,
    EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE,
)
SMOKE_REQUIRED_COVERAGE = tuple((SMOKE_TRACE_COLLECTOR.id, kind) for kind in _REQUIRED_KINDS)
_QUIET_REQUIRED_COVERAGE = tuple((QUIET_TRACE_COLLECTOR.id, kind) for kind in _REQUIRED_KINDS)


def _collector_rosters(core: tuple[Collector, ...]) -> dict[tuple[bool, bool], tuple[Collector, ...]]:
    # Keys select resource capture and controller lifecycle capture, respectively.
    return {
        (False, False): core,
        (True, False): (*core, QEMU_RESOURCE_COLLECTOR),
        (False, True): (*core, CONTROLLER_LIFECYCLE_COLLECTOR),
        (True, True): (*core, QEMU_RESOURCE_COLLECTOR, CONTROLLER_LIFECYCLE_COLLECTOR),
    }


_FIXTURE_ROSTERS = {
    BLACKOUT_SMOKE_FIXTURE_ID: _collector_rosters(SMOKE_COLLECTORS),
    BLACKOUT_QUIET_FIXTURE_ID: _collector_rosters(_QUIET_COLLECTORS),
}
_COLLECTOR_PROFILES = {
    fixture_id: {
        tuple(sorted((collector.id, collector.version) for collector in roster)): policy
        for policy, roster in rosters.items()
    }
    for fixture_id, rosters in _FIXTURE_ROSTERS.items()
}
SMOKE_COLLECTOR_PROFILES = _COLLECTOR_PROFILES[BLACKOUT_SMOKE_FIXTURE_ID]


def smoke_collector_profiles(fixture_id: str) -> dict[tuple[tuple[str, str], ...], tuple[bool, bool]]:
    """Return the exact supported collector rosters for the selected Blackout fixture."""
    return _COLLECTOR_PROFILES[fixture_id]


def smoke_required_coverage(fixture_id: str) -> tuple[tuple[str, EventType], ...]:
    """Return the required process and file scopes for one reviewed fixture."""
    if fixture_id == BLACKOUT_QUIET_FIXTURE_ID:
        return _QUIET_REQUIRED_COVERAGE
    if fixture_id == BLACKOUT_SMOKE_FIXTURE_ID:
        return SMOKE_REQUIRED_COVERAGE
    raise ValueError("Unsupported Blackout fixture")


class SmokeEvidenceError(EvidenceError):
    """A reservation, staged capture, or terminal record failed a provenance check."""


class SmokeResourceWriteError(SmokeEvidenceError):
    """An optional resource snapshot could not be written or synced."""


@dataclass(frozen=True, slots=True)
class SmokeEvidenceObservation:
    exit_code: int | None
    evidence_status: EvidenceStatus
    coverage: tuple[CoverageRecord, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Reservation:
    run_id: str
    spec: RunSpec
    world: WorldPlan
    lab_binding_sha256: str
    vm_uuid: str
    snapshot_name: str
    baseline_sha256: str
    replay_of: str | None
    replay_source_manifest_sha256: str | None
    resource_capture: bool
    lifecycle_capture: bool

    def initial(self) -> dict[str, object]:
        collectors = _FIXTURE_ROSTERS[self.spec.fixture_id][self.resource_capture, self.lifecycle_capture]
        initial: dict[str, object] = {
            "experiment_id": self.run_id,
            "fixture": {"id": self.spec.fixture_id, "sha256": self.spec.fixture_sha256},
            "world": self.world.settings(),
            "world_sha256": self.world.sha256,
            "lab": {
                "binding_sha256": self.lab_binding_sha256, "vm_uuid": self.vm_uuid,
                "snapshot_name": self.snapshot_name, "baseline_sha256": self.baseline_sha256,
            },
            "collectors": [collector.to_dict() for collector in collectors],
            "required_coverage": [
                {"collector_id": collector, "event_type": kind.value}
                for collector, kind in smoke_required_coverage(self.spec.fixture_id)
            ],
            "replay_of": self.replay_of,
        }
        if self.replay_source_manifest_sha256 is not None:
            initial["replay_source_manifest_sha256"] = self.replay_source_manifest_sha256
        return initial

    def encoded(self) -> bytes:
        return canonical_json({"schema_version": 1, **self.initial()}) + b"\n"


def _make_reservation(
    run_id: str, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str,
    vm_uuid: str, snapshot_name: str, baseline_sha256: str, replay_of: str | None, *,
    replay_source_manifest_sha256: str | None, resource_capture: bool, lifecycle_capture: bool,
) -> _Reservation:
    run_id = experiment_id(run_id)
    if not isinstance(spec, RunSpec) or not isinstance(world, WorldPlan):
        raise SmokeEvidenceError("Smoke evidence needs the reviewed controller and world plans")
    if not isinstance(world.canonical_json, bytes) or not 0 < len(world.canonical_json) <= _MAX_RESERVATION_BYTES:
        raise SmokeEvidenceError("The smoke world plan exceeds the reservation limit")
    try:
        resolved = validate_world(world.settings())
    except (ValueError, RecursionError) as exc:
        raise SmokeEvidenceError("The smoke world plan is invalid") from exc
    if (
        spec.fixture_sha256 != BLACKOUT_FIXTURE_DIGESTS.get(spec.fixture_id)
        or resolved != world or world.settings()["name"] != "blackout"
        or spec.world_sha256 != world.sha256 or spec.timeout_seconds != world.timeout_seconds
    ):
        raise SmokeEvidenceError("Smoke evidence requires the pinned fixture and effective Blackout world")
    if not all(isinstance(value, str) and _DIGEST.fullmatch(value) for value in (lab_binding_sha256, baseline_sha256)):
        raise SmokeEvidenceError("Smoke evidence requires reviewed lab and baseline digests")
    if not isinstance(snapshot_name, str) or not _SNAPSHOT.fullmatch(snapshot_name):
        raise SmokeEvidenceError("Smoke evidence requires an enrolled snapshot name")
    try:
        if not isinstance(vm_uuid, str) or str(UUID(vm_uuid)) != vm_uuid or UUID(vm_uuid).int == 0:
            raise ValueError
    except ValueError as exc:
        raise SmokeEvidenceError("Smoke evidence requires a canonical lab VM UUID") from exc
    if replay_of is not None and experiment_id(replay_of) == run_id:
        raise SmokeEvidenceError("A smoke run cannot replay itself")
    try:
        validate_replay_source_manifest(replay_of, replay_source_manifest_sha256)
    except EvidenceError as exc:
        raise SmokeEvidenceError(str(exc)) from exc
    if type(resource_capture) is not bool or type(lifecycle_capture) is not bool:
        raise SmokeEvidenceError("Smoke capture policies must use explicit Boolean values")
    return _Reservation(
        run_id, spec, resolved, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of,
        replay_source_manifest_sha256, resource_capture, lifecycle_capture,
    )


def _decode_reservation(payload: bytes) -> _Reservation:
    try:
        saved = decode_json_object(payload)
        world = validate_world(saved["world"])
        fixture, lab = saved["fixture"], saved["lab"]
        spec = RunSpec(fixture["id"], fixture["sha256"], saved["world_sha256"], world.timeout_seconds)
        collectors = saved["collectors"]
        rosters = _FIXTURE_ROSTERS.get(spec.fixture_id, {})
        profile = next((flags for flags, roster in rosters.items()
                        if collectors == [collector.to_dict() for collector in roster]), None)
        if profile is None:
            raise SmokeEvidenceError("Smoke reservation has an unsupported collector list")
        resource_capture, lifecycle_capture = profile
        reservation = _make_reservation(
            saved["experiment_id"], spec, world, lab["binding_sha256"], lab["vm_uuid"],
            lab["snapshot_name"], lab["baseline_sha256"], saved["replay_of"],
            replay_source_manifest_sha256=saved.get("replay_source_manifest_sha256"),
            resource_capture=resource_capture, lifecycle_capture=lifecycle_capture,
        )
        if payload != reservation.encoded():
            raise SmokeEvidenceError("Smoke reservation differs from its canonical enrollment")
        return reservation
    except SmokeEvidenceError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise SmokeEvidenceError("Smoke reservation is invalid") from exc


def _present(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise SmokeEvidenceError("Could not inspect a smoke evidence path") from exc
    return True


def _directory(path: Path, *, create: bool) -> Path:
    try:
        if create:
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                pass
            else:
                _sync_directory(path.parent)
        if not stat.S_ISDIR(path.lstat().st_mode) or path.is_junction() or path.resolve(strict=True) != path:
            raise SmokeEvidenceError("Smoke evidence directories must be private unlinked paths")
    except (OSError, RuntimeError) as exc:
        raise SmokeEvidenceError("Smoke evidence directory is unavailable") from exc
    return path


def _bounded_file(path: Path, limit: int) -> bytes:
    with _read_regular(path, limit) as stream:
        payload = stream.read(limit + 1)
    if len(payload) > limit:
        raise SmokeEvidenceError("Smoke staging file exceeds its bound")
    return payload


def _pending_stage_info(path: Path, maximum: int) -> os.stat_result:
    parent = path.parent.lstat()
    info = path.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
        or (info.st_dev, info.st_uid) != (parent.st_dev, parent.st_uid) or not 0 <= info.st_size <= maximum
        or (os.name == "posix" and stat.S_IMODE(info.st_mode) != 0o600)
    ):
        raise SmokeEvidenceError("The pending smoke staging file is outside its protected derivative slot")
    return info


def _pending_stage_snapshot(info: os.stat_result, *, path_check: bool = False) -> tuple[int, ...]:
    identity = (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink, info.st_size)
    # Windows path and handle timestamps can differ for the same inode, and
    # closing a writing handle can publish new timestamps. Compare those times
    # only within one open descriptor, and verify bytes again before rename.
    if path_check and os.name == "nt":
        return identity
    return (*identity, info.st_mtime_ns, info.st_ctime_ns)


def _recover_pending_stage(path: Path, payload: bytes, maximum: int) -> os.stat_result | None:
    """Reopen the fixed derivative left by a previous process before commit."""
    original = _pending_stage_info(path, maximum)
    path_snapshot = _pending_stage_snapshot(original, path_check=True)
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb+") as stream:
        opened = os.fstat(stream.fileno())
        if _pending_stage_snapshot(opened, path_check=True) != path_snapshot:
            raise SmokeEvidenceError("The pending smoke staging file changed while opening")
        before = _pending_stage_snapshot(opened)
        matches = stream.read(maximum + 1) == payload
        if matches:
            os.fsync(stream.fileno())
        if (
            _pending_stage_snapshot(os.fstat(stream.fileno())) != before
            or _pending_stage_snapshot(_pending_stage_info(path, maximum), path_check=True) != path_snapshot
        ):
            raise SmokeEvidenceError("The pending smoke staging file changed during verification")
    if matches:
        return original
    _discard_resource_pending(path, original)
    return None


def _clear_uncommitted_reservation(directory: Path, maximum: int) -> None:
    """Retire an uncommitted reservation derivative from a verified empty run."""
    pending = directory / ".reservation.json.pending"
    try:
        if _present(pending):
            _discard_resource_pending(pending, _pending_stage_info(pending, maximum))
        _sync_directory(directory)
    except OSError as exc:
        raise SmokeEvidenceError("Could not safely clear the uncommitted smoke reservation") from exc


def _commit_once(path: Path, payload: bytes, maximum: int) -> None:
    if len(payload) > maximum:
        raise SmokeEvidenceError("Smoke staging payload exceeds its bound")
    temporary = path.with_name(f".{path.name}.pending")
    created = None
    try:
        if _present(path):
            if _bounded_file(path, maximum) != payload:
                raise SmokeEvidenceError("Existing smoke staging data differs from the supplied data")
            _sync_directory(path.parent)
            return

        ready = _recover_pending_stage(temporary, payload, maximum) if _present(temporary) else None
        if ready is None:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(temporary, flags, mode=0o600), "wb") as stream:
                created = os.fstat(stream.fileno())
                if os.name == "posix":
                    os.fchmod(stream.fileno(), 0o600)
                if stream.write(payload) != len(payload):
                    raise OSError("The smoke staging write was incomplete")
                stream.flush()
                os.fsync(stream.fileno())
            # Windows may only publish the updated write time when the handle closes.
            ready = _pending_stage_info(temporary, maximum)
            if (ready.st_dev, ready.st_ino) != (created.st_dev, created.st_ino):
                raise SmokeEvidenceError("The pending smoke staging file changed while writing")
        if ready.st_size != len(payload) or _bounded_file(temporary, maximum) != payload:
            raise SmokeEvidenceError("The pending smoke staging bytes differ from the supplied data")
        if _pending_stage_snapshot(_pending_stage_info(temporary, maximum), path_check=True) != _pending_stage_snapshot(
            ready, path_check=True,
        ):
            raise SmokeEvidenceError("The pending smoke staging file changed before commit")
        if _present(path):
            raise SmokeEvidenceError("Smoke staging destination appeared before commit")
        # The controller holds the exclusive lab lease on this private spool.
        os.rename(temporary, path)
        created = None
        _sync_directory(path.parent)
    except (OSError, EvidenceError) as exc:
        if created is not None:
            try:
                _discard_resource_pending(temporary, created)
            except (OSError, SmokeEvidenceError) as cleanup:
                raise SmokeEvidenceError("Could not safely remove the failed smoke staging file") from cleanup
        if isinstance(exc, EvidenceError):
            raise
        raise SmokeEvidenceError("Could not durably stage smoke evidence") from exc


def _discard_resource_pending(path: Path, opened: os.stat_result | None) -> None:
    try:
        current = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1 or (
        opened is not None and (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
    ):
        raise SmokeEvidenceError("Pending smoke resource file changed during staging")
    path.unlink()


def _replace_resources(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}-{uuid4().hex}.pending")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    created = False
    opened = None
    try:
        fd = os.open(temporary, flags, mode=0o600)
        created = True
        with os.fdopen(fd, "wb") as stream:
            opened = os.fstat(stream.fileno())
            if stream.write(payload) != len(payload):
                raise OSError("The smoke resource snapshot write was incomplete")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _sync_directory(path.parent)
    except OSError as exc:
        if created:
            try:
                _discard_resource_pending(temporary, opened)
            except OSError as cleanup:
                raise SmokeEvidenceError("Could not remove the pending smoke resource file") from cleanup
        elif isinstance(exc, FileExistsError):
            raise SmokeEvidenceError("Pending smoke resource filename already exists") from exc
        raise SmokeResourceWriteError("Could not durably stage smoke resource evidence") from exc


@dataclass(frozen=True, slots=True)
class _StagedCapture:
    capture: ConsoleCaptureResult
    interrupted: bool

    def encoded(self) -> bytes:
        result = self.capture
        if (
            type(self.interrupted) is not bool or not isinstance(result, ConsoleCaptureResult)
            or not isinstance(result.data, bytes) or len(result.data) > MAX_SMOKE_CONSOLE_BYTES
            or not isinstance(result.end, CaptureEnd) or not isinstance(result.identity, LogIdentity)
            or type(result.size_bytes) is not int or not len(result.data) <= result.size_bytes < 2**63
            or (result.end is CaptureEnd.OVERFLOW) != (len(result.data) < result.size_bytes)
        ):
            raise SmokeEvidenceError("Smoke console capture has inconsistent extent or provenance")
        header = canonical_json({
            "schema_version": 1, "end": result.end.value, "size_bytes": result.size_bytes,
            "device": result.identity.device, "inode": result.identity.inode,
            "sha256": sha256(result.data).hexdigest(), "interrupted": self.interrupted,
        })
        if len(header) >= _MAX_CAPTURE_HEADER:
            raise SmokeEvidenceError("Smoke capture metadata exceeds its bound")
        return header + b"\n" + result.data

    @classmethod
    def decode(cls, payload: bytes) -> _StagedCapture:
        boundary = payload.find(b"\n", 0, _MAX_CAPTURE_HEADER)
        if boundary < 0:
            raise SmokeEvidenceError("Smoke capture has no bounded staging header")
        try:
            data = decode_json_object(payload[:boundary])
            capture = ConsoleCaptureResult(
                payload[boundary + 1:], CaptureEnd(data["end"]), data["size_bytes"],
                LogIdentity(data["device"], data["inode"]),
            )
            staged = cls(capture, data["interrupted"])
            if staged.encoded() != payload:
                raise SmokeEvidenceError("Smoke capture does not match its staging header and digest")
            return staged
        except SmokeEvidenceError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise SmokeEvidenceError("Smoke capture staging data is invalid") from exc


@dataclass(frozen=True, slots=True)
class _StagedResources:
    capture: bytes = field(repr=False)
    events: tuple[Event, ...]

    @classmethod
    def decode(
        cls, capture: bytes, run_id: str, *, expected_generation: tuple[int, int] | None = None,
    ) -> _StagedResources:
        try:
            events = normalize_qemu_resource_capture(
                capture, experiment_id=run_id, artifact_id=_RESOURCE_ID, expected_generation=expected_generation,
            )
        except QemuResourceCaptureError as exc:
            raise SmokeEvidenceError("Smoke resource capture failed its run or format checks") from exc
        return cls(capture, events)


def _sample_coverage(events: tuple[Event, ...]) -> CoverageRecord:
    """Bound the positive QEMU observations without claiming continuous coverage."""
    if not events:
        return CoverageRecord(_RESOURCE_ID, EventType.RESOURCE_SAMPLE, CoverageStatus.UNAVAILABLE, None, None, None)
    first, last = events[0].observed_at, events[-1].observed_at
    return CoverageRecord(
        _RESOURCE_ID, EventType.RESOURCE_SAMPLE, CoverageStatus.PARTIAL,
        first, replace(last, timestamp=int(last.timestamp) + 1), _RESOURCE_ID,
    )


def _stage_resource_prefix(
    directory: Path, published: Path, staged: _StagedResources, previous: _StagedResources | None,
) -> None:
    path = directory / "resources.stage"
    if previous is not None:
        if previous.capture == staged.capture:
            try:
                _sync_directory(directory)
            except OSError as exc:
                raise SmokeResourceWriteError("Could not durably stage smoke resource evidence") from exc
            return
        # The snapshot header's count grows. Preserve every byte of each
        # earlier record, including its timestamp and counter units.
        start = staged.events[0].raw_ref.offset
        previous_start = previous.events[0].raw_ref.offset
        if len(staged.events) <= len(previous.events) or not staged.capture[start:].startswith(
            previous.capture[previous_start:]
        ):
            raise SmokeEvidenceError("Smoke resource capture must preserve all earlier framed samples")
    if _present(published):
        raise SmokeEvidenceError("Smoke resource capture cannot change a published experiment")
    _replace_resources(path, staged.capture)


@dataclass(frozen=True, slots=True)
class _LifecycleCapture:
    raw: bytes = field(repr=False)
    events: tuple[Event, ...]


@dataclass(frozen=True, slots=True)
class _Assessment:
    observation: SmokeEvidenceObservation
    trace: SmokeTraceReport | None
    streams: dict[Stream, bytes]
    resources: _StagedResources | None
    lifecycle: _LifecycleCapture | None = None


@dataclass(frozen=True, slots=True)
class _SmokeConsoleObservation:
    capture: SmokeCapture
    streams: dict[Stream, bytes]
    fixture: FixtureReceiptReport | None
    trace: SmokeTraceReport | None
    wait: SmokeWait | None
    exit_code: int | None

    @property
    def invalid_wait(self) -> bool:
        return Stream.WAIT in self.streams and self.wait is None


def _read_smoke_console(
    data: bytes, run_id: str, *, fixture_id: str = BLACKOUT_SMOKE_FIXTURE_ID,
) -> _SmokeConsoleObservation:
    """Reconstruct the pinned supervisor streams and check their exit agreement."""
    capture = decode_smoke_capture(data, artifact_id=_CONSOLE_ID)
    streams = {frame.stream: frame.data for frame in capture.frames if frame.data is not None}
    trace, fixture, wait = None, None, None
    quiet = fixture_id == BLACKOUT_QUIET_FIXTURE_ID
    if Stream.TRACE in streams:
        normalize = normalize_quiet_trace if quiet else normalize_smoke_trace
        trace = normalize(streams[Stream.TRACE], experiment_id=run_id, artifact_id=_STREAM_IDS[Stream.TRACE])
    if Stream.STDOUT in streams:
        fixture = decode_fixture_receipts(
            streams[Stream.STDOUT], fixture_id=fixture_id, artifact_id=_STREAM_IDS[Stream.STDOUT],
        )
    if Stream.WAIT in streams:
        try:
            wait = decode_smoke_wait(streams[Stream.WAIT])
        except SmokeWaitError:
            # The retained frame distinguishes a malformed wait from an omitted one.
            wait = None
    exit_code = None
    if (
        capture.problem is None and trace is not None and trace.root_exit_code in (0, 1)
        and fixture is not None and fixture.status is ReceiptStatus.COMPLETE
        and (not quiet or streams.get(Stream.STDOUT) == QUIET_RECEIPT)
        and wait is not None and wait.outcome is WaitOutcome.EXITED and wait.failure is None
        and wait.stderr == b"" and wait.stderr_omission is None
        and trace.root_exit_code == fixture.reported_exit_code == wait.returncode
    ):
        exit_code = trace.root_exit_code
    return _SmokeConsoleObservation(capture, streams, fixture, trace, wait, exit_code)


def _coverage(
    trace: SmokeTraceReport | None, credible: bool, limitations: list[str], *, fixture_id: str = BLACKOUT_SMOKE_FIXTURE_ID,
) -> tuple[tuple[CoverageRecord, ...], bool]:
    events = trace.events if trace else ()
    kinds = {event.event_type for event in events}
    times = [datetime.fromisoformat(str(event.observed_at.timestamp)) for event in events]
    comparable = bool(times) and times == sorted(times) and times[-1] < datetime.max.replace(tzinfo=times[-1].tzinfo)
    required = smoke_required_coverage(fixture_id)
    quiet = fixture_id == BLACKOUT_QUIET_FIXTURE_ID
    expected = {EventType.PROCESS_START, EventType.PROCESS_EXIT} if quiet else set(_REQUIRED_KINDS)
    sufficient = kinds == expected if quiet else expected <= kinds
    complete = credible and comparable and sufficient
    if events and not comparable:
        limitations.append("Trace clock order cannot support a scoped observation window.")
    window_start, window_end = None, None
    if comparable:
        window_start = events[0].observed_at
        last = events[-1].observed_at
        # Convert the final included microsecond to the exclusive bound of the same discrete trace interval.
        window_end = ObservationTime(last.clock_domain, last.basis, (times[-1] + timedelta(microseconds=1)).isoformat())
    observed_status = CoverageStatus.COMPLETE if complete else CoverageStatus.PARTIAL
    covered = set(_REQUIRED_KINDS) if complete else kinds
    return tuple(
        CoverageRecord(
            collector_id, kind,
            observed_status if kind in covered else CoverageStatus.UNAVAILABLE,
            window_start if kind in covered else None, window_end if kind in covered else None,
            _STREAM_IDS[Stream.TRACE] if kind in covered else None,
        )
        for collector_id, kind in required if kind not in covered or comparable
    ), complete


def _assess(
    reservation: _Reservation, staged: _StagedCapture | None, resources: _StagedResources | None, *, interrupted: bool,
) -> _Assessment:
    limitations = ["Coverage applies to supported strace records from the pinned guest, using the guest clock."]
    streams: dict[Stream, bytes] = {}
    trace, exit_code = None, None
    fixture_id = reservation.spec.fixture_id
    if fixture_id == BLACKOUT_QUIET_FIXTURE_ID:
        limitations.append(_QUIET_TRACE_LIMITATION)
    if staged is None:
        limitations.append("No console capture was committed for this experiment.")
    else:
        interrupted = interrupted or staged.interrupted
        result = staged.capture
        console = _read_smoke_console(result.data, reservation.run_id, fixture_id=fixture_id)
        streams, trace = console.streams, console.trace
        if console.capture.problem is None and result.end is CaptureEnd.EOF:
            exit_code = console.exit_code
        else:
            limitations.append(_CAPTURE_PREFIX_LIMITATION)
        if console.invalid_wait:
            limitations.append("The supervisor wait receipt failed its format checks.")
    if exit_code is None:
        limitations.append(_EXIT_UNVERIFIED_LIMITATION)
    if interrupted:
        limitations.append(_INTERRUPTED_LIMITATION)
    credible = exit_code is not None and trace is not None and trace.status is TraceStatus.OBSERVED and not interrupted
    coverage, complete = _coverage(trace, credible, limitations, fixture_id=fixture_id)
    if reservation.resource_capture:
        limitations.append("Host QEMU resource evidence consists of discrete cumulative CPU and approximate RSS samples.")
        coverage += (_sample_coverage(resources.events if resources is not None else ()),)
    status = EvidenceStatus.UNAVAILABLE
    if complete:
        status = EvidenceStatus.COMPLETE
    elif (trace is not None and trace.events) or resources is not None:
        status = EvidenceStatus.PARTIAL
    return _Assessment(SmokeEvidenceObservation(exit_code, status, coverage, tuple(limitations)), trace, streams, resources)


def _include_lifecycle(
    assessment: _Assessment, raw: bytes | None, *, run_id: str, ended_at: str | None,
) -> _Assessment:
    observation = assessment.observation
    if raw is None:
        return replace(assessment, observation=replace(
            observation, limitations=(*observation.limitations, _LIFECYCLE_UNAVAILABLE_LIMITATION),
        ))
    capture = _LifecycleCapture(raw, normalize_controller_lifecycle(raw, run_id=run_id))
    check_controller_lifecycle_finish(capture.events, ended_at=ended_at)
    status = observation.evidence_status
    if status is EvidenceStatus.UNAVAILABLE:
        status = EvidenceStatus.PARTIAL
    return replace(assessment, lifecycle=capture, observation=replace(
        observation, evidence_status=status,
        limitations=(*observation.limitations, _LIFECYCLE_CAPTURE_LIMITATION),
    ))


def _published_sources(
    metadata: RunMetadata, assessment: _Assessment, staged: _StagedCapture | None,
) -> tuple[dict[str, tuple[str, bytes]], tuple[Event, ...]]:
    trace_collector = QUIET_TRACE_COLLECTOR if metadata.fixture_id == BLACKOUT_QUIET_FIXTURE_ID else SMOKE_TRACE_COLLECTOR
    collectors = {Stream.STDOUT: FIXTURE_STDOUT_COLLECTOR, Stream.TRACE: trace_collector,
                  Stream.WAIT: SMOKE_WAIT_COLLECTOR}
    artifacts = {
        _STREAM_IDS[stream]: (collectors[stream].id, data) for stream, data in assessment.streams.items()
    }
    events = assessment.trace.events if assessment.trace is not None else ()
    if staged is not None:
        artifacts[_CONSOLE_ID] = (SMOKE_CONSOLE_COLLECTOR.id, staged.capture.data)
    if assessment.resources is not None:
        artifacts[_RESOURCE_ID] = (QEMU_RESOURCE_COLLECTOR.id, assessment.resources.capture)
        events += assessment.resources.events
    if assessment.lifecycle is not None:
        artifacts[_LIFECYCLE_ID] = (_LIFECYCLE_ID, assessment.lifecycle.raw)
        events += assessment.lifecycle.events
    return artifacts, events


class SmokeEvidenceStore:
    """Keep durable source bytes under the caller's exclusive controller lease."""

    def __init__(
        self, root: Path, *, verify_root: Callable[[], None] | None = None,
        lifecycle_reader: Callable[[RunRecord, Callable[[], None]], tuple[TerminalLifecycleRow, ...] | None] | None = None,
    ) -> None:
        if lifecycle_reader is not None and not callable(lifecycle_reader):
            raise SmokeEvidenceError("Smoke lifecycle capture requires a controller journal reader")
        self._lifecycle_reader = lifecycle_reader
        self._verify_root = verify_root
        self._check_root()
        try:
            self._root = Path(root).resolve(strict=True)
            self._device = None if verify_root is None else self._root.lstat().st_dev
        except (OSError, RuntimeError) as exc:
            raise SmokeEvidenceError("A private evidence root directory is required") from exc
        if not self._root.is_dir():
            raise SmokeEvidenceError("A private evidence root directory is required")
        self._spool = self._root / ".blackout-smoke"

    def _check_root(self) -> None:
        if self._verify_root is not None:
            self._verify_root()

    def _stage_directory(self, path: Path, *, create: bool = False) -> Path:
        directory = _directory(path, create=create)
        if self._device is not None and directory.lstat().st_dev != self._device:
            raise SmokeEvidenceError("Smoke spool directories must be on the enrolled evidence filesystem")
        return directory

    def _run_directory(self, run_id: str, *, create: bool = False) -> Path:
        self._check_root()
        run_id = experiment_id(run_id)
        self._stage_directory(self._spool, create=create)
        return self._stage_directory(self._spool / run_id, create=create)

    def _reservation(self, run_id: str) -> tuple[Path, _Reservation]:
        directory = self._run_directory(run_id)
        reservation = _decode_reservation(_bounded_file(directory / "reservation.json", _MAX_RESERVATION_BYTES))
        if reservation.run_id != run_id:
            raise SmokeEvidenceError("Smoke reservation belongs to a different experiment")
        return directory, reservation

    def reserve(
        self, run_id: str, *, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str,
        vm_uuid: str, snapshot_name: str, baseline_sha256: str, replay_of: str | None = None,
        replay_source_manifest_sha256: str | None = None, resource_capture: bool = False, lifecycle_capture: bool = False,
    ) -> None:
        reservation = _make_reservation(
            run_id, spec, world, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of,
            replay_source_manifest_sha256=replay_source_manifest_sha256, resource_capture=resource_capture,
            lifecycle_capture=lifecycle_capture,
        )
        if reservation.lifecycle_capture and self._lifecycle_reader is None:
            raise SmokeEvidenceError("Smoke lifecycle capture requires a controller journal reader")
        directory = self._run_directory(run_id, create=True)
        _commit_once(directory / "reservation.json", reservation.encoded(), _MAX_RESERVATION_BYTES)

    def _capture(self, directory: Path) -> _StagedCapture | None:
        path = directory / "console.stage"
        if not _present(path):
            return None
        return _StagedCapture.decode(_bounded_file(path, MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER))

    def _resources(self, directory: Path, reservation: _Reservation) -> _StagedResources | None:
        path = directory / "resources.stage"
        if not _present(path):
            return None
        if not reservation.resource_capture:
            raise SmokeEvidenceError("Smoke reservation does not enroll resource capture")
        return _StagedResources.decode(
            _bounded_file(path, MAX_QEMU_RESOURCE_CAPTURE_BYTES), reservation.run_id,
        )

    def stage_resources(self, run_id: str, capture: bytes) -> None:
        """Commit an immutable prefix of the enrolled resource capture under the lab lease."""
        directory, reservation = self._reservation(run_id)
        if not reservation.resource_capture:
            raise SmokeEvidenceError("Smoke reservation does not enroll resource capture")
        staged = _StagedResources.decode(capture, run_id)
        previous = self._resources(directory, reservation)
        _stage_resource_prefix(directory, self._root / run_id, staged, previous)

    def stage_capture(
        self, run_id: str, capture: ConsoleCaptureResult, *, interrupted: bool = False
    ) -> SmokeEvidenceObservation:
        directory, reservation = self._reservation(run_id)
        staged = _StagedCapture(capture, interrupted)
        _commit_once(directory / "console.stage", staged.encoded(), MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER)
        return _assess(reservation, staged, self._resources(directory, reservation), interrupted=interrupted).observation

    def observation(self, run_id: str, *, interrupted: bool = False) -> SmokeEvidenceObservation:
        directory, reservation = self._reservation(run_id)
        return _assess(
            reservation, self._capture(directory), self._resources(directory, reservation), interrupted=interrupted,
        ).observation

    def has_capture(self, run_id: str) -> bool:
        """Confirm that the reservation has a durably staged and validated capture."""
        directory, _ = self._reservation(run_id)
        return self._capture(directory) is not None

    def publish_terminal(self, record: RunRecord, budget: Budget) -> Literal[EvidenceStatus.PARTIAL] | None:
        """Publish a reserved run under the controller's terminal publication budget."""
        budget.check()
        if record.run_id != budget.run_id:
            raise SmokeEvidenceError("Smoke terminal budget belongs to a different experiment")
        run_id = experiment_id(record.run_id)
        if not self._reserved(run_id):
            if (
                record.outcome is None or record.end_utc is None or record.cleanup is not CleanupStatus.VERIFIED
                or record.exit_code is not None or record.evidence is not EvidenceStatus.UNAVAILABLE
            ):
                raise SmokeEvidenceError("The terminal smoke observation has no durable reservation")
            if _present(self._spool) and _present(self._stage_directory(self._spool) / run_id):
                _clear_uncommitted_reservation(self._run_directory(run_id), _MAX_RESERVATION_BYTES)
            if self._verify_root is not None:
                self._check_root()
                budget.check()
            return None
        bundle = self._publish(record, budget.check)
        budget.check()
        if record.evidence is EvidenceStatus.UNAVAILABLE and bundle.manifest.evidence_status is EvidenceStatus.PARTIAL:
            return EvidenceStatus.PARTIAL
        return None

    def _reserved(self, run_id: str) -> bool:
        self._check_root()
        if _present(self._spool) and _present(self._stage_directory(self._spool) / run_id):
            directory = self._run_directory(run_id)
            if _present(directory / "reservation.json"):
                return True
            if any(_present(directory / name) for name in ("console.stage", "resources.stage")):
                raise SmokeEvidenceError("A staged smoke capture has no reservation")
        staging = self._spool / PUBLICATION_DIRECTORY
        if _present(staging) and _present(self._stage_directory(staging) / run_id):
            raise SmokeEvidenceError("A smoke publication candidate has no reservation")
        if _present(self._root / run_id):
            raise SmokeEvidenceError("A published smoke bundle has no reservation")
        return False

    def publish(self, record: RunRecord) -> EvidenceBundle:
        return self._publish(record, lambda: None)

    def _publish(self, record: RunRecord, check_budget: Callable[[], None]) -> EvidenceBundle:
        def check() -> None:
            check_budget()
            self._check_root()
            if self._verify_root is not None:
                check_budget()

        check()
        directory, reservation = self._reservation(record.run_id)
        if record.outcome is None or record.end_utc is None:
            raise SmokeEvidenceError("Smoke publication requires the durable terminal controller record")
        if record.spec != reservation.spec or record.lab_binding_sha256 != reservation.lab_binding_sha256:
            raise SmokeEvidenceError("Terminal controller record differs from the smoke reservation")
        metadata = RunMetadata.from_mapping({**reservation.initial(), "started_at": record.start_utc})
        staged = self._capture(directory)
        resources = self._resources(directory, reservation)
        assessment = _assess(
            reservation, staged, resources, interrupted=record.evidence is not EvidenceStatus.COMPLETE,
        )
        if reservation.lifecycle_capture:
            assessment = self._with_lifecycle(assessment, record, check_budget)
        observed = assessment.observation
        if (
            record.evidence is EvidenceStatus.UNAVAILABLE and observed.evidence_status is EvidenceStatus.PARTIAL
            and (resources is not None or assessment.lifecycle is not None)
        ):
            record = replace(record, evidence=EvidenceStatus.PARTIAL)
        if observed.evidence_status is not record.evidence or (
            record.exit_code is not None and record.exit_code != observed.exit_code
        ):
            raise SmokeEvidenceError("Staged smoke observations and the terminal controller record disagree")
        check()
        if resources is not None:
            try:
                _sync_directory(directory)
            except OSError as exc:
                raise SmokeEvidenceError("Could not confirm durable staged smoke resource evidence") from exc

        bundle = self._publish_bundle(directory, metadata, assessment, staged, record, check)
        check()
        # A prior attempt can leave a visible bundle before acknowledging the
        # rename's directory sync. Confirm durability on every verified retry.
        try:
            _sync_directory(self._root)
        except OSError as exc:
            raise SmokeEvidenceError("Could not confirm durable terminal smoke publication") from exc
        check()
        return bundle

    def _with_lifecycle(
        self, assessment: _Assessment, record: RunRecord, check_budget: Callable[[], None],
    ) -> _Assessment:
        if self._lifecycle_reader is None or record.cleanup is not CleanupStatus.VERIFIED:
            raise SmokeEvidenceError("Smoke lifecycle publication requires its enrolled journal and verified cleanup")
        rows = self._lifecycle_reader(record, check_budget)
        raw = None if rows is None else encode_controller_lifecycle(rows, run_id=record.run_id)
        return _include_lifecycle(assessment, raw, run_id=record.run_id, ended_at=record.end_utc)

    def _publish_bundle(
        self, directory: Path, metadata: RunMetadata, assessment: _Assessment,
        staged: _StagedCapture | None, record: RunRecord, check: Callable[[], None],
    ) -> EvidenceBundle:
        def build(staging: Path) -> None:
            writer = EvidenceWriter(staging, metadata.to_dict())
            if staged is not None:
                ingest_blackout_smoke_console(writer, staged.capture, artifact_id=_CONSOLE_ID)
            check()
            for stream, raw in assessment.streams.items():
                artifact = _STREAM_IDS[stream]
                if stream is Stream.TRACE:
                    ingest_blackout_smoke_trace(writer, raw, artifact_id=artifact)
                elif stream is Stream.STDOUT:
                    ingest_fixture_stdout(writer, raw, artifact_id=artifact)
                else:
                    try:
                        ingest_blackout_smoke_wait(writer, raw, artifact_id=artifact)
                    except SmokeWaitError:
                        # The adapter retains the original bytes before validating this receipt.
                        pass
                check()
            if assessment.resources is not None:
                ingest_qemu_resource_capture(writer, assessment.resources.capture, artifact_id=_RESOURCE_ID)
                check()
            if assessment.lifecycle is not None:
                writer.add_artifact(_LIFECYCLE_ID, _LIFECYCLE_ID, BytesIO(assessment.lifecycle.raw))
                for event in assessment.lifecycle.events:
                    writer.add_event(event.to_dict())
                check()
            writer.seal(
                ended_at=record.end_utc,
                outcome=record.outcome.value,
                exit_code=record.exit_code,
                cleanup=record.cleanup.value,
                coverage=[scope.to_dict() for scope in assessment.observation.coverage],
                limitations=list(assessment.observation.limitations),
            )

        try:
            return publish_managed_bundle(
                root=self._root, run_directory=directory, run_id=record.run_id, check=check, build=build,
                verify=lambda bundle: self._verify_existing(bundle, metadata, assessment, staged, record),
            )
        except TimeoutError:
            raise
        except OSError as exc:
            raise SmokeEvidenceError("Could not publish the sealed smoke evidence bundle") from exc

    @staticmethod
    def _verify_existing(
        bundle: EvidenceBundle, metadata: RunMetadata, assessment: _Assessment,
        staged: _StagedCapture | None, record: RunRecord,
    ) -> None:
        manifest = bundle.manifest
        artifacts, events = _published_sources(metadata, assessment, staged)
        expected_artifacts = {
            name: (owner, len(data), sha256(data).hexdigest()) for name, (owner, data) in artifacts.items()
        }
        published_artifacts = {
            item.artifact_id: (item.collector_id, item.size_bytes, item.sha256) for item in manifest.artifacts
        }
        coverage = tuple(sorted(assessment.observation.coverage, key=lambda scope: (scope.collector_id, scope.event_type)))
        if (
            manifest.run != metadata or manifest.outcome is not record.outcome or manifest.ended_at != record.end_utc
            or manifest.exit_code != record.exit_code or manifest.cleanup is not record.cleanup
            or manifest.evidence_status is not record.evidence or published_artifacts != expected_artifacts
            or manifest.coverage != coverage
            or manifest.limitations != assessment.observation.limitations
            or bundle.verify() != events
        ):
            raise SmokeEvidenceError("Existing sealed bundle does not match the terminal smoke experiment")
