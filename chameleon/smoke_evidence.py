# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage and publish terminal evidence for the pinned Blackout smoke fixture."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import mkdtemp
from uuid import UUID, uuid4

from .collection import (
    FIXTURE_STDOUT_COLLECTOR,
    SMOKE_CONSOLE_COLLECTOR,
    SMOKE_TRACE_COLLECTOR,
    SMOKE_WAIT_COLLECTOR,
    ingest_blackout_smoke_console,
    ingest_blackout_smoke_trace,
    ingest_blackout_smoke_wait,
    ingest_fixture_stdout,
)
from .config import decode_json_object
from .console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from .controller import Budget, EvidenceStatus, RunRecord, RunSpec
from .events import EventType, ObservationTime
from .evidence import EvidenceBundle, EvidenceWriter, _read_regular, _sync_directory, _write_new
from .evidence_manifest import CoverageRecord, CoverageStatus, EvidenceError, RunMetadata, canonical_json, experiment_id
from .fixture_receipts import FixtureId, ReceiptStatus, decode_fixture_receipts
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES, Stream, decode_smoke_capture
from .smoke_trace import SmokeTraceReport, TraceStatus, normalize_smoke_trace
from .smoke_wait import SmokeWaitError, WaitOutcome, decode_smoke_wait
from .worlds import WorldPlan, validate_world


FIXTURE_SHA256 = "cad5434f660e6a19f28fe762d29e24f6139c1ce52266b45499e9fda2811bd11d"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_SNAPSHOT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_MAX_RESERVATION_BYTES = 8192
_MAX_CAPTURE_HEADER = 1024
_CONSOLE_ID = "smoke-console"
_STREAM_IDS = {Stream.STDOUT: "fixture-stdout", Stream.TRACE: "smoke-trace", Stream.WAIT: "smoke-wait"}
SMOKE_COLLECTORS = (SMOKE_CONSOLE_COLLECTOR, FIXTURE_STDOUT_COLLECTOR, SMOKE_TRACE_COLLECTOR, SMOKE_WAIT_COLLECTOR)
SMOKE_REQUIRED_COVERAGE = tuple((SMOKE_TRACE_COLLECTOR.id, kind) for kind in (
    EventType.PROCESS_START, EventType.PROCESS_EXIT,
    EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE,
))


class SmokeEvidenceError(EvidenceError):
    """A reservation, staged capture, or terminal record failed a provenance check."""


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

    def initial(self) -> dict[str, object]:
        return {
            "experiment_id": self.run_id,
            "fixture": {"id": self.spec.fixture_id, "sha256": self.spec.fixture_sha256},
            "world": self.world.settings(),
            "world_sha256": self.world.sha256,
            "lab": {
                "binding_sha256": self.lab_binding_sha256, "vm_uuid": self.vm_uuid,
                "snapshot_name": self.snapshot_name, "baseline_sha256": self.baseline_sha256,
            },
            "collectors": [collector.to_dict() for collector in SMOKE_COLLECTORS],
            "required_coverage": [
                {"collector_id": collector, "event_type": kind.value} for collector, kind in SMOKE_REQUIRED_COVERAGE
            ],
            "replay_of": self.replay_of,
        }

    def encoded(self) -> bytes:
        return canonical_json({"schema_version": 1, **self.initial()}) + b"\n"


def _make_reservation(
    run_id: str, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str,
    vm_uuid: str, snapshot_name: str, baseline_sha256: str, replay_of: str | None,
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
        spec.fixture_id != FixtureId.BLACKOUT or spec.fixture_sha256 != FIXTURE_SHA256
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
    return _Reservation(run_id, spec, resolved, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of)


def _decode_reservation(payload: bytes) -> _Reservation:
    try:
        saved = decode_json_object(payload)
        world = validate_world(saved["world"])
        fixture, lab = saved["fixture"], saved["lab"]
        spec = RunSpec(fixture["id"], fixture["sha256"], saved["world_sha256"], world.timeout_seconds)
        reservation = _make_reservation(
            saved["experiment_id"], spec, world, lab["binding_sha256"], lab["vm_uuid"],
            lab["snapshot_name"], lab["baseline_sha256"], saved["replay_of"],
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


def _commit_once(path: Path, payload: bytes, maximum: int) -> None:
    if len(payload) > maximum:
        raise SmokeEvidenceError("Smoke staging payload exceeds its bound")
    if _present(path):
        if _bounded_file(path, maximum) != payload:
            raise SmokeEvidenceError("Existing smoke staging data differs from the supplied data")
        return
    try:
        temporary = path.with_name(f".{path.name}-{uuid4().hex}.pending")
        _write_new(temporary, payload)
        # The controller holds the exclusive lab lease on this private spool.
        os.rename(temporary, path)
        _sync_directory(path.parent)
    except OSError as exc:
        raise SmokeEvidenceError("Could not durably stage smoke evidence") from exc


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
class _Assessment:
    observation: SmokeEvidenceObservation
    trace: SmokeTraceReport | None
    streams: dict[Stream, bytes]


def _coverage(
    trace: SmokeTraceReport | None, credible: bool, limitations: list[str]
) -> tuple[tuple[CoverageRecord, ...], bool]:
    events = trace.events if trace else ()
    kinds = {event.event_type for event in events}
    times = [datetime.fromisoformat(str(event.observed_at.timestamp)) for event in events]
    comparable = bool(times) and times == sorted(times) and times[-1] < datetime.max.replace(tzinfo=times[-1].tzinfo)
    expected_kinds = tuple(kind for _, kind in SMOKE_REQUIRED_COVERAGE)
    complete = credible and comparable and set(expected_kinds) <= kinds
    if events and not comparable:
        limitations.append("Trace clock order cannot support a scoped observation window.")
    window_start, window_end = None, None
    if comparable:
        window_start = events[0].observed_at
        last = events[-1].observed_at
        # Convert the final included microsecond to the exclusive bound of the same discrete trace interval.
        window_end = ObservationTime(last.clock_domain, last.basis, (times[-1] + timedelta(microseconds=1)).isoformat())
    observed_status = CoverageStatus.COMPLETE if complete else CoverageStatus.PARTIAL
    return tuple(
        CoverageRecord(
            SMOKE_TRACE_COLLECTOR.id, kind,
            observed_status if kind in kinds else CoverageStatus.UNAVAILABLE,
            window_start if kind in kinds else None, window_end if kind in kinds else None,
            _STREAM_IDS[Stream.TRACE] if kind in kinds else None,
        )
        for kind in expected_kinds if kind not in kinds or comparable
    ), complete


def _assess(run_id: str, staged: _StagedCapture | None, *, interrupted: bool) -> _Assessment:
    limitations = ["Coverage applies to supported strace records from the pinned guest, using the guest clock."]
    streams: dict[Stream, bytes] = {}
    trace, fixture, wait = None, None, None
    framed = False
    if staged is None:
        limitations.append("No console capture was committed for this experiment.")
    else:
        interrupted = interrupted or staged.interrupted
        result = staged.capture
        capture = decode_smoke_capture(result.data, artifact_id=_CONSOLE_ID)
        framed = capture.problem is None and result.end is CaptureEnd.EOF
        if not framed:
            limitations.append("The retained console is a bounded prefix or has incomplete supervisor framing.")
        streams = {frame.stream: frame.data for frame in capture.frames if frame.data is not None}
        if Stream.TRACE in streams:
            trace = normalize_smoke_trace(
                streams[Stream.TRACE], experiment_id=run_id, artifact_id=_STREAM_IDS[Stream.TRACE]
            )
        if Stream.STDOUT in streams:
            fixture = decode_fixture_receipts(
                streams[Stream.STDOUT], fixture_id=FixtureId.BLACKOUT, artifact_id=_STREAM_IDS[Stream.STDOUT]
            )
        if Stream.WAIT in streams:
            try:
                wait = decode_smoke_wait(streams[Stream.WAIT])
            except SmokeWaitError:
                limitations.append("The supervisor wait receipt failed its format checks.")

    exit_code = None
    if (
        framed and trace is not None and trace.root_exit_code in (0, 1)
        and fixture is not None and fixture.status is ReceiptStatus.COMPLETE
        and wait is not None and wait.outcome is WaitOutcome.EXITED and wait.failure is None
        and wait.stderr == b"" and wait.stderr_omission is None
        and trace.root_exit_code == fixture.reported_exit_code == wait.returncode
    ):
        exit_code = trace.root_exit_code
    if exit_code is None:
        limitations.append("Trace, fixture stdout and supervisor wait did not establish an agreed fixture exit.")
    if interrupted:
        limitations.append("Collection was interrupted or finalized during recovery.")
    credible = exit_code is not None and trace is not None and trace.status is TraceStatus.OBSERVED and not interrupted
    coverage, complete = _coverage(trace, credible, limitations)
    status = EvidenceStatus.UNAVAILABLE
    if trace is not None and trace.events:
        status = EvidenceStatus.COMPLETE if complete else EvidenceStatus.PARTIAL
    return _Assessment(SmokeEvidenceObservation(exit_code, status, coverage, tuple(limitations)), trace, streams)


class SmokeEvidenceStore:
    """Keep durable source bytes under the caller's exclusive controller lease."""

    def __init__(self, root: Path) -> None:
        try:
            self._root = Path(root).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise SmokeEvidenceError("A private evidence root directory is required") from exc
        if not self._root.is_dir():
            raise SmokeEvidenceError("A private evidence root directory is required")
        self._spool = self._root / ".blackout-smoke"

    def _run_directory(self, run_id: str, *, create: bool = False) -> Path:
        run_id = experiment_id(run_id)
        _directory(self._spool, create=create)
        return _directory(self._spool / run_id, create=create)

    def _reservation(self, run_id: str) -> tuple[Path, _Reservation]:
        directory = self._run_directory(run_id)
        reservation = _decode_reservation(_bounded_file(directory / "reservation.json", _MAX_RESERVATION_BYTES))
        if reservation.run_id != run_id:
            raise SmokeEvidenceError("Smoke reservation belongs to a different experiment")
        return directory, reservation

    def reserve(
        self, run_id: str, *, spec: RunSpec, world: WorldPlan, lab_binding_sha256: str,
        vm_uuid: str, snapshot_name: str, baseline_sha256: str, replay_of: str | None = None,
    ) -> None:
        reservation = _make_reservation(
            run_id, spec, world, lab_binding_sha256, vm_uuid, snapshot_name, baseline_sha256, replay_of
        )
        directory = self._run_directory(run_id, create=True)
        _commit_once(directory / "reservation.json", reservation.encoded(), _MAX_RESERVATION_BYTES)

    def _capture(self, directory: Path) -> _StagedCapture | None:
        path = directory / "console.stage"
        if not _present(path):
            return None
        return _StagedCapture.decode(_bounded_file(path, MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER))

    def stage_capture(
        self, run_id: str, capture: ConsoleCaptureResult, *, interrupted: bool = False
    ) -> SmokeEvidenceObservation:
        directory, _ = self._reservation(run_id)
        staged = _StagedCapture(capture, interrupted)
        _commit_once(directory / "console.stage", staged.encoded(), MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER)
        return _assess(run_id, staged, interrupted=interrupted).observation

    def observation(self, run_id: str, *, interrupted: bool = False) -> SmokeEvidenceObservation:
        directory, _ = self._reservation(run_id)
        return _assess(run_id, self._capture(directory), interrupted=interrupted).observation

    def has_capture(self, run_id: str) -> bool:
        """Confirm that the reservation has a durably staged and validated capture."""
        directory, _ = self._reservation(run_id)
        return self._capture(directory) is not None

    def publish_terminal(self, record: RunRecord, budget: Budget) -> None:
        """Publish a reserved run under the controller's terminal publication budget."""
        budget.check()
        if record.run_id != budget.run_id:
            raise SmokeEvidenceError("Smoke terminal budget belongs to a different experiment")
        run_id = experiment_id(record.run_id)
        if not _present(self._spool) or not _present(_directory(self._spool, create=False) / run_id):
            return
        self._publish(record, budget.check)
        budget.check()

    def publish(self, record: RunRecord) -> EvidenceBundle:
        return self._publish(record, lambda: None)

    def _publish(self, record: RunRecord, check: Callable[[], None]) -> EvidenceBundle:
        check()
        directory, reservation = self._reservation(record.run_id)
        if record.outcome is None or record.end_utc is None:
            raise SmokeEvidenceError("Smoke publication requires the durable terminal controller record")
        if record.spec != reservation.spec or record.lab_binding_sha256 != reservation.lab_binding_sha256:
            raise SmokeEvidenceError("Terminal controller record differs from the smoke reservation")
        metadata = RunMetadata.from_mapping({**reservation.initial(), "started_at": record.start_utc})
        staged = self._capture(directory)
        assessment = _assess(record.run_id, staged, interrupted=record.evidence is not EvidenceStatus.COMPLETE)
        observed = assessment.observation
        if observed.evidence_status is not record.evidence or (
            record.exit_code is not None and record.exit_code != observed.exit_code
        ):
            raise SmokeEvidenceError("Staged smoke observations and the terminal controller record disagree")
        check()

        destination = self._root / record.run_id
        if not _present(destination):
            self._publish_new(metadata, assessment, staged, record, check)
        bundle = EvidenceBundle.open(self._root, record.run_id)
        self._verify_existing(bundle, metadata, assessment, staged, record)
        check()
        return bundle

    def _publish_new(
        self, metadata: RunMetadata, assessment: _Assessment,
        staged: _StagedCapture | None, record: RunRecord, check: Callable[[], None],
    ) -> None:
        # A failed attempt leaves its work below the private spool for inspection or retry.
        try:
            staging = Path(mkdtemp(prefix="publication-", dir=self._spool))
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
            writer.seal(
                ended_at=record.end_utc,
                outcome=record.outcome.value,
                exit_code=record.exit_code,
                cleanup=record.cleanup.value,
                coverage=[scope.to_dict() for scope in assessment.observation.coverage],
                limitations=list(assessment.observation.limitations),
            )
            self._verify_existing(EvidenceBundle.open(staging, record.run_id), metadata, assessment, staged, record)
            check()
            if not _present(self._root / record.run_id):
                os.rename(staging / record.run_id, self._root / record.run_id)
                _sync_directory(self._root)
                _sync_directory(staging)
                staging.rmdir()
                _sync_directory(self._spool)
        except OSError as exc:
            raise SmokeEvidenceError("Could not publish the sealed smoke evidence bundle") from exc

    @staticmethod
    def _verify_existing(
        bundle: EvidenceBundle, metadata: RunMetadata, assessment: _Assessment,
        staged: _StagedCapture | None, record: RunRecord,
    ) -> None:
        manifest = bundle.manifest
        collectors = {Stream.STDOUT: FIXTURE_STDOUT_COLLECTOR, Stream.TRACE: SMOKE_TRACE_COLLECTOR,
                      Stream.WAIT: SMOKE_WAIT_COLLECTOR}
        artifacts = {
            _STREAM_IDS[stream]: (collectors[stream].id, data) for stream, data in assessment.streams.items()
        }
        if staged is not None:
            artifacts[_CONSOLE_ID] = (SMOKE_CONSOLE_COLLECTOR.id, staged.capture.data)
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
            or bundle.verify() != (assessment.trace.events if assessment.trace is not None else ())
        ):
            raise SmokeEvidenceError("Existing sealed bundle does not match the terminal smoke experiment")
