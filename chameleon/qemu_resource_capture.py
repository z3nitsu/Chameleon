# SPDX-License-Identifier: GPL-3.0-or-later
"""Encode and normalize bounded observations of one enrolled host QEMU process."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import islice
from struct import Struct

from .evidence_manifest import EvidenceError, artifact_id as check_artifact_id
from .evidence_manifest import experiment_id as check_experiment_id
from .events import MAX_COUNTER, MAX_PID, Collector, Event
from .qemu_resources import QemuResourceObservation, StatByteRange, _parse_stat, _valid_host_units
from .qemu_runtime import _MAX_STAT
from .virtualization import PreflightError


QEMU_RESOURCE_COLLECTOR = Collector("host-qemu-stat", "1")
QEMU_RESOURCE_CLOCK_DOMAIN = "host-qemu-monotonic"
MAX_QEMU_RESOURCE_SAMPLES = 64
MAX_QEMU_RESOURCE_STAT_BYTES = _MAX_STAT

# Version 1, big-endian: magic, run ID, record count. Each record starts
# with PID, start ticks, ticks/second, bytes/page, monotonic ns, stat length,
# followed by exactly that many unmodified stat bytes.
_MAGIC = b"CHAMQRC1"
_HEADER = Struct(">8s16sB")
_RECORD = Struct(">IQIIQH")
_MAX_UINT64 = 2**64 - 1
MAX_QEMU_RESOURCE_CAPTURE_BYTES = _HEADER.size + MAX_QEMU_RESOURCE_SAMPLES * (
    _RECORD.size + MAX_QEMU_RESOURCE_STAT_BYTES
)


class QemuResourceCaptureError(ValueError):
    """The resource capture or evidence identity failed validation."""


@dataclass(frozen=True, slots=True)
class _ResourceRecord:
    timestamp_ns: int
    observation: QemuResourceObservation
    offset: int
    length: int
    cpu_time_ns: int
    memory_bytes: int


def _run_bytes(experiment_id: str) -> bytes:
    try:
        return bytes.fromhex(check_experiment_id(experiment_id))
    except EvidenceError as exc:
        raise QemuResourceCaptureError("Invalid resource capture experiment identity") from exc


def _observation(
    raw: bytes, pid: int, start_ticks: int, clock_rate: int, page_size: int,
) -> QemuResourceObservation:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_QEMU_RESOURCE_STAT_BYTES:
        raise QemuResourceCaptureError("The raw QEMU stat record must be bounded nonempty bytes")
    if (
        type(pid) is not int or not 1 < pid <= MAX_PID
        or type(start_ticks) is not int or not 0 < start_ticks <= _MAX_UINT64
    ):
        raise QemuResourceCaptureError("Invalid QEMU process generation in resource capture")
    if not _valid_host_units(clock_rate, page_size):
        raise QemuResourceCaptureError("Invalid host counter units in resource capture")
    try:
        return _parse_stat(raw, pid=pid, start_ticks=start_ticks,
                           clock_ticks_per_second=clock_rate, page_size_bytes=page_size)
    except PreflightError as exc:
        raise QemuResourceCaptureError("Raw QEMU stat does not match its resource frame") from exc


def _check_sample(
    timestamp: int, observation: QemuResourceObservation,
    previous_timestamp: int, previous: QemuResourceObservation | None,
) -> tuple[int, int]:
    # Reserve one nanosecond for a half-open evidence window that contains the last sample.
    if type(timestamp) is not int or not previous_timestamp < timestamp < MAX_COUNTER:
        raise QemuResourceCaptureError("QEMU resource timestamps must be increasing, bounded host monotonic nanoseconds")
    if previous is not None:
        if (observation.pid, observation.start_ticks) != (previous.pid, previous.start_ticks):
            raise QemuResourceCaptureError("QEMU resource capture mixes process generations")
        if (observation.clock_ticks_per_second, observation.page_size_bytes) != (
            previous.clock_ticks_per_second, previous.page_size_bytes,
        ):
            raise QemuResourceCaptureError("QEMU resource capture mixes host counter units")
        if observation.user_ticks < previous.user_ticks or observation.system_ticks < previous.system_ticks:
            raise QemuResourceCaptureError("A cumulative QEMU CPU counter regressed")

    cpu_time = (observation.user_ticks + observation.system_ticks) * 1_000_000_000 // observation.clock_ticks_per_second
    memory = observation.rss_bytes
    if cpu_time > MAX_COUNTER or memory > MAX_COUNTER:
        raise QemuResourceCaptureError("QEMU resource metrics exceed the normalized evidence range")
    return cpu_time, memory


def encode_qemu_resource_capture(
    samples: Iterable[tuple[int, QemuResourceObservation]], *, experiment_id: str,
) -> bytes:
    """Freeze ordered (host monotonic nanoseconds, observation) pairs for one run."""
    run = _run_bytes(experiment_id)
    try:
        entries = tuple(islice(samples, MAX_QEMU_RESOURCE_SAMPLES + 1))
    except TypeError as exc:
        raise QemuResourceCaptureError("QEMU resource samples must be iterable") from exc
    if not 0 < len(entries) <= MAX_QEMU_RESOURCE_SAMPLES:
        raise QemuResourceCaptureError("QEMU resource capture requires between one and 64 samples")

    output = bytearray(_HEADER.pack(_MAGIC, run, len(entries)))
    previous_timestamp, previous = -1, None
    for pair in entries:
        if type(pair) is not tuple or len(pair) != 2 or type(pair[1]) is not QemuResourceObservation:
            raise QemuResourceCaptureError("An exact timestamp and typed QEMU observation are required")
        timestamp, sample = pair
        decoded = _observation(sample.raw_stat, sample.pid, sample.start_ticks,
                               sample.clock_ticks_per_second, sample.page_size_bytes)
        spans = (sample.pid_range, sample.start_ticks_range, sample.user_ticks_range,
                 sample.system_ticks_range, sample.rss_pages_range)
        if (
            any(type(value) is not int for value in (sample.user_ticks, sample.system_ticks, sample.rss_pages))
            or any(type(span) is not StatByteRange or type(span.offset) is not int or type(span.length) is not int
                   for span in spans)
            or sample != decoded
        ):
            raise QemuResourceCaptureError("Typed QEMU counters or offsets disagree with raw stat bytes")
        _check_sample(timestamp, decoded, previous_timestamp, previous)
        output.extend(_RECORD.pack(decoded.pid, decoded.start_ticks, decoded.clock_ticks_per_second,
                                   decoded.page_size_bytes, timestamp, len(decoded.raw_stat)))
        output.extend(decoded.raw_stat)
        previous_timestamp, previous = timestamp, decoded
    return bytes(output)


def _decode_resource_records(raw: bytes, run: bytes) -> tuple[_ResourceRecord, ...]:
    """Validate a full capture against its canonical run bytes before exposing records."""
    if type(raw) is not bytes or not _HEADER.size <= len(raw) <= MAX_QEMU_RESOURCE_CAPTURE_BYTES:
        raise QemuResourceCaptureError("Invalid resource capture byte extent")
    magic, stored_run, count = _HEADER.unpack_from(raw)
    if magic != _MAGIC or stored_run != run or not 0 < count <= MAX_QEMU_RESOURCE_SAMPLES:
        raise QemuResourceCaptureError("Invalid resource capture format, experiment identity, or sample count")
    records: list[_ResourceRecord] = []
    offset = _HEADER.size
    previous_timestamp, previous = -1, None
    for _ in range(count):
        start = offset
        offset += _RECORD.size
        if offset > len(raw):
            raise QemuResourceCaptureError("QEMU resource record header is truncated")
        pid, start_ticks, clock_rate, page_size, timestamp, stat_length = _RECORD.unpack_from(raw, start)
        end = offset + stat_length
        if not 0 < stat_length <= MAX_QEMU_RESOURCE_STAT_BYTES or end > len(raw):
            raise QemuResourceCaptureError("QEMU resource stat length exceeds the capture or the record limit")
        observation = _observation(raw[offset:end], pid, start_ticks, clock_rate, page_size)
        cpu_time, memory = _check_sample(timestamp, observation, previous_timestamp, previous)
        records.append(_ResourceRecord(timestamp, observation, start, end - start, cpu_time, memory))
        offset = end
        previous_timestamp, previous = timestamp, observation
    if offset != len(raw):
        raise QemuResourceCaptureError("QEMU resource capture has trailing bytes")
    return tuple(records)


def normalize_qemu_resource_capture(
    raw: bytes, *, experiment_id: str, artifact_id: str, source_sequence_start: int = 1,
    expected_generation: tuple[int, int] | None = None,
) -> tuple[Event, ...]:
    """Normalize one complete frame series and retain each full record locator.

    The samples describe cumulative CPU and approximate sampled RSS for one
    host QEMU process. Supply its admitted (PID, start ticks) to check identity.
    Their clock is scoped to this capture. This codec makes
    no claim about collector readiness or coverage between samples.
    """
    run = _run_bytes(experiment_id)
    try:
        check_artifact_id(artifact_id)
    except EvidenceError as exc:
        raise QemuResourceCaptureError("Invalid resource capture artifact identity") from exc
    records = _decode_resource_records(raw, run)
    if expected_generation is not None:
        # The decoder has already checked that the whole series shares one generation.
        first = records[0].observation
        if (
            type(expected_generation) is not tuple or len(expected_generation) != 2
            or any(type(value) is not int for value in expected_generation)
            or expected_generation != (first.pid, first.start_ticks)
        ):
            raise QemuResourceCaptureError("QEMU resource capture differs from the admitted process generation")
    if type(source_sequence_start) is not int or not 1 <= source_sequence_start <= MAX_COUNTER - len(records) + 1:
        raise QemuResourceCaptureError("Invalid resource capture source sequence")
    return tuple(Event.from_mapping({
        "schema_version": 1,
        "experiment_id": experiment_id,
        "event_id": f"host-qemu-stat-{sequence}",
        "event_type": "resource-sample",
        "collector": QEMU_RESOURCE_COLLECTOR.to_dict(),
        "source_sequence": sequence,
        "observed_at": {"clock_domain": QEMU_RESOURCE_CLOCK_DOMAIN, "basis": "monotonic", "timestamp": record.timestamp_ns},
        "raw_ref": {"artifact_id": artifact_id, "offset": record.offset, "length": record.length},
        "payload": {"scope": "host", "cpu_time_ns": record.cpu_time_ns, "memory_bytes": record.memory_bytes},
    }) for sequence, record in enumerate(records, source_sequence_start))
