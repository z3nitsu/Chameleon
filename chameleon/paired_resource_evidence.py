# SPDX-License-Identifier: GPL-3.0-or-later
"""Frame observations of the two enrolled QEMU generations for one paired run."""

from __future__ import annotations

import re
from dataclasses import dataclass
from struct import Struct

from . import qemu_resource_capture as _legacy
from .events import MAX_PID, Collector, Event
from .qemu_resources import QemuResourceObservation


PAIRED_RESOURCE_KIND = "paired-qemu-resources"
PAIRED_RESOURCE_COLLECTORS = (Collector("host-qemu-stat-analysis", "1"), Collector("host-qemu-stat-simulator", "1"))

# Version 1, big-endian: magic, run ID, deployment SHA-256, analysis PID
# and start ticks, simulator PID and start ticks, and the two section lengths.
# In the same role order, zero bytes mark an absent section and any present
# section is a complete version-1 single-process capture for the same run.
_MAGIC = b"CHAMQRP1"
_HEADER = Struct(">8s16s32sIQIQII")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_START_TICKS = 2**64 - 1
MAX_PAIRED_RESOURCE_BYTES = _HEADER.size + 2 * _legacy.MAX_QEMU_RESOURCE_CAPTURE_BYTES

type QemuResourceSample = tuple[int, QemuResourceObservation]


class PairedResourceEvidenceError(ValueError):
    """A paired resource capture has invalid framing, observations or identity."""


def _scope(run_id: str, deployment_sha256: str) -> tuple[bytes, bytes]:
    if type(deployment_sha256) is not str or _SHA256.fullmatch(deployment_sha256) is None:
        raise PairedResourceEvidenceError("Paired resources require the exact deployment SHA-256")
    try:
        return _legacy._run_bytes(run_id), bytes.fromhex(deployment_sha256)
    except _legacy.QemuResourceCaptureError as exc:
        raise PairedResourceEvidenceError("Paired resources require a canonical experiment ID") from exc


def _check_generation(generation: tuple[int, int]) -> None:
    if (
        type(generation) is not tuple or len(generation) != 2
        or type(generation[0]) is not int or not 1 < generation[0] <= MAX_PID
        or type(generation[1]) is not int or not 0 < generation[1] <= _MAX_START_TICKS
    ):
        raise PairedResourceEvidenceError("Paired resources require bounded QEMU PID and start ticks for each role")


def _check_role(samples: tuple[QemuResourceSample, ...], generation: tuple[int, int]) -> None:
    if type(samples) is not tuple or len(samples) > _legacy.MAX_QEMU_RESOURCE_SAMPLES:
        raise PairedResourceEvidenceError("Each paired resource role requires a bounded sample tuple")
    for sample in samples:
        if type(sample) is not tuple or len(sample) != 2 or type(sample[1]) is not QemuResourceObservation:
            raise PairedResourceEvidenceError("Each paired resource sample needs a timestamp and a QEMU observation")
        _, observation = sample
        if (observation.pid, observation.start_ticks) != generation:
            raise PairedResourceEvidenceError("A resource sample differs from its enrolled QEMU role generation")


@dataclass(frozen=True, slots=True)
class PairedResourceCapture:
    """Observed samples and both process generation pins, even if one role has no samples."""

    run_id: str
    deployment_sha256: str
    analysis_generation: tuple[int, int]
    simulator_generation: tuple[int, int]
    analysis_samples: tuple[QemuResourceSample, ...]
    simulator_samples: tuple[QemuResourceSample, ...]

    def __post_init__(self) -> None:
        _scope(self.run_id, self.deployment_sha256)
        _check_generation(self.analysis_generation)
        _check_generation(self.simulator_generation)
        if self.analysis_generation[0] == self.simulator_generation[0]:
            raise PairedResourceEvidenceError("Paired resources require distinct QEMU process IDs")
        _check_role(self.analysis_samples, self.analysis_generation)
        _check_role(self.simulator_samples, self.simulator_generation)
        if not (self.analysis_samples or self.simulator_samples):
            raise PairedResourceEvidenceError("Paired resources require at least one observed sample")
        if self.analysis_samples and self.simulator_samples:
            analysis, simulator = self.analysis_samples[0][1], self.simulator_samples[0][1]
            if (analysis.clock_ticks_per_second, analysis.page_size_bytes) != (
                simulator.clock_ticks_per_second, simulator.page_size_bytes,
            ):
                raise PairedResourceEvidenceError("Paired resource roles disagree about host counter units")


def _encode_roles(capture: PairedResourceCapture) -> tuple[bytes, bytes]:
    if type(capture) is not PairedResourceCapture:
        raise PairedResourceEvidenceError("Paired resources require a typed capture")
    analysis, simulator = capture.analysis_samples, capture.simulator_samples
    try:
        return (
            _legacy.encode_qemu_resource_capture(analysis, experiment_id=capture.run_id) if analysis else b"",
            _legacy.encode_qemu_resource_capture(simulator, experiment_id=capture.run_id) if simulator else b"",
        )
    except _legacy.QemuResourceCaptureError as exc:
        raise PairedResourceEvidenceError("Paired resource observations failed validation") from exc


def encode_paired_resources(capture: PairedResourceCapture) -> bytes:
    """Encode an exact paired-run scope and the original per-role stat records."""
    analysis, simulator = _encode_roles(capture)
    run, deployment = _scope(capture.run_id, capture.deployment_sha256)
    return _HEADER.pack(
        _MAGIC, run, deployment, *capture.analysis_generation, *capture.simulator_generation, len(analysis), len(simulator),
    ) + analysis + simulator


def _read_role(raw: bytes, run: bytes) -> tuple[QemuResourceSample, ...]:
    if not raw:
        return ()
    return tuple((record.timestamp_ns, record.observation) for record in _legacy._decode_resource_records(raw, run))


def read_paired_resources(raw: bytes, *, run_id: str, deployment_sha256: str) -> PairedResourceCapture:
    """Decode bounded bytes against the caller's exact run and deployment scope."""
    run, deployment = _scope(run_id, deployment_sha256)
    if type(raw) is not bytes or not _HEADER.size <= len(raw) <= MAX_PAIRED_RESOURCE_BYTES:
        raise PairedResourceEvidenceError("Invalid paired resource capture byte extent")
    magic, stored_run, stored_deployment, a_pid, a_start, s_pid, s_start, a_length, s_length = _HEADER.unpack_from(raw)
    if (magic, stored_run, stored_deployment) != (_MAGIC, run, deployment):
        raise PairedResourceEvidenceError("Paired resource capture format, run or deployment does not match")
    if (
        not (a_length or s_length) or a_length + s_length != len(raw) - _HEADER.size
        or max(a_length, s_length) > _legacy.MAX_QEMU_RESOURCE_CAPTURE_BYTES
    ):
        raise PairedResourceEvidenceError("Paired resource sections have invalid byte lengths")
    split = _HEADER.size + a_length
    try:
        return PairedResourceCapture(
            run_id, deployment_sha256, (a_pid, a_start), (s_pid, s_start),
            _read_role(raw[_HEADER.size:split], run), _read_role(raw[split:], run),
        )
    except _legacy.QemuResourceCaptureError as exc:
        raise PairedResourceEvidenceError("A paired resource section failed validation") from exc


def normalize_paired_resources(capture: PairedResourceCapture, *, experiment_id: str, artifact_id: str) -> tuple[Event, ...]:
    """Produce role-specific events with record locators in these exact encoded bytes.

    A sealed artifact belongs to one collector. Encode and normalize a role-only
    capture for each sampled role when publishing events. The combined capture
    keeps both roles in one private spool update.
    """
    sections = _encode_roles(capture)
    if experiment_id != capture.run_id:
        raise PairedResourceEvidenceError("Paired resource events require the capture's experiment ID")
    events = []
    offset = _HEADER.size
    try:
        for collector, section in zip(PAIRED_RESOURCE_COLLECTORS, sections, strict=True):
            if section:
                role_events = _legacy.normalize_qemu_resource_capture(section, experiment_id=experiment_id, artifact_id=artifact_id)
                events.extend(Event.from_mapping(event.to_dict() | {
                    "collector": collector.to_dict(), "event_id": f"{collector.id}-{event.source_sequence}",
                    "raw_ref": event.raw_ref.to_dict() | {"offset": event.raw_ref.offset + offset},
                }) for event in role_events)
            offset += len(section)
    except _legacy.QemuResourceCaptureError as exc:
        raise PairedResourceEvidenceError("Paired resource events failed validation") from exc
    return tuple(events)
