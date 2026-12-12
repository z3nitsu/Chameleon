# SPDX-License-Identifier: GPL-3.0-or-later
"""Timing of the controller windows in a verified, bounded study selection."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import combinations, pairwise
from typing import Self

from .events import EventType
from .evidence_manifest import EvidenceManifest
from .paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS


def _microseconds(duration: timedelta) -> int:
    return duration // timedelta(microseconds=1)


@dataclass(frozen=True, slots=True)
class RunWindow:
    """The two validated controller UTC timestamps in a pinned manifest."""

    experiment_id: str
    binding_sha256: str
    start: datetime
    end: datetime

    @classmethod
    def from_manifest(cls, manifest: EvidenceManifest, binding_sha256: str) -> Self:
        return cls(
            manifest.run.experiment_id, binding_sha256,
            datetime.fromisoformat(manifest.run.started_at), datetime.fromisoformat(manifest.ended_at),
        )

    @property
    def duration_us(self) -> int:
        return _microseconds(self.end - self.start)


def paired_sample_overlap_ns(manifest: EvidenceManifest, *, generation_verification: str | None) -> int | None:
    """Intersect two verified host-monotonic sample spans from the same paired run."""
    if generation_verification != "admission-bound":
        return None
    scopes = {
        scope.collector_id: scope for scope in manifest.coverage if scope.event_type is EventType.RESOURCE_SAMPLE
    }
    intervals = []
    for collector in PAIRED_RESOURCE_COLLECTORS:
        scope = scopes.get(collector.id)
        if scope is None or scope.window_start is None or scope.window_end is None:
            return None
        # Verification reconstructs the half-open coverage from the raw
        # samples. Its exclusive upper bound is one ns past the last read.
        first = int(scope.window_start.timestamp)
        last = int(scope.window_end.timestamp) - 1
        if first >= last:
            return None
        intervals.append((first, last))
    return max(0, min(end for _, end in intervals) - max(start for start, _ in intervals))


def summarize_windows(windows: Iterable[RunWindow]) -> dict[str, object]:
    """Describe a nonempty selection using half-open intervals on the recorded UTC axis."""
    ordered = sorted(windows, key=lambda run: (run.start, run.experiment_id))
    if not ordered or any(run.end < run.start for run in ordered):
        raise ValueError("Timing requires at least one run and ordered endpoints")
    if len({run.experiment_id for run in ordered}) != len(ordered):
        raise ValueError("Timing requires distinct experiments")

    # Apply simultaneous starts and ends together. Each elementary interval
    # contributes once even when three or more windows overlap.
    changes: Counter[datetime] = Counter()
    for run in ordered:
        changes[run.start] += 1
        changes[run.end] -= 1
    boundaries = sorted(changes)
    active = peak = covered = concurrent = 0
    for start, end in pairwise(boundaries):
        active += changes[start]
        peak = max(peak, active)
        if active:
            duration = _microseconds(end - start)
            covered += duration
            if active >= 2:
                concurrent += duration

    # The plan bounds the number of pairs. Keep individual references for
    # attribution, including nested windows and ties across deployments.
    overlaps = []
    touching = []
    positive = [run for run in ordered if run.start < run.end]
    for left, right in combinations(positive, 2):
        if left.end < right.start:
            continue
        pair = {
            "experiment_ids": [left.experiment_id, right.experiment_id],
            "same_deployment": left.binding_sha256 == right.binding_sha256,
        }
        if left.end == right.start:
            touching.append(pair)
        else:
            overlaps.append({**pair, "overlap_us": _microseconds(min(left.end, right.end) - right.start)})

    span = _microseconds(boundaries[-1] - boundaries[0])
    zero = [run.experiment_id for run in ordered if run.start == run.end]
    return {
        "run_count": len(ordered),
        "chronological_experiment_ids": [run.experiment_id for run in ordered],
        "sum_duration_us": sum(run.duration_us for run in ordered),
        "span_us": span,
        "covered_us": covered,
        "uncovered_us": span - covered,
        "concurrent_us": concurrent,
        "peak_active": peak,
        "strictly_separated": not (overlaps or touching or zero),
        "zero_duration_ids": zero,
        "overlapping_pairs": overlaps,
        "touching_pairs": touching,
    }
