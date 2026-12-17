# SPDX-License-Identifier: GPL-3.0-or-later
"""Timing of the controller windows in a verified, bounded study selection."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import combinations, pairwise
from typing import Any, Self

from .evidence_manifest import EvidenceManifest
from .host_clock import PidNamespace
from .paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from .resource_qualification import qemu_sample_windows
from .world_repeatability_plan import _MAX_RUNS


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
    windows = qemu_sample_windows(manifest)
    intervals = []
    for collector in PAIRED_RESOURCE_COLLECTORS:
        if collector.id not in windows:
            return None
        first, last = windows[collector.id]
        if first >= last:
            return None
        intervals.append((first, last))
    return max(0, min(end for _, end in intervals) - max(start for start, _ in intervals))


@dataclass(frozen=True, slots=True)
class _ControllerWindow:
    experiment_id: str
    outer_start: int
    inner_start: int
    inner_end: int
    outer_end: int

    @property
    def positive(self) -> bool:
        return self.inner_start < self.inner_end


def summarize_controller_windows(measurements: Iterable[dict[str, Any]]) -> dict[str, object]:
    """Compare verified command brackets only on a shared Linux monotonic clock.

    The inner interval excludes counter reads. The outer interval includes
    them. A positive inner overlap or a positive outer gap survives uncertainty
    about the instant of each read. No command order is inferred across clocks.
    """
    groups: dict[tuple[str, int, int], list[_ControllerWindow]] = {}
    seen: set[str] = set()
    missing = []
    zero = []
    for row in measurements:
        if len(seen) >= _MAX_RUNS:
            raise ValueError("Controller timing exceeds the repeatability plan limit")
        run_id = row["experiment_id"]
        if run_id in seen:
            raise ValueError("Controller timing requires distinct experiments")
        seen.add(run_id)
        start, end = row["start"], row["end"]
        bounds = (start["before_ns"], start["after_ns"], end["before_ns"], end["after_ns"])
        if any(type(t) is not int or t < 0 for t in bounds) or any(a > b for a, b in pairwise(bounds)):
            raise ValueError("Controller timing requires ordered sample brackets")
        window = _ControllerWindow(run_id, *bounds)
        if not window.positive:
            zero.append(run_id)
        if row["schema_version"] == 1:
            missing.append(run_id)
            continue
        clock = start.get("clock")
        if (
            row["schema_version"] not in (2, 3) or type(clock) is not dict
            or clock.keys() != {"boot_id", "time_namespace_device", "time_namespace_inode"}
            or clock != end.get("clock")
        ):
            raise ValueError("Controller timing requires a consistent clock identity")
        key = (clock["boot_id"], clock["time_namespace_device"], clock["time_namespace_inode"])
        if row["schema_version"] == 3:
            pid = PidNamespace.decode(start.get("pid_namespace"))
            if pid != PidNamespace.decode(end.get("pid_namespace")) or (pid.device, pid.inode) == key[1:]:
                raise ValueError("Controller timing requires a consistent, distinct PID namespace")
        groups.setdefault(key, []).append(window)

    count = len(seen)
    if not count:
        raise ValueError("Controller timing requires at least one experiment")
    incomparable = count * (count - 1) // 2
    clocks = []
    separated = []
    overlaps = []
    inconclusive = []
    for (boot, device, inode), runs in sorted(groups.items()):
        runs.sort(key=lambda run: (run.outer_start, run.experiment_id))
        clocks.append({
            "clock": {"boot_id": boot, "time_namespace_device": device, "time_namespace_inode": inode},
            "chronological_experiment_ids": [run.experiment_id for run in runs],
        })
        for left, right in combinations(runs, 2):
            incomparable -= 1
            ids = [left.experiment_id, right.experiment_id]
            gap = right.outer_start - left.outer_end
            # Counter brackets may nest or reverse the apparent start order.
            overlap = min(left.inner_end, right.inner_end) - max(left.inner_start, right.inner_start)
            if not left.positive or not right.positive:
                reason = "zero-duration"
            elif gap > 0:
                separated.append({"experiment_ids": ids, "gap_ns": gap})
                continue
            elif overlap > 0:
                overlaps.append({"experiment_ids": ids, "overlap_ns": overlap})
                continue
            else:
                reason = "touching" if gap == 0 or overlap == 0 else "sampling-margins"
            inconclusive.append({"experiment_ids": ids, "reason": reason})

    separated_status = None if missing or incomparable or zero or inconclusive else True
    return {
        "run_count": count,
        "clock_groups": clocks,
        "missing_clock_ids": sorted(missing),
        "zero_duration_ids": sorted(zero),
        "incomparable_pair_count": incomparable,
        "separated_pairs": separated,
        "overlapping_pairs": overlaps,
        "inconclusive_pairs": inconclusive,
        "strictly_separated": False if overlaps else separated_status,
    }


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
