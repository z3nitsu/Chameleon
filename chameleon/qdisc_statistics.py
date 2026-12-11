# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify retained tc statistics for a reviewed software egress scheduler."""

from dataclasses import dataclass
import json

from .config import _finite_float, _invalid_constant, _unique_object
from .evidence_manifest import canonical_json
from .simulation import NetemPlan
from .simulator_netem import (
    SimulatorNetemError, _MAX_OUTPUT_BYTES, _add_arguments, _qdisc_options, _require_baseline, _verify_netem,
)


_MAX_U32 = 2**32 - 1
_MAX_U64 = 2**64 - 1
# iproute2 emits modern STATS2 counters alongside the qdisc options.
_STATS_FIELDS = {"bytes", "packets", "drops", "overlimits", "requeues", "backlog", "qlen"}
_EMPTY_FIELDS = {"overlimits", "requeues", "backlog", "qlen"}


class QdiscStatisticsError(ValueError):
    """The qdisc statistics do not satisfy the selected software scheduler profile."""


def _unsigned(value: object, maximum: int) -> bool:
    return type(value) is int and 0 <= value <= maximum


@dataclass(frozen=True, slots=True)
class QdiscCounters:
    """Aggregate counters and the observed seed from one drained qdisc."""

    bytes_count: int
    packets: int
    drops: int
    seed: int | None

    def __post_init__(self) -> None:
        if (
            not _unsigned(self.bytes_count, _MAX_U64) or not _unsigned(self.packets, _MAX_U64)
            or not _unsigned(self.drops, _MAX_U32) or (self.seed is not None and not _unsigned(self.seed, _MAX_U64))
        ):
            raise QdiscStatisticsError("Qdisc counters or seed lie outside the native integer bounds")


@dataclass(frozen=True, slots=True)
class QdiscCounterDelta:
    """Aggregate counter increases between two samples of one scheduler."""

    bytes_count: int
    packets: int
    drops: int


def inspect_qdisc_statistics(
    raw: bytes, *, plan: NetemPlan | None, calibration_baseline: bool = False,
) -> QdiscCounters:
    """Check one exact software qdisc listing with an empty queue.

    The caller identifies the sampled link and owns the observation window.
    These counters do not identify the traffic that contributed to them.
    """
    if type(calibration_baseline) is not bool or (calibration_baseline and plan is not None):
        raise QdiscStatisticsError("The fixed calibration baseline requires an unshaped plan")
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_OUTPUT_BYTES:
        raise QdiscStatisticsError("Qdisc listing is missing or exceeds its byte limit")
    try:
        listing = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                             parse_float=_finite_float, parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as exc:
        raise QdiscStatisticsError("Qdisc listing is invalid ASCII JSON") from exc
    if type(listing) is not list or len(listing) != 1 or type(listing[0]) is not dict:
        raise QdiscStatisticsError("Qdisc statistics require exactly one root qdisc")
    row = listing[0]
    if not _STATS_FIELDS <= row.keys() or any(
        not _unsigned(row[key], _MAX_U64 if key in ("bytes", "packets") else _MAX_U32) for key in _STATS_FIELDS
    ):
        raise QdiscStatisticsError("Qdisc listing lacks exact counters")
    if any(row[key] != 0 for key in _EMPTY_FIELDS):
        raise QdiscStatisticsError("Qdisc statistics require an empty queue with no overruns or requeues")
    seed = None
    try:
        plain = canonical_json([{key: value for key, value in row.items() if key not in _STATS_FIELDS}])
        if plan is not None:
            _add_arguments(plan)
            seed = _verify_netem(plain, plan)
        elif calibration_baseline:
            options = _qdisc_options(plain, kind="pfifo", handle="1:")
            if options != {"limit": 1000} or type(options["limit"]) is not int:
                raise QdiscStatisticsError("Qdisc control requires the fixed pfifo packet limit")
        else:
            _require_baseline(plain)
    except (RecursionError, SimulatorNetemError) as exc:
        raise QdiscStatisticsError("Qdisc options differ from the selected scheduler profile") from exc
    return QdiscCounters(row["bytes"], row["packets"], row["drops"], seed)


def qdisc_counter_delta(before: QdiscCounters, after: QdiscCounters) -> QdiscCounterDelta:
    """Require stable seed and nondecreasing, coherent transmission counters."""
    if type(before) is not QdiscCounters or type(after) is not QdiscCounters:
        raise QdiscStatisticsError("Qdisc deltas require exact counter snapshots")
    if before.seed != after.seed:
        raise QdiscStatisticsError("The qdisc seed changed between observations")
    bytes_count = after.bytes_count - before.bytes_count
    packets = after.packets - before.packets
    drops = after.drops - before.drops
    if min(bytes_count, packets, drops) < 0:
        raise QdiscStatisticsError("Qdisc counters decreased between observations")
    if bytes_count < packets or (bytes_count != 0 and packets == 0):
        raise QdiscStatisticsError("Qdisc transmission bytes and packet deltas disagree")
    return QdiscCounterDelta(bytes_count, packets, drops)
