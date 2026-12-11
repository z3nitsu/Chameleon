# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify retained results from the guest-only, fixed netem calibration."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re

from .config import _finite_float, _invalid_constant, _unique_object, decode_json_object
from .evidence_manifest import canonical_json
from .events import MAX_COUNTER
from .simulation import NetemPlan
from .simulator_netem import SimulatorNetemError, _MAX_OUTPUT_BYTES, _qdisc_options, _verify_netem


MAX_NETEM_CALIBRATION_BYTES = 128 * 1024
MAX_CALIBRATION_DURATION_NS = 45_000_000_000
TIMEOUT_SCHEDULER_OVERHANG_NS = 100_000_000
_BASELINE_MAX_NS = 100_000_000
_DELAY_MIN_NS = 145_000_000
_FRAME_LENGTH = 60
_FRAME_HEADER = bytes.fromhex("02000000780202000000780188b5") + b"CHAMELEON-NETEM-V1\0"
_SCOPE = "guest-netem-calibration"
_KERNEL = re.compile(r"[0-9][A-Za-z0-9._+-]{0,127}")
_TC = re.compile(r"[0-9][A-Za-z0-9.+-]{0,47}")
_DOCUMENT_FIELDS = {"schema_version", "scope", "kernel_release", "tc_version", "stages"}
_STAGE_FIELDS = {"name", "qdisc_before", "qdisc_after", "samples"}
_SAMPLE_FIELDS = {"sent_before_ns", "sent_after_ns", "observed_ns", "received_frame_hex"}
# The modern iproute2 STATS2 representation places these fields beside options.
_STATS_FIELDS = {"bytes", "packets", "drops", "overlimits", "requeues", "backlog", "qlen"}
_EMPTY_FIELDS = {"overlimits", "requeues", "backlog", "qlen"}


class NetemCalibrationError(ValueError):
    """The retained measurements do not satisfy the fixed calibration contract."""


@dataclass(frozen=True, slots=True)
class CalibrationCase:
    """One fixed configuration with a bounded number of serialized observations."""

    name: str
    count: int
    plan: NetemPlan | None
    wait_ns: int


CALIBRATION_CASES = (
    CalibrationCase("baseline", 8, None, 750_000_000),
    CalibrationCase("delay", 8, NetemPlan(150, 0, None), 750_000_000),
    CalibrationCase("loss", 8, NetemPlan(0, 100, 1), 250_000_000),
    CalibrationCase("slow", 32, NetemPlan(150, 5, 1), 750_000_000),
    CalibrationCase("restored", 8, None, 750_000_000),
)


@dataclass(frozen=True, slots=True)
class CalibrationQdisc:
    """Counters from one verified software root scheduler listing."""

    bytes_count: int
    packets: int
    drops: int
    seed: int | None


def _case_index(case: CalibrationCase) -> int:
    if type(case) is not CalibrationCase or case not in CALIBRATION_CASES:
        raise NetemCalibrationError("Calibration requires one of the fixed cases")
    return CALIBRATION_CASES.index(case)


def calibration_frame(case: CalibrationCase, index: int) -> bytes:
    """Return the unique untagged Ethernet frame for the case and zero-based sample."""
    ordinal = _case_index(case)
    if type(index) is not int or not 0 <= index < CALIBRATION_CASES[ordinal].count:
        raise NetemCalibrationError("Calibration frame index is outside the fixed case")
    return (_FRAME_HEADER + bytes((ordinal, index))).ljust(_FRAME_LENGTH, b"\0")


def _unsigned(value: object, maximum: int) -> bool:
    return type(value) is int and 0 <= value <= maximum


def inspect_calibration_qdisc(case: CalibrationCase, raw: bytes) -> CalibrationQdisc:
    """Check the expected exact qdisc and empty queues before or after one case."""
    plan = CALIBRATION_CASES[_case_index(case)].plan
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_OUTPUT_BYTES:
        raise NetemCalibrationError("Calibration qdisc listing is missing or exceeds its byte limit")
    try:
        listing = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                             parse_float=_finite_float, parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as exc:
        raise NetemCalibrationError("Calibration qdisc listing is invalid ASCII JSON") from exc
    if type(listing) is not list or len(listing) != 1 or type(listing[0]) is not dict:
        raise NetemCalibrationError("Calibration requires exactly one root qdisc")
    row = listing[0]
    if not _STATS_FIELDS <= row.keys() or any(
        not _unsigned(row[key], 2**64 - 1 if key in ("bytes", "packets") else 2**32 - 1) for key in _STATS_FIELDS
    ):
        raise NetemCalibrationError("Calibration qdisc listing lacks exact counters")
    if any(row[key] != 0 for key in _EMPTY_FIELDS):
        raise NetemCalibrationError("Calibration qdisc must report an empty queue with no overruns or requeues")
    try:
        plain = canonical_json([{key: value for key, value in row.items() if key not in _STATS_FIELDS}])
        if plan is None:
            options = _qdisc_options(plain, kind="pfifo", handle="1:")
            if options != {"limit": 1000} or type(options["limit"]) is not int:
                raise NetemCalibrationError("Calibration control requires the fixed pfifo packet limit")
            seed = None
        else:
            seed = _verify_netem(plain, plan)
    except (RecursionError, SimulatorNetemError) as exc:
        raise NetemCalibrationError("Calibration qdisc options differ from the fixed case") from exc
    return CalibrationQdisc(row["bytes"], row["packets"], row["drops"], seed)


def _fields(value: object, keys: set[str], label: str) -> dict[str, object]:
    if type(value) is not dict or value.keys() != keys:
        raise NetemCalibrationError(f"Calibration {label} has unsupported fields")
    return value


def _read_qdisc(case: CalibrationCase, value: object) -> CalibrationQdisc:
    if type(value) is not str or not 0 < len(value) <= _MAX_OUTPUT_BYTES or not value.isascii():
        raise NetemCalibrationError("Calibration requires the original ASCII qdisc listing")
    return inspect_calibration_qdisc(case, value.encode("ascii"))


def _verify_stage(case: CalibrationCase, value: object, previous_observed: int) -> tuple[dict[str, object], int, int]:
    stage = _fields(value, _STAGE_FIELDS, "stage")
    samples = stage["samples"]
    if stage["name"] != case.name or type(samples) is not list or len(samples) != case.count:
        raise NetemCalibrationError("Calibration stage order or sample count differs from the fixed profile")
    before = _read_qdisc(case, stage["qdisc_before"])
    after = _read_qdisc(case, stage["qdisc_after"])
    first = None
    latencies: list[int] = []
    for index, entry in enumerate(samples):
        sample = _fields(entry, _SAMPLE_FIELDS, "sample")
        sent_before, sent_after, observed = (sample[key] for key in ("sent_before_ns", "sent_after_ns", "observed_ns"))
        if (
            not all(_unsigned(timestamp, MAX_COUNTER) for timestamp in (sent_before, sent_after, observed))
            or not previous_observed <= sent_before <= sent_after < observed
        ):
            raise NetemCalibrationError("Calibration sample timestamps overlap or are outside the supported range")
        if first is None:
            first = sent_before
        previous_observed = observed
        elapsed = observed - sent_after
        frame = sample["received_frame_hex"]
        if frame is None:
            if not case.wait_ns <= elapsed <= case.wait_ns + TIMEOUT_SCHEDULER_OVERHANG_NS:
                raise NetemCalibrationError("Calibration timeout falls outside its bounded observation window")
            continue
        if type(frame) is not str or frame != calibration_frame(case, index).hex():
            raise NetemCalibrationError("Calibration received bytes differ from the exact enrolled frame")
        if elapsed > case.wait_ns:
            raise NetemCalibrationError("Calibration frame was observed after its deadline")
        if case.plan is None and observed - sent_before >= _BASELINE_MAX_NS:
            raise NetemCalibrationError("Calibration unshaped control exceeded its latency bound")
        if case.plan is not None and case.plan.delay_ms and elapsed < _DELAY_MIN_NS:
            raise NetemCalibrationError("Calibration delay control did not exhibit its required delay")
        latencies.append(elapsed)

    received = len(latencies)
    timed_out = case.count - received
    packets = after.packets - before.packets
    drops = after.drops - before.drops
    if before.seed != after.seed or (packets, drops) != (received, timed_out) or after.bytes_count < before.bytes_count:
        raise NetemCalibrationError("Calibration qdisc counters or seed disagree with the retained observations")
    if case.name == "loss":
        if received != 0:
            raise NetemCalibrationError("Calibration total-loss control unexpectedly received a frame")
    elif case.name == "slow":
        if received == 0:
            raise NetemCalibrationError("Calibration Slow requires at least one observed frame")
    elif timed_out != 0:
        raise NetemCalibrationError("Calibration delivery control timed out")

    assert first is not None  # Every fixed case has at least one sample.
    return {
        "name": case.name, "sent": case.count, "received": received, "timed_out": timed_out,
        "qdisc_packet_delta": packets, "qdisc_drop_delta": drops,
        "min_send_completion_to_receive_ns": min(latencies, default=None),
        "max_send_completion_to_receive_ns": max(latencies, default=None),
    }, first, previous_observed


def verify_netem_calibration(evidence: bytes) -> dict[str, object]:
    """Check the original observations from the fixed guest-local cases."""
    if type(evidence) is not bytes or not 0 < len(evidence) <= MAX_NETEM_CALIBRATION_BYTES:
        raise NetemCalibrationError("Calibration evidence is missing or exceeds its byte limit")
    try:
        document = decode_json_object(evidence)
        canonical = canonical_json(document)
    except (ValueError, RecursionError) as exc:
        raise NetemCalibrationError("Calibration evidence must be canonical UTF-8 JSON") from exc
    if canonical != evidence:
        raise NetemCalibrationError("Calibration evidence must be canonical UTF-8 JSON")
    data = _fields(document, _DOCUMENT_FIELDS, "document")
    kernel, tc, stages = data["kernel_release"], data["tc_version"], data["stages"]
    if (
        type(data["schema_version"]) is not int or data["schema_version"] != 1 or data["scope"] != _SCOPE
        or type(kernel) is not str or _KERNEL.fullmatch(kernel) is None or type(tc) is not str or _TC.fullmatch(tc) is None
        or type(stages) is not list or len(stages) != len(CALIBRATION_CASES)
    ):
        raise NetemCalibrationError("Calibration document differs from the fixed profile")
    results = []
    origin = None
    previous = 0
    for case, stage in zip(CALIBRATION_CASES, stages, strict=True):
        result, first, previous = _verify_stage(case, stage, previous)
        results.append(result)
        if origin is None:
            origin = first
        if previous - origin > MAX_CALIBRATION_DURATION_NS:
            raise NetemCalibrationError("Calibration observations exceed the overall duration bound")
    return {
        "schema_version": 1, "scope": _SCOPE, "kernel_release": kernel, "tc_version": tc,
        "evidence_sha256": sha256(evidence).hexdigest(), "stages": results,
        "limitations": [
            "Results describe the retained guest calibration and its recorded scheduler counters.",
            "A population loss rate requires a separately sized study.",
            "Paired deployment timing and containment require independent native observations.",
        ],
    }
