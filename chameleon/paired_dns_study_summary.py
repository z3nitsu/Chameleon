# SPDX-License-Identifier: GPL-3.0-or-later
"""Summarize bounded guest timing and cutoff observations from a paired DNS study."""

from .events import RawReference
from .paired_dns_measurement import PairedDnsMeasurementError, PairedDnsMeasurementMatch
from .paired_dns_measurement_protocol import ATTEMPT_COUNT, ATTEMPT_WINDOW_NS
from .paired_dns_measurement_receipts import PairedDnsMeasurementAttempt
from .paired_dns_study_plan import MAX_DNS_STUDY_RUNS_PER_COHORT


_MAX_STUDY_ATTEMPTS = MAX_DNS_STUDY_RUNS_PER_COHORT * ATTEMPT_COUNT


def summarize_paired_dns_attempts(matches: tuple[PairedDnsMeasurementMatch, ...]) -> dict[str, object]:
    """Count each verified attempt and bound timings only for timely datagrams."""
    if type(matches) is not tuple or len(matches) > _MAX_STUDY_ATTEMPTS:
        raise PairedDnsMeasurementError("Paired DNS summaries require a bounded tuple of verified attempts")
    deadlines = late = cutoffs_with_tap_response = 0
    lowers: list[int] = []
    uppers: list[int] = []
    for match in matches:
        if (
            type(match) is not PairedDnsMeasurementMatch or type(match.receipt) is not PairedDnsMeasurementAttempt
            or type(match.query) is not RawReference or (match.response is not None and type(match.response) is not RawReference)
        ):
            raise PairedDnsMeasurementError("A paired DNS summary requires verified attempt and TAP references")
        attempt = match.receipt
        if attempt.outcome == "deadline" and attempt.reply is None:
            deadlines += 1
            cutoffs_with_tap_response += match.response is not None
            continue
        if attempt.outcome not in ("datagram", "late") or type(attempt.reply) is not bytes or match.response is None:
            raise PairedDnsMeasurementError("A paired DNS summary has an inconsistent attempt outcome")
        if attempt.outcome == "late":
            late += 1
            continue
        if any(type(clock) is not int for clock in (attempt.send_started_ns, attempt.send_finished_ns, attempt.observed_ns)):
            raise PairedDnsMeasurementError("A paired DNS summary has invalid guest timing")
        bounds = match.send_to_observation_bounds_ns
        if bounds is None or not 0 <= bounds[0] <= bounds[1] < ATTEMPT_WINDOW_NS:
            raise PairedDnsMeasurementError("A paired DNS summary has invalid timely elapsed bounds")
        lowers.append(bounds[0])
        uppers.append(bounds[1])

    timely = len(lowers)
    elapsed = None
    if timely:
        lowers.sort()
        uppers.sort()
        left, right = (timely - 1) // 2, timely // 2
        elapsed = {
            "observations": timely,
            "minimum": [lowers[0], uppers[0]],
            "median": [(lowers[left] + lowers[right]) // 2, (uppers[left] + uppers[right] + 1) // 2],
            "maximum": [lowers[-1], uppers[-1]],
        }
    return {
        "attempt_count": len(matches),
        "observed_before_cutoff": timely,
        "elapsed_receive_cutoffs": deadlines,
        "late_datagrams": late,
        "no_datagram_observed_before_cutoff": deadlines + late,
        "cutoffs_with_tap_response": cutoffs_with_tap_response,
        "timely_elapsed_bounds_ns": elapsed,
    }


def _comparison_values(summary: dict[str, object]) -> tuple[dict[str, int], tuple[int, int] | None]:
    required = {"attempt_count", "no_datagram_observed_before_cutoff", "timely_elapsed_bounds_ns"}
    if type(summary) is not dict or not required <= summary.keys():
        raise PairedDnsMeasurementError("Paired DNS comparison requires a verified summary")
    count = summary["attempt_count"]
    missed = summary["no_datagram_observed_before_cutoff"]
    if type(count) is not int or type(missed) is not int or not 0 <= missed <= count <= _MAX_STUDY_ATTEMPTS:
        raise PairedDnsMeasurementError("Paired DNS comparison summary has invalid attempt counts")
    totals = {"count": missed, "attempt_count": count}
    elapsed = summary["timely_elapsed_bounds_ns"]
    timely = count - missed
    if elapsed is None and timely == 0:
        return totals, None
    if type(elapsed) is not dict or type(elapsed.get("observations")) is not int or not 0 < timely == elapsed["observations"]:
        raise PairedDnsMeasurementError("Paired DNS comparison summary has inconsistent timely observations")
    median = elapsed.get("median")
    if (
        type(median) is not list or len(median) != 2 or any(type(bound) is not int for bound in median)
        or not 0 <= median[0] <= median[1] < ATTEMPT_WINDOW_NS
    ):
        raise PairedDnsMeasurementError("Paired DNS comparison summary has invalid median bounds")
    return totals, (median[0], median[1])


def compare_paired_dns_summaries(reference: dict[str, object], shaped: dict[str, object]) -> dict[str, object]:
    """Compare retained cutoff counts and calculate a bound on the timely median difference."""
    reference_counts, reference_median = _comparison_values(reference)
    shaped_counts, shaped_median = _comparison_values(shaped)
    difference = None
    if reference_median is not None and shaped_median is not None:
        difference = [shaped_median[0] - reference_median[1], shaped_median[1] - reference_median[0]]
    return {
        "shaped_minus_reference_timely_median_ns": difference,
        "no_datagram_observed_before_cutoff": {"reference": reference_counts, "shaped": shaped_counts},
    }
