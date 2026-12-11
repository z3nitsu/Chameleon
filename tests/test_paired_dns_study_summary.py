# SPDX-License-Identifier: GPL-3.0-or-later

import unittest

from chameleon.events import RawReference
from chameleon.paired_dns_measurement import PairedDnsMeasurementError, PairedDnsMeasurementMatch
from chameleon.paired_dns_measurement_protocol import ATTEMPT_COUNT, ATTEMPT_WINDOW_NS, attempt_identity
from chameleon.paired_dns_measurement_receipts import PairedDnsMeasurementAttempt
from chameleon.paired_dns_study_summary import compare_paired_dns_summaries, summarize_paired_dns_attempts


def attempt(index, *, elapsed=(4, 5), outcome="datagram", tap_response=True):
    port, transaction = attempt_identity(index)
    start = index * ATTEMPT_WINDOW_NS * 2
    cutoff = start + ATTEMPT_WINDOW_NS
    lower, upper = elapsed
    finished = start + upper - lower
    observed = start + upper if outcome == "datagram" else cutoff
    receipt = PairedDnsMeasurementAttempt(
        index, port, transaction, start, finished, cutoff, finished, observed, outcome,
        None if outcome == "deadline" else b"reply", RawReference("stdout", index * 20, 20),
    )
    query = RawReference("paired-dns-pcap", index * 128, 64)
    response = RawReference("paired-dns-pcap", index * 128 + 64, 64) if tap_response else None
    return PairedDnsMeasurementMatch(receipt, query, response)


class PairedDnsStudySummaryTests(unittest.TestCase):
    def test_counts_keep_deadlines_late_datagrams_and_tap_replies_distinct(self):
        timely = tuple(attempt(index, elapsed=elapsed) for index, elapsed in enumerate(((6, 6), (2, 9), (7, 12), (3, 5))))
        measured = summarize_paired_dns_attempts((*timely,
            attempt(4, outcome="deadline"), attempt(5, outcome="late"),
            attempt(6, outcome="deadline", tap_response=False), attempt(7, outcome="deadline", tap_response=False),
        ))
        self.assertEqual(measured, {
            "attempt_count": 8,
            "observed_before_cutoff": 4,
            "elapsed_receive_cutoffs": 3,
            "late_datagrams": 1,
            "no_datagram_observed_before_cutoff": 4,
            "cutoffs_with_tap_response": 1,
            "timely_elapsed_bounds_ns": {
                "observations": 4, "minimum": [2, 5], "median": [4, 8], "maximum": [7, 12],
            },
        })

    def test_odd_order_statistics_sort_interval_endpoints_independently(self):
        measured = summarize_paired_dns_attempts((attempt(0, elapsed=(2, 9)), attempt(1, elapsed=(3, 5)), attempt(2, elapsed=(6, 6))))
        self.assertEqual(measured["timely_elapsed_bounds_ns"], {
            "observations": 3, "minimum": [2, 5], "median": [3, 6], "maximum": [6, 9],
        })

    def test_comparison_reports_signed_median_interval_and_exact_denominators(self):
        reference = summarize_paired_dns_attempts((attempt(0, elapsed=(20, 40)), attempt(1, outcome="deadline")))
        shaped = summarize_paired_dns_attempts((
            attempt(0, elapsed=(30, 70)), attempt(1, outcome="late"), attempt(2, outcome="deadline", tap_response=False),
        ))
        self.assertEqual(compare_paired_dns_summaries(reference, shaped), {
            "shaped_minus_reference_timely_median_ns": [-10, 50],
            "no_datagram_observed_before_cutoff": {
                "reference": {"count": 1, "attempt_count": 2},
                "shaped": {"count": 2, "attempt_count": 3},
            },
        })
        self.assertEqual(compare_paired_dns_summaries(shaped, reference)["shaped_minus_reference_timely_median_ns"], [-50, 10])

    def test_empty_or_all_missed_has_no_imputed_time(self):
        empty = summarize_paired_dns_attempts(())
        missed = summarize_paired_dns_attempts((attempt(0, outcome="late"), attempt(1, outcome="deadline")))
        received = summarize_paired_dns_attempts((attempt(0),))
        for baseline, shaped in ((empty, missed), (missed, received), (received, missed)):
            self.assertIsNone(compare_paired_dns_summaries(baseline, shaped)["shaped_minus_reference_timely_median_ns"])
        self.assertIsNone(empty["timely_elapsed_bounds_ns"])
        self.assertIsNone(missed["timely_elapsed_bounds_ns"])
        self.assertEqual(missed["no_datagram_observed_before_cutoff"], 2)

    def test_cohort_bound_allows_reused_attempt_ids_in_different_runs(self):
        run = tuple(attempt(index) for index in range(ATTEMPT_COUNT))
        maximum = summarize_paired_dns_attempts(run * 8)
        self.assertEqual((maximum["attempt_count"], maximum["observed_before_cutoff"]), (64, 64))
        for invalid in (run * 8 + run[:1], list(run), (None,), (attempt(0, elapsed=(3, 2)),), (attempt(0, tap_response=False),)):
            with self.subTest(invalid=type(invalid)), self.assertRaises(PairedDnsMeasurementError):
                summarize_paired_dns_attempts(invalid)

    def test_comparison_refuses_inconsistent_counts_or_median_bounds(self):
        summary = summarize_paired_dns_attempts((attempt(0),))
        for change in (
            {"attempt_count": True}, {"no_datagram_observed_before_cutoff": 2}, {"timely_elapsed_bounds_ns": None},
            {"timely_elapsed_bounds_ns": {"observations": 2, "median": [4, 5]}},
            {"timely_elapsed_bounds_ns": {"observations": 1, "median": [5, 4]}},
            {"timely_elapsed_bounds_ns": {"observations": 1, "median": [4, ATTEMPT_WINDOW_NS]}},
        ):
            with self.subTest(change=change), self.assertRaises(PairedDnsMeasurementError):
                compare_paired_dns_summaries(summary | change, summary)
