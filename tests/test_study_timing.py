# SPDX-License-Identifier: GPL-3.0-or-later

from datetime import UTC, datetime, timedelta
from itertools import combinations_with_replacement
import unittest

from chameleon.study_timing import RunWindow, summarize_windows


_ORIGIN = datetime(2024, 2, 29, 23, 59, 59, 999998, tzinfo=UTC)


def window(identifier, start, end, binding="a"):
    return RunWindow(
        identifier, binding, _ORIGIN + timedelta(microseconds=start), _ORIGIN + timedelta(microseconds=end),
    )


class StudyTimingTests(unittest.TestCase):
    def test_nested_runs_and_ties_keep_each_conflict_without_counting_time_twice(self):
        rows = [window("b", 0, 4), window("c", 1, 5, "b"), window("a", 0, 7), window("d", 8, 10)]
        report = summarize_windows(rows)
        self.assertEqual(report, summarize_windows(reversed(rows)))
        self.assertEqual(report["chronological_experiment_ids"], ["a", "b", "c", "d"])
        self.assertEqual(report["overlapping_pairs"], [
            {"experiment_ids": ["a", "b"], "same_deployment": True, "overlap_us": 4},
            {"experiment_ids": ["a", "c"], "same_deployment": False, "overlap_us": 4},
            {"experiment_ids": ["b", "c"], "same_deployment": False, "overlap_us": 3},
        ])
        self.assertEqual(report["sum_duration_us"], 17)
        self.assertEqual(report["span_us"], 10)
        self.assertEqual(report["covered_us"], 9)
        self.assertEqual(report["uncovered_us"], 1)
        self.assertEqual(report["concurrent_us"], 5)
        self.assertEqual(report["peak_active"], 3)
        self.assertFalse(report["strictly_separated"])

    def test_touching_positive_intervals_are_distinct_from_empty_windows(self):
        rows = [window("a", 0, 2), window("b", 2, 3), window("c", 2, 2), window("d", 1, 1)]
        report = summarize_windows(rows)
        self.assertEqual(report["touching_pairs"], [{"experiment_ids": ["a", "b"], "same_deployment": True}])
        self.assertEqual(report["overlapping_pairs"], [])
        self.assertEqual(report["zero_duration_ids"], ["d", "c"])
        self.assertEqual(report["peak_active"], 1)
        self.assertEqual(report["concurrent_us"], 0)
        self.assertFalse(report["strictly_separated"])
        self.assertFalse(summarize_windows(rows[:2])["strictly_separated"])

    def test_utc_precision_survives_long_intervals(self):
        start = datetime.min.replace(tzinfo=UTC)
        end = datetime.max.replace(tzinfo=UTC)
        report = summarize_windows([RunWindow("a", "x", start, end)])
        self.assertEqual(report["sum_duration_us"], 315537897599999999)
        self.assertEqual(report["span_us"], report["covered_us"])
        self.assertTrue(report["strictly_separated"])

    def test_all_small_triples_match_independent_microsecond_counts(self):
        intervals = tuple(combinations_with_replacement(range(5), 2))
        for triple in combinations_with_replacement(intervals, 3):
            with self.subTest(triple=triple):
                rows = [window(str(i), start, end) for i, (start, end) in enumerate(triple)]
                result = summarize_windows(rows)
                start = min(a for a, _ in triple)
                end = max(b for _, b in triple)
                counts = [sum(a <= t < b for a, b in triple) for t in range(start, end)]
                self.assertEqual(result["sum_duration_us"], sum(counts))
                self.assertEqual(result["covered_us"], sum(n > 0 for n in counts))
                self.assertEqual(result["concurrent_us"], sum(n >= 2 for n in counts))
                self.assertEqual(result["uncovered_us"], counts.count(0))
                self.assertEqual(result["peak_active"], max(counts, default=0))
                self.assertEqual(result["strictly_separated"], all(a < b for a, b in triple)
                                 and triple[0][1] < triple[1][0] and triple[1][1] < triple[2][0])

    def test_refuses_empty_reversed_or_duplicated_selections(self):
        for rows in ([], [window("a", 3, 2)], [window("a", 0, 1), window("a", 2, 3)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                summarize_windows(rows)
