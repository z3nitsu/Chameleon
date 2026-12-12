# SPDX-License-Identifier: GPL-3.0-or-later

from datetime import UTC, datetime, timedelta
from itertools import combinations_with_replacement, product
import unittest

from chameleon.study_timing import RunWindow, summarize_controller_windows, summarize_windows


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


_CLOCK = {"boot_id": "a" * 8 + "-bbbb-cccc-dddd-eeeeeeeeeeee", "time_namespace_device": 4, "time_namespace_inode": 12}


def command(identifier, a, b, c, d, clock=_CLOCK):
    start = {"before_ns": a, "after_ns": b}
    end = {"before_ns": c, "after_ns": d}
    if clock is not None:
        start["clock"] = clock.copy()
        end["clock"] = clock.copy()
    return {"schema_version": 1 if clock is None else 2, "experiment_id": identifier, "start": start, "end": end}


class ControllerTimingTests(unittest.TestCase):
    def test_positive_outer_gaps_use_the_full_command_brackets_and_preserve_nanoseconds(self):
        t = 2**62
        rows = [command("b", t + 7, t + 9, t + 12, t + 15), command("a", t, t + 1, t + 3, t + 6)]
        self.assertEqual(summarize_controller_windows(rows), {
            "run_count": 2,
            "clock_groups": [{"clock": _CLOCK, "chronological_experiment_ids": ["a", "b"]}],
            "missing_clock_ids": [], "zero_duration_ids": [], "incomparable_pair_count": 0,
            "separated_pairs": [{"experiment_ids": ["a", "b"], "gap_ns": 1}],
            "overlapping_pairs": [], "inconclusive_pairs": [], "strictly_separated": True,
        })
        self.assertIs(summarize_controller_windows(rows[:1])["strictly_separated"], True)

    def test_missing_boot_or_different_time_namespaces_prevent_cross_clock_comparisons(self):
        rows = [
            command("c", 0, 1, 2, 3, dict(_CLOCK, time_namespace_inode=13)),
            command("b", 0, 1, 2, 3, dict(_CLOCK, time_namespace_device=5)),
            command("d", 0, 1, 2, 3, dict(_CLOCK, boot_id="bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee")),
            command("f", 0, 1, 2, 3, None), command("e", 0, 1, 2, 3, None),
            command("a", 0, 1, 2, 3), command("g", 7, 8, 9, 10),
        ]
        report = summarize_controller_windows(rows)
        self.assertEqual(report, summarize_controller_windows(reversed(rows)))
        self.assertEqual([group["chronological_experiment_ids"] for group in report["clock_groups"]],
                         [["a", "g"], ["c"], ["b"], ["d"]])
        self.assertEqual(report["missing_clock_ids"], ["e", "f"])
        self.assertEqual(report["incomparable_pair_count"], 20)
        self.assertEqual(report["separated_pairs"], [{"experiment_ids": ["a", "g"], "gap_ns": 4}])
        self.assertEqual((report["overlapping_pairs"], report["inconclusive_pairs"]), ([], []))
        self.assertIsNone(report["strictly_separated"])
        self.assertIsNone(summarize_controller_windows(rows[3:4])["strictly_separated"])

    def test_ties_and_nested_inner_intervals_prove_overlap_despite_other_uncertainty(self):
        rows = [
            command("b", 0, 2, 10, 15), command("a", 0, 7, 9, 11),
            command("c", 1, 3, 8, 12), command("d", 40, 41, 41, 42), command("e", 10, 12, 14, 16, None),
        ]
        report = summarize_controller_windows(rows)
        self.assertEqual(report, summarize_controller_windows(reversed(rows)))
        self.assertEqual(report["overlapping_pairs"], [
            {"experiment_ids": ["a", "b"], "overlap_ns": 2},
            {"experiment_ids": ["a", "c"], "overlap_ns": 1},
            {"experiment_ids": ["b", "c"], "overlap_ns": 5},
        ])
        self.assertEqual(report["zero_duration_ids"], ["d"])
        self.assertEqual(report["incomparable_pair_count"], 4)
        self.assertEqual(len(report["inconclusive_pairs"]), 3)
        self.assertIs(report["strictly_separated"], False)

    def test_touching_margins_and_empty_windows_leave_separation_unresolved(self):
        for second, reason in (
            ((5, 6, 7, 8), "touching"), ((2, 3, 7, 8), "touching"),
            ((4, 6, 7, 8), "sampling-margins"), ((7, 8, 8, 9), "zero-duration"),
        ):
            with self.subTest(second=second):
                report = summarize_controller_windows([command("a", 0, 1, 3, 5), command("b", *second)])
                self.assertEqual(report["inconclusive_pairs"], [{"experiment_ids": ["a", "b"], "reason": reason}])
                self.assertIsNone(report["strictly_separated"])
        self.assertIsNone(summarize_controller_windows([command("a", 0, 1, 1, 2)])["strictly_separated"])

    def test_all_small_brackets_agree_with_every_possible_placement_of_both_reads(self):
        def placements(bounds):
            a, b, c, d = bounds
            return product(range(a, b + 1), range(c, d + 1))

        brackets = tuple(combinations_with_replacement(range(5), 4))
        for left, right in combinations_with_replacement(brackets, 2):
            result = summarize_controller_windows([command("a", *left), command("b", *right)])
            # The signed separation ranges from a negative overlap to a positive gap.
            values = [max(a, c) - min(b, d) for (a, b), (c, d) in product(placements(left), placements(right))]
            if max(values) < 0:
                self.assertEqual(result["overlapping_pairs"][0]["overlap_ns"], -max(values))
                self.assertIs(result["strictly_separated"], False)
            elif min(values) > 0 and left[1] < left[2] and right[1] < right[2]:
                self.assertEqual(result["separated_pairs"][0]["gap_ns"], min(values))
                self.assertIs(result["strictly_separated"], True)
            else:
                self.assertEqual(len(result["inconclusive_pairs"]), 1)
                self.assertIsNone(result["strictly_separated"])

    def test_bounded_selection_rejects_duplicate_runs_reversed_brackets_and_clock_changes(self):
        rows = [command(str(i), i * 5, i * 5 + 1, i * 5 + 2, i * 5 + 3) for i in range(16)]
        self.assertEqual(len(summarize_controller_windows(rows)["separated_pairs"]), 120)
        changed = command("x", 0, 1, 2, 3)
        changed["end"]["clock"]["time_namespace_inode"] += 1
        for invalid in (
            [], rows + [command("x", 1, 2, 3, 4)], [rows[0], rows[0]], [changed],
            [command("x", 0, 3, 2, 4)], [command("x", False, 1, 2, 3)], [{**rows[0], "schema_version": 3}],
        ):
            with self.subTest(size=len(invalid)), self.assertRaises(ValueError):
                summarize_controller_windows(invalid)
