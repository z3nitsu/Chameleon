# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest

from chameleon.evidence_manifest import canonical_json
from chameleon.netem_calibration import CalibrationQdisc, CALIBRATION_CASES, inspect_calibration_qdisc, verify_netem_calibration
from chameleon.qdisc_statistics import (
    QdiscCounterDelta, QdiscCounters, QdiscStatisticsError, inspect_qdisc_statistics, qdisc_counter_delta,
)
from chameleon.simulation import NetemPlan
from test_netem_calibration import _observations


_BASELINE = {
    "root": True, "kind": "pfifo_fast", "handle": "0:", "refcnt": 2,
    "options": {"bands": 3, "multiqueue": False, "priomap": [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]},
}
_CALIBRATION = {"root": True, "kind": "pfifo", "handle": "1:", "options": {"limit": 1000}}
_NETEM = {
    "root": True, "kind": "netem", "handle": "1:",
    "options": {"limit": 1000, "ecn": False, "gap": 0, "seed": 1,
                "delay": {"delay": 0.15, "jitter": 0, "correlation": 0},
                "loss-random": {"loss": 0.05, "correlation": 0}},
}
_DRAINED = {"bytes": 128, "packets": 2, "drops": 1, "overlimits": 0, "requeues": 0, "backlog": 0, "qlen": 0}


def _listing(row):
    return json.dumps([row], indent=2).encode("ascii") + b"\n"


class QdiscStatisticsTests(unittest.TestCase):
    def test_distinct_paired_and_calibration_baselines(self):
        paired = _listing(_BASELINE | _DRAINED)
        calibration = _listing(_CALIBRATION | _DRAINED)
        self.assertEqual(inspect_qdisc_statistics(paired, plan=None), QdiscCounters(128, 2, 1, None))
        self.assertEqual(inspect_qdisc_statistics(calibration, plan=None, calibration_baseline=True), QdiscCounters(128, 2, 1, None))
        self.assertEqual(inspect_calibration_qdisc(CALIBRATION_CASES[0], calibration), CalibrationQdisc(128, 2, 1, None))
        with self.assertRaises(QdiscStatisticsError):
            inspect_qdisc_statistics(calibration, plan=None)
        with self.assertRaises(QdiscStatisticsError):
            inspect_qdisc_statistics(paired, plan=None, calibration_baseline=True)

    def test_shaping_verifies_effective_options_and_returned_seed(self):
        raw = _listing(_NETEM | _DRAINED)
        self.assertEqual(inspect_qdisc_statistics(raw, plan=NetemPlan(150, 5, 1)), QdiscCounters(128, 2, 1, 1))
        for other in (NetemPlan(149, 5, 1), NetemPlan(150, 5, 2), NetemPlan(150, 6, 1), NetemPlan(True, 5, 1), None):
            with self.subTest(other=other), self.assertRaises(QdiscStatisticsError):
                inspect_qdisc_statistics(raw, plan=other)
        max_seed = 2**64 - 1
        options = {key: value for key, value in _NETEM["options"].items() if key != "loss-random"}
        delay = _listing(_NETEM | _DRAINED | {"options": options | {"seed": max_seed}})
        self.assertEqual(inspect_qdisc_statistics(delay, plan=NetemPlan(150, 0, None)).seed, max_seed)

    def test_rejects_nonexact_rows_invalid_integers_and_busy_queues(self):
        row = _BASELINE | _DRAINED
        malformed = (
            b"", b"0" * 8193, b"\xff", b'[ {"drops":1,"drops":0} ]', b"[NaN]", canonical_json([row, row]),
            _listing({key: value for key, value in row.items() if key != "drops"}),
            *(_listing(row | change) for change in (
                {"bytes": 2**64}, {"packets": True}, {"drops": 2**32}, {"drops": -1}, {"bytes": 128.0},
                {"qlen": 1}, {"backlog": 1}, {"requeues": 1}, {"overlimits": 1}, {"offloaded": True}, {"dev": "eth1"},
            )),
        )
        for raw in malformed:
            with self.subTest(raw=raw[:80]), self.assertRaises(QdiscStatisticsError):
                inspect_qdisc_statistics(raw, plan=None)

    def test_deltas_require_stable_seed_and_coherent_monotonic_stats(self):
        before = QdiscCounters(128, 2, 1, 4)
        self.assertEqual(qdisc_counter_delta(before, QdiscCounters(256, 4, 2, 4)), QdiscCounterDelta(128, 2, 1))
        self.assertEqual(qdisc_counter_delta(before, QdiscCounters(128, 2, 4, 4)), QdiscCounterDelta(0, 0, 3))
        self.assertEqual(qdisc_counter_delta(before, before), QdiscCounterDelta(0, 0, 0))
        for after in (
            QdiscCounters(129, 2, 1, 4), QdiscCounters(128, 3, 1, 4), QdiscCounters(129, 4, 1, 4),
            QdiscCounters(127, 2, 1, 4), QdiscCounters(128, 1, 1, 4), QdiscCounters(128, 2, 0, 4),
            QdiscCounters(128, 2, 1, 5), QdiscCounters(128, 2, 1, None), CalibrationQdisc(128, 2, 1, 4),
        ):
            with self.subTest(after=after), self.assertRaises(QdiscStatisticsError):
                qdisc_counter_delta(before, after)
        with self.assertRaises(QdiscStatisticsError):
            QdiscCounters(128, True, 1, None)

    def test_legacy_calibration_keeps_its_original_counter_acceptance(self):
        document = _observations()
        stage = document["stages"][0]
        before, = json.loads(stage["qdisc_before"])
        after, = json.loads(stage["qdisc_after"])
        stage["qdisc_after"] = _listing(after | {"bytes": before["bytes"]}).decode("ascii")
        report = verify_netem_calibration(canonical_json(document))
        self.assertEqual(report["stages"][0]["qdisc_packet_delta"], 8)
