# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the retained guest calibration contract without starting a guest."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from chameleon.evidence_manifest import canonical_json
from chameleon.netem_calibration import (
    CALIBRATION_CASES, MAX_CALIBRATION_DURATION_NS, MAX_NETEM_CALIBRATION_BYTES, TIMEOUT_SCHEDULER_OVERHANG_NS,
    NetemCalibrationError, calibration_frame, inspect_calibration_qdisc, verify_netem_calibration,
)


def _listing(case, *, packets=3, drops=1, seed=8241):
    plan = case.plan
    options = {"limit": 1000}
    if plan is not None:
        options.update(ecn=False, gap=0, seed=seed if plan.loss_seed is None else plan.loss_seed)
        if plan.delay_ms:
            options["delay"] = {"delay": plan.delay_ms / 1000, "jitter": 0, "correlation": 0}
        if plan.packet_loss_percent:
            options["loss-random"] = {"loss": plan.packet_loss_percent / 100, "correlation": 0}
    return json.dumps([{
        "kind": "pfifo" if plan is None else "netem", "handle": "1:", "root": True, "refcnt": 2,
        "options": options, "bytes": 60 * packets, "packets": packets, "drops": drops,
        "overlimits": 0, "requeues": 0, "backlog": 0, "qlen": 0,
    }], separators=(",", ":")) + "\n"


def _observations(*, slow_timeouts=3, slow_expired=None):
    now = 1_000_000_000
    stages = []
    for case in CALIBRATION_CASES:
        if case.name == "slow":
            expired = range(case.count - slow_timeouts + 1, case.count + 1) if slow_expired is None else slow_expired
        else:
            expired = range(1, case.count + 1) if case.name == "loss" else ()
        lost = len(expired)
        received = case.count - lost
        samples = []
        for index in range(case.count):
            sent_before = now
            sent_after = now + 50_000
            if index + 1 not in expired:
                elapsed = 149_999_999 if case.plan is not None else 5_123_456
                frame = calibration_frame(case, index).hex()
            else:
                elapsed = case.wait_ns + 50_000
                frame = None
            observed = sent_after + elapsed
            samples.append({"sent_before_ns": sent_before, "sent_after_ns": sent_after,
                            "observed_ns": observed, "received_frame_hex": frame})
            now = observed + 1_500_000
        stages.append({"name": case.name, "qdisc_before": _listing(case),
                       "qdisc_after": _listing(case, packets=3 + received, drops=1 + lost), "samples": samples})
    return {"schema_version": 1, "scope": "guest-netem-calibration", "kernel_release": "7.0.0-44-generic",
            "tc_version": "6.19.0", "stages": stages}


class NetemCalibrationTests(unittest.TestCase):
    def test_calibration_frames_are_distinct_fixed_local_ethernet_records(self):
        frames = [calibration_frame(case, index) for case in CALIBRATION_CASES for index in range(case.count)]
        self.assertEqual(len(set(frames)), 64)
        for frame in frames:
            self.assertEqual(len(frame), 60)
            self.assertEqual(frame[:14], bytes.fromhex("02000000780202000000780188b5"))
            self.assertEqual(frame[-10:], bytes(10))
        for value in (True, -1, 8):
            with self.subTest(value=value), self.assertRaises(NetemCalibrationError):
                calibration_frame(CALIBRATION_CASES[0], value)
        with self.assertRaises(NetemCalibrationError):
            calibration_frame(replace(CALIBRATION_CASES[0], count=9), 0)

    def test_verifies_controls_and_reports_observed_slow_counts_without_a_rate_threshold(self):
        for slow_timeouts in (0, 3):
            with self.subTest(slow_timeouts=slow_timeouts):
                raw = canonical_json(_observations(slow_timeouts=slow_timeouts))
                report = verify_netem_calibration(raw)
                self.assertEqual(report["evidence_sha256"], sha256(raw).hexdigest())
                self.assertEqual(report["scope"], "guest-netem-calibration")
                self.assertEqual(report["kernel_release"], "7.0.0-44-generic")
                stages = report["stages"]
                self.assertEqual([stage["name"] for stage in stages], [case.name for case in CALIBRATION_CASES])
                self.assertEqual([stage["received"] for stage in stages], [8, 8, 0, 32 - slow_timeouts, 8])
                self.assertEqual([stage["qdisc_drop_delta"] for stage in stages], [0, 0, 8, slow_timeouts, 0])
                self.assertEqual(stages[0]["timeout_ordinals"], [])
                self.assertEqual(stages[2]["timeout_ordinals"], list(range(1, 9)))
                self.assertEqual(stages[3]["timeout_ordinals"], list(range(33 - slow_timeouts, 33)))
                self.assertEqual(stages[1]["min_send_completion_to_receive_ns"], 149_999_999)
                self.assertIsNone(stages[2]["max_send_completion_to_receive_ns"])

    def test_equal_drop_totals_preserve_the_order_of_expired_receive_windows(self):
        for expired in ([1, 7, 32], [2, 4, 9]):
            with self.subTest(expired=expired):
                source = _observations(slow_expired=expired)
                stage = verify_netem_calibration(canonical_json(source))["stages"][3]
                self.assertEqual(stage["qdisc_drop_delta"], len(expired))
                self.assertEqual(stage["timeout_ordinals"], expired)

    def test_slow_requires_the_measured_delay_even_with_correct_qdisc_and_counters(self):
        source = _observations(slow_timeouts=0)
        slow = next(stage for stage in source["stages"] if stage["name"] == "slow")
        first = slow["samples"][0]
        first["observed_ns"] = first["sent_after_ns"] + 145_000_000
        report = verify_netem_calibration(canonical_json(source))
        self.assertEqual(report["stages"][3]["min_send_completion_to_receive_ns"], 145_000_000)
        first["observed_ns"] -= 1
        with self.assertRaisesRegex(NetemCalibrationError, "required delay"):
            verify_netem_calibration(canonical_json(source))

    def test_stats_are_exact_native_fields_and_reject_nonempty_or_offloaded_root(self):
        case = CALIBRATION_CASES[0]
        raw = _listing(case).encode("ascii")
        stats = inspect_calibration_qdisc(case, raw)
        self.assertEqual((stats.bytes_count, stats.packets, stats.drops, stats.seed), (180, 3, 1, None))
        row, = json.loads(raw)
        for altered in (
            row | {"qlen": 1}, row | {"backlog": "0b"}, row | {"packets": True}, row | {"offloaded": True},
            row | {"dev": "eth1"}, row | {"kind": "pfifo_fast"}, row | {"options": {"limit": 1000.0}},
            {key: value for key, value in row.items() if key != "drops"},
        ):
            with self.subTest(altered=altered), self.assertRaises(NetemCalibrationError):
                inspect_calibration_qdisc(case, canonical_json([altered]))
        for altered in (canonical_json([row, row]), b'[{"packets": 0, "packets": 2}]'):
            with self.subTest(raw=altered), self.assertRaises(NetemCalibrationError):
                inspect_calibration_qdisc(case, altered)

    def test_refuses_reframed_or_noncanonical_evidence_and_controls_out_of_order(self):
        source = _observations()
        wrong_order = deepcopy(source)
        wrong_order["stages"][0], wrong_order["stages"][1] = wrong_order["stages"][1], wrong_order["stages"][0]
        fewer = deepcopy(source)
        fewer["stages"][0]["samples"].pop()
        for raw in (
            canonical_json(source) + b"\n", b"{" * (MAX_NETEM_CALIBRATION_BYTES + 1),
            canonical_json(source | {"schema_version": True}), canonical_json(source | {"kernel_release": "internal/path"}),
            canonical_json(wrong_order), canonical_json(fewer),
        ):
            with self.subTest(prefix=raw[:70]), self.assertRaises(NetemCalibrationError):
                verify_netem_calibration(raw)

    def test_each_sample_has_its_own_exact_frame_and_bounded_clock_window(self):
        for mutation in ("wrong-frame", "late-receive", "early-timeout", "late-timeout", "overlap", "whole-run"):
            with self.subTest(mutation=mutation), self.assertRaises(NetemCalibrationError):
                source = _observations()
                baseline, delay, loss, _, restored = source["stages"]
                if mutation == "wrong-frame":
                    baseline["samples"][0]["received_frame_hex"] = baseline["samples"][1]["received_frame_hex"]
                elif mutation == "late-receive":
                    sample = delay["samples"][-1]
                    sample["observed_ns"] = sample["sent_after_ns"] + CALIBRATION_CASES[1].wait_ns + 1
                elif mutation == "early-timeout":
                    loss["samples"][0]["observed_ns"] -= 50_001
                elif mutation == "late-timeout":
                    loss["samples"][-1]["observed_ns"] += TIMEOUT_SCHEDULER_OVERHANG_NS
                elif mutation == "overlap":
                    baseline["samples"][1]["sent_before_ns"] = baseline["samples"][0]["observed_ns"] - 1
                else:
                    for sample in restored["samples"]:
                        for key in ("sent_before_ns", "sent_after_ns", "observed_ns"):
                            sample[key] += MAX_CALIBRATION_DURATION_NS
                verify_netem_calibration(canonical_json(source))

    def test_requires_counter_deltas_seed_and_positive_controls(self):
        for mutation, message in (
            ("delta", "counters or seed"), ("seed", "counters or seed"), ("early", "required delay"),
            ("slow", "Slow requires at least one"), ("baseline", "latency bound"),
        ):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(NetemCalibrationError, message):
                source = _observations(slow_timeouts=32 if mutation == "slow" else 3)
                baseline, delay, loss, _, _ = source["stages"]
                if mutation == "delta":
                    loss["qdisc_after"] = _listing(CALIBRATION_CASES[2], drops=8)
                elif mutation == "seed":
                    delay["qdisc_after"] = _listing(CALIBRATION_CASES[1], packets=11, seed=2600)
                elif mutation == "early":
                    delay["samples"][0]["observed_ns"] = delay["samples"][0]["sent_after_ns"] + 144_999_999
                elif mutation == "baseline":
                    baseline["samples"][0]["sent_before_ns"] = baseline["samples"][0]["observed_ns"] - 100_000_000
                verify_netem_calibration(canonical_json(source))


if __name__ == "__main__":
    unittest.main()
