# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that recorded Blackout capacity samples substantiate the reported growth."""

from copy import deepcopy
from dataclasses import replace
import errno
import unittest

from test_prepare_evidence_quota import POLICY
from tools.blackout_quota_pressure import QuotaPressure, verify_pressure_report
from tools.evidence_quota_volume import QuotaExhaustion, QuotaSpace
from tools.qualify_blackout_recovery import QualificationError


def _report():
    return {
        "kind": "tmpfs", "errno": errno.ENOSPC, "bytes_written": 2097152, "capacity_bytes": 4194304,
        "inode_capacity": 256, "filler_inode_charge": 1, "retained_growth_bytes": 196608, "retained_growth_inodes": 20,
        "samples": {
            "baseline": {"block_bytes": 4096, "available_bytes": 2162688, "available_inodes": 215},
            "staged": {"block_bytes": 4096, "available_bytes": 2097152, "available_inodes": 211},
            "filled": {"block_bytes": 4096, "available_bytes": 0, "available_inodes": 210},
            "full": {"block_bytes": 4096, "available_bytes": 0, "available_inodes": 208},
            "released": {"block_bytes": 4096, "available_bytes": 2097152, "available_inodes": 209},
            "recovered": {"block_bytes": 4096, "available_bytes": 1966080, "available_inodes": 195},
        },
    }


def _recount(report):
    """Let an inconsistent observation also supply self-consistent growth totals."""
    samples = report["samples"]
    for unit in ("bytes", "inodes"):
        key = "available_" + unit
        report["retained_growth_" + unit] = samples["baseline"][key] - samples["recovered"][key]
    report["bytes_written"] = samples["staged"]["available_bytes"]


class BlackoutQuotaPressureTests(unittest.TestCase):
    def test_reconstructs_the_live_report_including_all_six_samples(self):
        pressure = QuotaPressure(
            QuotaExhaustion(errno.ENOSPC, 2097152, POLICY.capacity_bytes),
            QuotaSpace(4096, 2162688, 215), QuotaSpace(4096, 2097152, 211),
            QuotaSpace(4096, 0, 210), QuotaSpace(4096, 0, 208), QuotaSpace(4096, 2097152, 209),
        )
        pressure.verify_release()
        original = pressure.report(QuotaSpace(4096, 1966080, 195), POLICY)
        self.assertEqual(original, _report())
        verified = verify_pressure_report(original, POLICY)
        original["samples"]["full"]["available_bytes"] = 1
        self.assertEqual(verified, _report())

    def test_matches_the_measured_filler_charge_even_when_it_exceeds_one_inode(self):
        report = _report()
        report["samples"]["filled"]["available_inodes"] = 209
        report["samples"]["full"]["available_inodes"] = 207
        report["filler_inode_charge"] = 2
        self.assertEqual(verify_pressure_report(report, POLICY), report)
        for returned in (1, 3):
            report["samples"]["full"]["available_inodes"] = 209 - returned
            with self.subTest(returned=returned), self.assertRaisesRegex(QualificationError, "released filler"):
                verify_pressure_report(report, POLICY)

    def test_requires_candidate_inodes_and_residual_allowance_separate_from_the_filler(self):
        for filled, full in ((210, 209), (6, 3), (5, 3)):
            report = _report()
            charge = report["samples"]["staged"]["available_inodes"] - filled
            report["filler_inode_charge"] = charge
            report["samples"]["filled"]["available_inodes"] = filled
            report["samples"]["full"]["available_inodes"] = full
            report["samples"]["released"]["available_inodes"] = full + charge
            with self.subTest(filled=filled, full=full), self.assertRaises(QualificationError):
                verify_pressure_report(report, POLICY)

    def test_rejects_missing_extra_and_mistyped_fields_at_every_level(self):
        report = _report()
        paths = [(), ("samples",), *(("samples", key) for key in report["samples"])]
        for path in paths:
            changed = deepcopy(report)
            section = changed
            for name in path:
                section = section[name]
            section["unexpected"] = True
            with self.subTest(path=path, field="unexpected"), self.assertRaises(QualificationError):
                verify_pressure_report(changed, POLICY)
            del section["unexpected"]
            for key in list(section):
                original = section.pop(key)
                with self.subTest(path=path, missing=key), self.assertRaises(QualificationError):
                    verify_pressure_report(changed, POLICY)
                invalid = (False, True, float(original), str(original)) if type(original) is int else ([], None)
                for value in invalid:
                    section[key] = value
                    with self.subTest(path=path, field=key, value=value), self.assertRaises(QualificationError):
                        verify_pressure_report(changed, POLICY)
                section[key] = original
        for value in (None, [], "tmpfs"):
            with self.subTest(report=value), self.assertRaises(QualificationError):
                verify_pressure_report(value, POLICY)

    def test_rejects_changed_allocation_capacity_or_growth(self):
        for field, value in (
            ("kind", "ext4"), ("errno", errno.EIO), ("bytes_written", 0), ("bytes_written", 2093056),
            ("capacity_bytes", 4198400), ("inode_capacity", 255), ("filler_inode_charge", 2),
            ("retained_growth_bytes", 192512), ("retained_growth_inodes", 19),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(QualificationError):
                verify_pressure_report(_report() | {field: value}, POLICY)
        for capacity in (4194305, 32 * 1024 * 1024):
            with self.subTest(capacity=capacity), self.assertRaises(QualificationError):
                verify_pressure_report(_report() | {"capacity_bytes": capacity}, replace(POLICY, capacity_bytes=capacity))
        for policy in (None, replace(POLICY, directory_owner_uid=0)):
            with self.subTest(policy=policy), self.assertRaises(QualificationError):
                verify_pressure_report(_report(), policy)

    def test_rejects_unaccounted_capacity_even_when_growth_is_recomputed(self):
        for stage, available, inodes in (
            ("baseline", 2097152, 215), ("baseline", 4194304, 215), ("baseline", 2162688, 256),
            ("baseline", 2162688, 214), ("staged", 2097152, 210), ("staged", 2097152, 212),
            ("filled", 4096, 210), ("filled", 0, 211), ("filled", 0, 212),
            ("full", 4096, 208), ("full", 0, 209), ("full", 0, 0), ("full", 0, 3), ("full", 0, 4),
            ("released", 2093056, 209), ("released", 2097152, 208), ("released", 2097152, 210),
            ("recovered", 2097152, 195), ("recovered", -4096, 195), ("recovered", 1966080, -1),
            ("recovered", 1966080, 196),
        ):
            report = _report()
            report["samples"][stage].update(available_bytes=available, available_inodes=inodes)
            _recount(report)
            with self.subTest(stage=stage, available=available, inodes=inodes), self.assertRaises(QualificationError):
                verify_pressure_report(report, POLICY)

    def test_block_size_and_alignment_must_hold_through_recovery(self):
        for stage in _report()["samples"]:
            for field in ("available_bytes", "block_bytes"):
                report = _report()
                report["samples"][stage][field] += 1
                _recount(report)
                with self.subTest(stage=stage, field=field), self.assertRaises(QualificationError):
                    verify_pressure_report(report, POLICY)
        for size in (-4096, 0, 1, 6144, 131072):
            report = _report()
            for sample in report["samples"].values():
                sample["block_bytes"] = size
            with self.subTest(block_bytes=size), self.assertRaises(QualificationError):
                verify_pressure_report(report, POLICY)

    def test_shortage_before_dispatch_cannot_produce_a_valid_record(self):
        report = _report()
        for stage in ("baseline", "staged", "released", "recovered"):
            report["samples"][stage]["available_bytes"] -= 1900544
        _recount(report)
        with self.assertRaisesRegex(QualificationError, "staging requirements"):
            verify_pressure_report(report, POLICY)


if __name__ == "__main__":
    unittest.main()
