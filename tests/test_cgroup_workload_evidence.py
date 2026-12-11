# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from hashlib import sha256
import unittest

from chameleon.cgroup_workload_evidence import (
    CGROUP_WORKLOAD_ARTIFACT,
    MAX_CGROUP_WORKLOAD_BYTES,
    NativeCgroupWorkload,
    encode_cgroup_workload,
    verify_cgroup_workload,
)
from chameleon.config import decode_json_object
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.qemu_batch_journal import BatchGeneration


def snapshot(start: int, end: int, processes: int, *, peak: int, usage: int) -> dict[str, object]:
    return {
        "schema_version": 1, "scope": "current-cgroup-v2-counters", "scope_sha256": "d" * 64,
        "window_start_ns": start, "window_end_ns": end, "process_count": processes,
        "descendants": 0, "dying_descendants": 0,
        "memory_current_bytes": 14, "lifetime_memory_peak_bytes": peak,
        "cpu_usage_usec": usage, "cpu_user_usec": usage - 2, "cpu_system_usec": 2,
        "raw": {
            "memory.current": "14\n", "memory.peak": f"{peak}\n",
            "cpu.stat": f"usage_usec {usage}\nuser_usec {usage - 2}\nsystem_usec 2\n",
            "cgroup.stat": "nr_descendants 0\nnr_dying_descendants 0\n",
        },
    }


class CgroupWorkloadEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.workload = NativeCgroupWorkload(
            run_id="b" * 32, boot_id="12345678-abcd-4321-9876-567890abcdef", controller_pid=6,
            guests=(BatchGeneration(12, 2, "a" * 64), BatchGeneration(7, 1, "c" * 64)),
            before=snapshot(1, 2, 1, peak=18, usage=5),
            admitted=snapshot(2, 3, 3, peak=28, usage=7),
            retired=snapshot(6, 8, 1, peak=33, usage=14),
        )
        self.raw = encode_cgroup_workload(self.workload)

    def verify(self, raw: bytes, **changes):
        arguments = {
            "run_id": self.workload.run_id, "boot_id": self.workload.boot_id,
            "guests": self.workload.guests, "broker_window": (2, 6), "first_resume_ns": 3,
        }
        return verify_cgroup_workload(raw, **(arguments | changes))

    def test_sorts_generations_and_returns_original_counter_measurements(self):
        document = decode_json_object(self.raw)
        self.assertEqual([row["pid"] for row in document["guests"]], [7, 12])
        self.assertEqual(self.raw, encode_cgroup_workload(replace(self.workload, guests=self.workload.guests[::-1])))
        self.assertEqual(self.verify(self.raw), {
            "scope": "native-udp-batch-cgroup-v2", "scope_sha256": "d" * 64,
            "window_start_ns": 1, "window_end_ns": 8, "guest_count": 2,
            "cpu_usage_delta_usec": 9, "memory_peak_before_bytes": 18, "lifetime_memory_peak_bytes": 33,
            "peak_increased_during_observation": True,
            "artifact": CGROUP_WORKLOAD_ARTIFACT, "artifact_sha256": sha256(self.raw).hexdigest(),
        })

    def test_equal_lifetime_peaks_do_not_imply_zero_memory_usage(self):
        raw = encode_cgroup_workload(replace(
            self.workload,
            admitted=snapshot(2, 3, 3, peak=18, usage=7),
            retired=snapshot(6, 8, 1, peak=18, usage=14),
        ))
        report = self.verify(raw)
        self.assertEqual(report["lifetime_memory_peak_bytes"], 18)
        self.assertIs(report["peak_increased_during_observation"], False)

    def test_refuses_foreign_pins_and_inconsistent_broker_timing(self):
        changes = (
            {"run_id": "e" * 32}, {"boot_id": "abcdef01-abcd-4321-9876-567890abcdef"},
            {"guests": (replace(self.workload.guests[0], start_ticks=3), self.workload.guests[1])},
            {"first_resume_ns": 2}, {"first_resume_ns": 6}, {"broker_window": (1, 6)},
            {"broker_window": (3, 6)}, {"broker_window": (2, 7)}, {"broker_window": (2, True)},
        )
        for arguments in changes:
            with self.subTest(arguments=arguments), self.assertRaises(EvidenceError):
                self.verify(self.raw, **arguments)

    def test_refuses_resealed_counter_scope_and_roster_inconsistency(self):
        for field, value in (("process_count", True), ("cpu_usage_usec", 8), ("scope_sha256", "a" * 64)):
            with self.subTest(field=field), self.assertRaises(EvidenceError):
                document = decode_json_object(self.raw)
                document["admitted"][field] = value
                self.verify(canonical_json(document) + b"\n")
        document = decode_json_object(self.raw)
        document["guests"][0]["start_ticks"] = True
        with self.assertRaises(EvidenceError):
            self.verify(canonical_json(document) + b"\n")
        document = decode_json_object(self.raw)
        document["controller_pid"] = self.workload.guests[1].pid
        with self.assertRaises(EvidenceError):
            self.verify(canonical_json(document) + b"\n")

    def test_refuses_malformed_raw_counters_descendants_and_counter_rollbacks(self):
        for field, value in (
            ("cpu.stat", "usage_usec 7\nuser_usec 5\nsystem_usec 2\nusage_usec 7\n"),
            ("memory.peak", "028\n"),
            ("cgroup.stat", "nr_descendants 0\nnr_dying_descendants 1\n"),
        ):
            with self.subTest(field=field), self.assertRaises(EvidenceError):
                document = decode_json_object(self.raw)
                document["admitted"]["raw"][field] = value
                self.verify(canonical_json(document) + b"\n")
        for peak, usage in ((25, 14), (33, 6)):
            with self.subTest(peak=peak, usage=usage), self.assertRaises(EvidenceError):
                encode_cgroup_workload(replace(self.workload, retired=snapshot(6, 8, 1, peak=peak, usage=usage)))

    def test_refuses_noncanonical_duplicate_and_oversized_artifacts(self):
        duplicate_run = b'{"run_id":"' + self.workload.run_id.encode("ascii") + b'",' + self.raw[1:]
        for raw in (self.raw[:-1], b" " + self.raw, duplicate_run, b" " * (MAX_CGROUP_WORKLOAD_BYTES + 1)):
            with self.subTest(extent=len(raw)), self.assertRaises(EvidenceError):
                self.verify(raw)


if __name__ == "__main__":
    unittest.main()
