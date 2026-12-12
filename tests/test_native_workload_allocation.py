# SPDX-License-Identifier: GPL-3.0-or-later
"""Check storage accounting across a series of verified native workload packets."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from shutil import copytree
import sys
import unittest
from unittest.mock import patch

from chameleon import isolation_study_packet, native_packet_allocation as allocation, udp_peer_probe_batch_packet
from chameleon.__main__ import main
from chameleon.evidence_manifest import EvidenceError
from chameleon.native_workload_study import compare_native_workloads
import test_isolation_workload_study as isolation
import test_native_workload_study as udp


def _cli(kind, packets):
    args = ["network", "compare-workloads", "--kind", kind, "--include-storage"]
    for directory, pin in packets:
        args.extend(("--packet", str(directory), pin))
    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
        code = main(args)
    return code, stdout.getvalue(), stderr.getvalue()


class NativeWorkloadAllocationTests(unittest.TestCase):
    def fixture(self, cls=udp.NativeWorkloadStudyTests):
        case = cls()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def test_storage_requires_explicit_boolean_and_the_default_keeps_the_original_report(self):
        case = self.fixture()
        packets = (case.first, case._write(2))
        baseline = compare_native_workloads(packets, kind="udp-batch")
        self.assertEqual(baseline, compare_native_workloads(packets, kind="udp-batch", include_storage=False))
        self.assertEqual(baseline["schema_version"], 1)
        self.assertNotIn("storage", baseline)
        self.assertNotIn("allocated_packet_bytes", baseline["extrema"])
        for row in baseline["runs"]:
            self.assertNotIn("storage", row)
            self.assertNotIn("allocated_packet_bytes", row)
        for bad in (1, None, "yes"):
            with self.subTest(selection=bad), self.assertRaises(EvidenceError):
                compare_native_workloads(packets, kind="udp-batch", include_storage=bad)

    @unittest.skipIf(sys.platform == "linux", "Linux has native allocation counters")
    def test_non_linux_cli_refuses_to_estimate_allocated_bytes(self):
        case = self.fixture()
        code, out, err = _cli("udp-batch", (case.first, case._write(2)))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Linux", json.loads(err)["error"])

    def assert_measured_series(self, kind, packets):
        original = compare_native_workloads(packets, kind=kind)
        # The workload and allocation must come from the same descriptor-relative
        # reads. A second path-based replay could see a different directory.
        reader = udp_peer_probe_batch_packet if kind == "udp-batch" else isolation_study_packet
        with patch.object(reader, "_read_file", side_effect=AssertionError("packet reopened by path")):
            code, out, err = _cli(kind, reversed(packets))
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertIs(report["ok"], True)
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["workload_inputs_sha256"], original["workload_inputs_sha256"])
        self.assertEqual(report["workload_inputs"], original["workload_inputs"])
        amounts = {}
        logical = 0
        for row, prior, (directory, pin) in zip(report["runs"], original["runs"], packets, strict=True):
            self.assertNotIn(str(directory), out)
            self.assertEqual({key: row[key] for key in prior}, prior)
            measured = row["storage"].copy()
            single = allocation.measure_native_packet_allocation(directory, kind=kind, manifest_sha256=pin)
            for reading in (measured, single):
                reading.pop("checked_at_utc")
            self.assertEqual(measured, single)
            self.assertEqual(measured["run_id"], directory.name)
            self.assertEqual(measured["manifest_sha256"], pin)
            files = []
            for path in sorted(directory.iterdir(), key=lambda p: p.name):
                info = path.stat()
                files.append({"artifact": path.name, "logical_bytes": info.st_size, "allocated_bytes": info.st_blocks * 512})
            self.assertEqual(measured["files"], files)
            self.assertIn("complete.json", {item["artifact"] for item in files})
            self.assertEqual(row["logical_packet_bytes"], sum(item["logical_bytes"] for item in files))
            logical += row["logical_packet_bytes"]
            amounts[directory.name] = directory.stat().st_blocks * 512 + sum(item["allocated_bytes"] for item in files)
            self.assertEqual(row["allocated_packet_bytes"], amounts[directory.name])
        self.assertEqual(report["storage"]["stat_block_bytes"], 512)
        self.assertEqual(report["storage"]["total_logical_bytes"], logical)
        self.assertEqual(report["storage"]["total_allocated_bytes"], sum(amounts.values()))
        extrema = report["extrema"]["allocated_packet_bytes"]
        for key, value in (("minimum", min(amounts.values())), ("maximum", max(amounts.values()))):
            self.assertEqual(extrema[key], value)
            self.assertEqual(extrema[key + "_runs"], [run_id for run_id, size in amounts.items() if size == value])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
    def test_cli_measures_profiled_udp_batches_in_observation_order(self):
        case = self.fixture()
        profile = case._profile()
        first, second, third = (case._write(i, profile=profile, memory={"limit": 1 << 30}) for i in (2, 3, 4))
        pin = udp.extend_console(third[0], "beta.receiver.raw", 64 * 1024)
        self.assert_measured_series("udp-batch", (first, second, (third[0], pin)))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
    def test_cli_measures_isolation_studies_in_distinct_parent_directories(self):
        case = self.fixture(isolation.IsolationWorkloadStudyTests)
        second = case._write(case.groups, isolation._repeat(case.original))
        self.assert_measured_series("isolation-study", (case.first, second))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
    def test_storage_cannot_waive_manifest_membership_or_workload_compatibility(self):
        case = self.fixture()
        second = case._write(2)
        for peer in ((second[0], "0" * 64), case._write(3, membership="count-only"), case._write(4, segment="other")):
            with self.subTest(peer=peer[0].name):
                code, out, err = _cli("udp-batch", (case.first, peer))
                self.assertEqual((code, out), (1, ""))
                self.assertIs(json.loads(err)["ok"], False)
                self.assertNotIn(str(case.root), err)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
    def test_first_packet_is_still_protected_while_the_final_marker_is_read(self):
        case = self.fixture()
        packets = (case.first, case._write(2), case._write(3))
        first = case.first[0] / "workload-resources.json"
        old = first.stat()
        last = packets[-1][0].stat()
        observe = allocation._observed_file

        @contextmanager
        def change_earlier_packet(fd, name, maximum, device, seen):
            with observe(fd, name, maximum, device, seen) as stream:
                if name == "complete.json" and os.path.samestat(os.fstat(fd), last):
                    os.utime(first, ns=(old.st_atime_ns, old.st_mtime_ns - 2_000_000_000))
                yield stream

        with patch.object(allocation, "_observed_file", change_earlier_packet):
            with self.assertRaisesRegex(EvidenceError, "changed"):
                compare_native_workloads(packets, kind="udp-batch", include_storage=True)
        self.assertNotEqual(first.stat().st_mtime_ns, old.st_mtime_ns)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
    def test_identical_later_packet_substituted_during_first_read_is_rejected(self):
        case = self.fixture()
        second = case._write(2)
        clone = copytree(second[0], case.root / "copy")
        first = case.first[0].stat()
        observe = allocation._observed_file

        @contextmanager
        def switch_directories(fd, name, maximum, device, seen):
            with observe(fd, name, maximum, device, seen) as stream:
                if name == "complete.json" and os.path.samestat(os.fstat(fd), first):
                    second[0].rename(case.root / "original")
                    clone.rename(second[0])
                yield stream

        with patch.object(allocation, "_observed_file", switch_directories):
            with self.assertRaises(EvidenceError):
                compare_native_workloads((case.first, second), kind="udp-batch", include_storage=True)
        self.assertTrue((case.root / "original").exists())
