# SPDX-License-Identifier: GPL-3.0-or-later

import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock, call, patch

from chameleon import qemu_resources as resources
from chameleon.collection import ingest_qemu_resource_capture
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError
from chameleon.events import Collector, RawReference
from chameleon.host_link_identity import HostLinkIdentityError
from chameleon.qemu_resource_capture import QEMU_RESOURCE_COLLECTOR, encode_qemu_resource_capture, normalize_qemu_resource_capture
from chameleon.qemu_runtime import _start_ticks
from chameleon.worlds import load_world


PID = 872
START = 8413
PAGE = 4096
HZ = 100


def stat_record(
    *, pid=PID, start=START, user=31, system=6, rss=287, state=b"S", threads=3, comm=b"worker ) shell\n\xff",
):
    fields = {14: user, 15: system, 18: -2, 20: threads, 22: start, 23: 2_048_000, 24: rss}
    numbers = b" ".join(str(fields.get(index, 0)).encode("ascii") for index in range(4, 53))
    return f"{pid} (".encode("ascii") + comm + b") " + state + b" " + numbers + b"\n"


class QemuResourceTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(resources.sys, "platform", "linux"))
        self.sysconf = stack.enter_context(patch.object(resources.os, "sysconf", create=True))
        self.sysconf.side_effect = {"SC_CLK_TCK": HZ, "SC_PAGE_SIZE": PAGE}.__getitem__
        self.directory = stack.enter_context(patch.object(resources, "_directory", side_effect=[40, 41]))
        self.procfs = stack.enter_context(patch.object(resources, "_require_procfs"))
        self.process = stack.enter_context(patch.object(resources, "_open_directory", return_value=42))
        self.read = Mock(return_value=stat_record())
        self.status = Mock(return_value=f"Tgid:\t{PID}\n".encode("ascii"))
        readers = {"stat": self.read, "status": self.status}
        stack.enter_context(patch.object(
            resources, "_read_entry", side_effect=lambda fd, name, limit: readers[name](fd, name, limit),
        ))

    def inspect(self, **overrides):
        return resources.inspect_qemu_resources(**({"pid": PID, "start_ticks": START} | overrides))

    def reset_directories(self):
        self.directory.side_effect = [40, 41]

    def test_preserves_exact_raw_sample_and_field_offsets(self):
        final = stat_record(user=10009, system=789, rss=0)
        self.read.side_effect = [stat_record(), final]
        facts = self.inspect()
        self.assertEqual(facts.raw_stat, final)
        self.assertEqual((facts.pid, facts.start_ticks, facts.user_ticks, facts.system_ticks), (PID, START, 10009, 789))
        self.assertEqual((facts.rss_pages, facts.rss_bytes, facts.page_size_bytes, facts.clock_ticks_per_second),
                         (0, 0, PAGE, HZ))
        self.assertEqual(facts.source_path, f"/proc/{PID}/stat")
        for span, value in (
            (facts.pid_range, PID), (facts.start_ticks_range, START), (facts.user_ticks_range, 10009),
            (facts.system_ticks_range, 789), (facts.rss_pages_range, 0),
        ):
            self.assertEqual(final[span.offset:span.offset + span.length], str(value).encode())
        self.assertNotIn("shell", repr(facts))
        self.assertEqual(
            [(args[1:], kwargs) for args, kwargs in self.directory.call_args_list],
            [(("/",), {"trusted_owners": (0,)}), (("proc", 40), {"trusted_owners": (0,)})],
        )
        self.procfs.assert_called_once_with(41)
        self.assertEqual(self.process.call_args.args[1:], (str(PID),))
        self.assertEqual(self.process.call_args.kwargs, {"parent": 41})
        self.assertEqual(self.read.call_args_list, [call(42, "stat", 4096)] * 2)
        self.status.assert_called_once_with(42, "status", 16384)

    def test_converts_rss_with_the_observed_base_page_size(self):
        self.sysconf.side_effect = {"SC_CLK_TCK": 250, "SC_PAGE_SIZE": 65536}.__getitem__
        result = self.inspect()
        self.assertEqual((result.rss_pages, result.rss_bytes, result.clock_ticks_per_second), (287, 287 * 65536, 250))

    def test_refuses_invalid_enrollment_without_reading_host_paths(self):
        for overrides in (
            {"pid": True}, {"pid": 1}, {"pid": 2**31}, {"pid": "../stat"},
            {"start_ticks": False}, {"start_ticks": 0}, {"start_ticks": 2**64},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(resources.QemuResourceError):
                self.inspect(**overrides)
        self.directory.assert_not_called()
        self.sysconf.assert_not_called()

    def test_requires_genuine_procfs_and_available_units(self):
        for units in ((0, 4096), (100, 4097), (100, -1), (True, 4096)):
            self.sysconf.side_effect = units
            with self.subTest(units=units), self.assertRaisesRegex(resources.QemuResourceError, "base page size"):
                self.inspect()
        self.directory.assert_not_called()
        self.sysconf.side_effect = (HZ, PAGE)
        self.procfs.side_effect = HostLinkIdentityError("The fixed /proc directory must be a Linux proc filesystem")
        with self.assertRaisesRegex(resources.QemuResourceError, "must be a Linux proc"):
            self.inspect()
        self.process.assert_not_called()

    def test_refuses_identity_drift_disappearance_and_denied_reads(self):
        for final in (
            stat_record(pid=PID + 1), stat_record(start=START + 1), stat_record(state=b"Z"),
            stat_record(threads=0), FileNotFoundError(), PermissionError("private host details"),
        ):
            self.read.side_effect = [stat_record(), final]
            self.reset_directories()
            with self.subTest(final=final), self.assertRaises(resources.QemuResourceError) as caught:
                self.inspect()
            self.assertNotIn("private host details", str(caught.exception))

    def test_refuses_a_worker_id_and_cumulative_cpu_regression(self):
        self.status.return_value = b"Tgid:\t22\n"
        with self.assertRaisesRegex(resources.QemuResourceError, "thread-group leader"):
            self.inspect()
        self.reset_directories()
        self.status.return_value = f"Tgid:\t{PID}\n".encode("ascii")
        self.read.side_effect = [stat_record(user=100), stat_record(user=99)]
        with self.assertRaisesRegex(resources.QemuResourceError, "regressed"):
            self.inspect()

    def test_rejects_malformed_oversized_and_out_of_range_records(self):
        raw = stat_record()
        for invalid in (
            b"", b"x" * 4097, raw.rstrip(b"\n"), raw + b"\n", raw[:-3] + b"\n",
            raw.replace(b") S ", b") S  "), stat_record(comm=b"bad\0name"),
            raw[:-2] + b"18446744073709551616\n",
            stat_record(user=-1), stat_record(system=2**64), stat_record(rss=(2**64 // PAGE) + 1),
            stat_record(rss=-1), stat_record(rss="01"),
        ):
            self.read.return_value = invalid
            self.read.reset_mock()
            self.reset_directories()
            with self.subTest(sample=invalid[:40]), self.assertRaises(resources.QemuResourceError):
                self.inspect()
            self.read.assert_called_once()

    def test_other_platforms_do_not_open_proc(self):
        with patch.object(resources.sys, "platform", "win32"):
            with self.assertRaisesRegex(resources.QemuResourceError, "requires the supported Linux"):
                self.inspect()
        self.directory.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and sys.maxsize > 2**32, "requires local 64-bit Linux procfs")
class NativeQemuResourceTests(unittest.TestCase):
    def test_observes_only_the_test_process(self):
        pid = os.getpid()
        if pid <= 1:
            self.skipTest("the test process is namespace init")
        with Path(f"/proc/{pid}/stat").open("rb") as stream:
            raw = stream.read(resources._MAX_STAT + 1)
        start_ticks = _start_ticks(raw, pid)
        facts = resources.inspect_qemu_resources(pid=pid, start_ticks=start_ticks)
        self.assertEqual((facts.pid, facts.start_ticks), (pid, start_ticks))
        self.assertGreater(facts.rss_bytes, 0)
        self.assertEqual(facts.clock_ticks_per_second, os.sysconf("SC_CLK_TCK"))
        self.assertEqual(facts.page_size_bytes, os.sysconf("SC_PAGE_SIZE"))


class QemuResourceEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.world = load_world(Path(__file__).resolve().parents[1] / "examples" / "blackout.v1.json")

    def capture(self, run_id, *, user, rss):
        raw = stat_record(user=user, rss=rss)
        observation = resources._parse_stat(
            raw, pid=PID, start_ticks=START, clock_ticks_per_second=HZ, page_size_bytes=PAGE,
        )
        return raw, encode_qemu_resource_capture(((100_000_000, observation),), experiment_id=run_id)

    def writer(self, run_id, collector=QEMU_RESOURCE_COLLECTOR):
        return EvidenceWriter(self.root, {
            "experiment_id": run_id,
            "fixture": {"id": "blackout-smoke", "sha256": "1" * 64},
            "world": self.world.settings(), "world_sha256": self.world.sha256,
            "lab": {
                "binding_sha256": "2" * 64, "baseline_sha256": "3" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc", "snapshot_name": "reviewed-snapshot",
            },
            "collectors": [collector.to_dict()], "required_coverage": [], "replay_of": None,
            "started_at": "2026-12-08T00:00:00Z",
        })

    def test_sealed_resource_measurements_reference_original_stat_bytes(self):
        samples = (("a" * 32, 31, 287), ("b" * 32, 39, 264))
        bundles = {}
        originals = {}
        for run_id, user, rss in samples:
            raw_stat, capture = self.capture(run_id, user=user, rss=rss)
            writer = self.writer(run_id)
            events = ingest_qemu_resource_capture(writer, capture, artifact_id="qemu-stat")
            writer.seal(
                ended_at="2026-12-08T00:00:01Z", outcome="failed", exit_code=None, cleanup="verified",
                coverage=[], limitations=["Synthetic resources from one sample."],
            )
            bundle = EvidenceBundle.open(self.root, run_id)
            bundles[run_id], originals[run_id] = bundle, raw_stat
            self.assertEqual(bundle.verify(), events)
            self.assertEqual(bundle.manifest.evidence_status.value, "partial")
            self.assertTrue(bundle.inspect(events[0].raw_ref).endswith(raw_stat))

        report = compare_bundles([bundles[samples[0][0]]], [bundles[samples[1][0]]]).to_dict()
        self.assertEqual(report["findings"], [])
        metrics = {
            (item["experiment_id"], item["metric"]): item for item in report["resource_measurements"]
        }
        self.assertEqual(len(metrics), 4)
        for run_id, user, rss in samples:
            for name, expected in (("cpu_time_ns", (user + 6) * 10_000_000), ("memory_bytes", rss * PAGE)):
                item = metrics[run_id, name]
                self.assertEqual((item["minimum_observed"], item["maximum_observed"]), (expected, expected))
                locator = RawReference.from_mapping(item["maximum_reference"]["raw_ref"])
                self.assertTrue(bundles[run_id].inspect(locator).endswith(originals[run_id]))

    def test_requires_exact_resource_collector_before_attaching_data(self):
        run_id = "c" * 32
        _, capture = self.capture(run_id, user=1, rss=1)
        writer = self.writer(run_id, Collector(QEMU_RESOURCE_COLLECTOR.id, "2"))
        with self.assertRaisesRegex(EvidenceError, "was not declared"):
            ingest_qemu_resource_capture(writer, capture, artifact_id="qemu-stat")

    def test_comparison_refuses_a_standalone_capture_missing_all_its_events(self):
        bundles = []
        for run_id in ("f" * 32, "0" * 32):
            _, capture = self.capture(run_id, user=32, rss=64)
            writer = self.writer(run_id)
            ingest_qemu_resource_capture(writer, capture, artifact_id="first-sample")
            if bundles:
                _, later = self.capture(run_id, user=33, rss=70)
                writer.add_artifact("unreported-sample", QEMU_RESOURCE_COLLECTOR.id, BytesIO(later))
            writer.seal(
                ended_at="2026-12-08T00:00:01Z", outcome="failed", exit_code=None, cleanup="verified",
                coverage=[], limitations=[],
            )
            bundles.append(EvidenceBundle.open(self.root, run_id))
        self.assertEqual([len(bundle.verify()) for bundle in bundles], [1, 1])
        with self.assertRaisesRegex(ComparisonError, "QEMU resource verification failed"):
            compare_bundles(bundles[:1], bundles[1:])

    def test_comparison_refuses_resealed_standalone_counter_that_differs_from_raw(self):
        bundles = []
        for run_id in ("d" * 32, "e" * 32):
            _, capture = self.capture(run_id, user=32, rss=64)
            writer = self.writer(run_id)
            if not bundles:
                ingest_qemu_resource_capture(writer, capture, artifact_id="qemu-stat")
            else:
                sample, = normalize_qemu_resource_capture(capture, experiment_id=run_id, artifact_id="qemu-stat")
                record = sample.to_dict()
                record["payload"]["memory_bytes"] += PAGE
                writer.add_artifact("qemu-stat", QEMU_RESOURCE_COLLECTOR.id, BytesIO(capture))
                writer.add_event(record)
            writer.seal(
                ended_at="2026-12-08T00:00:01Z", outcome="failed", exit_code=None, cleanup="verified",
                coverage=[], limitations=[],
            )
            bundles.append(EvidenceBundle.open(self.root, run_id))
        self.assertEqual(len(bundles[1].verify()), 1)
        with self.assertRaisesRegex(ComparisonError, "QEMU resource verification failed"):
            compare_bundles(bundles[:1], bundles[1:])


if __name__ == "__main__":
    unittest.main()
