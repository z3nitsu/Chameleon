# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end offline workload comparisons using serialized UDP batches."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.cgroup_workload_evidence import NativeCgroupWorkload
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.native_workload_study import MAX_WORKLOAD_RUNS, compare_native_workloads
from chameleon.qemu_udp_peer_batch import NativeUdpProbeBatchResult
from chameleon.udp_peer_probe_batch_packet import _prepare_batch, verify_udp_probe_batch_packet
from test_cgroup_workload_evidence import snapshot
from test_udp_peer_probe_batch_packet import BOOT, _json, _pair, _retained


def _capture(pair, run_id, boot_id, index, offset):
    original = _retained(pair, index)
    exits = tuple(replace(
        entry, owner=replace(entry.owner, run_id=run_id, boot_id=boot_id, launch_id=f"{n + offset:032x}"),
        generation=replace(entry.generation, start_ticks=entry.generation.start_ticks + offset,
                           argv_sha256=f"{n + offset:064x}"),
    ) for n, entry in enumerate(original.exits, index))
    ports = tuple(replace(port, completed_ns=tuple(t + offset for t in port.completed_ns))
                  for port in original.broker_capture.captures)
    capture = replace(original.broker_capture, captures=ports, window_start_ns=10 + offset, window_end_ns=100 + offset)
    return replace(original, run_id=run_id, exits=exits, broker_capture=capture)


class NativeWorkloadStudyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.first = self._write(1)

    def _write(self, number, *, boot=BOOT, membership="exact", segment="alpha", legacy=(), first_generation=None):
        run_id = f"{number:032x}"
        offset = 1000 * number
        pairs = (_pair("alpha", 1, physical_instance=segment), _pair("beta", 3))
        results = tuple(_capture(pair, run_id, boot, index, offset)
                        for pair, index in zip(pairs, (1, 3), strict=True))
        if first_generation is not None:
            first, peer = results[0].exits
            changed = replace(first, generation=replace(first.generation, **first_generation))
            results = (replace(results[0], exits=(changed, peer)), results[1])
        members = tuple(pair.exits[role].owner.member for role in (1, 0) for pair in results)
        guests = tuple(entry.generation for result in results for entry in result.exits)
        controller = frozenset({1234})
        roster = controller.union(guest.pid for guest in guests)

        def sample(start, end, usage, pids):
            row = snapshot(start + offset, end + offset, len(pids), peak=1000, usage=usage,
                           pids=pids if membership == "exact" else None)
            return {**row, "scope_sha256": f"{number:064x}"}

        workload = NativeCgroupWorkload(
            run_id=run_id, boot_id=boot, controller_pid=1234, guests=guests,
            before=sample(2, 4, 100, controller), admitted=sample(12, 14, 111, roster),
            retired=sample(101, 106, 180 + number, controller),
        ) if membership else None
        resumes = tuple((member, t + offset) for member, t in zip(members, (16, 20, 28, 30), strict=True))
        result = NativeUdpProbeBatchResult(run_id, results, resumes, 22 + offset, workload)
        payloads, marker, _ = _prepare_batch(run_id, pairs, result)
        if legacy:
            document = json.loads(marker)
            for instance in legacy:
                name = f"{instance}.broker-observations.json"
                payloads[name] = _json({**json.loads(payloads[name]), "version": 1})
                document["artifacts"][name]["sha256"] = sha256(payloads[name]).hexdigest()
            marker = _json(document)
        directory = self.root / run_id
        directory.mkdir()
        for name, raw in {**payloads, "complete.json": marker}.items():
            (directory / name).write_bytes(raw)
        pin = sha256(marker).hexdigest()
        verify_udp_probe_batch_packet(directory, expected_manifest_sha256=pin)
        return directory, pin

    def _cli(self, *packets):
        args = ["network", "compare-workloads", "--kind", "udp-batch"]
        for directory, pin in packets:
            args.extend(("--packet", str(directory), pin))
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_cli_reports_three_ordered_measurements_with_exact_artifact_references(self):
        packets = (self.first, self._write(2), self._write(3))
        code, out, err = self._cli(*reversed(packets))
        self.assertEqual((code, err), (0, ""))
        self.assertNotIn(str(self.root), out)
        self.assertNotIn('"controller_pid"', out)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertEqual((report["run_count"], report["guest_count"]), (3, 4))
        self.assertEqual([row["cpu_usage_delta_usec"] for row in report["runs"]], [81, 82, 83])
        self.assertEqual(report["extrema"]["broker_duration_ns"]["minimum_runs"], [p.name for p, _ in packets])
        inputs = report["workload_inputs"]
        self.assertEqual(inputs["broker_version"], 2)
        self.assertEqual(report["workload_inputs_sha256"], sha256(canonical_json(inputs)).hexdigest())
        self.assertEqual(len(inputs["artifact_digests"]), 4)
        for row, (directory, pin) in zip(report["runs"], packets, strict=True):
            self.assertEqual(row["manifest_sha256"], pin)
            self.assertFalse(row["peak_increased_during_observation"])
            self.assertEqual(row["logical_packet_bytes"], sum(p.stat().st_size for p in directory.iterdir()))
            for name, digest in inputs["artifact_digests"].items():
                self.assertEqual(sha256((directory / name).read_bytes()).hexdigest(), digest)
            expected = {
                entry["owner"]["member"]["domain_uuid"]: entry["generation"]["argv_sha256"]
                for path in directory.glob("*.exits.json") for entry in json.loads(path.read_bytes())["exits"]
            }
            self.assertEqual(row["guest_argv_sha256"], expected)

    def test_rejects_different_boot_ports_and_broker_semantics(self):
        for number, changes in enumerate((
            {"boot": "00000000-0000-0000-0000-000000000200"}, {"segment": "other"},
            {"legacy": ("alpha",)}, {"legacy": ("alpha", "beta")},
        ), 2):
            with self.subTest(changes=changes):
                other = self._write(number, **changes)
                with self.assertRaises(EvidenceError):
                    compare_native_workloads((self.first, other), kind="udp-batch")

    def test_requires_measurements_and_exact_process_membership(self):
        for number, membership in enumerate((None, "count-only"), 2):
            other = self._write(number, membership=membership)
            with self.assertRaisesRegex(EvidenceError, "exact process membership"):
                compare_native_workloads((self.first, other), kind="udp-batch")

    def test_cli_rejects_stale_guest_arguments_and_out_of_order_starts_in_a_series(self):
        second = self._write(2)
        first_exits = json.loads((self.first[0] / "beta.exits.json").read_bytes())["exits"]
        second_exits = json.loads((second[0] / "beta.exits.json").read_bytes())["exits"]
        for number, changes, reason in (
            (3, {"argv_sha256": first_exits[-1]["generation"]["argv_sha256"]}, "argument digest"),
            (4, {"start_ticks": second_exits[-1]["generation"]["start_ticks"] - 1}, "start ticks"),
        ):
            with self.subTest(reason=reason):
                later = self._write(number, first_generation=changes)
                code, out, err = self._cli(later, self.first, second)
                self.assertEqual((code, out), (1, ""))
                self.assertIn(reason, json.loads(err)["error"])

    def test_cli_preserves_failure_for_stale_marker_or_changed_workload(self):
        path, pin = self._write(2)
        code, out, err = self._cli(self.first, (path, "0" * 64))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("recorded manifest", json.loads(err)["error"])
        workload = path / "workload-resources.json"
        workload.write_bytes(b"!" + workload.read_bytes()[1:])
        code, out, err = self._cli(self.first, (path, pin))
        self.assertEqual((code, out), (1, ""))
        self.assertTrue(json.loads(err)["error"])

    def test_validates_all_references_before_reading_missing_directories(self):
        path, pin = self.first
        missing = (self.root / ("a" * 32), "b" * 64)
        for other in ((missing[0], pin), (path, missing[1]), (path, "C" * 64), (path, None), (str(path), pin), ()):
            with self.subTest(other=other), self.assertRaisesRegex(EvidenceError, "distinct|requires"):
                compare_native_workloads((missing, other), kind="udp-batch")
        for packets in ((missing,), (missing,) * (MAX_WORKLOAD_RUNS + 1)):
            with self.assertRaisesRegex(EvidenceError, "comparison requires"):
                compare_native_workloads(packets, kind="udp-batch")
        with self.assertRaisesRegex(EvidenceError, "packet kind"):
            compare_native_workloads((missing, self.first), kind="udp-probe")
