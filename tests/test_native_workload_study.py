# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end offline workload comparisons using serialized UDP batches."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
from itertools import count
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.cgroup_workload_evidence import NativeCgroupWorkload
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.native_workload_profile import native_workload_profile
from chameleon.native_workload_study import MAX_WORKLOAD_RUNS, compare_native_workloads
from chameleon.qemu_native_firmware import parse_native_qemu_firmware
from chameleon.qemu_native_launcher import NativeQemuLaunchPolicy
from chameleon.qemu_udp_peer_batch import NativeUdpProbeBatchResult
from chameleon.udp_peer_probe_batch_packet import _prepare_batch, verify_udp_probe_batch_packet
from cgroup_fixtures import with_memory_control, with_observer_namespaces
from test_cgroup_workload_evidence import snapshot
from test_qemu_udp_probe_config import _firmware_document
from test_udp_peer_probe_batch_packet import BOOT, _json, _pair, _retained


def launch_profile(guests):
    policy = NativeQemuLaunchPolicy(
        "a" * 64, 1000, "chameleon-qemu", 128 * 1024, 8, 4096,
        firmware=parse_native_qemu_firmware(_firmware_document()),
    )
    return native_workload_profile(policy, guests)


def extend_console(directory, name, extent):
    """Append ordinary console output and repin the artifact and completion marker."""
    path = directory / name
    original = path.read_bytes()
    if len(original) >= extent:
        raise ValueError("The console must grow")
    raw = original + b"." * (extent - len(original) - 1) + b"\n"
    path.write_bytes(raw)
    marker = directory / "complete.json"
    document = json.loads(marker.read_bytes())
    document["artifacts"][name] = {"sha256": sha256(raw).hexdigest(), "size_bytes": len(raw)}
    encoded = _json(document)
    marker.write_bytes(encoded)
    return sha256(encoded).hexdigest()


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


def compare_cli(kind, packets, *options):
    args = ["network", "compare-workloads", "--kind", kind, *options]
    for directory, pin in packets:
        args.extend(("--packet", str(directory), pin))
    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
        code = main(args)
    return code, out.getvalue(), err.getvalue()


def check_observer_namespaces(test, kind, measured):
    """Compare independently sealed runs with identical inputs except for observer identity."""
    namespaces = {"pid": {"device": 4, "inode": 101}, "time": {"device": 4, "inode": 202}}
    limit = 1 << 30
    first = measured(limit, namespaces, repeat=False)
    second = measured(limit, namespaces, repeat=True)
    packets = (second, first)
    baseline = compare_native_workloads(packets, kind=kind)
    inputs = baseline["workload_inputs"]
    test.assertEqual(inputs["observer_namespaces"], namespaces)
    test.assertEqual(baseline["workload_inputs_sha256"], sha256(canonical_json(inputs)).hexdigest())
    test.assertNotIn("observer_namespaces_required", baseline)
    strict = compare_native_workloads(packets, kind=kind, require_observer_namespaces=True)
    test.assertEqual(strict["schema_version"], 4)
    test.assertIs(strict["observer_namespaces_required"], True)
    test.assertEqual(strict["workload_inputs_sha256"], baseline["workload_inputs_sha256"])
    test.assertEqual(strict["runs"], baseline["runs"])

    flag = "--require-observer-namespaces"
    for storage in (False, True) if sys.platform == "linux" else (False,):
        with test.subTest(storage=storage):
            options = ("--include-storage",) if storage else ()
            code, out, err = compare_cli(kind, packets, flag, "--require-leaf-memory-bytes", str(limit), *options)
            test.assertEqual((code, err), (0, ""))
            report = json.loads(out)
            test.assertEqual(report["schema_version"], 4)
            test.assertIs(report["observer_namespaces_required"], True)
            test.assertEqual(report["required_leaf_memory_bytes"], limit)
            test.assertEqual(report["workload_inputs"], inputs)
            test.assertEqual(report["workload_inputs_sha256"], baseline["workload_inputs_sha256"])
            test.assertEqual("storage" in report, storage)
            code, out, err = compare_cli(kind, packets, flag, "--require-leaf-memory-bytes", str(limit + 1), *options)
            test.assertEqual((code, out), (1, ""))
            test.assertIn("memory.max", json.loads(err)["error"])

    legacy = (measured(limit, None, repeat=False), measured(limit, None, repeat=True))
    prior = compare_native_workloads(legacy, kind=kind)
    test.assertNotIn("observer_namespaces", prior["workload_inputs"])
    test.assertNotIn("observer_namespaces_required", prior)
    with test.assertRaises(EvidenceError):
        compare_native_workloads(legacy, kind=kind, require_observer_namespaces=True)
    code, out, err = compare_cli(kind, legacy, flag)
    test.assertEqual((code, out), (1, ""))
    test.assertFalse(json.loads(err)["ok"])

    changed_pid = measured(limit, namespaces | {"pid": {"device": 5, "inode": 101}}, repeat=True)
    changed_time = measured(limit, namespaces | {"time": {"device": 4, "inode": 203}}, repeat=True)
    for other in (changed_pid, changed_time, legacy[1]):
        for series in ((first, other), (other, first)):
            with test.subTest(pins=[pin for _, pin in series]):
                with test.assertRaises(EvidenceError):
                    compare_native_workloads(series, kind=kind)
                with test.assertRaises(EvidenceError):
                    compare_native_workloads(series, kind=kind, require_observer_namespaces=True)


class NativeWorkloadStudyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.first = self._write(1)

    def _write(self, number, *, boot=BOOT, membership="exact", segment="alpha", legacy=(), first_generation=None,
               profile=None, memory=None, namespaces=None):
        run_id = f"{number:032x}"
        offset = 1000 * number
        pairs = (_pair("alpha", 1, physical_instance=segment), _pair("beta", 3))
        results = tuple(_capture(pair, run_id, boot, index, offset)
                        for pair, index in zip(pairs, (1, 3), strict=True))
        if first_generation is not None:
            sender, receiver = results[0].exits
            changed = replace(receiver, generation=replace(receiver.generation, **first_generation))
            results = (replace(results[0], exits=(sender, changed)), results[1])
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
            retired=sample(101, 106, 180 + number, controller), launch_profile=profile,
        ) if membership else None
        if memory is not None:
            workload = with_memory_control(workload, **memory)
        if namespaces is not None:
            workload = with_observer_namespaces(workload, namespaces)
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
        return compare_cli("udp-batch", packets)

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
        self.assertIn("lack a launch profile", report["limitations"][0])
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

    def _profile(self):
        return launch_profile(tuple(role.guest for pair in (_pair("alpha", 1), _pair("beta", 3))
                                    for role in (pair.sender, pair.receiver)))

    def test_cli_binds_stable_launch_settings_once_for_the_series(self):
        profile = self._profile()
        packets = tuple(self._write(i, profile=profile) for i in (2, 3))
        code, out, err = self._cli(*packets)
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        inputs = report["workload_inputs"]
        self.assertEqual(inputs["launch_profile"], profile)
        self.assertEqual(report["workload_inputs_sha256"], sha256(canonical_json(inputs)).hexdigest())
        self.assertNotIn("/private/", out)
        self.assertNotIn("lack a launch profile", out)
        self.assertNotIn("leaf_memory_limit_bytes", inputs)
        self.assertIn("lack leaf memory.max", out)
        self.assertTrue(all("memory_control" not in row for row in report["runs"]))
        self.assertTrue(all("launch_profile" not in row for row in report["runs"]))
        raw = json.loads((packets[0][0] / "workload-resources.json").read_bytes())
        self.assertEqual(raw["schema_version"], 3)
        self.assertEqual([raw[key]["schema_version"] for key in ("before", "admitted", "retired")], [2, 2, 2])
        with self.assertRaisesRegex(EvidenceError, "enrolled inputs"):
            compare_native_workloads((self.first, packets[0]), kind="udp-batch")
        with self.assertRaisesRegex(EvidenceError, "exact process membership"):
            self._write(4, profile=profile, membership="count-only")

    def test_cli_binds_the_sampled_leaf_limit_and_preserves_independent_event_deltas(self):
        profile = self._profile()
        for index, limit in enumerate((1 << 30, None)):
            with self.subTest(limit=limit):
                first = self._write(2 + 2 * index, profile=profile, memory={"limit": limit})
                second = self._write(3 + 2 * index, profile=profile, memory={"limit": limit, "events": (2, 5, 1, 0, 0)})
                code, out, err = self._cli(second, first)
                self.assertEqual((code, err), (0, ""))
                report = json.loads(out)
                inputs = report["workload_inputs"]
                self.assertEqual(inputs["leaf_memory_limit_bytes"], limit)
                self.assertEqual(report["workload_inputs_sha256"], sha256(canonical_json(inputs)).hexdigest())
                self.assertIn("ancestor", out)
                self.assertEqual("kernel reported max" in out, limit is None)
                self.assertNotIn("lack leaf memory.max", out)
                before, after = report["runs"]
                self.assertEqual([before["manifest_sha256"], after["manifest_sha256"]], [first[1], second[1]])
                self.assertEqual(before["memory_control"]["events_delta"]["high"], 0)
                self.assertEqual(after["memory_control"], {
                    "limit_bytes": limit, "events_delta": {"low": 2, "high": 5, "max": 1, "oom": 0, "oom_kill": 0},
                })

    def test_cli_distinguishes_changed_unbounded_and_unrecorded_leaf_limits(self):
        profile = self._profile()
        finite = self._write(2, profile=profile, memory={"limit": 1 << 30})
        changed = self._write(3, profile=profile, memory={"limit": 2 << 30})
        unbounded = self._write(4, profile=profile, memory={"limit": None})
        legacy = self._write(5, profile=profile)
        for a, b in ((finite, changed), (finite, unbounded), (finite, legacy), (unbounded, legacy)):
            with self.subTest(first=a[0].name, second=b[0].name):
                code, out, err = self._cli(b, a)
                self.assertEqual((code, out), (1, ""))
                self.assertIn("memory.max", json.loads(err)["error"])

    def test_compares_udp_batches_in_matching_observer_namespaces(self):
        profile = self._profile()
        numbers = count(2)

        def measured(limit, namespaces, *, repeat):
            return self._write(next(numbers), profile=profile, memory={"limit": limit}, namespaces=namespaces)

        check_observer_namespaces(self, "udp-batch", measured)

    def test_required_leaf_limit_preserves_measurements_and_independent_event_deltas(self):
        limit = 1 << 30
        profile = self._profile()
        packets = (
            self._write(3, profile=profile, memory={"limit": limit, "events": (1, 2, 3, 4, 5)}),
            self._write(2, profile=profile, memory={"limit": limit}),
        )
        original = compare_native_workloads(packets, kind="udp-batch")
        self.assertEqual(original["schema_version"], 1)
        self.assertNotIn("required_leaf_memory_bytes", original)
        checked = compare_native_workloads(packets, kind="udp-batch", required_leaf_memory_bytes=limit)
        self.assertEqual(checked, {**original, "schema_version": 3, "required_leaf_memory_bytes": limit})
        self.assertEqual(checked["runs"][1]["memory_control"]["events_delta"], {
            "low": 1, "high": 2, "max": 3, "oom": 4, "oom_kill": 5,
        })
        for extras in ((), ("--include-storage",)) if sys.platform == "linux" else ((),):
            with self.subTest(options=extras):
                code, out, err = compare_cli("udp-batch", packets, "--require-leaf-memory-bytes", str(limit), *extras)
                self.assertEqual((code, err), (0, ""))
                report = json.loads(out)
                self.assertEqual((report["schema_version"], report["required_leaf_memory_bytes"]), (3, limit))
                self.assertEqual(report["workload_inputs_sha256"], original["workload_inputs_sha256"])
                self.assertEqual("storage" in report, bool(extras))
                for actual, prior in zip(report["runs"], original["runs"], strict=True):
                    self.assertEqual({key: actual[key] for key in prior}, prior)
                for wrong in (limit - 1, limit + 1):
                    code, out, err = compare_cli("udp-batch", packets, "--require-leaf-memory-bytes", str(wrong), *extras)
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn("memory.max", json.loads(err)["error"])

    def test_required_leaf_limit_refuses_uniformly_legacy_unlimited_or_zero_measurements(self):
        profile = self._profile()
        for i, memory in enumerate((None, {"limit": None}, {"limit": 0})):
            with self.subTest(memory=memory):
                packets = tuple(self._write(n + 2 * i, profile=profile, memory=memory) for n in (2, 3))
                self.assertEqual(compare_native_workloads(packets, kind="udp-batch")["schema_version"], 1)
                with self.assertRaisesRegex(EvidenceError, r"memory\.max"):
                    compare_native_workloads(packets, kind="udp-batch", required_leaf_memory_bytes=1 << 30)
                code, out, err = compare_cli("udp-batch", packets, "--require-leaf-memory-bytes", str(1 << 30))
                self.assertEqual((code, out), (1, ""))
                self.assertIn("memory.max", json.loads(err)["error"])

    def test_namespace_requirement_must_be_boolean_before_reading_packets(self):
        missing = (self.root / ("f" * 32), "f" * 64)
        for value in (None, 0, 1, "false", []):
            with self.subTest(value=value), self.assertRaisesRegex(EvidenceError, "namespace requirement"):
                compare_native_workloads((missing, self.first), kind="udp-batch", require_observer_namespaces=value)

    def test_invalid_and_duplicate_limit_requirements_fail_before_reading_packets(self):
        missing = (self.root / ("f" * 32), "f" * 64)
        packets = (missing, self.first)
        for value in (True, False, 0, -1, 2**64, 1.0, "1"):
            with self.subTest(value=value), self.assertRaisesRegex(EvidenceError, r"memory\.max"):
                compare_native_workloads(packets, kind="udp-batch", required_leaf_memory_bytes=value)
        flag = "--require-leaf-memory-bytes"
        for value in ("0", "01", "+1", "1.0", "1 ", "max", str(2**64), ""):
            with self.subTest(value=value):
                code, out, err = compare_cli("udp-batch", packets, flag, value)
                self.assertEqual((code, out), (1, ""))
                self.assertIn("memory.max", json.loads(err)["error"])
        code, out, err = compare_cli("udp-batch", packets, flag, "1234", flag, "1234")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("only once", json.loads(err)["error"])

    def test_rejects_one_changed_launch_setting_at_a_time(self):
        baseline = self._write(2, profile=self._profile())
        for i, (target, field, value) in enumerate((
            ("guest", "vcpus", 2), ("guest", "memory_mib", 192), ("guest", "pci_slot", 23),
            ("guest", "initrd_sha256", "8" * 64), ("guest", "kernel_sha256", "9" * 64),
            ("profile", "executable_sha256", "b" * 64), ("firmware", "bios-256k.bin", "4" * 64),
        ), 3):
            with self.subTest(field=field):
                profile = self._profile()
                guest = next(iter(profile["guests"].values()))
                {"guest": guest, "profile": profile, "firmware": profile["firmware"]}[target][field] = value
                other = self._write(i, profile=profile)
                with self.assertRaisesRegex(EvidenceError, "enrolled inputs"):
                    compare_native_workloads((baseline, other), kind="udp-batch")

    def test_profile_serial_limit_bounds_every_stopped_console_in_a_later_pair(self):
        limit = 4096
        profile = self._profile() | {"serial_limit_bytes": limit}
        for number, role in enumerate(("sender", "receiver"), 2):
            with self.subTest(role=role):
                directory, _ = self._write(number, profile=profile)
                name = f"beta.{role}.raw"
                pin = extend_console(directory, name, limit)
                verify_udp_probe_batch_packet(directory, expected_manifest_sha256=pin)
                pin = extend_console(directory, name, limit + 1)
                with self.assertRaisesRegex(EvidenceError, "serial limit"):
                    verify_udp_probe_batch_packet(directory, expected_manifest_sha256=pin)

    def test_measured_batch_preparation_refuses_consoles_beyond_the_recorded_limit(self):
        with self.assertRaisesRegex(EvidenceError, "serial limit"):
            self._write(2, profile=self._profile() | {"serial_limit_bytes": 1})
        self.assertFalse((self.root / f"{2:032x}").exists())

    def test_rehashed_profile_cannot_change_the_verified_roster_or_downgrade_the_schema(self):
        for i, change in enumerate(("domain", "downgrade", "missing", "sample"), 2):
            with self.subTest(change=change):
                directory, _ = self._write(i, profile=self._profile())
                marker = directory / "complete.json"
                inventory = json.loads(marker.read_bytes())
                artifact = directory / "workload-resources.json"
                document = json.loads(artifact.read_bytes())
                if change == "domain":
                    guests = document["launch_profile"]["guests"]
                    guests["00000000-0000-0000-0000-000000000123"] = guests.pop(next(iter(guests)))
                elif change == "downgrade":
                    document["schema_version"] = 2
                elif change == "missing":
                    del document["launch_profile"]
                else:
                    document["admitted"]["schema_version"] = 3
                raw = _json(document)
                artifact.write_bytes(raw)
                inventory["artifacts"][artifact.name].update(sha256=sha256(raw).hexdigest(), size_bytes=len(raw))
                marker.write_bytes(_json(inventory))
                with self.assertRaises(EvidenceError):
                    verify_udp_probe_batch_packet(directory, expected_manifest_sha256=sha256(marker.read_bytes()).hexdigest())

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
