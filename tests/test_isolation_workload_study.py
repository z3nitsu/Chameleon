# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare independently verified, manifest-pinned isolation measurements."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon import isolation_study_packet as packet
from chameleon.evidence_manifest import EvidenceError
from chameleon.native_workload_study import compare_native_workloads
from cgroup_fixtures import with_memory_control, with_observer_namespaces
from test_cgroup_workload_evidence import snapshot
from test_isolation_study_packet import listener_observations, measured_observations
from test_native_workload_study import check_observer_namespaces, compare_cli, extend_console, launch_profile
from test_qemu_batch_journal import BOOT, RUN


def _repeat(original, *, offset=1000, scope="e" * 64):
    """Reuse guest PIDs on the same boot with fresh starts and launch IDs."""
    run_id = "9" * 32
    exits = tuple(replace(
        entry, owner=replace(entry.owner, run_id=run_id, launch_id=f"{n:032x}"),
        generation=replace(entry.generation, start_ticks=entry.generation.start_ticks + 100, argv_sha256=f"{n:064x}"),
    ) for n, entry in enumerate(original.exits, 100))
    captures = tuple(replace(
        group, window_start_ns=group.window_start_ns + offset, window_end_ns=group.window_end_ns + offset,
        captures=tuple(replace(port, completed_ns=tuple(t + offset for t in port.completed_ns))
                       for port in group.captures),
    ) for group in original.captures)
    startup = original.listener_startup
    if startup is not None:
        startup = tuple(replace(sample, monotonic_ns=sample.monotonic_ns + offset) for sample in startup)
    workload = original.workload
    if workload is not None:
        controller = frozenset({workload.controller_pid})
        roster = controller.union(entry.generation.pid for entry in exits)

        def sample(start, end, usage, pids):
            row = snapshot(start + offset, end + offset, len(pids), peak=42, usage=usage, pids=pids)
            return {**row, "scope_sha256": scope}

        workload = replace(workload, run_id=run_id, guests=tuple(entry.generation for entry in exits),
                           before=sample(1, 9, 5, controller), admitted=sample(10, 11, 7, roster),
                           retired=sample(100, 115, 17, controller))
    return replace(original, run_id=run_id, exits=exits, workload=workload, captures=captures,
                   listener_startup=startup, listener_barrier_ns=original.listener_barrier_ns + offset,
                   resume_ack_ns=tuple((member, t + offset) for member, t in original.resume_ack_ns))


def _change_first_generation(result, **changes):
    sender, receiver, *peers = result.exits
    exits = (sender, replace(receiver, generation=replace(receiver.generation, **changes)), *peers)
    workload = replace(result.workload, guests=tuple(entry.generation for entry in exits))
    return replace(result, exits=exits, workload=workload)


class IsolationWorkloadStudyTests(unittest.TestCase):
    def setUp(self):
        self.groups, self.original = listener_observations(measured=True)
        self.first = self._write(self.groups, self.original)

    def _write(self, groups, result):
        payloads, marker = packet._prepare_packet(result.run_id, groups, result)
        directory = Path(self.enterContext(TemporaryDirectory())).resolve() / result.run_id
        directory.mkdir()
        for name, raw in {**payloads, "complete.json": marker}.items():
            (directory / name).write_bytes(raw)
        pin = sha256(marker).hexdigest()
        packet.verify_isolation_study_packet(directory, expected_manifest_sha256=pin)
        return directory, pin

    def _reject(self, result, *, groups=None):
        second = self._write(self.groups if groups is None else groups, result)
        with self.assertRaises(EvidenceError):
            compare_native_workloads((self.first, second), kind="isolation-study")

    def test_orders_reused_pids_by_observation_and_reports_whole_packet_sizes(self):
        second = self._write(self.groups, _repeat(self.original))
        report = compare_native_workloads((second, self.first), kind="isolation-study")
        self.assertEqual(report["packet_kind"], "isolation-study")
        self.assertEqual(report["boot_id"], BOOT)
        self.assertEqual((report["packet_version"], report["guest_count"], report["run_count"]), (3, 6, 2))
        runs = report["runs"]
        self.assertEqual([row["run_id"] for row in runs], [RUN, second[0].name])
        self.assertEqual([row["manifest_sha256"] for row in runs], [self.first[1], second[1]])
        self.assertEqual([row["cpu_usage_delta_usec"] for row in runs], [9, 12])
        self.assertEqual([row["observation_duration_ns"] for row in runs], [107, 114])
        self.assertEqual([row["lifetime_memory_peak_bytes"] for row in runs], [33, 42])
        self.assertEqual([row["peak_increased_during_observation"] for row in runs], [True, False])
        for row, (directory, _) in zip(runs, (self.first, second), strict=True):
            self.assertEqual(row["logical_packet_bytes"], sum(path.stat().st_size for path in directory.iterdir()))
        self.assertEqual(report["extrema"]["cpu_usage_delta_usec"], {
            "minimum": 9, "maximum": 12, "minimum_runs": [RUN], "maximum_runs": [second[0].name],
        })
        self.assertEqual(report["extrema"]["broker_duration_ns"], {
            "minimum": 90, "maximum": 90,
            "minimum_runs": [RUN, second[0].name], "maximum_runs": [RUN, second[0].name],
        })

    def test_rejects_changed_image_with_consistent_boot_pin(self):
        group, *others = self.groups
        first, *peers = group.guests
        boot = first.guest.boot_artifacts
        image = replace(first.image, archive_sha256="f" * 64)
        boot = replace(boot, initrd=replace(boot.initrd, sha256=image.archive_sha256))
        changed = replace(first, image=image, guest=replace(first.guest, boot_artifacts=boot))
        groups = (replace(group, guests=(changed, *peers)), *others)
        self._reject(_repeat(self.original), groups=groups)

    def test_measured_profile_binds_each_domain_to_its_enrolled_image(self):
        profile = launch_profile(tuple(entry.guest for group in self.groups for entry in group.guests))
        result = replace(self.original, workload=replace(self.original.workload, launch_profile=profile))
        first, second = (self._write(self.groups, item) for item in (result, _repeat(result)))
        report = compare_native_workloads((first, second), kind="isolation-study")
        self.assertEqual(report["workload_inputs"]["launch_profile"], profile)
        a, b, *_ = profile["guests"].values()
        a["initrd_sha256"], b["initrd_sha256"] = b["initrd_sha256"], a["initrd_sha256"]
        with self.assertRaisesRegex(EvidenceError, "boot inputs"):
            self._write(self.groups, result)

    def test_compares_local_memory_events_only_under_matching_sampled_limits(self):
        profile = launch_profile(tuple(entry.guest for group in self.groups for entry in group.guests))
        original = replace(self.original, workload=replace(self.original.workload, launch_profile=profile))
        repeat = _repeat(original)

        def measured(result, limit, high=0):
            workload = with_memory_control(result.workload, limit=limit, events=(0, high, 0, 0, 0))
            return self._write(self.groups, replace(result, workload=workload))

        first = measured(original, None)
        second = measured(repeat, None, high=7)
        report = compare_native_workloads((second, first), kind="isolation-study")
        self.assertIsNone(report["workload_inputs"]["leaf_memory_limit_bytes"])
        self.assertEqual([row["memory_control"]["events_delta"]["high"] for row in report["runs"]], [0, 7])
        self.assertEqual([row["manifest_sha256"] for row in report["runs"]], [first[1], second[1]])
        changed = measured(repeat, 2 << 30)
        legacy = self._write(self.groups, original)
        for series in ((first, changed), (legacy, second)):
            with self.assertRaisesRegex(EvidenceError, r"memory\.max"):
                compare_native_workloads(series, kind="isolation-study")

    def test_compares_isolation_studies_in_matching_observer_namespaces(self):
        profile = launch_profile(tuple(entry.guest for group in self.groups for entry in group.guests))
        original = replace(self.original, workload=replace(self.original.workload, launch_profile=profile))
        repeated = _repeat(original)

        def measured(limit, namespaces, *, repeat):
            result = repeated if repeat else original
            workload = with_memory_control(result.workload, limit=limit)
            if namespaces is not None:
                workload = with_observer_namespaces(workload, namespaces)
            return self._write(self.groups, replace(result, workload=workload))

        check_observer_namespaces(self, "isolation-study", measured)

    def test_requires_each_isolation_measurement_to_match_the_independent_leaf_limit(self):
        limit = 2 << 30
        profile = launch_profile(tuple(entry.guest for group in self.groups for entry in group.guests))
        original = replace(self.original, workload=replace(self.original.workload, launch_profile=profile))

        def measured(result, maximum):
            workload = with_memory_control(result.workload, limit=maximum, events=(1, 5, 1, 0, 0))
            return self._write(self.groups, replace(result, workload=workload))

        first = measured(original, limit)
        second = measured(_repeat(original), limit)
        changed = measured(_repeat(original), limit + 1)
        packets = (second, first)
        baseline = compare_native_workloads(packets, kind="isolation-study")
        for storage in (False, True) if sys.platform == "linux" else (False,):
            options = ("--include-storage",) if storage else ()
            with self.subTest(storage=storage):
                report = compare_native_workloads(
                    packets, kind="isolation-study", include_storage=storage, required_leaf_memory_bytes=limit,
                )
                self.assertEqual((report["schema_version"], report["required_leaf_memory_bytes"]), (3, limit))
                self.assertEqual(report["workload_inputs"], baseline["workload_inputs"])
                self.assertEqual("storage" in report, storage)
                self.assertEqual([row["memory_control"]["events_delta"]["high"] for row in report["runs"]], [5, 5])
                code, out, err = compare_cli("isolation-study", packets, "--require-leaf-memory-bytes", str(limit), *options)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(json.loads(out)["required_leaf_memory_bytes"], limit)
                code, out, err = compare_cli(
                    "isolation-study", (changed, first), "--require-leaf-memory-bytes", str(limit), *options,
                )
                self.assertEqual((code, out), (1, ""))
                self.assertIn("memory.max", json.loads(err)["error"])
                with self.assertRaisesRegex(EvidenceError, r"memory\.max"):
                    compare_native_workloads(
                        packets, kind="isolation-study", include_storage=storage, required_leaf_memory_bytes=limit + 1,
                    )

    def test_profile_serial_limit_bounds_every_stopped_console_in_the_last_environment(self):
        profile = launch_profile(tuple(entry.guest for group in self.groups for entry in group.guests))
        limit = 4096
        profile["serial_limit_bytes"] = limit
        result = replace(self.original, workload=replace(self.original.workload, launch_profile=profile))
        for entry in self.groups[-1].guests:
            name = packet._console_name(entry.guest.port)
            with self.subTest(console=name):
                directory, _ = self._write(self.groups, result)
                pin = extend_console(directory, name, limit)
                packet.verify_isolation_study_packet(directory, expected_manifest_sha256=pin)
                pin = extend_console(directory, name, limit + 1)
                with self.assertRaisesRegex(EvidenceError, "serial limit"):
                    packet.verify_isolation_study_packet(directory, expected_manifest_sha256=pin)

    def test_rejects_reassigned_sender_with_unchanged_image_and_ports(self):
        group, *others = self.groups
        sender, *listeners = group.guests
        binding = replace(sender.guest.binding, domain_uuid="7bf533a1-51b8-4490-aa70-1a62f179c6f4")
        changed = replace(sender, guest=replace(sender.guest, binding=binding))
        groups = (replace(group, guests=(changed, *listeners)), *others)
        repeat = _repeat(self.original)
        first, *peers = repeat.exits
        exits = (replace(first, owner=replace(first.owner, member=changed.member)), *peers)
        acks = tuple((changed.member if member == sender.member else member, t) for member, t in repeat.resume_ack_ns)
        self._reject(replace(repeat, exits=exits, resume_ack_ns=acks), groups=groups)

    def test_rejects_reused_execution_identity_for_one_guest(self):
        repeat = _repeat(self.original)
        sender, receiver, *others = repeat.exits
        previous = self.original.exits[1]
        for reason, entry in (
            ("launch ID", replace(receiver, owner=replace(receiver.owner, launch_id=previous.owner.launch_id))),
            ("process generation", replace(receiver, generation=replace(
                receiver.generation, start_ticks=previous.generation.start_ticks,
            ))),
        ):
            with self.subTest(reason=reason):
                exits = (sender, entry, *others)
                workload = replace(repeat.workload, guests=tuple(item.generation for item in exits))
                self._reject(replace(repeat, exits=exits, workload=workload))

    def test_rejects_reused_cgroup(self):
        self._reject(_repeat(self.original, scope=self.original.workload.before["scope_sha256"]))

    def test_rejects_duplicate_guest_argument_digests_with_distinct_launches(self):
        repeat = _repeat(self.original)
        duplicate = _change_first_generation(repeat, argv_sha256=repeat.exits[-1].generation.argv_sha256)
        with self.assertRaisesRegex(EvidenceError, "argument digest"):
            packet._prepare_packet(duplicate.run_id, self.groups, duplicate)

        reused = _change_first_generation(repeat, argv_sha256=self.original.exits[-1].generation.argv_sha256)
        second = self._write(self.groups, reused)
        with self.assertRaisesRegex(EvidenceError, "argument digest"):
            compare_native_workloads((second, self.first), kind="isolation-study")

    def test_compares_start_ticks_across_distinct_pids_in_observation_order(self):
        repeat = _repeat(self.original)
        last_tick = max(entry.generation.start_ticks for entry in self.original.exits)
        # The next run's first guest and the previous run's last guest have different PIDs.
        tied = self._write(self.groups, _change_first_generation(repeat, start_ticks=last_tick))
        report = compare_native_workloads((tied, self.first), kind="isolation-study")
        self.assertEqual([row["run_id"] for row in report["runs"]], [RUN, repeat.run_id])

        reversed_ticks = self._write(self.groups, _change_first_generation(repeat, start_ticks=last_tick - 1))
        with self.assertRaisesRegex(EvidenceError, "start ticks"):
            compare_native_workloads((reversed_ticks, self.first), kind="isolation-study")

    def test_rejects_overlapping_observations_even_when_broker_windows_are_disjoint(self):
        self._reject(_repeat(self.original, offset=103))

    def test_rejects_mixed_startup_versions_and_missing_measurements(self):
        self._reject(_repeat(measured_observations()[1]))
        self._reject(_repeat(listener_observations(measured=False)[1]))

    def test_rechecks_broker_bytes_even_when_measurements_are_intact(self):
        second = self._write(self.groups, _repeat(self.original))
        broker = second[0] / "broker.jsonl"
        raw = broker.read_bytes()
        broker.write_bytes(b"!" + raw[1:])
        with self.assertRaises(EvidenceError):
            compare_native_workloads((self.first, second), kind="isolation-study")
