# SPDX-License-Identifier: GPL-3.0-or-later
"""Check cgroup v2 counter parsing and read the Linux test process's existing scope."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from os import getpid
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon.__main__ import main
from chameleon.cgroup_counters import (
    CgroupResourceError,
    parse_cgroup_counter,
    parse_cgroup_membership,
    parse_cgroup_processes,
    parse_cgroup_stats,
)
from chameleon.cgroup_resources import _CurrentCgroup, _Entry, _require_mount, observe_workload_cgroup, open_current_cgroup
from chameleon.controller import Budget, ContainmentRejected
from chameleon.evidence_manifest import canonical_json
from chameleon.network_environment import MAX_MACHINES


_CPU_FIELDS = ("usage_usec", "user_usec", "system_usec")
_U64_MAX = (1 << 64) - 1


def _run_cli() -> tuple[int, str, str]:
    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
        code = main(["evidence", "inspect-cgroup"])
    return code, stdout.getvalue(), stderr.getvalue()


class CgroupCounterTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "Linux accounting descriptors")
    def test_slot_replacement_cannot_supply_counters_from_another_file(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root)
        target = self.enterContext((directory / "memory.max").open("w+b", buffering=0))
        substitute = self.enterContext((directory / "other").open("w+b", buffering=0))
        target.write(b"4096\n")
        substitute.write(b"8192\n")
        info = os.fstat(target.fileno())
        entry = _Entry(root, "memory.max", target.fileno(), (info.st_dev, info.st_ino), 21)
        budget = Budget("held-counter", monotonic() + 5)
        self.assertEqual(entry.read(budget), b"4096\n")
        original_read = os.read

        def substitute_after_read(fd, limit):
            data = original_read(fd, limit)
            if not data:
                os.dup2(substitute.fileno(), fd, inheritable=False)
            return data

        with patch("chameleon.cgroup_resources.os.read", side_effect=substitute_after_read):
            with self.assertRaises(CgroupResourceError):
                entry.read(budget)
        with self.assertRaises(CgroupResourceError):
            entry.read(budget)

    def test_v2_non_root_membership_has_exact_path_components(self):
        self.assertEqual(parse_cgroup_membership(b"0::/user.slice/user-1000.slice/session-6.scope\n"), (
            "user.slice", "user-1000.slice", "session-6.scope",
        ))
        self.assertEqual(parse_cgroup_membership(b"0::/scope with spaces/name\\x20\n"), ("scope with spaces", r"name\x20"))
        for raw in (
            b"0::/\n", b"0::/scope", b"0::scope\n", b"0::/scope/\n", b"0:://scope\n", b"0::/scope/..\n",
            b"0::/./scope\n", b"0::/scope\x00\n", b"0::/scope\r\n", b"1:cpu:/scope\n",
            b"0::/scope\n1:cpu:/scope\n", b"0::/first\n0::/second\n", b"0::/gone (deleted)\n",
            b"0::/" + b"a" * 256 + b"\n", b"0::/" + b"a" * 100_000 + b"\n",
        ):
            with self.subTest(prefix=raw[:70]), self.assertRaises(CgroupResourceError):
                parse_cgroup_membership(raw)

    def test_unsigned_counter_requires_one_bounded_canonical_lf_record(self):
        self.assertEqual(parse_cgroup_counter(b"0\n"), 0)
        self.assertEqual(parse_cgroup_counter(f"{_U64_MAX}\n".encode("ascii")), _U64_MAX)
        for raw in (
            b"1", b"1\r\n", b"1\n\n", b" 1\n", b"1 \n", b"+1\n", b"-1\n", b"1e3\n", b"true\n",
            b"01\n", b"1\x00\n", f"{_U64_MAX + 1}\n".encode("ascii"), b"1" * 65_536 + b"\n",
        ):
            with self.subTest(prefix=raw[:70]), self.assertRaises(CgroupResourceError):
                parse_cgroup_counter(raw)

    def test_process_table_requires_unique_bounded_positive_pids(self):
        self.assertEqual(parse_cgroup_processes(b"19\n2\n1001\n"), frozenset({2, 19, 1001}))
        self.assertEqual(parse_cgroup_processes(b""), frozenset())
        self.assertEqual(parse_cgroup_processes(b"2147483647\n"), frozenset({2**31 - 1}))
        for raw in (
            b"1\n1\n", b"0\n", b"-4\n", b"+4\n", b"4 \n", b"2\n3", b"2\n\n3\n", b"2\r\n",
            b"2147483648\n", b"9999999999999999999999\n", b"1\n" * 100_000,
        ):
            with self.subTest(prefix=raw[:70]), self.assertRaises(CgroupResourceError):
                parse_cgroup_processes(raw)

    def test_flat_stats_require_all_requested_keys_and_reject_duplicate_or_bad_rows(self):
        valid = b"system_usec 13\nusage_usec 21\nuser_usec 8\n"
        self.assertEqual(parse_cgroup_stats(valid, _CPU_FIELDS), {
            "usage_usec": 21, "user_usec": 8, "system_usec": 13,
        })
        self.assertEqual(parse_cgroup_stats(valid + b"future_counter 42\n", _CPU_FIELDS)["future_counter"], 42)
        self.assertEqual(parse_cgroup_stats(b"nr_descendants 0\nnr_dying_descendants 2\n", (
            "nr_descendants", "nr_dying_descendants",
        )), {"nr_descendants": 0, "nr_dying_descendants": 2})
        for raw in (
            b"usage_usec 21\nuser_usec 8\n", valid + b"usage_usec 21\n", valid[:-1],
            valid.replace(b" 21", b" -21"), valid.replace(b" 21", b" 1e3"),
            valid.replace(b" 21", f" {_U64_MAX + 1}".encode("ascii")), valid.replace(b" 21", b" 21 22"),
            valid + b"future_counter true\n", valid + b"data " + b"1" * 100_000 + b"\n",
        ):
            with self.subTest(prefix=raw[:70]), self.assertRaises(CgroupResourceError):
                parse_cgroup_stats(raw, _CPU_FIELDS)
        with self.assertRaises(CgroupResourceError):
            parse_cgroup_stats(valid, ("usage_usec", "usage_usec"))

    def test_canonical_mount_requires_exact_kernel_filesystem_and_full_root_view(self):
        expected = b"17 12 0:34 / /sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup rw\n"
        with (
            patch("chameleon.cgroup_resources.os.major", return_value=0, create=True),
            patch("chameleon.cgroup_resources.os.minor", return_value=34, create=True),
        ):
            _require_mount(expected, 17, 34)
            for observed in (
                b"", expected + expected, expected.replace(b"17 12", b"18 12"),
                expected.replace(b"0:34", b"0:35"), expected.replace(b" / /sys", b" /delegated /sys"),
                expected.replace(b"cgroup2 cgroup", b"tmpfs tmpfs"),
            ):
                with self.subTest(observed=observed), self.assertRaises(CgroupResourceError):
                    _require_mount(observed, 17, 34)


class CgroupMembershipSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.before, self.after = b"27\n19\n2\n", b"2\n27\n19\n"
        self.pids = frozenset({2, 19, 27})
        self.budget = Budget("cgroup-membership-test", monotonic() + 5)
        self.entries = {
            name: Mock(read=Mock(return_value=raw)) for name, raw in {
                "cgroup.type": b"domain\n", "cgroup.stat": b"nr_descendants 0\nnr_dying_descendants 0\n",
                "memory.current": b"12\n", "memory.peak": b"18\n",
                "memory.max": b"1048576\n",
                "memory.events.local": b"low 1\nhigh 2\nmax 5\noom 3\noom_kill 1\noom_group_kill 0\n",
                "cpu.stat": b"usage_usec 5\nuser_usec 3\nsystem_usec 2\n",
            }.items()
        }
        self.processes = Mock(side_effect=(self.before, self.after))
        self.entries["cgroup.procs"] = Mock(read=self.processes)
        self.group = _CurrentCgroup(
            proc=0, proc_mount=0, task=0, fdinfo=0, descriptors=0, namespace_dir=0, pid=27, tid=27,
            namespaces={"pid": (30, (4, 1)), "time": (31, (4, 2))},
            boot_id="12345678-abcd-4321-9876-567890abcdef", mount=0, membership=Mock(), parts=("fixture",),
            chain=(), entries=self.entries, scope_sha256="d" * 64,
        )
        self.recheck = self.enterContext(patch.object(_CurrentCgroup, "_recheck"))
        # Scripted reads can finish within one tick of a coarse host clock.
        self.enterContext(patch("chameleon.cgroup_resources.monotonic_ns", side_effect=range(1, 101)))

    def test_retains_the_original_membership_bytes_even_when_kernel_order_changes(self):
        report = self.group.observe(self.budget, expected_pids=self.pids, retain_membership=True)
        self.assertEqual((report["schema_version"], report["scope"], report["process_count"]),
                         (4, "current-cgroup-v2-counters", len(self.pids)))
        self.assertEqual(report["membership"], {"before": self.before.decode("ascii"), "after": self.after.decode("ascii")})
        self.assertNotIn("cgroup.procs", report["raw"])
        self.assertEqual(self.processes.call_args_list, [call(self.budget), call(self.budget)])
        self.assertEqual(self.recheck.call_args_list, [call(self.budget), call(self.budget)])

    def test_retained_counters_are_bracketed_by_two_leaf_limit_reads(self):
        reads = Mock()
        for name, entry in self.entries.items():
            reads.attach_mock(entry.read, name)
        self.entries["memory.max"].read.return_value = b"max\n"
        raw = self.group.observe(self.budget, expected_pids=self.pids, retain_membership=True)["raw"]
        order = [name for name, _, _ in reads.mock_calls]
        self.assertEqual(order.count("memory.max"), 2)
        first, last = (i for i, name in enumerate(order) if name == "memory.max")
        for name in ("memory.current", "memory.peak", "cpu.stat", "memory.events.local"):
            with self.subTest(name=name):
                self.assertEqual(order.count(name), 1)
                self.assertTrue(first < order.index(name) < last)
                self.assertEqual(raw[name].encode("ascii"), self.entries[name].read.return_value)
        self.assertEqual((raw["memory.max.before"], raw["memory.max.after"]), ("max\n", "max\n"))

    def test_drift_and_malformed_leaf_controls_fail_during_sampling(self):
        events = self.entries["memory.events.local"].read.return_value
        for start, end, counters in (
            (b"4096\n", b"8192\n", events), (b"max\n", b"4096\n", events),
            (b"max", b"max", events), (b"004096\n", b"004096\n", events),
            (b"4096\n", b"4096\n", events + b"max 3\n"),
            (b"4096\n", b"4096\n", events.replace(b"oom_kill 1\n", b"")),
            (b"4096\n", b"4096\n", events + b"\xff\n"),
        ):
            self.processes.side_effect = self.before, self.after
            self.entries["memory.max"].read.side_effect = start, end
            self.entries["memory.events.local"].read.return_value = counters
            with self.subTest(start=start, end=end, events=counters), self.assertRaises(CgroupResourceError):
                self.group.observe(self.budget, expected_pids=self.pids, retain_membership=True)

    def test_first_workload_sample_requires_exact_version_and_valid_memory_controls(self):
        snapshot = self.group.observe(self.budget, expected_pids=self.pids, retain_membership=True)
        old_raw = {name: snapshot["raw"][name] for name in ("memory.current", "memory.peak", "cpu.stat", "cgroup.stat")}
        namespace = SimpleNamespace(identity=SimpleNamespace(boot_id=self.group.boot_id, device=4, inode=3))
        for label, change in (
            ("older sample", {"schema_version": 2, "raw": old_raw}),
            ("floating point version", {"schema_version": 4.0}),
            ("missing controls", {"raw": old_raw}),
            ("inconsistent bounds", {"raw": snapshot["raw"] | {"memory.max.before": "max\n"}}),
            ("different process", {"membership": snapshot["membership"] | {"after": "27\n19\n3\n"}}),
            ("misreported peak", {"lifetime_memory_peak_bytes": 19}),
            ("misreported CPU", {"cpu_usage_usec": 6}),
            ("different raw CPU", {"raw": snapshot["raw"] | {"cpu.stat": "usage_usec 6\nuser_usec 4\nsystem_usec 2\n"}}),
        ):
            with (
                self.subTest(label=label),
                patch.object(_CurrentCgroup, "observe", return_value=snapshot | change),
                self.assertRaises(ContainmentRejected),
            ):
                observe_workload_cgroup(self.group, namespace, self.budget, self.pids)

    def test_workload_refuses_changed_namespaces_and_network_aliases(self):
        sample = self.group.observe(self.budget, expected_pids=self.pids, retain_membership=True)
        for name, pair in sample["observer_namespaces"].items():
            for network_id in (pair["inode"], 3):
                network = SimpleNamespace(identity=SimpleNamespace(boot_id=self.group.boot_id, device=4, inode=network_id))
                changed = dict(sample)
                if network_id == 3:
                    changed["observer_namespaces"] = sample["observer_namespaces"] | {name: pair | {"device": 5}}
                with (
                    self.subTest(namespace=name, network=network_id),
                    patch.object(_CurrentCgroup, "observe", return_value=changed),
                    self.assertRaisesRegex(ContainmentRejected, "namespace"),
                ):
                    observe_workload_cgroup(self.group, network, self.budget, self.pids)

    def test_following_sample_refuses_limit_and_local_event_drift(self):
        namespace = SimpleNamespace(identity=SimpleNamespace(boot_id=self.group.boot_id, device=4, inode=3))
        previous = observe_workload_cgroup(self.group, namespace, self.budget, self.pids)
        events = self.entries["memory.events.local"].read.return_value
        for limit, counters in (
            (b"max\n", events),
            (b"1048576\n", events.replace(b"oom 3\n", b"oom 2\n")),
            (b"1048576\n", events.replace(b"oom_group_kill 0\n", b"")),
        ):
            self.processes.side_effect = self.before, self.after
            self.entries["memory.max"].read.return_value = limit
            self.entries["memory.events.local"].read.return_value = counters
            with self.subTest(limit=limit, events=counters), self.assertRaises(ContainmentRejected):
                observe_workload_cgroup(self.group, namespace, self.budget, self.pids, previous=previous)

    def test_paused_sample_refuses_cumulative_rollbacks_and_overlapping_windows(self):
        namespace = SimpleNamespace(identity=SimpleNamespace(boot_id=self.group.boot_id, device=4, inode=3))
        self.processes.side_effect = b"27\n", b"27\n"
        # Leave a microsecond of rounding so usage can drop independently of its components.
        self.entries["cpu.stat"].read.return_value = b"usage_usec 6\nuser_usec 3\nsystem_usec 2\n"
        with patch("chameleon.cgroup_resources.monotonic_ns", side_effect=(10, 20)):
            previous = observe_workload_cgroup(self.group, namespace, self.budget, frozenset({27}))
        for label, start, peak, usage, user, system in (
            ("peak", 20, 17, 6, 3, 2),
            ("usage", 20, 18, 5, 3, 2),
            ("user", 20, 18, 6, 2, 4),
            ("system", 20, 18, 6, 5, 1),
            ("overlap", 19, 18, 6, 3, 2),
        ):
            self.processes.side_effect = self.before, self.after
            self.entries["memory.peak"].read.return_value = f"{peak}\n".encode("ascii")
            self.entries["cpu.stat"].read.return_value = (
                f"usage_usec {usage}\nuser_usec {user}\nsystem_usec {system}\n".encode("ascii")
            )
            with (
                self.subTest(field=label),
                patch("chameleon.cgroup_resources.monotonic_ns", side_effect=(start, 30)),
                self.assertRaises(ContainmentRejected),
            ):
                observe_workload_cgroup(self.group, namespace, self.budget, self.pids, previous=previous)

    def test_retirement_accepts_lower_current_memory_with_unchanged_cumulative_counters(self):
        namespace = SimpleNamespace(identity=SimpleNamespace(boot_id=self.group.boot_id, device=4, inode=3))
        self.processes.side_effect = self.before, self.after, b"27\n", b"27\n"
        with patch("chameleon.cgroup_resources.monotonic_ns", side_effect=(10, 20, 20, 30)):
            admitted = observe_workload_cgroup(self.group, namespace, self.budget, self.pids)
            self.entries["memory.current"].read.return_value = b"8\n"
            retired = observe_workload_cgroup(self.group, namespace, self.budget, frozenset({27}), previous=admitted)
        self.assertEqual((admitted["memory_current_bytes"], retired["memory_current_bytes"]), (12, 8))
        self.assertEqual(retired["window_start_ns"], admitted["window_end_ns"])
        self.assertEqual(retired["raw"], admitted["raw"] | {"memory.current": "8\n"})

    def test_observation_refuses_a_stalled_or_reversed_clock(self):
        for end in (10, 9):
            self.processes.side_effect = self.before, self.after
            with (
                self.subTest(end=end),
                patch("chameleon.cgroup_resources.monotonic_ns", side_effect=(10, end)),
                self.assertRaises(CgroupResourceError),
            ):
                self.group.observe(self.budget, expected_pids=self.pids, retain_membership=True)

    def test_refuses_a_different_pid_at_the_same_roster_size(self):
        self.processes.side_effect = (self.before, b"2\n27\n29\n")
        with self.assertRaisesRegex(CgroupResourceError, "roster or descendants changed"):
            self.group.observe(self.budget, expected_pids=self.pids, retain_membership=True)
        self.assertEqual(self.processes.call_args_list, [call(self.budget), call(self.budget)])

    def test_retention_requires_an_exact_bounded_workload_before_any_read(self):
        for roster in (
            None, set(self.pids), frozenset(), frozenset({2}), frozenset({27, True}), frozenset({27, "19"}),
            frozenset({27, 2**31}), frozenset(range(1, MAX_MACHINES + 3)),
        ):
            with self.subTest(roster=roster), self.assertRaisesRegex(CgroupResourceError, "exact workload roster"):
                self.group.observe(self.budget, expected_pids=roster, retain_membership=True)
        with self.assertRaisesRegex(CgroupResourceError, "explicit Boolean selection"):
            self.group.observe(self.budget, expected_pids=self.pids, retain_membership=1)
        self.processes.assert_not_called()
        self.recheck.assert_not_called()

    def test_missing_workload_interfaces_cannot_downgrade_a_requested_measurement(self):
        for name in ("memory.max", "memory.events.local"):
            with self.subTest(name=name), patch.dict(self.entries):
                del self.entries[name]
                with self.assertRaisesRegex(CgroupResourceError, "pinned memory controls"):
                    self.group.observe(self.budget, expected_pids=self.pids, retain_membership=True)
        self.processes.assert_not_called()

    def test_standalone_cli_omits_original_membership_even_with_distinct_reads(self):
        with patch("chameleon.cgroup_resources.open_current_cgroup", return_value=nullcontext(self.group)):
            code, stdout, stderr = _run_cli()
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertIs(report["ok"], True)
        self.assertEqual((report["schema_version"], report["scope"], report["process_count"]),
                         (1, "current-cgroup-v2-counters", len(self.pids)))
        self.assertNotIn("membership", report)
        self.assertEqual(set(report["raw"]), {"cpu.stat", "cgroup.stat", "memory.current", "memory.peak"})
        self.assertEqual(self.processes.call_count, 2)
        self.entries["memory.max"].read.assert_not_called()
        self.entries["memory.events.local"].read.assert_not_called()


class CgroupNamespaceRecheckTests(unittest.TestCase):
    def test_refuses_drift_in_either_current_or_held_namespace_before_reading_counters(self):
        namespace_ids = {"mnt": (5, 301), "cgroup": (5, 302), "time": (5, 303), "pid": (5, 304)}
        boot_id = "12345678-abcd-4321-9876-567890abcdef"
        proc = SimpleNamespace(st_dev=3, st_ino=110)
        ns_directory = SimpleNamespace(st_dev=3, st_ino=120)
        io = SimpleNamespace(
            getpid=lambda: 27,
            readlink=lambda name, *, dir_fd: {(10, "thread-self"): "27/task/41"}[dir_fd, name],
            stat=Mock(side_effect=lambda name, *, dir_fd=None, follow_symlinks: {
                (None, "/proc", False): proc, (11, "ns", False): ns_directory,
            }[dir_fd, name, follow_symlinks]),
            fstat=lambda fd: {10: proc, 14: ns_directory}[fd],
        )
        membership = Mock()
        namespaces = {key: (fd, pair) for fd, (key, pair) in enumerate(namespace_ids.items(), 30)}
        group = _CurrentCgroup(
            proc=10, proc_mount=20, task=11, fdinfo=12, descriptors=13, namespace_dir=14,
            namespaces=namespaces, pid=27, tid=41, boot_id=boot_id, mount=21, membership=membership,
            parts=("fixture",), chain=(), entries={}, scope_sha256="d" * 64,
        )
        budget = Budget("cgroup-namespace-test", monotonic() + 5)

        for name in namespace_ids:
            for boundary in ("current", "held"):
                with self.subTest(name=name, boundary=boundary):
                    device, inode = namespace_ids[name]
                    changed = (device, inode + 1) if boundary == "current" else (device + 1, inode)
                    current, held = namespace_ids.copy(), namespace_ids.copy()
                    (current if boundary == "current" else held)[name] = changed
                    with (
                        patch("chameleon.cgroup_resources.os", io),
                        patch("chameleon.cgroup_resources.get_native_id", return_value=41),
                        patch("chameleon.cgroup_resources._boot_id", return_value=boot_id),
                        patch("chameleon.cgroup_resources._mount_id", return_value=20),
                        patch(
                            "chameleon.cgroup_resources._open_namespace_entry",
                            side_effect=lambda _stack, _fd, kind, **_opts: (40, current[kind]),
                        ),
                        patch(
                            "chameleon.cgroup_resources._namespace_fd_identity_at",
                            side_effect=lambda _fdinfo, _fds, _fd, kind: held[kind],
                        ),
                        self.assertRaisesRegex(CgroupResourceError, "The observer's pinned namespace changed"),
                    ):
                        group.observe(budget)
                    membership.read.assert_not_called()


def _read_bounded(path: Path, limit: int = 65_536) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Test kernel view exceeds its read bound")
    return data


def _kernel_stats(raw: str) -> dict[str, int]:
    return {key: int(value) for key, value in (line.split() for line in raw.splitlines())}


class CgroupResourceCliTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "requires Linux cgroup v2")
    def test_current_scope_uses_actual_kernel_records_and_bounded_live_cpu(self):
        membership_path = Path("/proc/self/cgroup")
        mount = Path("/sys/fs/cgroup")
        try:
            membership = _read_bounded(membership_path, 4096)
            mountinfo = _read_bounded(Path("/proc/self/mountinfo"), 1024 * 1024)
        except (OSError, ValueError):
            self.skipTest("the caller's Linux mount or membership view is unavailable")
        if not re.fullmatch(rb"0::(?:/[A-Za-z0-9_.@:-]+)+\n", membership):
            self.skipTest("the caller is outside the supported non-root unified cgroup view")
        parts = membership[4:-1].decode("ascii").split("/")
        if any(part in (".", "..") for part in parts):
            self.skipTest("the caller has a namespace-relative cgroup path outside the supported view")
        mount_id = None
        for row in mountinfo.splitlines():
            fields, separator, fs = row.partition(b" - ")
            entries = fields.split()
            if separator and entries[3:5] == [b"/", b"/sys/fs/cgroup"] and fs.split()[:1] == [b"cgroup2"]:
                mount_id = int(entries[0])
                break
        if mount_id is None:
            self.skipTest("the ordinary unified cgroup mount is unavailable")

        directory = mount.joinpath(*parts)
        raw_names = {"cpu.stat", "cgroup.stat", "memory.current", "memory.peak"}
        try:
            if _read_bounded(directory / "cgroup.type", 64) != b"domain\n":
                self.skipTest("the caller is outside a plain domain cgroup")
            independent = {name: _read_bounded(directory / name).decode("ascii") for name in raw_names}
            processes_before = frozenset(map(int, _read_bounded(directory / "cgroup.procs").splitlines()))
        except OSError:
            self.skipTest("the actual caller cgroup does not expose all required counters")
        self.assertIn(getpid(), processes_before)
        usage_before = _kernel_stats(independent["cpu.stat"])["usage_usec"]
        group_before = _kernel_stats(independent["cgroup.stat"])

        start = monotonic_ns()
        code, stdout, stderr = _run_cli()
        end = monotonic_ns()
        usage_after = _kernel_stats(_read_bounded(directory / "cpu.stat").decode("ascii"))["usage_usec"]
        group_after = _kernel_stats(_read_bounded(directory / "cgroup.stat").decode("ascii"))
        processes_after = frozenset(map(int, _read_bounded(directory / "cgroup.procs").splitlines()))
        if (
            _read_bounded(membership_path, 4096) != membership or processes_before != processes_after
            or any(group_before[key] != group_after[key] for key in ("nr_descendants", "nr_dying_descendants"))
        ):
            self.skipTest("the ambient cgroup membership or topology changed during the live check")
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertIs(report["ok"], True)
        self.assertEqual((report["schema_version"], report["scope"]), (1, "current-cgroup-v2-counters"))
        self.assertRegex(report["scope_sha256"], r"\A[0-9a-f]{64}\Z")
        try:
            namespace_infos = {name: Path(f"/proc/thread-self/ns/{name}").stat() for name in ("mnt", "cgroup")}
        except PermissionError:
            # Enforcing AppArmor can permit the production O_PATH proof while denying direct namespace stat.
            pass
        else:
            directory_info = directory.stat()
            boot_id = _read_bounded(Path("/proc/sys/kernel/random/boot_id"), 37).decode("ascii").removesuffix("\n")
            legacy_scope = {
                "kind": "linux-cgroup-v2-domain-v1", "boot_id": boot_id, "mount_id": mount_id,
                "namespaces": {name: (info.st_dev, info.st_ino) for name, info in namespace_infos.items()},
                "directory": (directory_info.st_dev, directory_info.st_ino), "parts": parts,
            }
            self.assertEqual(report["scope_sha256"], sha256(canonical_json(legacy_scope)).hexdigest())
        self.assertTrue(start <= report["window_start_ns"] <= report["window_end_ns"] <= end)
        self.assertEqual(report["process_count"], len(processes_before))
        self.assertEqual(set(report["raw"]), raw_names)
        self.assertNotIn("membership", report)

        cpu = _kernel_stats(report["raw"]["cpu.stat"])
        cgroup = _kernel_stats(report["raw"]["cgroup.stat"])
        self.assertLessEqual(usage_before, report["cpu_usage_usec"])
        self.assertLessEqual(report["cpu_usage_usec"], usage_after)
        self.assertEqual([report[f"cpu_{key}"] for key in _CPU_FIELDS], [cpu[key] for key in _CPU_FIELDS])
        self.assertEqual(report["descendants"], cgroup["nr_descendants"])
        self.assertEqual(report["dying_descendants"], cgroup["nr_dying_descendants"])
        self.assertEqual(report["memory_current_bytes"], int(report["raw"]["memory.current"]))
        self.assertEqual(report["lifetime_memory_peak_bytes"], int(report["raw"]["memory.peak"]))

        budget = Budget("cgroup-counter-test", monotonic() + 10)
        with open_current_cgroup(budget=budget) as basic:
            self.assertNotIn("memory.max", basic.entries)
            self.assertNotIn("memory.events.local", basic.entries)
        with open_current_cgroup(budget=budget, workload_controls=True) as group:
            with self.assertRaisesRegex(CgroupResourceError, "roster differs"):
                group.observe(budget, expected_pids=frozenset())
            if len(processes_after) <= MAX_MACHINES + 1:
                limit = _read_bounded(directory / "memory.max").decode("ascii")
                events_before = _kernel_stats(_read_bounded(directory / "memory.events.local").decode("ascii"))
                retained = group.observe(budget, expected_pids=processes_after, retain_membership=True)
                events_after = _kernel_stats(_read_bounded(directory / "memory.events.local").decode("ascii"))
                self.assertEqual(_read_bounded(directory / "memory.max").decode("ascii"), limit)
                self.assertEqual(retained["schema_version"], 4)
                self.assertEqual(set(retained["observer_namespaces"]), {"time", "pid"})
                for name, identity in retained["observer_namespaces"].items():
                    self.assertEqual(str(Path(f"/proc/thread-self/ns/{name}").readlink()), f"{name}:[{identity['inode']}]")
                    self.assertGreater(identity["device"], 0)
                self.assertNotEqual(retained["observer_namespaces"]["time"], retained["observer_namespaces"]["pid"])
                for boundary in ("before", "after"):
                    observed = parse_cgroup_processes(retained["membership"][boundary].encode("ascii"))
                    self.assertTrue(observed == processes_after, "The retained kernel roster differs from the independent read")
                    self.assertEqual(retained["raw"][f"memory.max.{boundary}"], limit)
                events = _kernel_stats(retained["raw"]["memory.events.local"])
                self.assertEqual(events_before.keys(), events.keys())
                self.assertEqual(events.keys(), events_after.keys())
                for name, value in events.items():
                    self.assertLessEqual(events_before[name], value)
                    self.assertLessEqual(value, events_after[name])
            first = group.observe(budget)
            child = (
                "import sys; from pathlib import Path; "
                "assert Path('/proc/self/cgroup').read_bytes().hex() == sys.argv[1]; "
                "assert sum(range(5_000_000)) == 12_499_997_500_000; "
                "data = bytearray(8 * 1024 * 1024); data[::4096] = b'x' * 2048"
            )
            result = subprocess.run([sys.executable, "-I", "-B", "-c", child, membership.hex()],
                                    capture_output=True, timeout=5, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            last = group.observe(budget)
        self.assertEqual(first["scope_sha256"], last["scope_sha256"])
        self.assertLessEqual(first["window_end_ns"], last["window_start_ns"])
        self.assertLess(first["cpu_usage_usec"], last["cpu_usage_usec"])
        self.assertLessEqual(first["lifetime_memory_peak_bytes"], last["lifetime_memory_peak_bytes"])

    @unittest.skipIf(sys.platform == "linux", "the reader is supported on Linux")
    def test_cli_returns_a_structured_failure_on_other_platforms(self):
        code, stdout, stderr = _run_cli()
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)


if __name__ == "__main__":
    unittest.main()
