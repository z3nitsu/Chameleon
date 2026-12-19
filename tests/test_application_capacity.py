# SPDX-License-Identifier: GPL-3.0-or-later
"""Resource estimates before preparation and dispatch of shared guests."""

from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import application_capacity as capacity, application_group as group
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json

_MIB = 1024**2


class SharedCapacityTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.proc = root / "proc"
        self.cgroup = root / "cgroup"
        self.parent = self.cgroup / "users"
        self.leaf = self.parent / "operator"
        (self.proc / "self").mkdir(parents=True)
        self.leaf.mkdir(parents=True)
        (self.proc / "meminfo").write_text("MemAvailable:    16777216 kB\n")
        self.membership = self.proc / "self/cgroup"
        self.membership.write_text("0::/users/operator\n")
        for level in (self.cgroup, self.parent, self.leaf):
            (level / "cgroup.controllers").write_text("memory pids\n")
        self.enterContext(patch.multiple(capacity, _PROC=self.proc, _CGROUP=self.cgroup,
                                         sys=SimpleNamespace(platform="linux")))

    def memory(self, level, usage, high="max", maximum="max"):
        for name, value in (("current", usage), ("high", high), ("max", maximum)):
            (level / ("memory." + name)).write_text(str(value))

    def test_host_headroom_and_group_limit(self):
        report = capacity.shared_capacity()
        self.assertEqual(report["estimated_max_guests"], capacity.MAX_GUESTS)
        self.assertIsNone(report["cgroup_remaining_tasks"])
        self.assertIsNone(report["cgroup_remaining_bytes"])
        (self.proc / "meminfo").write_text("MemAvailable: 786432 kB\n")
        capacity.check_capacity(1)
        with self.assertRaises(ConfigurationError):
            capacity.check_capacity(2)
        (self.proc / "meminfo").write_text("MemAvailable: 786431 kB\n")
        self.assertEqual(capacity.shared_capacity()["estimated_max_guests"], 0)

    def test_parent_high_and_leaf_max_each_apply_to_their_own_usage(self):
        self.memory(self.parent, 3 * _MIB, high=1539 * _MIB)
        self.memory(self.leaf, _MIB, maximum=3073 * _MIB)
        report = capacity.shared_capacity()
        self.assertEqual(report["cgroup_remaining_bytes"], 1536 * _MIB)
        self.assertEqual(report["estimated_max_guests"], 2)
        self.memory(self.leaf, 2 * _MIB, maximum=1537 * _MIB)
        self.assertEqual(capacity.shared_capacity()["estimated_max_guests"], 1)
        self.memory(self.parent, 1024, high=512)
        self.assertEqual(capacity.shared_capacity()["estimated_max_guests"], 0)

    def test_task_budget_and_cli_without_launch_or_private_paths(self):
        (self.parent / "pids.current").write_text("7")
        (self.parent / "pids.max").write_text("30")
        (self.leaf / "pids.current").write_text("6")
        (self.leaf / "pids.max").write_text("max")
        with patch.object(group, "_prepare") as prepare, redirect_stdout(StringIO()) as out:
            self.assertEqual(main(["application", "capacity"]), 0)
        prepare.assert_not_called()
        report = json.loads(out.getvalue())
        self.assertTrue(report["ok"])
        self.assertFalse(report["execution_allowed"])
        self.assertEqual(report["estimated_max_guests"], 1)
        self.assertEqual(report["cgroup_remaining_tasks"], 23)
        self.assertNotIn("operator", out.getvalue())

    def test_incomplete_counters_or_invalid_membership_block_admission(self):
        for raw in ("", "0::/../escape", "0:://outside", "0::/missing", "0::/\n0::/users",
                    "1:memory:/unseen\n0::/users", "2:pids:/unseen\n0::/users"):
            self.membership.write_text(raw)
            with self.subTest(raw=raw), self.assertRaises(ConfigurationError):
                capacity.shared_capacity()
        self.membership.write_text("0::/users/operator")
        for value in ("-1", "bad", "max", "1_000", "0"):
            (self.leaf / "memory.current").write_text(value)
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                capacity.shared_capacity()
        self.memory(self.leaf, 0)
        with patch.object(capacity, "_membership", side_effect=[Path("users"), Path("users/operator")]), \
                self.assertRaises(ConfigurationError):
            capacity.shared_capacity()

    def test_tighter_second_sample_blocks_launch_before_key_access(self):
        enrollment = {"version": 1, "environment": "team", "certificate": "/cert",
                      "certificate_sha256": "b" * 64, "machines": [
                          dict(id="alpha", profile="/profile", application_sha256="a" * 64,
                               delay_ms=0, loss_percent=0, seed=1, broken=False)]}
        store = self.proc / "store"
        store.mkdir()
        root = self.proc / "runs"
        root.mkdir()
        image = SimpleNamespace(runs=root, manifest=b"{}", digest=sha256(b"{}").hexdigest())
        with patch.object(group, "sys", SimpleNamespace(platform="linux")), \
                patch.object(group.os, "geteuid", return_value=1, create=True), \
                patch.object(group, "_read", side_effect=[canonical_json(enrollment), b"cert"] * 2) as read, \
                patch.object(group, "prepare_guest", return_value=image) as prepare, \
                patch.object(group, "_run_prepared") as launch:
            pin = group.shared_applications(Path("group"), store)["plan_sha256"]
            prepare.side_effect = lambda *a, **kw: self.memory(self.parent, 0, high=0) or image
            with self.assertRaisesRegex(ConfigurationError, "Insufficient"):
                group.shared_applications(Path("group"), store, key=Path("key"), pin=pin, authorized=True)
            self.assertEqual(read.call_count, 4)
            launch.assert_not_called()
