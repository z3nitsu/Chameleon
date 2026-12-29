# SPDX-License-Identifier: GPL-3.0-or-later
"""Private enrollment is available only after a complete stable scope check."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import MagicMock, Mock, patch

import test_cgroup_resources as cgroups
from chameleon import windows_inspection_scope as scope
from chameleon.__main__ import main
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.route_netlink import LoopbackInventoryMismatch, RouteNetlinkError
from test_windows_deployment import invoke


COMMAND = "check-inspection-scope"
PRIVATE = "--include-enrollment"


class InspectionScopeTests(unittest.TestCase):
    def setUp(self):
        fixture = cgroups.CgroupMembershipSnapshotTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.group = fixture.group
        self.entries = fixture.entries
        self.processes = fixture.processes
        self.processes.side_effect = None
        self.processes.return_value = b"27\n"
        identity = NetworkNamespaceIdentity(boot_id=self.group.boot_id, device=4, inode=3)
        self.namespace = Mock(identity=identity)
        self.operator = self.enterContext(patch.object(scope, "require_operator"))
        self.enterContext(patch.object(scope, "_require_platform", return_value=(1001, 1002)))
        self.enterContext(patch.object(scope, "require_inspection_groups"))
        self.enterContext(patch.object(scope, "get_native_id", return_value=27))
        self.enterContext(patch.object(scope, "os", getpid=Mock(return_value=27)))
        self.pin = self.enterContext(patch.object(scope, "pin_network_namespace", return_value=nullcontext(self.namespace)))
        self.open = self.enterContext(patch.object(scope, "open_current_cgroup", return_value=nullcontext(self.group)))
        self.network = self.enterContext(patch("chameleon.windows_paused_inspection.require_loopback_only"))
        self.descriptors = self.enterContext(patch("chameleon.windows_inspection_capacity.require_descriptor_headroom"))

    def refusal(self):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["windows", COMMAND, PRIVATE]), 1)
        self.assertEqual(out.getvalue(), "")
        for token in ("private-", self.group.boot_id, self.group.scope_sha256, "1001", "1048576"):
            self.assertNotIn(token, err.getvalue())
        result = json.loads(err.getvalue())
        self.assertEqual(set(result), {"checks", "ok", "execution_allowed", "guest_started", "live_containment_verified"})
        for key in ("ok", "execution_allowed", "guest_started", "live_containment_verified"):
            self.assertIs(result[key], False)
        self.assertFalse(all(status == "PASS" for status in result["checks"].values()))
        return result["checks"]

    def test_explicit_private_output_matches_the_workload_identity(self):
        public = invoke(COMMAND)
        self.assertIs(public["live_containment_verified"], False)
        self.assertNotIn("enrollment", public)
        self.assertEqual(set(public["checks"].values()), {"PASS"})
        self.assertTrue(self.open.call_args.kwargs["workload_controls"])
        self.assertEqual(self.descriptors.call_args.kwargs["retained"], 152)
        self.assertEqual(self.network.call_count, 2)
        private = invoke(COMMAND, PRIVATE)
        self.assertEqual(private.pop("enrollment"), {
            "uid": 1001, "memory_limit_bytes": 1048576, "cgroup_sha256": self.group.scope_sha256,
            "namespace": {"boot_id": self.group.boot_id, "device": 4, "inode": 3},
        })
        self.assertEqual(public, private)
        self.assertNotIn("enrollment", scope.check_inspection_scope(include_enrollment=1))

    def test_duplicate_abbreviated_or_misplaced_options_do_not_inspect(self):
        for args in ((PRIVATE, PRIVATE), ("--include-enrol",), (PRIVATE + "=private-path",), ("private-path",)):
            invoke(COMMAND, *args, expected=2)
        self.operator.assert_not_called()

    def test_unsupported_operator_blocks_observations(self):
        self.operator.side_effect = ValueError("private-account")
        checks = self.refusal()
        self.assertEqual(checks.pop("operator"), "BLOCKED")
        self.assertEqual(set(checks.values()), {"NOT EXERCISED"})
        self.pin.assert_not_called()

    def test_shared_roster_and_extra_interface_are_both_visible(self):
        self.network.side_effect = LoopbackInventoryMismatch("private-interface")
        self.processes.return_value = b"27\n14\n"
        checks = self.refusal()
        self.assertEqual((checks["loopback_only"], checks["controller_only"]), ("FAIL", "FAIL"))
        self.assertEqual(checks["memory_limit"], "NOT EXERCISED")
        self.descriptors.assert_not_called()

    def test_descendants_and_unlimited_or_zero_leaf_are_rejected(self):
        tree = self.entries["cgroup.stat"].read
        original = tree.return_value
        for name in (b"nr_descendants", b"nr_dying_descendants"):
            tree.return_value = original.replace(name + b" 0", name + b" 1")
            self.assertEqual(self.refusal()["controller_only"], "FAIL")
        tree.return_value = original
        for value in (b"max\n", b"0\n"):
            self.entries["memory.max"].read.return_value = value
            self.assertEqual(self.refusal()["memory_limit"], "FAIL")

    def test_read_failure_or_timeout_never_discloses_partial_enrollment(self):
        self.network.side_effect = RouteNetlinkError("private-netlink")
        self.assertEqual(self.refusal()["loopback_only"], "BLOCKED")
        self.network.side_effect = None
        self.descriptors.side_effect = TimeoutError("private-deadline")
        self.assertEqual(self.refusal()["descriptor_headroom"], "BLOCKED")
        self.descriptors.side_effect = scope.InsufficientDescriptorHeadroom("private-limit")
        self.assertEqual(self.refusal()["descriptor_headroom"], "FAIL")

    def test_late_interface_and_final_namespace_change_suppress_enrollment(self):
        self.network.side_effect = [None, LoopbackInventoryMismatch("private-late")]
        self.assertEqual(self.refusal()["loopback_only"], "FAIL")
        self.network.side_effect = [None, TimeoutError("private-timeout")]
        self.assertEqual(self.refusal()["loopback_only"], "BLOCKED")
        self.network.side_effect = None
        self.pin.return_value = MagicMock()
        self.pin.return_value.__enter__.return_value = self.namespace
        self.pin.return_value.__exit__.side_effect = ValueError("private-stale")
        checks = self.refusal()
        self.assertEqual((checks["loopback_only"], checks["stable_scope"]), ("BLOCKED", "BLOCKED"))

    def test_late_memory_limit_membership_or_pressure_change_never_passes(self):
        maximum = self.entries["memory.max"].read
        maximum.side_effect = [b"1048576\n"] * 2 + [b"1048577\n"] * 2
        self.assertEqual(self.refusal()["memory_limit"], "BLOCKED")
        maximum.side_effect = None
        self.processes.side_effect = [b"27\n"] * 4 + [b"27\n99\n"]
        self.assertEqual(self.refusal()["controller_only"], "BLOCKED")
        self.processes.side_effect = None
        events = self.entries["memory.events.local"].read
        events.side_effect = [events.return_value, events.return_value.replace(b"max 5", b"max 6")]
        self.assertEqual(self.refusal()["stable_scope"], "FAIL")
