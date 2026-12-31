# SPDX-License-Identifier: GPL-3.0-or-later
"""Private enrollment is available only after a complete stable scope check."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
import signal
import socket
import sys
import unittest
from unittest.mock import MagicMock, Mock, patch

import test_cgroup_resources as cgroups
from chameleon import windows_inspection_scope as scope
from chameleon import qemu_transport_preflight as transport
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.controller import Budget
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.qemu_transport_preflight import NativeTransportReadinessError
from chameleon.route_netlink import LoopbackInventoryMismatch, RouteNetlinkError
from test_windows_deployment import invoke


COMMAND = "check-inspection-scope"
PRIVATE = "--include-enrollment"
PROFILE = "chameleon-private-controller"
PROBE = ("--probe-transport", PROFILE, "--operator-authorized")
GUARD = ("--probe-guard", PROFILE, "--operator-authorized")
MANAGEMENT = "--management-namespace"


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
        self.label = self.enterContext(patch("chameleon.apparmor_label._read", return_value=f"{PROFILE} (enforce)\n".encode()))
        self.enterContext(patch.object(scope, "_require_platform", return_value=(1001, 1002)))
        self.enterContext(patch.object(scope, "require_inspection_groups"))
        self.enterContext(patch.object(scope, "get_native_id", return_value=27))
        self.enterContext(patch.object(scope, "os", getpid=Mock(return_value=27)))
        self.pin = self.enterContext(patch.object(scope, "pin_network_namespace", return_value=nullcontext(self.namespace)))
        self.open = self.enterContext(patch.object(scope, "open_current_cgroup", return_value=nullcontext(self.group)))
        self.network = self.enterContext(patch("chameleon.windows_paused_inspection.require_loopback_only"))
        self.descriptors = self.enterContext(patch("chameleon.windows_inspection_capacity.require_descriptor_headroom"))
        self.guard = self.enterContext(patch.object(scope, "require_guard_startup", return_value=None))
        self.transport = self.enterContext(patch.object(scope, "require_native_transport_access", return_value=None))

    def refusal(self, *args, stage=None, label=None, guard_stage=None):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["windows", COMMAND, PRIVATE, *args]), 1)
        self.assertEqual(out.getvalue(), "")
        for token in ("private-", self.group.boot_id, self.group.scope_sha256, "1001", "1048576"):
            self.assertNotIn(token, err.getvalue())
        result = json.loads(err.getvalue())
        if stage is not None:
            self.assertEqual(result.pop("failed_transport_stage"), stage)
        if guard_stage is not None:
            self.assertEqual(result.pop("failed_guard_stage"), guard_stage)
        if label is not None:
            self.assertEqual(result.pop("controller_label"), label)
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
        self.assertNotIn("transport", public["checks"])
        self.assertNotIn("separate_namespace", public["checks"])
        self.assertNotIn("controller_apparmor", public["checks"])
        self.label.assert_not_called()
        self.transport.assert_not_called()

    def test_management_namespace_is_compared_with_the_pinned_controller_identity(self):
        management = NetworkNamespaceIdentity(boot_id=self.group.boot_id, device=4, inode=4026531993)
        args = (MANAGEMENT, management.boot_id, str(management.device), str(management.inode))
        public = invoke(COMMAND, *args)
        self.assertEqual(public["checks"]["separate_namespace"], "PASS")
        self.assertEqual(public, scope.check_inspection_scope(management_namespace=management))
        self.assertNotIn("enrollment", public)
        self.assertNotIn(management.boot_id, json.dumps(public))
        self.assertNotIn(str(management.inode), json.dumps(public))
        private = invoke(COMMAND, *args, *PROBE, PRIVATE)
        self.assertEqual(private["checks"]["transport"], "PASS")
        self.assertEqual(private["enrollment"]["namespace"], {
            "boot_id": self.group.boot_id, "device": 4, "inode": 3,
        })
        self.transport.assert_called_once()

    def test_shared_or_incomparable_namespaces_stop_before_workload_and_transport(self):
        boot = self.group.boot_id
        for expected, identity in (
            ("FAIL", (boot, "4", "3")),
            ("BLOCKED", ("aaaa1111-abcd-4321-9876-567890abcdef", "4", "9")),
            ("BLOCKED", (boot, "5", "9")),
        ):
            with self.subTest(identity=identity):
                checks = self.refusal(MANAGEMENT, *identity, *PROBE)
                self.assertEqual(checks["separate_namespace"], expected)
                self.assertEqual(checks["transport"], "NOT EXERCISED")
                self.assertNotIn(identity[0], json.dumps(checks))
        self.pin.side_effect = OSError("private-namespace")
        checks = self.refusal(MANAGEMENT, boot, "4", "9", *PROBE)
        self.assertEqual(checks["separate_namespace"], "BLOCKED")
        self.assertEqual(checks["transport"], "NOT EXERCISED")
        self.open.assert_not_called()
        self.transport.assert_not_called()

    def test_invalid_or_repeated_management_identity_never_inspects(self):
        boot = self.group.boot_id
        args = (MANAGEMENT, boot, "4", "9")
        invoke(COMMAND, *args, *args, expected=2)
        invoke(COMMAND, *args[:-1], expected=2)
        for identity in (
            ("private-boot", "4", "9"), (boot.upper(), "4", "9"), (boot, "private-device", "9"),
            (boot, "4", "private-inode"), (boot, "0", "9"), (boot, "4", "0"), (boot, "4", str(2**64)),
            (boot, "04", "9"), (boot, "4", "+9"), (boot, "4", "\u0669"), (boot, "4", "9" * 21),
        ):
            with self.subTest(identity=identity):
                invoke(COMMAND, MANAGEMENT, *identity, expected=1)
        with self.assertRaises(ConfigurationError):
            scope.check_inspection_scope(management_namespace={"boot_id": boot, "device": 4, "inode": 9})
        self.operator.assert_not_called()
        self.pin.assert_not_called()
        self.open.assert_not_called()
        self.transport.assert_not_called()

    def test_transport_requires_a_valid_profile_and_explicit_authorization_before_inspection(self):
        for args in (PROBE[:2], PROBE[2:], (PROBE[0], "private-label", PROBE[2]),
                     (PROBE[0], PROFILE + "/other", PROBE[2])):
            with self.subTest(args=args):
                invoke(COMMAND, *args, expected=1)
        for repeated in (PROBE[:2], PROBE[2:]):
            invoke(COMMAND, *PROBE, *repeated, expected=2)
        for profile, authorized in ((PROFILE, False), (None, True), ("unconfined", True), (PROFILE, 1)):
            with self.subTest(profile=profile, authorized=authorized), self.assertRaises(ConfigurationError):
                scope.check_inspection_scope(probe_transport=profile, operator_authorized=authorized)
        self.operator.assert_not_called()
        self.pin.assert_not_called()
        self.transport.assert_not_called()

    def test_controller_label_failure_precedes_scope_and_does_not_leak_profiles(self):
        expected = f"{PROFILE} (enforce)\n".encode()
        for raw, label, status in (
            (None, "unreadable", "BLOCKED"), (b"x" * 257, "oversized", "BLOCKED"),
            (b"unconfined\n", "unconfined", "FAIL"), (b"private-other (enforce)", "different_profile", "FAIL"),
            (f"unconfined//&{PROFILE} (mixed)\n".encode(), "stacked", "FAIL"),
            (f"{PROFILE} (complain)".encode(), "different_mode", "FAIL"),
            (expected + b"\n", "malformed", "FAIL"),
        ):
            with self.subTest(label=label):
                self.label.return_value = raw
                checks = self.refusal(*PROBE, label=label)
                self.assertEqual(checks["controller_apparmor"], status)
                self.assertEqual(checks["transport"], "NOT EXERCISED")
        for other in (b"private-other (enforce)", expected.rstrip()):
            self.label.side_effect = [expected, other]
            self.assertEqual(self.refusal(*PROBE, label="inconsistent")["controller_apparmor"], "FAIL")
        self.pin.assert_not_called()
        self.open.assert_not_called()
        self.transport.assert_not_called()

    def test_authorized_probe_checks_shared_tables_without_authorizing_execution(self):
        public = invoke(COMMAND, *PROBE)
        self.assertEqual(public["checks"]["transport"], "PASS")
        self.assertEqual(public["checks"]["controller_apparmor"], "PASS")
        self.assertNotIn("controller_label", public)
        self.assertIs(public["live_containment_verified"], False)
        self.assertNotIn("enrollment", public)
        self.assertNotIn("failed_transport_stage", public)
        budget = self.transport.call_args.args[1]
        self.assertIsInstance(budget, Budget)
        self.transport.assert_called_once_with(self.namespace, budget, source_uid=1001,
                                               apparmor_profile=PROFILE, require_shared_files=True)
        private = invoke(COMMAND, *PROBE, PRIVATE)
        self.assertEqual(private.pop("enrollment")["cgroup_sha256"], self.group.scope_sha256)
        self.assertEqual(private, public)
        self.assertEqual(self.transport.call_count, 2)

    def test_guard_probe_requires_its_own_explicit_request_and_stable_scope(self):
        for args in (GUARD[:2], (*PROBE, *GUARD[:2]), (GUARD[0], "private-invalid", GUARD[2])):
            invoke(COMMAND, *args, expected=1)
        invoke(COMMAND, *GUARD, *GUARD[:2], expected=2)
        self.operator.assert_not_called()
        invoke(COMMAND, *PROBE)
        self.transport.assert_called_once()
        self.guard.assert_not_called()
        self.processes.return_value = b"27\n99\n"
        self.assertEqual(self.refusal(*GUARD)["guard_startup"], "NOT EXERCISED")
        self.guard.assert_not_called()
        self.processes.return_value = b"27\n"
        result = invoke(COMMAND, *GUARD)
        self.assertEqual(result["checks"]["guard_startup"], "PASS")
        self.assertNotIn("transport", result["checks"])
        self.assertNotIn("enrollment", result)
        self.assertIs(result["execution_allowed"], False)
        self.assertIs(result["live_containment_verified"], False)
        self.assertIs(result["guest_started"], False)
        self.assertNotIn("failed_guard_stage", result)
        self.guard.assert_called_once_with(self.namespace, self.guard.call_args.args[1],
                                           profile=PROFILE, operator_authorized=True)
        self.transport.assert_called_once()

    def test_guard_probe_failure_rechecks_scope_and_limits_error_output(self):
        for stage, error in (
            ("waiting_files", scope.GuardStartupRejected("waiting_files")),
            ("retirement", scope.RecoveryRequired("private-error")),
            (None, scope.GuardStartupRejected("private-error")),
            (None, TimeoutError("private-deadline")),
        ):
            with self.subTest(stage=stage):
                self.network.reset_mock()
                self.guard.side_effect = error
                checks = self.refusal(*GUARD, guard_stage=stage)
                self.assertEqual(checks["guard_startup"], "BLOCKED")
                self.assertEqual(checks["stable_scope"], "PASS")
                self.assertEqual(self.network.call_count, 2)
        self.transport.assert_not_called()

    def test_failed_scope_never_starts_authorized_probe(self):
        self.processes.return_value = b"27\n99\n"
        checks = self.refusal(*PROBE)
        self.assertEqual((checks["controller_only"], checks["transport"]), ("FAIL", "NOT EXERCISED"))
        self.transport.assert_not_called()

    def test_transport_denial_or_timeout_rechecks_scope_without_disclosing_enrollment(self):
        for stage, error in (
            ("kcmp_files", NativeTransportReadinessError("kcmp_files", PermissionError("private-kernel"))),
            (None, TimeoutError("private-deadline")),
        ):
            with self.subTest(stage=stage):
                def deny(*args, **kwargs):
                    self.processes.reset_mock()
                    self.network.reset_mock()
                    raise error

                self.transport.side_effect = deny
                checks = self.refusal(*PROBE, stage=stage)
                self.assertEqual(checks["transport"], "BLOCKED")
                self.network.assert_called()
                self.processes.assert_called()

    def test_successful_transport_cannot_hide_roster_or_memory_drift(self):
        for field, reader, changed in (("controller_only", self.processes, b"27\n99\n"),
                                       ("memory_limit", self.entries["memory.max"].read, b"1048577\n")):
            with self.subTest(field=field):
                original = reader.return_value
                self.transport.side_effect = lambda *a, **kw: setattr(reader, "return_value", changed)
                checks = self.refusal(*PROBE)
                self.assertEqual(checks["transport"], "PASS")
                self.assertNotEqual(checks[field], "PASS")
                reader.return_value = original

    def test_changed_links_do_not_hide_leftover_children_after_refusal(self):
        def deny(*args, **kwargs):
            self.processes.return_value = b"27\n99\n"
            self.network.side_effect = LoopbackInventoryMismatch("private-link")
            raise NativeTransportReadinessError("cleanup", ValueError("private-child"))

        self.transport.side_effect = deny
        checks = self.refusal(*PROBE, stage="cleanup")
        self.assertEqual(checks["loopback_only"], "FAIL")
        self.assertEqual(checks["controller_only"], "BLOCKED")
        self.assertEqual(checks["stable_scope"], "BLOCKED")

    def test_cancelled_transport_finishes_scope_checks_without_reusing_cancelled_budget(self):
        def cancel(namespace, budget, **kwargs):
            budget.cancellation.set()
            budget.check()

        self.transport.side_effect = cancel
        checks = self.refusal(*PROBE)
        self.assertEqual(checks["transport"], "BLOCKED")
        self.assertEqual(checks["stable_scope"], "PASS")
        self.assertEqual(self.network.call_count, 2)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() and hasattr(os, "pidfd_open")
                         and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1",
                         "Unprivileged Linux owned child test requires private socket opt-in")
    def test_sigterm_reaps_the_owned_child_and_restores_the_signal_handler(self):
        # Use the synthetic scope above, but keep the real handshake, signal and cleanup.
        original = signal.getsignal(signal.SIGTERM)
        children = []

        def interrupt(namespace, budget, **kwargs):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            with (left, right, transport._hold_child(
                right, os.geteuid(), os.getegid(), budget, threaded=True,
            ) as (pid, _)):
                children.append(pid)
                self.assertTrue(callable(signal.getsignal(signal.SIGTERM)))
                self.assertIsNot(signal.getsignal(signal.SIGTERM), original)
                signal.raise_signal(signal.SIGTERM)
                budget.check()
                self.fail("Cancellation did not reach the transport probe")

        self.transport.side_effect = interrupt
        checks = self.refusal(*PROBE)
        self.assertEqual((checks["transport"], checks["stable_scope"]), ("BLOCKED", "PASS"))
        self.assertIs(signal.getsignal(signal.SIGTERM), original)
        self.assertEqual(len(children), 1)
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0], os.WNOHANG)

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
        checks = self.refusal(MANAGEMENT, self.group.boot_id, "4", "9", *PROBE)
        self.assertEqual((checks["separate_namespace"], checks["stable_scope"]), ("BLOCKED", "BLOCKED"))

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
