# SPDX-License-Identifier: GPL-3.0-or-later
"""Check native QEMU descriptor planning without launching guests."""

from contextlib import nullcontext
import os
import sys
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_descriptor_capacity as capacity
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_environment import MAX_MACHINES


_RUN = "1" * 32


class QemuDescriptorCapacityTests(unittest.TestCase):
    def setUp(self):
        identity = NetworkNamespaceIdentity(boot_id="00000000-0000-0000-0000-000000000001", device=4, inode=3)
        self.namespace = PinnedNetworkNamespace(21, 22, identity)
        self.budget = Budget(_RUN, monotonic() + 5)
        self.enterContext(patch.object(capacity, "_native_abi", return_value=True))

    def check(self, *, guests=2, budget=None):
        capacity.require_native_qemu_descriptor_capacity(self.namespace, guest_count=guests, budget=budget or self.budget)

    def test_counts_occupied_slots_below_the_soft_limit(self):
        with (
            patch.object(capacity, "_soft_descriptor_limit", return_value=84) as limit,
            patch.object(capacity, "_observe_descriptor_slots", return_value=frozenset({0, 1, 4, 83, 101})) as slots,
        ):
            self.check()
            slots.assert_called_once_with(self.namespace, self.budget)
            self.assertEqual(limit.call_args_list, [call(), call()])
            slots.return_value = frozenset({0, 1, 4, 7, 83, 101})
            with self.assertRaisesRegex(capacity.InsufficientDescriptorHeadroom, "Observed 79 free slots"):
                self.check()

            slots.return_value = frozenset({0, 1, 4, 7, 101})
            limit.return_value = 83
            with self.assertRaisesRegex(capacity.QemuDescriptorCapacityError, "soft limit of 83"):
                self.check()

    def test_reads_the_soft_descriptor_limit_without_adjusting_it(self):
        resource = SimpleNamespace(RLIMIT_NOFILE=7, getrlimit=Mock(return_value=(90, 1024)))
        with patch.dict(sys.modules, {"resource": resource}):
            self.assertEqual(capacity._soft_descriptor_limit(), 90)
            resource.getrlimit.assert_called_once_with(resource.RLIMIT_NOFILE)
            resource.getrlimit.return_value = (-1, 1024)
            with self.assertRaisesRegex(capacity.QemuDescriptorCapacityError, "explicit finite soft descriptor limit"):
                capacity._soft_descriptor_limit()

    def test_maximum_udp_batch_needs_more_than_readiness_input_handles(self):
        with (
            patch.object(capacity, "_soft_descriptor_limit", return_value=1024),
            patch.object(capacity, "_observe_descriptor_slots", return_value=frozenset(range(832))),
            self.assertRaisesRegex(capacity.QemuDescriptorCapacityError, "requires 576 free descriptor slots"),
        ):
            self.check(guests=64)

    def test_limit_changes_and_unavailable_proc_are_refused(self):
        with (
            patch.object(capacity, "_soft_descriptor_limit", side_effect=(1000, 999)),
            patch.object(capacity, "_observe_descriptor_slots", return_value=frozenset({0, 1, 2})),
            self.assertRaisesRegex(capacity.QemuDescriptorCapacityError, "limit changed"),
        ):
            self.check()
        with (
            patch.object(capacity, "_soft_descriptor_limit", return_value=1024),
            patch.object(capacity, "_observe_descriptor_slots", side_effect=PermissionError),
            self.assertRaisesRegex(capacity.QemuDescriptorCapacityError, "Could not verify"),
        ):
            self.check()

    def test_invalid_scope_or_cancelled_budget_never_reads_proc(self):
        event = Event()
        event.set()
        with patch.object(capacity, "_observe_descriptor_slots") as slots:
            for count in (0, True, MAX_MACHINES + 1):
                with self.subTest(count=count), self.assertRaises(capacity.QemuDescriptorCapacityError):
                    self.check(guests=count)
            with self.assertRaises(RunCancelled):
                self.check(budget=Budget(_RUN, self.budget.deadline, event))
            with self.assertRaises(TimeoutError):
                self.check(budget=Budget(_RUN, monotonic() - 1))
            slots.assert_not_called()

    def test_refuses_unstable_or_incomplete_anchored_inventory(self):
        thread, mount = ("10", "task", "10"), (4, 10)
        first = frozenset({0, 1, 21, 22, 23, 24, 25})
        with (
            patch.object(capacity, "_proc_view", return_value=(23, thread, mount)),
            patch.object(capacity, "_descend", return_value=24),
            patch.object(capacity, "_proc_entry"),
            patch.object(capacity, "_scan_descriptor_slots") as scan,
            patch.object(self.namespace, "recheck"),
        ):
            scan.side_effect = first, first
            self.assertEqual(capacity._observe_descriptor_slots(self.namespace, self.budget), first)
            self.assertEqual(scan.call_args_list, [call(24, 23, mount, self.budget)] * 2)
            for samples in ((first, first | {26}), (first - {22}, first - {22})):
                scan.side_effect = samples
                with self.assertRaisesRegex(capacity.QemuDescriptorCapacityError, "changed or is incomplete"):
                    capacity._observe_descriptor_slots(self.namespace, self.budget)

    def test_fd_scan_refuses_invalid_repeated_and_unbounded_slots(self):
        mount = (4, 10)
        with (
            patch.object(capacity, "_open_directory", return_value=25),
            patch.object(capacity, "_proc_entry"),
            patch.object(capacity, "_MAX_OPEN_FDS", 3),
            patch.object(capacity.os, "scandir") as scandir,
        ):
            scandir.return_value = nullcontext([SimpleNamespace(name=name) for name in ("0", "24", "25")])
            self.assertEqual(capacity._scan_descriptor_slots(24, 23, mount, self.budget), frozenset({0, 24, 25}))
            for names in (("00",), ("2147483648",), ("24", "24"), ("0", "1", "24", "25"), ("24",)):
                scandir.return_value = nullcontext([SimpleNamespace(name=name) for name in names])
                with self.subTest(names=names), self.assertRaises(capacity.QemuDescriptorCapacityError):
                    capacity._scan_descriptor_slots(24, 23, mount, self.budget)


@unittest.skipUnless(capacity._native_abi(), "requires native x86-64 Linux procfs")
class NativeDescriptorCapacityTests(unittest.TestCase):
    def test_current_thread_inventory_includes_owned_open_pipe_ends(self):
        with pin_network_namespace() as namespace:
            budget = Budget(_RUN, monotonic() + 5)
            before = capacity._observe_descriptor_slots(namespace, budget)
            reader, writer = os.pipe()
            try:
                held = capacity._observe_descriptor_slots(namespace, budget)
                self.assertTrue({reader, writer} <= held)
                self.assertEqual(len(held), len(before) + 2)
            finally:
                os.close(reader)
                os.close(writer)
            self.assertEqual(capacity._observe_descriptor_slots(namespace, budget), before)


if __name__ == "__main__":
    unittest.main()
