# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind the controller's paused channel sample to independent trial observations."""

from dataclasses import replace
import os
import socket
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_trial_channels as channels
from chameleon.controller import Budget, ContainmentRejected
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.unix_stream_diag import UnixSocketIdentity
from chameleon.unix_stream_peer import UnixStreamPair
from chameleon.windows_export_writer import ExportWriter
from chameleon.windows_inspection_capacity import InspectionCapacity
from chameleon.windows_inspection_channels import InspectionChannels, OriginalChannels
from chameleon.windows_inspection_policy import ControllerImage, LinuxInspectionPolicy
from chameleon.windows_inspection_storage import InspectionStorage
from chameleon.windows_supervision import SupervisorEnrollment, _Process
from chameleon.windows_supervisor_arguments import TrialProviderLayout
from chameleon.windows_trial_hardware import TrialProfile
from chameleon.windows_trial_resources import TrialResources
from test_windows_restored_monitor import restored


class TrialChannelTests(unittest.TestCase):
    def setUp(self):
        local, peer = socket.socketpair()
        self.controller = self.enterContext(local)
        self.enterContext(peer)
        self.budget = Budget("trial-channels", monotonic() + 10)
        namespace = NetworkNamespaceIdentity(boot_id="12345678-1234-4234-8234-123456789abc", device=4, inode=9)
        self.policy = LinuxInspectionPolicy(
            InspectionCapacity(1001, 2**33, 4096, "1" * 64), namespace, "2" * 64,
            "chameleon-guard", "chameleon-emulator", "chameleon-tpm",
            ControllerImage("/usr/local/libexec/inspection/python3", "3" * 64),
        )
        self.layout = TrialProviderLayout(TrialProfile(restored(), 15), state_fd=14, control_fd=13)
        owner = _Process(os.getpid(), 40, 41, 300)
        self.qemu = _Process(owner.pid + 1, 42, 43, 310)
        self.swtpm = _Process(owner.pid + 2, 44, 45, 305)
        enrollment = SupervisorEnrollment(
            self.budget.run_id, "4" * 64, "5" * 64, self.policy.inspection_policy_sha256,
            owner.pid, owner.ticks, namespace.boot_id,
        )
        lease = Mock(controller=owner, enrollment=enrollment, state_fd=14, reservation_fd=16)
        initial = ((20, (1, 101)), (4, (1, 102)), (6, (1, 103)), (13, (1, 104)))
        self.resources = TrialResources(lease, initial, (101, 102, 103, 104))
        self.writer = ExportWriter(
            self.budget.run_id, 12, (15, 41), self.qemu.pid, self.qemu.ticks, (21, 22), 17,
            namespace.boot_id, owner.pid, owner.ticks,
        )

        def pair(first, second):
            return UnixStreamPair(namespace, 78, UnixSocketIdentity(first, first + 1),
                                  UnixSocketIdentity(second, second + 1))

        self.original = OriginalChannels(PinnedNetworkNamespace(31, 32, namespace), pair(101, 102), pair(103, 104),
                                         (self.policy.qemu_profile, self.policy.swtpm_profile))
        gen = ((self.qemu.pid, self.qemu.ticks), (self.swtpm.pid, self.swtpm.ticks))
        self.current = InspectionChannels(self.original.monitor, self.original.control, pair(105, 106), (23, 24),
                                          gen, ((gen[0],), (gen[1],)), ((), ()))
        self.pin = "6" * 64
        self.io = Mock()
        self.io.observe.return_value = self.pin
        self.io.inspect.return_value = self.current
        self.enterContext(patch.object(channels, "recheck_export_writer", self.io.writer))
        self.enterContext(patch.object(channels, "inspect_windows_channels", self.io.inspect))
        self.enterContext(patch.object(TrialResources, "observe", self.io.observe))
        self.enterContext(patch.object(TrialResources, "confirm_channels", self.io.confirm))

    def inspect(self, **changes):
        args = dict(
            controller=self.controller, resources=self.resources, layout=self.layout, qemu=self.qemu,
            swtpm=self.swtpm, original=self.original, policy=self.policy, handoff=self.writer,
            handoff_sha256=self.writer.handoff_sha256, resources_sha256=self.pin,
            budget=self.budget, operator_authorized=True,
        )
        return channels.inspect_trial_channels(**(args | changes))

    def test_both_writer_checks_enclose_the_pinned_resource_and_channel_samples(self):
        writer = call.writer(self.writer, observed_sha256=self.writer.handoff_sha256,
                             budget=self.budget, operator_authorized=True)
        for previous in (None, replace(self.current)):
            self.io.reset_mock()
            self.assertIs(self.inspect(previous=previous), self.current)
            self.assertEqual(self.io.mock_calls, [
                writer, call.observe(self.qemu, self.swtpm, self.layout, self.budget),
                call.inspect(controller=self.controller, qemu_pid=self.qemu.pid, tpm_pid=self.swtpm.pid,
                             monitor_fd=4, link_fd=6, control_fd=13, expected_inodes=self.resources.expected_inodes,
                             namespace=self.original.namespace, budget=self.budget, operator_authorized=True,
                             verify_threads=True, profiles=self.original.profiles,
                             storage=InspectionStorage(7, 8, 9, 14)),
                call.confirm(self.qemu, self.swtpm, self.layout, self.budget, controller=self.controller,
                             original=self.original, current=self.current, previous=previous, observed_sha256=self.pin),
                writer,
            ])

    def test_bad_identity_or_authorization_blocks_channel_sampling(self):
        stale = replace(self.writer, controller_start_ticks=self.writer.controller_start_ticks - 1)
        for bad in (
            {"operator_authorized": 1}, {"operator_authorized": False},
            {"handoff_sha256": "0" * 64},
            {"handoff": stale, "handoff_sha256": stale.handoff_sha256},
            {"qemu": replace(self.qemu, ticks=self.qemu.ticks + 1)},
            {"swtpm": replace(self.swtpm, pid=self.qemu.pid)},
            {"policy": replace(self.policy, controller_profile="chameleon-other")},
            {"original": replace(self.original, profiles=None)},
            {"original": replace(self.original, profiles=self.original.profiles[::-1])},
        ):
            with self.subTest(changed=list(bad)), self.assertRaises(ContainmentRejected):
                self.inspect(**bad)
        self.io.inspect.assert_not_called()
        self.io.confirm.assert_not_called()

    def test_historical_policy_cannot_admit_live_peers_even_with_matching_enrollment(self):
        policy = replace(self.policy, controller_image=None)
        lease = self.resources.reservation
        lease.enrollment = replace(lease.enrollment, inspection_policy_sha256=policy.inspection_policy_sha256)
        with self.assertRaises(ContainmentRejected):
            self.inspect(policy=policy)
        self.io.inspect.assert_not_called()

    def test_changed_resource_digest_prevents_peer_inspection(self):
        self.io.observe.return_value = "7" * 64
        with self.assertRaises(ContainmentRejected):
            self.inspect()
        self.io.observe.assert_called_once()
        self.io.inspect.assert_not_called()

    def test_lost_writer_after_confirmation_prevents_returning_a_sample(self):
        self.io.writer.side_effect = [None, ContainmentRejected("changed writer")]
        with self.assertRaises(ContainmentRejected):
            self.inspect()
        self.io.confirm.assert_called_once()
