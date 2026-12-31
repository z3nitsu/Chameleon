# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind the controller's paused channel sample to independent trial observations."""

from dataclasses import replace
from hashlib import sha256
import socket
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_trial_channels as channels
from chameleon.controller import Budget, ContainmentRejected
from chameleon.evidence_manifest import canonical_json
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.unix_stream_diag import UnixSocketIdentity
from chameleon.unix_stream_peer import UnixStreamPair
from chameleon.windows_inspection_channels import InspectionChannels, OriginalChannels
from chameleon.windows_inspection_storage import InspectionStorage
from chameleon.windows_trial_resources import TrialResources
from test_windows_trial_receipt import trial_observation


class TrialChannelTests(unittest.TestCase):
    def setUp(self):
        local, peer = socket.socketpair()
        self.controller = self.enterContext(local)
        self.enterContext(peer)
        self.pins, record, self.layout = trial_observation(self)
        enrollment = self.pins.pop("enrollment")
        self.raw = canonical_json(record)
        self.budget = Budget(enrollment.run_id, monotonic() + 10)
        self.policy, self.writer = self.pins["policy"], self.pins["handoff"]
        self.qemu, self.swtpm = self.pins["qemu"], self.pins["swtpm"]
        namespace = self.policy.namespace
        self.enterContext(patch.object(channels, "os", Mock(getpid=lambda: enrollment.controller_pid)))
        lease = Mock(enrollment=enrollment, state_fd=47, reservation_fd=49)
        initial = ((40, (1, 101)), (41, (1, 102)), (42, (1, 103)), (46, (1, 104)))
        self.resources = TrialResources(lease, initial, (101, 102, 103, 104))

        def pair(first, second):
            return UnixStreamPair(namespace, 78, UnixSocketIdentity(first, first + 1),
                                  UnixSocketIdentity(second, second + 1))

        self.original = OriginalChannels(PinnedNetworkNamespace(31, 32, namespace), pair(101, 102), pair(103, 104),
                                         (self.policy.qemu_profile, self.policy.swtpm_profile))
        gen = ((self.qemu.pid, self.qemu.ticks), (self.swtpm.pid, self.swtpm.ticks))
        self.current = InspectionChannels(self.original.monitor, self.original.control, pair(105, 106), (23, 24),
                                          gen, ((gen[0], (20, 315)), (gen[1],)), ((), ()))
        self.pin = "a" * 64
        self.io = Mock()
        self.io.observe.return_value = self.pin
        self.io.inspect.return_value = self.current
        self.enterContext(patch.object(channels, "recheck_export_writer", self.io.writer))
        self.enterContext(patch.object(channels, "inspect_windows_channels", self.io.inspect))
        self.enterContext(patch.object(TrialResources, "observe", self.io.observe))
        self.enterContext(patch.object(TrialResources, "confirm_channels", self.io.confirm))

    def inspect(self, **changes):
        args = dict(
            controller=self.controller, resources=self.resources, layout=self.layout, original=self.original,
            observation=self.raw, observed_sha256=sha256(self.raw).hexdigest(),
            budget=self.budget, operator_authorized=True, **self.pins,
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
                             monitor_fd=41, link_fd=42, control_fd=46, expected_inodes=self.resources.expected_inodes,
                             namespace=self.original.namespace, budget=self.budget, operator_authorized=True,
                             verify_threads=True, profiles=self.original.profiles,
                             storage=InspectionStorage(43, 44, 45, 47)),
                call.confirm(self.qemu, self.swtpm, self.layout, self.budget, controller=self.controller,
                             original=self.original, current=self.current, previous=previous, observed_sha256=self.pin),
                writer,
            ])

    def test_bad_identity_or_authorization_blocks_channel_sampling(self):
        stale = replace(self.writer, controller_start_ticks=self.writer.controller_start_ticks - 1)
        for bad in (
            {"operator_authorized": 1}, {"operator_authorized": False},
            {"observed_sha256": "0" * 64}, {"observation": b"{}"},
            {"handoff": stale}, {"qemu_arguments_sha256": "3" * 64},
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

    def test_changed_machine_or_tpm_command_blocks_sampling_even_with_matching_receipt(self):
        machine = self.layout.profile
        restored = machine.restored
        for layout in (
            replace(self.layout, profile=replace(machine, restored=replace(restored, memory_mib=8192))),
            replace(self.layout, profile=replace(machine, restored=replace(restored, vcpus=4))),
            replace(self.layout, profile=replace(machine, writer_fd=51)),
            replace(self.layout, control_fd=52),
            replace(self.layout, control_fd=machine.writer_fd),
            replace(self.layout, control_fd=True),
        ):
            with self.subTest(layout=layout), self.assertRaises(ContainmentRejected):
                self.inspect(layout=layout)
        self.io.writer.assert_not_called()
        self.io.observe.assert_not_called()

    def test_changed_resource_digest_prevents_peer_inspection(self):
        self.io.observe.return_value = "7" * 64
        with self.assertRaises(ContainmentRejected):
            self.inspect()
        self.io.observe.assert_called_once()
        self.io.inspect.assert_not_called()

    def test_threads_must_still_match_the_outside_observer(self):
        changed = ((self.current.generations[0],), self.current.threads[1])
        self.io.inspect.return_value = replace(self.current, threads=changed)
        with self.assertRaises(ContainmentRejected):
            self.inspect()
        self.io.confirm.assert_not_called()

    def test_lost_writer_after_confirmation_prevents_returning_a_sample(self):
        self.io.writer.side_effect = [None, ContainmentRejected("changed writer")]
        with self.assertRaises(ContainmentRejected):
            self.inspect()
        self.io.confirm.assert_called_once()
