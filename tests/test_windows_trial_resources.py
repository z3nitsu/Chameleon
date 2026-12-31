# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe synthetic trial storage and socket slots in two idle Linux children."""

from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch

from chameleon.controller import ContainmentRejected
from chameleon.host_link_identity import _boot_id, _open_directory
from chameleon.windows_supervision import SupervisorEnrollment, _Process
from chameleon.windows_supervisor_arguments import TrialProviderLayout
from chameleon.windows_supervisor_sockets import preflight_sockets
from chameleon.windows_trial_hardware import TrialProfile
from chameleon.windows_trial_leases import TrialReservation
from chameleon.windows_trial_reservation import claim_trial_files
from chameleon.windows_trial_resources import TrialResources
from test_windows_deployment import VM_UUID
import test_windows_restored_files as files
from test_windows_trial_reservation import prepared


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and os.uname().machine == "x86_64"
                     and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private trial resources opt-in")
class TrialResourceTests(unittest.TestCase):
    def child(self, stack, proc, *slots):
        script = "import os, signal; signal.alarm(12); os.write(1, b'R'); signal.pause()"
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", script], pass_fds=slots,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        stack.callback(child.stdout.close)
        stack.callback(child.wait, timeout=3)
        stack.callback(child.kill)
        self.assertTrue(select.select([child.stdout], [], [], 4)[0])
        self.assertEqual(child.stdout.read(1), b"R")
        return _Process.hold(stack, proc, child.pid)

    def setUp(self):
        if any(entry.is_socket() for entry in Path("/proc/self/fd").iterdir()):
            self.skipTest("Controller test requires an otherwise socket-free process")
        pairs = {}

        def channel(fixture):
            endpoint, peer = socket.socketpair(socket.AF_UNIX)
            pairs[endpoint.fileno()] = fixture.enterContext(endpoint), fixture.enterContext(peer)
            return endpoint.fileno()

        with patch.object(files.WindowsRestoredFileTests, "channel", channel):
            suite, options = prepared(self)
        self.active = suite.fixture.registry / VM_UUID / "active.json"
        self.budget = budget = options["budget"]
        stack = self.enterContext(ExitStack())
        restored = stack.enter_context(claim_trial_files(**options))
        proc = _open_directory(stack, "/proc")
        controller = _Process.hold(stack, proc, os.getpid())
        enrollment = SupervisorEnrollment(
            budget.run_id, restored.claim_sha256, "a" * 64, "b" * 64,
            controller.pid, controller.ticks, _boot_id(proc),
        )
        self.reservation_fd = restored.reservation_fd
        reservation = TrialReservation(
            stack, controller=controller, trials=options["trials"], registry=options["registry"],
            state_fd=restored.state_fd, reservation_fd=restored.reservation_fd, enrollment=enrollment,
            plan=options["binding"].expected()[1], budget=budget,
        )
        profile = restored.profile
        monitor, local = pairs[profile.monitor_fd]
        link, control = pairs[profile.tpm_fd]
        expected = tuple(os.fstat(s.fileno()).st_ino for s in (local, monitor, link, control))
        self.resources = TrialResources(reservation, preflight_sockets(controller.directory, budget), expected)
        # Reserve a distinct synthetic launch number only. No export writer or peer proof is exercised.
        writer = stack.enter_context(open(os.devnull, "wb")).fileno()
        self.layout = TrialProviderLayout(TrialProfile(profile, writer), restored.state_fd, control.fileno())
        with ExitStack() as handoff:
            data, remote = (handoff.enter_context(s) for s in socket.socketpair(socket.AF_UNIX))
            self.swtpm = self.child(stack, proc, control.fileno(), remote.fileno(), restored.state_fd)
            self.qemu = self.child(stack, proc, monitor.fileno(), link.fileno(), data.fileno(),
                                    profile.code_fd, profile.vars_fd, profile.disk_fd)
        for endpoint in (monitor, link, control):
            endpoint.close()

    def observe(self):
        return self.resources.observe(self.qemu, self.swtpm, self.layout, self.budget)

    def test_stable_sample_and_replaced_active_marker(self):
        digest = self.observe()
        self.assertRegex(digest, r"^[0-9a-f]{64}\Z")
        self.assertEqual(self.observe(), digest)
        files.write(self.active.with_name("replacement"), self.active.read_bytes()).replace(self.active)
        with self.assertRaises(ContainmentRejected):
            self.observe()

    def test_swapped_monitor_and_tpm_slots_fail_on_first_sample(self):
        trial = self.layout.profile
        base = trial.restored
        swapped = replace(base, monitor_fd=base.tpm_fd, tpm_fd=base.monitor_fd)
        self.layout = replace(self.layout, profile=replace(trial, restored=swapped))
        with self.assertRaises(ContainmentRejected):
            self.observe()

    def test_preflight_requires_four_known_distinct_inode_numbers(self):
        local, monitor, link, control = self.resources.expected_inodes
        for pins in ((local, monitor, link), (local, monitor, link, link),
                     (local, monitor, link, True), (local, monitor, link, 2**32), (local, monitor, 1, control)):
            with self.subTest(pins=pins), self.assertRaises(ContainmentRejected):
                replace(self.resources, expected_inodes=pins)

    def test_lost_reservation_lock_invalidates_the_sample(self):
        import fcntl

        self.observe()
        fcntl.flock(self.reservation_fd, fcntl.LOCK_UN)
        with self.assertRaises(ContainmentRejected):
            self.observe()

    def test_writer_cannot_reuse_either_directory_lease_duplicate(self):
        for _, duplicate in self.resources.reservation.leases:
            with self.subTest(duplicate=duplicate):
                self.layout = replace(self.layout, profile=replace(self.layout.profile, writer_fd=duplicate))
                with self.assertRaises(ContainmentRejected):
                    self.observe()
