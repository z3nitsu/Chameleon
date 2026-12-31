# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe a synthetic monitor and TPM socket handoff in idle Linux children."""

from contextlib import ExitStack, contextmanager
import os
import select
import socket
import subprocess
import sys
from time import monotonic
import unittest

from chameleon.controller import Budget, ContainmentRejected
from chameleon.host_link_identity import _open_directory
from chameleon.windows_installer import RestoredProfile
from chameleon.windows_supervisor_arguments import ProviderLayout
from chameleon.windows_supervisor_sockets import live_sockets, preflight_sockets
from test_windows_supervisor_arguments import deployment


_CHILD = r"""
import fcntl, os, signal, sys
signal.alarm(10)
slots = dict(zip(map(int, sys.argv[2::2]), map(int, sys.argv[3::2]), strict=True))
# Copy above all target numbers first, so a swap preserves both original sockets.
floor = max([2, *slots, *slots.values()]) + 1
copies = {fd: fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, floor) for fd in set(slots.values())}
for fd in copies:
    os.close(fd)
for target, source in slots.items():
    os.dup2(copies[source], target, inheritable=sys.argv[1] == "inherit")
for fd in copies.values():
    os.close(fd)
os.write(1, b"R")
signal.pause()
"""


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0
                     and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private socket observation opt-in")
class WindowsSupervisorSocketTests(unittest.TestCase):
    def pair(self):
        return tuple(self.enterContext(s).fileno() for s in socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM))

    def start(self, stack, slots, *, inherit=False):
        args = [str(number) for item in slots.items() for number in item]
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", _CHILD, "inherit" if inherit else "closed", *args],
            pass_fds=tuple(set(slots.values())), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        stack.callback(child.stdout.close)
        stack.callback(child.wait, timeout=3)
        stack.callback(child.kill)
        self.assertTrue(select.select([child.stdout], [], [], 4)[0])
        self.assertEqual(child.stdout.read(1), b"R")
        return _open_directory(stack, f"/proc/{child.pid}")

    def setUp(self):
        own, monitor = self.pair()
        link, control = self.pair()
        data, remote = self.pair()
        spare = max(own, monitor, link, control, data, remote) + 1
        profile = RestoredProfile._from_plan(
            deployment(), monitor_fd=monitor, tpm_fd=link, code_fd=spare, vars_fd=spare + 1, disk_fd=spare + 2,
        )
        self.layout = ProviderLayout(profile=profile, control_fd=control, state_fd=spare + 3)
        self.original = {fd: fd for fd in (own, monitor, link, control)}
        self.controller = {own: own}
        self.qemu = {monitor: monitor, link: link, data: data}
        self.swtpm = {control: control, remote: remote}
        self.data, self.remote = data, remote
        self.budget = Budget("supervisor-sockets", monotonic() + 8)
        with ExitStack() as stack:
            directory = self.start(stack, self.original)
            self.initial = preflight_sockets(directory, self.budget)

    @contextmanager
    def live(self, **changes):
        groups = dict(controller=self.controller, qemu=self.qemu, swtpm=self.swtpm) | changes
        with ExitStack() as stack:
            directories = tuple(self.start(stack, slots, inherit=name != "controller") for name, slots in groups.items())
            yield (*directories, self.layout, self.initial)

    def test_stable_handoff_and_replacement_data_pair_at_identical_slot_numbers(self):
        with self.live() as args:
            sample = live_sockets(*args, self.budget)
            self.assertEqual(sample, live_sockets(*args, self.budget))
            with self.assertRaises(TimeoutError):
                live_sockets(*args, Budget("supervisor-sockets", monotonic() - 1))
        first, second = self.pair()
        with self.live(qemu=self.qemu | {self.data: first}, swtpm=self.swtpm | {self.remote: second}) as args:
            self.assertNotEqual(sample, live_sockets(*args, self.budget))

    def test_preflight_requires_four_distinct_sockets(self):
        with ExitStack() as stack:
            directory = self.start(stack, self.original, inherit=True)
            with self.assertRaises(ContainmentRejected):
                preflight_sockets(directory, self.budget)
        with ExitStack() as stack:
            directory = self.start(stack, self.original)
            self.assertEqual(self.initial, preflight_sockets(directory, self.budget))
            with self.assertRaises(TimeoutError):
                preflight_sockets(directory, Budget("supervisor-sockets", monotonic() - 1))
        extra, _ = self.pair()
        monitor = self.layout.profile.monitor_fd
        missing = self.original.copy()
        del missing[monitor]
        for slots in (self.original | {extra: extra}, self.original | {monitor: self.layout.control_fd}, missing):
            with self.subTest(slots=slots), ExitStack() as stack:
                directory = self.start(stack, slots)
                with self.assertRaises(ContainmentRejected):
                    preflight_sockets(directory, self.budget)

    def test_live_rejects_swapped_missing_extra_or_aliased_endpoints(self):
        monitor, link = self.layout.profile.monitor_fd, self.layout.profile.tpm_fd
        control = self.layout.control_fd
        own, = self.controller
        extra, _ = self.pair()
        for changes in (
            dict(controller={own: extra}),
            dict(qemu=self.qemu | {monitor: link, link: monitor}),
            dict(qemu={monitor: monitor, link: link}),
            dict(qemu=self.qemu | {link: extra}),
            dict(swtpm={self.remote: self.remote}),
            dict(swtpm=self.swtpm | {control: extra}),
            dict(controller=self.controller | {extra: extra}),
            dict(qemu=self.qemu | {extra: self.data}),
            dict(swtpm={control: control}),
            dict(swtpm=self.swtpm | {self.remote: self.data}),
        ):
            with self.subTest(**changes), self.live(**changes) as args:
                with self.assertRaises(ContainmentRejected):
                    live_sockets(*args, self.budget)
