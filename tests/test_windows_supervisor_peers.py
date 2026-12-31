# SPDX-License-Identifier: GPL-3.0-or-later
"""Check supervisor pipe ownership with idle controller and provider children."""

from contextlib import ExitStack, contextmanager
import os
import select
import subprocess
import sys
from time import monotonic
import unittest

from chameleon.controller import Budget, ContainmentRejected
from chameleon.host_link_identity import _open_directory
from chameleon.windows_supervisor_peers import check_pipe_peers
from chameleon.windows_supervisor_pipe import _Pipes


_CHILD = r"""
import os, signal, sys
signal.alarm(8)
fault = sys.argv[1]
slots = tuple(map(int, sys.argv[2:]))
for fd in slots:
    os.set_inheritable(fd, False)
if len(slots) == 2:
    request, reply = slots
if fault == "missing":
    os.close(request)
elif fault == "duplicate":
    os.dup(reply)
elif fault == "blocking":
    os.set_blocking(request, True)
elif fault == "inheritable":
    os.set_inheritable(reply, True)
elif fault == "stdio":
    os.dup2(request, 2, inheritable=False)
    os.close(request)
os.write(1, b"R")
sys.exit(0 if os.read(0, 1) == b"" else 1)
"""


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0
                     and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private pipe observation opt-in")
class WindowsSupervisorPeerTests(unittest.TestCase):
    def stop(self, child):
        try:
            child.stdin.close()
            self.assertEqual(child.wait(timeout=3), 0)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)
            raise
        finally:
            child.stdout.close()

    def start(self, stack, fault, slots, stderr=subprocess.DEVNULL):
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", _CHILD, fault, *map(str, slots)],
            pass_fds=slots, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
        )
        stack.callback(self.stop, child)
        self.assertTrue(select.select([child.stdout], [], [], 4)[0])
        self.assertEqual(child.stdout.read(1), b"R")
        process = _open_directory(stack, f"/proc/{child.pid}")
        if fault == "retired":
            child.stdin.close()
            self.assertEqual(child.wait(timeout=3), 0)
        return process

    @contextmanager
    def hold(self, fault="", *, providers=()):
        with ExitStack() as stack:
            with ExitStack() as handoff:
                requests, outgoing = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
                stack.callback(os.close, requests)
                handoff.callback(os.close, outgoing)
                incoming, replies = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
                stack.callback(os.close, replies)
                handoff.callback(os.close, incoming)
                channel = _Pipes(requests, replies)
                # A second reader has the right pipe identity but cannot send requests.
                slots = (requests if fault == "direction" else outgoing, incoming)
                process = self.start(stack, fault, slots)
                # Pass aliases before closing the controller ends, just as at launcher handoff.
                aliases = {"request-reader": requests, "request-writer": outgoing,
                           "reply-reader": incoming, "reply-writer": replies}
                directories = tuple(self.start(
                    stack, role, (aliases[role],) if role in aliases else (),
                    outgoing if role == "stderr" else subprocess.DEVNULL,
                ) for role in providers)
            yield (channel, process, Budget("supervisor-peers", monotonic() + 3)), slots, directories

    def test_only_the_two_expected_remote_slots_match_across_observations(self):
        with self.hold() as (args, slots, _):
            self.assertEqual(check_pipe_peers(*args), slots)
            self.assertEqual(check_pipe_peers(*args, expected=slots), slots)
            with self.assertRaises(ContainmentRejected):
                check_pipe_peers(*args, expected=slots[::-1])
            with self.assertRaises(TimeoutError):
                check_pipe_peers(args[0], args[1], Budget("supervisor-peers", monotonic() - 1))

    def test_missing_duplicate_or_unsafe_controller_endpoints_are_rejected(self):
        for fault in ("missing", "duplicate", "direction", "blocking", "inheritable", "stdio"):
            with self.subTest(fault=fault), self.hold(fault) as (args, _, _):
                with self.assertRaises(ContainmentRejected):
                    check_pipe_peers(*args)

    def test_supervisor_aliases_and_flag_changes_are_rejected_after_handoff(self):
        with self.hold() as (args, slots, _):
            channel = args[0]
            self.assertEqual(check_pipe_peers(*args), slots)
            for fd in (channel.reader, channel.writer):
                with self.subTest(fd=fd), ExitStack() as extra:
                    extra.callback(os.close, os.dup(fd))
                    with self.assertRaises(ContainmentRejected):
                        check_pipe_peers(*args, expected=slots)
            os.set_blocking(channel.reader, True)
            with self.assertRaises(ContainmentRejected):
                check_pipe_peers(*args, expected=slots)
            os.set_blocking(channel.reader, False)
            os.set_inheritable(channel.writer, True)
            with self.assertRaises(ContainmentRejected):
                check_pipe_peers(*args, expected=slots)

    def test_two_providers_can_hold_unrelated_stdio_pipes(self):
        with self.hold(providers=("idle", "idle")) as (args, slots, directories):
            self.assertEqual(check_pipe_peers(*args, expected=slots, provider_directories=directories), slots)

    def test_either_provider_holding_a_supervision_endpoint_or_disappearing_is_rejected(self):
        for providers in (("request-reader", "idle"), ("idle", "request-writer"),
                          ("reply-writer", "idle"), ("idle", "reply-reader"),
                          ("stderr", "idle"), ("idle", "retired")):
            with self.subTest(providers=providers), self.hold(providers=providers) as (args, slots, directories):
                self.assertEqual(check_pipe_peers(*args), slots)
                with self.assertRaises(ContainmentRejected):
                    check_pipe_peers(*args, expected=slots, provider_directories=directories)
