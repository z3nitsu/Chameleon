# SPDX-License-Identifier: GPL-3.0-or-later
"""Check supervisor pipe ownership with an idle direct child and unrelated stdio pipes."""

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
request, reply = map(int, sys.argv[1:3])
fault = sys.argv[3]
for fd in (request, reply):
    os.set_inheritable(fd, False)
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

    @contextmanager
    def hold(self, fault=""):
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
                child = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-B", "-c", _CHILD, *map(str, slots), fault],
                    pass_fds=slots, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                )
                stack.callback(self.stop, child)
            self.assertTrue(select.select([child.stdout], [], [], 4)[0])
            self.assertEqual(child.stdout.read(1), b"R")
            process = _open_directory(stack, f"/proc/{child.pid}")
            yield (channel, process, Budget("supervisor-peers", monotonic() + 3)), slots

    def test_only_the_two_expected_remote_slots_match_across_observations(self):
        with self.hold() as (args, slots):
            self.assertEqual(check_pipe_peers(*args), slots)
            self.assertEqual(check_pipe_peers(*args, expected=slots), slots)
            with self.assertRaises(ContainmentRejected):
                check_pipe_peers(*args, expected=slots[::-1])
            with self.assertRaises(TimeoutError):
                check_pipe_peers(args[0], args[1], Budget("supervisor-peers", monotonic() - 1))

    def test_missing_duplicate_or_unsafe_controller_endpoints_are_rejected(self):
        for fault in ("missing", "duplicate", "direction", "blocking", "inheritable", "stdio"):
            with self.subTest(fault=fault), self.hold(fault) as (args, _):
                with self.assertRaises(ContainmentRejected):
                    check_pipe_peers(*args)

    def test_supervisor_aliases_and_flag_changes_are_rejected_after_handoff(self):
        with self.hold() as (args, slots):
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
