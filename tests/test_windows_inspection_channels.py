# SPDX-License-Identifier: GPL-3.0-or-later
"""Idle, test-owned UNIX streams for Linux paused-inspection channel checks."""

from contextlib import ExitStack, contextmanager
import os
import select
import socket
import stat
import subprocess
import sys
import unittest


_CHILD = r"""
import os, signal, socket, sys
signal.alarm(20)
role, fault, channel, ready, release, alternate = sys.argv[1:]
control = socket.socket(fileno=int(channel))
if role == "qemu":
    data, remote = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    if socket.send_fds(control, [b"F"], [remote.fileno()]) != 1:
        sys.exit(10)
    remote.close()
    data.sendall(b"D")
    if fault == "duplicate":
        extra = data.dup()
    elif fault == "extra":
        extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
else:
    message, fds, flags, _ = socket.recv_fds(control, 1, 1)
    if message != b"F" or len(fds) != 1 or flags & socket.MSG_CTRUNC:
        sys.exit(11)
    data = socket.socket(fileno=fds[0])
    if data.recv(1) != b"D":
        sys.exit(12)
if fault == "unrelated":
    data.close()
    data = socket.socket(fileno=int(alternate))
os.write(int(ready), b"1")
os.close(int(ready))
if os.read(int(release), 1) != b"":
    sys.exit(13)
"""


def _stop(child, release):
    release.close()
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=3)
        raise


@contextmanager
def held_channels(test, fault="", before_handoff=None):
    """Keep both false peers connected for the unrelated-data negative control."""
    test.assertIn(fault, ("", "duplicate", "extra", "unrelated"))
    with ExitStack() as stack:
        controller, monitor = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        stack.enter_context(controller)
        stack.enter_context(monitor)
        link, control = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        stack.enter_context(link)
        stack.enter_context(control)
        monitor_fd, link_fd, control_fd = monitor.fileno(), link.fileno(), control.fileno()
        expected = tuple(os.fstat(s.fileno()).st_ino for s in (controller, monitor, link, control))
        if before_handoff is not None:
            before_handoff(controller, monitor, link, control)

        def spawn(role, fd, *others):
            alternate = -1
            if fault == "unrelated":
                endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                stack.enter_context(endpoint)
                stack.enter_context(peer)
                alternate = endpoint.fileno()
                others = (*others, alternate)
            ready, ack = os.pipe()
            reader = stack.enter_context(os.fdopen(ready, "rb", buffering=0))
            with os.fdopen(ack, "wb", buffering=0):
                gate, release = os.pipe()
                writer = stack.enter_context(os.fdopen(release, "wb", buffering=0))
                with os.fdopen(gate, "rb", buffering=0):
                    child = subprocess.Popen(
                        [sys.executable, "-I", "-S", "-B", "-c", _CHILD, role, fault,
                         str(fd), str(ack), str(gate), str(alternate)],
                        pass_fds=(fd, *others, ack, gate), stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    stack.callback(_stop, child, writer)
            if alternate != -1:
                endpoint.close()
            return child, reader

        qemu, first = spawn("qemu", link_fd, monitor_fd)
        tpm, second = spawn("swtpm", control_fd)
        for endpoint in (monitor, link, control):
            endpoint.close()
        for reader in (first, second):
            test.assertTrue(select.select([reader], [], [], 5)[0], "Missing channel handshake")
            test.assertEqual(reader.read(1), b"1")
            reader.close()
        test.assertIsNone(qemu.poll())
        test.assertIsNone(tpm.poll())
        yield dict(controller=controller, qemu_pid=qemu.pid, tpm_pid=tpm.pid, monitor_fd=monitor_fd,
                   link_fd=link_fd, control_fd=control_fd, expected_inodes=expected)
    test.assertEqual((qemu.returncode, tpm.returncode), (0, 0))


def _sockets(pid):
    directory = f"/proc/{pid}/fd"
    result = {}
    for name in os.listdir(directory):
        try:
            info = os.stat(f"{directory}/{name}")
        except FileNotFoundError:
            continue  # The listing itself briefly holds a descriptor in /proc/self/fd.
        if stat.S_ISSOCK(info.st_mode):
            result[int(name)] = info.st_ino
    return result


@unittest.skipUnless(sys.platform == "linux", "Requires Linux procfs and SCM_RIGHTS")
class WindowsInspectionChannelFixtureTests(unittest.TestCase):
    def test_handshake_and_descriptor_ownership_for_each_topology(self):
        for fault in ("", "duplicate", "extra", "unrelated"):
            with self.subTest(fault=fault):
                original = _sockets("self")
                with held_channels(self, fault) as held:
                    controller = held["controller"]
                    local, monitor, link, control = held["expected_inodes"]
                    current = _sockets("self")
                    self.assertEqual(current.pop(controller.fileno()), local)
                    self.assertEqual(len(current), len(original) + (2 if fault == "unrelated" else 0))
                    self.assertLessEqual(original.items(), current.items())
                    qemu = _sockets(held["qemu_pid"])
                    tpm = _sockets(held["tpm_pid"])
                    self.assertEqual(qemu.pop(held["monitor_fd"]), monitor)
                    self.assertEqual(qemu.pop(held["link_fd"]), link)
                    self.assertEqual(tpm.pop(held["control_fd"]), control)
                    self.assertEqual(len(tpm), 1)
                    self.assertEqual(len(qemu), 2 if fault in ("duplicate", "extra") else 1)
                    self.assertEqual(len(set(qemu.values())), 2 if fault == "extra" else 1)
                    self.assertEqual(len(set((*held["expected_inodes"], *qemu.values(), *tpm.values()))),
                                     7 if fault == "extra" else 6)
                    self.assertEqual(select.select([controller], [], [], 0)[0], [])
                self.assertEqual(controller.fileno(), -1)
                self.assertEqual(_sockets("self"), original)
