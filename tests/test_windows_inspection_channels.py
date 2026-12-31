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
role, fault, channel, ready, release, alternate, output = sys.argv[1:]
control = socket.socket(fileno=int(channel))
if role == "qemu":
    if output != "-1":
        os.set_inheritable(int(output), False)
        os.dup(int(output))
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
if fault in ("threads", "split-qemu", "split-swtpm", "late-split", "storage", "late-storage"):
    import ctypes, errno, select, threading
    libc = ctypes.CDLL(None)
    if libc.prctl(38, 1, 0, 0, 0):  # PR_SET_NO_NEW_PRIVS
        sys.exit(14)
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    ctx = lib.seccomp_init(0x7fff0000)
    nr = lib.seccomp_syscall_resolve_name(b"socket")
    if not ctx or nr < 0 or lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, nr, 0) or lib.seccomp_load(ctx):
        sys.exit(15)
    lib.seccomp_release(ctx)
    if fault in ("storage", "late-storage"):
        # Model the guard's handoff. ctypes can retain a close-on-exec
        # library file in this single interpreter, which never calls exec.
        import stat
        for number in map(int, os.listdir("/proc/self/fd")):
            try:
                mode = os.fstat(number).st_mode
            except OSError as exc:
                if exc.errno == errno.EBADF:
                    continue
                raise
            if number >= 3 and stat.S_ISREG(mode) and not os.get_inheritable(number):
                os.close(number)
    started, finish = threading.Event(), threading.Event()
    late = fault in ("late-split", "late-storage") and role == "qemu"
    def worker():
        if late:
            started.set()
            if not select.select([int(alternate)], [], [], 2)[0] or os.read(int(alternate), 1) != b"S":
                os._exit(17)
        if late and fault == "late-storage":
            os.open(".", os.O_RDONLY | os.O_DIRECTORY)
        elif late or fault == "split-" + role:
            # Mark only the worker's release pipe close-on-exec in a new
            # descriptor table, leaving all sockets in the same slots.
            if libc.close_range(int(release), int(release), 2 | 4):  # UNSHARE | CLOEXEC
                os._exit(16)
        if late:
            os.write(int(alternate), b"S")
        started.set()
        finish.wait()
    thread = threading.Thread(target=worker)
    thread.start()
    started.wait()
os.write(int(ready), b"1")
os.close(int(ready))
if os.read(int(release), 1) != b"":
    sys.exit(13)
if "thread" in globals():
    finish.set()
    thread.join()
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
def held_channels(test, fault="", before_handoff=None, *, storage=None):
    """Keep both false peers connected for the unrelated-data negative control."""
    test.assertIn(fault, ("", "duplicate", "extra", "unrelated", "threads", "split-qemu", "split-swtpm",
                          "late-split", "storage", "late-storage"))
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
            alternate = output = -1
            if fault in ("late-split", "late-storage") and role == "qemu":
                alternate = monitor_fd
            if storage is not None:
                if role == "qemu":
                    others = (*others, storage.code_fd, storage.vars_fd, storage.disk_fd)
                    if getattr(storage, "assignment", None) is not None:
                        others = (*others, storage.assignment.fd)
                    output = getattr(storage, "writer_fd", -1)
                    if output != -1:
                        others = (*others, output)
                else:
                    others = (*others, storage.state_fd)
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
                         str(fd), str(ack), str(gate), str(alternate), str(output)],
                        pass_fds=(fd, *others, ack, gate), stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    stack.callback(_stop, child, writer)
            if fault == "unrelated":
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
