# SPDX-License-Identifier: GPL-3.0-or-later
"""Live storage observations of bounded, test-owned Linux children."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest

from chameleon.controller import Budget, ContainmentRejected
from chameleon.host_link_identity import _open_directory
from chameleon.windows_boot_assignment import hold_boot_assignment
from chameleon.windows_inspection_storage import InspectionStorage
from test_windows_export_frame import transfer


_CHILD = r"""
import os, signal, sys
signal.alarm(12)
ready, slot = sys.argv[1:]
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
os.mkdir(ready)
signal.sigwait({signal.SIGUSR1})
os.dup(int(slot))
os.mkdir(ready + "/changed")
signal.pause()
"""


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsInspectionStorageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        (self.root / "state").mkdir(mode=0o700)
        self.state = self.open("state", os.O_RDONLY | os.O_DIRECTORY)
        self.writable_code = self.open("code", os.O_CREAT | os.O_RDWR)
        os.fchmod(self.writable_code, 0o400)
        self.code = self.open("code", os.O_RDONLY)
        self.disk = self.open("disk", os.O_CREAT | os.O_RDWR)
        self.variables = self.open("vars", os.O_CREAT | os.O_RDWR)
        self.qemu = self.code, self.variables, self.disk
        self.storage = InspectionStorage(*self.qemu, self.state)

    def open(self, path, flags):
        fd = os.open(self.root / path, flags, 0o600)
        self.addCleanup(os.close, fd)
        return fd

    @contextmanager
    def child(self, role, slots, *, stderr=subprocess.DEVNULL):
        with ExitStack() as stack:
            ready = Path(stack.enter_context(TemporaryDirectory(dir=self.root))) / "ready"
            child = subprocess.Popen(
                [sys.executable, "-I", "-B", "-S", "-c", _CHILD, str(ready), str(slots[0])],
                pass_fds=slots, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr,
            )
            stack.callback(child.wait, timeout=3)
            stack.callback(child.kill)
            budget = Budget("storage-test", monotonic() + 8)

            def wait(marker):
                while not marker.is_dir():
                    budget.check()
                    self.assertIsNone(child.poll())
                    sleep(0.005)

            wait(ready)
            process = _open_directory(stack, f"/proc/{child.pid}")
            directory = _open_directory(stack, "fd", parent=process)

            def observe():
                entries = {int(name): os.stat(name, dir_fd=directory) for name in os.listdir(directory)}
                return self.storage.observe(process, entries, role, budget)

            def duplicate():
                child.send_signal(signal.SIGUSR1)
                wait(ready / "changed")

            yield observe, duplicate

    @unittest.skipUnless(sys.platform == "linux" and tuple(map(int, os.uname().release.split(".")[:2])) >= (6, 10),
                         "Requires sealed assignment support")
    def test_assignment_is_required_once_in_the_expected_slot_only(self):
        with transfer() as (binding, *_), hold_boot_assignment(binding) as source:
            self.storage = replace(self.storage, assignment=source)
            with self.child("qemu", (source.fd, *self.qemu)) as (observe, duplicate):
                first = observe()
                self.assertEqual(sum(row[0] == source.fd for row in first), 1)
                self.assertEqual(first, observe())
                duplicate()
                with self.assertRaises(ContainmentRejected):
                    observe()
            with self.child("qemu", self.qemu) as (observe, _), self.assertRaises(ContainmentRejected):
                observe()
            with self.child("swtpm", (self.state, source.fd)) as (observe, _), self.assertRaises(ContainmentRejected):
                observe()

    def test_qemu_reopens_and_added_duplicate_change_the_inventory(self):
        extra = self.open("code", os.O_RDONLY), self.open("vars", os.O_RDWR), self.open("disk", os.O_RDWR)
        with self.child("qemu", (*self.qemu, *extra)) as (observe, duplicate):
            before = observe()
            self.assertEqual(before, observe())
            duplicate()
            self.assertNotEqual(before, observe())

    def test_unapproved_files_directories_and_cross_role_inputs(self):
        (self.root / "link").symlink_to("code")
        for role, slots, extra in (
            ("qemu", self.qemu, self.open("unrelated", os.O_CREAT | os.O_RDWR)),
            ("qemu", self.qemu, self.open("link", os.O_PATH | os.O_NOFOLLOW)),
            ("qemu", self.qemu, self.state),
            ("swtpm", (self.state,), self.disk),
            ("swtpm", (self.state,), self.open(".", os.O_RDONLY | os.O_DIRECTORY)),
        ):
            with self.subTest(role=role, extra=extra), self.child(role, (*slots, extra)) as (observe, _):
                with self.assertRaises(ContainmentRejected):
                    observe()

    def test_wrong_modes_missing_inherited_slot_and_redirected_stderr(self):
        for extra in (self.writable_code, self.open("vars", os.O_RDONLY), self.open("disk", os.O_RDONLY),
                      self.open("code", os.O_PATH), self.open("disk", os.O_RDWR | os.O_APPEND)):
            with self.subTest(extra=extra), self.child("qemu", (*self.qemu, extra)) as (observe, _):
                with self.assertRaises(ContainmentRejected):
                    observe()
        replacement = self.open("code", os.O_RDONLY)
        with self.child("qemu", (replacement, self.variables, self.disk)) as (observe, _):
            with self.assertRaises(ContainmentRejected):
                observe()
        with self.child("qemu", self.qemu, stderr=self.disk) as (observe, _):
            with self.assertRaises(ContainmentRejected):
                observe()

    def test_swtpm_allows_only_the_private_empty_lock_in_its_state_directory(self):
        with self.child("swtpm", (self.state,)) as (observe, _):
            self.assertEqual(observe(), observe())
        lock = self.open("state/.lock", os.O_CREAT | os.O_RDWR)
        with self.child("swtpm", (self.state, lock, self.open("state/.lock", os.O_RDWR))) as (observe, _):
            with self.assertRaises(ContainmentRejected):
                observe()
        for extra in (self.open(".lock", os.O_CREAT | os.O_RDWR), self.open("state/.lock", os.O_RDONLY)):
            with self.subTest(extra=extra), self.child("swtpm", (self.state, extra)) as (observe, _):
                with self.assertRaises(ContainmentRejected):
                    observe()
        with self.child("swtpm", (self.state, lock)) as (observe, _):
            self.assertEqual(observe(), observe())
            os.fchmod(lock, 0o640)
            with self.assertRaises(ContainmentRejected):
                observe()
            os.fchmod(lock, 0o600)
            os.ftruncate(lock, 1)
            with self.assertRaises(ContainmentRejected):
                observe()
            os.ftruncate(lock, 0)
            os.link(self.root / "state/.lock", self.root / "alias")
            with self.assertRaises(ContainmentRejected):
                observe()
