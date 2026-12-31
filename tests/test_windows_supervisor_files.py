# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe inherited storage across three idle, test-owned Linux children."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from chameleon.controller import Budget, ContainmentRejected
from chameleon.host_link_identity import _open_directory
from chameleon.windows_installer import RestoredProfile
from chameleon.windows_supervision import _Process
from chameleon.windows_supervisor_arguments import ProviderLayout
from chameleon.windows_supervisor_files import _sample, observe_inherited_storage
from test_windows_supervisor_arguments import deployment


_CHILD = r"""
import fcntl, os, signal, sys
signal.alarm(12)
ready, role, fault = sys.argv[1:4]
slots = tuple(map(int, sys.argv[4:]))
if role == "controller":
    for fd in slots:
        os.set_inheritable(fd, False)
    for fd in slots[1:]:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
elif fault == "reopen":
    fd = slots[-1]
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    new = os.open(os.readlink(f"/proc/self/fd/{fd}"), flags)
    assert flags == fcntl.fcntl(new, fcntl.F_GETFL)
    assert os.path.samestat(os.fstat(fd), os.fstat(new))
    os.dup2(new, fd, inheritable=True)
    os.close(new)
elif fault == "missing":
    os.close(slots[-1])
os.mkdir(ready)
signal.pause()
"""


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and os.uname().machine == "x86_64"
                     and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private storage observation opt-in")
class WindowsSupervisorFileTests(unittest.TestCase):
    @contextmanager
    def group(self, *, fault="", role="", readonly_disk=False):
        with ExitStack() as stack:
            root = Path(stack.enter_context(TemporaryDirectory())).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            proc = _open_directory(stack, "/proc")
            budget = Budget("supervisor-files", monotonic() + 8)
            processes = []
            with ExitStack() as handoff:
                def file(path, mode, flags):
                    # Equal sizes prevent a size check alone from detecting a disk/vars swap.
                    path.write_bytes(b"x" * 4096)
                    path.chmod(mode)
                    fd = os.open(path, flags)
                    handoff.callback(os.close, fd)
                    return fd

                code = file(root / "uefi-code.fd", 0o400, os.O_RDONLY)
                variables = file(state / "uefi-vars.fd", 0o600, os.O_RDWR | os.O_NONBLOCK)
                disk = file(state / "disk.raw", 0o600, (os.O_RDONLY if readonly_disk else os.O_RDWR) | os.O_NONBLOCK)
                directory = _open_directory(handoff, str(state))
                identity = os.fstat(directory)
                monitor = max(code, variables, disk, directory) + 1
                profile = RestoredProfile._from_plan(
                    deployment(), code_fd=code, vars_fd=variables, disk_fd=disk, monitor_fd=monitor, tpm_fd=monitor + 1,
                )
                layout = ProviderLayout(profile=replace(profile, code_bytes=4096, vars_bytes=4096, disk_bytes=4096),
                                        state_fd=directory, control_fd=monitor + 2)
                files = code, variables, disk
                for name, slots in (("controller", (*files, directory)), ("qemu", files), ("swtpm", (directory,))):
                    ready = root / name
                    child = subprocess.Popen(
                        [sys.executable, "-I", "-S", "-B", "-c", _CHILD, str(ready), name,
                         fault if name == role else "", *map(str, slots)],
                        pass_fds=slots, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    stack.callback(child.wait, timeout=3)
                    stack.callback(child.kill)
                    while not ready.is_dir():
                        budget.check()
                        self.assertIsNone(child.poll())
                        sleep(0.005)
                    processes.append(_Process.hold(stack, proc, child.pid))
                    if name == role and fault == "exited":
                        child.kill()
                        child.wait(timeout=3)
            # Only the children retain the original file descriptions during inspection.
            yield processes, layout, dict(state=PurePosixPath(state), state_identity=(identity.st_dev, identity.st_ino),
                                          budget=budget)

    def test_repeated_observations_require_the_same_state_and_file_names(self):
        with self.group() as (processes, layout, options):
            before = observe_inherited_storage(*processes, layout, **options)
            self.assertIsInstance(before, tuple)
            self.assertEqual(len(before), 4)
            self.assertEqual(before, observe_inherited_storage(*processes, layout, **options))
            device, inode = options["state_identity"]
            with self.assertRaises(ContainmentRejected):
                observe_inherited_storage(*processes, layout, **(options | {"state_identity": (device, inode + 1)}))
            p = layout.profile
            swapped = replace(layout, profile=replace(p, disk_fd=p.vars_fd, vars_fd=p.disk_fd))
            with self.assertRaises(ContainmentRejected):
                observe_inherited_storage(*processes, swapped, **options)
            with self.assertRaises(TimeoutError):
                expired = Budget("supervisor-files", monotonic() - 1)
                observe_inherited_storage(*processes, layout, **(options | {"budget": expired}))

    def test_same_inode_reopened_in_the_same_provider_slot_is_not_inherited(self):
        for role in ("qemu", "swtpm"):
            with self.subTest(role=role), self.group(role=role, fault="reopen") as (processes, layout, options):
                with self.assertRaises(ContainmentRejected):
                    observe_inherited_storage(*processes, layout, **options)

    def test_unavailable_kernel_comparison_cannot_be_replaced_by_matching_metadata(self):
        with self.group() as (processes, layout, options), patch("chameleon.windows_supervisor_files._syscall") as call:
            call.return_value.return_value = -1
            with self.assertRaises(ContainmentRejected):
                observe_inherited_storage(*processes, layout, **options)
            call.return_value.assert_called_once()

    def test_mutable_files_must_share_the_claimed_device_even_if_both_holders_agree(self):
        with self.group() as (processes, layout, options):
            for changed in (layout.profile.vars_fd, layout.profile.disk_fd):
                def sample(process, slot, **kwargs):
                    row = _sample(process, slot, **kwargs)
                    if slot == changed:
                        return replace(row, metadata=(row.metadata[0] + 1, *row.metadata[1:]))
                    return row

                with self.subTest(slot=changed), patch("chameleon.windows_supervisor_files._sample", sample):
                    with self.assertRaises(ContainmentRejected):
                        observe_inherited_storage(*processes, layout, **options)

    def test_read_only_disk_missing_slot_and_reaped_provider_fail_closed(self):
        for case in (dict(readonly_disk=True), dict(role="qemu", fault="missing"), dict(role="swtpm", fault="exited")):
            with self.subTest(**case), self.group(**case) as (processes, layout, options):
                with self.assertRaises(ContainmentRejected):
                    observe_inherited_storage(*processes, layout, **options)
