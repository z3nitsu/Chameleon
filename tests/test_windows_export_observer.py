# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe a private export pipe from outside an inert controller and its two children."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
from time import monotonic
import unittest

import chameleon
from chameleon.controller import Budget, ContainmentRejected
from chameleon.host_link_identity import _identity, _open_directory
from chameleon.windows_export_observer import _sample_export_roles
from chameleon.windows_export_writer import ExportWriter
from chameleon.windows_supervision import _Process


_IDLE = r"""
import os, select, struct, sys
role, fault = sys.argv[1:3]
slots = tuple(map(int, sys.argv[3:]))
for fd in slots:
    os.set_inheritable(fd, False)
alias = 0
if role == "provider":
    alias = os.dup(slots[0])
    if fault == "extra-writer":
        os.dup(alias)
elif fault == "tpm-stdio":
    os.dup2(slots[0], 2, inheritable=False)
    os.close(slots[0])
os.write(1, struct.pack("!I", alias))
sys.exit(0 if select.select([0], [], [], 16)[0] and os.read(0, 1) == b"" else 1)
"""

_CONTROLLER = r"""
from contextlib import ExitStack
from pathlib import Path
import os, select, struct, subprocess, sys
from time import monotonic

sys.path.insert(0, sys.argv[5])
from chameleon.controller import Budget, ContainmentRejected
from chameleon.qemu_runtime import _start_ticks
from chameleon.windows_export_writer import handoff_export_writer, recheck_export_writer

def stop(child):
    child.stdin.close()
    try:
        if child.wait(timeout=2) != 0:
            raise RuntimeError("Provider did not retire cleanly")
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=2)
        raise

script, fault = sys.argv[1:3]
reader, writer = map(int, sys.argv[3:5])
for fd in (reader, writer):
    os.set_inheritable(fd, False)
leak = {"tpm-reader": (reader,), "tpm-writer": (writer,), "tpm-stdio": (writer,)}
with ExitStack() as stack:
    pids = []
    for role, slots in (("provider", (writer,)), ("tpm", leak.get(fault, ()))):
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", script, role, fault, *map(str, slots)],
            pass_fds=slots, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        stack.callback(stop, child)
        pids.append(child.pid)
        with child.stdout:
            if not select.select([child.stdout], [], [], 3)[0]:
                raise TimeoutError("Child did not become ready")
            slot, = struct.unpack("!I", child.stdout.read(4))
            if role == "provider":
                alias = slot
    if fault == "extra-writer":
        # Construct a malformed layout for the independent observer's refusal test.
        os.close(writer)
        digest = bytes(32)
    else:
        pid = pids[0]
        ticks = _start_ticks(Path(f"/proc/{pid}/stat").read_bytes(), pid)
        with os.fdopen(writer, "wb", buffering=0) as stream:
            handoff = handoff_export_writer(
                reader=reader, writer=stream, provider_pid=pid, provider_start_ticks=ticks,
                budget=Budget("export-observer", monotonic() + 5), operator_authorized=True,
            )
            digest = bytes.fromhex(handoff.handoff_sha256)
    if fault == "extra-reader":
        os.dup(reader)
    os.write(1, struct.pack("!III32s", *pids, alias, digest))
    if fault == "confirm":
        if not select.select([0], [], [], 6)[0]:
            raise TimeoutError("Observer did not reply")
        observed = os.read(0, 32)
        try:
            recheck_export_writer(
                handoff, observed_sha256=observed.hex(), budget=Budget("export-observer", monotonic() + 3),
                operator_authorized=True,
            )
        except ContainmentRejected:
            os.write(1, b"N")
        else:
            os.write(1, b"Y")
    if not select.select([0], [], [], 10)[0] or os.read(0, 1) != b"":
        raise RuntimeError("Observer did not retire")
"""


@unittest.skipUnless(
    sys.platform == "linux" and os.geteuid() != 0 and os.uname().machine == "x86_64"
    and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1",
    "Requires opted-in unprivileged x86-64 Linux with pidfds and KCMP_FILE",
)
class WindowsExportObserverTests(unittest.TestCase):
    def stop(self, controller):
        controller.stdin.close()
        try:
            self.assertEqual(controller.wait(timeout=6), 0)
        except subprocess.TimeoutExpired:
            controller.kill()
            controller.wait(timeout=3)
            raise
        finally:
            controller.stdout.close()

    @contextmanager
    def group(self, fault=""):
        import fcntl

        with ExitStack() as stack:
            with ExitStack() as inherited:
                reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
                inherited.callback(os.close, reader)
                inherited.callback(os.close, writer)
                fcntl.fcntl(writer, fcntl.F_SETFL, os.O_NONBLOCK | os.O_APPEND)
                identity = _identity(os.fstat(reader))
                if fault in ("observer-reader", "observer-writer"):
                    stack.callback(os.close, os.dup(reader if fault == "observer-reader" else writer))
                controller = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-B", "-c", _CONTROLLER, _IDLE, fault, str(reader), str(writer),
                     str(Path(chameleon.__file__).resolve().parents[1])],
                    pass_fds=(reader, writer), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                )
                stack.callback(self.stop, controller)
            self.assertTrue(select.select([controller.stdout], [], [], 7)[0])
            provider, tpm, alias, pin = struct.unpack("!III32s", controller.stdout.read(44))
            self.controller = controller
            self.launcher_pin = pin.hex()
            proc = _open_directory(stack, "/proc")
            roles = tuple(_Process.hold(stack, proc, pid) for pid in (controller.pid, provider, tpm))
            options = dict(reader=reader, budget=Budget("export-observer", monotonic() + 5))
            yield roles, options, identity, tuple(sorted((writer, alias)))

    def test_repeated_samples_match_the_reader_generation_and_both_writer_slots(self):
        with self.group() as (roles, options, identity, writers):
            sample = _sample_export_roles(*roles, **options)
            self.assertIsInstance(sample, ExportWriter)
            self.assertEqual(sample.run_id, options["budget"].run_id)
            self.assertEqual(sample.reader, options["reader"])
            self.assertEqual(sample.reader_identity, identity)
            self.assertEqual(sample.provider_pid, roles[1].pid)
            self.assertEqual(sample.provider_start_ticks, roles[1].ticks)
            self.assertEqual(sample.writer_slots, writers)
            self.assertEqual(sample.controller_pid, roles[0].pid)
            self.assertEqual(sample.controller_start_ticks, roles[0].ticks)
            self.assertEqual(sample.handoff_sha256, self.launcher_pin)
            for changed in (replace(sample, run_id="other"), replace(sample, boot_id="other"),
                            replace(sample, controller_start_ticks=sample.controller_start_ticks + 1),
                            replace(sample, reader=sample.reader + 1)):
                self.assertNotEqual(changed.handoff_sha256, self.launcher_pin)
            self.assertGreater(sample.mount_id, 0)
            self.assertEqual(_sample_export_roles(*roles, **options), sample)

    def test_controller_rechecks_the_independent_observation_over_its_own_control_pipe(self):
        for altered in (False, True):
            with self.subTest(altered=altered), self.group("confirm") as (roles, options, _, _):
                observed = _sample_export_roles(*roles, **options)
                if altered:
                    observed = replace(observed, run_id="different")
                self.controller.stdin.write(bytes.fromhex(observed.handoff_sha256))
                self.controller.stdin.flush()
                self.assertTrue(select.select([self.controller.stdout], [], [], 4)[0])
                self.assertEqual(self.controller.stdout.read(1), b"N" if altered else b"Y")

    def test_tpm_and_observer_must_not_hold_either_endpoint(self):
        for fault in ("tpm-reader", "tpm-writer", "tpm-stdio", "observer-reader", "observer-writer"):
            with self.subTest(fault=fault), self.group(fault) as (roles, options, _, _):
                self.assertNotEqual(self.launcher_pin, "0" * 64)
                with self.assertRaises(ContainmentRejected):
                    _sample_export_roles(*roles, **options)

    def test_extra_alias_in_controller_or_provider_is_rejected(self):
        for fault in ("extra-reader", "extra-writer"):
            with self.subTest(fault=fault), self.group(fault) as (roles, options, _, _):
                with self.assertRaises(ContainmentRejected):
                    _sample_export_roles(*roles, **options)

    def test_duplicate_roles_and_stale_generations_are_rejected(self):
        with self.group() as (roles, options, _, _):
            controller, provider, tpm = roles
            with self.assertRaises(ContainmentRejected):
                _sample_export_roles(controller, provider, provider, **options)
            for index, role in enumerate((controller, provider, tpm)):
                stale = list(roles)
                stale[index] = replace(role, ticks=role.ticks + 1)
                with self.subTest(index=index), self.assertRaises(ContainmentRejected):
                    _sample_export_roles(*stale, **options)
