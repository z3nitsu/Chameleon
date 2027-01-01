# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise a synthetic trial reservation and a private pipe with one inert child."""

from contextlib import contextmanager
from dataclasses import replace
import errno
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
from threading import Event
import unittest

from chameleon.controller import ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.qemu_runtime import _start_ticks
from chameleon.windows_export_writer import ExportWriter
from chameleon.windows_provider import WindowsProviderPins, open_windows_provider
from chameleon.windows_trial_transport import TrialOutputPending, open_trial_transport
from test_windows_deployment import VM_UUID
from test_windows_export_writer import _CHILD
import test_windows_provider as providers
from test_windows_restored_files import MARKER
from test_windows_trial_reservation import prepared


@unittest.skipUnless(
    sys.platform == "linux" and os.geteuid() != 0 and os.uname().machine == "x86_64"
    and tuple(map(int, os.uname().release.split(".")[:2])) >= (6, 10)
    and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1",
    "Requires opted-in unprivileged x86-64 Linux 6.10+ with KCMP_FILE",
)
class WindowsTrialTransportTests(unittest.TestCase):
    def setUp(self):
        suite, self.options = prepared(self, provider=providers.PROVIDER_SHA256)
        control, peer = socket.socketpair(socket.AF_UNIX)
        self.enterContext(peer)
        self.options["control_fd"] = self.enterContext(control).fileno()
        self.marker = suite.fixture.state / MARKER
        self.active = suite.fixture.registry / VM_UUID / "active.json"

    @contextmanager
    def provider(self, writer, fault=""):
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", _CHILD, fault, str(writer)],
            pass_fds=(writer,), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        try:
            self.assertTrue(select.select([child.stdout], [], [], 4)[0])
            slots = struct.unpack("!II", child.stdout.read(8))
            ticks = _start_ticks(Path(f"/proc/{child.pid}/stat").read_bytes(), child.pid)
            yield dict(provider_pid=child.pid, provider_start_ticks=ticks), tuple(sorted(slots))
        finally:
            child.stdin.close()
            child.stdout.close()
            try:
                self.assertEqual(child.wait(timeout=3), 0)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)
                raise

    def assert_closed(self, fd):
        with self.assertRaises(OSError) as error:
            os.fstat(fd)
        self.assertEqual(error.exception.errno, errno.EBADF)

    @contextmanager
    def images(self):
        files = providers.WindowsProviderTests()
        self.addCleanup(files.doCleanups)
        files.setUp()
        pins = WindowsProviderPins(providers.QEMU, providers.TPM)
        with open_windows_provider(pins, self.options["budget"]) as provider:
            yield provider
        files.assert_released()

    def test_guard_inputs_separate_the_assignment_from_the_controller_reader_and_registry(self):
        with self.images() as provider, open_trial_transport(**self.options) as transport:
            qemu, tpm = transport.prepare_guards(provider)
            self.assertEqual(qemu.arguments, transport.layout.profile.qemu_arguments())
            self.assertEqual(qemu.pass_fds, (*transport.layout.profile.retained_slots(), transport._pipe.writer))
            self.assertEqual(tpm.pass_fds, (self.options["control_fd"], transport.restored.state_fd))
            slots = set(qemu.pass_fds + tpm.pass_fds)
            self.assertTrue(slots.isdisjoint({transport.reader, transport.restored.reservation_fd,
                                             provider.qemu.fd, provider.swtpm.fd}))
            self.assertTrue(all(not os.get_inheritable(fd) for fd in slots))
            self.assertEqual(transport.prepare_guards(provider), (qemu, tpm))
            self.assertEqual(self.marker.read_bytes(), self.active.read_bytes())

    def test_guard_inputs_reject_a_provider_outside_the_study_and_consume_the_writer(self):
        with self.images() as provider, open_trial_transport(**self.options) as transport:
            qemu = replace(provider.qemu, facts=replace(provider.qemu.facts, sha256="f" * 64))
            with self.assertRaises(ContainmentRejected):
                transport.prepare_guards(replace(provider, qemu=qemu))
            self.assertEqual(os.read(transport.reader, 1), b"")
            with self.assertRaises(ContainmentRejected):
                transport.prepare_guards(provider)

    def test_guard_inputs_exclude_controller_only_descriptors_even_as_executables(self):
        for slot in ("reader", "registry", "inheritable"):
            suite, options = prepared(self, provider=providers.PROVIDER_SHA256)
            options["control_fd"] = self.options["control_fd"]
            with self.subTest(slot=slot), self.images() as provider, open_trial_transport(**options) as transport:
                if slot == "inheritable":
                    os.set_inheritable(provider.qemu.fd, True)
                else:
                    fd = transport.reader if slot == "reader" else transport.restored.reservation_fd
                    provider = replace(provider, qemu=replace(provider.qemu, fd=fd))
                with self.assertRaises(ContainmentRejected):
                    transport.prepare_guards(provider)
                self.assertEqual(os.read(transport.reader, 1), b"")
                self.assertTrue((suite.fixture.state / MARKER).is_file())

    def test_handoff_retains_reader_until_provider_exit_and_preserves_claim(self):
        with open_trial_transport(**self.options) as transport:
            layout = transport.layout
            self.assertEqual(layout.control_fd, self.options["control_fd"])
            self.assertEqual(layout.state_fd, transport.restored.state_fd)
            self.assertEqual(layout.profile.restored, transport.restored.profile)
            assignment = layout.profile.assignment
            assignment.recheck(self.options["binding"])
            reader, writer = transport.reader, layout.profile.writer_fd
            self.assertFalse(os.get_blocking(reader))
            self.assertFalse(os.get_inheritable(reader))
            transport.recheck()
            with self.provider(writer) as (identity, slots):
                sample = transport.handoff(**identity)
                self.assertIsInstance(sample, ExportWriter)
                self.assertEqual(sample.reader, reader)
                self.assertEqual(sample.writer_slots, slots)
                self.assertEqual(sample.provider_pid, identity["provider_pid"])
                self.assertEqual(sample.provider_start_ticks, identity["provider_start_ticks"])
                self.assert_closed(writer)
                with self.assertRaises(BlockingIOError):
                    os.read(reader, 1)
            self.assertEqual(os.read(reader, 1), b"")
        self.assert_closed(reader)
        self.assert_closed(assignment.fd)
        with self.assertRaises(ContainmentRejected):
            _ = transport.reader
        self.assertEqual(self.marker.read_bytes(), self.active.read_bytes())

    def test_early_bytes_rejected_without_draining(self):
        with open_trial_transport(**self.options) as transport:
            os.write(transport.layout.profile.writer_fd, b"early")
            with self.assertRaises(ContainmentRejected):
                transport.recheck()
            self.assertEqual(os.read(transport.reader, 5), b"early")
            with self.assertRaises(ContainmentRejected):
                transport.recheck()
            self.assertEqual(os.read(transport.reader, 1), b"")

    def test_unread_prefix_survives_exception_and_is_never_rendered(self):
        with self.assertRaises(TrialOutputPending) as caught:
            with open_trial_transport(**self.options) as transport:
                os.write(transport.layout.profile.writer_fd, b"private prefix")
                raise RuntimeError("stopped")
        with caught.exception.stream as stream:
            self.assertNotIn("private prefix", str(caught.exception))
            self.assertIsInstance(caught.exception.__context__, RuntimeError)
            self.assertFalse(os.get_blocking(stream.fileno()))
            self.assertEqual(stream.read(100), b"private prefix")
            self.assertEqual(stream.read(100), b"")
        with self.assertRaises(ContainmentRejected):
            _ = transport.reader

    def test_live_writer_keeps_the_stream_pending_until_eof(self):
        with self.assertRaises(TrialOutputPending) as caught:
            with open_trial_transport(**self.options) as transport:
                alias = os.dup(transport.layout.profile.writer_fd)
        with caught.exception.stream as stream:
            try:
                self.assertIsNone(stream.read(1))
                os.write(alias, b"end")
            finally:
                os.close(alias)
            self.assertEqual(stream.read(4), b"end")
            self.assertEqual(stream.read(1), b"")

    def test_cancellation_during_handoff_consumes_the_attempt(self):
        cancel = Event()
        self.options["budget"] = replace(self.options["budget"], cancellation=cancel)
        with open_trial_transport(**self.options) as transport:
            with self.provider(transport.layout.profile.writer_fd) as (identity, _):
                cancel.set()
                with self.assertRaises(RunCancelled):
                    transport.handoff(**identity)
                cancel.clear()
                with self.assertRaises(ContainmentRejected):
                    transport.handoff(**identity)
            self.assertEqual(os.read(transport.reader, 1), b"")

    def test_replaced_reader_is_neither_lent_nor_closed(self):
        with open(os.devnull, "rb") as other:
            with self.assertRaises(RecoveryRequired):
                with open_trial_transport(**self.options) as transport:
                    reader = transport.reader
                    os.dup2(other.fileno(), reader, inheritable=False)
                    self.addCleanup(os.close, reader)
                    with self.assertRaises(ContainmentRejected):
                        _ = transport.reader
            self.assertTrue(os.path.samestat(os.fstat(reader), os.fstat(other.fileno())))

    def test_unassigned_writer_alias_rejected(self):
        with open_trial_transport(**self.options) as transport:
            alias = os.dup(transport.layout.profile.writer_fd)
            try:
                with self.assertRaises(ContainmentRejected):
                    transport.recheck()
            finally:
                os.close(alias)

    def check_failed_handoff(self, fault, pending):
        with open_trial_transport(**self.options) as transport:
            writer, reader = transport.layout.profile.writer_fd, transport.reader
            with self.provider(writer, fault) as (identity, _):
                with self.assertRaises(ContainmentRejected):
                    transport.handoff(**identity)
                self.assert_closed(writer)
                if pending:
                    self.assertEqual(os.read(reader, len(pending)), pending)
                with self.assertRaises(ContainmentRejected):
                    transport.handoff(**identity)
                with self.assertRaises(BlockingIOError):
                    os.read(reader, 1)
            self.assertEqual(os.read(reader, 1), b"")
        self.assert_closed(reader)
        self.assertEqual(self.marker.read_bytes(), self.active.read_bytes())

    def test_failed_handoff_closes_local_writer_and_retains_reader(self):
        self.check_failed_handoff("extra", b"")

    def test_early_provider_output_survives_failed_handoff_without_retry(self):
        self.check_failed_handoff("early", b"prefix")

    def reject_unclaimed(self, **change):
        with self.assertRaises(ContainmentRejected), open_trial_transport(**(self.options | change)):
            self.fail("invalid transport admitted")
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.active.exists())

    def test_authorization_required_before_claim(self):
        for flag in (False, 1):
            with self.subTest(flag=flag):
                self.reject_unclaimed(operator_authorized=flag)

    def test_mismatched_trial_budget_leaves_the_restore_fresh(self):
        self.reject_unclaimed(budget=replace(self.options["budget"], run_id="another-run"))

    def test_distinct_control_required_before_claim(self):
        self.reject_unclaimed(control_fd=self.options["monitor_fd"])
        alias = os.dup(self.options["monitor_fd"])
        self.addCleanup(os.close, alias)
        self.reject_unclaimed(control_fd=alias)
