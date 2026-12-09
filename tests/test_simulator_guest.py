# SPDX-License-Identifier: GPL-3.0-or-later

import os
import sys
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chameleon import simulator_guest as guest
from chameleon.controller import Budget, RunCancelled
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.paired_http_console import (
    MAX_PAIRED_HTTP_BYTES, MAX_PAIRED_HTTP_RECORDS, MAX_PAIRED_HTTP_ROW_BYTES, encode_http_console_limit,
    encode_http_console_row, encode_http_console_source,
)
from chameleon.simulator_boot import SimulatorBootError, enroll_simulator_boot
from chameleon.simulator_supervisor import SimulatorProviderPins, SimulatorSupervisorError
from chameleon.worlds import load_world


class SimulatorGuestTests(unittest.TestCase):
    def setUp(self):
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "ghost-internet.v1.json")
        self.enrollment = enroll_simulator_boot(world, SimulatorProviderPins("a" * 64, "b" * 64))
        self.identity = NetworkNamespaceIdentity(boot_id="8370f89c-857d-4dcc-9eee-9727a831bb15", device=7, inode=19)
        self.cancel = Event()
        self.budget = Budget("a" * 32, monotonic() + 30, self.cancel)
        self.arguments = dict(
            boot_enrollment=self.enrollment.canonical_json, console_fd=6, namespace=self.identity,
            budget=self.budget, operator_authorized=True,
        )
        self.events = []
        self.http_frames = []
        self.service = SimpleNamespace(
            plan=SimpleNamespace(world_sha256=world.sha256, configuration_sha256=self.enrollment.configuration_sha256,
                                 http_enabled=True),
            readiness_frame=b"ready\n", check_running=Mock(), http_access_prefix=Mock(return_value=b""),
        )

        @contextmanager
        def supervisor(*args, **kwargs):
            self.events.append("running")
            try:
                yield self.service
            finally:
                self.events.append("stopped")

        self.enterContext(patch.object(guest, "sys", SimpleNamespace(platform="linux")))
        self.writer = self.enterContext(patch.object(guest, "_console_writer"))
        self.pin = self.enterContext(patch.object(guest, "pin_network_namespace", return_value=nullcontext("pinned")))
        self.supervise = self.enterContext(patch.object(guest, "supervise_simulator", side_effect=supervisor))
        self.publish = self.enterContext(patch.object(guest, "_publish_readiness", side_effect=self.publish_frame))
        self.emit = self.enterContext(patch.object(guest, "_write_console_frame", side_effect=self.write_http_frame))
        self.wait = self.enterContext(patch.object(guest, "sleep", side_effect=lambda _: self.cancel.set()))

    def publish_frame(self, descriptor, writer, frame, budget, check_running):
        check_running()
        self.events.append("published")

    def write_http_frame(self, descriptor, writer, frame, budget, *, check_running):
        check_running()
        self.http_frames.append(frame)
        self.events.append("http")

    def test_emits_readiness_once_and_cancellation_reaps_services(self):
        with self.assertRaises(RunCancelled):
            guest.run_simulator_guest(**self.arguments)
        self.pin.assert_called_once_with(expected=self.identity)
        self.supervise.assert_called_once_with(
            self.enrollment.world, workspace=guest.SIMULATOR_WORKSPACE, pins=self.enrollment.pins, pinned="pinned",
            expected_uid=guest.SIMULATOR_UID, expected_gid=guest.SIMULATOR_GID,
            operator_authorized=True, budget=self.budget,
        )
        self.publish.assert_called_once()
        self.assertEqual(self.publish.call_args.args[:4], (6, self.writer.return_value, b"ready\n", self.budget))
        self.assertEqual(self.http_frames, [encode_http_console_source(self.enrollment)])
        self.assertEqual(self.events, ["running", "http", "published", "stopped"])

    def test_rejects_unapproved_expired_or_overlong_execution_before_launch(self):
        for kwargs, error in (
            ({"operator_authorized": 1}, guest.SimulatorGuestError),
            ({"budget": Budget("a" * 32, monotonic() - 1)}, TimeoutError),
            ({"budget": Budget("a" * 32, monotonic() + 300)}, guest.SimulatorGuestError),
            ({"boot_enrollment": b"{}"}, SimulatorBootError),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(error):
                guest.run_simulator_guest(**(self.arguments | kwargs))
        self.writer.assert_not_called()
        self.supervise.assert_not_called()

    def test_mismatched_staged_configuration_exits_without_publishing(self):
        self.service.plan.configuration_sha256 = "f" * 64
        with self.assertRaisesRegex(guest.SimulatorGuestError, "boot enrollment"):
            guest.run_simulator_guest(**self.arguments)
        self.publish.assert_not_called()
        self.assertEqual(self.events, ["running", "stopped"])

    def test_continues_checking_provider_liveness_after_startup(self):
        self.wait.side_effect = None
        self.service.check_running.side_effect = [None, None, SimulatorSupervisorError("provider exited")]
        with self.assertRaisesRegex(SimulatorSupervisorError, "provider exited"):
            guest.run_simulator_guest(**self.arguments)
        self.assertEqual(self.service.check_running.call_count, 3)
        self.assertEqual(self.events, ["running", "http", "published", "stopped"])

    def test_refuses_prior_http_log_bytes_before_source_or_readiness(self):
        self.service.http_access_prefix.return_value = b"unexpected row\n"
        with self.assertRaisesRegex(guest.SimulatorGuestError, "not empty at readiness"):
            guest.run_simulator_guest(**self.arguments)
        self.assertEqual(self.http_frames, [])
        self.publish.assert_not_called()
        self.assertEqual(self.events, ["running", "stopped"])

    def test_relays_new_complete_rows_only_after_readiness_and_propagates_source_drift(self):
        self.wait.side_effect = None
        first, second = b"first row\n", b"second row\n"
        self.service.http_access_prefix.side_effect = (
            b"", b"", first[:-1], first + second[:-1], first + second, first + second,
            SimulatorSupervisorError("source changed"),
        )
        with self.assertRaisesRegex(SimulatorSupervisorError, "source changed"):
            guest.run_simulator_guest(**self.arguments)
        self.assertEqual(self.http_frames, [
            encode_http_console_source(self.enrollment), encode_http_console_row(first, offset=0),
            encode_http_console_row(second, offset=len(first)),
        ])
        self.assertEqual(self.events, ["running", "http", "published", "http", "http", "stopped"])

    def test_disabled_http_does_not_inspect_source_or_emit_an_http_record(self):
        self.service.plan.http_enabled = False
        with self.assertRaises(RunCancelled):
            guest.run_simulator_guest(**self.arguments)
        self.service.http_access_prefix.assert_not_called()
        self.assertEqual(self.http_frames, [])
        self.assertEqual(self.events, ["running", "published", "stopped"])


class SimulatorHttpRelayTests(unittest.TestCase):
    def test_too_long_partial_row_emits_one_limit_at_last_retained_offset(self):
        relay = guest._HttpConsoleRelay()
        frames = []
        first = b"first\n"
        long_row = b"x" * MAX_PAIRED_HTTP_ROW_BYTES
        relay.publish(first + long_row[:-1], frames.append)
        self.assertEqual(frames, [encode_http_console_row(first, offset=0)])
        relay.publish(first + long_row, frames.append)
        relay.publish(first + long_row + b"\n", frames.append)
        self.assertEqual(frames, [encode_http_console_row(first, offset=0), encode_http_console_limit(offset=len(first))])

    def test_record_and_byte_bounds_emit_limit_only_when_more_bytes_arrive(self):
        row = b"x" * (MAX_PAIRED_HTTP_ROW_BYTES - 1) + b"\n"
        for prefix, records in (
            (b"x\n" * MAX_PAIRED_HTTP_RECORDS, MAX_PAIRED_HTTP_RECORDS),
            (row * (MAX_PAIRED_HTTP_BYTES // len(row)), MAX_PAIRED_HTTP_BYTES // len(row)),
        ):
            with self.subTest(records=records):
                relay = guest._HttpConsoleRelay()
                frames = []
                relay.publish(prefix, frames.append)
                self.assertEqual(len(frames), records)
                relay.publish(prefix + b"x", frames.append)
                relay.publish(prefix + b"x\n", frames.append)
                self.assertEqual(len(frames), records + 1)
                self.assertEqual(frames[-1], encode_http_console_limit(offset=len(prefix)))


class SimulatorConsoleOutputTests(unittest.TestCase):
    def test_short_writes_and_backpressure_emit_each_byte_once(self):
        writer = Mock()
        writer.poll.return_value = [(6, 4)]
        budget = Budget("a" * 32, monotonic() + 1)
        seen = []

        def write(fd, data):
            self.assertEqual(fd, 6)
            seen.append(bytes(data))
            if len(seen) == 1:
                raise BlockingIOError()
            return min(len(data), 2)

        with patch.object(guest, "os", SimpleNamespace(write=write)), patch.object(guest, "_CONSOLE_FAILURES", 8):
            guest._publish_readiness(6, writer, b"ready\n", budget, Mock())
        self.assertEqual(seen, [b"ready\n", b"ready\n", b"ady\n", b"y\n"])
        writer.poll.assert_called_once_with(100)

    def test_cancellation_and_closed_output_interrupt_backpressure(self):
        writer = Mock()
        writer.poll.return_value = [(6, 8)]
        cancel = Event()
        budget = Budget("a" * 32, monotonic() + 1, cancel)
        fake_os = SimpleNamespace(write=Mock(side_effect=BlockingIOError))
        with patch.object(guest, "os", fake_os), patch.object(guest, "_CONSOLE_FAILURES", 8):
            with self.assertRaisesRegex(guest.SimulatorGuestError, "closed"):
                guest._publish_readiness(6, writer, b"ready\n", budget, Mock())
            cancel.set()
            with self.assertRaises(RunCancelled):
                guest._publish_readiness(6, writer, b"ready\n", budget, Mock())
        fake_os.write.assert_called_once()

    def test_provider_exit_after_backpressure_leaves_frame_incomplete(self):
        writer = Mock()
        writer.poll.return_value = [(6, 4)]
        budget = Budget("a" * 32, monotonic() + 1)
        check_running = Mock(side_effect=[None, None, SimulatorSupervisorError("provider exited")])
        received = bytearray()

        def write(fd, data):
            if received:
                raise BlockingIOError()
            received.extend(data[:5])
            return 5

        with patch.object(guest, "os", SimpleNamespace(write=write)), patch.object(guest, "_CONSOLE_FAILURES", 8):
            with self.assertRaisesRegex(SimulatorSupervisorError, "provider exited"):
                guest._publish_readiness(6, writer, b"ready\n", budget, check_running)
        self.assertEqual(received, b"ready")
        writer.poll.assert_called_once()

    @unittest.skipUnless(sys.platform == "linux", "requires an owned Linux pseudoterminal")
    def test_native_nonblocking_startup_writer_uses_owned_tty(self):
        import select
        import tty

        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        tty.setraw(slave)
        with self.assertRaises(guest.SimulatorGuestError):
            guest._console_writer(slave)
        console = os.open(os.ttyname(slave), os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
        self.addCleanup(os.close, console)
        writer = guest._console_writer(console)
        guest._publish_readiness(console, writer, b"ready\n", Budget("a" * 32, monotonic() + 1), Mock())
        self.assertEqual(select.select([master], [], [], 1)[0], [master])
        self.assertEqual(os.read(master, 64), b"ready\n")
