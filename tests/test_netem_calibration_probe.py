# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import ExitStack
import socket
import sys
from time import monotonic_ns
import unittest

from chameleon.netem_calibration import CALIBRATION_CASES, calibration_frame
from tools.netem_calibration_probe import observe_case
from tools.qualify_link_guest import QualificationError


@unittest.skipUnless(sys.platform == "linux", "requires Linux file-descriptor datagram observations")
class NetemCalibrationProbeTests(unittest.TestCase):
    @staticmethod
    def sockets(stack: ExitStack) -> tuple[socket.socket, socket.socket]:
        pair = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        for endpoint in pair:
            stack.enter_context(endpoint)
            endpoint.setblocking(False)
        return pair

    def test_records_exact_frames_and_the_monotonic_write_read_order(self):
        baseline = CALIBRATION_CASES[0]
        with ExitStack() as stack:
            sender, receiver = self.sockets(stack)
            samples = observe_case(sender.fileno(), receiver.fileno(), baseline, deadline_ns=monotonic_ns() + 5_000_000_000)
        self.assertEqual([item["received_frame_hex"] for item in samples], [
            calibration_frame(baseline, index).hex() for index in range(baseline.count)
        ])
        order = tuple(value for item in samples for value in (item["sent_before_ns"], item["sent_after_ns"], item["observed_ns"]))
        self.assertEqual(order, tuple(sorted(order)))
        self.assertTrue(all(item["observed_ns"] <= item["sent_after_ns"] + baseline.wait_ns for item in samples))

    def test_timeout_retains_the_send_and_its_elapsed_window(self):
        loss = next(case for case in CALIBRATION_CASES if case.name == "loss")
        with ExitStack() as stack:
            sender, sink = self.sockets(stack)
            _, receiver = self.sockets(stack)
            samples = observe_case(sender.fileno(), receiver.fileno(), loss, deadline_ns=monotonic_ns() + 6_000_000_000)
            sent = [sink.recv(2048) for _ in samples]
        self.assertEqual(sent, [calibration_frame(loss, index) for index in range(loss.count)])
        self.assertEqual(len(samples), loss.count)
        self.assertTrue(all(item["received_frame_hex"] is None for item in samples))
        self.assertTrue(all(item["observed_ns"] >= item["sent_after_ns"] + loss.wait_ns for item in samples))

    def test_refuses_an_unexpected_queued_frame(self):
        with ExitStack() as stack:
            sender, receiver = self.sockets(stack)
            sender.send(b"unexpected calibration datagram")
            with self.assertRaisesRegex(QualificationError, "queued frame"):
                observe_case(sender.fileno(), receiver.fileno(), CALIBRATION_CASES[0], deadline_ns=monotonic_ns() + 5_000_000_000)
