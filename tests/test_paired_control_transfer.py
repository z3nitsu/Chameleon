# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise real descriptor I/O on private datagrams with scripted TAP peers."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from select import select
import socket
import sys
from time import monotonic, monotonic_ns
import unittest

from chameleon.config import ConfigurationError
from chameleon.controller import Budget
from chameleon.link_control_evidence import QUIET_WINDOW_NS
from chameleon.paired_link_controls import enrolled_controls
from test_paired_link_qualification_console import TOPOLOGY

if sys.platform == "linux":
    from chameleon.paired_control_session import _transfer


_SIZES = (10, 12)
_HOST_MACS = {"bridge": "02:00:00:00:90:01", "analysis": "02:00:00:00:90:02", "simulator": "02:00:00:00:90:03"}
_CONTROLS = tuple(enrolled_controls(TOPOLOGY, _HOST_MACS, role) for role in ("analysis", "simulator"))


@contextmanager
def _ports():
    with ExitStack() as stack:
        taps, peers = [], []
        for _ in range(2):
            tap, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            stack.enter_context(tap)
            stack.enter_context(peer)
            tap.setblocking(False)
            peer.settimeout(3)
            taps.append(tap.fileno())
            peers.append(peer)
        yield tuple(taps), tuple(peers)


@unittest.skipUnless(sys.platform == "linux", "requires Linux descriptors and private datagrams")
class PairedControlTransferTests(unittest.TestCase):
    def exercise(self, sender, control, *, sizes=_SIZES, response=None, reflect=False):
        with _ports() as (taps, peers), ThreadPoolExecutor(max_workers=1) as worker:
            def relay():
                self.assertEqual(peers[sender].recv(2048), bytes(sizes[sender]) + control.frame)
                if response is not None:
                    target = sender if reflect else 1 - sender
                    self.assertEqual(peers[target].send(response), len(response))

            task = worker.submit(relay)
            before = monotonic_ns()
            try:
                start, sent, end, received = _transfer(
                    taps, sizes, sender, control, Budget("transfer", monotonic() + 4),
                )
            finally:
                task.result(timeout=4)
            self.assertTrue(before <= start < sent < end <= monotonic_ns())
            self.assertEqual(select(taps + peers, [], [], 0)[0], [])
            return end - sent, received

    def test_each_direction_uses_its_own_virtio_header_width(self):
        for sender, controls in enumerate(_CONTROLS):
            for flags, control in ((0, controls[0]), (2, controls[-1])):
                with self.subTest(sender=sender, flags=flags):
                    header = bytes([flags]) + bytes(_SIZES[1 - sender] - 1)
                    _, received = self.exercise(sender, control, response=header + control.frame)
                    self.assertEqual(received, control.frame.hex())

    def test_extended_headers_preserve_frame_boundaries_and_refuse_metadata(self):
        for sizes in ((10, 24), (20, 12), (24, 20)):
            for sender, controls in enumerate(_CONTROLS):
                with self.subTest(sizes=sizes, sender=sender):
                    control = controls[0]
                    width = sizes[1 - sender]
                    response = bytes(width) + control.frame
                    _, received = self.exercise(sender, control, sizes=sizes, response=response)
                    self.assertEqual(received, control.frame.hex())
                    for offset in range(12, width):
                        changed = bytearray(response)
                        changed[offset] = 1
                        with self.assertRaises(ConfigurationError):
                            self.exercise(sender, control, sizes=sizes, response=changed)

    def test_denied_frame_requires_a_full_quiet_window_after_send(self):
        elapsed, received = self.exercise(1, _CONTROLS[1][1])
        self.assertIsNone(received)
        self.assertGreaterEqual(elapsed, QUIET_WINDOW_NS)

    def test_silence_on_a_permitted_frame_is_a_failure(self):
        with self.assertRaises(ConfigurationError):
            self.exercise(0, _CONTROLS[0][0])

    def test_refuses_a_reflection_or_a_delivered_negative_control(self):
        for control, reflect in ((_CONTROLS[0][0], True), (_CONTROLS[0][1], True), (_CONTROLS[0][1], False)):
            with self.subTest(control=control.name, reflect=reflect), self.assertRaises(ConfigurationError):
                response = bytes(_SIZES[0 if reflect else 1]) + control.frame
                self.exercise(0, control, response=response, reflect=reflect)

    def test_refuses_bad_virtio_headers_and_changed_or_truncated_frames(self):
        control = _CONTROLS[0][0]
        frame = control.frame
        header = bytes(_SIZES[1])
        cases = {
            "checksum required": b"\x01" + header[1:] + frame,
            "unknown flags": b"\x80" + header[1:] + frame,
            "segmentation": b"\x00\x01" + header[2:] + frame,
            "nonzero extension": header[:-1] + b"\x01" + frame,
            "sender header size": bytes(_SIZES[0]) + frame,
            "short header": header[:-1],
            "short frame": header + frame[:-1],
            "other control": header + _CONTROLS[0][-1].frame,
            "trailing bytes": header + frame + b"\0",
        }
        for label, response in cases.items():
            with self.subTest(label=label), self.assertRaises(ConfigurationError):
                self.exercise(0, control, response=response)

    def test_preexisting_traffic_on_either_port_blocks_the_write(self):
        control = _CONTROLS[0][0]
        for index in (0, 1):
            with self.subTest(index=index), _ports() as (taps, peers):
                peers[index].send(bytes(_SIZES[index]) + control.frame)
                with self.assertRaises(ConfigurationError):
                    _transfer(taps, _SIZES, 0, control, Budget("transfer", monotonic() + 4))
                self.assertEqual(select(peers, [], [], 0)[0], [])

    def test_expired_budget_blocks_the_write(self):
        with _ports() as (taps, peers):
            with self.assertRaises(TimeoutError):
                _transfer(taps, _SIZES, 1, _CONTROLS[1][0], Budget("transfer", monotonic() - 1))
            self.assertEqual(select(peers, [], [], 0)[0], [])

    def test_deadline_before_the_end_of_a_quiet_window_cannot_prove_a_denial(self):
        with _ports() as (taps, _):
            with self.assertRaises((ConfigurationError, TimeoutError)):
                _transfer(taps, _SIZES, 0, _CONTROLS[0][1], Budget("transfer", monotonic() + 0.05))
