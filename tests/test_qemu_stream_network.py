# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import os
import select
import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.ethernet_stream import EthernetFrameStream, EthernetFrameStreamError
from chameleon.qemu_stream_network import QemuFrameStream, QemuFrameStreamError

_MIN_FRAME = bytes(range(14))
_MAX_FRAME = b"\xA5" * 1514


def _encoded(frame: bytes) -> bytes:
    return len(frame).to_bytes(4, "big") + frame


class QemuFrameStreamTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        self.enterContext(patch("chameleon.ethernet_stream._POLL", None))

    def test_legacy_qemu_names_alias_the_shared_implementation(self):
        self.assertIs(QemuFrameStream, EthernetFrameStream)
        self.assertIs(QemuFrameStreamError, EthernetFrameStreamError)

    def _channel(self):
        channel = Mock(spec=socket.socket)
        channel.family = socket.AF_UNIX
        channel.getsockopt.return_value = socket.SOCK_STREAM
        channel.getsockname.return_value = ""
        channel.getpeername.return_value = "/private/fixture.sock"
        return channel

    def test_requires_connected_unix_stream_and_does_not_consume_rejected_socket(self):
        for defect in ("family", "type", "unconnected", "address"):
            channel = self._channel()
            if defect == "family":
                channel.family = socket.AF_INET
            elif defect == "type":
                channel.getsockopt.return_value = socket.SOCK_DGRAM
            elif defect == "unconnected":
                channel.getpeername.side_effect = OSError(errno.ENOTCONN, "not connected")
            else:
                channel.getpeername.return_value = ("127.0.0.1", 80)
            with self.subTest(defect=defect), self.assertRaisesRegex(QemuFrameStreamError, "connected AF_UNIX"):
                QemuFrameStream(channel)
            channel.close.assert_not_called()
        with self.assertRaises(QemuFrameStreamError):
            QemuFrameStream(object())

    def test_uses_remaining_deadline_across_fragmented_header_and_payload(self):
        channel = self._channel()
        channel.recv.side_effect = [b"\0", b"\0\0\x0E", _MIN_FRAME[:2], _MIN_FRAME[2:]]
        with QemuFrameStream(channel) as stream:
            with patch("chameleon.ethernet_stream.monotonic", side_effect=[1, 2, 3, 4, 5, 6]):
                self.assertEqual(stream.read_frame(deadline=10), _MIN_FRAME)
            self.assertEqual([call.args[0] for call in channel.recv.call_args_list], [4, 3, 14, 12])
            self.assertEqual([call.args[0] for call in channel.settimeout.call_args_list], [9, 8, 6, 5])
        channel.close.assert_called_once_with()

    def test_expires_after_partial_header_and_closes_without_further_io(self):
        channel = self._channel()
        channel.recv.return_value = b"\0"
        stream = QemuFrameStream(channel)
        with patch("chameleon.ethernet_stream.monotonic", side_effect=[1, 3]):
            with self.assertRaises(TimeoutError):
                stream.read_frame(deadline=2)
        channel.recv.assert_called_once_with(4)
        channel.close.assert_called_once_with()
        with self.assertRaisesRegex(QemuFrameStreamError, "closed"):
            stream.read_frame(deadline=monotonic() + 1)

    def test_competing_read_or_write_leaves_active_operation_and_channel_untouched(self):
        channel = self._channel()
        with QemuFrameStream(channel) as stream:
            deadline = monotonic() + 1

            def read(size):
                with self.assertRaisesRegex(QemuFrameStreamError, "already has an active operation"):
                    stream.read_frame(deadline=deadline)
                with self.assertRaisesRegex(QemuFrameStreamError, "already has an active operation"):
                    stream.write_frame(_MIN_FRAME, deadline=deadline)
                channel.close.assert_not_called()
                return b"\x00\x00\x00\x0E" if size == 4 else _MIN_FRAME

            channel.recv.side_effect = read
            self.assertEqual(stream.read_frame(deadline=deadline), _MIN_FRAME)
            channel.sendall.assert_not_called()
        channel.close.assert_called_once_with()

    def test_revocation_wakes_io_without_reporting_clean_peer_eof(self):
        channel = self._channel()
        with QemuFrameStream(channel) as stream:
            def revoked(_):
                stream.close()
                return b""

            channel.recv.side_effect = revoked
            with self.assertRaisesRegex(QemuFrameStreamError, "closed"):
                stream.read_frame(deadline=monotonic() + 1)
            channel.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        channel.close.assert_called_once_with()

    def test_rejects_invalid_lengths_without_resynchronizing(self):
        for length in (0, 13, 1515, 0xFFFFFFFF):
            channel = self._channel()
            channel.recv.side_effect = [length.to_bytes(4, "big"), _encoded(_MIN_FRAME)]
            with self.subTest(length=length), self.assertRaisesRegex(QemuFrameStreamError, "length is outside"):
                QemuFrameStream(channel).read_frame(deadline=monotonic() + 1)
            channel.recv.assert_called_once_with(4)
            channel.close.assert_called_once_with()

    def test_distinguishes_clean_eof_from_short_length_or_short_frame(self):
        clean = self._channel()
        clean.recv.return_value = b""
        stream = QemuFrameStream(clean)
        self.assertIsNone(stream.read_frame(deadline=monotonic() + 1))
        stream.close()
        clean.close.assert_called_once_with()
        for parts, diagnostic in (
            ([b"\0", b""], "within a frame length"),
            ([b"\x00\x00\x00\x0E", _MIN_FRAME[:-1], b""], "within an Ethernet frame"),
        ):
            broken = self._channel()
            broken.recv.side_effect = parts
            with self.subTest(parts=parts), self.assertRaisesRegex(QemuFrameStreamError, diagnostic):
                QemuFrameStream(broken).read_frame(deadline=monotonic() + 1)
            broken.close.assert_called_once_with()

    def test_write_uses_one_bounded_network_order_record(self):
        channel = self._channel()
        with QemuFrameStream(channel) as stream:
            with patch("chameleon.ethernet_stream.monotonic", side_effect=[10.5, 11.0]):
                stream.write_frame(_MAX_FRAME, deadline=11.5)
            channel.settimeout.assert_called_once_with(1.0)
            channel.sendall.assert_called_once_with(b"\x00\x00\x05\xEA" + _MAX_FRAME)

    def test_nonfinite_or_unrepresentable_deadlines_never_attempt_stream_io(self):
        for deadline in (False, None, float("inf"), float("nan"), 10**400):
            channel = self._channel()
            with self.subTest(deadline=deadline), self.assertRaises(QemuFrameStreamError):
                QemuFrameStream(channel).write_frame(_MIN_FRAME, deadline=deadline)
            channel.close.assert_called_once_with()
            channel.sendall.assert_not_called()

    def test_outbound_malformed_frame_closes_without_sending(self):
        for frame in (bytes(13), bytes(1515), bytearray(_MIN_FRAME)):
            channel = self._channel()
            with self.subTest(size=len(frame)), self.assertRaisesRegex(QemuFrameStreamError, "length or type"):
                QemuFrameStream(channel).write_frame(frame, deadline=monotonic() + 1)
            channel.sendall.assert_not_called()
            channel.close.assert_called_once_with()

    def test_read_and_write_failures_drop_the_owned_channel(self):
        for error in (ConnectionResetError("reset"), TimeoutError("expired")):
            for action in ("read", "write"):
                channel = self._channel()
                channel.recv.side_effect = channel.sendall.side_effect = error
                with self.subTest(error=error, action=action), QemuFrameStream(channel) as stream:
                    expected = TimeoutError if isinstance(error, TimeoutError) else QemuFrameStreamError
                    with self.assertRaises(expected) as raised:
                        if action == "read":
                            stream.read_frame(deadline=monotonic() + 1)
                        else:
                            stream.write_frame(_MIN_FRAME, deadline=monotonic() + 1)
                    if expected is QemuFrameStreamError:
                        self.assertIs(raised.exception.__cause__, error)
                channel.close.assert_called_once_with()

    def test_duplex_configuration_failure_keeps_the_caller_socket(self):
        channel = self._channel()
        channel.gettimeout.side_effect = [0.25, 0.0]
        channel.setblocking.side_effect = OSError(errno.EBADF, "unavailable")
        with self.assertRaisesRegex(QemuFrameStreamError, "configure"):
            QemuFrameStream(channel, duplex=True)
        channel.setblocking.assert_called_once_with(False)
        channel.settimeout.assert_called_once_with(0.25)
        channel.shutdown.assert_not_called()
        channel.close.assert_not_called()
        with self.assertRaisesRegex(QemuFrameStreamError, "boolean"):
            QemuFrameStream(channel, duplex=1)
        channel.setblocking.assert_called_once_with(False)

    def test_duplex_can_write_to_a_socket_with_an_active_reader(self):
        channel = self._channel()
        channel.recv.side_effect = [_encoded(_MIN_FRAME)[:4], _MIN_FRAME]
        channel.send.return_value = len(_encoded(_MAX_FRAME))
        reading, continue_read = Event(), Event()

        def ready(readers, writers, _errors, timeout):
            if readers:
                reading.set()
                if not continue_read.wait(timeout):
                    return (), (), ()
            return readers, writers, ()

        deadline = monotonic() + 2
        with QemuFrameStream(channel, duplex=True) as stream, ThreadPoolExecutor(max_workers=1) as worker:
            with patch("chameleon.ethernet_stream.select.select", side_effect=ready):
                inbound = worker.submit(stream.read_frame, deadline=deadline)
                try:
                    self.assertTrue(reading.wait(1))
                    with self.assertRaisesRegex(QemuFrameStreamError, "active operation"):
                        stream.read_frame(deadline=deadline)
                    stream.write_frame(_MAX_FRAME, deadline=deadline)
                    self.assertFalse(inbound.done())
                    channel.send.assert_called_once_with(_encoded(_MAX_FRAME))
                finally:
                    continue_read.set()
                self.assertEqual(inbound.result(timeout=2), _MIN_FRAME)
        channel.setblocking.assert_called_once_with(False)
        channel.settimeout.assert_not_called()
        channel.sendall.assert_not_called()
        channel.close.assert_called_once_with()

    def test_duplex_writers_wait_without_interleaving_and_lock_timeout_does_not_retire(self):
        channel = self._channel()
        blocking, continue_first = Event(), Event()
        sent = bytearray()

        def ready(readers, writers, _errors, timeout):
            if len(sent) == 3:
                blocking.set()
                if not continue_first.wait(timeout):
                    return (), (), ()
            return readers, writers, ()

        def send(data):
            count = 3 if not sent else len(data)
            sent.extend(data[:count])
            return count

        channel.send.side_effect = send
        deadline = monotonic() + 2
        with QemuFrameStream(channel, duplex=True) as stream, ThreadPoolExecutor(max_workers=2) as worker:
            with patch("chameleon.ethernet_stream.select.select", side_effect=ready):
                first = worker.submit(stream.write_frame, _MIN_FRAME, deadline=deadline)
                try:
                    self.assertTrue(blocking.wait(1))
                    with self.assertRaisesRegex(TimeoutError, "waiting for the writer"):
                        stream.write_frame(_MIN_FRAME, deadline=monotonic() + 0.02)
                    for unusable_deadline in (float("inf"), 1e300, 10**400):
                        with self.subTest(deadline=unusable_deadline), self.assertRaises(QemuFrameStreamError):
                            stream.write_frame(_MIN_FRAME, deadline=unusable_deadline)
                    channel.shutdown.assert_not_called()
                    channel.send.assert_called_once()
                    second = worker.submit(stream.write_frame, _MAX_FRAME, deadline=deadline)
                finally:
                    continue_first.set()
                first.result(timeout=2)
                second.result(timeout=2)
        self.assertEqual(sent, _encoded(_MIN_FRAME) + _encoded(_MAX_FRAME))
        channel.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        channel.close.assert_called_once_with()

    def test_duplex_rechecks_readiness_on_would_block_and_handles_partial_io(self):
        channel = self._channel()
        channel.recv.side_effect = [BlockingIOError(errno.EAGAIN, "retry"), b"\0", b"\0\0\x0e", _MIN_FRAME]
        channel.send.side_effect = [BlockingIOError(errno.EAGAIN, "retry"), 3, 15]
        with (
            QemuFrameStream(channel, duplex=True) as stream,
            patch("chameleon.ethernet_stream.select.select", side_effect=lambda r, w, e, _t: (r, w, e)) as ready,
            patch("chameleon.ethernet_stream.sleep") as delay,
        ):
            deadline = monotonic() + 1
            self.assertEqual(stream.read_frame(deadline=deadline), _MIN_FRAME)
            stream.write_frame(_MIN_FRAME, deadline=deadline)
        self.assertEqual(ready.call_count, 7)
        self.assertEqual(delay.call_count, 2)
        self.assertEqual([call.args for call in channel.recv.call_args_list], [(4,), (4,), (3,), (14,)])
        self.assertEqual(
            [bytes(call.args[0]) for call in channel.send.call_args_list],
            [_encoded(_MIN_FRAME), _encoded(_MIN_FRAME), _encoded(_MIN_FRAME)[3:]],
        )
        channel.settimeout.assert_not_called()

    def test_duplex_revocation_wakes_both_directions_and_closes_once(self):
        channel = self._channel()
        reading, writing, revoked = Event(), Event(), Event()
        channel.shutdown.side_effect = lambda _how: revoked.set()

        def ready(readers, writers, _errors, timeout):
            (reading if readers else writing).set()
            if not revoked.wait(timeout):
                return (), (), ()
            return readers, writers, ()

        with QemuFrameStream(channel, duplex=True) as stream, ThreadPoolExecutor(max_workers=2) as worker:
            with patch("chameleon.ethernet_stream.select.select", side_effect=ready):
                deadline = monotonic() + 2
                inbound = worker.submit(stream.read_frame, deadline=deadline)
                outbound = worker.submit(stream.write_frame, _MIN_FRAME, deadline=deadline)
                try:
                    self.assertTrue(reading.wait(1))
                    self.assertTrue(writing.wait(1))
                finally:
                    stream.close()
                for pending in (inbound, outbound):
                    with self.assertRaisesRegex(QemuFrameStreamError, "closed"):
                        pending.result(timeout=2)
        channel.recv.assert_not_called()
        channel.send.assert_not_called()
        channel.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        channel.close.assert_called_once_with()

    def test_duplex_preserves_framing_eof_and_zero_write_retirement(self):
        cases = (([b""], None), ([b"\0", b""], "within a frame length"),
                 ([_encoded(_MIN_FRAME)[:4], b""], "within an Ethernet frame"),
                 ([b"\0" * 4], "length is outside"))
        with patch("chameleon.ethernet_stream.select.select", side_effect=lambda r, w, e, _t: (r, w, e)):
            for received, error in cases:
                channel = self._channel()
                channel.recv.side_effect = received
                stream = QemuFrameStream(channel, duplex=True)
                with self.subTest(received=received):
                    if error is None:
                        self.assertIsNone(stream.read_frame(deadline=monotonic() + 1))
                    else:
                        with self.assertRaisesRegex(QemuFrameStreamError, error):
                            stream.read_frame(deadline=monotonic() + 1)
                    channel.close.assert_called_once_with()
            channel = self._channel()
            channel.send.return_value = 0
            stream = QemuFrameStream(channel, duplex=True)
            with self.assertRaisesRegex(QemuFrameStreamError, "stopped accepting"):
                stream.write_frame(_MIN_FRAME, deadline=monotonic() + 1)
            channel.close.assert_called_once_with()

    def test_read_eof_opt_in_requires_duplex_and_keeps_writes_only_on_clean_eof(self):
        channel = self._channel()
        with self.assertRaisesRegex(QemuFrameStreamError, "requires a duplex"):
            QemuFrameStream(channel, keep_write_on_eof=True)
        channel.setblocking.assert_not_called()
        channel.close.assert_not_called()

        channel.recv.return_value = b""
        record = _encoded(_MIN_FRAME)
        channel.send.return_value = len(record)
        with patch("chameleon.ethernet_stream.select.select", side_effect=lambda r, w, e, _t: (r, w, e)):
            with QemuFrameStream(channel, duplex=True, keep_write_on_eof=True) as stream:
                deadline = monotonic() + 1
                self.assertIsNone(stream.read_frame(deadline=deadline))
                channel.close.assert_not_called()
                stream.write_frame(_MIN_FRAME, deadline=deadline)
                channel.send.assert_called_once()
                self.assertEqual(channel.send.call_args.args[0].tobytes(), record)
            channel.close.assert_called_once_with()

            channel = self._channel()
            channel.recv.side_effect = [record[:4], record[4:-1], b""]
            stream = QemuFrameStream(channel, duplex=True, keep_write_on_eof=True)
            with self.assertRaisesRegex(QemuFrameStreamError, "within an Ethernet frame"):
                stream.read_frame(deadline=monotonic() + 1)
            channel.close.assert_called_once_with()


    def test_duplex_poll_supports_high_descriptors_and_bounds_wait_extents(self):
        channel = self._channel()
        channel.fileno.return_value = 5099
        channel.recv.side_effect = [_encoded(_MIN_FRAME)[:4], _MIN_FRAME]
        poll = Mock()
        deadline = 3_000_000.0
        now = 0.0

        def ready(wait_ms):
            nonlocal now
            if wait_ms == 2**31 - 1:
                now = deadline - 0.0006
                return []
            self.assertEqual(wait_ms, 1)
            return [(channel.fileno(), select.POLLIN)]

        poll.poll.side_effect = ready
        with (
            QemuFrameStream(channel, duplex=True) as stream,
            patch("chameleon.ethernet_stream._POLL", return_value=poll),
            patch.object(select, "POLLIN", 1, create=True),
            patch.object(select, "POLLNVAL", 32, create=True),
            patch("chameleon.ethernet_stream.monotonic", side_effect=lambda: now),
            patch("chameleon.ethernet_stream.select.select") as fallback,
        ):
            self.assertEqual(stream.read_frame(deadline=deadline), _MIN_FRAME)
        self.assertEqual([call.args for call in poll.register.call_args_list], [(channel, 1), (channel, 1)])
        self.assertEqual([call.args[0] for call in poll.poll.call_args_list], [2**31 - 1, 1, 1])
        fallback.assert_not_called()


class NativeQemuFrameStreamTests(unittest.TestCase):
    def _stream_pair(self, *, duplex=False):
        if not hasattr(socket, "AF_UNIX"):
            self.skipTest("AF_UNIX is unavailable")
        try:
            if os.name == "nt":
                # Avoid Python's Windows socketpair fallback, which uses IPv4.
                temporary = self.enterContext(TemporaryDirectory(prefix="ch-frame-"))
                address = str(Path(temporary) / "s")
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.settimeout(2)
                    listener.bind(address)
                    listener.listen(1)
                    peer = self.enterContext(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
                    peer.settimeout(2)
                    peer.connect(address)
                    channel, _ = listener.accept()
                    self.enterContext(channel)
            else:
                channel, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                self.enterContext(channel)
                self.enterContext(peer)
        except OSError as exc:
            unsupported = {errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.ENOSYS, errno.EOPNOTSUPP, 10043, 10047}
            if exc.errno in unsupported or (os.name == "nt" and getattr(exc, "winerror", None) == 10013):
                self.skipTest(f"Private AF_UNIX socket unavailable ({exc})")
            raise
        peer.settimeout(2)
        return self.enterContext(QemuFrameStream(channel, duplex=duplex)), channel, peer

    def test_real_unix_stream_passes_coalesced_records_and_observes_clean_eof(self):
        stream, channel, peer = self._stream_pair()
        peer.sendall(_encoded(_MIN_FRAME) + _encoded(_MAX_FRAME))
        self.assertEqual(stream.read_frame(deadline=monotonic() + 2), _MIN_FRAME)
        self.assertEqual(stream.read_frame(deadline=monotonic() + 2), _MAX_FRAME)
        stream.write_frame(_MIN_FRAME, deadline=monotonic() + 2)
        with peer.makefile("rb") as reader:
            self.assertEqual(reader.read(18), _encoded(_MIN_FRAME))
        peer.shutdown(socket.SHUT_WR)
        self.assertIsNone(stream.read_frame(deadline=monotonic() + 2))
        self.assertEqual(channel.fileno(), -1)

    def test_real_unix_socket_times_out_with_partial_payload(self):
        stream, channel, peer = self._stream_pair()
        peer.sendall(_encoded(_MIN_FRAME)[:-1])
        with self.assertRaises(TimeoutError):
            stream.read_frame(deadline=monotonic() + 0.05)
        self.assertEqual(channel.fileno(), -1)

    def test_owned_unix_stream_can_write_while_its_reader_waits(self):
        stream, channel, peer = self._stream_pair(duplex=True)
        selecting = Event()
        wait_ready = stream._wait_ready

        def observe_readiness(channel, deadline, *, writing=False):
            if not writing:
                selecting.set()
            wait_ready(channel, deadline, writing=writing)

        with (
            ThreadPoolExecutor(max_workers=1) as worker,
            patch.object(stream, "_wait_ready", side_effect=observe_readiness),
        ):
            deadline = monotonic() + 2
            inbound = worker.submit(stream.read_frame, deadline=deadline)
            try:
                self.assertTrue(selecting.wait(1))
                stream.write_frame(_MAX_FRAME, deadline=deadline)
                self.assertFalse(inbound.done())
                with peer.makefile("rb") as reader:
                    self.assertEqual(reader.read(len(_encoded(_MAX_FRAME))), _encoded(_MAX_FRAME))
                peer.sendall(_encoded(_MIN_FRAME))
                self.assertEqual(inbound.result(timeout=2), _MIN_FRAME)
                self.assertFalse(channel.getblocking())
            finally:
                stream.close()
