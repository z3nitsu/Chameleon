# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import os
import socket
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.qemu_stream_network import QemuFrameStream, QemuFrameStreamError

_MIN_FRAME = bytes(range(14))
_MAX_FRAME = b"\xA5" * 1514


def _encoded(frame: bytes) -> bytes:
    return len(frame).to_bytes(4, "big") + frame


class QemuFrameStreamTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))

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
            with patch("chameleon.qemu_stream_network.monotonic", side_effect=[1, 2, 3, 4, 5, 6]):
                self.assertEqual(stream.read_frame(deadline=10), _MIN_FRAME)
            self.assertEqual([call.args[0] for call in channel.recv.call_args_list], [4, 3, 14, 12])
            self.assertEqual([call.args[0] for call in channel.settimeout.call_args_list], [9, 8, 6, 5])
        channel.close.assert_called_once_with()

    def test_expires_after_partial_header_and_closes_without_further_io(self):
        channel = self._channel()
        channel.recv.return_value = b"\0"
        stream = QemuFrameStream(channel)
        with patch("chameleon.qemu_stream_network.monotonic", side_effect=[1, 3]):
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
            with patch("chameleon.qemu_stream_network.monotonic", side_effect=[10.5, 11.0]):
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


class NativeQemuFrameStreamTests(unittest.TestCase):
    def _stream_pair(self):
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
        return self.enterContext(QemuFrameStream(channel)), channel, peer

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
