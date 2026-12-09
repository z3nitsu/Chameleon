# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded Ethernet message framing over an enrolled QEMU stream socket."""

import socket
from collections.abc import Iterator
from contextlib import contextmanager
from math import isfinite
from struct import Struct
from threading import Lock
from time import monotonic
from typing import Self

from .network_frames import ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES

_LENGTH = Struct("!I")


class QemuFrameStreamError(OSError):
    """Framing, channel, or I/O validation failed."""


def _remaining(deadline: float) -> float:
    if type(deadline) not in (int, float) or not isfinite(deadline):
        raise QemuFrameStreamError("QEMU stream requires a finite monotonic deadline")
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("QEMU stream deadline expired")
    return remaining


def _read_exact(channel: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        channel.settimeout(_remaining(deadline))
        chunk = channel.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    _remaining(deadline)
    return bytes(data)


class QemuFrameStream:
    """Take ownership of a connected Unix stream for one serialized consumer.

    The caller must establish which QEMU attachment owns the peer separately.
    On validation failure, construction leaves ownership with the caller.
    A successful stream consumes a network-order length followed by one frame.
    """

    def __init__(self, channel: socket.socket) -> None:
        if not isinstance(channel, socket.socket) or channel.family != getattr(socket, "AF_UNIX", None):
            raise QemuFrameStreamError("QEMU framing requires a connected AF_UNIX stream")
        try:
            stream = channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
            unix_names = isinstance(channel.getsockname(), (bytes, str)) and isinstance(channel.getpeername(), (bytes, str))
        except OSError as exc:
            raise QemuFrameStreamError("QEMU framing requires a connected AF_UNIX stream") from exc
        if not stream or not unix_names:
            raise QemuFrameStreamError("QEMU framing requires a connected AF_UNIX stream")
        self._channel: socket.socket | None = channel
        self._active = Lock()

    def __enter__(self) -> Self:
        self._require_channel()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        channel, self._channel = self._channel, None
        if channel is not None:
            try:
                # Wake an operation already waiting for I/O when the owner revokes the channel.
                channel.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            finally:
                channel.close()

    def _require_channel(self) -> socket.socket:
        channel = self._channel
        if channel is None:
            raise QemuFrameStreamError("QEMU frame stream is closed")
        return channel

    @contextmanager
    def _operation(self) -> Iterator[socket.socket]:
        if not self._active.acquire(blocking=False):
            raise QemuFrameStreamError("QEMU frame stream already has an active operation")
        try:
            yield self._require_channel()
        except (OSError, OverflowError) as exc:
            try:
                self.close()
            except OSError:
                # Preserve the triggering failure after releasing ownership.
                pass
            if isinstance(exc, (QemuFrameStreamError, TimeoutError)):
                raise
            raise QemuFrameStreamError("QEMU frame stream I/O failed") from exc
        finally:
            self._active.release()

    def read_frame(self, *, deadline: float) -> bytes | None:
        """Read one frame or close and return None on EOF between frames."""
        with self._operation() as channel:
            prefix = _read_exact(channel, _LENGTH.size, deadline)
            self._require_channel()
            if not prefix:
                self.close()
                return None
            if len(prefix) != _LENGTH.size:
                raise QemuFrameStreamError("QEMU frame stream ended within a frame length")
            size, = _LENGTH.unpack(prefix)
            if not ETHERNET_HEADER_BYTES <= size <= MAX_ETHERNET_FRAME_BYTES:
                raise QemuFrameStreamError("QEMU Ethernet frame length is outside the reviewed bounds")
            frame = _read_exact(channel, size, deadline)
            self._require_channel()
            if len(frame) != size:
                raise QemuFrameStreamError("QEMU frame stream ended within an Ethernet frame")
            return frame

    def write_frame(self, frame: bytes, *, deadline: float) -> None:
        """Write one complete frame within the supplied monotonic deadline."""
        with self._operation() as channel:
            if type(frame) is not bytes or not ETHERNET_HEADER_BYTES <= len(frame) <= MAX_ETHERNET_FRAME_BYTES:
                raise QemuFrameStreamError("QEMU Ethernet frame length or type is outside the reviewed bounds")
            channel.settimeout(_remaining(deadline))
            # socket.sendall applies this timeout to all writes, including partial sends.
            channel.sendall(_LENGTH.pack(len(frame)) + frame)
            _remaining(deadline)
            self._require_channel()
