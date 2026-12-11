# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded Ethernet message framing over an owned Unix stream socket."""

import select
import socket
from collections.abc import Iterator
from contextlib import contextmanager
from math import ceil, isfinite
from struct import Struct
from threading import Lock
from time import monotonic, sleep
from typing import Self

from .network_frames import ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES

_LENGTH = Struct("!I")
_POLL = getattr(select, "poll", None)
_MAX_POLL_MS = (1 << 31) - 1
_RETRY_SECONDS = 0.001


class EthernetFrameStreamError(OSError):
    """Framing, channel, or I/O validation failed."""


def _remaining(deadline: float) -> float:
    if type(deadline) not in (int, float) or not isfinite(deadline):
        raise EthernetFrameStreamError("QEMU stream requires a finite monotonic deadline")
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("QEMU stream deadline expired")
    return remaining


def _poll_ready(poll, channel: socket.socket, deadline: float, *, writing: bool) -> bool:
    poll.register(channel, select.POLLOUT if writing else select.POLLIN)
    while True:
        remaining = _remaining(deadline)
        bounded = min(remaining, _MAX_POLL_MS / 1000)
        events = poll.poll(min(ceil(bounded * 1000), _MAX_POLL_MS))
        if events:
            if any(flags & select.POLLNVAL for _, flags in events):
                raise EthernetFrameStreamError("QEMU socket readiness could not be checked")
            return True
        if bounded == remaining:
            return False


class EthernetFrameStream:
    """Take ownership of a connected Unix stream carrying bounded Ethernet frames.

    The caller must establish the peer attachment before passing ownership.
    On validation failure, construction leaves ownership with the caller.
    Duplex mode allows one reader and serializes writers independently. It
    requires exclusive ownership and sets the socket nonblocking at entry.
    A duplex owner may keep writes open after a clean read EOF and retire the
    socket itself once its remaining writers have finished.
    """

    def __init__(self, channel: socket.socket, *, duplex: bool = False, keep_write_on_eof: bool = False) -> None:
        if type(duplex) is not bool:
            raise EthernetFrameStreamError("QEMU frame stream requires an explicit boolean duplex setting")
        if type(keep_write_on_eof) is not bool or (keep_write_on_eof and not duplex):
            raise EthernetFrameStreamError("Keeping writes open on read EOF requires a duplex frame stream")
        if not isinstance(channel, socket.socket) or channel.family != getattr(socket, "AF_UNIX", None):
            raise EthernetFrameStreamError("QEMU framing requires a connected AF_UNIX stream")
        try:
            stream = channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
            unix_names = isinstance(channel.getsockname(), (bytes, str)) and isinstance(channel.getpeername(), (bytes, str))
        except OSError as exc:
            raise EthernetFrameStreamError("QEMU framing requires a connected AF_UNIX stream") from exc
        if not stream or not unix_names:
            raise EthernetFrameStreamError("QEMU framing requires a connected AF_UNIX stream")
        self._duplex = duplex
        self._keep_write_on_eof = keep_write_on_eof
        self._state = Lock()
        self._reader = Lock()
        self._writer = Lock() if duplex else self._reader
        if duplex:
            previous_timeout = channel.gettimeout()
            try:
                channel.setblocking(False)
            except OSError as exc:
                try:
                    if channel.gettimeout() != previous_timeout:
                        channel.settimeout(previous_timeout)
                except OSError:
                    pass
                raise EthernetFrameStreamError("QEMU frame stream could not configure its private socket") from exc
        self._channel: socket.socket | None = channel

    def __enter__(self) -> Self:
        self._require_channel()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        with self._state:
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
            raise EthernetFrameStreamError("QEMU frame stream is closed")
        return channel

    @contextmanager
    def _operation(self, deadline: float, *, writing: bool = False) -> Iterator[socket.socket]:
        lock = self._writer if writing else self._reader
        if self._duplex and writing:
            try:
                acquired = lock.acquire(timeout=_remaining(deadline))
            except OverflowError as exc:
                raise EthernetFrameStreamError("QEMU stream deadline exceeds the supported wait") from exc
            if not acquired:
                raise TimeoutError("QEMU stream deadline expired waiting for the writer")
        elif not lock.acquire(blocking=False):
            raise EthernetFrameStreamError("QEMU frame stream already has an active operation")
        try:
            yield self._require_channel()
        except (OSError, OverflowError) as exc:
            try:
                self.close()
            except OSError:
                # Preserve the triggering failure after releasing ownership.
                pass
            if isinstance(exc, (EthernetFrameStreamError, TimeoutError)):
                raise
            raise EthernetFrameStreamError("QEMU frame stream I/O failed") from exc
        finally:
            lock.release()

    def _wait_ready(self, channel: socket.socket, deadline: float, *, writing: bool = False) -> None:
        try:
            if _POLL is None:
                readers, writers = ((), (channel,)) if writing else ((channel,), ())
                readable, writable, _ = select.select(readers, writers, (), _remaining(deadline))
                ready = bool(readable or writable)
            else:
                ready = _poll_ready(_POLL(), channel, deadline, writing=writing)
        except ValueError as exc:
            # Revocation can close the socket before select extracts its fd.
            self._require_channel()
            raise EthernetFrameStreamError("QEMU socket readiness could not be checked") from exc
        self._require_channel()
        if not ready:
            raise TimeoutError("QEMU stream deadline expired")

    def _read_exact(self, channel: socket.socket, size: int, deadline: float) -> bytes:
        data = bytearray()
        while len(data) < size:
            if self._duplex:
                self._wait_ready(channel, deadline)
                try:
                    with self._state:
                        _remaining(deadline)
                        chunk = self._require_channel().recv(size - len(data))
                except BlockingIOError:
                    sleep(min(_remaining(deadline), _RETRY_SECONDS))
                    continue
            else:
                channel.settimeout(_remaining(deadline))
                chunk = channel.recv(size - len(data))
            if not chunk:
                break
            data.extend(chunk)
        _remaining(deadline)
        return bytes(data)

    def _write_duplex(self, channel: socket.socket, record: bytes, deadline: float) -> None:
        remaining = memoryview(record)
        while remaining:
            self._wait_ready(channel, deadline, writing=True)
            try:
                with self._state:
                    _remaining(deadline)
                    sent = self._require_channel().send(remaining)
            except BlockingIOError:
                sleep(min(_remaining(deadline), _RETRY_SECONDS))
                continue
            if sent <= 0:
                raise EthernetFrameStreamError("QEMU socket stopped accepting the Ethernet frame")
            remaining = remaining[sent:]

    def read_frame(self, *, deadline: float) -> bytes | None:
        """Read one frame or return None on EOF, closing unless the owner opted to keep writes open."""
        with self._operation(deadline) as channel:
            prefix = self._read_exact(channel, _LENGTH.size, deadline)
            self._require_channel()
            if not prefix:
                if not self._keep_write_on_eof:
                    self.close()
                return None
            if len(prefix) != _LENGTH.size:
                raise EthernetFrameStreamError("QEMU frame stream ended within a frame length")
            size, = _LENGTH.unpack(prefix)
            if not ETHERNET_HEADER_BYTES <= size <= MAX_ETHERNET_FRAME_BYTES:
                raise EthernetFrameStreamError("QEMU Ethernet frame length is outside the reviewed bounds")
            frame = self._read_exact(channel, size, deadline)
            self._require_channel()
            if len(frame) != size:
                raise EthernetFrameStreamError("QEMU frame stream ended within an Ethernet frame")
            return frame

    def write_frame(self, frame: bytes, *, deadline: float) -> None:
        """Write one complete frame within the supplied monotonic deadline."""
        with self._operation(deadline, writing=True) as channel:
            if type(frame) is not bytes or not ETHERNET_HEADER_BYTES <= len(frame) <= MAX_ETHERNET_FRAME_BYTES:
                raise EthernetFrameStreamError("QEMU Ethernet frame length or type is outside the reviewed bounds")
            record = _LENGTH.pack(len(frame)) + frame
            if self._duplex:
                self._write_duplex(channel, record, deadline)
            else:
                channel.settimeout(_remaining(deadline))
                # sendall applies the timeout to the complete record.
                channel.sendall(record)
            _remaining(deadline)
            self._require_channel()
