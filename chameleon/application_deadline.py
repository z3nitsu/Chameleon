# SPDX-License-Identifier: GPL-3.0-or-later
"""Supervise Linux recovery I/O without waiting indefinitely for a blocked syscall."""

from collections.abc import Callable
import ctypes
import json
import os
import select
import signal
import socket
import sys
from time import monotonic

from .config import ConfigurationError

DEFAULT_TIMEOUT = 120
DEFAULT_SOURCE_TIMEOUT = 10
_MAX_MESSAGE = 512 * 1024
_CHUNK = 32 * 1024
_PENDING: set[int] = set()
Grant = Callable[[], None]
Operation = Callable[[Grant], dict]


class RecoveryTimeout(ConfigurationError):
    """The deadline expired. A worker may still hold storage leases."""

    def __init__(self, message: str, *, cleanup_pending: bool = False):
        super().__init__(message)
        self.cleanup_pending = cleanup_pending


class ReadTimeout(RecoveryTimeout):
    """The worker never received permission to write."""


class WriteTimeout(RecoveryTimeout):
    """A write was authorized and final publication is uncertain."""


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _child(channel: socket.socket, parent: int, action: Operation) -> None:
    """Only the private control socket can authorize the single publication phase."""
    prctl = ctypes.CDLL(None).prctl
    if prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent:
        os._exit(1)
    # A stuck process must not keep the caller's output pipes or leases open.
    null = os.open(os.devnull, os.O_RDWR)
    for fd in range(3):
        os.dup2(null, fd)
    for fd in map(int, os.listdir("/proc/self/fd")):
        if fd > 2 and fd != channel.fileno():
            try:
                os.close(fd)
            except OSError:
                pass  # The descriptor used by listdir has already closed.

    def grant() -> None:
        channel.sendall(b"ready")
        if channel.recv(16) != b"write" or os.getppid() != parent:
            os._exit(1)

    try:
        reply = b"+" + json.dumps(action(grant), separators=(",", ":")).encode()
    except ConfigurationError as exc:
        reply = b"-" + str(exc).encode()[:1024]
    except KeyboardInterrupt:
        reply = b"interrupt"
    if len(reply) > _MAX_MESSAGE:
        os._exit(1)
    # Keep packets below the socket send buffer even for a full inventory.
    while len(reply) > _CHUNK:
        if channel.send(b"more" + reply[:_CHUNK]) != _CHUNK + 4:
            os._exit(1)
        reply = reply[_CHUNK:]
    if channel.send(reply) != len(reply):
        os._exit(1)
    os._exit(0)


def _receive(channel: socket.socket, deadline: float) -> bytes:
    message = bytearray()
    while len(message) < _MAX_MESSAGE:
        channel.settimeout(_remaining(deadline))
        packet = channel.recv(_CHUNK + 5)
        if len(packet) == _CHUNK + 4 and packet.startswith(b"more"):
            message.extend(packet[4:])
        elif packet and len(packet) <= _CHUNK:
            return bytes(message) + packet
        else:
            break
    raise ConfigurationError("Incomplete recovery worker response. Verify storage before retrying")


def _reap(pid: int) -> bool:
    try:
        done, status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        _PENDING.discard(pid)
        return False
    if done:
        _PENDING.discard(pid)
        return status == 0
    return False


def _stop(pid: int, descriptor: int, deadline: float) -> None:
    # SIGKILL may remain pending in uninterruptible I/O. Never join such a task.
    _PENDING.add(pid)
    try:
        if descriptor >= 0:
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            poll = select.poll()
            poll.register(descriptor, select.POLLIN)
            poll.poll(max(0, min(30, int((deadline - monotonic()) * 1000))))
        else:
            os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        _reap(pid)


class Deadline:
    """Share an absolute monotonic deadline across metadata, reads and publication."""

    def __init__(self, timeout: int, source_timeout: int):
        if not all(type(value) is int and 1 <= value <= 3600 for value in (timeout, source_timeout)):
            raise ConfigurationError("Recovery timeouts must be whole seconds from 1 to 3600")
        self.end = monotonic() + timeout
        self.source_timeout = source_timeout
        self.timed_out: list[int] = []
        if (sys.platform != "linux" or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal")
                or len(os.listdir("/proc/self/task")) != 1 or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
            raise ConfigurationError("Use a single-threaded Linux recovery command with pidfd support")

    @property
    def expired(self) -> bool:
        return monotonic() >= self.end

    def report(self, result: dict) -> dict:
        if self.timed_out:
            result["timed_out_sources"] = self.timed_out
        for pid in tuple(_PENDING):
            _reap(pid)
        if _PENDING:
            result["cleanup_pending"] = True
        return result

    def run(self, action: Operation, *, writable: bool = False, limit_writes: bool = False) -> dict:
        for pid in tuple(_PENDING):
            _reap(pid)
        if len(_PENDING) >= 32:
            raise ConfigurationError("Too many blocked recovery workers. Isolate and recover the affected storage")
        start = monotonic()
        if start >= self.end:
            raise RecoveryTimeout("Recovery operation timed out")
        cutoff = min(start + self.source_timeout, self.end)
        parent = os.getpid()
        channel, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with channel, worker:
            if min(channel.fileno(), worker.fileno()) < 3:
                raise ConfigurationError("Recovery supervision requires standard descriptors")
            pid = os.fork()
            if not pid:
                try:
                    channel.close()
                    _child(worker, parent, action)
                finally:
                    os._exit(1)
            descriptor = -1
            granted = finished = False
            try:
                worker.close()
                descriptor = os.pidfd_open(pid)
                reply = _receive(channel, cutoff)
                if writable and reply == b"ready":
                    channel.settimeout(_remaining(cutoff))
                    granted = True
                    channel.sendall(b"write")
                    if not limit_writes:
                        cutoff = self.end
                    reply = _receive(channel, cutoff)
                poll = select.poll()
                poll.register(descriptor, select.POLLIN)
                if not poll.poll(int(_remaining(cutoff) * 1000) + 1):
                    raise TimeoutError
                finished = True
                if not _reap(pid):
                    raise ConfigurationError("Recovery worker failed. Verify storage before retrying")
                _remaining(cutoff)
                if reply == b"interrupt":
                    raise KeyboardInterrupt
                if not reply.startswith((b"+", b"-")) or len(reply) > _MAX_MESSAGE:
                    raise ConfigurationError("Invalid recovery worker response")
                if reply.startswith(b"+"):
                    try:
                        result = json.loads(reply[1:])
                    except (ValueError, RecursionError):
                        raise ConfigurationError("Invalid recovery worker response") from None
                    if not isinstance(result, dict):
                        raise ConfigurationError("Invalid recovery worker response")
                    return result
            except TimeoutError as exc:
                if not finished:
                    # Check for exit once without blocking on a stalled filesystem.
                    finished = True
                    _stop(pid, descriptor, self.end)
                pending = pid in _PENDING
                if granted:
                    raise WriteTimeout("Recovery timed out after write authorization. Publication is unconfirmed. "
                                       "Inspect storage before retrying", cleanup_pending=pending) from exc
                if monotonic() >= self.end:
                    raise RecoveryTimeout("Recovery operation timed out before publication",
                                          cleanup_pending=pending) from exc
                raise ReadTimeout("Recovery source timed out", cleanup_pending=pending) from exc
            except (ConfigurationError, OSError) as exc:
                if granted:
                    raise ConfigurationError("Recovery worker response lost after write authorization. "
                                             "Publication is unconfirmed. Preserve the destination and "
                                             "verify storage before retrying") from exc
                raise
            else:
                # A complete error from a cleanly exited worker retains its operation-specific guidance.
                raise ConfigurationError(reply[1:].decode(errors="replace"))
            finally:
                try:
                    if not finished:
                        _stop(pid, descriptor, self.end)
                finally:
                    if descriptor >= 0:
                        os.close(descriptor)


def recover_one(operation: Callable[[], dict], *, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Supervise a single journal or shared session, including its first storage lookup."""
    def reconcile(grant: Grant) -> dict:
        grant()
        return operation()

    try:
        budget = Deadline(timeout, timeout)
        return budget.report(budget.run(reconcile, writable=True))
    except OSError as exc:
        raise ConfigurationError("Recovery supervision failed. Verify storage before retrying") from exc
