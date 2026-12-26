# SPDX-License-Identifier: GPL-3.0-or-later
"""One anonymous, bounded simulator connection per admitted guest."""

from collections.abc import Callable
from contextlib import ExitStack
from hashlib import sha256
import select
import socket
from struct import Struct
from threading import Barrier, BrokenBarrierError, Event, Thread
from time import monotonic, monotonic_ns

from .application_services import LIMITS, MAX_EXCHANGES, ServicePort
from .controller import Budget
from .virtualization import PreflightError

_FRAME = Struct("!cH")


def _input_pending(stream: socket.socket, timeout_ms: int) -> bool:
    try:
        if hasattr(select, "poll"):
            poll = select.poll()
            poll.register(stream, select.POLLIN)
            return bool(poll.poll(timeout_ms))
        return bool(select.select([stream], [], [], timeout_ms / 1000)[0])
    except (ValueError, OSError) as exc:
        raise PreflightError("Cannot check the private service channel") from exc


def _read(stream: socket.socket, length: int, budget: Budget, *, allow_eof: bool = False) -> bytes:
    data = bytearray()
    while len(data) < length:
        budget.check()
        try:
            part = stream.recv(length - len(data))
        except socket.timeout:
            continue
        if not part:
            if allow_eof and not data:
                return b""
            raise PreflightError("Truncated service frame")
        data.extend(part)
    return bytes(data)


class ServiceChannel:
    """Guest input cannot name another machine or select a different policy."""

    def __init__(self, port: ServicePort, admission: Barrier, session: str, group_digest: str):
        self.port = port
        self.admission = admission
        self.identity = {"service_channels": 1, "session": session, "group_sha256": group_digest}
        self.worker: Thread | None = None
        self._started = Event()
        self._released = Event()
        self._stopped = Event()
        self.complete = False
        self.admitted = False
        self.checkpoint: Callable[[dict], None] | None = None
        self.tls_checkpoint: Callable[[int, dict], None] | None = None
        self.tls_starts: list[dict] = []

    def attach(self, stack: ExitStack) -> socket.socket:
        self.stream, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        stack.enter_context(self.stream)
        stack.enter_context(peer)
        self.stream.settimeout(0.25)
        return peer

    def start(self, budget: Budget) -> None:
        budget.check()
        self.worker = Thread(target=self._serve, args=(budget,))
        self.worker.start()
        if not self._started.wait(timeout=min(15, budget.deadline - monotonic())):
            self.admission.abort()
            budget.check()
            raise PreflightError("Shared service worker failed to start")
        try:
            self.admission.wait(timeout=min(15, budget.deadline - monotonic()))
        except BrokenBarrierError:
            budget.check()
            raise
        budget.check()
        self._require_ready()
        self.admitted = True

    def _require_ready(self) -> None:
        """Refuse first start if the shared collector stopped or a peer withdrew."""
        if (self._stopped.is_set() or self.worker is None or not self.worker.is_alive()
                or self.admission.broken or self._released.is_set() or _input_pending(self.stream, 0)
                or self._stopped.is_set()):
            self.admission.abort()
            raise PreflightError("Shared service channel unavailable before first start")

    def release(self) -> None:
        if not self.admitted:
            raise PreflightError("Service admission has not finished")
        self._require_ready()
        self._released.set()

    def _serve(self, budget: Budget) -> None:
        try:
            self._started.set()
            # Never consume a partial request while the guest should be stopped.
            while not self._released.is_set():
                budget.check()
                if self._stopped.is_set() or (_input_pending(self.stream, 50) and not self._released.is_set()):
                    raise PreflightError("Unexpected service channel activity before first start")
            while header := _read(self.stream, _FRAME.size, budget, allow_eof=True):
                op, size = _FRAME.unpack(header)
                if op not in LIMITS or size > LIMITS[op]:
                    raise PreflightError("Invalid service channel request")
                payload = _read(self.stream, size, budget)
                previous = len(self.port.attempts)
                if self.port.tls is not None and op not in (b"T", b"R"):
                    raise PreflightError("Interleaved service request during TLS")
                if op == b"R" and self.port.tls is None:
                    raise PreflightError("Unexpected service reset")
                if op == b"T" and self.port.tls is None:
                    if not size or previous >= MAX_EXCHANGES:
                        raise PreflightError("Invalid TLS start")
                    # Persist only a fingerprint of the first input frame, before
                    # returning any handshake bytes. It need not be a full ClientHello.
                    start = {"attempt": previous + 1, "started_ns": monotonic_ns(),
                             "frame_bytes": size, "frame_sha256": sha256(payload).hexdigest()}
                    self.tls_starts.append(start)
                    if self.tls_checkpoint:
                        self.tls_checkpoint(len(self.tls_starts), start)
                    budget.check()
                out, reply = self.port.exchange(op, payload)
                if len(reply) > 8192:
                    raise PreflightError("Service reply exceeds channel limit")
                budget.check()
                self.stream.sendall(_FRAME.pack(out, len(reply)) + reply)
                if op == b"R":
                    # The guest closed a TLS stream without a complete request.
                    # End collection with an unresolved start, never a clean EOF.
                    return
                if len(self.port.attempts) != previous:
                    observation = self.port.attempts[-1]
                    if observation["outcome"] == "prepared":
                        observation["outcome"] = "written"
                    observation["finished_ns"] = monotonic_ns()
                    if self.checkpoint:
                        self.checkpoint(observation)
            self.complete = self.port.tls is None
        except (OSError, RuntimeError, ValueError):
            self.complete = False
        finally:
            self._stopped.set()
            self.stream.close()
            if not self._released.is_set():
                self.complete = False
                self.admission.abort()

    def finish(self, *, resumed: bool = False) -> dict:
        if not self._released.is_set():
            self._stopped.set()
        if self.worker is not None and self.worker.ident is not None:
            self.worker.join(timeout=1)
            if self.worker.is_alive():
                self.stream.close()
                # A checkpoint may still be syncing through the run directory
                # descriptor. Hold its lease until the final writer has stopped.
                self.worker.join()
                self.complete = False
        # A quiet EOF can also follow a refused or unacknowledged continue.
        self.complete = self.complete and resumed is True
        return {"complete": self.complete, "attempts": list(self.port.attempts),
                **({"tls_starts": list(self.tls_starts)} if self.tls_starts else {})}
