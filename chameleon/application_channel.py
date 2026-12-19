# SPDX-License-Identifier: GPL-3.0-or-later
"""One anonymous, bounded simulator connection per admitted guest."""

from collections.abc import Callable
from contextlib import ExitStack
from hashlib import sha256
import socket
from struct import Struct
from threading import Barrier, BrokenBarrierError, Thread
from time import monotonic, monotonic_ns

from .application_services import LIMITS, MAX_EXCHANGES, ServicePort
from .controller import Budget
from .virtualization import PreflightError

_FRAME = Struct("!cH")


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
        try:
            self.admission.wait(timeout=min(15, budget.deadline - monotonic()))
        except BrokenBarrierError:
            budget.check()
            raise
        self.admitted = True
        budget.check()

    def _serve(self, budget: Budget) -> None:
        try:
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
            self.stream.close()

    def finish(self) -> dict:
        if self.worker is not None and self.worker.ident is not None:
            self.worker.join(timeout=1)
            if self.worker.is_alive():
                self.stream.close()
                # A checkpoint may still be syncing through the run directory
                # descriptor. Hold its lease until the final writer has stopped.
                self.worker.join()
                self.complete = False
        return {"complete": self.complete, "attempts": list(self.port.attempts),
                **({"tls_starts": list(self.tls_starts)} if self.tls_starts else {})}
