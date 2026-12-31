# SPDX-License-Identifier: GPL-3.0-or-later
"""One paused Windows inspection over two private, operator-provisioned Linux pipes."""

from hashlib import sha256
from math import ceil
import os
from secrets import token_hex
import select
import signal
import stat
from time import monotonic

from .boot_artifacts import _SHA256
from .config import decode_json_object
from .controller import Budget, ContainmentRejected
from .evidence_manifest import canonical_json
from .host_link_identity import _identity
from .windows_deployment import require_operator
from .windows_installer_files import _check_budget
from .windows_paused_inspection import InspectionPlan
from .windows_restored_files import _validate_claim


_FRAME = 2048
_ERROR = "Windows inspection supervisor exchange could not be verified"


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected(_ERROR)


def _digest(value: object) -> None:
    _require(type(value) is str and _SHA256.fullmatch(value) is not None)


def _pipe(fd: int, mode: int) -> tuple[int, int]:
    import fcntl

    _require(type(fd) is int and fd >= 3)
    info = os.fstat(fd)
    _require(stat.S_ISFIFO(info.st_mode) and not os.get_inheritable(fd))
    _require(os.readlink(f"/proc/self/fd/{fd}") == f"pipe:[{info.st_ino}]")
    _require(fcntl.fcntl(fd, fcntl.F_GETFL) == mode | os.O_NONBLOCK)
    _require(os.fpathconf(fd, "PC_PIPE_BUF") >= _FRAME)
    return _identity(info)


class _Pipes:
    """Borrow two exclusive ends. A single atomic write need not be read in one call."""

    def __init__(self, reader: int, writer: int, *, controller_pidfd: int | None = None):
        self.reader, self.writer = reader, writer
        self.controller_pidfd = controller_pidfd
        self.pid = os.getpid()
        self.buffer = bytearray()
        self.identities = self._inspect()

    def _inspect(self) -> tuple[tuple[int, int], tuple[int, int]]:
        try:
            require_operator()
            _require(self.pid == os.getpid() and signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN)
            read, write = _pipe(self.reader, os.O_RDONLY), _pipe(self.writer, os.O_WRONLY)
            _require(read != write)
            return read, write
        except (OSError, ValueError, OverflowError) as exc:
            raise ContainmentRejected(_ERROR) from exc

    def _wait(self, fd: int, event: int, budget: Budget, *, final: bool = False) -> None:
        poll = select.poll()
        poll.register(fd, event)
        if self.controller_pidfd is not None:
            poll.register(self.controller_pidfd, select.POLLIN)
        while True:
            budget.check()
            _require(self._inspect() == self.identities)
            ready = poll.poll(max(0, min(50, ceil((budget.deadline - monotonic()) * 1000))))
            if ready:
                budget.check()
                _require(len(ready) == 1 and ready[0][0] == fd)
                flags = ready[0][1]
                _require(flags == event or (final and flags == event | select.POLLHUP))
                _require(self._inspect() == self.identities)
                return

    def send(self, raw: bytes, budget: Budget) -> None:
        _require(0 < len(raw) < _FRAME and b"\n" not in raw)
        try:
            self._wait(self.writer, select.POLLOUT, budget)
            _require(os.write(self.writer, raw + b"\n") == len(raw) + 1)
        except TimeoutError:
            raise
        except OSError as exc:
            raise ContainmentRejected(_ERROR) from exc

    def receive(self, budget: Budget, *, final: bool = False) -> bytes:
        try:
            while b"\n" not in self.buffer:
                _require(len(self.buffer) < _FRAME)
                self._wait(self.reader, select.POLLIN, budget, final=final)
                chunk = os.read(self.reader, _FRAME - len(self.buffer))
                _require(bool(chunk))
                self.buffer.extend(chunk)
            budget.check()
            raw, _, self.buffer = self.buffer.partition(b"\n")
            _require(bool(raw))
            return bytes(raw)
        except TimeoutError:
            raise
        except OSError as exc:
            raise ContainmentRejected(_ERROR) from exc


def _decision(request_sha256: str, approved: bool, evidence_sha256: str) -> bytes:
    _digest(request_sha256)
    _digest(evidence_sha256)
    _require(type(approved) is bool)
    return canonical_json({
        "schema_version": 1, "kind": "windows-supervisor-decision", "request_sha256": request_sha256,
        "approved": approved, "evidence_sha256": evidence_sha256,
    })


def _read_decision(raw: bytes) -> tuple[str, bool]:
    try:
        reply = decode_json_object(raw)
        request, approved = reply["request_sha256"], reply["approved"]
        _require(_decision(request, approved, reply["evidence_sha256"]) == raw)
        return request, approved
    except (KeyError, ValueError) as exc:
        raise ContainmentRejected(_ERROR) from exc


class SupervisorChecks:
    """Controller side of InspectionChecks. The calling deployment owns both pipe ends."""

    def __init__(self, *, requests: int, replies: int):
        self._channel = _Pipes(replies, requests)
        self._plan: InspectionPlan | None = None
        self._providers: tuple[int, int] | None = None
        self._pending: str | None = None
        self._next = "preflight"
        self._decisions: dict[str, str] = {}

    @property
    def decisions(self) -> dict[str, str]:
        """Digests of the actual replies, including any refusal, keyed by inspection stage."""
        return self._decisions.copy()

    def preflight(self, plan: InspectionPlan, budget: Budget) -> bool:
        _require(self._next == "preflight" and type(plan) is InspectionPlan)
        self._plan = plan
        return self._exchange(plan, budget, "preflight", "before")

    def verify_live(self, plan: InspectionPlan, qemu_pid: int, tpm_pid: int, budget: Budget) -> bool:
        stage = self._next
        _require(stage in ("before", "after"))
        self._next = "retired"
        providers = qemu_pid, tpm_pid
        _require(all(type(pid) is int and 1 < pid < 2**31 for pid in providers))
        _require(len({*providers, os.getpid()}) == 3)
        _require(stage == "before" or providers == self._providers)
        self._providers = providers
        return self._exchange(plan, budget, stage, "after" if stage == "before" else "retired")

    def verify_retired(self, plan: InspectionPlan, budget: Budget) -> bool:
        _require(self._next not in ("preflight", "closed"))
        return self._exchange(plan, budget, "retired", "closed")

    def _exchange(self, plan: InspectionPlan, budget: Budget, stage: str, following: str) -> bool:
        final = stage == "retired"
        self._next = "closed" if final else "retired"
        _require(plan is self._plan and budget.run_id == plan.run_id)
        try:
            _check_budget(budget)
            _validate_claim(plan.run_id, plan.claim_sha256)
        except ValueError as exc:
            raise ContainmentRejected(_ERROR) from exc
        _digest(plan.claim_record_sha256)
        _digest(plan.inspection_policy_sha256)
        qemu, tpm = (None, None) if final or self._providers is None else self._providers
        raw = canonical_json({
            "schema_version": 1, "kind": "windows-supervisor-request", "stage": stage, "nonce": token_hex(16),
            "run_id": plan.run_id, "claim_sha256": plan.claim_sha256, "claim_record_sha256": plan.claim_record_sha256,
            "inspection_policy_sha256": plan.inspection_policy_sha256, "controller_pid": self._channel.pid,
            "qemu_pid": qemu, "swtpm_pid": tpm,
        })
        old = self._pending
        _require(old is None or final)
        self._channel.send(raw, budget)
        self._pending = sha256(raw).hexdigest()
        response = self._channel.receive(budget, final=final)
        request, approved = _read_decision(response)
        # A timeout may have interrupted receipt of exactly one earlier decision.
        # Send retirement first, then consume that reply without using its verdict.
        if old is not None and request == old:
            response = self._channel.receive(budget, final=True)
            request, approved = _read_decision(response)
        _require(request == self._pending and not self._channel.buffer)
        self._pending = None
        self._decisions[stage] = sha256(response).hexdigest()
        budget.check()
        if approved:
            self._next = following
        return approved
