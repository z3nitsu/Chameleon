# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a quiet, write-only export pipe before and after the launcher drops its writer."""

from contextlib import ExitStack
import ctypes
from dataclasses import asdict, dataclass
from hashlib import sha256
from io import FileIO
import os
import select
import stat
from threading import get_native_id

from .connected_qemu_runtime import _require_caller_pid_namespace, _thread_ids
from .controller import Budget, ContainmentRejected
from .evidence_manifest import canonical_json
from .host_link_identity import HostLinkIdentityError, _boot_id, _identity, _open_directory, _read_entry, _require_procfs
from .qemu_console_attachment import _FDINFO
from .qemu_runtime import _MAX_STAT, _start_ticks
from .qemu_transport_preflight import _syscall
from .tap_descriptor import _KCMP_FILE, _KCMP_FILES, _SYS_KCMP, _native_abi
from .windows_deployment import require_operator
from .windows_inspection_threads import InspectionThreads, ThreadGenerations
from .windows_installer_files import _check_budget
from .windows_paused_inspection import _waitable
from .windows_supervision import _Process
from .windows_supervisor_peers import descriptor_links
from .windows_supervisor_pipe import _pipe


_ERROR = "Cannot establish the Windows export writer handoff"


def _require(valid: bool) -> None:
    if not valid:
        raise ContainmentRejected(_ERROR)


@dataclass(frozen=True, slots=True, repr=False)
class ExportWriter:
    """Two observations of the launcher and its direct child, without guest provenance."""

    run_id: str
    reader: int
    reader_identity: tuple[int, int]
    provider_pid: int
    provider_start_ticks: int
    writer_slots: tuple[int, int]
    mount_id: int
    boot_id: str
    controller_pid: int
    controller_start_ticks: int

    @property
    def handoff_sha256(self) -> str:
        """Bind the local endpoint and both process generations to this experiment and boot."""
        return sha256(canonical_json({
            "kind": "windows-export-handoff", "schema_version": 1, **asdict(self),
        })).hexdigest()

    def check_controller(self) -> None:
        """Reject a handoff carried to another process or a different Linux boot."""
        _require(type(self.controller_pid) is int and self.controller_pid == os.getpid())
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            process = _open_directory(stack, str(self.controller_pid), parent=proc)
            _require(_boot_id(proc) == self.boot_id)
            _require(_start_ticks(_read_entry(process, "stat", _MAX_STAT), self.controller_pid)
                     == self.controller_start_ticks)


def _same(first: int, second: int, kind: int, left: int = 0, right: int = 0) -> None:
    _require(_syscall()(
        _SYS_KCMP, ctypes.c_int(first), ctypes.c_int(second), ctypes.c_int(kind),
        ctypes.c_ulong(left), ctypes.c_ulong(right),
    ) == 0)


def _tables(group: InspectionThreads, budget: Budget) -> ThreadGenerations:
    """A scan of the leader's descriptors must also describe every other pinned task."""
    _require(_thread_ids(group.directory, group.leader) == tuple(group.tasks))
    observed = []
    for tid, task in group.tasks.items():
        budget.check()
        _require(os.fstat(task).st_uid == os.geteuid())
        ticks = _start_ticks(_read_entry(task, "stat", _MAX_STAT), tid)
        if tid != group.leader:
            _same(group.leader, tid, _KCMP_FILES)
        observed.append((tid, ticks))
    _require(_thread_ids(group.directory, group.leader) == tuple(group.tasks))
    return tuple(observed)


def _slots(
    process: int, identity: tuple[int, int], budget: Budget, *, reader: int | None,
) -> dict[int, int]:
    """Read only procfs metadata. Never open a descriptor via the provider's fd links."""
    found = {}
    target = f"pipe:[{identity[1]}]"
    with ExitStack() as stack:
        directory = _open_directory(stack, "fd", parent=process)
        info = _open_directory(stack, "fdinfo", parent=process)
        for slot, link in descriptor_links(directory, budget):
            if link != target:
                continue
            _require(slot >= 3 and len(found) < 2)
            name = str(slot)
            raw = _read_entry(info, name, 128)
            fields = _FDINFO.fullmatch(raw)
            mode = os.O_RDONLY if slot == reader else os.O_WRONLY | os.O_APPEND
            _require(fields is not None and fields[1] == b"0" and int(fields[4]) == identity[1])
            _require(int(fields[2], 8) == mode | os.O_NONBLOCK | os.O_CLOEXEC)
            current = os.stat(name, dir_fd=directory)
            _require(_identity(current) == identity and stat.S_ISFIFO(current.st_mode)
                     and stat.S_IMODE(current.st_mode) == 0o600 and current.st_uid == os.geteuid())
            _require(os.readlink(name, dir_fd=directory) == target and _read_entry(info, name, 128) == raw)
            found[slot] = int(fields[3])
    return found


def handoff_export_writer(
    *, reader: int, writer: FileIO, provider_pid: int, provider_start_ticks: int,
    budget: Budget, operator_authorized: bool,
) -> ExportWriter:
    """Borrow the reader, consume the launcher's unbuffered writer and leave the child alone.

    Keep the provider paused and both descriptor tables stable. A failure after
    closure leaves the writer closed. Preserve the reader and abort the trial.
    """
    _require(type(writer) is FileIO)
    return _observe_writer(
        reader=reader, writer=writer, provider_pid=provider_pid, provider_start_ticks=provider_start_ticks,
        budget=budget, operator_authorized=operator_authorized,
    )


def recheck_export_writer(
    handoff: ExportWriter, *, observed_sha256: str, budget: Budget, operator_authorized: bool,
) -> None:
    """Recheck a quiet pipe on the launch thread after the independent observer replies.

    Supply the digest from the independently retained observation. The caller
    still has to verify its source, trial assignment, role and containment checks.
    """
    _require(operator_authorized is True and type(handoff) is ExportWriter and type(observed_sha256) is str
             and observed_sha256 == handoff.handoff_sha256)
    _require(type(budget) is Budget and budget.run_id == handoff.run_id
             and os.getpid() == handoff.controller_pid)
    current = _observe_writer(
        reader=handoff.reader, writer=None, provider_pid=handoff.provider_pid,
        provider_start_ticks=handoff.provider_start_ticks, budget=budget, operator_authorized=operator_authorized,
    )
    _require(current == handoff)


def _observe_writer(
    *, reader: int, writer: FileIO | None, provider_pid: int, provider_start_ticks: int,
    budget: Budget, operator_authorized: bool,
) -> ExportWriter:
    try:
        require_operator()
        _check_budget(budget)
        _require(operator_authorized is True and _native_abi() and hasattr(os, "pidfd_open")
                 and hasattr(os, "P_PIDFD") and type(budget.run_id) is str and bool(budget.run_id))
        _require(type(provider_pid) is int and 1 < provider_pid < 2**31 and provider_pid != os.getpid())
        _require(type(provider_start_ticks) is int and 0 < provider_start_ticks < 2**64)
        identity = _pipe(reader, os.O_RDONLY)
        origin = None
        if writer is not None:
            _require(writer.closefd and writer.writable() and not writer.readable())
            origin = writer.fileno()
            _require(_pipe(origin, os.O_WRONLY | os.O_APPEND) == identity)
        poll = select.poll()
        poll.register(reader, select.POLLIN)
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            pidfd = os.pidfd_open(provider_pid)
            stack.callback(os.close, pidfd)
            _require(_waitable(pidfd))
            child = _Process(provider_pid, pidfd, _open_directory(stack, str(provider_pid), parent=proc),
                             provider_start_ticks)
            child.check(proc, parent=os.getpid())
            owner = _open_directory(stack, str(os.getpid()), parent=proc)
            launcher = InspectionThreads.hold(stack, owner, os.getpid(), budget)
            provider = InspectionThreads.hold(stack, child.directory, child.pid, budget)
            _require(get_native_id() in launcher.tasks)
            initial = _tables(launcher, budget), _tables(provider, budget)

            def observe(*, local_writer: int | None) -> ExportWriter:
                budget.check()
                child.check(proc, parent=os.getpid())
                _require(_pipe(reader, os.O_RDONLY) == identity and not poll.poll(0))
                local = _slots(owner, identity, budget, reader=reader)
                remote = _slots(child.directory, identity, budget, reader=None)
                expected = {reader, local_writer} if local_writer is not None else {reader}
                _require(set(local) == expected and len(remote) == 2)
                _require(set(local.values()) == set(remote.values()) == {local[reader]})
                left, right = sorted(remote)
                if local_writer is not None:
                    _require(_pipe(local_writer, os.O_WRONLY | os.O_APPEND) == identity)
                    _same(get_native_id(), child.pid, _KCMP_FILE, local_writer, left)
                    _same(get_native_id(), child.pid, _KCMP_FILE, local_writer, right)
                _same(child.pid, child.pid, _KCMP_FILE, left, right)
                _require((_tables(launcher, budget), _tables(provider, budget)) == initial)
                child.check(proc, parent=os.getpid())
                _require(_waitable(pidfd) and _pipe(reader, os.O_RDONLY) == identity and not poll.poll(0))
                budget.check()
                return ExportWriter(
                    budget.run_id, reader, identity, child.pid, child.ticks, (left, right), local[reader],
                    _boot_id(proc), os.getpid(), dict(initial[0])[os.getpid()],
                )

            observed = observe(local_writer=origin)
            if writer is not None:
                _require(writer.fileno() == origin and _pipe(origin, os.O_WRONLY | os.O_APPEND) == identity)
                writer.close()
                _require(writer.closed)
            _require(observe(local_writer=None) == observed)
            budget.check()
            _require(_pipe(reader, os.O_RDONLY) == identity and not poll.poll(0))
            return observed
    except TimeoutError:
        raise
    except (HostLinkIdentityError, OSError, OverflowError, ValueError) as exc:
        raise ContainmentRejected(_ERROR) from exc
