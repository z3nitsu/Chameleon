# SPDX-License-Identifier: GPL-3.0-or-later
"""Own one assigned trial's quiet export pipe from reservation through provider retirement."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from io import FileIO
import os
from pathlib import Path
import select
from threading import get_native_id

from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import _identity, _open_directory, _require_procfs
from .windows_boot_assignment import hold_boot_assignment
from .windows_deployment import require_operator
from .windows_export_frame import ExportBinding
from .windows_export_writer import ExportWriter, _slots, handoff_export_writer
from .windows_inspection_capacity import InspectionResources
from .windows_installer_files import _channel, _check_budget
from .windows_paused_inspection import InspectionChild
from .windows_provider import PinnedWindowsProvider
from .windows_restored_files import RestoredFiles
from .windows_study_trial import StudyTrialPin
from .windows_supervision import _Process
from .windows_supervisor_arguments import TrialProviderLayout
from .windows_supervisor_pipe import _pipe
from .windows_trial_hardware import TrialProfile
from .windows_trial_reservation import claim_trial_files
from .windows_trial_resources import TrialResources


_ERROR = "Cannot establish the Windows trial transport"


def _require(valid: bool) -> None:
    if not valid:
        raise ContainmentRejected(_ERROR)


class TrialOutputPending(RecoveryRequired):
    """The caller owns this nonblocking stream until bounded recovery or explicit closure."""

    def __init__(self, stream: FileIO):
        super().__init__("Windows trial output is pending. Preserve the stream before retiring the trial")
        self.stream = stream


def _close_slot(fd: int, identity: tuple[int, int], access: int) -> None:
    """A stale slot may now belong to an unrelated file. Never close it by number alone."""
    import fcntl

    try:
        if (_identity(os.fstat(fd)) == identity
                and fcntl.fcntl(fd, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_PATH) == access):
            os.close(fd)
            return
    except OSError:
        pass
    raise RecoveryRequired("Windows export pipe ownership changed during cleanup")


@dataclass(slots=True, repr=False)
class _PendingPipe:
    reader: int
    writer: int
    identity: tuple[int, int]
    owner: int
    pending: bool = True
    active: bool = True

    def borrow_reader(self) -> int:
        _require(self.active and self.owner == os.getpid() == get_native_id())
        try:
            _require(_pipe(self.reader, os.O_RDONLY) == self.identity)
        except (ValueError, OSError) as exc:
            raise ContainmentRejected(_ERROR) from exc
        return self.reader

    def retire_reader(self) -> None:
        # Only a quiet EOF permits automatic closure. Preserve unread data
        # or an unsettled writer even when an exception escapes the caller.
        try:
            reader = self.borrow_reader()
            poll = select.poll()
            poll.register(reader, select.POLLIN)
            if poll.poll(0) != [(reader, select.POLLHUP)]:
                raise TrialOutputPending(FileIO(reader, "rb"))
        except (OSError, ValueError, ContainmentRejected) as exc:
            raise RecoveryRequired("Windows trial reader retirement is unconfirmed") from exc
        finally:
            self.active = False
        _close_slot(reader, self.identity, os.O_RDONLY)

    def check(self, budget: Budget) -> None:
        _require(self.pending and self.owner == os.getpid() == get_native_id())
        _check_budget(budget)
        try:
            _require(_pipe(self.reader, os.O_RDONLY) == self.identity)
            _require(_pipe(self.writer, os.O_WRONLY | os.O_APPEND) == self.identity)
            with ExitStack() as stack:
                proc = _open_directory(stack, "/proc")
                _require_procfs(proc)
                process = _open_directory(stack, str(self.owner), parent=proc)
                slots = _slots(process, self.identity, budget, reader=self.reader)
                _require(set(slots) == {self.reader, self.writer} and len(set(slots.values())) == 1)
            poll = select.poll()
            poll.register(self.reader, select.POLLIN)
            _require(not poll.poll(0))
        except TimeoutError:
            raise
        except (OSError, ValueError) as exc:
            raise ContainmentRejected(_ERROR) from exc
        budget.check()

    def close_writer(self) -> None:
        if self.pending:
            self.pending = False
            _close_slot(self.writer, self.identity, os.O_WRONLY)


def _prepare_pipe(stack: ExitStack, budget: Budget) -> _PendingPipe:
    import fcntl

    reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        identity = _identity(os.fstat(reader))
    except OSError:
        os.close(writer)
        os.close(reader)
        raise
    pair = _PendingPipe(reader, writer, identity, os.getpid())
    stack.callback(pair.retire_reader)
    stack.callback(pair.close_writer)
    fcntl.fcntl(writer, fcntl.F_SETFL, os.O_NONBLOCK | os.O_APPEND)
    pair.check(budget)
    return pair


@dataclass(frozen=True, slots=True, repr=False)
class TrialTransport:
    """Borrow the reader until context exit. The launch thread owns the descriptor table."""

    restored: RestoredFiles
    layout: TrialProviderLayout
    _control: tuple[int, int]
    _pipe: _PendingPipe
    _binding: ExportBinding
    _budget: Budget

    @property
    def reader(self) -> int:
        return self._pipe.borrow_reader()

    def _check(self, *, launched: bool) -> None:
        self._pipe.check(self._budget)
        self.layout._check_slots()
        profile = self.layout.profile
        _require(profile.writer_fd == self._pipe.writer and profile.assignment is not None)
        _require(profile.restored == self.restored.profile and self.layout.state_fd == self.restored.state_fd)
        profile.assignment.recheck(self._binding)
        if launched:
            self.restored.recheck_files()
        else:
            self.restored.recheck()
            _require(_channel(self.layout.control_fd) == self._control)
        self._pipe.check(self._budget)

    def recheck(self) -> None:
        """Revalidate before transferring any of the private socket endpoints."""
        _require(os.getpid() == self._pipe.owner == get_native_id())
        try:
            self._check(launched=False)
        except BaseException:
            self._pipe.close_writer()
            raise

    def prepare_guards(self, provider: PinnedWindowsProvider) -> tuple[InspectionChild, InspectionChild]:
        """Bind the guarded child specifications to this live reservation before either socket transfer."""
        _require(os.getpid() == self._pipe.owner == get_native_id())
        try:
            self._check(launched=False)
            qemu, tpm = self.layout.assigned_children(provider)
            provider.recheck()
            plan, _ = self._binding.trial.verify_inputs_for_copy(self._binding.copy_sha256)
            _require(provider.provider_sha256 == plan["inputs"]["provider_sha256"])
            slots = (*qemu.pass_fds, *tpm.pass_fds, provider.qemu.fd, provider.swtpm.fd)
            _require({self.reader, self.restored.reservation_fd}.isdisjoint(slots))
            _require(not any(os.get_inheritable(fd) for fd in slots))
            self._check(launched=False)
            provider.recheck()
            self._budget.check()
            return qemu, tpm
        except BaseException:
            self._pipe.close_writer()
            raise

    def recheck_before_qemu(self, *, resources: TrialResources, swtpm: _Process) -> None:
        """Recheck after closing the local control endpoint and before releasing the QEMU guard."""
        _require(os.getpid() == self._pipe.owner == get_native_id())
        try:
            _require(type(resources) is TrialResources)
            lease = resources.reservation
            _require(lease.reservation_fd == self.restored.reservation_fd)
            _require(lease.enrollment.claim_sha256 == self.restored.claim_sha256)
            initial = dict(resources.initial)
            _require(initial.get(self.layout.control_fd) == self._control)
            self._pipe.check(self._budget)
            resources._wait_tpm_idle(swtpm, self.layout, self._budget)
            resources.check_tpm_handoff(swtpm, self.layout, self._pipe.identity, self._budget)
            self._check(launched=True)
            profile = self.layout.profile.restored
            for fd in (profile.monitor_fd, profile.tpm_fd):
                _require(_channel(fd) == initial[fd])
            resources.check_tpm_handoff(swtpm, self.layout, self._pipe.identity, self._budget)
            self._pipe.check(self._budget)
            self._budget.check()
        except BaseException:
            self._pipe.close_writer()
            raise

    def handoff(self, *, provider_pid: int, provider_start_ticks: int) -> ExportWriter:
        """Consume exactly one attempt. On failure the reader remains available for recovery."""
        pair = self._pipe
        _require(pair.pending and os.getpid() == pair.owner == get_native_id())
        try:
            self._check(launched=True)
            with os.fdopen(pair.writer, "wb", buffering=0) as writer:
                pair.pending = False
                return handoff_export_writer(
                    reader=pair.reader, writer=writer, provider_pid=provider_pid,
                    provider_start_ticks=provider_start_ticks, budget=self._budget, operator_authorized=True,
                )
        finally:
            pair.close_writer()


@contextmanager
def open_trial_transport(
    *, trials: Path, deployment: Path, registry: Path, binding: ExportBinding, provider_sha256: str,
    code_fd: int, monitor_fd: int, tpm_fd: int, control_fd: int, budget: Budget, operator_authorized: bool,
    resources: InspectionResources | None = None,
) -> Iterator[TrialTransport]:
    """Prepare the sealed assignment and pipe before consuming the fresh restore. Never start a provider."""
    _require(operator_authorized is True)
    require_operator()
    _check_budget(budget)
    _require(type(binding) is ExportBinding and type(binding.trial) is StudyTrialPin and binding.prelaunch is None
             and budget.run_id == binding.trial.experiment_id and os.getpid() == get_native_id())
    sockets = monitor_fd, tpm_fd, control_fd
    _require(all(type(fd) is int and 3 <= fd < 2**31 for fd in sockets))
    endpoints = tuple(_channel(fd) for fd in sockets)
    _require(len(set(endpoints)) == 3)
    with ExitStack() as stack:
        assignment = stack.enter_context(hold_boot_assignment(binding))
        pair = _prepare_pipe(stack, budget)
        restored = stack.enter_context(claim_trial_files(
            trials=trials, deployment=deployment, registry=registry, binding=binding, provider_sha256=provider_sha256,
            code_fd=code_fd, monitor_fd=monitor_fd, tpm_fd=tpm_fd, budget=budget,
            resources=resources, operator_authorized=operator_authorized,
        ))
        profile = TrialProfile(restored.profile, pair.writer, assignment)
        layout = TrialProviderLayout(profile, restored.state_fd, control_fd)
        transport = TrialTransport(restored, layout, endpoints[-1], pair, binding, budget)
        transport.recheck()
        yield transport
