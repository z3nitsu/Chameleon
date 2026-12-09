# SPDX-License-Identifier: GPL-3.0-or-later
"""Hold one exact QEMU generation for live validation and Linux exit observation."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from math import ceil, inf
import os
import select
import sys
from threading import Event, current_thread
from time import monotonic

from .connected_qemu_runtime import _require_caller_pid_namespace
from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace, _open_directory, _require_procfs
from .link_topology import LinkTopologyError
from .qemu_batch_journal import BatchGeneration
from .qemu_executable import QemuExecutableFacts, _recheck_qemu_executable
from .qemu_runtime import _MAX_NUMBER
from .qemu_stream_attachment import _read_generation_argv, _require_process_anchor
from .tap_descriptor import _native_abi
from .virtualization import PreflightError


_CANCELLATION_INTERVAL = 0.05


class QemuProcessPinError(PreflightError):
    """The exact enrolled QEMU generation could not be held or observed."""


def _check_budget(budget: Budget) -> None:
    if (
        type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf
        or (budget.cancellation is not None and type(budget.cancellation) is not Event)
    ):
        raise QemuProcessPinError("QEMU process pin requires a finite monotonic budget")
    budget.check()


def _require_argv(process: int, generation: BatchGeneration) -> None:
    argv = _read_generation_argv(process, generation.pid, generation.start_ticks)
    if not argv or sha256(argv).hexdigest() != generation.argv_sha256:
        raise QemuProcessPinError("Live QEMU command line differs from the enrolled generation")


class QemuProcessPin:
    """Scoped pidfd observation, acquired through ``open_qemu_process_pin``.

    The owning caller retains the deployment and namespace leases. Exit
    observation uses the original kernel descriptor even after proc entries
    disappear. It reports process exit, without waiting for reaping or reading
    an exit code.
    """

    def __init__(
        self, generation: BatchGeneration, process: int, pidfd: int,
        executable: QemuExecutableFacts, namespace: PinnedNetworkNamespace,
    ) -> None:
        self._generation = generation
        self._process = process
        self._pidfd = pidfd
        self._executable = executable
        self._namespace = namespace
        self._caller = os.getpid()
        self._thread = current_thread()
        self._open = True
        self._watcher = select.poll()
        self._watcher.register(pidfd, select.POLLIN)

    @property
    def generation(self) -> BatchGeneration:
        return self._generation

    def _require_open(self, budget: Budget) -> None:
        if not self._open or os.getpid() != self._caller or current_thread() is not self._thread:
            raise QemuProcessPinError("QEMU process pin is closed or outside its owning caller")
        _check_budget(budget)

    def _poll(self, milliseconds: int, budget: Budget) -> bool:
        budget.check()
        try:
            ready = self._watcher.poll(milliseconds)
        except TimeoutError:
            raise
        except OSError as exc:
            raise QemuProcessPinError("Could not poll the enrolled QEMU process descriptor") from exc
        budget.check()
        if not ready:
            return False
        valid_mask = select.POLLIN | select.POLLHUP
        if len(ready) != 1:
            raise QemuProcessPinError("The enrolled QEMU process descriptor returned unexpected poll events")
        descriptor, events = ready[0]
        if descriptor != self._pidfd or not events or events & ~valid_mask:
            raise QemuProcessPinError("The enrolled QEMU process descriptor returned unexpected poll events")
        return True

    def verify_live(self, budget: Budget) -> None:
        """Require the held generation to remain live across fresh proc observations."""
        self._require_open(budget)
        if self._poll(0, budget):
            raise QemuProcessPinError("The enrolled QEMU process has exited")
        proc = self._namespace._proc_fd
        generation = self._generation
        try:
            self._namespace.recheck()
            _require_caller_pid_namespace(proc)
            _require_process_anchor(proc, generation.pid, self._process, self._process)
            _require_argv(self._process, generation)
            _recheck_qemu_executable(self._process, self._executable, budget)
            _require_argv(self._process, generation)
            _require_process_anchor(proc, generation.pid, self._process, self._process)
            self._namespace.recheck()
        except (QemuProcessPinError, TimeoutError):
            raise
        except (OSError, LinkTopologyError, PreflightError) as exc:
            raise QemuProcessPinError("The enrolled live QEMU process could not be verified") from exc
        if self._poll(0, budget):
            raise QemuProcessPinError("The enrolled QEMU process exited during verification")

    def exited(self, budget: Budget) -> bool:
        """Sample only the exact held pidfd for whole-process exit."""
        self._require_open(budget)
        return self._poll(0, budget)

    def wait_for_exit(self, budget: Budget) -> None:
        """Wait for the held generation's exit within the supplied stage budget."""
        self._require_open(budget)
        while True:
            now = monotonic()
            interval = min(budget.deadline, now + _CANCELLATION_INTERVAL) - now
            if interval <= 0:
                raise TimeoutError("QEMU exit observation deadline elapsed")
            if self._poll(min(50, ceil(interval * 1000)), budget):
                return


@contextmanager
def open_qemu_process_pin(
    *, generation: BatchGeneration, process_dir: int, executable: QemuExecutableFacts,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> Iterator[QemuProcessPin]:
    """Acquire a whole-process pin for one provider-verified, running QEMU generation.

    The caller supplies and retains the original process and namespace pins.
    This observer takes private descriptors and has no signaling authority.
    """
    if (
        operator_authorized is not True or not _native_abi() or sys.implementation.name != "cpython"
        or not hasattr(os, "pidfd_open") or not hasattr(select, "poll")
    ):
        raise QemuProcessPinError("QEMU process pin requires authorized native Linux x86-64 CPython")
    if (
        type(generation) is not BatchGeneration or type(executable) is not QemuExecutableFacts
        or type(namespace) is not PinnedNetworkNamespace or type(process_dir) is not int or not 0 <= process_dir <= _MAX_NUMBER
    ):
        raise QemuProcessPinError("QEMU process pin requires the enrolled generation, executable and proc anchor")
    _check_budget(budget)

    with ExitStack() as owner:
        try:
            namespace.recheck()
            proc = namespace._proc_fd
            _require_procfs(process_dir)
            _require_caller_pid_namespace(proc)
            process = _open_directory(owner, str(generation.pid), parent=proc)
            _require_process_anchor(proc, generation.pid, process, process_dir)
            _require_argv(process, generation)
            _recheck_qemu_executable(process, executable, budget)
            budget.check()
            pidfd = os.pidfd_open(generation.pid, 0)
            owner.callback(os.close, pidfd)
            if os.get_inheritable(pidfd):
                raise QemuProcessPinError("The enrolled QEMU pidfd is not close-on-exec")
            _require_process_anchor(proc, generation.pid, process, process_dir)
            pin = QemuProcessPin(generation, process, pidfd, executable, namespace)
            pin.verify_live(budget)
        except (QemuProcessPinError, TimeoutError):
            raise
        except (OSError, LinkTopologyError, PreflightError) as exc:
            raise QemuProcessPinError("Could not safely hold the enrolled QEMU process generation") from exc
        try:
            yield pin
        finally:
            pin._open = False
