# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the inspection guard's real startup policy without giving it a provider or release byte."""

from contextlib import ExitStack
import os
import stat
import subprocess
from threading import get_native_id

from .apparmor_label import _APPARMOR_NAME
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import PinnedNetworkNamespace, _identity, _open_directory
from .qemu_exec_guard import _ISOLATED_PYTHON
from .qemu_native_launcher import _wait_child_exit_status
from .qemu_transport_preflight import _reap_child, _require_controller_apparmor, _require_platform, _require_scope
from .windows_boot_assignment import hold_boot_assignment
from .windows_exec_guard import _GUARD
from .windows_export_frame import ExportBinding
from .windows_inspection_threads import InspectionThreads, require_inspection_groups
from .windows_paused_inspection import (
    _ReleasePipe, _check_waiting_files, _require, _wait_guard_ready, _waitable,
)
from .windows_study_trial import StudyTrialPin
from .windows_trial_transport import _prepare_pipe


class GuardStartupRejected(ContainmentRejected):
    """Only the fixed stage is suitable for reporting outside the inspection scope."""

    def __init__(self, stage: str):
        self.stage = stage
        super().__init__("Windows guard startup verification failed")


def require_guard_startup(
    namespace: PinnedNetworkNamespace, budget: Budget, *, profile: str, operator_authorized: bool,
) -> None:
    """Hold a single guard through readiness and prove refusal when the empty gate closes."""
    _probe(namespace, budget, profile, operator_authorized, None)


def require_assigned_guard_startup(
    namespace: PinnedNetworkNamespace, budget: Budget, *, profile: str, operator_authorized: bool,
    binding: ExportBinding,
) -> None:
    """Exercise the assigned launch descriptors without consuming a restore or starting a provider."""
    _require(operator_authorized)
    _require(type(binding) is ExportBinding and binding.prelaunch is None and type(binding.trial) is StudyTrialPin)
    _require(type(budget) is Budget and budget.run_id == binding.trial.experiment_id)
    _probe(namespace, budget, profile, operator_authorized, binding)


def _probe(
    namespace: PinnedNetworkNamespace, budget: Budget, profile: str,
    operator_authorized: bool, binding: ExportBinding | None,
) -> None:
    _require(operator_authorized)
    _require(type(profile) is str and _APPARMOR_NAME.fullmatch(profile) is not None)
    budget.check()
    uid, gid = _require_platform()
    require_inspection_groups()
    _require(os.execve in os.supports_fd and get_native_id() == os.getpid())
    _require_scope(namespace, budget)
    _require_controller_apparmor(namespace, profile, budget)
    stage = "startup"
    try:
        with ExitStack() as stack, ExitStack() as release:
            assignment = pair = None
            inherited = {}
            if binding is not None:
                stage = "assignment"
                assignment = stack.enter_context(hold_boot_assignment(binding))
                pair = _prepare_pipe(stack, budget)
                inherited = {fd: _identity(os.fstat(fd)) for fd in (assignment.fd, pair.writer)}

            def check_inputs() -> None:
                if assignment is not None:
                    assignment.recheck(binding)
                    pair.check(budget)
                budget.check()

            # The provider slot holds an unexecutable device. Never pass a disk or a release byte.
            stage = "startup"
            placeholder = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            stack.callback(os.close, placeholder)
            info = os.fstat(placeholder)
            _require(placeholder >= 3 and stat.S_ISCHR(info.st_mode) and info.st_rdev == os.makedev(1, 3))
            reader, writer = os.pipe2(os.O_CLOEXEC)
            stack.callback(os.close, reader)
            release.callback(os.close, writer)
            _require(min(reader, writer) >= 3)
            gate = _ReleasePipe(reader, writer, os.fstat(reader))
            check_inputs()
            child = subprocess.Popen(
                (*_ISOLATED_PYTHON, _GUARD, str(os.getpid()), str(uid), str(gid), str(placeholder), str(reader), "0"),
                executable="/proc/self/exe", cwd="/", env={}, close_fds=True, pass_fds=(placeholder, reader, *inherited),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
            owned = None
            try:
                _require(child.stdout is not None)
                stack.callback(child.stdout.close)
                pidfd = os.pidfd_open(child.pid, 0)
                stack.callback(os.close, pidfd)
                _require(not os.get_inheritable(pidfd) and _waitable(pidfd))
                owned = pidfd
                _wait_guard_ready(child.stdout.fileno(), budget)
                stage = "identity"
                process = _open_directory(stack, str(child.pid), parent=namespace._proc_fd)
                threads = InspectionThreads.hold(stack, process, child.pid, budget)
                observed = threads.observe(namespace, budget, apparmor_profile=profile)
                _require(len(observed) == 1)
                stage = "waiting_files"
                slots = _open_directory(stack, "fd", parent=process)
                check_inputs()
                files = gate.check(process, slots, inherited)
                _check_waiting_files(
                    process, slots, child.pid, pidfd, files, inherited=inherited, reader=reader,
                    executable=placeholder, assignment=assignment, writer_fd=pair.writer if pair else None,
                )
                check_inputs()
                stage = "identity"
                _require(threads.observe(namespace, budget, apparmor_profile=profile) == observed)
                _require(_waitable(pidfd))
                stage = "refusal"
                release.close()
                _wait_child_exit_status(child, pidfd, child.pid, budget, expected_status=126)
                check_inputs()
            finally:
                # Without a verified pidfd, closing the gate and bounded wait are the only safe cleanup.
                try:
                    release.close()
                finally:
                    if child.returncode is None:
                        try:
                            _reap_child(child, owned)
                        except (OSError, ValueError) as exc:
                            raise RecoveryRequired("Windows guard probe retirement is unconfirmed") from exc
    except TimeoutError:
        raise
    except (OSError, ValueError, ContainmentRejected) as exc:
        raise GuardStartupRejected(stage) from exc
    _require_controller_apparmor(namespace, profile, budget)
    _require_scope(namespace, budget)
    budget.check()
