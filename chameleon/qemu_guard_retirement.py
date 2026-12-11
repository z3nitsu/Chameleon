# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the absence of one enrolled direct-QEMU guard in its original scope."""

from contextlib import ExitStack
from errno import ESRCH
from math import inf
import os
from threading import Event, get_native_id

from .connected_qemu_runtime import _require_caller_pid_namespace
from .controller import Budget
from .host_link_identity import _boot_id, _descend, _identity, _open_directory, _read_entry, _require_procfs
from .link_topology import LinkTopologyError
from .qemu_guard_identity import QemuGuardIdentity, QemuGuardIdentityError, _namespace_identities
from .qemu_runtime import _MAX_STATUS
from .tap_descriptor import _native_abi


_PID_NS_INIT_INO = 0xEFFFFFFC  # Linux nsfs UAPI PID_NS_INIT_INO.
_UNMEDIATED_STATUS = {b"TracerPid": b"\t0", b"Seccomp": b"\t0", b"Seccomp_filters": b"\t0"}


def _require_initial_pid_namespace(inode: int) -> None:
    if inode != _PID_NS_INIT_INO:
        raise QemuGuardIdentityError("Native QEMU recovery requires the initial Linux PID namespace")


def _require_unmediated_status(status: bytes) -> None:
    fields = {}
    for line in status.split(b"\n"):
        name, _, value = line.partition(b":")
        if name in _UNMEDIATED_STATUS:
            if name in fields:
                raise QemuGuardIdentityError("The calling thread has ambiguous tracer or seccomp status")
            fields[name] = value
    if not status.endswith(b"\n") or fields != _UNMEDIATED_STATUS:
        raise QemuGuardIdentityError("Native QEMU recovery requires a directly observed untraced, seccomp-free calling thread")


def _require_recoverable_scope(
    stack: ExitStack, proc: int, thread: int, status: bytes,
) -> tuple[tuple[int, int], tuple[int, int]]:
    _require_unmediated_status(status)
    namespaces = _namespace_identities(stack, proc, thread)
    _require_initial_pid_namespace(namespaces[0][1])
    return namespaces


def _require_scope(stack: ExitStack, proc: int, thread: int, identity: QemuGuardIdentity) -> None:
    proc_identity = identity.proc_mount_device, identity.proc_mount_inode
    expected = (
        (identity.pid_namespace_device, identity.pid_namespace_inode),
        (identity.time_namespace_device, identity.time_namespace_inode),
    )
    _require_caller_pid_namespace(proc)
    if (
        _identity(os.fstat(proc)) != proc_identity
        or _identity(os.stat("/proc", follow_symlinks=False)) != proc_identity
        or _boot_id(proc) != identity.boot_id
        or _require_recoverable_scope(stack, proc, thread, _read_entry(thread, "status", _MAX_STATUS)) != expected
    ):
        raise QemuGuardIdentityError("Guard retirement is outside the recorded Linux boot, proc or namespace scope")


def prove_qemu_guard_absent(identity: QemuGuardIdentity, budget: Budget) -> bool:
    """Return true only for kernel ESRCH in the recorded, unmediated scope.

    An openable PID is still occupied and is left untouched. The caller holds
    the exclusive deployment lease and supplies a trusted host kernel and LSM
    policy, with no independent tracer or reaper. The initial PID namespace
    is required because a nested proc view can hide tracers in its ancestors.
    This result supplies no process exit status or cleanup proof by itself.
    """
    if not _native_abi() or not hasattr(os, "pidfd_open"):
        raise QemuGuardIdentityError("Guard retirement requires native x86-64 Linux with pidfd_open")
    if type(identity) is not QemuGuardIdentity or identity.pid_namespace_inode != _PID_NS_INIT_INO:
        raise QemuGuardIdentityError("Guard retirement requires an enrolled receipt from the initial Linux PID namespace")
    if (
        type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf
        or (budget.cancellation is not None and type(budget.cancellation) is not Event)
    ):
        raise QemuGuardIdentityError("Guard retirement requires a finite monotonic budget")
    budget.check()
    with ExitStack() as stack:
        try:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            thread = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
            _require_scope(stack, proc, thread, identity)
            budget.check()
            try:
                descriptor = os.pidfd_open(identity.pid, 0)
            except OSError as exc:
                if exc.errno != ESRCH:
                    raise
                absent = True
            else:
                os.close(descriptor)
                absent = False
            budget.check()
            _require_scope(stack, proc, thread, identity)
        except (QemuGuardIdentityError, TimeoutError):
            raise
        except (OSError, ValueError, LinkTopologyError) as exc:
            raise QemuGuardIdentityError("Could not prove guard absence in the recorded Linux scope") from exc
    budget.check()
    return absent
