# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe descriptor headroom before starting a native QEMU batch."""

from contextlib import ExitStack
from math import inf
import os
import re

from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace, _descend, _open_directory
from .network_environment import MAX_MACHINES
from .qemu_executable import _native_abi
from .unix_diag_proc import _proc_entry, _proc_view
from .virtualization import PreflightError


_MAX_FD_SLOT = 2**31 - 1
# The scan cap accommodates two maximum-depth input directories per guest for a full roster.
_MAX_OPEN_FDS = 32 * 1024
_FD_NAME = re.compile(r"0|[1-9][0-9]{0,9}")
_DESCRIPTORS_PER_GUEST = 8
_TRANSIENT_DESCRIPTORS = 64


class QemuDescriptorCapacityError(PreflightError):
    """Native controller descriptor capacity could not be established."""


class InsufficientDescriptorHeadroom(QemuDescriptorCapacityError):
    """A stable inventory leaves too few slots below the soft limit."""


def _soft_descriptor_limit() -> int:
    import resource

    soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    if type(soft) is not int or not 0 < soft <= _MAX_FD_SLOT + 1:
        raise QemuDescriptorCapacityError("Native QEMU requires an explicit finite soft descriptor limit")
    return soft


def _scan_descriptor_slots(directory: int, fdinfo: int, mount: tuple[int, int], budget: Budget) -> frozenset[int]:
    slots: set[int] = set()
    with ExitStack() as stack:
        # Opening a fresh directory description avoids inheriting another scan's cursor.
        scan = _open_directory(stack, ".", parent=directory)
        _proc_entry(fdinfo, scan, mount)
        with os.scandir(scan) as entries:
            for entry in entries:
                budget.check()
                if len(slots) >= _MAX_OPEN_FDS or not _FD_NAME.fullmatch(entry.name):
                    raise QemuDescriptorCapacityError("The native controller descriptor inventory exceeds its reviewed format or bound")
                slot = int(entry.name)
                if slot > _MAX_FD_SLOT or slot in slots:
                    raise QemuDescriptorCapacityError("The native controller descriptor inventory contains an invalid or repeated slot")
                slots.add(slot)
        if scan not in slots or directory not in slots:
            raise QemuDescriptorCapacityError("The pinned proc view does not account for the current descriptor table")
    return frozenset(slots)


def _observe_descriptor_slots(namespace: PinnedNetworkNamespace, budget: Budget) -> frozenset[int]:
    with ExitStack() as stack:
        fdinfo, thread, mount = _proc_view(stack, namespace)
        directory = _descend(stack, namespace._proc_fd, *thread, "fd")
        _proc_entry(fdinfo, directory, mount)
        first = _scan_descriptor_slots(directory, fdinfo, mount, budget)
        if (
            not {namespace._proc_fd, namespace._ns_fd, fdinfo} <= first
            or _scan_descriptor_slots(directory, fdinfo, mount, budget) != first
        ):
            raise QemuDescriptorCapacityError("The native controller descriptor inventory changed or is incomplete")
        namespace.recheck()
        return first


def require_native_qemu_descriptor_capacity(namespace: PinnedNetworkNamespace, *, guest_count: int, budget: Budget) -> None:
    """Check controller descriptor headroom with the batch input handles held.

    The managed launcher retains two sockets, the original process directory
    and pidfd, and a second process directory and pidfd for each admitted guest.
    Budget eight slots per guest for those six handles plus per-guest margin.
    The shared 64-slot margin covers serially used socket/guard/exec pipes,
    nested proc and socket diagnostics, SQLite access, and retirement checks.
    Console, boot and output pins held by the native UDP caller already count
    as occupied. The scans count their own descriptors conservatively.

    This is a pre-reservation observation of the controller's soft limit. The
    controller owns its descriptor use during the batch. The check supplies
    no reservation against later unrelated opens, system-wide exhaustion or
    additional descriptors opened by QEMU within the child process.
    """
    if type(guest_count) is not int or not 1 <= guest_count <= MAX_MACHINES:
        raise QemuDescriptorCapacityError("Native QEMU descriptor capacity requires a bounded guest count")
    require_descriptor_headroom(namespace, retained=guest_count * _DESCRIPTORS_PER_GUEST, budget=budget)


def require_descriptor_headroom(namespace: PinnedNetworkNamespace, *, retained: int, budget: Budget) -> None:
    """Budget the caller's retained descriptors plus the shared transient margin."""
    if not _native_abi() or type(namespace) is not PinnedNetworkNamespace:
        raise QemuDescriptorCapacityError("Native QEMU descriptor capacity requires a pinned Linux namespace")
    if type(retained) is not int or not 0 <= retained <= _MAX_OPEN_FDS:
        raise QemuDescriptorCapacityError("Native QEMU descriptor capacity requires a bounded descriptor count")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise QemuDescriptorCapacityError("Native QEMU descriptor capacity requires a finite deadline")
    budget.check()
    try:
        soft = _soft_descriptor_limit()
        slots = _observe_descriptor_slots(namespace, budget)
        if _soft_descriptor_limit() != soft:
            raise QemuDescriptorCapacityError("The native controller's soft descriptor limit changed during inspection")
    except (QemuDescriptorCapacityError, TimeoutError):
        raise
    except (AttributeError, ImportError, OSError, ValueError) as exc:
        raise QemuDescriptorCapacityError("Could not verify native QEMU descriptor capacity") from exc
    budget.check()
    free = soft - sum(slot < soft for slot in slots)
    required = retained + _TRANSIENT_DESCRIPTORS
    if free < required:
        raise InsufficientDescriptorHeadroom(
            f"Native QEMU requires {required} free descriptor slots for this batch. "
            f"Observed {free} free slots below the soft limit of {soft}."
        )
