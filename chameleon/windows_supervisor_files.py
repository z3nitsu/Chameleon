# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare provider storage with the controller's retained descriptors from an outside observer."""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import os
from pathlib import PurePosixPath
import stat
from typing import TYPE_CHECKING

from .boot_artifacts import _state
from .controller import Budget, ContainmentRejected
from .host_link_identity import HostLinkIdentityError, _open_directory, _read_entry, _require_procfs
from .qemu_console_attachment import _FDINFO, _MAX_FDINFO
from .qemu_transport_preflight import _syscall
from .tap_descriptor import _KCMP_FILE, _SYS_KCMP, _native_abi
from .windows_assignment_file import ASSIGNMENT_FDINFO
from .windows_boot_assignment import AssignmentSource
from .windows_supervisor_arguments import ProviderLayout
from .windows_supervisor_peers import descriptor_links

if TYPE_CHECKING:
    from .windows_supervision import _Process


_ERROR = "The supervisor could not confirm the inherited Windows storage slots"
_MEMFD = "/memfd:chameleon-assignment (deleted)"
_LARGEFILE = 0o100000  # Native x86-64 procfs reports this bit even when os.O_LARGEFILE is zero.


def _require(valid: bool) -> None:
    if not valid:
        raise ContainmentRejected(_ERROR)


@dataclass(frozen=True, slots=True)
class _Slot:
    metadata: tuple[int, ...]
    number: int
    mount: int
    flags: int


StorageSample = tuple[_Slot, ...]


def _assignment_slots(process: int, budget: Budget) -> set[int]:
    with ExitStack() as stack:
        directory = _open_directory(stack, "fd", parent=process)
        return {slot for slot, target in descriptor_links(directory, budget) if target == _MEMFD}


def _sample(
    process: int, slot: int, *, expected: PurePosixPath | None, size: int | None, controller: bool,
    assignment: AssignmentSource | None = None,
) -> _Slot:
    # Only open procfs metadata. The supervisor never duplicates a guest storage handle.
    with ExitStack() as stack:
        directory = _open_directory(stack, "fd", parent=process)
        fdinfo = _open_directory(stack, "fdinfo", parent=process)
        name = str(slot)
        link = os.readlink(name, dir_fd=directory)
        if expected is not None:
            _require(link == str(expected))
        info = os.stat(name, dir_fd=directory)
        _require(info.st_uid == os.geteuid())
        if assignment is not None:
            _require(link == _MEMFD and info.st_mode == stat.S_IFREG | 0o400 and info.st_nlink == 0)
            _require(assignment.matches(info))
            access = os.O_RDONLY
        elif size is None:
            _require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700)
            access = os.O_RDONLY
        else:
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size)
            if expected is None:
                _require(stat.S_IMODE(info.st_mode) in (0o400, 0o444))
                access = os.O_RDONLY
            else:
                _require(stat.S_IMODE(info.st_mode) == 0o600)
                access = os.O_RDWR
        # A held flock can add rows after the standard procfs header.
        raw = _read_entry(fdinfo, name, _MAX_FDINFO)
        head = (ASSIGNMENT_FDINFO if assignment is not None else _FDINFO).match(raw)
        _require(head is not None and int(head[4]) == info.st_ino)
        flags = int(head[2], 8)
        _require(flags & (os.O_PATH | os.O_APPEND | os.O_DIRECT | os.O_ACCMODE) == access)
        _require(not controller or flags & os.O_CLOEXEC)
        if assignment is not None:
            _require(flags & ~os.O_CLOEXEC == _LARGEFILE)
            _require(_read_entry(fdinfo, name, _MAX_FDINFO) == raw)
        _require(os.readlink(name, dir_fd=directory) == link)
        _require(_state(os.stat(name, dir_fd=directory), exact=True) == _state(info, exact=True))
        return _Slot(_state(info, exact=True), slot, int(head[3]), flags)


def observe_inherited_storage(
    controller: "_Process", qemu: "_Process", swtpm: "_Process", layout: ProviderLayout, *,
    state: PurePosixPath, state_identity: tuple[int, int], budget: Budget, assignment: AssignmentSource | None = None,
) -> StorageSample:
    """Match inherited descriptions. Only the controller checks assignment bytes and seals."""
    budget.check()
    _require(_native_abi())
    _require(len({controller.pid, qemu.pid, swtpm.pid}) == 3)
    profile = layout.profile
    entries = [
        (swtpm, layout.state_fd, state, None, None),
        (qemu, profile.code_fd, None, profile.code_bytes, None),
        (qemu, profile.vars_fd, state / "uefi-vars.fd", profile.vars_bytes, None),
        (qemu, profile.disk_fd, state / "disk.raw", profile.disk_bytes, None),
    ]
    if assignment is not None:
        _require(type(assignment) is AssignmentSource)
        entries.append((qemu, assignment.fd, None, assignment.identity[2], assignment))
        slots = (profile.monitor_fd, profile.tpm_fd, layout.control_fd, *(entry[1] for entry in entries))
        _require(len(set(slots)) == len(slots))
    result = []
    try:
        compare = _syscall()
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            for role, slot, expected, size, source in entries:
                budget.check()
                controller.check(proc)
                role.check(proc)
                held = _sample(controller.directory, slot, expected=expected, size=size,
                               controller=True, assignment=source)
                if size is None:
                    _require(held.metadata[:2] == state_identity)
                elif expected is not None:
                    _require(held.metadata[0] == state_identity[0])
                inherited = _sample(role.directory, slot, expected=expected, size=size,
                                    controller=False, assignment=source)
                # Close-on-exec is per slot. Everything else, including the mount, must agree.
                _require(held.metadata == inherited.metadata and held.mount == inherited.mount)
                _require((held.flags ^ inherited.flags) & ~os.O_CLOEXEC == 0)
                _require(compare(
                    _SYS_KCMP, ctypes.c_int(controller.pid), ctypes.c_int(role.pid), ctypes.c_int(_KCMP_FILE),
                    ctypes.c_ulong(slot), ctypes.c_ulong(slot),
                ) == 0)
                if source is not None:
                    # hold_assignment retains one private duplicate. Only the published slot goes to QEMU.
                    owner = _assignment_slots(controller.directory, budget)
                    _require(slot in owner and len(owner) == 2 and min(owner) >= 3)
                    anchor, = owner - {slot}
                    _require(anchor not in slots)
                    duplicate = _sample(controller.directory, anchor, expected=None, size=size,
                                        controller=True, assignment=source)
                    _require(duplicate.mount == held.mount and duplicate.flags == held.flags)
                    _require(compare(
                        _SYS_KCMP, ctypes.c_int(controller.pid), ctypes.c_int(controller.pid), ctypes.c_int(_KCMP_FILE),
                        ctypes.c_ulong(slot), ctypes.c_ulong(anchor),
                    ) == 0)
                    _require(_assignment_slots(qemu.directory, budget) == {slot})
                    _require(not _assignment_slots(swtpm.directory, budget))
                    swtpm.check(proc)
                role.check(proc)
                controller.check(proc)
                result.append(inherited)
        _require(len({entry.metadata[:2] for entry in result}) == len(entries))
        budget.check()
        return tuple(result)
    except TimeoutError:
        raise
    except (HostLinkIdentityError, OSError, OverflowError, ValueError) as exc:
        raise ContainmentRejected(_ERROR) from exc
