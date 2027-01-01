# SPDX-License-Identifier: GPL-3.0-or-later
"""Follow the four initial Windows inspection socket slots into the paused provider tables."""

from contextlib import ExitStack
import os
import stat

from .controller import Budget, ContainmentRejected
from .host_link_identity import HostLinkIdentityError, _identity, _open_directory, _read_entry
from .qemu_console_attachment import _FDINFO, _MAX_FDINFO
from .qemu_stream_attachment import QemuStreamAttachmentError, _socket_link_inode
from .windows_supervisor_arguments import ProviderLayout
from .windows_supervisor_peers import descriptor_links


SocketTable = tuple[tuple[int, tuple[int, int]], ...]
LiveSockets = tuple[SocketTable, SocketTable, SocketTable]
_ERROR = "The supervisor could not verify the Windows inspection socket handoff"


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected(_ERROR)


def _table(process: int, count: int, budget: Budget, *, controller: bool = False) -> SocketTable:
    """Read only metadata. Never acquire a controller or provider's socket."""
    budget.check()
    rows = []
    try:
        with ExitStack() as stack:
            directory = _open_directory(stack, "fd", parent=process)
            info = _open_directory(stack, "fdinfo", parent=process)
            for slot, target in descriptor_links(directory, budget):
                if not target.startswith("socket:"):
                    continue
                _require(slot >= 3 and len(rows) < count)
                inode = _socket_link_inode(target)
                name = str(slot)
                current = os.stat(name, dir_fd=directory)
                _require(stat.S_ISSOCK(current.st_mode) and current.st_ino == inode)
                fields = _FDINFO.match(_read_entry(info, name, _MAX_FDINFO))
                _require(fields is not None and int(fields[4]) == inode)
                flags = int(fields[2], 8)
                _require(flags & (os.O_ACCMODE | os.O_PATH) == os.O_RDWR)
                _require(not controller or flags & os.O_CLOEXEC)
                _require(os.readlink(name, dir_fd=directory) == target)
                rows.append((slot, _identity(current)))
        _require(len(rows) == count and len({identity for _, identity in rows}) == count)
        budget.check()
        return tuple(sorted(rows))
    except TimeoutError:
        raise
    except (HostLinkIdentityError, QemuStreamAttachmentError, OSError, OverflowError, ValueError) as exc:
        raise ContainmentRejected(_ERROR) from exc


def preflight_sockets(controller_directory: int, budget: Budget) -> SocketTable:
    """Record both ends of the monitor and TPM control pairs before either handoff."""
    return _table(controller_directory, 4, budget, controller=True)


def check_tpm_sockets(
    controller_directory: int, swtpm_directory: int, control_fd: int, initial: SocketTable, budget: Budget,
) -> None:
    """Only the TPM control endpoint may have left the controller at this stage."""
    original = dict(initial)
    _require(len(initial) == len(original) == len(set(original.values())) == 4 and control_fd in original)
    endpoint = original.pop(control_fd)
    _require(_table(controller_directory, 3, budget, controller=True) == tuple(sorted(original.items())))
    _require(_table(swtpm_directory, 1, budget) == ((control_fd, endpoint),))


def live_sockets(
    controller_directory: int, qemu_directory: int, swtpm_directory: int, layout: ProviderLayout,
    initial: SocketTable, budget: Budget,
) -> LiveSockets:
    """Require the original slots and two distinct additional endpoints after TPM negotiation."""
    controller = _table(controller_directory, 1, budget, controller=True)
    qemu = _table(qemu_directory, 3, budget)
    swtpm = _table(swtpm_directory, 2, budget)
    _require(len({identity for _, identity in controller + qemu + swtpm}) == 6)
    original = dict(initial)
    _require(len(initial) == len(original) == 4)
    monitor, link, control = layout.profile.monitor_fd, layout.profile.tpm_fd, layout.control_fd
    _require({monitor, link, control, controller[0][0]} == original.keys())
    _require(controller[0][1] == original[controller[0][0]])
    emulator = dict(qemu)
    _require(emulator.get(monitor) == original[monitor] and emulator.get(link) == original[link])
    _require(dict(swtpm).get(control) == original[control])
    return controller, qemu, swtpm
