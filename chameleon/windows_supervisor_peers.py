# SPDX-License-Identifier: GPL-3.0-or-later
"""Match the two inspection pipes to the enrolled controller without opening its descriptors."""

from collections.abc import Iterator
from contextlib import ExitStack
import os
import stat

from .controller import Budget, ContainmentRejected
from .host_link_identity import (
    HostLinkIdentityError, _calling_proc_thread, _identity, _open_directory, _read_entry, _require_procfs,
)
from .qemu_console_attachment import _FD_NAME, _FDINFO
from .windows_supervisor_pipe import _Pipes, _require


def descriptor_links(directory: int, budget: Budget) -> Iterator[tuple[int, str]]:
    """Scan one freshly opened procfs fd directory without following the returned paths."""
    seen = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            budget.check()
            _require(len(seen) < 512 and _FD_NAME.fullmatch(entry.name) is not None)
            slot = int(entry.name)
            _require(slot < 2**31 and slot not in seen)
            seen.add(slot)
            yield slot, os.readlink(entry.name, dir_fd=directory)
    _require(bool(seen))


def _matches(directory: int, channel: _Pipes, budget: Budget) -> dict[tuple[int, int], int]:
    """Inspect procfs links only. Any occurrence in a provider, including stdio, is forbidden."""
    endpoints = {f"pipe:[{inode}]": (device, inode) for device, inode in channel.identities}
    _require(len(endpoints) == 2)
    matches = {}
    for slot, target in descriptor_links(directory, budget):
        identity = endpoints.get(target)
        if identity is not None:
            _require(slot >= 3 and identity not in matches)
            matches[identity] = slot
    return matches


def _slots(
    process: int, channel: _Pipes, budget: Budget, *, controller: bool,
) -> tuple[int, int]:
    request, reply = channel.identities
    writer = request if controller else reply
    with ExitStack() as stack:
        directory = _open_directory(stack, "fd", parent=process)
        info = _open_directory(stack, "fdinfo", parent=process)
        matches = _matches(directory, channel, budget)
        _require(len(matches) == 2)
        for identity, slot in matches.items():
            budget.check()
            name = str(slot)
            raw = _read_entry(info, name, 128)
            fields = _FDINFO.fullmatch(raw)
            mode = os.O_WRONLY if identity == writer else os.O_RDONLY
            _require(fields is not None and fields[1] == b"0" and int(fields[4]) == identity[1])
            _require(int(fields[2], 8) == mode | os.O_CLOEXEC | os.O_NONBLOCK)
            current = os.stat(name, dir_fd=directory)
            _require(stat.S_ISFIFO(current.st_mode) and _identity(current) == identity)
            _require(os.readlink(name, dir_fd=directory) == f"pipe:[{identity[1]}]")
            _require(_read_entry(info, name, 128) == raw)
    return matches[request], matches[reply]


def check_pipe_peers(
    channel: _Pipes, controller_directory: int, budget: Budget, *, expected: tuple[int, int] | None = None,
    provider_directories: tuple[int, ...] = (),
) -> tuple[int, int]:
    """Match the controller and supervisor ends and exclude copies in both live providers."""
    budget.check()
    _require(type(provider_directories) is tuple and len(provider_directories) in (0, 2))
    _require(all(type(fd) is int and fd >= 0 for fd in provider_directories))
    try:
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            caller = _calling_proc_thread(proc, stack)
            _require(channel._inspect() == channel.identities)
            local = _slots(caller, channel, budget, controller=False)
            _require(local == (channel.reader, channel.writer))
            remote = _slots(controller_directory, channel, budget, controller=True)
            _require(expected is None or remote == expected)
            if provider_directories:
                _require(len({_identity(os.fstat(fd)) for fd in provider_directories}) == 2)
                for process in provider_directories:
                    directory = _open_directory(stack, "fd", parent=process)
                    _require(not _matches(directory, channel, budget))
            _require(channel._inspect() == channel.identities)
            budget.check()
            return remote
    except TimeoutError:
        raise
    except (HostLinkIdentityError, OSError, OverflowError, ValueError) as exc:
        raise ContainmentRejected("The Windows supervision pipe endpoints could not be verified") from exc
