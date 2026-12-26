# SPDX-License-Identifier: GPL-3.0-or-later
"""Per-operator guest reservations shared by independent Linux controllers."""

from contextlib import ExitStack
import os
from pathlib import Path
import stat
from time import monotonic, sleep

from .application_capacity import MAX_GUESTS, check_capacity
from .boot_artifacts import _linux_flags
from .config import ConfigurationError

_PARENT = "/tmp"


def pool_path(uid: int) -> Path:
    return Path(_PARENT) / f".chameleon-guests-{uid}"


def _directory(stack: ExitStack, parent: int, name: str, flags: int, create: bool) -> int | None:
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
    try:
        fd = os.open(name, flags, dir_fd=parent)
    except FileNotFoundError:
        if create:
            raise
        return None
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_dev != os.fstat(parent).st_dev
            or not os.path.samestat(info, os.stat(name, dir_fd=parent, follow_symlinks=False))):
        raise ConfigurationError("Unsafe shared guest reservation directory")
    return fd


def _lock(fd: int, wait: float = 0) -> bool:
    import fcntl

    deadline = monotonic() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if monotonic() >= deadline:
                return False
            sleep(0.01)


def operator_pool(stack: ExitStack, *, create: bool) -> tuple[int, int | None]:
    """Pin the operator's private coordination directory under the sticky parent."""
    flags, _ = _linux_flags()
    parent = os.open(_PARENT, flags)
    stack.callback(os.close, parent)
    info = os.fstat(parent)
    if info.st_uid != 0 or not info.st_mode & stat.S_ISVTX:
        raise ConfigurationError("Require a root-owned sticky temporary directory")
    return parent, _directory(stack, parent, pool_path(os.geteuid()).name, flags, create)


class GuestReservations:
    """One lock per guest, retained by the controller through worker shutdown."""

    def __init__(self) -> None:
        self._held: dict[int, int] = {}

    def claim(self, stack: ExitStack, count: int) -> None:
        if self._held or not 1 <= count <= MAX_GUESTS:
            raise ConfigurationError("Invalid shared guest reservation")
        self._scan(stack, count)

    def other_guests(self) -> int:
        return self._scan(None, 0)

    def _scan(self, owner: ExitStack | None, count: int) -> int:
        # The short pool lock makes a whole group claim atomic. An explicit
        # close or controller death releases its slot locks without a PID scan.
        try:
            flags, _ = _linux_flags()
            with ExitStack() as scan, ExitStack() as selected:
                parent, pool = operator_pool(scan, create=bool(count))
                if pool is None:
                    if self._held:
                        raise ConfigurationError("Shared guest reservation disappeared")
                    return 0
                if not _lock(pool, wait=2):
                    raise ConfigurationError("Shared guest admission is busy")
                name = pool_path(os.geteuid()).name
                if not os.path.samestat(os.fstat(pool), os.stat(name, dir_fd=parent, follow_symlinks=False)):
                    raise ConfigurationError("Shared guest reservation directory changed")
                others = 0
                acquired = {}
                for index in range(MAX_GUESTS):
                    with ExitStack() as slot:
                        need = len(acquired) < count
                        fd = _directory(slot, pool, str(index), flags, need)
                        if index in self._held:
                            if fd is None or not os.path.sameopenfile(fd, self._held[index]):
                                raise ConfigurationError("Shared guest reservation changed")
                        elif fd is not None:
                            if not _lock(fd):
                                others += 1
                            elif need:
                                selected.enter_context(slot.pop_all())
                                acquired[index] = fd
                if owner is not None:
                    check_capacity(others + count)
                    if len(acquired) != count:
                        raise ConfigurationError("Shared guest reservations exhausted")
                    owner.enter_context(selected.pop_all())
                    self._held = acquired
                return others
        except ConfigurationError:
            raise
        except (OSError, ValueError) as exc:
            raise ConfigurationError("Could not verify shared guest reservations") from exc
