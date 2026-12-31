# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify storage and standard streams while sampling the paused Windows providers."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
import stat
from typing import Literal

from .controller import Budget, ContainmentRejected
from .host_link_identity import HostLinkIdentityError, _identity, _open_directory, _read_entry
from .qemu_console_attachment import _FDINFO, _MAX_FDINFO
from .windows_assignment_file import ASSIGNMENT_FDINFO
from .windows_boot_assignment import AssignmentSource
from .windows_snapshot import _tpm_lock_info


Role = Literal["qemu", "swtpm"]
StorageSnapshot = tuple[tuple[int, int, int, int, int], ...]
_ERROR = "Windows inspection could not verify provider storage and standard streams"


def _require(valid: bool) -> None:
    if not valid:
        raise ContainmentRejected(_ERROR)


@dataclass(frozen=True, slots=True)
class InspectionStorage:
    code_fd: int
    vars_fd: int
    disk_fd: int
    state_fd: int
    assignment: AssignmentSource | None = None

    def __post_init__(self) -> None:
        numbers = (self.code_fd, self.vars_fd, self.disk_fd, self.state_fd)
        if self.assignment is not None:
            _require(type(self.assignment) is AssignmentSource and self.assignment.fd not in numbers)
        _require(all(type(fd) is int and fd >= 3 for fd in numbers) and len(set(numbers)) == 4)

    def observe(
        self, process: int, entries: dict[int, os.stat_result], role: Role, budget: Budget,
    ) -> StorageSnapshot:
        """Use the same bounded slot listing as the socket check. Read only proc metadata."""
        budget.check()
        try:
            null = os.stat(os.devnull, follow_symlinks=False)
            _require(stat.S_ISCHR(null.st_mode) and null.st_rdev == os.makedev(1, 3))
            required = {0: null, 1: null, 2: null}
            allowed = {}
            if role == "qemu":
                for fd, access in ((self.code_fd, os.O_RDONLY), (self.vars_fd, os.O_RDWR), (self.disk_fd, os.O_RDWR)):
                    info = os.fstat(fd)
                    _require(stat.S_ISREG(info.st_mode) and _identity(info) not in allowed)
                    required[fd] = info
                    allowed[_identity(info)] = access
                if self.assignment is not None:
                    source = self.assignment
                    source.recheck()
                    info = os.fstat(source.fd)
                    _require(source.matches(info) and _identity(info) not in allowed)
                    required[source.fd] = info
                    allowed[_identity(info)] = os.O_RDONLY
            else:
                _require(role == "swtpm")
                required[self.state_fd] = os.fstat(self.state_fd)
                _require(stat.S_ISDIR(required[self.state_fd].st_mode))
            _require(required.keys() <= entries.keys())

            snapshot = []
            lock_seen = False
            with ExitStack() as stack:
                fdinfo = _open_directory(stack, "fdinfo", parent=process)
                for slot, info in sorted(entries.items()):
                    budget.check()
                    if slot in required:
                        _require(os.path.samestat(info, required[slot]))
                    if slot < 3:
                        access = os.O_RDWR
                    elif stat.S_ISDIR(info.st_mode):
                        _require(role == "swtpm" and slot == self.state_fd)
                        access = os.O_RDONLY
                    elif stat.S_ISREG(info.st_mode):
                        if role == "swtpm":
                            _require(not lock_seen and os.path.samestat(info, _tpm_lock_info(self.state_fd)))
                            lock_seen = True
                            access = os.O_RDWR
                        else:
                            _require(_identity(info) in allowed)
                            access = allowed[_identity(info)]
                            if self.assignment is not None and self.assignment.matches(info):
                                _require(slot == self.assignment.fd)
                    else:
                        # The raw-file profile uses neither block devices nor
                        # handles to symlinks. Runtime devices need separate review.
                        _require(not (stat.S_ISBLK(info.st_mode) or stat.S_ISLNK(info.st_mode)))
                        continue
                    assigned = role == "qemu" and self.assignment is not None and slot == self.assignment.fd
                    pattern = ASSIGNMENT_FDINFO if assigned else _FDINFO
                    head = pattern.match(_read_entry(fdinfo, str(slot), _MAX_FDINFO))
                    _require(head is not None and int(head[4]) == info.st_ino)
                    flags = int(head[2], 8)
                    _require(flags & (os.O_PATH | os.O_ACCMODE | os.O_APPEND) == access)
                    if assigned:
                        _require(self.assignment.matches(info))
                    snapshot.append((slot, info.st_dev, info.st_ino, int(head[3]), flags))
            budget.check()
            return tuple(snapshot)
        except TimeoutError:
            raise
        except (OSError, ValueError, HostLinkIdentityError) as exc:
            raise ContainmentRejected(_ERROR) from exc
