# SPDX-License-Identifier: GPL-3.0-or-later
"""Serialize cooperating Windows providers by VM identity across private restores."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
from uuid import UUID

from . import boot_artifacts as boot
from . import windows_snapshot as cold
from .config import ConfigurationError
from .controller import Budget
from .linux_file_publication import rename_noreplace, write_private_file


_ACTIVE = "active.json"


def _require(condition: bool) -> None:
    if not condition:
        raise ConfigurationError("Windows machine reservation is unavailable or changed")


def _present(directory: int, name: str) -> bool:
    try:
        boot._entry_stat(name, directory)
    except FileNotFoundError:
        return False
    return True


def _retired_name(run_id: str) -> str:
    return "retired-" + sha256(run_id.encode("ascii")).hexdigest() + ".json"


@dataclass(frozen=True, slots=True)
class MachineSlot:
    """One pre-provisioned directory per UUID. Its inode is never replaced."""

    chain: list[boot._Directory]
    flags: int
    retired: str

    @property
    def fd(self) -> int:
        return self.chain[-1].fd

    @classmethod
    def acquire(
        cls, stack: ExitStack, registry: Path | str, state: str, vm_uuid: str, run_id: str,
    ) -> "MachineSlot":
        _require(isinstance(registry, (str, Path)) and str(UUID(vm_uuid)) == vm_uuid)
        parent = cold._path(str(registry))
        source = cold._path(state)
        _require(not source.is_relative_to(parent) and not parent.is_relative_to(source))
        dirs, flags = boot._linux_flags()
        chain = boot._directory_chain(str(parent / vm_uuid), os.geteuid(), dirs, stack, exact_private=False)
        _require(len(chain) >= 3)
        for entry in chain[-2:]:
            _require(entry.initial.st_uid == os.geteuid() and stat.S_IMODE(entry.initial.st_mode) == 0o700)
        _require(chain[-1].initial.st_dev == chain[-2].initial.st_dev)
        slot = cls(chain, flags, _retired_name(run_id))
        # Hold an independent duplicate so replacing the descriptor with a
        # fresh open of the same inode cannot silently acquire a new lease.
        stack.callback(os.close, os.dup(slot.fd))
        slot.check()
        return slot

    def check(self) -> None:
        import fcntl

        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        boot._check_chain(self.chain, exact_private=False)

    def require_free(self) -> None:
        self.check()
        _require(not _present(self.fd, _ACTIVE) and not _present(self.fd, self.retired))

    def admit(self) -> None:
        # The previous controller may have stopped between an authorized
        # retirement rename and its directory sync. Require a durable view
        # before consuming the next writable copy.
        self.require_free()
        os.fsync(self.fd)
        self.require_free()

    def publish(self, stack: ExitStack, record: bytes, budget: Budget) -> "MachineClaim":
        self.require_free()
        written = write_private_file(self.fd, self.flags, _ACTIVE, record, os.geteuid(), before_write=budget.check)
        os.fsync(self.fd)
        claim = self.match(stack, record)
        _require(claim.name == _ACTIVE and boot._state(written, exact=True) == boot._state(claim.file.info, exact=True))
        return claim

    def match(self, stack: ExitStack, record: bytes) -> "MachineClaim":
        self.check()
        active = _present(self.fd, _ACTIVE)
        _require(active != _present(self.fd, self.retired))
        name = _ACTIVE if active else self.retired
        info = boot._entry_stat(name, self.fd)
        _require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                 and info.st_uid == os.geteuid() and info.st_nlink == 1
                 and info.st_dev == self.chain[-1].initial.st_dev and info.st_size == len(record))
        fd = cold._open(stack, self.fd, name, self.flags)
        claim = MachineClaim(self, name, cold._File(fd, info), record)
        claim.check()
        return claim


@dataclass(frozen=True, slots=True)
class MachineClaim:
    """A durable copy of the original restore marker, outside guest storage."""

    slot: MachineSlot
    name: str
    file: cold._File
    record: bytes

    def check(self) -> None:
        self.slot.check()
        other = self.slot.retired if self.name == _ACTIVE else _ACTIVE
        _require(not _present(self.slot.fd, other))
        self.file.check(self.slot.fd, self.name)
        _require(os.pread(self.file.fd, len(self.record) + 1, 0) == self.record)
        self.file.check(self.slot.fd, self.name)

    def retire(self) -> None:
        """Archive under lock. A retry may only confirm the exact previous publication."""
        self.check()
        if self.name == _ACTIVE:
            # This rename is the release point. Never roll back a completed
            # rename if confirmation fails or a controller is interrupted.
            rename_noreplace(self.slot.fd, self.name, self.slot.retired)
        os.fsync(self.slot.fd)
        with ExitStack() as stack:
            archived = self.slot.match(stack, self.record)
            _require(archived.name == self.slot.retired and os.path.samestat(archived.file.info, self.file.info))
