# SPDX-License-Identifier: GPL-3.0-or-later
"""Hold the protected, independently enrolled state of a native QEMU batch."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import os
from pathlib import PurePosixPath
import re
import stat
from threading import current_thread

from .boot_artifacts import (
    BootArtifactError, _Directory, _canonical_path, _check_chain, _directory_chain, _entry_stat, _linux_flags, _state,
)
from .controller import RecoveryRequired
from .network_environment import MAX_MACHINES
from .qemu_batch_journal import BatchMember, QemuBatchJournal


_DATABASE = "batch.sqlite3"
_SQLITE_MAGIC = b"SQLite format 3\0"
_SQLITE_HEADER_BYTES = 100
_ROLLBACK_MAGIC = bytes.fromhex("d9d505f920a163d7")
_MAX_U64 = 2**64 - 1
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class NativeQemuStateEnrollment:
    """The original private journal path and its physical deployment identity."""

    root: PurePosixPath
    uid: int
    device: int
    directory_inode: int
    journal_inode: int
    deployment_sha256: str
    members: tuple[BatchMember, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.root, PurePosixPath) or not _canonical_path(self.root.as_posix()):
            raise ValueError("Native QEMU state requires a canonical absolute Linux directory")
        if type(self.uid) is not int or not 0 < self.uid < 2**32 - 1:
            raise ValueError("Native QEMU state requires an enrolled unprivileged Linux UID")
        if (
            type(self.device) is not int or not 0 <= self.device <= _MAX_U64
            or any(type(inode) is not int or not 0 < inode <= _MAX_U64 for inode in (self.directory_inode, self.journal_inode))
            or self.directory_inode == self.journal_inode
        ):
            raise ValueError("Native QEMU state requires exact, distinct directory and journal inode identities")
        if type(self.deployment_sha256) is not str or _SHA256.fullmatch(self.deployment_sha256) is None:
            raise ValueError("Native QEMU state requires an enrolled deployment digest")
        if (
            type(self.members) is not tuple or not 1 <= len(self.members) <= MAX_MACHINES
            or any(type(member) is not BatchMember for member in self.members)
            or len({(member.instance_id, member.machine_id) for member in self.members}) != len(self.members)
            or len({member.domain_uuid for member in self.members}) != len(self.members)
        ):
            raise ValueError("Native QEMU state requires a bounded, distinct deployment roster")


def _require_directory(info: os.stat_result, enrollment: NativeQemuStateEnrollment) -> None:
    if (
        not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != enrollment.uid
        or (info.st_dev, info.st_ino) != (enrollment.device, enrollment.directory_inode)
    ):
        raise RecoveryRequired("Native QEMU state requires its original owned 0700 directory")


def _require_file(info: os.stat_result, enrollment: NativeQemuStateEnrollment, *, main: bool) -> None:
    if (
        not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != enrollment.uid
        or info.st_nlink != 1 or info.st_dev != enrollment.device
        or (main and info.st_ino != enrollment.journal_inode)
    ):
        raise RecoveryRequired("Native QEMU state has an unsafe or unenrolled SQLite file")


def _optional_file(directory: int, name: str) -> os.stat_result | None:
    try:
        return _entry_stat(name, directory)
    except FileNotFoundError:
        return None


def _require_rollback_sidecars(directory: int, file_flags: int, enrollment: NativeQemuStateEnrollment) -> None:
    if any(_optional_file(directory, _DATABASE + suffix) is not None for suffix in ("-wal", "-shm")):
        raise RecoveryRequired("Native QEMU state does not permit SQLite WAL or SHM sidecars")
    name = _DATABASE + "-journal"
    before = _optional_file(directory, name)
    if before is None:
        return
    _require_file(before, enrollment, main=False)
    descriptor = os.open(name, file_flags, dir_fd=directory)
    try:
        snapshot = _state(before, exact=True)
        if _state(os.fstat(descriptor), exact=True) != snapshot:
            raise RecoveryRequired("The native QEMU rollback journal changed while opening")
        magic_bytes = len(_ROLLBACK_MAGIC)
        head_size = min(before.st_size, magic_bytes)
        head = os.pread(descriptor, head_size, 0)
        # A zero header can remain after death before the journal becomes hot.
        if head not in (b"\0" * head_size, _ROLLBACK_MAGIC):
            raise RecoveryRequired("The native QEMU rollback journal has an invalid header")
        if before.st_size >= magic_bytes:
            tail = os.pread(descriptor, magic_bytes, before.st_size - magic_bytes)
            if len(tail) != magic_bytes or tail == _ROLLBACK_MAGIC:
                # A super-journal footer lets SQLite look up another pathname.
                raise RecoveryRequired("The native QEMU rollback journal has an unexpected trailer")
        if any(_state(info, exact=True) != snapshot for info in (os.fstat(descriptor), _entry_stat(name, directory))):
            raise RecoveryRequired("The native QEMU rollback journal changed while reading")
    finally:
        os.close(descriptor)


class NativeQemuStateLease:
    """An exclusive directory lease held through all native provider resources."""

    def __init__(
        self, enrollment: NativeQemuStateEnrollment, chain: list[_Directory], database_fd: int, file_flags: int, recover: bool,
    ) -> None:
        self._enrollment = enrollment
        self._chain = chain
        self._database_fd = database_fd
        self._file_flags = file_flags
        self._recover = recover
        self._pid = os.getpid()
        self._thread = current_thread()
        self._active = True
        self._journal: QemuBatchJournal | None = None

    @property
    def recover(self) -> bool:
        return self._recover

    @property
    def journal(self) -> QemuBatchJournal:
        self.recheck()
        if self._journal is None:
            raise RecoveryRequired("The native QEMU journal has not been opened under its state lease")
        return self._journal

    def recheck(self) -> None:
        """Require the same caller and path pins before and after SQLite access."""
        if not self._active or self._pid != os.getpid() or self._thread is not current_thread():
            raise RecoveryRequired("The native QEMU state lease is closed or belongs to a different caller")
        enrollment = self._enrollment
        try:
            if os.getresuid() != (enrollment.uid,) * 3:
                raise RecoveryRequired("The native QEMU state lease requires its enrolled Linux UID")
            _check_chain(self._chain)
            root = self._chain[-1].fd
            _require_directory(os.fstat(root), enrollment)
            _require_file(os.fstat(self._database_fd), enrollment, main=True)
            _require_file(_entry_stat(_DATABASE, root), enrollment, main=True)
            if os.get_inheritable(root) or os.get_inheritable(self._database_fd):
                raise RecoveryRequired("Native QEMU state descriptors must be close-on-exec")
            header = os.pread(self._database_fd, _SQLITE_HEADER_BYTES, 0)
            if len(header) != _SQLITE_HEADER_BYTES or not header.startswith(_SQLITE_MAGIC) or header[18:20] != b"\x01\x01":
                raise RecoveryRequired("Native QEMU state requires a SQLite database header in rollback mode")
            _require_rollback_sidecars(root, self._file_flags, enrollment)
        except (BootArtifactError, OSError) as exc:
            raise RecoveryRequired("Could not recheck the protected native QEMU state files") from exc


@contextmanager
def open_native_qemu_state(
    enrollment: NativeQemuStateEnrollment, *, recover: bool = False, operator_authorized: bool,
) -> Iterator[NativeQemuStateLease]:
    """Open the original database under a nonblocking Linux directory lock.

    The owner supplies a trusted local filesystem and excludes other writers
    with access as root or the enrolled UID. SQLite opens the canonical path,
    whose eligibility is rechecked around access while its inode is held.
    Recovery may use SQLite's normal rollback for an interrupted write.
    """
    if operator_authorized is not True or type(recover) is not bool or type(enrollment) is not NativeQemuStateEnrollment:
        raise RecoveryRequired("Native QEMU state requires explicit operator authority and the enrolled deployment")
    with ExitStack() as stack:
        try:
            directory_flags, file_flags = _linux_flags()
            import fcntl

            if os.getresuid() != (enrollment.uid,) * 3:
                raise RecoveryRequired("Native QEMU state requires the enrolled unprivileged Linux UID")
            chain = _directory_chain(enrollment.root.as_posix(), enrollment.uid, directory_flags, stack)
            root = chain[-1].fd
            _require_directory(chain[-1].initial, enrollment)
            try:
                fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RecoveryRequired("The native QEMU state directory already has a lease") from exc
            _require_file(_entry_stat(_DATABASE, root), enrollment, main=True)
            database = os.open(_DATABASE, file_flags, dir_fd=root)
            stack.callback(os.close, database)
        except (BootArtifactError, OSError) as exc:
            raise RecoveryRequired("Could not pin the enrolled native QEMU state") from exc

        # SQLite can create and remove its rollback sidecar. Rechecks retain
        # directory identity and permissions without freezing its timestamps.
        chain[-1] = replace(chain[-1], private=False)
        lease = NativeQemuStateLease(enrollment, chain, database, file_flags, recover)
        try:
            lease.recheck()
            lease._journal = QemuBatchJournal(
                enrollment.root / _DATABASE, deployment_sha256=enrollment.deployment_sha256, members=enrollment.members,
                existing_only=True, recover_interrupted_write=recover, verify_storage=lease.recheck,
            )
            lease.recheck()
            yield lease
            lease.recheck()
        finally:
            lease._active = False
