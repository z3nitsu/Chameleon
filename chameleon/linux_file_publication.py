# SPDX-License-Identifier: GPL-3.0-or-later
"""Atomic no-replace publication within one pinned Linux directory."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
import ctypes
import errno
import os
from pathlib import Path
import stat
from uuid import uuid4

from . import boot_artifacts as boot
from .evidence import EvidenceError, _read_regular


_RENAME_NOREPLACE = 1  # Linux UAPI, include/uapi/linux/fs.h


def rename_noreplace(directory_fd: int, source: str, destination: str) -> None:
    """Install one directory entry with kernel-enforced exclusion."""
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except (AttributeError, OSError) as exc:
        raise OSError(errno.ENOSYS, "Atomic no-replace rename is unavailable") from exc
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    ctypes.set_errno(0)
    if rename(directory_fd, os.fsencode(source), directory_fd, os.fsencode(destination), _RENAME_NOREPLACE):
        raise OSError(ctypes.get_errno() or errno.EIO, "Atomic no-replace rename failed")


def write_private_file(
    directory_fd: int, file_flags: int, name: str, raw: bytes, uid: int,
    *, on_create: Callable[[int], None] | None = None, before_write: Callable[[], None] | None = None,
) -> os.stat_result:
    """Write one new, operator-owned file under a pinned directory descriptor."""
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise EvidenceError("Private output requires a single filename")
    descriptor = os.open(name, (file_flags & ~os.O_ACCMODE) | os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600, dir_fd=directory_fd)
    try:
        initial = os.fstat(descriptor)
        if (
            not stat.S_ISREG(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o600 or initial.st_uid != uid
            or initial.st_nlink != 1 or initial.st_size != 0 or initial.st_dev != os.fstat(directory_fd).st_dev
        ):
            raise EvidenceError("A new file is outside the private output policy")
        if on_create is not None:
            on_create(descriptor)
        pending = memoryview(raw)
        while pending:
            if before_write is not None:
                before_write()
            written = os.write(descriptor, pending)
            if not 0 < written <= len(pending):
                raise EvidenceError("A private file could not be written completely")
            pending = pending[written:]
        os.fsync(descriptor)
        final = os.fstat(descriptor)
        if (
            boot._identity(initial) != boot._identity(final) or final.st_nlink != 1 or final.st_size != len(raw)
            or boot._state(boot._entry_stat(name, directory_fd), exact=True) != boot._state(final, exact=True)
        ):
            raise EvidenceError("A private file changed during publication")
        return final
    finally:
        os.close(descriptor)


@contextmanager
def private_receipt_output(
    path: Path, *, excluded_directory: str | None = None, expected_parent: os.stat_result | None = None,
    check_parent: Callable[[int], None] | None = None,
) -> Iterator[Callable[[bytes], None]]:
    """Publish a single private receipt under a new name in an operator-owned Linux directory.

    Only a completed file is installed. Storage failures may leave a private
    staging file. The caller must keep the directory exclusive throughout.
    An optional guard checks the opened parent before creation, each write
    and the final rename. A refusal preserves any staged bytes.
    """
    if not isinstance(path, Path) or not boot._canonical_path(path.as_posix()) or path.parent == Path(path.anchor):
        raise EvidenceError("A receipt requires a canonical absolute Linux path")
    if excluded_directory is not None and (
        not boot._canonical_path(excluded_directory) or path.is_relative_to(excluded_directory)
    ):
        raise EvidenceError("The receipt must be outside the observed directory")
    with ExitStack() as stack:
        try:
            directory_flags, file_flags = boot._linux_flags()
            uid = os.geteuid()
            chain = boot._directory_chain(str(path.parent), uid, directory_flags, stack)
            parent = chain[-1]
            if expected_parent is not None and not os.path.samestat(parent.initial, expected_parent):
                raise EvidenceError("Receipt directory differs from the leased directory")
            if stat.S_IMODE(parent.initial.st_mode) != 0o700:
                raise EvidenceError("The receipt directory requires mode 0700")
            if excluded_directory is not None:
                excluded = boot._directory_chain(excluded_directory, uid, directory_flags, stack)
                if os.path.samestat(parent.initial, excluded[-1].initial):
                    raise EvidenceError("The receipt directory aliases the observed directory")
            boot._check_chain(chain)
            try:
                boot._entry_stat(path.name, parent.fd)
            except FileNotFoundError:
                pass
            else:
                raise EvidenceError("Choose a new receipt name")
        except boot.BootArtifactError as exc:
            raise EvidenceError("Could not pin the private receipt directory") from exc

        available = True

        def check_destination() -> None:
            if check_parent is not None:
                check_parent(parent.fd)
            boot._check_chain(chain, exact_private=False)

        def publish(raw: bytes) -> None:
            nonlocal available
            if not available:
                raise EvidenceError("Receipt output is closed or already used")
            available = False
            if type(raw) is not bytes or not raw:
                raise EvidenceError("An empty or invalid receipt cannot be published")
            staging = f".receipt-{uuid4().hex}.pending"
            try:
                check_destination()
                if excluded_directory is not None:
                    boot._check_chain(excluded)
                written = write_private_file(parent.fd, file_flags, staging, raw, uid,
                                             before_write=check_destination if check_parent is not None else None)
                os.fsync(parent.fd)
                check_destination()
                if boot._state(boot._entry_stat(staging, parent.fd), exact=True) != boot._state(written, exact=True):
                    raise EvidenceError("The staged receipt changed before publication")
                rename_noreplace(parent.fd, staging, path.name)
                os.fsync(parent.fd)
                with _read_regular(Path(path.name), len(raw), directory_fd=parent.fd) as stream:
                    current = os.fstat(stream.fileno())
                    if boot._identity(current) != boot._identity(written) or stream.read(len(raw) + 1) != raw:
                        raise EvidenceError("The installed receipt differs from the staged bytes")
                    if boot._state(boot._entry_stat(path.name, parent.fd), exact=True) != boot._state(current, exact=True):
                        raise EvidenceError("The installed receipt changed during verification")
                boot._check_chain(chain, exact_private=False)
            except boot.BootArtifactError as exc:
                raise EvidenceError("The receipt directory changed during publication") from exc

        try:
            yield publish
        finally:
            available = False
