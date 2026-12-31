# SPDX-License-Identifier: GPL-3.0-or-later
"""Hold a sealed, read-only Windows trial assignment for explicit provider inheritance."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import os
import re
import stat
import sys

from .controller import ContainmentRejected
from .host_link_identity import HostLinkIdentityError, _open_directory, _require_procfs
from .windows_deployment import require_operator
from .windows_guest_machine import _ASSIGNMENT


_ERROR = "Cannot establish the sealed Windows assignment"
# An anonymous shmem mount can report zero. Never apply this grammar to disk files.
ASSIGNMENT_FDINFO = re.compile(
    rb"pos:\t(0)\nflags:\t(0[0-7]{1,11})\nmnt_id:\t(0|[1-9][0-9]{0,19})\n"
    rb"ino:\t([1-9][0-9]{0,19})\n\Z",
)


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected(_ERROR)


def _seals() -> int:
    import fcntl

    return fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL


def _check(fd: int, original: os.stat_result, digest: str, seals: int) -> None:
    import fcntl

    info = os.fstat(fd)
    _require(os.path.samestat(info, original) and info.st_mode == stat.S_IFREG | 0o400
             and info.st_uid == os.geteuid() and info.st_nlink == 0 and info.st_size == original.st_size
             and info.st_ctime_ns == original.st_ctime_ns and info.st_mtime_ns == original.st_mtime_ns)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    _require(flags & (os.O_ACCMODE | os.O_PATH | os.O_APPEND | os.O_NONBLOCK) == os.O_RDONLY)
    _require(not os.get_inheritable(fd) and fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals == seals)
    _require(0 < info.st_size <= 8205 and os.lseek(fd, 0, os.SEEK_CUR) == 0)
    data = os.pread(fd, info.st_size + 1, 0)
    _require(len(data) == info.st_size and _ASSIGNMENT.fullmatch(data) is not None
             and sha256(data).hexdigest() == digest)


def verify_assignment(fd: int, identity: tuple[int, int, int, int, int], digest: str) -> None:
    """Recheck the sealed source in the controller without disturbing its offset."""
    try:
        require_operator()
        info = os.fstat(fd)
        _require(identity == (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns))
        _check(fd, info, digest, _seals())
    except (AttributeError, ImportError, OSError, ValueError):
        raise ContainmentRejected(_ERROR) from None


@contextmanager
def hold_assignment(data: bytes) -> Iterator[int]:
    """Borrow the slot until provider retirement. Keep the controller's descriptor table private.

    Linux 6.10 or later is required. The provider must reopen the slot read-only
    or use positional reads so the controller's shared offset stays at zero.
    """
    _require(type(data) is bytes and _ASSIGNMENT.fullmatch(data) is not None and sys.platform == "linux")
    with ExitStack() as held:
        try:
            require_operator()
            import fcntl

            # F_LINUX_SPECIFIC_BASE + 3, also on Python versions predating the constant.
            query = getattr(fcntl, "F_DUPFD_QUERY", 1027)
            seals = _seals()
            digest = sha256(data).hexdigest()
            with ExitStack() as temporary:
                writer = os.memfd_create("chameleon-assignment", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                temporary.callback(os.close, writer)
                os.fchmod(writer, 0o400)
                _require(os.write(writer, data) == len(data))
                fcntl.fcntl(writer, fcntl.F_ADD_SEALS, seals)
                original = os.fstat(writer)
                directory = _open_directory(temporary, "/proc/self/fd")
                _require_procfs(directory)
                anchor = os.open(str(writer), os.O_RDONLY | os.O_CLOEXEC, dir_fd=directory)
                held.callback(os.close, anchor)
            _check(anchor, original, digest, seals)
            _require(fcntl.fcntl(anchor, query, anchor) == 1)
            fd = fcntl.fcntl(anchor, fcntl.F_DUPFD_CLOEXEC, 3)
        except (AttributeError, ImportError, HostLinkIdentityError, OSError, ValueError):
            raise ContainmentRejected(_ERROR) from None

        try:
            try:
                _check(fd, original, digest, seals)
            except (OSError, ValueError):
                raise ContainmentRejected(_ERROR) from None
            yield fd
        finally:
            try:
                # A replaced slot belongs to someone else, even if it names the same sealed inode.
                _require(fcntl.fcntl(anchor, query, fd) == 1)
                try:
                    _check(fd, original, digest, seals)
                finally:
                    os.close(fd)
            except (OSError, ValueError):
                raise ContainmentRejected(_ERROR) from None
