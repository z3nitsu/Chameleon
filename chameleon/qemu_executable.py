# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin or verify the main executable of the enrolled Linux QEMU provider."""

import errno
import os
import platform
import re
import stat
import sys
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from math import inf
from pathlib import PurePosixPath
from struct import calcsize

from .boot_artifacts import BootArtifactError, _check_chain, _directory_chain, _entry_stat, _linux_flags, _state
from .controller import Budget
from .host_link_identity import HostLinkIdentityError, _require_procfs
from .virtualization import PreflightError, _QEMU_EMULATOR, _is_canonical_executable_path


_MAX_BYTES = 128 * 1024 * 1024
_CHUNK_BYTES = 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ELF_HEADER_BYTES = 64


class QemuExecutableError(PreflightError):
    """The enrolled QEMU main executable could not be verified."""


@dataclass(frozen=True, slots=True)
class QemuExecutableFacts:
    """Stable metadata and a digest of the sampled main executable file."""

    path: str
    sha256: str
    device: int
    inode: int
    size_bytes: int
    uid: int
    gid: int
    mode: int
    modified_ns: int
    changed_ns: int


@dataclass(frozen=True, slots=True)
class PinnedQemuExecutable:
    fd: int
    facts: QemuExecutableFacts
    recheck: Callable[[], None]


def _native_abi() -> bool:
    return sys.platform == "linux" and platform.machine() == "x86_64" and calcsize("@P") == 8


def _check_file(info: os.stat_result) -> None:
    mode = info.st_mode
    if (
        not stat.S_ISREG(mode) or info.st_uid != 0 or info.st_nlink < 1
        or not mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        or mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID)
        or not 0 < info.st_size <= _MAX_BYTES
    ):
        raise QemuExecutableError("QEMU executable type, ownership, mode or extent differs from the reviewed profile.")


def _hash_executable(descriptor: int, size: int, budget: Budget) -> str:
    digest = sha256()
    remaining = size
    while remaining:
        budget.check()
        chunk = os.read(descriptor, min(remaining, _CHUNK_BYTES))
        if not chunk:
            raise QemuExecutableError("The mapped QEMU executable shortened during inspection.")
        digest.update(chunk)
        remaining -= len(chunk)
    budget.check()
    if os.read(descriptor, 1):
        raise QemuExecutableError("The mapped QEMU executable grew during inspection.")
    return digest.hexdigest()


def _executable_facts(info: os.stat_result, digest: str, *, path: str) -> QemuExecutableFacts:
    return QemuExecutableFacts(
        path=path, sha256=digest, device=info.st_dev, inode=info.st_ino,
        size_bytes=info.st_size, uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode),
        modified_ns=info.st_mtime_ns, changed_ns=info.st_ctime_ns,
    )


def _require_native_elf(descriptor: int) -> None:
    header = os.pread(descriptor, _ELF_HEADER_BYTES, 0)
    if (
        len(header) != _ELF_HEADER_BYTES or header[:7] != b"\x7fELF\x02\x01\x01"
        or int.from_bytes(header[16:18], "little") not in (2, 3)  # ET_EXEC or ET_DYN (PIE).
        or int.from_bytes(header[18:20], "little") != 62  # EM_X86_64.
        or int.from_bytes(header[20:24], "little") != 1
        or int.from_bytes(header[52:54], "little") != _ELF_HEADER_BYTES
    ):
        raise QemuExecutableError("The enrolled QEMU executable lacks a native x86-64 ELF header.")


def _require_no_file_capabilities(descriptor: int) -> None:
    try:
        os.getxattr(descriptor, "security.capability")
    except OSError as exc:
        if exc.errno == errno.ENODATA:
            return
        raise QemuExecutableError("Could not verify the enrolled QEMU executable's file capabilities.") from exc
    raise QemuExecutableError("The enrolled QEMU executable has a file capability attribute.")


def open_qemu_launch_executable(
    expected_sha256: str, budget: Budget, *, executable_path: str = _QEMU_EMULATOR,
) -> AbstractContextManager[PinnedQemuExecutable]:
    """Hold the exact native executable FD for an enrolled descriptor-based launch.

    The caller protects the host's privileged writers, loader, and libraries
    throughout launch. This verifies only the opened main executable.
    """
    return _open_qemu_executable(expected_sha256, budget, executable_path=executable_path, native_launch=True)


def open_libvirt_qemu_executable(expected_sha256: str, budget: Budget) -> AbstractContextManager[PinnedQemuExecutable]:
    """Hold the installed libvirt emulator for path and mapped-file checks.

    Libvirt still opens the file by pathname. The caller excludes competing
    privileged writers and checks that the paused guest mapped the pinned file.
    This pin grants no authority for native descriptor execution.
    """
    return _open_qemu_executable(expected_sha256, budget, executable_path=_QEMU_EMULATOR, native_launch=False)


def open_inspection_interpreter(
    expected_sha256: str, budget: Budget, *, executable_path: str,
) -> AbstractContextManager[PinnedQemuExecutable]:
    """Pin a dedicated controller ELF under protected directories without listing their contents."""
    return _open_qemu_executable(
        expected_sha256, budget, executable_path=executable_path, native_launch=True, interpreter=True,
    )


@contextmanager
def _open_qemu_executable(
    expected_sha256: str, budget: Budget, *, executable_path: str, native_launch: bool, interpreter: bool = False,
) -> Iterator[PinnedQemuExecutable]:
    if not _native_abi() or (native_launch and (not hasattr(os, "getxattr") or not hasattr(os, "pread"))):
        raise QemuExecutableError("QEMU launch pinning requires native x86-64 Linux with descriptor inspection.")
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise QemuExecutableError("QEMU launch pinning requires an enrolled lowercase SHA-256 digest.")
    if not _is_canonical_executable_path(executable_path):
        raise QemuExecutableError("QEMU launch pinning requires a canonical absolute executable path.")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise QemuExecutableError("QEMU launch pinning requires a finite deadline.")
    budget.check()

    path = PurePosixPath(executable_path)
    with ExitStack() as owner:
        try:
            directory_flags, file_flags = _linux_flags()
            if interpreter:
                if not hasattr(os, "O_PATH"):
                    raise QemuExecutableError("Interpreter verification requires Linux path descriptors.")
                # A deployment can grant traversal of a root-owned directory without granting enumeration.
                directory_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            chain = _directory_chain(str(path.parent), 0, directory_flags, owner)
            if any(directory.initial.st_mode & (stat.S_IWGRP | stat.S_IWOTH) for directory in chain):
                raise QemuExecutableError("QEMU executable ancestors must deny group and other write access.")
            directory = chain[-1]
            initial = _entry_stat(path.name, directory.fd)
            _check_file(initial)
            if interpreter and initial.st_nlink != 1:
                raise QemuExecutableError("The controller interpreter requires a single protected name.")
            if native_launch and initial.st_dev != directory.initial.st_dev:
                raise QemuExecutableError("QEMU executable differs from the protected directory filesystem.")
            descriptor = os.open(path.name, file_flags, dir_fd=directory.fd)
            owner.callback(os.close, descriptor)
            expected = _state(initial, exact=True)
            if os.get_inheritable(descriptor) or _state(os.fstat(descriptor), exact=True) != expected:
                raise QemuExecutableError("The enrolled QEMU executable could not be pinned when opened.")
            if native_launch:
                _require_no_file_capabilities(descriptor)
                _require_native_elf(descriptor)
            digest = _hash_executable(descriptor, initial.st_size, budget)

            def recheck(*, exact_private: bool = False) -> None:
                try:
                    if native_launch:
                        _require_no_file_capabilities(descriptor)
                    if (
                        os.get_inheritable(descriptor)
                        or _state(os.fstat(descriptor), exact=True) != expected
                        or _state(_entry_stat(path.name, directory.fd), exact=True) != expected
                    ):
                        raise QemuExecutableError("The enrolled QEMU executable changed during inspection.")
                    _check_chain(chain, exact_private=exact_private)
                except (OSError, BootArtifactError) as exc:
                    raise QemuExecutableError("Could not recheck the enrolled QEMU executable.") from exc

            recheck(exact_private=True)
            if digest != expected_sha256:
                raise QemuExecutableError("The enrolled QEMU executable digest differs from its enrollment.")
            if os.lseek(descriptor, 0, os.SEEK_SET) != 0:
                raise QemuExecutableError("Could not rewind the enrolled QEMU executable.")
        except TimeoutError:
            raise
        except (OSError, BootArtifactError) as exc:
            raise QemuExecutableError("Could not safely pin the enrolled QEMU executable.") from exc
        budget.check()
        yield PinnedQemuExecutable(descriptor, _executable_facts(initial, digest, path=executable_path), recheck)


def _recheck_qemu_executable(process_dir: int, expected: QemuExecutableFacts, budget: Budget) -> None:
    """Match the hashed file's identity and metadata at the end of a larger observation."""
    budget.check()
    if not _is_canonical_executable_path(expected.path):
        raise QemuExecutableError("The mapped QEMU executable lacks a canonical enrolled path.")
    try:
        path = os.readlink("exe", dir_fd=process_dir)
        current = os.stat("exe", dir_fd=process_dir)
    except OSError as exc:
        raise QemuExecutableError("The mapped QEMU executable is no longer available.") from exc
    _check_file(current)
    if path != expected.path or _executable_facts(current, expected.sha256, path=expected.path) != expected:
        raise QemuExecutableError("The mapped QEMU executable changed across the observation.")
    budget.check()


def inspect_qemu_executable(process_dir: int, expected_sha256: str, budget: Budget) -> QemuExecutableFacts:
    """Hash the fixed procfs exe target under the caller's generation checks.

    The caller holds the pinned process directory for the enrolled QEMU task
    and brackets this sample with provider state and process generation checks.
    Existing procfs and executable read permissions must suffice. The result
    covers the main executable file at the sample and excludes loaded libraries,
    the rest of process memory, and authorization to run the guest.
    """
    if not _native_abi():
        raise QemuExecutableError("QEMU executable inspection requires native x86-64 Linux.")
    if type(process_dir) is not int or not 0 <= process_dir < 2**31:
        raise QemuExecutableError("QEMU executable inspection requires an anchored process directory.")
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise QemuExecutableError("QEMU executable inspection requires a canonical SHA-256 pin.")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise QemuExecutableError("QEMU executable inspection requires a finite deadline.")
    budget.check()

    try:
        _require_procfs(process_dir)
        if not stat.S_ISDIR(os.fstat(process_dir).st_mode):
            raise QemuExecutableError("QEMU executable inspection requires an anchored process directory.")
        if os.readlink("exe", dir_fd=process_dir) != _QEMU_EMULATOR:
            raise QemuExecutableError("The mapped executable does not have the enrolled QEMU path.")
        # The final procfs magic link identifies the mapped file itself. The
        # printed path is checked above and is never reopened as a pathname.
        initial = os.stat("exe", dir_fd=process_dir, follow_symlinks=True)
        _check_file(initial)
        expected_metadata = _state(initial, exact=True)
        budget.check()
        with ExitStack() as stack:
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
            descriptor = os.open("exe", flags, dir_fd=process_dir)
            stack.callback(os.close, descriptor)
            if os.get_inheritable(descriptor) or _state(os.fstat(descriptor), exact=True) != expected_metadata:
                raise QemuExecutableError("The mapped QEMU executable could not be pinned when opened.")
            digest = _hash_executable(descriptor, initial.st_size, budget)
            if (
                _state(os.fstat(descriptor), exact=True) != expected_metadata
                or _state(os.stat("exe", dir_fd=process_dir, follow_symlinks=True), exact=True) != expected_metadata
                or os.readlink("exe", dir_fd=process_dir) != _QEMU_EMULATOR
            ):
                raise QemuExecutableError("The mapped QEMU executable changed during inspection.")
            if digest != expected_sha256:
                raise QemuExecutableError("The mapped QEMU executable digest differs from its enrollment.")
    except TimeoutError:
        raise
    except (OSError, HostLinkIdentityError):
        raise QemuExecutableError("The enrolled QEMU main executable could not be read safely.") from None

    budget.check()
    return _executable_facts(initial, digest, path=_QEMU_EMULATOR)
