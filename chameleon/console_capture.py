# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe bounded bytes from enrolled output-only console logs."""

import os
import stat
import sys
from contextlib import ExitStack
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path, PurePosixPath

from . import boot_artifacts, virtlogd


DEFAULT_CONSOLE_BYTES = 64 * 1024
MAX_CONSOLE_BYTES = 1024 * 1024
_READ_SIZE = 64 * 1024


class ConsoleCaptureError(RuntimeError):
    """The console log could not be read as the stable, enrolled file."""


class CaptureEnd(StrEnum):
    EOF = "eof"
    OVERFLOW = "overflow"


@dataclass(frozen=True, slots=True)
class LogIdentity:
    device: int
    inode: int

    def __post_init__(self) -> None:
        if type(self.device) is not int or self.device < 0 or type(self.inode) is not int or self.inode <= 0:
            raise ValueError("Console log enrollment requires a device and a positive inode")


@dataclass(frozen=True, slots=True)
class ConsoleCaptureResult:
    """Retained raw bytes and their extent within the stable local log."""

    data: bytes
    end: CaptureEnd
    size_bytes: int
    identity: LogIdentity


@dataclass(frozen=True, slots=True)
class ActiveConsolePrefix:
    """One verified prefix of an enrolled, still-active console log."""

    identity: LogIdentity
    observed_size_bytes: int
    data: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class _FileState:
    identity: LogIdentity
    size: int
    modified_ns: int
    changed_ns: int

    @classmethod
    def from_stat(cls, info: os.stat_result) -> "_FileState":
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ConsoleCaptureError("The console log must be a regular file with exactly one hard link")
        return cls(LogIdentity(info.st_dev, info.st_ino), info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_flags() -> int:
    if sys.platform != "linux" or not hasattr(os, "O_NOFOLLOW"):
        raise ConsoleCaptureError("Reading an enrolled console log requires Linux with no-follow support")
    return os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


def _read_prefix(descriptor: int, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = os.read(descriptor, min(_READ_SIZE, length - len(data)))
        if not chunk:
            raise ConsoleCaptureError("The console log shortened during the read")
        data.extend(chunk)
    return bytes(data)


def read_console_log(
    path: Path, *, expected_identity: LogIdentity, max_bytes: int = DEFAULT_CONSOLE_BYTES
) -> ConsoleCaptureResult:
    """Read from a private, stable local log after externally verified VM shutdown.

    The result describes the observed local file extent. The supervisor owns
    output-only/runtime storage validation, guest shutdown, and evidence coverage.
    """
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_CONSOLE_BYTES:
        raise ValueError(f"Console byte limit must be between 1 and {MAX_CONSOLE_BYTES}")
    flags = _open_flags()
    try:
        initial = _FileState.from_stat(path.lstat())
        if initial.identity != expected_identity:
            raise ConsoleCaptureError("The console log differs from its enrolled identity")

        descriptor = os.open(path, flags)
        try:
            opened = _FileState.from_stat(os.fstat(descriptor))
            if (
                opened.identity != initial.identity or opened.size != initial.size
                or opened.modified_ns != initial.modified_ns
            ):
                raise ConsoleCaptureError("The console log changed while being opened")

            data = _read_prefix(descriptor, min(initial.size, max_bytes))

            if _FileState.from_stat(os.fstat(descriptor)) != opened or _FileState.from_stat(path.lstat()) != initial:
                raise ConsoleCaptureError("The console log changed during the read")
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise ConsoleCaptureError("The enrolled console log could not be read") from exc

    end = CaptureEnd.OVERFLOW if initial.size > max_bytes else CaptureEnd.EOF
    return ConsoleCaptureResult(data, end, initial.size, initial.identity)


def _console_directory(
    path: PurePosixPath, directory_identity: LogIdentity, owner_uid: int, flags: int, stack: ExitStack
) -> list[boot_artifacts._Directory]:
    return _pinned_console_directory(path.parent, directory_identity, owner_uid, flags, stack)


def _pinned_console_directory(
    directory: PurePosixPath, directory_identity: LogIdentity, owner_uid: int, flags: int, stack: ExitStack
) -> list[boot_artifacts._Directory]:
    chain = boot_artifacts._directory_chain(str(directory), owner_uid, flags, stack)
    parent = chain[-1].initial
    if LogIdentity(parent.st_dev, parent.st_ino) != directory_identity:
        raise ConsoleCaptureError("The console directory differs from the verified boot directory")
    return chain


def _select_console_owner(info: os.stat_result, owner_uid: int, qemu_uid: int | None) -> int:
    """Select the exact file owner from the original and the enrolled QEMU UID."""
    if not boot_artifacts._valid_uid(owner_uid) or (
        qemu_uid is not None and (not boot_artifacts._valid_uid(qemu_uid) or qemu_uid == 0)
    ):
        raise ConsoleCaptureError("The console requires an enrolled owner and an optional non-root QEMU UID")
    if info.st_uid == owner_uid:
        return owner_uid
    if qemu_uid is not None and info.st_uid == qemu_uid:
        return qemu_uid
    raise ConsoleCaptureError("The console log must have its enrolled owner and mode 0600")


def _enrolled_console_state(info: os.stat_result, expected_identity: LogIdentity, owner_uid: int) -> _FileState:
    state = _FileState.from_stat(info)
    if state.identity != expected_identity:
        raise ConsoleCaptureError("The console log differs from its enrolled identity")
    if info.st_uid != owner_uid or stat.S_IMODE(info.st_mode) != 0o600:
        raise ConsoleCaptureError("The console log must have its enrolled owner and mode 0600")
    return state


def _empty_console_state(info: os.stat_result, expected_identity: LogIdentity, owner_uid: int) -> _FileState:
    state = _enrolled_console_state(info, expected_identity, owner_uid)
    if state.size != 0:
        raise ConsoleCaptureError("The enrolled console log must be empty")
    return state


def _check_rollovers(name: str, parent_fd: int) -> None:
    # Libvirt 12.0.0 indexes the reviewed backup names from zero.
    for index in range(virtlogd._BACKUPS):
        try:
            boot_artifacts._entry_stat(f"{name}.{index}", parent_fd)
        except FileNotFoundError:
            continue
        raise ConsoleCaptureError("A prior console rollover exists for the reviewed virtlogd profile")


def _enrolled_console_path(
    path: Path, *, expected_identity: LogIdentity, directory_identity: LogIdentity, owner_uid: int
) -> PurePosixPath:
    if not isinstance(path, Path) or not boot_artifacts._canonical_path(path.as_posix()):
        raise ConsoleCaptureError("The enrolled console requires a canonical absolute Linux path")
    canonical_path = PurePosixPath(path.as_posix())
    if canonical_path.parent == PurePosixPath("/"):
        raise ConsoleCaptureError("The enrolled console requires a canonical absolute Linux path")
    if (
        not isinstance(expected_identity, LogIdentity) or not isinstance(directory_identity, LogIdentity)
        or expected_identity.device != directory_identity.device or not boot_artifacts._valid_uid(owner_uid)
    ):
        raise ConsoleCaptureError(
            "The console requires enrolled identities on the boot directory filesystem and a numeric owner"
        )
    return canonical_path


def verify_empty_console(
    path: Path, *, expected_identity: LogIdentity, directory_identity: LogIdentity, owner_uid: int,
    qemu_uid: int | None = None,
) -> None:
    """Check a paused sink, allowing the enrolled QEMU UID after a DAC handoff."""
    canonical_path = _enrolled_console_path(
        path, expected_identity=expected_identity, directory_identity=directory_identity, owner_uid=owner_uid,
    )
    try:
        directory_flags, file_flags = boot_artifacts._linux_flags()
        with ExitStack() as stack:
            chain = _console_directory(canonical_path, directory_identity, owner_uid, directory_flags, stack)
            parent_fd = chain[-1].fd
            name = canonical_path.name
            entry = boot_artifacts._entry_stat(name, parent_fd)
            file_owner = owner_uid if qemu_uid is None else _select_console_owner(entry, owner_uid, qemu_uid)
            initial = _empty_console_state(entry, expected_identity, file_owner)
            _check_rollovers(name, parent_fd)
            descriptor = os.open(name, file_flags, dir_fd=parent_fd)
            stack.callback(os.close, descriptor)
            if _empty_console_state(os.fstat(descriptor), expected_identity, file_owner) != initial:
                raise ConsoleCaptureError("The empty console log changed while being opened")
            if os.read(descriptor, 1):
                raise ConsoleCaptureError("The enrolled console log must be empty")
            _check_rollovers(name, parent_fd)
            if (
                _empty_console_state(os.fstat(descriptor), expected_identity, file_owner) != initial
                or _empty_console_state(
                    boot_artifacts._entry_stat(name, parent_fd), expected_identity, file_owner
                ) != initial
            ):
                raise ConsoleCaptureError("The console log changed during admission inspection")
            boot_artifacts._check_chain(chain)
    except boot_artifacts.BootArtifactError as exc:
        raise ConsoleCaptureError(str(exc)) from exc
    except OSError as exc:
        raise ConsoleCaptureError("The enrolled empty console could not be safely inspected") from exc


def _check_append_progress(before: _FileState, after: _FileState, limit: int) -> None:
    if not before.size <= after.size <= limit or (before.size == after.size and before != after):
        raise ConsoleCaptureError("The active console shortened, rewrote bytes, or exceeded the startup limit")


def read_active_console_prefix(
    path: Path, *, expected_identity: LogIdentity, directory_identity: LogIdentity, owner_uid: int,
    max_bytes: int = DEFAULT_CONSOLE_BYTES, previous: ActiveConsolePrefix | None = None, qemu_uid: int | None = None,
) -> ActiveConsolePrefix:
    """Read the same anchored prefix twice, tolerating growth by the enrolled writer.

    The caller verifies the initially empty console and exclusive append writer
    before starting the provider, then carries the prior prefix across samples.
    An optional enrolled QEMU UID accounts for a DAC handoff before the sample.
    This operation observes startup bytes. Terminal extent and runtime identity
    are separate facts that the caller verifies with its provider.
    """
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_CONSOLE_BYTES:
        raise ValueError(f"Console byte limit must be between 1 and {MAX_CONSOLE_BYTES}")
    canonical_path = _enrolled_console_path(
        path, expected_identity=expected_identity, directory_identity=directory_identity, owner_uid=owner_uid,
    )
    if previous is not None and (
        type(previous) is not ActiveConsolePrefix or previous.identity != expected_identity
        or type(previous.data) is not bytes or type(previous.observed_size_bytes) is not int
        or not len(previous.data) <= previous.observed_size_bytes <= max_bytes
    ):
        raise ConsoleCaptureError("The previous startup prefix differs from the current console enrollment")

    try:
        directory_flags, file_flags = boot_artifacts._linux_flags()
        with ExitStack() as stack:
            chain = _console_directory(canonical_path, directory_identity, owner_uid, directory_flags, stack)
            parent_fd = chain[-1].fd
            name = canonical_path.name
            entry = boot_artifacts._entry_stat(name, parent_fd)
            file_owner = owner_uid if qemu_uid is None else _select_console_owner(entry, owner_uid, qemu_uid)
            initial = _enrolled_console_state(entry, expected_identity, file_owner)
            minimum = 0 if previous is None else previous.observed_size_bytes
            if not minimum <= initial.size <= max_bytes:
                raise ConsoleCaptureError("The active console shortened or exceeded the startup limit")
            _check_rollovers(name, parent_fd)
            descriptor = os.open(name, file_flags, dir_fd=parent_fd)
            stack.callback(os.close, descriptor)
            opened = _enrolled_console_state(os.fstat(descriptor), expected_identity, file_owner)
            _check_append_progress(initial, opened, max_bytes)
            first = _read_prefix(descriptor, initial.size)
            middle = _enrolled_console_state(os.fstat(descriptor), expected_identity, file_owner)
            _check_append_progress(opened, middle, max_bytes)

            os.lseek(descriptor, 0, os.SEEK_SET)
            second = _read_prefix(descriptor, initial.size)
            final = _enrolled_console_state(os.fstat(descriptor), expected_identity, file_owner)
            _check_append_progress(middle, final, max_bytes)
            if first != second or (previous is not None and not second.startswith(previous.data)):
                raise ConsoleCaptureError("The active console no longer preserves its observed prefix")
            _check_rollovers(name, parent_fd)
            current = _enrolled_console_state(boot_artifacts._entry_stat(name, parent_fd), expected_identity, file_owner)
            _check_append_progress(final, current, max_bytes)
            boot_artifacts._check_chain(chain)
    except (OSError, boot_artifacts.BootArtifactError) as exc:
        raise ConsoleCaptureError("The enrolled active console could not be safely inspected") from exc
    return ActiveConsolePrefix(expected_identity, current.size, second)
