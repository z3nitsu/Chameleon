# SPDX-License-Identifier: GPL-3.0-or-later
"""Hold an enrolled native probe console through startup and stopped capture."""

import os
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Iterator

from . import boot_artifacts as boot
from . import console_capture as capture
from .console_capture import ActiveConsolePrefix, ConsoleCaptureError, LogIdentity


def _valid_console_path(path: object) -> bool:
    return (
        isinstance(path, PurePosixPath)
        and boot._canonical_path(str(path))
        and path.parent != PurePosixPath("/")
    )


@dataclass(frozen=True, slots=True)
class NativeUdpProbeConsole:
    path: PurePosixPath
    identity: LogIdentity
    directory_identity: LogIdentity

    def __post_init__(self) -> None:
        if (
            not _valid_console_path(self.path)
            or type(self.identity) is not LogIdentity
            or type(self.directory_identity) is not LogIdentity
            or self.identity.device != self.directory_identity.device
            or self.identity == self.directory_identity
        ):
            raise ValueError("Native probe console requires distinct enrolled Linux file and directory identities")


def _status_flags(fd: int) -> int:
    import fcntl

    return fcntl.fcntl(fd, fcntl.F_GETFL)


def _read_exact(fd: int, extent: int) -> bytes:
    data = bytearray()
    while len(data) < extent:
        chunk = os.pread(fd, min(capture._READ_SIZE, extent - len(data)), len(data))
        if not chunk:
            raise ConsoleCaptureError("The native probe console shortened during capture")
        data.extend(chunk)
    return bytes(data)


def _require_progress(
    before: capture._FileState, after: capture._FileState, limit: int, *, stopped: bool, active_sample: bool = False,
) -> None:
    if stopped and before != after:
        raise ConsoleCaptureError("The stopped native probe console changed during capture")
    if active_sample:
        # Linux can update mtime and ctime before an append advances EOF.
        # The active sample checks the same bytes twice and against its previous prefix.
        if before.identity != after.identity or not before.size <= after.size <= limit:
            raise ConsoleCaptureError("The active console shortened or exceeded the startup limit")
        return
    capture._check_append_progress(before, after, limit)


class _HeldConsole:
    def __init__(
        self,
        enrollment: NativeUdpProbeConsole,
        owner_uid: int,
        limit: int,
        chain: list[boot._Directory],
        reader: int,
        writer: int,
        initial: capture._FileState,
    ) -> None:
        self._enrollment = enrollment
        self._owner_uid = owner_uid
        self._limit = limit
        self._chain = chain
        self._reader = reader
        self._writer = writer
        self._state = initial
        self._prefix = ActiveConsolePrefix(initial.identity, initial.size, b"")
        self._closed = False

    def _require_open(self) -> None:
        if self._closed:
            raise ConsoleCaptureError("The native probe console scope has closed")

    def _observe(
        self, before: capture._FileState, *, stopped: bool = False, exact_private: bool = False, active_sample: bool = False,
    ) -> capture._FileState:
        self._require_open()
        parent = self._chain[-1].fd
        name = self._enrollment.path.name
        identity = self._enrollment.identity
        try:
            boot._check_chain(self._chain, exact_private=exact_private)
            capture._check_rollovers(name, parent)
            for fd, required in ((self._reader, os.O_RDONLY), (self._writer, os.O_WRONLY | os.O_APPEND)):
                status = _status_flags(fd)
                if status & (os.O_ACCMODE | os.O_APPEND) != required or os.get_inheritable(fd):
                    raise ConsoleCaptureError("A held native probe console descriptor has changed access flags")
                current = capture._enrolled_console_state(os.fstat(fd), identity, self._owner_uid)
                _require_progress(before, current, self._limit, stopped=stopped, active_sample=active_sample)
                before = current
            entry = capture._enrolled_console_state(
                boot._entry_stat(name, parent), identity, self._owner_uid
            )
            _require_progress(before, entry, self._limit, stopped=stopped, active_sample=active_sample)
            capture._check_rollovers(name, parent)
            boot._check_chain(self._chain, exact_private=exact_private)
        except (OSError, boot.BootArtifactError) as exc:
            raise ConsoleCaptureError("The enrolled native probe console could not be safely inspected") from exc
        return entry

    @property
    def writer_fd(self) -> int:
        self._observe(self._state)
        return self._writer

    def _sample(self, *, stopped: bool, previous: ActiveConsolePrefix | None = None) -> ActiveConsolePrefix:
        self._require_open()
        if previous is not None and (
            type(previous) is not ActiveConsolePrefix
            or previous.identity != self._enrollment.identity
            or type(previous.data) is not bytes
            or type(previous.observed_size_bytes) is not int
            or not len(previous.data) <= previous.observed_size_bytes <= self._limit
        ):
            raise ConsoleCaptureError("The previous prefix differs from the enrolled native probe console")

        try:
            if stopped:
                initial = capture._enrolled_console_state(
                    os.fstat(self._reader), self._enrollment.identity, self._owner_uid
                )
                _require_progress(self._state, initial, self._limit, stopped=False)
                self._observe(initial, stopped=True)
            else:
                initial = self._observe(self._state, active_sample=True)
            if previous is not None and initial.size < previous.observed_size_bytes:
                raise ConsoleCaptureError("The enrolled native probe console shortened")
            first = _read_exact(self._reader, initial.size)
            middle = self._observe(initial, stopped=stopped, active_sample=not stopped)
            second = _read_exact(self._reader, initial.size)
            final = self._observe(middle, stopped=stopped, active_sample=not stopped)
        except OSError as exc:
            raise ConsoleCaptureError("The enrolled native probe console could not be read") from exc

        if (
            first != second or not second.startswith(self._prefix.data)
            or (previous is not None and not second.startswith(previous.data))
        ):
            raise ConsoleCaptureError("The native probe console no longer preserves its observed prefix")
        self._state = final
        self._prefix = ActiveConsolePrefix(self._enrollment.identity, final.size, second)
        return self._prefix

    def read_prefix(self, previous: ActiveConsolePrefix | None = None) -> ActiveConsolePrefix:
        """Read the same bounded prefix twice while permitting enrolled append growth."""
        return self._sample(stopped=False, previous=previous)

    def read_stopped(self) -> bytes:
        """Read the stable full extent after the caller proves unforced guest exit."""
        return self._sample(stopped=True).data

    def require_empty(self) -> None:
        """Check that the original pinned output file is still empty."""
        if self._observe(self._state, stopped=True).size:
            raise ConsoleCaptureError("The enrolled native probe console must be empty")


def _open_empty_console(
    console: NativeUdpProbeConsole, *, owner_uid: int, max_bytes: int, chain: list[boot._Directory],
    entry: os.stat_result, flags: int, stack: ExitStack,
) -> _HeldConsole:
    if not hasattr(os, "pread"):
        raise ConsoleCaptureError("Native probe console requires offset-based Linux reads")
    name, parent = console.path.name, chain[-1].fd
    initial = capture._empty_console_state(entry, console.identity, owner_uid)
    capture._check_rollovers(name, parent)
    reader = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, reader)
    writer = os.open(name, (flags & ~os.O_ACCMODE) | os.O_WRONLY | os.O_APPEND, dir_fd=parent)
    stack.callback(os.close, writer)
    held = _HeldConsole(console, owner_uid, max_bytes, chain, reader, writer, initial)
    held._observe(initial, stopped=True, exact_private=True)
    if os.pread(reader, 1, 0):
        raise ConsoleCaptureError("The enrolled native probe console must be empty")
    held._observe(initial, stopped=True, exact_private=True)
    return held


def observe_empty_udp_probe_console(path: PurePosixPath, *, owner_uid: int) -> NativeUdpProbeConsole:
    """Return verified pins for an existing empty probe console and its directory."""
    if not _valid_console_path(path) or not boot._valid_uid(owner_uid):
        raise ValueError("Native probe console observation requires a canonical Linux path and exact numeric owner")

    with ExitStack() as stack:
        try:
            directory_flags, file_flags = boot._linux_flags()
            chain = boot._directory_chain(str(path.parent), owner_uid, directory_flags, stack)
            parent = chain[-1]
            entry = boot._entry_stat(path.name, parent.fd)
            console = NativeUdpProbeConsole(
                path, LogIdentity(entry.st_dev, entry.st_ino), LogIdentity(parent.initial.st_dev, parent.initial.st_ino),
            )
            _open_empty_console(
                console, owner_uid=owner_uid, max_bytes=capture.DEFAULT_CONSOLE_BYTES,
                chain=chain, entry=entry, flags=file_flags, stack=stack,
            )
            return console
        except (OSError, ValueError) as exc:
            raise ConsoleCaptureError("The native probe console could not be safely enrolled") from exc


@contextmanager
def open_native_udp_probe_console(
    console: NativeUdpProbeConsole, *, owner_uid: int, max_bytes: int,
) -> Iterator[_HeldConsole]:
    """Hold an existing empty output file in its protected directory.

    Admission checks the parent metadata exactly. Later checks preserve its
    identity and permissions while permitting unrelated sibling changes.
    The operator excludes other writers to the console. The limit bounds
    inspection, and the launcher separately enforces the bound on guest writes.
    """
    if type(console) is not NativeUdpProbeConsole or not boot._valid_uid(owner_uid):
        raise ValueError("Native probe console requires a typed enrollment and exact numeric owner")
    if type(max_bytes) is not int or not 1 <= max_bytes <= capture.MAX_CONSOLE_BYTES:
        raise ValueError("Native probe console byte limit is outside the supported range")

    with ExitStack() as stack:
        try:
            directory_flags, file_flags = boot._linux_flags()
            chain = capture._console_directory(console.path, console.directory_identity, owner_uid, directory_flags, stack)
            entry = boot._entry_stat(console.path.name, chain[-1].fd)
            held = _open_empty_console(
                console, owner_uid=owner_uid, max_bytes=max_bytes, chain=chain,
                entry=entry, flags=file_flags, stack=stack,
            )
        except (OSError, boot.BootArtifactError) as exc:
            raise ConsoleCaptureError("The enrolled native probe console could not be safely opened") from exc

        try:
            yield held
        finally:
            held._closed = True
