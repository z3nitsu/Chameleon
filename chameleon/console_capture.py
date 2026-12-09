# SPDX-License-Identifier: GPL-3.0-or-later
"""Read a bounded prefix of an enrolled output-only console log after shutdown."""

import os
import stat
import sys
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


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
