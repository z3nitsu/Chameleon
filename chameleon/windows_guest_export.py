# SPDX-License-Identifier: GPL-3.0-or-later
"""Protect local Windows trial outputs and export a non-overwriting Sysmon archive."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
import ctypes
from ctypes import wintypes as win
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
from time import monotonic

from .boot_artifacts import _state
from .config import ConfigurationError
from .evidence import _read_regular
from .evidence_manifest import EvidenceError
from .local_input import _unlinked_path
from .windows_event_reader import _query, _SYSMON_CHANNEL, _wevtapi
from .windows_evtx import MAX_ARCHIVE_BYTES
from .windows_fixture_access import _api, _descriptor, _file_id, _hold
from .windows_fixture_acl import check_assignment_acl, check_export_acl
from .windows_sysmon import _walk


_ERROR = "Cannot verify the private Windows archive destination"


def _require(value: bool) -> None:
    if not value:
        raise EvidenceError(_ERROR)


def _inventory(parent: Path, name: str | None) -> None:
    with os.scandir(parent) as entries:
        if name is not None:
            entry = next(entries, None)
            _require(entry is not None and entry.name == name)
        _require(next(entries, None) is None)


@contextmanager
def export_directory(directory: Path, name: str) -> Iterator[Path]:
    """Deny directory renames during the path-based Event Log API call."""
    _require(name in ("before.evtx", "trial.evtx"))
    with _private_directory(directory, name, assignment_sid=None) as path:
        yield path


def _permissions(descriptor: bytes, assignment_sid: str | None, *, directory: bool) -> None:
    if assignment_sid is None:
        check_export_acl(descriptor, directory=directory)
    else:
        check_assignment_acl(descriptor, assignment_sid, directory=directory)


@contextmanager
def _private_directory(directory: Path, name: str, *, assignment_sid: str | None) -> Iterator[Path]:
    _require(sys.platform == "win32" and isinstance(directory, Path) and directory.is_absolute())
    _require(1 < len(directory.parts) <= 16 and ".." not in directory.parts)
    _require(name in ("before.evtx", "trial.evtx") if assignment_sid is None else name == "study.json")
    try:
        root, info = _unlinked_path(directory, "Windows archive directory")
        kernel, security = _api()
        _require(stat.S_ISDIR(info.st_mode) and kernel.GetDriveTypeW(root.anchor) == 3)
        with ExitStack() as stack:
            for parent in reversed(root.parents):
                if parent != Path(root.anchor):
                    handle = stack.enter_context(_hold(kernel, parent, directory=True, read_only=True))
                    _, current = _unlinked_path(parent, "Windows archive parent")
                    _require(_file_id(kernel, handle) == (current.st_dev, current.st_ino))
            held = stack.enter_context(_hold(kernel, root, directory=True))

            def sample() -> bytes:
                _, current = _unlinked_path(root, "Windows archive directory")
                _require(os.path.samestat(info, current) and kernel.GetDriveTypeW(root.anchor) == 3)
                _require(_file_id(kernel, held) == (info.st_dev, info.st_ino))
                descriptor = _descriptor(kernel, security, held, root)
                _permissions(descriptor, assignment_sid, directory=True)
                return descriptor

            initial = sample()
            _inventory(root, None)
            target = root / name
            yield target
            _inventory(root, name)
            _require(sample() == initial)
    except EvidenceError:
        raise
    except (ConfigurationError, OSError, ValueError, AttributeError, ctypes.ArgumentError):
        raise EvidenceError(_ERROR) from None


@contextmanager
def _output_access(path: Path, *, assignment_sid: str | None = None) -> Iterator[None]:
    """Keep a deny-write and deny-delete handle from the first digest through the last one."""
    _require(assignment_sid is None or path.name == "study.json")
    kernel, security = _api()
    with _hold(kernel, path, directory=False, read_only=True) as handle:
        def sample() -> bytes:
            _, info = _unlinked_path(path, "Windows export")
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            _require(_file_id(kernel, handle) == (info.st_dev, info.st_ino))
            descriptor = _descriptor(kernel, security, handle, path)
            _permissions(descriptor, assignment_sid, directory=False)
            return descriptor

        original = sample()
        yield
        _require(sample() == original)


def _export_file(path: Path, query: str) -> None:
    # EvtExportLogChannelPath only. Do not permit overwrite or partial query success.
    try:
        api = _wevtapi()
        export = api.EvtExportLog
        export.argtypes = win.HANDLE, win.LPCWSTR, win.LPCWSTR, win.LPCWSTR, win.DWORD
        export.restype = win.BOOL
        if not export(None, _SYSMON_CHANNEL, query, str(path), 1):
            raise EvidenceError("The local Sysmon export failed. Preserve any partial file")
    except EvidenceError:
        raise
    except (OSError, ValueError, TypeError, AttributeError, ctypes.ArgumentError):
        raise EvidenceError("Cannot export the local Sysmon selection") from None


def _archive_pin(path: Path) -> tuple[str, tuple]:
    try:
        _, info = _unlinked_path(path, "Windows export")
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= MAX_ARCHIVE_BYTES)
        with _read_regular(path, MAX_ARCHIVE_BYTES) as stream:
            opened = os.fstat(stream.fileno())
            _require(os.path.samestat(info, opened) and info.st_size == opened.st_size)
            digest = sha256()
            remaining = info.st_size
            while remaining:
                part = stream.read(min(remaining, 1024**2))
                _require(bool(part))
                digest.update(part)
                remaining -= len(part)
            _require(not stream.read(1))
            state = _state(info, exact=True)
            _require(_state(path.lstat(), exact=True) == state)
            _require(_state(os.fstat(stream.fileno()), exact=True) == _state(opened, exact=True))
            return digest.hexdigest(), state
    except (ConfigurationError, OSError, ValueError):
        raise EvidenceError(_ERROR) from None


@contextmanager
def export_sample(
    directory: Path, name: str, sample: bytes, computer: str, *, include_registry_values: bool, operator_authorized: bool,
    deadline: float,
) -> Iterator[tuple[Path, str]]:
    """Select through the last observed record and preserve the output even on failure."""
    _require(operator_authorized is True and type(include_registry_values) is bool and type(sample) is bytes)
    last = 0

    def observe(sequence: int) -> None:
        nonlocal last
        last = sequence

    _walk(sample, computer, sha256(sample).hexdigest(), lambda event: observe(event.sequence),
          collector=lambda kind, sequence, fields: observe(sequence))
    query = _query(include_registry_values, True, last_record=last)
    with export_directory(directory, name) as path:
        if not monotonic() < deadline:
            raise EvidenceError("The Windows export deadline expired before publication")
        _export_file(path, query)
        with _output_access(path):
            digest, state = _archive_pin(path)
            yield path, digest
            _require(_archive_pin(path) == (digest, state))
