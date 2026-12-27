# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable reads for bounded, untrusted files selected by a local operator."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import stat
import sys

from .boot_artifacts import BootArtifactError, _check_chain, _directory_chain, _linux_flags, _state
from .config import ConfigurationError
from .evidence import EvidenceError, _read_regular
from .operator_files import private_path, read_operator_file


def _check_windows_path(path: Path, label: str) -> None:
    from ctypes import windll

    if (
        not re.fullmatch("[A-Za-z]:", path.drive)
        or windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 6)  # Removable, fixed or RAM disk.
        or any(
            ":" in part or part.rstrip(" .") != part
            or (os.path.isreserved(part) if hasattr(os.path, "isreserved") else Path(part).is_reserved())
            for part in path.parts[1:]
        )
    ):
        raise ConfigurationError(f"Choose a local {label} file")


def _unlinked_path(path: Path, label: str) -> tuple[Path, os.stat_result]:
    absolute = path.absolute()
    if os.name == "nt":
        _check_windows_path(absolute, label)
    for component in (*reversed(absolute.parents), absolute):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ConfigurationError(f"The {label} path cannot contain links")
    return absolute, info


@contextmanager
def local_evidence_root(path: Path) -> Iterator[Path]:
    """Hold and recheck an existing private directory under the operator's control."""
    if sys.platform == "linux":
        with ExitStack() as stack:
            try:
                root = private_path(path, "evidence root")
                flags, _ = _linux_flags()
                chain = _directory_chain(str(root), os.geteuid(), flags, stack, exact_private=False)
                if stat.S_IMODE(chain[-1].initial.st_mode) != 0o700:
                    raise EvidenceError("Choose a private evidence directory")
                _check_chain(chain, exact_private=False)
                yield root
                _check_chain(chain, exact_private=False)
            except (BootArtifactError, ConfigurationError, OSError) as exc:
                raise EvidenceError("Cannot verify the private evidence directory") from exc
        return
    try:
        root, info = _unlinked_path(path, "evidence root")
        if not stat.S_ISDIR(info.st_mode) or (
            os.name == "posix" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700)
        ):
            raise EvidenceError("Choose a private evidence directory")
        resolved = root.resolve(strict=True)
        if not os.path.samestat(info, resolved.lstat()):
            raise EvidenceError("Evidence directory changed")
        yield resolved
        if not os.path.samestat(info, resolved.lstat()):
            raise EvidenceError("Evidence directory changed during import")
    except (ConfigurationError, OSError, RuntimeError) as exc:
        raise EvidenceError("Cannot use the selected local evidence directory") from exc


def read_local_input(path: Path, *, limit: int, label: str) -> bytes:
    """Read a stable, unlinked operator input without following paths embedded in its contents."""
    if sys.platform == "linux":
        return read_operator_file(path, limit=limit, label=label)
    try:
        absolute, info = _unlinked_path(path, label)
        with _read_regular(absolute, limit) as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(info, opened):
                raise ConfigurationError(f"The {label} changed before inspection")
            before = _state(opened, exact=True)
            raw = stream.read(limit + 1)
            if (
                len(raw) != info.st_size or _state(os.fstat(stream.fileno()), exact=True) != before
                or _state(absolute.lstat(), exact=True) != _state(info, exact=True)
            ):
                raise ConfigurationError(f"The {label} changed during inspection")
            return raw
    except ConfigurationError:
        raise
    except (EvidenceError, OSError, ValueError) as exc:
        raise ConfigurationError(f"Could not safely read a bounded local {label} file") from exc
