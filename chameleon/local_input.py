# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable reads for bounded, untrusted files selected by a local operator."""

import os
from pathlib import Path
import re
import stat
import sys

from .boot_artifacts import _state
from .config import ConfigurationError
from .evidence import EvidenceError, _read_regular
from .operator_files import read_operator_file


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


def read_local_input(path: Path, *, limit: int, label: str) -> bytes:
    """Read a stable, unlinked operator input without following paths embedded in its contents."""
    if sys.platform == "linux":
        return read_operator_file(path, limit=limit, label=label)
    try:
        absolute = path.absolute()
        if os.name == "nt":
            _check_windows_path(absolute, label)
        for component in (*reversed(absolute.parents), absolute):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ConfigurationError(f"The {label} path cannot contain links")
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
