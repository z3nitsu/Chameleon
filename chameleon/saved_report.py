# SPDX-License-Identifier: GPL-3.0-or-later
"""Read bounded reports outside the managed evidence store."""

import os
from pathlib import Path
import stat

from .evidence import _read_regular
from .evidence_manifest import EvidenceError


class SavedReportTooLarge(EvidenceError):
    """The saved report exceeds the selected format's size limit."""


def _file_state(info: os.stat_result, *, exact: bool) -> tuple[int, ...]:
    identity = (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_nlink, info.st_size)
    if exact:
        attributes = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        return (*identity, info.st_mode, info.st_mtime_ns, info.st_ctime_ns, attributes)
    return identity


def read_saved_report(path: Path, maximum: int) -> bytes:
    """Read one local report, rejecting links, replacement and metadata drift."""
    try:
        initial = path.lstat()
        if getattr(initial, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise EvidenceError("Saved report must be a bounded regular, unlinked file.")
        if initial.st_size > maximum:
            raise SavedReportTooLarge("Saved report exceeds the byte limit.")
        with _read_regular(path, maximum) as stream:
            opened = os.fstat(stream.fileno())
            if _file_state(opened, exact=False) != _file_state(initial, exact=False):
                raise EvidenceError("Saved report changed while opening.")
            raw = stream.read(maximum + 1)
            # Windows path and descriptor timestamps need separate brackets.
            if (
                len(raw) != initial.st_size
                or _file_state(os.fstat(stream.fileno()), exact=True) != _file_state(opened, exact=True)
                or _file_state(path.lstat(), exact=True) != _file_state(initial, exact=True)
            ):
                raise EvidenceError("Saved report changed during reading.")
    except EvidenceError:
        raise
    except (OSError, ValueError):
        raise EvidenceError("Saved report must be a bounded regular, unlinked file.") from None
    return raw
