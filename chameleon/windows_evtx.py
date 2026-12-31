# SPDX-License-Identifier: GPL-3.0-or-later
"""Read an operator-selected local Windows archive under a deny-write handle."""

from pathlib import Path
import re
import sys

from .evidence_manifest import EvidenceError
from .windows_locked_input import locked_windows_input


MAX_ARCHIVE_BYTES = 64 * 1024**2
_ERROR = "Cannot verify a stable, single-link local Windows EVTX archive"


def render_archive(
    path: Path, *, sha256_pin: str, include_registry_values: bool = False, include_collector_events: bool = False,
) -> bytes:
    """Only a saved file is eligible. Never accept a channel, query or remote session."""
    if sys.platform != "win32":
        raise EvidenceError("Saved EVTX rendering requires Windows. Use a pinned XML export on other systems")
    if (
        type(include_registry_values) is not bool or type(include_collector_events) is not bool
        or not isinstance(path, Path) or path.suffix.lower() != ".evtx" or ".." in path.parts
        or type(sha256_pin) is not str or not re.fullmatch("[0-9a-f]{64}", sha256_pin)
    ):
        raise EvidenceError(_ERROR)
    from .windows_event_reader import read_sysmon_xml

    with locked_windows_input(path, sha256_pin, limit=MAX_ARCHIVE_BYTES) as absolute:
        return read_sysmon_xml(
            absolute, include_registry_values=include_registry_values, include_collector_events=include_collector_events,
        )
