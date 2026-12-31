# SPDX-License-Identifier: GPL-3.0-or-later
"""Frame a Windows guest export for a single output-only evidence channel."""

from collections.abc import Callable
from hashlib import sha256
import os
from pathlib import Path
from struct import Struct
from time import monotonic

from .config import MAX_CONFIG_BYTES
from .evidence import _read_regular
from .evidence_manifest import EvidenceError, canonical_json
from .windows_evtx import MAX_ARCHIVE_BYTES


ExportSink = Callable[[bytes], int]
HEADER = Struct(">8sI")
MAGIC = b"CHMEVT1\n"
DIGEST_BYTES = sha256().digest_size
MAX_FRAME_BYTES = HEADER.size + MAX_ARCHIVE_BYTES + MAX_CONFIG_BYTES + DIGEST_BYTES
_ERROR = "Cannot complete the Windows export channel. Preserve the original archive and any partial transfer"


def send(sink: ExportSink, data: bytes, deadline: float) -> None:
    """The launcher must also bound each blocking device write independently."""
    offset = 0
    while offset < len(data):
        if not monotonic() < deadline:
            raise EvidenceError(_ERROR)
        try:
            count = sink(data[offset:offset + 16384])
        except (OSError, ValueError, TypeError, OverflowError):
            raise EvidenceError(_ERROR) from None
        if type(count) is not int or not 0 < count <= min(16384, len(data) - offset):
            raise EvidenceError(_ERROR)
        offset += count


def send_body(sink: ExportSink, archive: Path, receipt: dict, deadline: float) -> bytes:
    """Read under the exporter's existing directory, service and deny-write holds."""
    line = canonical_json(receipt) + b"\n"
    if len(line) > MAX_CONFIG_BYTES:
        raise EvidenceError(_ERROR)
    frame = sha256()
    content = sha256()

    def emit(data: bytes) -> None:
        frame.update(data)
        send(sink, data, deadline)

    try:
        with _read_regular(archive, MAX_ARCHIVE_BYTES) as stream:
            remaining = os.fstat(stream.fileno()).st_size
            if not 0 < remaining <= MAX_ARCHIVE_BYTES:
                raise EvidenceError(_ERROR)
            emit(HEADER.pack(MAGIC, remaining))
            while remaining:
                chunk = stream.read(min(remaining, 64 * 1024))
                if not chunk:
                    raise EvidenceError(_ERROR)
                content.update(chunk)
                emit(chunk)
                remaining -= len(chunk)
            if stream.read(1) or content.hexdigest() != receipt["source_trace_sha256"]:
                raise EvidenceError(_ERROR)
    except (OSError, ValueError):
        raise EvidenceError(_ERROR) from None
    emit(line)
    return frame.digest()
