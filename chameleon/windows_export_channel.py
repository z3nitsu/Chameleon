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


class FrameBoundary:
    """Locate a trailer on an open stream. The retained bytes still require full verification."""

    def __init__(self) -> None:
        self._header = bytearray()
        self._archive = 0
        self._line = 0
        self._trailer: int | None = None

    def feed(self, part: bytes) -> bool:
        """Consume the entire chunk, refusing any bytes past this frame."""
        if self._trailer == 0 or not part:
            raise EvidenceError(_ERROR)
        offset = 0
        if len(self._header) < HEADER.size:
            offset = min(HEADER.size - len(self._header), len(part))
            self._header.extend(part[:offset])
            if len(self._header) < HEADER.size:
                return False
            magic, self._archive = HEADER.unpack(self._header)
            if magic != MAGIC or not 0 < self._archive <= MAX_ARCHIVE_BYTES:
                raise EvidenceError(_ERROR)
        skip = min(self._archive, len(part) - offset)
        self._archive -= skip
        offset += skip
        if self._trailer is None:
            # Only the canonical JSON line is LF-delimited. The EVTX and digest are arbitrary bytes.
            newline = part.find(b"\n", offset)
            end = len(part) if newline == -1 else newline + 1
            self._line += end - offset
            if self._line > MAX_CONFIG_BYTES:
                raise EvidenceError(_ERROR)
            if newline == -1:
                return False
            self._trailer = DIGEST_BYTES
            offset = end
        self._trailer -= len(part) - offset
        if self._trailer < 0:
            raise EvidenceError(_ERROR)
        return self._trailer == 0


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
