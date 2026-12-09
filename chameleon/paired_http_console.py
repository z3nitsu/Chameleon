# SPDX-License-Identifier: GPL-3.0-or-later
"""Frame bounded simulator HTTP log bytes on the paired guest console."""

from __future__ import annotations

from base64 import b64encode
from collections.abc import Iterator
from dataclasses import dataclass, field
from hashlib import sha256
from typing import TYPE_CHECKING

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .simulator_readiness import SimulatorReadinessError, _wire_bytes

if TYPE_CHECKING:
    from .simulator_boot import SimulatorBootEnrollment


PAIRED_HTTP_CONSOLE_PREFIX = b"CHAMELEON_SIMULATOR_HTTP_V1 "
MAX_PAIRED_HTTP_BYTES = 16 * 1024
MAX_PAIRED_HTTP_ROW_BYTES = 2048
MAX_PAIRED_HTTP_RECORDS = 32
MAX_PAIRED_HTTP_CONSOLE_BYTES = 256 * 1024
_MAX_FRAME_BYTES = 4096
_MARKER_STEM = b"CHAMELEON_SIMULATOR_"
_MARKER_FAMILY = b"CHAMELEON_SIMULATOR_HTTP_"
_FIELDS = {
    "source": {"version", "kind", "boot_enrollment_sha256"},
    "row": {"version", "kind", "offset", "raw_base64", "raw_sha256"},
    "limit": {"version", "kind", "offset"},
}


class PairedHttpConsoleError(ValueError):
    """The retained HTTP console data differs from the bounded wire profile."""


@dataclass(frozen=True, slots=True)
class HttpConsoleSource:
    """An enrollment marker and its span in the original console bytes."""

    boot_enrollment_sha256: str
    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class HttpConsoleRow:
    """Exact byte ranges in the console and the reconstructed HTTP log."""

    console_offset: int
    console_length: int
    raw_offset: int
    raw_length: int
    raw_sha256: str


@dataclass(frozen=True, slots=True)
class PairedHttpConsoleCapture:
    """Original rows behind the admitted source marker, without a coverage claim."""

    raw_log: bytes = field(repr=False)
    source: HttpConsoleSource
    rows: tuple[HttpConsoleRow, ...]
    limited: bool
    truncated_tail: bool


def _boot_digest(boot: SimulatorBootEnrollment) -> str:
    from .simulator_boot import SimulatorBootEnrollment

    if type(boot) is not SimulatorBootEnrollment or boot.pins.http_sha256 is None:
        raise PairedHttpConsoleError("HTTP console evidence requires the enrolled simulator HTTP provider")
    return boot.sha256


def _check_offset(offset: int) -> None:
    if type(offset) is not int or not 0 <= offset <= MAX_PAIRED_HTTP_BYTES:
        raise PairedHttpConsoleError("The HTTP console raw offset is outside its bounds")


def _check_row(raw: bytes, offset: int) -> None:
    _check_offset(offset)
    if (
        type(raw) is not bytes or not 0 < len(raw) <= MAX_PAIRED_HTTP_ROW_BYTES
        or raw.find(b"\n") != len(raw) - 1 or offset + len(raw) > MAX_PAIRED_HTTP_BYTES
    ):
        raise PairedHttpConsoleError("The HTTP console row must be one bounded, original LF-terminated log line")


def _encode(kind: str, **payload: str | int) -> bytes:
    return PAIRED_HTTP_CONSOLE_PREFIX + canonical_json({"version": 1, "kind": kind, **payload}) + b"\n"


def encode_http_console_source(boot: SimulatorBootEnrollment) -> bytes:
    """Identify the trusted simulator HTTP source before the readiness frame."""
    return _encode("source", boot_enrollment_sha256=_boot_digest(boot))


def encode_http_console_row(raw: bytes, *, offset: int) -> bytes:
    """Wrap one original LF-terminated HTTP log row."""
    _check_row(raw, offset)
    return _encode("row", offset=offset, raw_base64=b64encode(raw).decode("ascii"), raw_sha256=sha256(raw).hexdigest())


def encode_http_console_limit(*, offset: int) -> bytes:
    """Mark the retained log extent when the producer cannot accept another row."""
    _check_offset(offset)
    return _encode("limit", offset=offset)


def _frames(console: bytes, *, offset: int = 0) -> Iterator[tuple[int, int, dict[str, object] | None]]:
    while offset < len(console):
        newline = console.find(b"\n", offset)
        end = len(console) if newline < 0 else newline
        end_of_body = end - 1 if console.endswith(b"\r", offset, end) else end
        if console.startswith(_MARKER_FAMILY, offset, end_of_body):
            if end - offset + 1 > _MAX_FRAME_BYTES:
                raise PairedHttpConsoleError("An HTTP console frame exceeds its wire byte limit")
            if not console.startswith(PAIRED_HTTP_CONSOLE_PREFIX, offset, end_of_body):
                if newline < 0 and PAIRED_HTTP_CONSOLE_PREFIX.startswith(console[offset:end_of_body]):
                    yield offset, end - offset, None
                    return
                raise PairedHttpConsoleError("A simulator HTTP console marker is malformed")
            if newline < 0:
                yield offset, end - offset, None
                return
            body = console[offset + len(PAIRED_HTTP_CONSOLE_PREFIX):end_of_body]
            try:
                payload = decode_json_object(body)
            except ConfigurationError as exc:
                raise PairedHttpConsoleError("A simulator HTTP console frame has invalid JSON framing") from exc
            kind = payload.get("kind")
            if (
                type(payload.get("version")) is not int or payload["version"] != 1
                or type(kind) is not str or kind not in _FIELDS or payload.keys() != _FIELDS[kind]
                or canonical_json(payload) != body
            ):
                raise PairedHttpConsoleError("A simulator HTTP console frame is outside its canonical schema")
            yield offset, newline + 1 - offset, payload
        if newline < 0:
            # A write may have stopped before the whole marker reached the console.
            if (
                console.startswith(_MARKER_STEM, offset, end_of_body)
                and PAIRED_HTTP_CONSOLE_PREFIX.startswith(console[offset:end_of_body])
            ):
                yield offset, end - offset, None
            return
        offset = newline + 1


def require_http_console_source(startup: bytes, *, boot: SimulatorBootEnrollment) -> HttpConsoleSource:
    """Require one source marker and no HTTP log frames in the admitted prefix.

    The caller checks the marker offset against the parsed service readiness
    locator and independently verifies the simulator's console attribution.
    """
    if type(startup) is not bytes or not 0 < len(startup) <= MAX_PAIRED_HTTP_CONSOLE_BYTES:
        raise PairedHttpConsoleError("The admitted simulator startup prefix is outside its bounds")
    expected = _boot_digest(boot)
    source = None
    for offset, length, frame in _frames(startup):
        if frame is None or frame["kind"] != "source":
            raise PairedHttpConsoleError("The admitted startup prefix contains a partial source or HTTP log frame")
        if source is not None or frame["boot_enrollment_sha256"] != expected:
            raise PairedHttpConsoleError("The HTTP console source is duplicated or differs from the boot enrollment")
        source = HttpConsoleSource(expected, offset, length)
    if source is None:
        raise PairedHttpConsoleError("The admitted startup prefix lacks its HTTP console source")
    return source


def decode_http_console_capture(startup: bytes, captured: bytes, *, boot: SimulatorBootEnrollment) -> PairedHttpConsoleCapture:
    """Reconstruct retained HTTP log rows after the exact admitted startup prefix."""
    source = require_http_console_source(startup, boot=boot)
    if type(captured) is not bytes or len(captured) > MAX_PAIRED_HTTP_CONSOLE_BYTES or not captured.startswith(startup):
        raise PairedHttpConsoleError("The bounded HTTP console capture does not preserve its exact startup prefix")
    raw_log = bytearray()
    rows: list[HttpConsoleRow] = []
    limited = truncated = False
    # A startup prefix may end in the middle of an unrelated console line.
    # Begin scanning at that line's actual start to keep markers line-anchored.
    for console_offset, console_length, frame in _frames(captured, offset=startup.rfind(b"\n") + 1):
        if console_offset < len(startup):
            raise PairedHttpConsoleError("An HTTP console frame begins inside the admitted startup prefix")
        if limited:
            raise PairedHttpConsoleError("An HTTP console frame follows the terminal capacity marker")
        if frame is None:
            truncated = True
            break
        if frame["kind"] == "source":
            raise PairedHttpConsoleError("The captured HTTP console has a late or repeated source marker")
        raw_offset = frame["offset"]
        if type(raw_offset) is not int or raw_offset != len(raw_log):
            raise PairedHttpConsoleError("HTTP console raw offsets must be contiguous from zero")
        if frame["kind"] == "limit":
            limited = True
            continue
        if len(rows) >= MAX_PAIRED_HTTP_RECORDS:
            raise PairedHttpConsoleError("The HTTP console capture exceeds its raw row count")
        try:
            raw = _wire_bytes(frame["raw_base64"], MAX_PAIRED_HTTP_ROW_BYTES)
        except SimulatorReadinessError as exc:
            raise PairedHttpConsoleError("An HTTP console row uses invalid or noncanonical base64") from exc
        _check_row(raw, raw_offset)
        raw_sha256 = sha256(raw).hexdigest()
        if frame["raw_sha256"] != raw_sha256:
            raise PairedHttpConsoleError("An HTTP console row digest differs from its retained bytes")
        rows.append(HttpConsoleRow(console_offset, console_length, raw_offset, len(raw), raw_sha256))
        raw_log.extend(raw)
    return PairedHttpConsoleCapture(bytes(raw_log), source, tuple(rows), limited, truncated)
