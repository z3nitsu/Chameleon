# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode bounded guest-supervisor output for the reviewed smoke fixtures."""

from base64 import b64decode, b64encode
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256

from .evidence_manifest import artifact_id as validate_artifact_id
from .events import RawReference
from .fixture_receipts import MAX_FIXTURE_STDOUT_BYTES


MAX_SMOKE_CONSOLE_BYTES = 256 * 1024
MAX_TRACE_BYTES = 128 * 1024
MAX_WAIT_BYTES = 4 * 1024
_BLACKOUT_PREFIX = b"CHAMELEON_BLACKOUT_SMOKE_V1 "
_NETWORK_PREFIX = b"CHAMELEON_NETWORK_SMOKE_V1 "
_LIMITS = {
    b"STDOUT": MAX_FIXTURE_STDOUT_BYTES,
    b"TRACE": MAX_TRACE_BYTES,
    b"WAIT": MAX_WAIT_BYTES,
}


class Stream(StrEnum):
    STDOUT = "stdout"
    TRACE = "trace"
    WAIT = "wait"


class SmokeCaptureProblem(StrEnum):
    SIZE_LIMIT = "size-limit"
    MISSING_END = "missing-end"
    UNEXPECTED_FRAME = "unexpected-frame"
    INVALID_PAYLOAD = "invalid-payload"


@dataclass(frozen=True, slots=True)
class SmokeFrame:
    stream: Stream
    raw_ref: RawReference
    data: bytes | None
    omission: str | None


@dataclass(frozen=True, slots=True)
class SmokeCapture:
    frames: tuple[SmokeFrame, ...]
    problem: SmokeCaptureProblem | None


def _decode_frame(body: bytes, key: bytes, reference: RawReference) -> SmokeFrame:
    stream = Stream(key.decode("ascii").lower())
    if body in (b"OMITTED limit", b"OMITTED unavailable"):
        return SmokeFrame(stream, reference, None, body.removeprefix(b"OMITTED ").decode("ascii"))
    digest, separator, encoded = body.partition(b" ")
    limit = _LIMITS[key]
    if not separator or len(digest) != 64 or len(encoded) > 4 * ((limit + 2) // 3):
        raise ValueError("Smoke frame exceeds its field limits")
    raw = b64decode(encoded, validate=True)
    if len(raw) > limit or b64encode(raw) != encoded or sha256(raw).hexdigest().encode("ascii") != digest:
        raise ValueError("Smoke frame payload is invalid")
    return SmokeFrame(stream, reference, raw, None)


def decode_smoke_capture(data: bytes, *, artifact_id: str) -> SmokeCapture:
    """Return inspected Blackout frames with locators in the unchanged console bytes.

    Complete framing says only that the guest supervisor emitted all frame
    markers. It does not establish collector coverage, launch, or run outcome.
    """
    return _decode_capture(data, artifact_id=artifact_id, prefix=_BLACKOUT_PREFIX)


def decode_network_smoke_capture(data: bytes, *, artifact_id: str) -> SmokeCapture:
    """Return inspected network smoke frames from a single-profile transcript."""
    return _decode_capture(data, artifact_id=artifact_id, prefix=_NETWORK_PREFIX, foreign_prefix=_BLACKOUT_PREFIX)


def _decode_capture(
    data: bytes, *, artifact_id: str, prefix: bytes, foreign_prefix: bytes | None = None,
) -> SmokeCapture:
    artifact = validate_artifact_id(artifact_id)
    if not isinstance(data, bytes):
        raise TypeError("Smoke console output must be bytes")
    if len(data) > MAX_SMOKE_CONSOLE_BYTES:
        return SmokeCapture((), SmokeCaptureProblem.SIZE_LIMIT)
    if foreign_prefix is not None and (data.startswith(foreign_prefix) or b"\n" + foreign_prefix in data):
        return SmokeCapture((), SmokeCaptureProblem.UNEXPECTED_FRAME)

    frames: list[SmokeFrame] = []
    expected = iter((b"BEGIN", *_LIMITS, b"END"))
    key = next(expected)
    offset = 0
    while offset < len(data):
        newline = data.find(b"\n", offset)
        if newline < 0:
            break
        line = data[offset:newline].removesuffix(b"\r")
        line_offset = offset
        offset = newline + 1
        if not line.startswith(prefix):
            continue

        tag, separator, body = line.removeprefix(prefix).partition(b" ")
        if tag != key or bool(separator) != (key in _LIMITS):
            return SmokeCapture(tuple(frames), SmokeCaptureProblem.UNEXPECTED_FRAME)
        if key in _LIMITS:
            try:
                reference = RawReference(artifact, line_offset, offset - line_offset)
                frames.append(_decode_frame(body, key, reference))
            except ValueError:
                return SmokeCapture(tuple(frames), SmokeCaptureProblem.INVALID_PAYLOAD)
        key = next(expected, b"")

    if key:
        return SmokeCapture(tuple(frames), SmokeCaptureProblem.MISSING_END)
    if data.startswith(prefix, offset):
        return SmokeCapture(tuple(frames), SmokeCaptureProblem.UNEXPECTED_FRAME)
    return SmokeCapture(tuple(frames), None)
