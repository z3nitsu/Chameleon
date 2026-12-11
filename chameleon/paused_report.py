# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical storage format for observations from paused qualification."""

import json
import re
from hashlib import sha256

from .config import decode_json_object


MAX_PAUSED_REPORT_BYTES = 32 * 1024
_MAX_DEPTH = 32
_SHA256 = re.compile(r"[0-9a-f]{64}")


class PausedReportError(ValueError):
    """A paused qualification report has invalid content or integrity."""


def _check_value(value: object, remaining: int, depth: int) -> int:
    """Limit work before encoding using a lower bound on the output bytes."""
    if remaining < 1 or depth > _MAX_DEPTH:
        raise PausedReportError("Paused report exceeds its size or nesting bound")
    remaining -= 1
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise PausedReportError("Paused report object keys must be strings")
            remaining = _check_value(key, remaining, depth + 1)
            remaining = _check_value(item, remaining, depth + 1)
    elif type(value) is list:
        for item in value:
            remaining = _check_value(item, remaining, depth + 1)
    elif type(value) is str:
        remaining -= len(value)
    elif type(value) is int:
        remaining -= value.bit_length() // 4
    elif type(value) not in (bool, float) and value is not None:
        raise PausedReportError("Paused report values must be JSON values")
    if remaining < 0:
        raise PausedReportError("Paused report exceeds its size bound")
    return remaining


def encode_paused_report(report: dict[str, object]) -> tuple[bytes, str]:
    """Encode one bounded JSON object and hash the exact canonical bytes."""
    if type(report) is not dict:
        raise PausedReportError("Paused report must be a JSON object")
    try:
        _check_value(report, MAX_PAUSED_REPORT_BYTES, 0)
        payload = json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except PausedReportError:
        raise
    except (ValueError, RuntimeError) as exc:
        raise PausedReportError("Paused report must contain finite UTF-8 JSON values") from exc
    if len(payload) > MAX_PAUSED_REPORT_BYTES:
        raise PausedReportError("Paused report exceeds its size bound")
    return payload, sha256(payload).hexdigest()


def decode_paused_report(payload: bytes, digest: str) -> dict[str, object]:
    """Verify the exact bytes, JSON encoding and digest of a stored report."""
    if (
        type(payload) is not bytes or not 0 < len(payload) <= MAX_PAUSED_REPORT_BYTES
        or type(digest) is not str or _SHA256.fullmatch(digest) is None or sha256(payload).hexdigest() != digest
    ):
        raise PausedReportError("Paused report bytes or digest are invalid")
    try:
        report = decode_json_object(payload)
    except ValueError as exc:
        raise PausedReportError("Paused report must be one strict UTF-8 JSON object") from exc
    if encode_paused_report(report)[0] != payload:
        raise PausedReportError("Paused report JSON is not canonical")
    return report
