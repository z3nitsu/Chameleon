# SPDX-License-Identifier: GPL-3.0-or-later
"""Interpret the reviewed guest probe's statements without authorizing execution."""

from dataclasses import dataclass
from enum import StrEnum

MAX_PROBE_OUTPUT_BYTES = 32 * 1024
_PREFIX = b"CHAMELEON_BLACKOUT_PROBE_V1 "
_RESULT = b"RESULT "


class ProbeFinding(StrEnum):
    LOOPBACK_ONLY = "loopback-only"
    UNEXPECTED_INTERFACE = "unexpected-interface"
    INDETERMINATE = "indeterminate"


class ProbeTranscriptError(ValueError):
    """An observable probe sequence is absent or malformed."""


@dataclass(frozen=True, slots=True)
class ProbeTranscript:
    """Guest-origin result and its exact raw line location."""

    finding: ProbeFinding
    offset: int
    length: int


def decode_probe_transcript(data: bytes) -> ProbeTranscript:
    """Validate markers from the reviewed initramfs while leaving transport and host checks independent."""
    if type(data) is not bytes or len(data) > MAX_PROBE_OUTPUT_BYTES:
        raise ProbeTranscriptError("Probe transcript exceeds the supported binary output limit")
    markers = []
    cursor = 0
    for line in data.split(b"\n"):
        if line.startswith(_PREFIX):
            if cursor + len(line) >= len(data):
                raise ProbeTranscriptError("Probe output contains an incomplete marker")
            if len(markers) == 3:
                raise ProbeTranscriptError("Unexpected marker after the probe termination request")
            markers.append((line[len(_PREFIX):].removesuffix(b"\r"), cursor, len(line) + 1))
        cursor += len(line) + 1
    if len(markers) != 3 or markers[0][0] != b"START" or markers[2][0] != b"POWEROFF":
        raise ProbeTranscriptError("Probe start, result, and poweroff request were not observed in order")
    result, offset, length = markers[1]
    findings = {
        b"LOOPBACK_ONLY": ProbeFinding.LOOPBACK_ONLY,
        b"UNEXPECTED_INTERFACE": ProbeFinding.UNEXPECTED_INTERFACE,
        b"INDETERMINATE": ProbeFinding.INDETERMINATE,
    }
    if not result.startswith(_RESULT) or result[len(_RESULT):] not in findings:
        raise ProbeTranscriptError("Probe reported an unsupported finding")
    return ProbeTranscript(findings[result[len(_RESULT):]], offset, length)
