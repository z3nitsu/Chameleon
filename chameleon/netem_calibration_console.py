# SPDX-License-Identifier: GPL-3.0-or-later
"""Read a digest-pinned zero-NIC netem calibration console."""

from hashlib import sha256 as digest_sha256
from pathlib import Path
import re

from .config import ConfigurationError
from .netem_calibration import NetemCalibrationError, verify_netem_calibration
from .udp_peer_probe_files import _read_file


MAX_CALIBRATION_CONSOLE_BYTES = 256 * 1024
CALIBRATION_CONSOLE_MARKER = "CHAMELEON_NETEM_QUALIFICATION_V1"
_MARKER_STEM = b"CHAMELEON_NETEM_"
_PREFIX = CALIBRATION_CONSOLE_MARKER.encode("ascii") + b" "
_EVIDENCE_PREFIX = _PREFIX + b"EVIDENCE "
_SHA256 = re.compile(r"[0-9a-f]{64}")


def verify_netem_calibration_console(path: Path, *, sha256: str) -> dict[str, object]:
    """Check the console and evidence. Callers must independently confirm guest shutdown."""
    if type(sha256) is not str or not _SHA256.fullmatch(sha256):
        raise NetemCalibrationError("Supply the lowercase SHA-256 of the retained calibration console")
    try:
        raw = _read_file(path, MAX_CALIBRATION_CONSOLE_BYTES, "netem calibration console")
    except ConfigurationError as exc:
        raise NetemCalibrationError(str(exc)) from exc
    if digest_sha256(raw).hexdigest() != sha256:
        raise NetemCalibrationError("The calibration console differs from its recorded digest")

    lines = raw.split(b"\n")
    tail = lines.pop().removesuffix(b"\r")
    records = tuple(line.removesuffix(b"\r") for line in lines if line.startswith(_MARKER_STEM))
    if (
        len(records) != 4 or records[0] != _PREFIX + b"LOOPBACK_ONLY"
        or not records[1].startswith(_EVIDENCE_PREFIX) or records[1] == _EVIDENCE_PREFIX
        or records[2:] != (_PREFIX + b"PASS", _PREFIX + b"POWEROFF")
        or (tail and (tail.startswith(_MARKER_STEM) or _MARKER_STEM.startswith(tail)))
    ):
        raise NetemCalibrationError("The calibration console requires complete LOOPBACK_ONLY, EVIDENCE, PASS, and POWEROFF records in order")
    result = verify_netem_calibration(records[1][len(_EVIDENCE_PREFIX):])
    return {**result, "console_sha256": sha256}
