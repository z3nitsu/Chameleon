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
_PREFIX = CALIBRATION_CONSOLE_MARKER.encode("ascii") + b" "
_SHA256 = re.compile(r"[0-9a-f]{64}")


def verify_netem_calibration_console(path: Path, *, sha256: str) -> dict[str, object]:
    """Check the console identity, terminal status, and exact calibration evidence."""
    if type(sha256) is not str or not _SHA256.fullmatch(sha256):
        raise NetemCalibrationError("Supply the lowercase SHA-256 of the retained calibration console")
    try:
        raw = _read_file(path, MAX_CALIBRATION_CONSOLE_BYTES, "netem calibration console")
    except ConfigurationError as exc:
        raise NetemCalibrationError(str(exc)) from exc
    if digest_sha256(raw).hexdigest() != sha256:
        raise NetemCalibrationError("The calibration console differs from its recorded digest")

    records = tuple(line.removesuffix(b"\r")[len(_PREFIX):] for line in raw.split(b"\n")[:-1] if line.startswith(_PREFIX))
    evidence = tuple((index, record.removeprefix(b"EVIDENCE ")) for index, record in enumerate(records)
                     if record.startswith(b"EVIDENCE "))
    passes = tuple(index for index, record in enumerate(records) if record == b"PASS")
    if (
        len(evidence) != 1 or len(passes) != 1 or evidence[0][0] >= passes[0]
        or any(record.startswith((b"FAIL", b"REFUSED")) for record in records)
        or raw.rsplit(b"\n", 1)[1].startswith(_PREFIX)
    ):
        raise NetemCalibrationError("The calibration console needs one complete evidence record followed by a terminal pass")
    result = verify_netem_calibration(evidence[0][1])
    return {**result, "console_sha256": sha256}
