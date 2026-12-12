# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the retained console from the fixed guest bridge qualification."""

from hashlib import sha256 as digest_sha256
from pathlib import Path

from .config import ConfigurationError
from .evidence_manifest import _SHA256
from .udp_peer_probe_files import _read_file


_MAX_CONSOLE_BYTES = 128 * 1024
_STEM = b"CHAMELEON_LINK_"
_PREFIX = _STEM + b"QUALIFICATION_V1 "
_V1_HOOK_QUERIES, _V1_HOOK_REGISTRATIONS = 11, 5


def verify_link_qualification_console(path: Path, *, sha256: str, ruleset_sha256: str) -> dict[str, object]:
    """Check the recorded guest controls and return the original console byte ranges."""
    if any(type(pin) is not str or not _SHA256.fullmatch(pin) for pin in (sha256, ruleset_sha256)):
        raise ConfigurationError("Supply lowercase SHA-256 pins for the retained bridge console and ruleset")
    raw = _read_file(path, _MAX_CONSOLE_BYTES, "bridge qualification console")
    if digest_sha256(raw).hexdigest() != sha256:
        raise ConfigurationError("The bridge qualification console differs from its recorded digest")

    records = {
        "LOOPBACK_ONLY": "",
        "RULESET_MATCHED": f" {ruleset_sha256}",
        "ANALYSIS_TO_SIMULATOR_PASS": "",
        "SIMULATOR_TO_ANALYSIS_PASS": "",
        "HOOKS_MATCHED": f" {_V1_HOOK_QUERIES} {_V1_HOOK_REGISTRATIONS}",
        "PASS": "",
        "POWEROFF": "",
    }
    expected = tuple(_PREFIX + (name + suffix).encode("ascii") for name, suffix in records.items())
    lines = raw.split(b"\n")
    tail = lines.pop().removesuffix(b"\r")
    offsets = []
    cursor = 0
    for line in lines:
        record = line.removesuffix(b"\r")
        length = len(line) + 1
        # Interleaved kernel text can precede a failure on the same line.
        if _STEM in record:
            if len(offsets) >= len(expected) or record != expected[len(offsets)]:
                raise ConfigurationError("Bridge console records differ from the expected order, ruleset, or hook counts")
            offsets.append({"offset": cursor, "length": length})
        cursor += length
    if len(offsets) != len(expected) or (tail and (_STEM in tail or _STEM.startswith(tail))):
        raise ConfigurationError("The bridge qualification console has missing or truncated records")

    return {
        "schema_version": 1, "scope": "guest-link-qualification-console",
        "console_sha256": sha256, "ruleset_sha256": ruleset_sha256,
        "hook_queries": _V1_HOOK_QUERIES, "matched_hook_registrations": _V1_HOOK_REGISTRATIONS,
        "records": dict(zip(records, offsets, strict=True)),
    }
