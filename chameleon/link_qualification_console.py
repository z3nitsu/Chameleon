# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the retained console from the fixed guest bridge qualification."""

from hashlib import sha256 as digest_sha256
from pathlib import Path

from .config import ConfigurationError
from .evidence_manifest import _SHA256
from .link_control_evidence import link_controls, verify_link_control
from .udp_peer_probe_files import _read_file


_MAX_CONSOLE_BYTES = 128 * 1024
_STEM = b"CHAMELEON_LINK_"
_PREFIXES = {1: _STEM + b"QUALIFICATION_V1 ", 2: _STEM + b"QUALIFICATION_V2 "}
_HOOK_QUERIES, _HOOK_REGISTRATIONS = 11, 5


def verify_link_qualification_console(path: Path, *, sha256: str, ruleset_sha256: str) -> dict[str, object]:
    """Check the recorded guest controls and return the original console byte ranges."""
    if any(type(pin) is not str or not _SHA256.fullmatch(pin) for pin in (sha256, ruleset_sha256)):
        raise ConfigurationError("Supply lowercase SHA-256 pins for the retained bridge console and ruleset")
    raw = _read_file(path, _MAX_CONSOLE_BYTES, "bridge qualification console")
    if digest_sha256(raw).hexdigest() != sha256:
        raise ConfigurationError("The bridge qualification console differs from its recorded digest")

    lines = raw.split(b"\n")
    tail = lines.pop().removesuffix(b"\r")
    if tail and (_STEM in tail or _STEM.startswith(tail)):
        raise ConfigurationError("The bridge qualification console has a truncated record")

    cursor = 0
    markers = []
    for line in lines:
        length = len(line) + 1
        # Interleaved kernel text can precede a failure on the same line.
        if _STEM in line:
            markers.append((line.removesuffix(b"\r"), {"offset": cursor, "length": length}))
        cursor += length
    if not markers:
        raise ConfigurationError("The bridge qualification console has no records")
    version = 2 if markers[0][0].startswith(_PREFIXES[2]) else 1
    prefix = _PREFIXES[version]
    rows = iter(markers)
    records = {}
    frames = []

    def take() -> tuple[bytes, dict[str, int]]:
        try:
            return next(rows)
        except StopIteration:
            raise ConfigurationError("The bridge qualification console is missing a record") from None

    def require(name: str, suffix: str = "") -> None:
        record, span = take()
        if record != prefix + (name + suffix).encode("ascii"):
            raise ConfigurationError("Bridge console records differ from the expected order, ruleset, or hook counts")
        records[name] = span

    require("LOOPBACK_ONLY")
    require("RULESET_MATCHED", f" {ruleset_sha256}")
    if version == 2:
        require("HOOKS_READY", f" {_HOOK_QUERIES} {_HOOK_REGISTRATIONS}")
    for direction, status in (("analysis", "ANALYSIS_TO_SIMULATOR_PASS"), ("simulator", "SIMULATOR_TO_ANALYSIS_PASS")):
        if version == 2:
            frame_prefix = prefix + b"FRAME "
            for control in link_controls(direction):
                record, span = take()
                if not record.startswith(frame_prefix):
                    raise ConfigurationError("Expected an ordered bridge frame observation")
                row = verify_link_control(record[len(frame_prefix):], direction, control, frames[-1] if frames else None)
                frames.append({**row, **span})
        require(status)
    require("HOOKS_MATCHED", f" {_HOOK_QUERIES} {_HOOK_REGISTRATIONS}")
    require("PASS")
    require("POWEROFF")
    if next(rows, None) is not None:
        raise ConfigurationError("Unexpected bridge qualification records after poweroff")

    return {
        "schema_version": version, "scope": "guest-link-qualification-console",
        "console_sha256": sha256, "ruleset_sha256": ruleset_sha256,
        "hook_queries": _HOOK_QUERIES, "matched_hook_registrations": _HOOK_REGISTRATIONS,
        "records": records, **({"frames": frames, "live_containment_verified": False} if version == 2 else {}),
    }
