# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the retained console from the fixed guest bridge qualification."""

from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from collections.abc import Callable
from hashlib import sha256 as digest_sha256
from pathlib import Path
import re

from .config import ConfigurationError
from .evidence_manifest import _SHA256
from .link_control_evidence import (
    LISTING_CHUNK_BYTES, MAX_LISTING_BYTES, bridge_frame_policy, link_controls, verify_link_control,
)
from .link_drop_evidence import MAX_FRAME_INTERVAL_NS, require_initial_listing, verify_drop_sample
from .link_firewall import LinkFirewallError, inspect_link_firewall
from .udp_peer_probe_files import _read_file


_MAX_CONSOLE_BYTES = 128 * 1024
_STEM = b"CHAMELEON_LINK_"
_PREFIXES = {v: _STEM + f"QUALIFICATION_V{v} ".encode("ascii") for v in (1, 2, 3, 4)}
_HOOK_QUERIES, _HOOK_REGISTRATIONS = 11, 5


def _read_listing(
    marker: bytes,
    take: Callable[[], tuple[bytes, dict[str, int]]],
) -> tuple[bytes, dict[str, int], list[dict[str, int]]]:
    record, size_span = take()
    match = re.fullmatch(marker + rb"RULESET_SIZE ([1-9][0-9]{0,4})", record)
    if not match or (size := int(match[1])) > MAX_LISTING_BYTES:
        raise ConfigurationError("Missing or invalid bridge ruleset size")
    listing = bytearray()
    chunks = []
    for offset in range(0, size, LISTING_CHUNK_BYTES):
        record, span = take()
        prefix = marker + f"RULESET_BYTES {offset} ".encode("ascii")
        length = min(LISTING_CHUNK_BYTES, size - offset)
        if not record.startswith(prefix) or len(record) != len(prefix) + 4 * ((length + 2) // 3):
            raise ConfigurationError("Unexpected bridge ruleset chunk offset or size")
        encoded = record[len(prefix):]
        try:
            decoded = b64decode(encoded, validate=True)
        except Base64Error:
            raise ConfigurationError("Invalid bridge ruleset chunk encoding") from None
        if len(decoded) != length or b64encode(decoded) != encoded:
            raise ConfigurationError("Noncanonical bridge ruleset chunk")
        listing.extend(decoded)
        chunks.append({**span, "ruleset_offset": offset, "decoded_bytes": length})
    return bytes(listing), size_span, chunks


def verify_link_qualification_console(
    path: Path, *, sha256: str, ruleset_sha256: str | None = None, rendered_sha256: str | None = None,
) -> dict[str, object]:
    """Check the recorded guest controls and return the original console byte ranges."""
    if (ruleset_sha256 is None) == (rendered_sha256 is None):
        raise ConfigurationError("Supply exactly one ruleset or rendered policy digest")
    expected = ruleset_sha256 if rendered_sha256 is None else rendered_sha256
    if any(type(pin) is not str or not _SHA256.fullmatch(pin) for pin in (sha256, expected)):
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
    version = next((v for v, start in _PREFIXES.items() if markers[0][0].startswith(start)), None)
    if version is None or (version >= 3) != (rendered_sha256 is not None):
        raise ConfigurationError("The bridge console version and supplied policy digest type must match")
    prefix = _PREFIXES[version]
    rows = iter(markers)
    records = {}
    frames = []
    samples = []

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
    if version >= 3:
        listing, records["RULESET_SIZE"], chunks = _read_listing(prefix, take)
        ruleset_sha256 = digest_sha256(listing).hexdigest()
    require("RULESET_MATCHED", f" {ruleset_sha256}")
    if version == 4:
        record, records["GENERATION"] = take()
        match = re.fullmatch(prefix + rb"GENERATION ([1-9][0-9]{0,9})", record)
        if not match or (generation := int(match[1])) >= 2**32:
            raise ConfigurationError("Expected a nonzero 32-bit bridge ruleset generation")
    if version >= 2:
        require("HOOKS_READY", f" {_HOOK_QUERIES} {_HOOK_REGISTRATIONS}")
    for direction, status in (("analysis", "ANALYSIS_TO_SIMULATOR_PASS"), ("simulator", "SIMULATOR_TO_ANALYSIS_PASS")):
        if version >= 2:
            frame_prefix = prefix + b"FRAME "
            for control in link_controls(direction):
                record, span = take()
                if not record.startswith(frame_prefix):
                    raise ConfigurationError("Expected an ordered bridge frame observation")
                row = verify_link_control(record[len(frame_prefix):], direction, control, frames[-1] if frames else None)
                if version == 4:
                    sample, location = take()
                    sample_prefix = prefix + b"DROPS "
                    if not sample.startswith(sample_prefix):
                        raise ConfigurationError("Expected a bridge drop observation after each frame")
                    samples.append((control, sample[len(sample_prefix):], location))
                frames.append({**row, **span})
        require(status)
    require("HOOKS_MATCHED", f" {_HOOK_QUERIES} {_HOOK_REGISTRATIONS}")
    if version == 4:
        require("GENERATION_MATCHED", f" {generation}")
    require("PASS")
    require("POWEROFF")
    if next(rows, None) is not None:
        raise ConfigurationError("Unexpected bridge qualification records after poweroff")

    report = {
        "schema_version": version, "scope": "guest-link-qualification-console",
        "console_sha256": sha256, "ruleset_sha256": ruleset_sha256,
        "hook_queries": _HOOK_QUERIES, "matched_hook_registrations": _HOOK_REGISTRATIONS,
        "records": records, **({"frames": frames, "live_containment_verified": False} if version >= 2 else {}),
    }
    if version >= 3:
        policy = bridge_frame_policy(frames[0]["bridge_ifindex"])
        try:
            if version == 4:
                facts = require_initial_listing(policy, listing)
            else:
                facts = inspect_link_firewall(policy, ruleset_json=listing, exclusive=True)
        except LinkFirewallError as exc:
            raise ConfigurationError(f"Invalid bridge qualification ruleset: {exc}") from None
        if facts.rendered_policy_sha256 != rendered_sha256:
            raise ConfigurationError("Bridge policy differs from the rendered policy digest")
        report.update(rendered_sha256=rendered_sha256, nftables_version=facts.nftables_version, ruleset_chunks=chunks)
    if version == 4:
        if frames[-1]["after_ns"] - frames[0]["before_ns"] > MAX_FRAME_INTERVAL_NS:
            raise ConfigurationError("The bridge control sequence exceeds its collection interval")
        for frame, (control, payload, location) in zip(frames, samples, strict=True):
            listing, observation = verify_drop_sample(policy, listing, payload, generation, frame["direction"], control)
            frame["drop_observation"] = {**observation, **location}
        report.update(ruleset_generation=generation, final_ruleset_sha256=digest_sha256(listing).hexdigest())
    return report
