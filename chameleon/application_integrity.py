# SPDX-License-Identifier: GPL-3.0-or-later
"""Detect accidental changes to immutable application journal records."""

from hashlib import sha256

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json


class JournalDamage(ConfigurationError):
    """Stored bytes or metadata no longer agree with the journal."""


class StorageQuarantined(ConfigurationError):
    """A run root requires explicit inspection before use."""


def protected(record: dict) -> dict:
    """Checksum the canonical payload before adding its versioned integrity field."""
    return {**record, "integrity": {"version": 1, "sha256": sha256(canonical_json(record)).hexdigest()}}


def checked(raw: bytes, *, required: bool = False) -> dict:
    try:
        record = decode_json_object(raw)
    except (ValueError, RecursionError) as exc:
        raise JournalDamage("Unreadable journal record") from exc
    if required or "integrity" in record:
        payload = {k: v for k, v in record.items() if k != "integrity"}
        if canonical_json(protected(payload)) != raw:
            raise JournalDamage("Journal record checksum differs")
    return record


def journal_digest(records: dict[str, bytes]) -> str:
    """Bind both names and bytes, including optional service checkpoints."""
    hashes = {name: sha256(data).hexdigest() for name, data in records.items()}
    return sha256(canonical_json(hashes)).hexdigest()
