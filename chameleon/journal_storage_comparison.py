# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate and compare pinned storage observations of managed lifecycle journals."""

from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from .config import ConfigurationError, decode_json_object
from .controller import _is_journal_utc
from .controller_status import _JOURNAL_LIMIT
from .evidence_allocation import _STAT_BLOCK_BYTES
from .evidence_manifest import EvidenceError, _SHA256, _fields, _matching, _unsigned, experiment_id
from .saved_report import read_saved_report


_MAX_REPORT_BYTES = 16 * 1024
_MAX_COUNTER = (1 << 63) - 1
_SCOPE = "managed-journal-storage"
_IDENTITY = ("profile", "deployment_sha256", "state_identity_sha256")
_TIMES = ("checked_from_utc", "checked_until_utc")
_COUNTS = ("run_count", "event_count")
_SIZES = ("logical_bytes", "allocated_bytes")
_EMPTY_IDS = sha256(b"").hexdigest()


def append_run_id(previous: str, run_id: str) -> str:
    """Extend the insertion-order fingerprint without exposing earlier experiment IDs."""
    return sha256(bytes.fromhex(previous) + bytes.fromhex(experiment_id(run_id))).hexdigest()


def validate_journal_storage(report: dict[str, object]) -> None:
    """Check one observation before publication or after removing the CLI success flag."""
    version = report.get("schema_version") if type(report) is dict else None
    if type(version) is not int or version not in (1, 2):
        raise EvidenceError("Invalid managed journal storage observation")
    identity = _IDENTITY if version == 1 else (*_IDENTITY, "host_boot_sha256")
    _fields(report, "journal storage report", {
        "schema_version", "scope", *identity, *_TIMES, "stat_block_bytes", "files",
        "total_logical_bytes", "total_allocated_bytes", *_COUNTS, "run_ids_sha256", "live_containment_verified",
    })
    if (
        report["scope"] != _SCOPE or report["profile"] not in ("single", "paired")
        or type(report["stat_block_bytes"]) is not int or report["stat_block_bytes"] != _STAT_BLOCK_BYTES
        or report["live_containment_verified"] is not False
    ):
        raise EvidenceError("Invalid managed journal storage observation")
    if version == 2:
        _matching(report["host_boot_sha256"], "journal host boot", _SHA256)
    _matching(report["deployment_sha256"], "journal deployment", _SHA256)
    identities = {_matching(report["state_identity_sha256"], "journal state identity", _SHA256)}
    start, end = (report[key] for key in _TIMES)
    if (
        not isinstance(start, str) or not isinstance(end, str)
        or not _is_journal_utc(start) or not _is_journal_utc(end)
        or datetime.fromisoformat(start) > datetime.fromisoformat(end)
    ):
        raise EvidenceError("Invalid journal measurement window")
    for key in _COUNTS:
        _unsigned(report[key], "journal row count", _MAX_COUNTER)

    # Every settled reservation commits its finish event and end time together.
    if report["event_count"] < report["run_count"] or (report["run_count"] == 0 and report["event_count"] != 0):
        raise EvidenceError("Journal event count is inconsistent with the settled reservations")
    fingerprint = _matching(report["run_ids_sha256"], "journal run ID digest", _SHA256)
    if (report["run_count"] == 0) != (fingerprint == _EMPTY_IDS):
        raise EvidenceError("Journal run count and ID digest disagree")
    names = {"controller", "analysis", "lease"}
    if report["profile"] == "paired":
        names.update(("paired", "simulator"))
    files = _fields(report["files"], "journal inventory", names)
    logical_total = allocated_total = 0
    for name, value in files.items():
        if name == "lease" and value is None:
            if report["run_count"] or report["event_count"]:
                raise EvidenceError("Recorded activity requires a controller lease file")
            continue
        entry = _fields(value, "journal file", {"identity_sha256", *_SIZES})
        identity = _matching(entry["identity_sha256"], "journal file identity", _SHA256)
        if identity in identities:
            raise EvidenceError("Journal files and state directory require distinct identities")
        identities.add(identity)
        logical = _unsigned(entry["logical_bytes"], "journal size", _JOURNAL_LIMIT)
        allocated = _unsigned(entry["allocated_bytes"], "journal allocation", _MAX_COUNTER * _STAT_BLOCK_BYTES)
        if (name != "lease" and logical < 100) or allocated % _STAT_BLOCK_BYTES:
            raise EvidenceError("Invalid journal file length or block alignment")
        logical_total += logical
        allocated_total += allocated
    for key, total in (("total_logical_bytes", logical_total), ("total_allocated_bytes", allocated_total)):
        if type(report[key]) is not int or report[key] != total:
            raise EvidenceError("Journal storage totals disagree with the file observations")


def _read(path: Path, pin: str) -> dict[str, Any]:
    if not isinstance(path, Path):
        raise EvidenceError("Expected a journal storage report path")
    raw = read_saved_report(path, _MAX_REPORT_BYTES)
    if sha256(raw).hexdigest() != pin:
        raise EvidenceError("A journal storage report differs from its recorded SHA-256")
    try:
        report = decode_json_object(raw)
    except ConfigurationError:
        raise EvidenceError("Invalid journal storage report JSON") from None
    if report.pop("ok", None) is not True:
        raise EvidenceError("Expected a successful journal storage observation")
    validate_journal_storage(report)
    return report


def _change(before: int, after: int) -> dict[str, int]:
    return {"before": before, "after": after, "delta": after - before}


def compare_journal_storage(
    before: Path, after: Path, *, before_sha256: str, after_sha256: str,
) -> dict[str, object]:
    """Compare recorded journal allocations without opening a live state directory."""
    for pin in (before_sha256, after_sha256):
        _matching(pin, "journal report SHA-256", _SHA256)
    first, last = _read(before, before_sha256), _read(after, after_sha256)
    if first["schema_version"] != last["schema_version"] or first.get("host_boot_sha256") != last.get("host_boot_sha256"):
        raise EvidenceError("Journal observations must use the same format and host boot")
    if any(first[key] != last[key] for key in _IDENTITY):
        raise EvidenceError("Journal comparison requires the same deployment, profile and state directory")
    if datetime.fromisoformat(first["checked_until_utc"]) >= datetime.fromisoformat(last["checked_from_utc"]):
        raise EvidenceError("The first journal observation must finish before the second starts")
    if any(first[key] > last[key] for key in _COUNTS):
        raise EvidenceError("Recorded journal row counts cannot decrease")

    if (first["run_count"] == last["run_count"]) != (first["run_ids_sha256"] == last["run_ids_sha256"]):
        raise EvidenceError("Journal run count change and ID digest change disagree")
    if last["event_count"] - first["event_count"] < last["run_count"] - first["run_count"]:
        raise EvidenceError("Journal event growth cannot account for the new settled reservations")

    files: dict[str, object] = {}
    for name, left in first["files"].items():
        right = last["files"][name]
        if left is not None and (right is None or left["identity_sha256"] != right["identity_sha256"]):
            raise EvidenceError("An observed journal file disappeared or changed identity")
        # Only an initial lease can be absent. Every prior identity must still
        # be present and distinct in the second observation, including the directory.
        files[name] = None if right is None else {
            "identity_sha256": right["identity_sha256"], "created": left is None,
            **{key: _change(0 if left is None else left[key], right[key]) for key in _SIZES},
        }
    return {
        "schema_version": first["schema_version"], "scope": "managed-journal-storage-comparison", "source_scope": _SCOPE,
        **({"host_boot_sha256": first["host_boot_sha256"]} if first["schema_version"] == 2 else {}),
        **{key: first[key] for key in _IDENTITY}, "before_sha256": before_sha256, "after_sha256": after_sha256,
        "live_containment_verified": False, "stat_block_bytes": _STAT_BLOCK_BYTES,
        **{key: {"before": first[key], "after": last[key]} for key in (*_TIMES, "run_ids_sha256")},
        **{key: _change(first[key], last[key]) for key in (*_COUNTS, "total_logical_bytes", "total_allocated_bytes")},
        "files": files,
    }
