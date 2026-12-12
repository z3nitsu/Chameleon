# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the file allocations in two independently pinned idle observations."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from .blackout_profile import BLACKOUT_FIXTURE_DIGESTS
from .boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from .config import ConfigurationError, decode_json_object
from .controller import _is_journal_utc
from .evidence_manifest import EvidenceError, _SHA256, _fields, _matching, _unsigned
from .idle_storage import IdleStorageAllocation, _FileAllocation, _GuestAllocation, _STAT_BLOCK_BYTES
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_DIGESTS
from .saved_report import read_saved_report
from .storage import MIN_QCOW2_BYTES, _MAX_INTEGER


_MAX_BYTES = 16 * 1024
_BLACKOUT = "idle-blackout-storage"
_ZERO_NIC = "idle-zero-nic-network-smoke-preflight"
_PAIRED = "idle-paired-preflight"
_IDENTITIES = {
    _BLACKOUT: {"fixture_id"},
    _ZERO_NIC: {"fixture_sha256", "initrd_sha256"},
    _PAIRED: {"world_sha256"},
}
_FILES = ("disk", "kernel", "initrd")


@dataclass(frozen=True, slots=True)
class _Observation:
    scope: str
    identity: dict[str, str]
    roles: dict[str, _GuestAllocation]

    @property
    def total(self) -> int:
        return sum(role.total_allocated_bytes for role in self.roles.values())


def _file(value: object, name: str) -> _FileAllocation:
    fields = _fields(value, "guest file", {"logical_bytes", "allocated_bytes"})
    limit = _MAX_INTEGER if name == "disk" else MAX_BOOT_ARTIFACT_BYTES - 1
    logical = _unsigned(fields["logical_bytes"], "file size", limit)
    allocated = _unsigned(fields["allocated_bytes"], "file allocation", _MAX_INTEGER * _STAT_BLOCK_BYTES)
    minimum = MIN_QCOW2_BYTES if name == "disk" else 1
    if logical < minimum or allocated % _STAT_BLOCK_BYTES:
        raise EvidenceError("Invalid guest file size or block alignment")
    return _FileAllocation(logical, allocated)


def _role(value: object) -> _GuestAllocation:
    fields = _fields(value, "idle role", {
        "lab_binding_sha256", "disk_checked_at_utc", "disk_virtual_bytes", "total_allocated_bytes", *_FILES,
    })
    binding = _matching(fields["lab_binding_sha256"], "guest binding", _SHA256)
    checked = fields["disk_checked_at_utc"]
    virtual = _unsigned(fields["disk_virtual_bytes"], "virtual disk size", _MAX_INTEGER)
    if not isinstance(checked, str) or not _is_journal_utc(checked) or not virtual or virtual % 512:
        raise EvidenceError("Invalid disk observation time or virtual capacity")
    if type(fields["total_allocated_bytes"]) is not int:
        raise EvidenceError("Invalid guest allocation total")
    return _GuestAllocation(binding, checked, virtual, *(_file(fields[name], name) for name in _FILES))


def _parse(raw: bytes) -> _Observation:
    try:
        report = decode_json_object(raw)
    except ConfigurationError:
        # JSON errors can include untrusted keys.
        raise EvidenceError("Invalid idle storage report JSON") from None
    scope = report.get("scope")
    if not isinstance(scope, str) or scope not in _IDENTITIES:
        raise EvidenceError("Unrecognized idle storage report")
    _fields(report, "idle report", {
        "ok", "scope", "deployment_sha256", "live_containment_verified", "storage", *_IDENTITIES[scope],
    })
    if report["ok"] is not True or report["live_containment_verified"] is not False:
        raise EvidenceError("Expected a successful idle observation")
    identity = {"deployment_sha256": _matching(report["deployment_sha256"], "deployment", _SHA256)}
    for key in _IDENTITIES[scope]:
        value = report[key]
        if key == "fixture_id":
            if not isinstance(value, str) or value not in BLACKOUT_FIXTURE_DIGESTS:
                raise EvidenceError("Unknown Blackout fixture")
            identity[key] = value
        else:
            identity[key] = _matching(value, "enrollment digest", _SHA256)
    if scope == _ZERO_NIC and identity["fixture_sha256"] not in NETWORK_SMOKE_FIXTURE_DIGESTS:
        raise EvidenceError("Unknown zero-NIC network fixture")

    storage = _fields(report["storage"], "storage", {
        "schema_version", "scope", "stat_block_bytes", "roles", "total_allocated_bytes",
    })
    roster = ("analysis", "simulator") if scope == _PAIRED else ("analysis",)
    entries = _fields(storage["roles"], "guest roles", set(roster))
    roles = {name: _role(entries[name]) for name in roster}
    if len({item.lab_binding_sha256 for item in roles.values()}) != len(roles):
        raise EvidenceError("Idle roles must have distinct domain bindings")
    # Only compare fully typed counters. Python otherwise treats true as 1.
    expected = IdleStorageAllocation(tuple(roles.items())).to_dict()
    if (
        any(type(storage[key]) is not int for key in ("schema_version", "stat_block_bytes", "total_allocated_bytes"))
        or storage != expected
    ):
        raise EvidenceError("The storage format or totals disagree with the file observations")
    return _Observation(scope, identity, roles)


def _change(before: int, after: int) -> dict[str, int]:
    return {"before": before, "after": after, "delta": after - before}


def _compare_role(before: _GuestAllocation, after: _GuestAllocation) -> dict[str, object]:
    if (
        before.lab_binding_sha256 != after.lab_binding_sha256 or before.disk_virtual_bytes != after.disk_virtual_bytes
        or before.kernel.logical_bytes != after.kernel.logical_bytes
        or before.initrd.logical_bytes != after.initrd.logical_bytes
    ):
        raise EvidenceError("The guest binding, virtual disk capacity or enrolled boot lengths changed")
    result: dict[str, object] = {
        "lab_binding_sha256": before.lab_binding_sha256,
        "disk_virtual_bytes": before.disk_virtual_bytes,
        "disk_checked_at_utc": {"before": before.disk_checked_at_utc, "after": after.disk_checked_at_utc},
        "total_allocated_bytes": _change(before.total_allocated_bytes, after.total_allocated_bytes),
    }
    for name in _FILES:
        left, right = getattr(before, name), getattr(after, name)
        result[name] = {
            "logical_bytes": _change(left.logical_bytes, right.logical_bytes),
            "allocated_bytes": _change(left.allocated_bytes, right.allocated_bytes),
        }
    return result


def compare_idle_storage(
    before: Path, after: Path, *, before_sha256: str, after_sha256: str,
) -> dict[str, object]:
    """Check two original CLI reports without accessing the provider or any guest files."""
    for pin in (before_sha256, after_sha256):
        _matching(pin, "idle report SHA-256", _SHA256)
    left = read_saved_report(before, _MAX_BYTES)
    right = read_saved_report(after, _MAX_BYTES)
    if sha256(left).hexdigest() != before_sha256 or sha256(right).hexdigest() != after_sha256:
        raise EvidenceError("An idle report differs from its recorded SHA-256")
    first, last = _parse(left), _parse(right)
    if first.scope != last.scope or first.identity != last.identity:
        raise EvidenceError("Idle storage comparison requires the same deployment and profile")
    latest = max(datetime.fromisoformat(item.disk_checked_at_utc) for item in first.roles.values())
    earliest = min(datetime.fromisoformat(item.disk_checked_at_utc) for item in last.roles.values())
    if latest >= earliest:
        raise EvidenceError("Every before disk observation must precede every after observation")
    return {
        "schema_version": 1, "scope": "idle-guest-storage-comparison", "source_scope": first.scope,
        **first.identity, "before_sha256": before_sha256, "after_sha256": after_sha256,
        "live_containment_verified": False, "stat_block_bytes": _STAT_BLOCK_BYTES,
        "roles": {key: _compare_role(value, last.roles[key]) for key, value in first.roles.items()},
        "total_allocated_bytes": _change(first.total, last.total),
    }
