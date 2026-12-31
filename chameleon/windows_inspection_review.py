# SPDX-License-Identifier: GPL-3.0-or-later
"""Diagnose private paused-inspection records or verify a confirmed result."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import os
from pathlib import Path
import stat
from typing import NamedTuple
from uuid import UUID

from . import boot_artifacts as boot
from . import windows_snapshot as cold
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .windows_deployment import read_deployment
from .windows_restored_files import _validate_claim


_NAMES = ("claim.json", "swtpm.json", "qemu.json", "result.json")
_LIMIT = 4096
_ERROR = "Windows inspection records are incomplete, unsafe or inconsistent with the retained digests"


def _require(condition: bool) -> None:
    if not condition:
        raise ConfigurationError(_ERROR)


def _digest(value: object) -> None:
    _require(isinstance(value, str) and boot._SHA256.fullmatch(value) is not None)


def _inventory(directory: int, expected: tuple[str, ...]) -> tuple[str, ...]:
    remaining = set(expected)
    with os.scandir(directory) as entries:
        for entry in entries:
            _require(entry.name in remaining)
            remaining.remove(entry.name)
    # Only a nonempty prefix of the publication order can describe a stopped writer.
    names = tuple(name for name in expected if name not in remaining)
    _require(bool(names) and names == expected[:len(names)])
    return names


def _open_record(
    stack: ExitStack, root: boot._Directory, name: str, flags: int, *, limit: int = _LIMIT, allow_empty: bool = False,
) -> cold._File:
    info = boot._entry_stat(name, root.fd)
    _require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_uid == os.geteuid() and info.st_dev == root.initial.st_dev
             and info.st_nlink == 1 and (0 if allow_empty else 1) <= info.st_size <= limit)
    item = cold._File(cold._open(stack, root.fd, name, flags), info)
    item.check(root.fd, name)
    return item


def _read_bytes(item: cold._File) -> bytes:
    raw = os.pread(item.fd, item.info.st_size + 1, 0)
    _require(len(raw) == item.info.st_size)
    return raw


def _read(
    stack: ExitStack, root: boot._Directory, name: str, flags: int, *, limit: int = _LIMIT,
) -> tuple[cold._File, bytes]:
    item = _open_record(stack, root, name, flags, limit=limit)
    return item, _read_bytes(item)


@contextmanager
def _locked_files(
    journal: str, limits: dict[str, int], *, allow_prefix: bool = False, allow_empty_tail: bool = False,
) -> Iterator[dict[str, cold._File]]:
    """Hold the journal lease and all file identities across the caller's checks."""
    dirs, flags = boot._linux_flags()
    import fcntl

    with ExitStack() as stack:
        chain = boot._directory_chain(str(cold._path(journal)), os.geteuid(), dirs, stack)
        root = chain[-1]
        _require(stat.S_IMODE(root.initial.st_mode) == 0o700)
        fcntl.flock(root.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        expected = tuple(limits)
        names = _inventory(root.fd, expected)
        _require(allow_prefix or names == expected)
        opened = {
            name: _open_record(stack, root, name, flags, limit=limits[name],
                               allow_empty=allow_prefix and allow_empty_tail and name == names[-1])
            for name in names
        }
        yield opened
        for name, item in opened.items():
            item.check(root.fd, name)
        _require(_inventory(root.fd, expected) == names)
        boot._check_chain(chain)


@contextmanager
def _locked_records(
    journal: str, expected: tuple[str, ...], *, allow_prefix: bool = False, limit: int = _LIMIT,
) -> Iterator[dict[str, bytes]]:
    with _locked_files(journal, dict.fromkeys(expected, limit), allow_prefix=allow_prefix) as opened:
        yield {name: _read_bytes(item) for name, item in opened.items()}


class _Guard(NamedTuple):
    boot_id: str
    pid: int
    ticks: int
    arguments: str


def _guard(raw: bytes, role: str, run_id: str, claim: str) -> _Guard:
    record = decode_json_object(raw)
    boot_id, pid, ticks = record["boot_id"], record["pid"], record["start_ticks"]
    arguments = record["arguments_sha256"]
    _digest(arguments)
    _require(isinstance(boot_id, str) and len(boot_id) == 36)
    identity = UUID(boot_id)
    _require(identity.int != 0 and str(identity) == boot_id)
    _require(type(pid) is int and 1 < pid < 2**31 and type(ticks) is int and 0 < ticks < 2**64)
    _require(raw == canonical_json({
        "schema_version": 1, "kind": "windows-guard-intent", "role": role, "run_id": run_id,
        "claim_sha256": claim, "boot_id": boot_id, "pid": pid, "start_ticks": ticks,
        "arguments_sha256": arguments,
    }))
    return _Guard(boot_id, pid, ticks, arguments)


def _check_records(records: dict[str, bytes], binding: dict) -> None:
    _require(records["claim.json"] == canonical_json({**binding, "kind": "windows-paused-claim"}))
    if "swtpm.json" not in records:
        return
    tpm = _guard(records["swtpm.json"], "swtpm", binding["run_id"], binding["claim_sha256"])
    if "qemu.json" not in records:
        return
    qemu = _guard(records["qemu.json"], "qemu", binding["run_id"], binding["claim_sha256"])
    # Both direct children coexist during the second live check. Start times
    # can coincide at the resolution of the kernel tick counter.
    _require(tpm.boot_id == qemu.boot_id and tpm.pid != qemu.pid
             and tpm.ticks <= qemu.ticks and tpm.arguments != qemu.arguments)
    if "result.json" not in records:
        return
    _require(records["result.json"] == canonical_json({
        **binding, "kind": "windows-paused-inspection", "status": "prelaunch",
        "records_sha256": {name: sha256(records[name]).hexdigest() for name in _NAMES[:-1]},
        "resumed": False, "quit_acknowledged": True, "qemu_exit": 0, "swtpm_exit": 0,
        "unchanged": True, "reservation_retired": False, "reusable": False, "execution_allowed": False,
    }))


@contextmanager
def _review(
    journal: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, run_id: str, *,
    claim_sha256: str, provider_sha256: str | None, result_sha256: str | None, trial_sha256: str | None,
    inspection_policy_sha256: str | None,
) -> Iterator[tuple[dict, dict[str, bytes]]]:
    plan = read_deployment(deployment, deployment_sha256)["deployment"]
    _validate_claim(run_id, snapshot_sha256)
    _digest(claim_sha256)
    try:
        with _locked_records(journal, _NAMES, allow_prefix=result_sha256 is None) as records:
            if result_sha256 is not None:
                _require(sha256(records["result.json"]).hexdigest() == result_sha256)
            claim = decode_json_object(records["claim.json"])
            version, provider = claim["qemu_version"], claim["provider_kind"]
            _require(type(version) is list and len(version) == 3
                     and all(type(n) is int and 0 <= n < 2**63 for n in version))
            _require(provider in ("scripted", "supervised"))
            binding = {
                "schema_version": 1, "run_id": run_id, "vm_uuid": plan["vm_uuid"],
                "deployment_sha256": deployment_sha256, "snapshot_sha256": snapshot_sha256,
                "claim_sha256": claim_sha256, "qemu_version": version, "provider_kind": provider,
            }
            if provider_sha256 is not None:
                _digest(provider_sha256)
                _require(provider == "supervised")
                binding.update(schema_version=2, provider_sha256=provider_sha256)
            if trial_sha256 is not None:
                _digest(trial_sha256)
                _require(provider_sha256 is not None)
                binding.update(schema_version=3, trial_sha256=trial_sha256)
            if inspection_policy_sha256 is not None:
                _digest(inspection_policy_sha256)
                _require(provider_sha256 is not None)
                binding.update(schema_version=4, inspection_policy_sha256=inspection_policy_sha256)
            _check_records(records, binding)
            yield binding, records
    except (boot.BootArtifactError, OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise ConfigurationError(_ERROR) from None


def diagnose_paused_inspection(
    journal: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, run_id: str, *,
    claim_sha256: str, provider_sha256: str | None = None, trial_sha256: str | None = None,
    inspection_policy_sha256: str | None = None,
) -> dict[str, object]:
    """Report the visible prefix only. A published result can predate a failed final check."""
    with _review(
        journal, deployment, deployment_sha256, snapshot_sha256, run_id,
        claim_sha256=claim_sha256, provider_sha256=provider_sha256, result_sha256=None, trial_sha256=trial_sha256,
        inspection_policy_sha256=inspection_policy_sha256,
    ) as (binding, records):
        return {
            "schema_version": 1, "action": "diagnose-paused-inspection", "ok": True,
            "observed_records": list(records), "provider_kind": binding["provider_kind"],
            "outcome": "unconfirmed", "requires_investigation": True, "records_verified": False,
            "retirement_verified": False, "containment_verified": False,
            "reusable": False, "execution_allowed": False, "guest_started": False,
        }


def verify_paused_inspection(
    journal: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, run_id: str, *,
    claim_sha256: str, result_sha256: str, provider_sha256: str | None = None, trial_sha256: str | None = None,
    inspection_policy_sha256: str | None = None,
) -> dict[str, object]:
    """Verify historical consistency only. Never inspect processes or change reservations."""
    _digest(result_sha256)
    with _review(
        journal, deployment, deployment_sha256, snapshot_sha256, run_id,
        claim_sha256=claim_sha256, provider_sha256=provider_sha256, result_sha256=result_sha256, trial_sha256=trial_sha256,
        inspection_policy_sha256=inspection_policy_sha256,
    ) as (binding, _):
        return {
            **binding, "action": "verify-paused-inspection", "result_sha256": result_sha256,
            "ok": True, "records_verified": True, "retirement_verified": False, "containment_verified": False,
            "reusable": False, "execution_allowed": False, "guest_started": False,
        }
