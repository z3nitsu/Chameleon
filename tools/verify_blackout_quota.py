# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify a saved Blackout quota report against an archive and the original registered journals."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

from chameleon.config import decode_json_object
from chameleon.direct_log_storage import DirectLogStoragePolicy
from chameleon.evidence_manifest import _SHA256, experiment_id
from chameleon.evidence_storage import _CLAIM_DIRECTORY
from chameleon.managed_evidence import (
    PUBLICATION_DIRECTORY, _candidate_members, _directory, _file_state, _local_owner, _unlinked,
)
from chameleon.smoke_cli import _private_path, _read_operator_file, load_smoke_lab
from chameleon.smoke_control import SmokeLab
from tools.blackout_quota_evidence import _inventory, verify_inputs, verify_inventory
from tools.blackout_quota_pressure import verify_pressure_report
from tools.blackout_quota_report import (
    REPORT_VERSION, SCOPE, QuotaObservation, mount_policy_digest, quota_report, read_quota_record,
)
from tools.blackout_recovery_journal import verify_quota_journals
from tools.evidence_quota_volume import require_evidence_mount
from tools.qualify_blackout_recovery import QualificationError
from tools.qualify_evidence_quota import _load_mount_policy


_SCOPE = "verified-blackout-quota-archive"
_LIMIT = 16 * 1024


def _pin(value: object) -> str:
    if type(value) is not str or not _SHA256.fullmatch(value):
        raise QualificationError("Expected a lowercase SHA-256 digest")
    return value


def _parse(raw: bytes, receipt_sha256: str, baseline_manifest_sha256: str) -> dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= _LIMIT or sha256(raw).hexdigest() != _pin(receipt_sha256):
        raise QualificationError("The original quota report and its independent digest are required")
    report = decode_json_object(raw)
    if (
        type(report.get("schema_version")) is not int or report["schema_version"] != REPORT_VERSION
        or report.get("scope") != SCOPE or report.get("ok") is not True
        or report.get("baseline_manifest_sha256") != _pin(baseline_manifest_sha256)
        or _pin(report.get("recovered_manifest_sha256")) == baseline_manifest_sha256
        or experiment_id(report.get("baseline_run_id")) == experiment_id(report.get("recovered_run_id"))
    ):
        raise QualificationError(f"Expected a successful version {REPORT_VERSION} quota report for two distinct runs")
    return report


def _archive_state(
    root: Path, baseline: str, recovered: str, marker: str, filesystem: dict[str, object],
) -> dict[Path, tuple[int, ...]]:
    """Bracket all retained inputs, including files checked before the second bundle opens."""
    info = _directory(root)
    if os.name == "posix" and stat.S_IMODE(info.st_mode) != 0o700:
        raise QualificationError("The quota archive requires an operator-owned private directory")
    device = info.st_dev
    verify_inventory(root, baseline, current=recovered, recovered=True)
    claim = root / _CLAIM_DIRECTORY
    _inventory(claim, device, {marker})
    _inventory(claim / marker, device, set())
    spool = root / ".blackout-smoke"
    states = {root: _file_state(info)}
    for directory in (claim, claim / marker, spool, spool / PUBLICATION_DIRECTORY):
        states[directory] = _file_state(_directory(directory, device=device))
    # The writer emits complete sequential files on tmpfs. The reported
    # capacity loss must cover at least their page-rounded payloads. Archive
    # device block counts can differ from those on the source filesystem.
    samples = filesystem["samples"]
    block = samples["baseline"]["block_bytes"]

    def extent(member: os.stat_result) -> int:
        return ((member.st_size + block - 1) // block) * block

    for run_id in (baseline, recovered):
        staged_bytes = bundle_bytes = 0
        bundle, inputs = root / run_id, spool / run_id
        for directory in (bundle, inputs):
            states[directory] = _file_state(_directory(directory, device=device))
        for name, member in _candidate_members(bundle, device).items():
            states[bundle / name] = _file_state(member)
            bundle_bytes += extent(member)
        for name in ("reservation.json", "console.stage", "resources.stage"):
            path = inputs / name
            member = path.lstat()
            if (
                not stat.S_ISREG(member.st_mode) or member.st_dev != device or member.st_nlink != 1
                or not _unlinked(member) or not _local_owner(member, directory=False)
            ):
                raise QualificationError("The archive has an unsafe staged input")
            states[path] = _file_state(member)
            staged_bytes += extent(member)
        before = samples["baseline"]["available_bytes"]
        if run_id == baseline:
            # At this point the inventory contains just the original control
            # and shared directories. Each requires a distinct tmpfs inode.
            if (
                bundle_bytes + staged_bytes > filesystem["capacity_bytes"] - before
                or len(states) > filesystem["inode_capacity"] - samples["baseline"]["available_inodes"]
            ):
                raise QualificationError("The retained control exceeds its measured capacity")
        elif (
            staged_bytes > before - samples["staged"]["available_bytes"]
            or bundle_bytes > samples["released"]["available_bytes"] - samples["recovered"]["available_bytes"]
        ):
            raise QualificationError("The retained publication exceeds its measured growth")
    return states


def verify_archive(
    state: Path, archive: Path, lab: SmokeLab, policy: DirectLogStoragePolicy, raw: bytes, *,
    receipt_sha256: str, baseline_manifest_sha256: str,
) -> dict[str, object]:
    """Require a quiescent archive and the deployment's unchanged, registered state."""
    report = _parse(raw, receipt_sha256, baseline_manifest_sha256)
    if (
        type(lab) is not SmokeLab or lab.evidence_storage is None or type(policy) is not DirectLogStoragePolicy
        or report.get("deployment_sha256") != lab.sha256 or report.get("mount_policy_sha256") != mount_policy_digest(policy)
        or not isinstance(state, Path) or not isinstance(archive, Path) or not state.is_absolute() or not archive.is_absolute()
        or archive.is_relative_to(state) or state.is_relative_to(archive)
    ):
        raise QualificationError("The quota check requires the original enrollment and a separate archive")
    storage = lab.evidence_storage
    require_evidence_mount(policy, storage)
    filesystem = verify_pressure_report(report.get("filesystem"), policy)
    # A bind mount can expose another directory on the same disposable volume.
    if archive.is_relative_to(Path(policy.directory)) or _directory(archive).st_dev == storage.directory_identity.device:
        raise QualificationError("Choose an independent archive outside the enrolled temporary volume")
    baseline, recovered = report["baseline_run_id"], report["recovered_run_id"]
    first = read_quota_record(state, baseline, pending=False)
    last = read_quota_record(state, recovered, pending=False, spec=first.spec)
    control = verify_quota_journals(state, lab, baseline, spec=first.spec, host_boot_id=policy.host_boot_id, stage="baseline")
    trial = verify_quota_journals(state, lab, recovered, spec=last.spec, host_boot_id=policy.host_boot_id, stage="recovered")
    marker = storage.claim_name(state_root=state, state_identity=control.state_identity, deployment_sha256=lab.sha256)
    initial = _archive_state(archive, baseline, recovered, marker, filesystem)
    previous = QuotaObservation(first, control, *verify_inputs(archive, lab, first, control, sealed=True))
    final = QuotaObservation(last, trial, *verify_inputs(archive, lab, last, trial, sealed=True))
    rebuilt = quota_report(
        state, lab, policy, previous, final, filesystem=filesystem,
        kernel_release=report.get("kernel_release"), python_version=report.get("python_version"),
    )
    # Preserve stdout framing and exact JSON scalar types, including false versus zero.
    if (json.dumps(rebuilt, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii") != raw:
        raise QualificationError("The saved quota receipt differs from the retained evidence and journals")
    if _archive_state(archive, baseline, recovered, marker, filesystem) != initial:
        raise QualificationError("The quota archive changed during verification")
    return {
        "ok": True, "schema_version": 1, "scope": _SCOPE, "receipt_sha256": receipt_sha256,
        "baseline_run_id": baseline, "baseline_manifest_sha256": previous.manifest_sha256,
        "recovered_run_id": recovered, "recovered_manifest_sha256": final.manifest_sha256,
        "journal_sha256": rebuilt["journal_sha256"], "live_containment_verified": False,
        "filesystem_observation": "recorded", "live_capacity_verified": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lab", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True, help="Original registered controller state")
    parser.add_argument("--archive", type=Path, required=True, help="Private copy of the complete evidence root")
    parser.add_argument("--mount-policy", type=Path, required=True, help="Original saved mount policy")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--sha256", required=True, help="Independent SHA-256 of the original report bytes")
    parser.add_argument("--manifest-sha256", required=True, help="Original baseline manifest digest")
    args = parser.parse_args(argv)
    try:
        if sys.platform != "linux" or os.geteuid() == 0:
            raise QualificationError("Use the nonroot Linux operator account")
        _pin(args.sha256)
        _pin(args.manifest_sha256)
        raw = _read_operator_file(args.report, limit=_LIMIT, label="Blackout quota report")
        result = verify_archive(
            _private_path(args.state, "controller state"), _private_path(args.archive, "quota archive"),
            load_smoke_lab(args.lab), _load_mount_policy(args.mount_policy), raw,
            receipt_sha256=args.sha256, baseline_manifest_sha256=args.manifest_sha256,
        )
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": type(exc).__name__}
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
