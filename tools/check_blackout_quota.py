# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect Blackout quota storage before the first control, without registering or starting a VM."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import asdict
import json
import os
from pathlib import Path
import stat
import sys

from chameleon.blackout_profile import BLACKOUT_SMOKE_FIXTURE_ID
from chameleon.boot_artifacts import _check_chain, _directory_chain, _entry_stat, _linux_flags
from chameleon.config import MAX_CONFIG_BYTES, decode_json_object
from chameleon.controller import ContainmentRejected
from chameleon.evidence_storage import EvidenceStorageBinding
from chameleon.smoke_backend import smoke_run_spec
from chameleon.smoke_cli import (
    _blackout_state_identity, _domain_registry_name, _private_path, _read_operator_file, _registry_file, load_smoke_lab,
)
from chameleon.smoke_control import SmokeLab
from chameleon.worlds import validate_world
from tools.blackout_quota_pressure import FRESH_INODES, ROOT_INODES, fresh_volume_budget
from tools.blackout_quota_report import mount_policy_digest
from tools.evidence_quota_volume import QualificationVolumeError, enrolled_qualification_volume, require_evidence_mount
from tools.qualify_evidence_quota import _load_mount_policy


SCOPE = "blackout-quota-storage-preflight"


class PreflightError(ValueError):
    """Name the failed inspection without disclosing private paths or document contents."""


def _check_registration(lab: SmokeLab) -> None:
    """Check only the directory entries beside the disk. Never open the image or a registry."""
    disk = Path(lab.binding.disk_path)
    owner = os.geteuid()
    flags, _ = _linux_flags()
    with ExitStack() as stack:
        chain = _directory_chain(disk.parent.as_posix(), owner, flags, stack)
        parent = chain[-1]
        if _registry_file(_domain_registry_name(lab.binding), parent, owner) is not None:
            raise QualificationVolumeError("The quota deployment already has a state registration")
        entry = _entry_stat(disk.name, parent.fd)
        expected = lab.storage
        if (
            not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1
            or (entry.st_dev, entry.st_ino, entry.st_uid) != (expected.filesystem_device, expected.inode, expected.owner_uid)
        ):
            raise QualificationVolumeError("The disk entry differs from the quota deployment")
        _check_chain(chain)


def check(lab_path: Path, state: Path, world_path: Path, *, mount_policy_path: Path) -> dict[str, object]:
    """Check a fresh two-run layout. No claim, journal, provider query or filler is needed."""
    if sys.platform != "linux" or os.geteuid() == 0:
        raise PreflightError("operator")
    stage = "enrollment"
    try:
        lab = load_smoke_lab(lab_path)
        evidence = lab.evidence_storage
        if lab.fixture_id != BLACKOUT_SMOKE_FIXTURE_ID or evidence is None:
            raise QualificationVolumeError("The quota trial requires a version 2 smoke enrollment")
        stage = "world"
        raw = _read_operator_file(world_path, limit=MAX_CONFIG_BYTES, label="qualification world")
        spec = smoke_run_spec(validate_world(decode_json_object(raw)))
        stage = "mount-policy"
        policy = _load_mount_policy(mount_policy_path)
        require_evidence_mount(policy, evidence)
        stage = "storage-binding"
        state = _private_path(state, "qualification state")
        identity = _blackout_state_identity(state, os.geteuid())
        storage = EvidenceStorageBinding(
            evidence, state, identity, lab.sha256, excluded_devices=frozenset({lab.storage.filesystem_device}),
        )
        stage = "fresh-volume"
        with enrolled_qualification_volume(policy, state, evidence, fresh_state=identity) as volume:
            storage.observe()
            stage = "registration"
            _check_registration(lab)
            stage = "capacity"
            space = volume.space(required_inodes=FRESH_INODES)
            required = fresh_volume_budget(space.block_bytes)
            if (
                space.available_bytes != policy.capacity_bytes or space.available_bytes < required
                or policy.inode_capacity - space.available_inodes < ROOT_INODES
            ):
                raise QualificationVolumeError("The fresh tmpfs must be empty with room for staging and both controls")
            stage = "fresh-volume"
    except (OSError, ValueError, ContainmentRejected) as exc:
        raise PreflightError(stage) from exc
    return {
        "schema_version": 1, "scope": SCOPE, "ok": True, "provider_checked": False,
        "deployment_sha256": lab.sha256, "world_sha256": spec.world_sha256,
        "mount_policy_sha256": mount_policy_digest(policy), "space": asdict(space), "reference_budget_bytes": required,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lab", type=Path, required=True, help="Version 2 Blackout smoke enrollment")
    parser.add_argument("--state", type=Path, required=True, help="Empty private controller state directory")
    parser.add_argument("--world", type=Path, required=True, help="Blackout world configuration")
    parser.add_argument("--mount-policy", type=Path, required=True, help="Dedicated tmpfs policy from prepare_evidence_quota")
    args = parser.parse_args(argv)
    try:
        result = check(args.lab, args.state, args.world, mount_policy_path=args.mount_policy)
    except PreflightError as exc:
        result = {"ok": False, "scope": SCOPE, "stage": str(exc)}
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
