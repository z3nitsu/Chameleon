# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise Blackout publication and archive verification on an expendable tmpfs with a scripted provider."""

import argparse
from contextlib import ExitStack
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
from shutil import copytree
import sqlite3
import subprocess
import sys
import tempfile
from unittest.mock import patch

from chameleon import controller_status, smoke_cli
from chameleon.evidence_manifest import canonical_json
from chameleon.evidence_storage import EvidenceStoragePolicy
from chameleon.smoke_control import SmokeLab, SmokeLibvirtControl
from test_blackout_fault_integration import BlackoutFaultIntegrationTests
from test_libvirt_control import STORAGE
from tools import blackout_recovery_journal, qualify_blackout_quota, qualify_blackout_recovery
from tools.blackout_quota_pressure import FRESH_INODES, fresh_volume_budget
from tools.blackout_recovery_journal import _protected_files
from tools.evidence_quota_volume import enrolled_qualification_volume
from tools.qualify_evidence_quota import _load_mount_policy
from tools.verify_blackout_quota import verify_archive


_SCOPE = "scripted-blackout-tmpfs"


def _journal_process(state: Path):
    """Permit only the controller's isolated SQLite header reader."""
    start = subprocess.Popen
    expected = (sys.executable, "-I", "-S", "-B", "-c", controller_status._HEADER_READER, str(state / "controller.sqlite3"))

    def checked(argv, **kwargs):
        if tuple(argv[:7]) != expected or kwargs.get("shell") or "executable" in kwargs:
            raise AssertionError("Unexpected process in the scripted provider test")
        return start(argv, **kwargs)

    return patch.object(subprocess, "Popen", checked)


def _script_provider(
    stack: ExitStack, case: BlackoutFaultIntegrationTests, lab: SmokeLab, registry: Path,
) -> None:
    """Translate the fixed disk path in the scripted domain XML to an owned registry directory."""
    register = smoke_cli._register_state_registry
    initialize = SmokeLibvirtControl.__init__

    def disk_dir(directory):
        case.assertEqual(directory, Path(lab.binding.disk_path).parent)
        return registry

    def register_local(directory, *args, **kwargs):
        return register(disk_dir(directory), *args, **kwargs)

    def local_files(directory, names, *, state_root=False):
        return _protected_files(directory if state_root else disk_dir(directory), names, state_root=state_root)

    def connect(control, enrollment, journal):
        case.assertEqual(enrollment, lab)
        case.provider.journal = journal
        initialize(control, enrollment, journal, runner=case.provider.run, define=case.provider.define)

    stack.enter_context(patch.object(smoke_cli, "_register_state_registry", register_local))
    stack.enter_context(patch.object(blackout_recovery_journal, "_protected_files", local_files))
    stack.enter_context(patch.object(SmokeLibvirtControl, "__init__", connect))
    stack.enter_context(patch.object(qualify_blackout_recovery, "_inspect_baseline", return_value=STORAGE))


def _trial(scratch: Path, policy_path: Path) -> dict[str, object]:
    if sys.platform != "linux" or os.geteuid() == 0:
        raise ValueError("Run as a nonroot Linux operator")
    owner = os.geteuid()
    policy = _load_mount_policy(policy_path)
    root = Path(policy.directory) / "evidence"
    evidence = EvidenceStoragePolicy(
        str(root), smoke_cli._blackout_state_identity(root, owner), policy.capacity_bytes, policy.inode_capacity,
    )
    identity = smoke_cli._blackout_state_identity(scratch, owner)
    with enrolled_qualification_volume(policy, scratch, evidence, fresh_state=identity) as volume:
        space = volume.space(required_inodes=FRESH_INODES)
        if space.available_bytes != policy.capacity_bytes or space.available_bytes < fresh_volume_budget(space.block_bytes):
            raise ValueError("The fresh test volume lacks the reference allocation budget")

    with ExitStack() as stack:
        stack.enter_context(patch.object(tempfile, "tempdir", str(scratch)))
        private = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        state, registry = private / "state", private / "registry"
        state.mkdir(mode=0o700)
        registry.mkdir(mode=0o700)
        stack.enter_context(_journal_process(state))
        case = BlackoutFaultIntegrationTests()
        stack.callback(case.doCleanups)
        with patch("test_blackout_recovery_journal.BOOT", policy.host_boot_id):
            case.setUp()
        lab = replace(case.case.lab, evidence_storage=evidence)
        _script_provider(stack, case, lab, registry)
        xml, config, world = private / "baseline.xml", private / "lab.json", private / "world.json"
        xml.write_bytes(lab.baseline_xml)
        world.write_bytes(case.job.world_path.read_bytes())
        config.write_bytes(canonical_json({
            "schema_version": 2, "lab_id": lab.lab_id, "binding": asdict(lab.binding), "storage": asdict(lab.storage),
            "baseline_xml": str(xml), "boot": asdict(lab.boot), "evidence_storage": asdict(evidence),
            "qemu_uid": lab.qemu.uid, "virtlogd_sha256": lab.log.binary_sha256,
        }))
        code, control = smoke_cli.run_blackout_command("run", lab_path=config, state_path=state, world_path=world)
        case.assertEqual((code, control["status"]), (0, "completed"), control)
        first = control["record"]["run_id"]
        pin = sha256((root / first / "manifest.json").read_bytes()).hexdigest()
        case.provider.next_generation()
        case.transcript = b"scripted boot output\n" * 2048 + case.transcript
        report = qualify_blackout_quota.qualify(
            config, state, world, mount_policy_path=policy_path, baseline_run_id=first,
            manifest_sha256=pin, operator_authorized=True,
        )
        raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("ascii")
        copy = private / "archive"
        copytree(root, copy, symlinks=True)
        verified = verify_archive(
            state, copy, lab, policy, raw, receipt_sha256=sha256(raw).hexdigest(), baseline_manifest_sha256=pin,
        )
        case.assertTrue(verified["ok"])
        case.assertFalse(verified["live_containment_verified"])
        return {
            "ok": True, "scope": _SCOPE, "provider": "scripted", "archive_verified": True,
            "filesystem": report["filesystem"], "publication_errno": report["publication_errno"],
            "publication_pending": report["publication_pending"], "live_containment_verified": False,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--scratch", required=True, type=Path, help="Empty private scratch directory on a separate device")
    parser.add_argument("--mount-policy", required=True, type=Path, help="Dedicated test tmpfs policy")
    parser.add_argument("--authorize-scripted-quota", action="store_true", required=True,
                        help="Authorize filling the disposable test volume and retaining test evidence there")
    args = parser.parse_args(argv)
    try:
        result = _trial(args.scratch, args.mount_policy)
    except (OSError, ValueError, RuntimeError, AssertionError, sqlite3.Error) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": type(exc).__name__, "live_containment_verified": False}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
