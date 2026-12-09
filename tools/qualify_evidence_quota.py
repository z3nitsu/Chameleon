# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify managed evidence recovery on an enrolled, disposable Linux tmpfs."""

from __future__ import annotations

import argparse
import errno
import json
import multiprocessing
import os
import platform
import re
from collections.abc import Iterator
from contextlib import contextmanager
from multiprocessing.connection import Connection
from pathlib import Path
from time import monotonic

from chameleon.config import ConfigurationError, decode_json_object
from chameleon.direct_log_storage import DirectLogStorageError, DirectLogStoragePolicy
from chameleon.evidence_manifest import canonical_json
from chameleon.evidence_storage import EvidenceStoragePolicy
from chameleon.paired_lab_config import _log_mount
from chameleon.smoke_cli import _read_operator_file
from tools.evidence_quota_scenario import QuotaInterruptionReceipt, QuotaScenarioError, block_publication, recover_publication
from tools.evidence_quota_volume import QualificationVolumeError, qualification_volume


_SCOPE = "scripted-controller-kernel-evidence-quota"
_MAX_POLICY_BYTES = 8192
_MAX_RECOVERY_BYTES = 16 * 1024
_RECOVERY_SECONDS = 30
_SHA256 = re.compile(r"[0-9a-f]{64}")


class QualificationError(ValueError):
    """A required qualification observation could not be verified."""


def _load_mount_policy(path: Path) -> DirectLogStoragePolicy:
    raw = _read_operator_file(path, limit=_MAX_POLICY_BYTES, label="quota qualification mount policy")
    document = decode_json_object(raw)
    if (
        document.keys() != {"schema_version", "mount"} or type(document["schema_version"]) is not int
        or document["schema_version"] != 1
    ):
        raise ConfigurationError("Quota qualification requires an exact version 1 mount policy")
    return _log_mount(document["mount"], "quota qualification mount")


def _recover_worker(
    sender: Connection, state: Path, evidence: Path, saved: dict[str, object], policy: EvidenceStoragePolicy | None,
) -> None:
    with sender:
        try:
            receipt = QuotaInterruptionReceipt.from_mapping(saved)
            report = canonical_json(recover_publication(state, evidence, receipt, policy=policy))
            if len(report) > _MAX_RECOVERY_BYTES:
                raise QualificationError("Recovery report exceeded its byte limit")
            sender.send_bytes(report)
        except Exception:
            # The parent reports a failed worker without printing private paths from a traceback.
            raise SystemExit(1) from None


def _recover_in_process(
    state: Path, evidence: Path, receipt: QuotaInterruptionReceipt, policy: EvidenceStoragePolicy | None,
) -> dict[str, object]:
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    worker = context.Process(target=_recover_worker, args=(sender, state, evidence, receipt.to_dict(), policy))
    deadline = monotonic() + _RECOVERY_SECONDS
    try:
        worker.start()
        sender.close()
        if worker.pid == os.getpid() or not receiver.poll(max(0, deadline - monotonic())):
            raise QualificationError("The separate recovery process did not return within its deadline")
        try:
            report = receiver.recv_bytes(maxlength=_MAX_RECOVERY_BYTES)
        except (EOFError, OSError) as exc:
            raise QualificationError("The separate recovery process did not produce a verified result") from exc
        worker.join(max(0, deadline - monotonic()))
        if worker.exitcode != 0:
            raise QualificationError("The separate recovery process did not exit successfully")
        return decode_json_object(report)
    finally:
        sender.close()
        receiver.close()
        if worker.pid is not None and worker.is_alive():
            worker.terminate()
            worker.join(1)
            if worker.is_alive():
                worker.kill()
                worker.join(1)
        if worker.pid is not None and not worker.is_alive():
            worker.close()


def qualify(policy: DirectLogStoragePolicy, state: Path) -> dict[str, object]:
    """Observe real allocation failure, then recover the same run in a new process."""
    with qualification_volume(policy, state) as volume:
        evidence_policy = EvidenceStoragePolicy(
            directory=volume.directory.as_posix(), directory_identity=volume.directory_identity,
            capacity_bytes=policy.capacity_bytes, inode_capacity=policy.inode_capacity,
        )
        allocation: dict[str, object] | None = None

        @contextmanager
        def exhaust() -> Iterator[None]:
            nonlocal allocation
            if allocation is not None:
                raise QualificationError("The scenario attempted a second capacity fault")
            with volume.exhausted() as observed:
                if (
                    observed.errno != errno.ENOSPC or observed.capacity_bytes != policy.capacity_bytes
                    or type(observed.bytes_written) is not int or not 0 < observed.bytes_written <= policy.capacity_bytes
                ):
                    raise QualificationError("The enrolled tmpfs did not report bounded ENOSPC")
                allocation = {
                    "kind": "tmpfs", "capacity_bytes": policy.capacity_bytes, "inode_capacity": policy.inode_capacity,
                    "filler_bytes": observed.bytes_written, "allocation_errno": observed.errno,
                }
                yield

        interruption = block_publication(state, volume.directory, exhaust=exhaust, policy=evidence_policy)
        if allocation is None or interruption.publication_errno != errno.ENOSPC:
            raise QualificationError("Managed evidence publication did not encounter the observed capacity failure")
        volume.verify()
        recovery = _recover_in_process(state, volume.directory, interruption, evidence_policy)
        volume.verify()
        expected = {
            "scenario": "scripted-blackout", "baseline_run_id": interruption.baseline_run_id,
            "recovered_run_id": interruption.pending_run_id, "baseline_manifest_sha256": interruption.baseline_manifest_sha256,
            "baseline_console_sha256": interruption.baseline_console_sha256,
            "pending_capture_sha256": interruption.pending_capture_sha256, "publication_errno": errno.ENOSPC,
            "cleanup": "verified", "publication_pending": False, "vm_calls_during_recovery": 0,
        }
        recovered_manifest = recovery.get("recovered_manifest_sha256")
        if (
            recovery.keys() != expected.keys() | {"recovered_manifest_sha256"}
            or any(recovery[name] != value for name, value in expected.items())
            or recovery.get("publication_pending") is not False
            or type(recovery.get("vm_calls_during_recovery")) is not int
            or type(recovered_manifest) is not str or _SHA256.fullmatch(recovered_manifest) is None
        ):
            raise QualificationError("The recovery result does not match the interrupted run and its verified cleanup")

        report = interruption.to_dict()
        del report["state_identity"], report["evidence_identity"]
        return {
            "ok": True, "scope": _SCOPE, "kernel_release": platform.release(), "python_version": platform.python_version(),
            "filesystem": allocation, "interruption": report, "recovery": recovery, "recovery_process": "separate",
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mount-policy", type=Path, required=True, help="Protected enrollment for a disposable whole tmpfs")
    parser.add_argument("--state", type=Path, required=True, help="Existing empty private state directory on another filesystem")
    args = parser.parse_args(argv)
    try:
        result = qualify(_load_mount_policy(args.mount_policy), args.state)
    except (QualificationError, QualificationVolumeError, QuotaScenarioError, ConfigurationError, DirectLogStorageError) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": str(exc)[:256]}
    except (OSError, RuntimeError, ValueError) as exc:
        result = {"ok": False, "scope": _SCOPE, "error": f"Qualification failed with {type(exc).__name__}"}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
