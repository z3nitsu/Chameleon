# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a pinned UDP crash or timeout report against the original idle journal."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from chameleon.config import decode_json_object
from chameleon.controller import RecoveryRequired
from chameleon.evidence_manifest import _SHA256, canonical_json
from chameleon.qemu_native_state import open_native_qemu_state
from chameleon.qemu_udp_peer_batch import _member, udp_paused_enrollment_sha256
from chameleon.qemu_udp_probe_batch_config import load_native_udp_probe_batch_config
from chameleon.saved_report import read_saved_report
from tools.qualify_udp_batch_recovery import _FAULT, _MAX_SECONDS, _SCOPE as _CRASH
from tools.qualify_udp_batch_timeout import _SCOPE as _TIMEOUT
from tools.udp_batch_recovery_journal import (
    MAX_RESUME_CUT_BYTES, UdpBatchResumeCut, decode_resume_cut, verify_retired_resume_cut,
)


_SCOPE = "retained-native-udp-batch-recovery"
_TIMES = ("execution_deadline_ns", "timeout_observed_ns", "cleanup_started_ns", "cleanup_finished_ns", "cleanup_deadline_ns")


def _check_timing(report: dict[str, object]) -> None:
    times: list[int] = []
    for key in _TIMES:
        value = report.get(key)
        if type(value) is not int or not 0 <= value < 2**63 or (times and value < times[-1]):
            raise RecoveryRequired("The reported timeout and cleanup timestamps are inconsistent")
        times.append(value)
    # The controller sets a whole-second budget between observing expiry and entering cleanup.
    _, observed, started, _, deadline = times
    if not any(observed <= deadline - seconds * 10**9 <= started for seconds in range(1, _MAX_SECONDS + 1)):
        raise RecoveryRequired("The reported cleanup deadline is outside the allowed budget")


def _read_cut(path: Path, digest: str) -> UdpBatchResumeCut:
    if type(digest) is not str or _SHA256.fullmatch(digest) is None:
        raise RecoveryRequired("Supply the original lowercase report SHA-256")
    raw = read_saved_report(path, 4 * MAX_RESUME_CUT_BYTES)
    if sha256(raw).hexdigest() != digest:
        raise RecoveryRequired("The saved UDP recovery report differs from its SHA-256 pin")
    try:
        report = decode_json_object(raw)
        pin = report.get("resume_cut_sha256")
        if type(pin) is not str:
            raise RecoveryRequired("The saved report requires the original resume observation digest")
        cut = decode_resume_cut(canonical_json(report.get("resume_cut")), expected_sha256=pin)
    except (ValueError, RecursionError) as exc:
        raise RecoveryRequired("The saved UDP recovery report is invalid") from exc
    if cut.namespace is None:
        raise RecoveryRequired("Exact verification requires a version 2 UDP resume observation")
    expected = {
        "ok": True, "scope": _TIMEOUT if cut.acknowledged else _CRASH, "run_id": cut.run_id,
        "deployment_sha256": cut.deployment_sha256, "member_count": len(cut.members),
        "resumed_receiver": cut.first_receiver.instance_id, "packet_published": False, "retired": True,
        "original_process_absence_verified": True,
    }
    extra = {"resume_cut", "resume_cut_sha256"}
    if cut.acknowledged:
        expected["outcome"] = "timed-out"
        extra.update(_TIMES)
        _check_timing(report)
    else:
        expected.update(fault=_FAULT, idempotent_recovery=True)
        for field in ("kernel_release", "python_version"):
            value = report.get(field)
            if type(value) is not str or not 1 <= len(value) <= 256 or not value.isprintable():
                raise RecoveryRequired("The saved crash report has invalid runtime metadata")
            extra.add(field)
    if report.keys() != expected.keys() | extra or any(
        type(report[key]) is not type(value) or report[key] != value for key, value in expected.items()
    ):
        raise RecoveryRequired("The saved report differs from a successful qualification of this UDP resume observation")
    return cut


def verify(*, report: Path, report_sha256: str, lab: Path, operator_authorized: bool) -> dict[str, object]:
    """Verify historical evidence only. No rollback, provider access or current process checks."""
    if operator_authorized is not True:
        raise RecoveryRequired("Reading the original journal requires explicit operator authorization")
    cut = _read_cut(report, report_sha256)
    config = load_native_udp_probe_batch_config(lab)
    digest = udp_paused_enrollment_sha256(config.state, config.pairs, policy=config.policy, namespace=config.namespace)
    if cut.first_receiver != _member(config.pairs[0].receiver) or cut.enrollment_sha256 != digest:
        raise RecoveryRequired("The saved report differs from the enrolled UDP batch or its first receiver")
    with open_native_qemu_state(config.state, operator_authorized=True) as lease:
        verify_retired_resume_cut(lease.journal, cut, namespace=config.namespace, enrollment_sha256=digest)
    return {
        "scope": _SCOPE, "ok": True, "live_checks_performed": False, "run_id": cut.run_id,
        "report_sha256": report_sha256, "resume_cut_sha256": cut.sha256, "enrollment_sha256": digest,
        "acknowledged": cut.acknowledged, "retired": True, "member_count": len(cut.members),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--report-sha256", required=True, help="Independent digest of the entire report file")
    parser.add_argument("--lab", required=True, type=Path, help="Original protected UDP batch enrollment")
    parser.add_argument("--operator-authorized", action="store_true", help="Authorize read-only access to enrolled state")
    try:
        result = verify(**vars(parser.parse_args(argv)))
    except (OSError, RecoveryRequired, ValueError) as exc:
        reason = str(exc)[:256] if isinstance(exc, RecoveryRequired) else "Could not validate the report or protected state"
        result = {"scope": _SCOPE, "ok": False, "live_checks_performed": False, "error": reason}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
