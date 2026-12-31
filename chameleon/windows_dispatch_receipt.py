# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind a private dispatch receipt to a prepared trial and its verified prelaunch sample."""

from datetime import datetime, timedelta
from hashlib import sha256
import re

from .config import MAX_CONFIG_BYTES, decode_json_object
from .events import MAX_PID
from .evidence_manifest import EvidenceError, _SHA256, canonical_json
from .windows_study_trial import StudyTrialPin


_ERROR = "Cannot verify the Windows dispatch receipt"


def _require(valid: bool) -> None:
    if not valid:
        raise EvidenceError(_ERROR)


def _utc_time(created: str) -> str:
    _require(type(created) is str and re.fullmatch(r"[1-9][0-9]{0,18}", created) is not None)
    # FILETIME counts 100 ns ticks. Truncate before conversion to preserve millisecond boundaries.
    instant = datetime(1601, 1, 1) + timedelta(milliseconds=int(created) // 10_000)
    return instant.isoformat(sep=" ", timespec="milliseconds")


def check_dispatch(
    line: bytes, *, trial: StudyTrialPin, before: dict, prelaunch_sha256: str,
) -> tuple[dict, str]:
    """Return the exact receipt and expected Sysmon UtcTime for independent process selection."""
    from .windows_guest_preflight import reproduce_preflight

    try:
        _require(type(line) is bytes and 0 < len(line) <= MAX_CONFIG_BYTES)
        _require(type(trial) is StudyTrialPin and type(before) is dict and type(prelaunch_sha256) is str)
        receipt = decode_json_object(line)
        pid, created, review = receipt["pid"], receipt["created_filetime"], receipt["preflight_sha256"]
        _require(type(pid) is int and 4 < pid <= MAX_PID)
        _require(type(review) is str and _SHA256.fullmatch(review) is not None)
        utc_time = _utc_time(created)
        original = canonical_json(before) + b"\n"
        _require(len(original) <= MAX_CONFIG_BYTES and sha256(original).hexdigest() == prelaunch_sha256)
        copy_sha256 = before["copy_sha256"]
        plan, assignment = trial.verify_inputs_for_copy(copy_sha256)
        _require(plan["schema_version"] == 4 and before["trial_sha256"] == trial.trial_sha256)
        _require(all(before[key] == assignment[key] for key in ("experiment_id", "condition", "plan_sha256")))
        expected = {
            "ok": True, "schema_version": 1, "action": "dispatch-windows-observation",
            "experiment_id": assignment["experiment_id"], "condition": assignment["condition"],
            "pid": pid, "exit_code": 0, "created_filetime": created,
            "plan_sha256": assignment["plan_sha256"], "trial_sha256": trial.trial_sha256,
            "copy_sha256": copy_sha256, "preflight_sha256": review, "prelaunch_receipt_sha256": prelaunch_sha256,
            "invocation_sha256": assignment["invocation_sha256"],
            "application_sha256": assignment["application_sha256"],
            "live_verified": False, "execution_allowed": False,
        }
        # Byte comparison also rejects integer substitutes for booleans, surplus fields and extra lines.
        _require(line == canonical_json(expected) + b"\n")
        reproduce_preflight(trial, before, prelaunch_sha256, review)
        return receipt, utc_time
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError, OverflowError, RecursionError):
        raise EvidenceError(_ERROR) from None
