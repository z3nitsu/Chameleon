# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare a prepared Windows trial's pinned prelaunch export with the local Sysmon channel."""

from hashlib import sha256
from pathlib import Path
import sys
from time import monotonic

from .evidence_manifest import EvidenceError
from .windows_event_reader import read_guest_sysmon_xml
from .windows_observation import study_computer
from .windows_observation_plan import check_prelaunch_archive
from .windows_study_trial import StudyTrialPin
from .windows_sysmon import validate_computer


def _check_deadline(deadline: float) -> None:
    if monotonic() >= deadline:
        raise EvidenceError("Windows guest prelaunch comparison timed out")


def _computer() -> str:
    """Read the guest's local DNS computer name without a network lookup."""
    if sys.platform != "win32":
        raise EvidenceError("Guest prelaunch comparison requires Windows")
    import ctypes
    from ctypes import wintypes as win

    try:
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        query = kernel.GetComputerNameExW
        query.argtypes = win.DWORD, win.LPWSTR, win.LPDWORD
        query.restype = win.BOOL
        name = ctypes.create_unicode_buffer(256)
        size = win.DWORD(len(name))
        if not query(3, name, ctypes.byref(size)) or not 0 < size.value < len(name):
            raise ValueError
        text = name.value
        if len(text.encode("utf-16-le")) != 2 * size.value:
            raise ValueError
        validate_computer(text)
        return text
    except (OSError, ValueError, AttributeError, ctypes.ArgumentError):
        raise EvidenceError("Cannot verify the local Windows computer name") from None


def compare_guest_prelaunch(
    *, trial: StudyTrialPin, copy_sha256: str, archive: tuple[Path, str], computer: str,
    operator_authorized: bool, include_registry_values: bool = False,
) -> dict:
    """Read one local channel only after checking the planned inputs and retained EVTX boundary."""
    if operator_authorized is not True or type(include_registry_values) is not bool:
        raise EvidenceError("Guest prelaunch comparison requires explicit authorization and a registry selection")
    if type(trial) is not StudyTrialPin:
        raise EvidenceError("A pinned Windows study trial is required")
    deadline = monotonic() + 90
    validate_computer(computer)
    plan, assignment = trial.verify_inputs_for_copy(copy_sha256)
    _check_deadline(deadline)
    if not plan.get("require_prelaunch"):
        raise EvidenceError("Use a Windows study plan with the prelaunch requirement")
    local = _computer()
    if study_computer(local) != study_computer(computer):
        raise EvidenceError("The Windows study computer differs from the local guest")
    saved = check_prelaunch_archive(
        *archive, computer, study_plan=trial.study_plan, experiment_id=trial.experiment_id,
        application=(trial.application, assignment["application_sha256"]),
        include_registry_values=include_registry_values,
    )
    # The archive reader already validated every selected record and the final profile.
    # Require exactly the same native rendering, including ordering and collector signals.
    _check_deadline(deadline)
    raw = read_guest_sysmon_xml(operator_authorized=operator_authorized, include_registry_values=include_registry_values)
    _check_deadline(deadline)
    if sha256(raw).hexdigest() != saved["prelaunch"]["rendered_xml_sha256"]:
        raise EvidenceError("The current Sysmon query differs from the saved prelaunch archive")
    if _computer() != local or trial.verify_inputs_for_copy(copy_sha256) != (plan, assignment):
        raise EvidenceError("The guest or prepared trial changed during prelaunch comparison")
    _check_deadline(deadline)
    return {
        **saved, "mode": "windows-guest-prelaunch", "action": "compare-guest-prelaunch",
        "copy_sha256": copy_sha256, "trial_sha256": trial.trial_sha256, "channel_matches_archive": True,
        "limitations": [
            *saved["limitations"],
            "The guest cannot attest its own restore or isolation. A matching query cannot establish service health.",
        ],
    }
