# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare a prepared trial's prelaunch boundary with a local Sysmon sample before or after a run."""

from contextlib import ExitStack
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path
import sys
from time import monotonic, time_ns

from .evidence_manifest import EvidenceError
from .windows_channel_status import require_sysmon_channel
from .windows_collector_process import CollectorInstance, observe_collector
from .windows_event_reader import read_guest_sysmon_xml
from .windows_export_channel import ExportSink, send, send_body
from .windows_guest_capture import GuestCapture, TrialExport, capture_receipt, require_prelaunch_receipt
from .windows_guest_export import export_sample
from .windows_observation import study_computer
from .windows_observation_plan import check_prelaunch_archive, computer_digest
from .windows_study_trial import StudyTrialPin
from .windows_sysmon import _walk, validate_computer


def _check_deadline(deadline: float) -> None:
    if monotonic() >= deadline:
        raise EvidenceError("Windows guest channel comparison timed out")


def _computer() -> str:
    """Read the guest's local DNS computer name without a network lookup."""
    if sys.platform != "win32":
        raise EvidenceError("Guest channel comparison requires Windows")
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


def _check_service_start(
    raw: bytes, computer: str, digest: str, start: int, instance: CollectorInstance, observed_ns: int,
) -> None:
    """Compare the recorded service start with the process creation time at Sysmon millisecond precision."""
    earliest = instance.created // 10_000
    latest = observed_ns // 1_000_000 + 11_644_473_600_000
    matched = False

    def observe(kind: int, sequence: int, fields: dict[str, str]) -> None:
        nonlocal matched
        if sequence == start and kind == 4 and fields["State"] == "Started":
            stamp = datetime.fromisoformat(fields["UtcTime"]) - datetime(1601, 1, 1)
            matched = earliest <= stamp // timedelta(milliseconds=1) <= latest

    _walk(raw, computer, digest, lambda _: None, collector=observe)
    if not matched:
        raise EvidenceError("The Sysmon start record is outside the observed service process lifetime")


def prelaunch_receipt(saved: dict, copy_sha256: str, trial_sha256: str, collector: dict | None) -> dict:
    """Build the same private receipt for guest sampling and offline reproduction."""
    result = {
        **saved, "mode": "windows-guest-prelaunch", "action": "compare-guest-prelaunch",
        "copy_sha256": copy_sha256, "trial_sha256": trial_sha256, "channel_matches_archive": True,
        "limitations": [
            *saved["limitations"],
            "The guest cannot attest its own restore or isolation. A matching query cannot establish service health.",
        ],
    }
    if collector is not None:
        result.update(schema_version=2, running_collector=collector, channel_enabled_at_both_checks=True)
        result["limitations"].append(
            "Service and file samples cannot prove loaded code, driver health or continuous event delivery."
        )
    return result


def compare_guest_prelaunch(
    *, trial: StudyTrialPin, copy_sha256: str, archive: tuple[Path, str] | None, computer: str,
    operator_authorized: bool, include_registry_values: bool = False,
    running_collector: tuple[str, Path] | None = None, capture: GuestCapture | TrialExport | None = None,
    export_directory: Path | None = None, export_sink: ExportSink | None = None,
) -> dict:
    """Bracket archive checks and optional exports with the same trial and service observations."""
    if operator_authorized is not True or type(include_registry_values) is not bool:
        raise EvidenceError("Guest channel comparison requires explicit authorization and a registry selection")
    if capture is not None and (type(capture) not in (GuestCapture, TrialExport) or running_collector is None):
        raise EvidenceError("A Windows capture comparison requires a running collector observation")
    if (archive is None) == (export_directory is None) or (
        export_directory is not None and (running_collector is None or capture is not None)
    ):
        raise EvidenceError("Choose a pinned archive or a new Windows prelaunch export with a running collector")
    if export_sink is not None and (
        not callable(export_sink) or (export_directory is None and type(capture) is not TrialExport)
    ):
        raise EvidenceError("An output channel requires a new Windows guest export")
    if type(trial) is not StudyTrialPin:
        raise EvidenceError("A pinned Windows study trial is required")
    deadline = monotonic() + 90
    validate_computer(computer)
    plan, assignment = trial.verify_inputs_for_copy(copy_sha256)
    _check_deadline(deadline)
    if not plan.get("require_prelaunch"):
        raise EvidenceError("Use a Windows study plan with the prelaunch requirement")
    local = _computer()
    if (study_computer(local) != study_computer(computer)
            or computer_digest(study_computer(local)) != plan["inputs"]["computer_sha256"]):
        raise EvidenceError("The Windows study computer differs from the local guest")

    def check_archive(source: tuple[Path, str]) -> dict:
        result = check_prelaunch_archive(
            *source, computer, study_plan=trial.study_plan, experiment_id=trial.experiment_id,
            application=(trial.application, assignment["application_sha256"]),
            include_registry_values=include_registry_values,
        )
        _check_deadline(deadline)
        return result

    saved = check_archive(archive) if archive is not None else None
    instance = None
    with ExitStack() as stack:
        if running_collector is not None:
            if type(running_collector) is not tuple or len(running_collector) != 2:
                raise EvidenceError("Expected a Sysmon service name and an enrolled local executable")
            instance = stack.enter_context(observe_collector(
                *running_collector, assignment["collector_sha256"], operator_authorized=operator_authorized,
            ))
            require_sysmon_channel(operator_authorized=operator_authorized)
            _check_deadline(deadline)

        def save(directory: Path, name: str) -> tuple[bytes, tuple[Path, str]]:
            initial = read_guest_sysmon_xml(
                operator_authorized=operator_authorized, include_registry_values=include_registry_values,
            )
            _check_deadline(deadline)
            exported = stack.enter_context(export_sample(
                directory, name, initial, computer, include_registry_values=include_registry_values,
                operator_authorized=operator_authorized, deadline=deadline,
            ))
            _check_deadline(deadline)
            return initial, exported

        if saved is None:
            initial, exported = save(export_directory, "before.evtx")
            saved = check_archive(exported)
            if sha256(initial).hexdigest() != saved["prelaunch"]["rendered_xml_sha256"]:
                raise EvidenceError("The exported Sysmon archive differs from the original channel sample")
        before = prelaunch_receipt(saved, copy_sha256, trial.trial_sha256, instance.summary() if instance else None)
        result = before
        digest = saved["prelaunch"]["rendered_xml_sha256"]
        if isinstance(capture, TrialExport):
            require_prelaunch_receipt(before, capture.prelaunch_receipt_sha256)
            initial, exported = save(capture.directory, "trial.evtx")
            result = capture.review(
                trial, assignment, before, exported, computer=computer, include_registry_values=include_registry_values,
                initial=initial,
            )
            digest = result["rendered_xml_sha256"]
            _check_deadline(deadline)
        elif isinstance(capture, GuestCapture):
            selection = capture.select(trial, assignment, before, include_registry_values=include_registry_values)
            result = capture_receipt(before, assignment, selection, capture.prelaunch_receipt_sha256)
            digest = selection["rendered_xml_sha256"]
            _check_deadline(deadline)
        raw = read_guest_sysmon_xml(
            operator_authorized=operator_authorized, include_registry_values=include_registry_values,
        )
        observed_ns = time_ns()
        _check_deadline(deadline)
        if sha256(raw).hexdigest() != digest:
            raise EvidenceError("The current Sysmon query differs from the saved archive")
        if _computer() != local or trial.verify_inputs_for_copy(copy_sha256) != (plan, assignment):
            raise EvidenceError("The guest or prepared trial changed during channel comparison")
        if instance is not None:
            _check_service_start(raw, computer, digest, saved["profile_at_end"]["service_sequence"], instance, observed_ns)
            require_sysmon_channel(operator_authorized=operator_authorized)
        if export_sink is not None:
            trailer = send_body(export_sink, exported[0], result, deadline)
    # A failed final archive, directory or collector check leaves an incomplete frame.
    _check_deadline(deadline)
    if export_sink is not None:
        send(export_sink, trailer, deadline)
        _check_deadline(deadline)
    return result
