# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain the two Windows trial exports while a single provider keeps its writer open."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import asdict, replace
from hashlib import sha256
import os
from pathlib import Path
import select
from threading import Event

from . import boot_artifacts as boot
from .config import MAX_CONFIG_BYTES, decode_json_object
from .controller import Budget, ContainmentRejected
from .evidence_manifest import EvidenceError, canonical_json
from .windows_deployment import require_operator
from .windows_dispatch_approval import expected_ledger
from .windows_evtx import MAX_ARCHIVE_BYTES
from .windows_export_channel import MAX_FRAME_BYTES
from .windows_export_frame import ExportBinding, inspect_frame
from .windows_export_receiver import _capture, _extract, _receive, _require, _session_receipt
from .windows_export_writer import ExportWriter
from .windows_guest_dispatch import prepare_dispatch_request
from .windows_inspection_journal import InspectionJournal
from .windows_inspection_review import _locked_files, _locked_records, _read_bytes
from .windows_installer_files import _check_budget
from .windows_snapshot import _File


_ARTIFACT_LIMITS = {
    stem + suffix: limit
    for stem in ("before", "trial")
    for suffix, limit in ((".bin", MAX_FRAME_BYTES), (".evtx", MAX_ARCHIVE_BYTES), (".json", MAX_CONFIG_BYTES))
}


def _review_inputs(destination: Path, binding: ExportBinding, budget: Budget, pins: tuple[str, ...]) -> tuple:
    require_operator()
    _check_budget(budget)
    _require(isinstance(destination, Path) and type(binding) is ExportBinding and binding.prelaunch is None)
    _require(all(type(pin) is str and boot._SHA256.fullmatch(pin) for pin in pins))
    expected = binding.expected()
    _require(budget.run_id == expected[0]["experiment_id"])
    budget.check()
    return expected


def _verified_phase(
    files: dict[str, _File], stem: str, pin: str, binding: ExportBinding, budget: Budget,
) -> dict:
    _require(stem + ".json" in files)
    frame = files[stem + ".bin"]
    with os.fdopen(os.dup(frame.fd), "rb") as stream:
        size, archive_sha256, line = inspect_frame(stream, binding=binding, check=budget.check)
    archive = files[stem + ".evtx"]
    _require(archive.info.st_size == size and archive.digest(budget) == archive_sha256)
    _require(sha256(line).hexdigest() == pin and _read_bytes(files[stem + ".json"]) == line)
    return {
        stem + ".bin": {"bytes": frame.info.st_size, "sha256": frame.digest(budget)},
        stem + ".evtx": {"bytes": size, "sha256": archive_sha256},
        stem + ".json": {"bytes": len(line), "sha256": pin},
    }


def _diagnose_approval(
    stack: ExitStack, pins: tuple[Path, str, str, str], binding: ExportBinding, application_sha256: str,
    trial_line: bytes | None, budget: Budget,
) -> dict:
    """Check an independently retained consumption even when no trial receipt survived."""
    directory, consumption_pin, preflight_pin, handoff_pin = pins
    budget.check()
    records = stack.enter_context(_locked_records(
        str(directory), ("approval.json", "consumed.json"), limit=MAX_CONFIG_BYTES,
    ))
    request, _ = prepare_dispatch_request(binding, preflight_pin, application_sha256)
    approval, consumed, approval_pin = expected_ledger(request, handoff_pin)
    _require(sha256(consumed).hexdigest() == consumption_pin)
    _require(records == {"approval.json": approval, "consumed.json": consumed})
    if trial_line is not None:
        # Only an independently pinned, fully verified phase can supply this line.
        dispatch = decode_json_object(trial_line).get("dispatch")
        _require(type(dispatch) is dict and all(dispatch.get(k) == v for k, v in asdict(request).items()))
    budget.check()
    return {
        "dispatch_approval_consumed": True, "dispatch_receipt_verified": trial_line is not None,
        "approval_sha256": approval_pin, "consumption_sha256": consumption_pin,
        "handoff_sha256": handoff_pin, "preflight_sha256": preflight_pin,
    }


def diagnose_guest_session(
    *, destination: Path, binding: ExportBinding, budget: Budget, prelaunch_receipt_sha256: str,
    trial_receipt_sha256: str | None = None,
    dispatch_approval: tuple[Path, str, str, str] | None = None,
) -> dict:
    """Inventory a stopped, unpublished pair. Never infer sender status or repair a missing session."""
    try:
        pins = (prelaunch_receipt_sha256,)
        if trial_receipt_sha256 is not None:
            pins += (trial_receipt_sha256,)
        if dispatch_approval is not None:
            _require(type(dispatch_approval) is tuple and len(dispatch_approval) == 4
                     and isinstance(dispatch_approval[0], Path))
            pins += dispatch_approval[1:]
        expected = _review_inputs(destination, binding, budget, pins)
        # No session.json is admissible. Even an empty final file is evidence of an interrupted write.
        with ExitStack() as stack:
            files = stack.enter_context(_locked_files(
                str(destination), _ARTIFACT_LIMITS, allow_prefix=True, allow_empty_tail=trial_receipt_sha256 is None,
            ))
            artifacts = _verified_phase(files, "before", prelaunch_receipt_sha256, binding, budget)
            second = replace(binding, prelaunch=(destination / "before.json", prelaunch_receipt_sha256))
            if trial_receipt_sha256 is not None:
                artifacts.update(_verified_phase(files, "trial", trial_receipt_sha256, second, budget))
            else:
                # Do not parse an unpinned trial or treat a locally computed digest as a trusted receipt.
                for name, item in files.items():
                    if name not in artifacts:
                        artifacts[name] = {"bytes": item.info.st_size, "sha256": item.digest(budget)}
            decision = {}
            if dispatch_approval is not None:
                trial_line = None
                if trial_receipt_sha256 is not None:
                    trial_line = _read_bytes(files["trial.json"])
                    _require(sha256(trial_line).hexdigest() == trial_receipt_sha256)
                decision = _diagnose_approval(
                    stack, dispatch_approval, second, expected[1]["inputs"]["application_sha256"], trial_line, budget,
                )
            _require(binding.expected() == expected)
        budget.check()
        return {
            **expected[0], **decision, "ok": True, "schema_version": 2 if decision else 1,
            "action": "diagnose-export-session",
            "artifacts": artifacts, "prelaunch_receipt_sha256": prelaunch_receipt_sha256,
            "trial_receipt_sha256": trial_receipt_sha256, "trial_verified": trial_receipt_sha256 is not None,
            "session_verified": False, "sender_verified": False, "coverage_status": "partial",
            "requires_investigation": True, "execution_allowed": False, "archive_rendered": False,
            "live_verified": False, "guest_started": False, "reusable": False,
        }
    except TimeoutError:
        raise
    except (OSError, ValueError, OverflowError, boot.BootArtifactError, ContainmentRejected):
        raise EvidenceError("Cannot diagnose the Windows export session. Preserve all original files") from None


def verify_guest_session(
    *, destination: Path, binding: ExportBinding, budget: Budget, session_sha256: str,
    prelaunch_receipt_sha256: str, trial_receipt_sha256: str, handoff_sha256: str | None,
) -> dict:
    """Reproduce the paired receipt from the original frames and independent pins, without rendering EVTX."""
    try:
        pins = (session_sha256, prelaunch_receipt_sha256, trial_receipt_sha256)
        if handoff_sha256 is not None:
            pins += (handoff_sha256,)
        expected = _review_inputs(destination, binding, budget, pins)
        common, _, _ = expected
        limits = {"session.json": MAX_CONFIG_BYTES, **_ARTIFACT_LIMITS}
        with _locked_files(str(destination), limits) as files:
            raw = _read_bytes(files["session.json"])
            _require(sha256(raw).hexdigest() == session_sha256)
            artifacts = _verified_phase(files, "before", prelaunch_receipt_sha256, binding, budget)
            second = replace(binding, prelaunch=(destination / "before.json", prelaunch_receipt_sha256))
            artifacts.update(_verified_phase(files, "trial", trial_receipt_sha256, second, budget))
            result = _session_receipt(common, artifacts, handoff_sha256)
            _require(raw == canonical_json(result) and binding.expected() == expected)
        budget.check()
        return result
    except TimeoutError:
        raise
    except (OSError, ValueError, OverflowError, boot.BootArtifactError, ContainmentRejected):
        raise EvidenceError("Cannot verify the Windows export session. Preserve all original files") from None


def receive_guest_session(
    *, reader: int | ExportWriter, destination: Path, binding: ExportBinding, budget: Budget, operator_authorized: bool,
    retain: Callable[[str, str, Budget], bool], prelaunch_retained: Event,
) -> dict:
    """Submit each synchronized receipt digest to a trusted host observer, then require real EOF.

    The observer must only preserve the pin outside this directory within the
    budget. Waiting for guest output here can deadlock the writer. The one-shot
    event signals retention only and grants no execution permission.
    """
    _require(type(binding) is ExportBinding and binding.prelaunch is None and callable(retain))
    _require(type(prelaunch_retained) is Event and not prelaunch_retained.is_set()
             and type(budget) is Budget and prelaunch_retained is not budget.cancellation)

    def pair(
        fd: int, journal: InspectionJournal, first: ExportBinding, scope: Budget, check: Callable[[], None],
    ) -> None:
        poll = select.poll()
        poll.register(fd, select.POLLIN)

        def capture(current: ExportBinding, phase: str, stem: str) -> None:
            check()
            raw = _capture(fd, journal, scope, framed=True, name=stem + ".bin")
            check()
            _extract(raw, journal, current, scope)
            check()
            # The first writer must remain open and quiet until the host sees the first pin.
            # The last writer can already have exited, but no subsequent byte is admissible.
            ready = poll.poll(0)
            _require(not ready or (phase == "trial" and ready == [(fd, select.POLLHUP)]))
            _require(retain(phase, journal.digests[stem + ".json"], scope) is True)
            check()

        capture(first, "prelaunch", "before")
        prelaunch = destination / "before.json", journal.digests["before.json"]
        second = replace(first, prelaunch=prelaunch)
        expected = second.expected()
        check()
        _require(not prelaunch_retained.is_set() and not poll.poll(0))
        prelaunch_retained.set()
        capture(second, "trial", "trial")
        while True:
            check()
            ready = poll.poll(25)
            if ready:
                check()
                _require(ready == [(fd, select.POLLHUP)] and os.read(fd, 1) == b"")
                break
        # The observer and retirement can outlast either frame's initial readback.
        for name, item in journal.records.items():
            check()
            _require(item.digest(scope) == journal.digests[name])
        _require(second.expected() == expected)
        check()

    return _receive(reader=reader, destination=destination, binding=binding, budget=budget,
                    operator_authorized=operator_authorized, pair=pair)
