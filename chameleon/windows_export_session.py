# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain the two Windows trial exports while a single provider keeps its writer open."""

from collections.abc import Callable
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import select
from threading import Event

from . import boot_artifacts as boot
from .config import MAX_CONFIG_BYTES
from .controller import Budget, ContainmentRejected
from .evidence_manifest import EvidenceError, canonical_json
from .windows_deployment import require_operator
from .windows_evtx import MAX_ARCHIVE_BYTES
from .windows_export_channel import MAX_FRAME_BYTES
from .windows_export_frame import ExportBinding, inspect_frame
from .windows_export_receiver import _capture, _extract, _receive, _require, _session_receipt
from .windows_export_writer import ExportWriter
from .windows_inspection_journal import InspectionJournal
from .windows_inspection_review import _locked_files, _read_bytes
from .windows_installer_files import _check_budget


def verify_guest_session(
    *, destination: Path, binding: ExportBinding, budget: Budget, session_sha256: str,
    prelaunch_receipt_sha256: str, trial_receipt_sha256: str, handoff_sha256: str | None,
) -> dict:
    """Reproduce the paired receipt from the original frames and independent pins, without rendering EVTX."""
    try:
        require_operator()
        _check_budget(budget)
        _require(isinstance(destination, Path) and type(binding) is ExportBinding and binding.prelaunch is None)
        pins = (session_sha256, prelaunch_receipt_sha256, trial_receipt_sha256)
        if handoff_sha256 is not None:
            pins += (handoff_sha256,)
        _require(all(type(pin) is str and boot._SHA256.fullmatch(pin) for pin in pins))
        expected = binding.expected()
        common, _, _ = expected
        _require(budget.run_id == common["experiment_id"])
        limits = {"session.json": MAX_CONFIG_BYTES}
        for stem in ("before", "trial"):
            limits[stem + ".bin"] = MAX_FRAME_BYTES
            limits[stem + ".evtx"] = MAX_ARCHIVE_BYTES
            limits[stem + ".json"] = MAX_CONFIG_BYTES
        budget.check()
        with _locked_files(str(destination), limits) as files:
            raw = _read_bytes(files["session.json"])
            _require(sha256(raw).hexdigest() == session_sha256)
            artifacts = {}
            current = binding
            for stem, pin in (("before", prelaunch_receipt_sha256), ("trial", trial_receipt_sha256)):
                frame = files[stem + ".bin"]
                with os.fdopen(os.dup(frame.fd), "rb") as stream:
                    size, archive_sha256, line = inspect_frame(stream, binding=current, check=budget.check)
                archive = files[stem + ".evtx"]
                _require(archive.info.st_size == size and archive.digest(budget) == archive_sha256)
                _require(sha256(line).hexdigest() == pin and _read_bytes(files[stem + ".json"]) == line)
                artifacts[stem + ".bin"] = {"bytes": frame.info.st_size, "sha256": frame.digest(budget)}
                artifacts[stem + ".evtx"] = {"bytes": size, "sha256": archive_sha256}
                artifacts[stem + ".json"] = {"bytes": len(line), "sha256": pin}
                if stem == "before":
                    current = replace(binding, prelaunch=(destination / "before.json", pin))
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
