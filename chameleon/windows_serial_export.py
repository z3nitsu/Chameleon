# SPDX-License-Identifier: GPL-3.0-or-later
"""Send the prelaunch and trial archives through one guest-owned serial handle."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from threading import current_thread
from time import monotonic

from .config import MAX_CONFIG_BYTES
from .evidence_manifest import EvidenceError, canonical_json
from .windows_export_channel import DIGEST_BYTES, HEADER, MAGIC
from .windows_guest_capture import TrialExport
from .windows_guest_preflight import read_guest_receipt
from .windows_guest_prelaunch import compare_guest_prelaunch
from .windows_guest_serial import _BAUD, _TIMEOUT_MS, _Port, _open_port
from .windows_study_trial import StudyTrialPin


_ERROR = "Cannot complete the Windows serial export. Preserve the original archives and partial output"


def _wire_seconds(size: int) -> float:
    # One start bit, eight data bits and one stop bit per byte.
    total = HEADER.size + size + MAX_CONFIG_BYTES + DIGEST_BYTES
    return total * 10 / _BAUD + _TIMEOUT_MS / 1000


class _Exports:
    def __init__(self, stack: ExitStack, inputs: dict):
        self._owner = current_thread()
        self._stack = stack
        self._port: _Port | None = None
        self._inputs = inputs
        self._next: str | None = "prelaunch"

    def _begin(self, phase: str) -> float:
        if self._next != phase or current_thread() is not self._owner:
            self._owner = None
            self._next = None
            raise EvidenceError(_ERROR)
        # No retry even when the first write has yet to reach the UART.
        self._next = None
        return monotonic() + 90

    def _export(self, deadline: float, **options) -> dict:
        first = True

        def write(data: bytes) -> int:
            nonlocal first
            if current_thread() is not self._owner:
                raise EvidenceError(_ERROR)
            if first:
                # The framer emits its complete header first. Reserve the largest
                # receipt and a full driver timeout before exposing any bytes.
                if len(data) != HEADER.size:
                    raise EvidenceError(_ERROR)
                magic, size = HEADER.unpack(data)
                needed = _wire_seconds(size)
                if magic != MAGIC or size == 0 or monotonic() + needed >= deadline:
                    raise EvidenceError(_ERROR)
                if self._port is None:
                    self._port = self._stack.enter_context(_open_port())
                if monotonic() + needed >= deadline:
                    raise EvidenceError(_ERROR)
                first = False
            return self._port.write(data, deadline)

        result = compare_guest_prelaunch(**self._inputs, **options, export_sink=write)
        if first or current_thread() is not self._owner or monotonic() >= deadline:
            raise EvidenceError(_ERROR)
        return result

    def prelaunch(self, directory: Path) -> dict:
        """Keep the original archive and bind the second export to the exact first line."""
        deadline = self._begin("prelaunch")
        result = self._export(deadline, archive=None, export_directory=directory)
        self._archive = directory / "before.evtx", result["source_trace_sha256"]
        self._receipt = sha256(canonical_json(result) + b"\n").hexdigest()
        self._next = "trial"
        return result

    def after_trial(
        self, directory: Path, *, dispatch: bytes | None = None, dispatch_receipt: tuple[Path, str] | None = None,
    ) -> dict:
        """Collect after a separately authorized trial, using one in-memory or pinned dispatch receipt."""
        deadline = self._begin("trial")
        self._port.check()
        if dispatch_receipt is not None:
            if (dispatch is not None or type(dispatch_receipt) is not tuple or len(dispatch_receipt) != 2
                    or not isinstance(dispatch_receipt[0], Path)):
                raise EvidenceError(_ERROR)
            dispatch = read_guest_receipt(*dispatch_receipt)
        if monotonic() >= deadline:
            raise EvidenceError(_ERROR)
        return self._export(
            deadline, archive=self._archive,
            capture=TrialExport(directory=directory, prelaunch_receipt_sha256=self._receipt, dispatch=dispatch),
        )


@contextmanager
def open_com1_export(
    *, trial: StudyTrialPin, copy_sha256: str, computer: str, running_collector: tuple[str, Path],
    include_registry_values: bool, operator_authorized: bool,
) -> Iterator[_Exports]:
    """For a separately isolated guest with a dedicated output-only UART and a host watchdog."""
    if operator_authorized is not True or type(trial) is not StudyTrialPin or type(include_registry_values) is not bool:
        raise EvidenceError(_ERROR)
    with ExitStack() as stack:
        sender = _Exports(stack, dict(
            trial=trial, copy_sha256=copy_sha256, computer=computer, running_collector=running_collector,
            operator_authorized=operator_authorized, include_registry_values=include_registry_values,
        ))
        try:
            yield sender
        finally:
            sender._owner = None
            sender._next = None
